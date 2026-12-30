// Copyright (c) 2026, The Beldex Project
//
// BELDEXAC-1680: a POS validator builds the signed block from its own pool. Txs of the block
// template that it lacks are fetched from the block producer, which serves only txs of a template
// it sent, by hash; the validator takes only txs it asked for.
#include "gtest/gtest.h"
#include <map>
#include <oxenc/bt_serialize.h>
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_core/pos.h"
#include "cryptonote_core/tx_verification_utils.h"
#include "cryptonote_protocol/quorumnet.h"

namespace {
using namespace cryptonote;

transaction tagged_tx(uint64_t tag)
{
  transaction tx;
  tx.version = txversion::v2_ringct;
  tx.vin.emplace_back(txin_gen{tag});
  return tx;
}

// A pool that holds the blobs it was given
struct fake_pool
{
  std::map<crypto::hash, std::string> txs;
  crypto::hash add(std::string blob)
  {
    const auto hash = crypto::rand<crypto::hash>();
    txs[hash] = std::move(blob);
    return hash;
  }
  crypto::hash add(const transaction& tx)
  {
    const auto hash = get_transaction_hash(tx);
    txs[hash] = tx_to_blob(tx);
    return hash;
  }
  std::function<bool(const crypto::hash&, std::string&)> lookup() const
  {
    return [this](const crypto::hash& hash, std::string& blob) {
      auto it = txs.find(hash);
      if (it == txs.end())
        return false;
      blob = it->second;
      return true;
    };
  }
};

constexpr size_t BUDGET = POS::TEMPLATE_TXS_REPLY_BUDGET;
}

TEST(pos_template_txs, served_only_from_a_recorded_template)
{
  POS::template_tx_server server;
  fake_pool pool;
  const auto top = crypto::rand<crypto::hash>();
  const std::vector<crypto::hash> in_template{pool.add(tagged_tx(1)), pool.add(tagged_tx(2)), pool.add(tagged_tx(3))};
  const auto outside = pool.add(tagged_tx(9)); // in the pool, not in the template

  EXPECT_TRUE(server.serve(top, 2, in_template, BUDGET, pool.lookup()).empty()) << "nothing recorded yet";
  server.record(top, 2, in_template);

  // in request order and each once; a pooled tx outside the template and an unknown hash are not served
  const auto got = server.serve(top, 2, {in_template[2], outside, in_template[0], in_template[2], crypto::rand<crypto::hash>()}, BUDGET, pool.lookup());
  EXPECT_EQ(got, (std::vector<std::string>{pool.txs[in_template[2]], pool.txs[in_template[0]]}));

  // another round, or another chain tip: nothing
  EXPECT_TRUE(server.serve(top, 3, in_template, BUDGET, pool.lookup()).empty());
  EXPECT_TRUE(server.serve(crypto::rand<crypto::hash>(), 2, in_template, BUDGET, pool.lookup()).empty());

  // a template tx that has left the pool is skipped
  pool.txs.erase(in_template[1]);
  EXPECT_EQ(server.serve(top, 2, in_template, BUDGET, pool.lookup()).size(), 2u);
}

TEST(pos_template_txs, reply_stays_within_its_budget)
{
  POS::template_tx_server server;
  fake_pool pool;
  const auto top = crypto::rand<crypto::hash>();
  const std::vector<crypto::hash> hashes{pool.add(std::string(400, 'a')), pool.add(std::string(400, 'b')), pool.add(std::string(300, 'c'))};
  server.record(top, 0, hashes);

  // the second does not fit after the first; the third still does
  EXPECT_EQ(server.serve(top, 0, hashes, 750, pool.lookup()), (std::vector<std::string>{pool.txs[hashes[0]], pool.txs[hashes[2]]}));

  // the largest tx there can be fits a reply, and the reply fits quorumnet's 1 MiB message limit
  const auto big = pool.add(std::string(MAX_TX_SIZE, 'x'));
  server.record(top, 1, {big});
  const auto got = server.serve(top, 1, {big}, BUDGET, pool.lookup());
  ASSERT_EQ(got.size(), 1u);
  EXPECT_LE(quorumnet::serialize_template_txs_reply(got).size(), 1024u * 1024u);
}

TEST(pos_template_txs, remembers_the_last_four_templates)
{
  POS::template_tx_server server;
  fake_pool pool;
  const auto top = crypto::rand<crypto::hash>();
  std::vector<crypto::hash> one_per_round;
  for (uint8_t round = 0; round < 5; ++round)
  {
    one_per_round.push_back(pool.add(tagged_tx(round + 1)));
    server.record(top, round, {one_per_round.back()});
  }
  EXPECT_TRUE(server.serve(top, 0, {one_per_round[0]}, BUDGET, pool.lookup()).empty()) << "the oldest is forgotten";
  for (uint8_t round = 1; round < 5; ++round)
    EXPECT_EQ(server.serve(top, round, {one_per_round[round]}, BUDGET, pool.lookup()).size(), 1u) << +round;
}

TEST(pos_template_txs, validator_takes_only_what_it_asked_for)
{
  const transaction a = tagged_tx(1), b = tagged_tx(2), c = tagged_tx(3);
  const auto ha = get_transaction_hash(a), hb = get_transaction_hash(b), hc = get_transaction_hash(c);
  const std::vector<std::string> blobs{
      tx_to_blob(a),
      tx_to_blob(a),                     // repeated
      tx_to_blob(c),                     // not asked for
      "not a transaction",               // does not parse
      std::string(MAX_TX_SIZE + 1, 'x'), // larger than any tx
      tx_to_blob(b)};

  std::unordered_set<crypto::hash> wanted{ha, hb};
  pool_supplement txs;
  EXPECT_EQ(POS::accept_template_txs(wanted, blobs, txs), 2u);
  EXPECT_TRUE(wanted.empty());
  ASSERT_EQ(txs.size(), 2u);
  ASSERT_NE(txs.find(ha), txs.end());
  EXPECT_EQ(txs.find(ha)->second.second, tx_to_blob(a));
  EXPECT_NE(txs.find(hb), txs.end());
  EXPECT_EQ(txs.find(hc), txs.end());

  // the same reply again brings nothing new
  EXPECT_EQ(POS::accept_template_txs(wanted, blobs, txs), 0u);
  EXPECT_EQ(txs.size(), 2u);
}

TEST(pos_template_txs, request_round_trip_and_malformed_requests)
{
  using oxenc::bt_dict;
  using oxenc::bt_list;
  const auto top = crypto::rand<crypto::hash>();
  const quorumnet::template_txs_request request{top, 7, {crypto::rand<crypto::hash>(), crypto::rand<crypto::hash>()}};
  const auto parsed = quorumnet::parse_template_txs_request(quorumnet::serialize_template_txs_request(request));
  EXPECT_EQ(parsed.top_hash, top);
  EXPECT_EQ(parsed.round, 7);
  EXPECT_EQ(parsed.tx_hashes, request.tx_hashes);

  const std::string hash32(32, 'h');
  auto request_with = [&](bt_dict d) { return oxenc::bt_serialize(d); };
  EXPECT_THROW(quorumnet::parse_template_txs_request("not bencoded"), std::exception);
  EXPECT_THROW(quorumnet::parse_template_txs_request(request_with({{"r", 1}, {"w", bt_list{}}})), std::exception) << "no top hash";
  EXPECT_THROW(quorumnet::parse_template_txs_request(request_with({{"h", std::string(31, 'h')}, {"r", 1}, {"w", bt_list{}}})), std::exception);
  EXPECT_THROW(quorumnet::parse_template_txs_request(request_with({{"h", hash32}, {"w", bt_list{}}})), std::exception) << "no round";
  EXPECT_THROW(quorumnet::parse_template_txs_request(request_with({{"h", hash32}, {"r", 256}, {"w", bt_list{}}})), std::exception);
  EXPECT_THROW(quorumnet::parse_template_txs_request(request_with({{"h", hash32}, {"r", 1}})), std::exception) << "no tx hashes";
  EXPECT_THROW(quorumnet::parse_template_txs_request(request_with({{"h", hash32}, {"r", 1}, {"w", bt_list{std::string(33, 'x')}}})), std::exception);
  EXPECT_THROW(quorumnet::parse_template_txs_request(std::string(200, 'l') + std::string(200, 'e')), std::exception) << "too deep";

  bt_list at_limit;
  for (size_t i = 0; i < POS::TEMPLATE_TXS_MAX_PER_REQUEST; ++i)
    at_limit.push_back(hash32);
  EXPECT_EQ(quorumnet::parse_template_txs_request(request_with({{"h", hash32}, {"r", 1}, {"w", at_limit}})).tx_hashes.size(), POS::TEMPLATE_TXS_MAX_PER_REQUEST);
  at_limit.push_back(hash32);
  EXPECT_THROW(quorumnet::parse_template_txs_request(request_with({{"h", hash32}, {"r", 1}, {"w", at_limit}})), std::exception) << "too many";
}

TEST(pos_template_txs, reply_parsing_never_throws)
{
  const std::vector<std::string> blobs{"one", std::string(1000, 'x'), ""};
  const auto reply = quorumnet::serialize_template_txs_reply(blobs);
  EXPECT_EQ(quorumnet::parse_template_txs_reply(true, {reply}), blobs);

  EXPECT_TRUE(quorumnet::parse_template_txs_reply(false, {reply}).empty()) << "a failed request";
  EXPECT_TRUE(quorumnet::parse_template_txs_reply(true, {}).empty());
  EXPECT_TRUE(quorumnet::parse_template_txs_reply(true, {reply, reply}).empty());
  EXPECT_TRUE(quorumnet::parse_template_txs_reply(true, {"not bencoded"}).empty());
  EXPECT_TRUE(quorumnet::parse_template_txs_reply(true, {"d1:ai1ee"}).empty()) << "not a list";
  EXPECT_TRUE(quorumnet::parse_template_txs_reply(true, {"ll3:abcee"}).empty()) << "a list in the list";
  EXPECT_TRUE(quorumnet::parse_template_txs_reply(true, {std::string(200, 'l') + std::string(200, 'e')}).empty()) << "too deep";

  std::vector<std::string> too_many(POS::TEMPLATE_TXS_MAX_PER_REQUEST + 1, "x");
  EXPECT_TRUE(quorumnet::parse_template_txs_reply(true, {quorumnet::serialize_template_txs_reply(too_many)}).empty());
}
