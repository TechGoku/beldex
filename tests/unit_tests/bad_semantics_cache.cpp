// Copyright (c) 2026, The Beldex Project
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.

// The bad-semantics cache remembers, by tx hash, txs that failed
// core::check_tx_semantic, and is consulted for every incoming tx, including
// txs that arrive inside a block. A rule that depends on chain state (the
// HF22 privacy-token gate, the block weight limit) must not be cached: a
// token tx refused before the fork would otherwise stay refused after it,
// and the node would reject the block that mines it (BELDEXAC-1210).

#include "gtest/gtest.h"

#include "cryptonote_core/cryptonote_core.h"
#include "cryptonote_core/bad_semantics_cache.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "ringct/rctOps.h"

namespace
{
using namespace cryptonote;
using result = core::semantic_check_result;

constexpr hf PRE_FORK = static_cast<hf>(static_cast<uint8_t>(feature::PRIVACY_TOKENS) - 1);
constexpr hf POST_FORK = feature::PRIVACY_TOKENS;
// Large enough that the weight rule never trips unless a test wants it to.
constexpr uint64_t BIG_WEIGHT_LIMIT = 100'000'000;

crypto::key_image random_key_image()
{
  return rct::rct2ki(rct::scalarmultBase(rct::skGen()));
}

// The fixture txs carry no real range proof, so they cannot be serialized:
// give them a hash and blob size directly. Neither is read by the rules
// under test except as an identifier and as the weight input.
void seal(transaction& tx)
{
  tx.set_hash(crypto::rand<crypto::hash>());
  tx.set_blob_size(1000);
}

// A v4 tx with one native ring input and one native output: shaped so that
// every rule in check_tx_semantic_rules passes.
transaction make_tx(txtype type)
{
  transaction tx;
  tx.version = txversion::v4_tx_types;
  tx.type = type;

  txin_to_key in;
  in.amount = 0;
  in.key_offsets = {5, 1, 1};
  in.k_image = random_key_image();
  tx.vin.push_back(in);

  tx_out out;
  out.amount = 0;
  out.target = txout_to_key{rct::rct2pk(rct::scalarmultBase(rct::skGen()))};
  tx.vout.push_back(out);
  tx.output_unlock_times.push_back(0);

  tx.rct_signatures.type = rct::RCTType::BulletproofPlus;
  tx.rct_signatures.outPk.resize(1);
  tx.rct_signatures.ecdhInfo.resize(1);
  seal(tx);
  return tx;
}

result check(const transaction& tx, hf version, bool kept_by_block = false,
             uint64_t weight_limit = BIG_WEIGHT_LIMIT)
{
  return core::check_tx_semantic_rules(tx, kept_by_block, version, weight_limit);
}

crypto::hash hash_of(const transaction& tx)
{
  return get_transaction_hash(tx);
}
}

TEST(BadSemanticsRules, BaselineTxPassesOnBothSidesOfTheFork)
{
  const auto tx = make_tx(txtype::standard);
  EXPECT_EQ(check(tx, PRE_FORK), result::ok);
  EXPECT_EQ(check(tx, POST_FORK), result::ok);
}

TEST(BadSemanticsRules, PreForkTokenTxIsRefusedButMarkedContextual)
{
  const auto reg = make_tx(txtype::register_privacy_token);
  ASSERT_TRUE(tx_has_privacy_token_content(reg));

  // Refused while the next block is below HF22, as 8bad28d7b intended...
  EXPECT_EQ(check(reg, PRE_FORK), result::bad_contextual);
  EXPECT_EQ(check(reg, PRE_FORK, /*kept_by_block=*/true), result::bad_contextual);
  // ...and valid by these rules once it activates.
  EXPECT_EQ(check(reg, POST_FORK), result::ok);
}

TEST(BadSemanticsRules, BlockWeightLimitIsContextual)
{
  const auto tx = make_tx(txtype::standard);
  const uint64_t tiny_limit = COINBASE_BLOB_RESERVED_SIZE + 1;
  EXPECT_EQ(check(tx, POST_FORK, false, tiny_limit), result::bad_contextual);
  // The rule never applies to txs that arrive in a block.
  EXPECT_EQ(check(tx, POST_FORK, true, tiny_limit), result::ok);
}

TEST(BadSemanticsRules, IntrinsicFailuresStayCacheable)
{
  // Duplicated key image.
  {
    auto tx = make_tx(txtype::standard);
    tx.vin.push_back(tx.vin.front());
    seal(tx);
    EXPECT_EQ(check(tx, PRE_FORK), result::bad);
    EXPECT_EQ(check(tx, POST_FORK), result::bad);
  }
  // Duplicated ring member (a zero relative offset after the first).
  {
    auto tx = make_tx(txtype::standard);
    var::get<txin_to_key>(tx.vin.front()).key_offsets = {5, 0, 1};
    seal(tx);
    EXPECT_EQ(check(tx, POST_FORK), result::bad);
  }
  // Key image outside the prime-order subgroup.
  {
    auto tx = make_tx(txtype::standard);
    // 8-torsion point (order 2): l * P != identity.
    rct::key torsion = rct::identity();
    torsion.bytes[0] = 0xec;
    for (int i = 1; i < 31; ++i) torsion.bytes[i] = 0xff;
    torsion.bytes[31] = 0x7f;
    var::get<txin_to_key>(tx.vin.front()).k_image = rct::rct2ki(torsion);
    seal(tx);
    EXPECT_EQ(check(tx, POST_FORK), result::bad);
  }
  // A transfer with no inputs.
  {
    auto tx = make_tx(txtype::standard);
    tx.vin.clear();
    seal(tx);
    EXPECT_EQ(check(tx, POST_FORK), result::bad);
  }
  // Native output count does not match the commitments.
  {
    auto tx = make_tx(txtype::standard);
    tx.rct_signatures.outPk.resize(2);
    seal(tx);
    EXPECT_EQ(check(tx, POST_FORK), result::bad);
  }
  // A token tx with an intrinsic defect is still `bad` before the fork when
  // that defect is found first; only the fork gate itself is contextual.
  {
    auto tx = make_tx(txtype::register_privacy_token);
    tx.vin.clear();
    seal(tx);
    EXPECT_EQ(check(tx, PRE_FORK), result::bad);
  }
}

TEST(BadSemanticsCache, RemembersWithinAVersion)
{
  bad_semantics_cache cache{100};
  const auto h = crypto::rand<crypto::hash>();
  EXPECT_FALSE(cache.contains(h, POST_FORK));
  cache.insert(h, POST_FORK);
  EXPECT_TRUE(cache.contains(h, POST_FORK));
  EXPECT_TRUE(cache.contains(h, POST_FORK));
}

TEST(BadSemanticsCache, VersionChangeEmptiesIt)
{
  bad_semantics_cache cache{100};
  const auto h = crypto::rand<crypto::hash>();
  cache.insert(h, PRE_FORK);
  ASSERT_TRUE(cache.contains(h, PRE_FORK));

  // Fork activation.
  EXPECT_FALSE(cache.contains(h, POST_FORK));

  // Entries made after the change are kept...
  cache.insert(h, POST_FORK);
  EXPECT_TRUE(cache.contains(h, POST_FORK));
  // ...until a reorg takes the chain back below the fork.
  EXPECT_FALSE(cache.contains(h, PRE_FORK));
}

TEST(BadSemanticsCache, InsertUnderANewVersionDropsOldEntries)
{
  bad_semantics_cache cache{100};
  const auto old_entry = crypto::rand<crypto::hash>();
  const auto new_entry = crypto::rand<crypto::hash>();
  cache.insert(old_entry, PRE_FORK);
  cache.insert(new_entry, POST_FORK);
  EXPECT_FALSE(cache.contains(old_entry, POST_FORK));
  EXPECT_TRUE(cache.contains(new_entry, POST_FORK));
}

TEST(BadSemanticsCache, RotatesAtCapacity)
{
  bad_semantics_cache cache{3};
  std::vector<crypto::hash> h(6);
  for (auto& x : h) x = crypto::rand<crypto::hash>();

  for (int i = 0; i < 3; ++i) cache.insert(h[i], POST_FORK); // fills, rotates to the old set
  for (int i = 0; i < 3; ++i) EXPECT_TRUE(cache.contains(h[i], POST_FORK));
  for (int i = 3; i < 6; ++i) cache.insert(h[i], POST_FORK); // rotates again: h[0..2] dropped
  for (int i = 0; i < 3; ++i) EXPECT_FALSE(cache.contains(h[i], POST_FORK));
  for (int i = 3; i < 6; ++i) EXPECT_TRUE(cache.contains(h[i], POST_FORK));
}

TEST(BadSemanticsCache, ClearEmptiesIt)
{
  bad_semantics_cache cache{100};
  const auto h = crypto::rand<crypto::hash>();
  cache.insert(h, POST_FORK);
  cache.clear();
  EXPECT_FALSE(cache.contains(h, POST_FORK));
}

// The BELDEXAC-1210 sequence through the same decision core makes: a token
// registration seen before the fork is refused but not cached, so the block
// that mines it after the fork is not refused from the cache.
TEST(BadSemanticsCache, PreForkTokenTxIsNotRefusedAfterTheFork)
{
  bad_semantics_cache cache{100};
  const auto reg = make_tx(txtype::register_privacy_token);
  const auto reg_hash = hash_of(reg);

  // Delivery before the fork, the way parse_incoming_tx_accumulated_batch
  // handles it: refuse, cache only an intrinsic failure.
  auto deliver = [&](hf version, bool kept_by_block) {
    if (cache.contains(reg_hash, version))
      return false;
    const auto r = check(reg, version, kept_by_block);
    if (r == result::bad)
      cache.insert(reg_hash, version);
    return r == result::ok;
  };

  EXPECT_FALSE(deliver(PRE_FORK, false));
  EXPECT_FALSE(cache.contains(reg_hash, PRE_FORK));
  EXPECT_FALSE(deliver(PRE_FORK, false)); // still refused on redelivery

  // Mined after the fork and delivered inside a block.
  EXPECT_TRUE(deliver(POST_FORK, true));
}

// Even a contextual failure wrongly cached under the old version is dropped
// once the version changes (the guard behind the classification).
TEST(BadSemanticsCache, StaleEntryFromAnOldVersionDoesNotBlockTheTx)
{
  bad_semantics_cache cache{100};
  const auto reg_hash = hash_of(make_tx(txtype::register_privacy_token));
  cache.insert(reg_hash, PRE_FORK);
  EXPECT_FALSE(cache.contains(reg_hash, POST_FORK));
}
