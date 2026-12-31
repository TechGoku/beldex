// Copyright (c) 2026, The Beldex Project
//
// tx_extra is read under the hard fork version of the block that holds the tx,
// never under a node-wide setting. Releases from before the privacy-token fork
// fail to parse an extra holding a token descriptor operation or a collateral
// lock, so every field of it reads as absent to them; every release has to read
// a pre-fork block that way, whatever its own chain tip is, or two honest nodes
// disagree on a pre-fork stake or fee (a node replaying pre-fork blocks after
// the fork registered a master node the rest of the network never had).
#include "gtest/gtest.h"

#include <atomic>
#include <map>
#include <thread>
#include <vector>

#include "cryptonote_basic/account.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_core/cryptonote_tx_utils.h"
#include "cryptonote_core/master_node_list.h"
#include "device/device.hpp"
#include "ringct/rctOps.h"
#include "ringct/rctSigs.h"

using namespace cryptonote;

namespace
{
constexpr hf PRE_FORK = hf::hf21_bulletproof_plus;
constexpr hf POST_FORK = feature::PRIVACY_TOKENS;
static_assert(PRE_FORK >= feature::FEE_BURNING, "the burn is read before the fork too");

crypto::public_key point(uint64_t k) { return rct::rct2pk(rct::scalarmultBase(rct::d2h(k))); }

// The tx_extra fields the master node list reads to recognise a registration
// and its operator contribution.
std::vector<uint8_t> stake_extra()
{
  std::vector<uint8_t> extra;
  const account_public_address operator_address{point(12), point(13)};
  add_master_node_pubkey_to_tx_extra(extra, point(11));
  add_master_node_contributor_to_tx_extra(extra, operator_address);
  add_tx_secret_key_to_tx_extra(extra, rct::rct2sk(rct::d2h(14)));
  EXPECT_TRUE(add_master_node_register_to_tx_extra(extra, {operator_address}, old::STAKING_PORTIONS,
      {old::STAKING_PORTIONS}, 1234567, crypto::signature{}));
  return extra;
}

void add_token_field(std::vector<uint8_t>& extra, bool collateral)
{
  if (collateral)
    ASSERT_TRUE(add_collateral_lock_to_tx_extra(extra, tx_extra_collateral_lock{}));
  else
  {
    tx_extra_token_descriptor_operation op{};
    op.operation_type = token_descriptor_operation_type::register_token;
    op.fields = token_field_descriptor;
    ASSERT_TRUE(add_token_descriptor_operation_to_tx_extra(extra, op));
  }
}

transaction stake_tx(bool with_token_field, bool collateral = true)
{
  transaction tx{};
  tx.version = txversion::v4_tx_types;
  tx.type = txtype::stake;
  tx.extra = stake_extra();
  if (with_token_field)
    add_token_field(tx.extra, collateral);
  return tx;
}

// A standard tx paying `fee` that declares `burn` of it burned, optionally with
// a token field after the burn.
transaction burning_tx(uint64_t fee, uint64_t burn, bool with_token_field)
{
  transaction tx{};
  tx.version = txversion::v4_tx_types;
  tx.type = txtype::standard;
  tx.rct_signatures.type = rct::RCTType::BulletproofPlus;
  tx.rct_signatures.txnFee = fee;
  EXPECT_TRUE(add_burned_amount_to_tx_extra(tx.extra, burn));
  if (with_token_field)
    add_token_field(tx.extra, /*collateral=*/true);
  return tx;
}
} // namespace

TEST(tx_extra_rules, token_fields_make_a_pre_fork_extra_unreadable)
{
  for (const bool collateral : {false, true})
  {
    SCOPED_TRACE(collateral ? "collateral lock" : "token descriptor operation");
    std::vector<uint8_t> extra = stake_extra();
    add_token_field(extra, collateral);

    std::vector<tx_extra_field> fields;
    EXPECT_FALSE(parse_tx_extra(extra, fields, PRE_FORK));
    EXPECT_TRUE(fields.empty());
    crypto::public_key key;
    account_public_address address;
    crypto::secret_key secret;
    EXPECT_FALSE(get_master_node_pubkey_from_tx_extra(extra, key, PRE_FORK));
    EXPECT_FALSE(get_master_node_contributor_from_tx_extra(extra, address, PRE_FORK));
    EXPECT_FALSE(get_tx_secret_key_from_tx_extra(extra, secret, PRE_FORK));

    EXPECT_TRUE(parse_tx_extra(extra, fields, POST_FORK));
    EXPECT_EQ(fields.size(), 5u);
    EXPECT_TRUE(get_master_node_pubkey_from_tx_extra(extra, key, POST_FORK));
    EXPECT_EQ(key, point(11));
    EXPECT_TRUE(get_master_node_contributor_from_tx_extra(extra, address, POST_FORK));
    EXPECT_TRUE(get_tx_secret_key_from_tx_extra(extra, secret, POST_FORK));

    // Tools and wallets read with the newest rules.
    EXPECT_TRUE(parse_tx_extra(extra, fields));
    EXPECT_EQ(fields.size(), 5u);
  }

  // Without a token field the version makes no difference.
  const std::vector<uint8_t> plain = stake_extra();
  std::vector<tx_extra_field> pre, post;
  EXPECT_TRUE(parse_tx_extra(plain, pre, PRE_FORK));
  EXPECT_TRUE(parse_tx_extra(plain, post, POST_FORK));
  EXPECT_EQ(pre.size(), 4u);
  EXPECT_EQ(post.size(), 4u);
}

// Fees across the fork: the miner fee of [burn][collateral_lock] differs by the
// burn between the two versions, so it has to be computed under the version of
// the block that pays it, never taken from a value cached under another one.
TEST(tx_extra_rules, miner_fee_follows_the_block_version)
{
  constexpr uint64_t F = 1'000'000, BURN = 2;
  const transaction tx = burning_tx(F + BURN, BURN, /*with_token_field=*/true);

  uint64_t fee = 0, burned = 0;
  ASSERT_TRUE(get_tx_miner_fee(tx, fee, PRE_FORK, &burned));
  EXPECT_EQ(fee, F + BURN); // the burn is unreadable before the fork, so nothing is subtracted
  EXPECT_EQ(burned, 0u);
  ASSERT_TRUE(get_tx_miner_fee(tx, fee, POST_FORK, &burned));
  EXPECT_EQ(fee, F);
  EXPECT_EQ(burned, BURN);
  // Before fee burning existed nothing is subtracted under any rules.
  ASSERT_TRUE(get_tx_miner_fee(tx, fee, hf::hf14_enforce_checkpoints, &burned));
  EXPECT_EQ(fee, F + BURN);
  EXPECT_EQ(burned, 0u);
  // The newest-rules form (wallets, RPC) reads the burn.
  EXPECT_EQ(get_tx_miner_fee(tx, true), F);

  // A burn alone reads the same under both versions.
  const transaction plain = burning_tx(F + BURN, BURN, /*with_token_field=*/false);
  ASSERT_TRUE(get_tx_miner_fee(plain, fee, PRE_FORK));
  EXPECT_EQ(fee, F);
  ASSERT_TRUE(get_tx_miner_fee(plain, fee, POST_FORK));
  EXPECT_EQ(fee, F);
}

// Readers under different versions run side by side (RPC threads, the pool,
// block validation, a replay) without affecting each other.
TEST(tx_extra_rules, concurrent_readers_with_different_versions_agree_with_themselves)
{
  const transaction tx = burning_tx(1002, 2, /*with_token_field=*/true);
  std::atomic<int> wrong{0};
  std::vector<std::thread> threads;
  for (int t = 0; t < 8; ++t)
    threads.emplace_back([&tx, &wrong, t] {
      const hf version = t % 2 ? POST_FORK : PRE_FORK;
      const uint64_t expected = t % 2 ? 1000 : 1002;
      for (int i = 0; i < 2000; ++i)
      {
        uint64_t fee = 0;
        if (!get_tx_miner_fee(tx, fee, version) || fee != expected)
          ++wrong;
      }
    });
  for (auto& thread : threads)
    thread.join();
  EXPECT_EQ(wrong.load(), 0);
}

// Replays after the fork: a pre-fork stake tx carrying a collateral lock is not a
// stake to the network (pre-fork releases cannot parse its extra), so the
// master node list must not read it as one when it replays that block after
// the fork. It reads each block under the block's own version.
TEST(tx_extra_rules, pre_fork_stake_with_collateral_lock_is_not_a_stake)
{
  for (const bool collateral : {false, true})
  {
    SCOPED_TRACE(collateral ? "collateral lock" : "token descriptor operation");
    const transaction tx = stake_tx(/*with_token_field=*/true, collateral);
    const crypto::hash txid{}; // only logged; the synthetic tx has no inputs to hash

    master_nodes::staking_components stake{};
    EXPECT_FALSE(master_nodes::tx_get_staking_components(tx, &stake, txid, PRE_FORK));
    EXPECT_TRUE(master_nodes::tx_get_staking_components(tx, &stake, txid, POST_FORK));
    EXPECT_EQ(stake.master_node_pubkey, point(11));

    master_nodes::contributor_args_t args{};
    uint64_t expiration = 0;
    crypto::public_key key;
    crypto::signature signature;
    EXPECT_FALSE(master_nodes::reg_tx_extract_fields(tx, args, expiration, key, signature, PRE_FORK));
    EXPECT_TRUE(master_nodes::reg_tx_extract_fields(tx, args, expiration, key, signature, POST_FORK));
    EXPECT_EQ(key, point(11));
    EXPECT_EQ(expiration, 1234567u);
  }

  // An ordinary stake is a stake under both versions.
  const transaction tx = stake_tx(/*with_token_field=*/false);
  const crypto::hash txid{};
  EXPECT_TRUE(master_nodes::tx_get_staking_components(tx, nullptr, txid, PRE_FORK));
  EXPECT_TRUE(master_nodes::tx_get_staking_components(tx, nullptr, txid, POST_FORK));
}

// Before the fork, the new code has to handle an ordinary transfer exactly as a
// pre-fork release does. A wallet builds a standard transfer the way it does at
// hf21 (RingCT, CLSAG, Bulletproofs+, a fee burn in tx_extra) and submits it as
// a blob. Read back the way a daemon and a wallet receive it, the tx must parse
// at hf21, report the fee and burn its block will pay, pass the RingCT
// verification check_tx_inputs runs at hf21, and let each recipient find its
// output and decode its amount. None of this may depend on the token fields,
// which do not exist before the fork.
TEST(tx_extra_rules, pre_fork_transfer_round_trip)
{
  constexpr uint64_t BDX = 1'000'000'000;
  hw::device& hwdev = hw::get_device("default");

  account_base alice, bob;
  alice.generate();
  bob.generate();
  const account_public_address alice_addr = alice.get_keys().m_account_address;
  const account_public_address bob_addr = bob.get_keys().m_account_address;

  // An earlier RingCT output paying Alice 10 BDX, hidden in a ring of the size
  // hf21 requires (TX_OUTPUT_DECOYS decoys plus the real output).
  const uint64_t in_amount = 10 * BDX;
  const keypair in_tx{hwdev};
  crypto::key_derivation in_derivation;
  ASSERT_TRUE(crypto::generate_key_derivation(alice_addr.m_view_public_key, in_tx.sec, in_derivation));
  crypto::public_key in_key;
  ASSERT_TRUE(crypto::derive_public_key(in_derivation, 0, alice_addr.m_spend_public_key, in_key));
  const rct::key in_mask = rct::skGen();

  // global output index -> (key, commitment): what the daemon reads from its db.
  std::map<uint64_t, rct::ctkey> outputs_db;
  constexpr size_t RING = TX_OUTPUT_DECOYS + 1, REAL = 4;
  tx_source_entry src{};
  for (size_t j = 0; j < RING; ++j)
  {
    rct::ctkey member;
    if (j == REAL)
    {
      member.dest = rct::pk2rct(in_key);
      member.mask = rct::commit(in_amount, in_mask);
    }
    else
    {
      member.dest = rct::pkGen();
      member.mask = rct::pkGen();
    }
    const uint64_t global_index = 5000 + 37 * j;
    outputs_db[global_index] = member;
    src.outputs.emplace_back(global_index, member);
  }
  src.real_output = REAL;
  src.real_out_tx_key = in_tx.pub;
  src.real_output_in_tx_index = 0;
  src.amount = in_amount;
  src.rct = true;
  src.mask = in_mask;

  // Alice pays Bob 3 BDX with a 0.2 BDX fee, burns 0.05 BDX of it, and keeps the change.
  const uint64_t send = 3 * BDX, fee = BDX / 5, burn = BDX / 20;
  const tx_destination_entry to_bob{send, bob_addr, false};
  const tx_destination_entry change{in_amount - send - fee, alice_addr, false};
  std::vector<tx_destination_entry> destinations{to_bob, change};
  std::vector<tx_source_entry> sources{src};
  const std::unordered_map<crypto::public_key, subaddress_index> subaddresses{{alice_addr.m_spend_public_key, {0, 0}}};

  beldex_construct_tx_params params;
  params.hf_version = PRE_FORK;
  params.tx_type = txtype::standard;
  params.burn_fixed = burn;
  transaction built;
  crypto::secret_key tx_key;
  std::vector<crypto::secret_key> additional_tx_keys;
  ASSERT_TRUE(construct_tx_and_get_tx_key(alice.get_keys(), subaddresses, sources, destinations, change, {}, built, 0,
      tx_key, additional_tx_keys, {rct::RangeProofType::PaddedBulletproof, 4}, nullptr, params));
  ASSERT_EQ(built.rct_signatures.type, rct::RCTType::BulletproofPlus);

  // Submit: the daemon and the recipients' wallets only ever see the blob.
  const blobdata blob = tx_to_blob(built);
  transaction tx;
  crypto::hash txid, prefix_hash;
  ASSERT_TRUE(parse_and_validate_tx_from_blob(blob, tx, txid, prefix_hash));

  // Daemon at hf21: the extra parses, and the block pays the fee less the burn.
  std::vector<tx_extra_field> fields;
  ASSERT_TRUE(parse_tx_extra(tx.extra, fields, PRE_FORK));
  uint64_t miner_fee = 0, burned = 0;
  ASSERT_TRUE(get_tx_miner_fee(tx, miner_fee, PRE_FORK, &burned));
  EXPECT_EQ(burned, burn);
  EXPECT_EQ(miner_fee, fee - burn);

  // Daemon at hf21: rebuild the ring from the db as expand_transaction_2 does,
  // then run the RingCT verification check_tx_inputs runs.
  ASSERT_EQ(tx.vin.size(), 1u);
  const auto& in = var::get<txin_to_key>(tx.vin[0]);
  ASSERT_EQ(in.key_offsets.size(), RING);
  rct::rctSig& rv = tx.rct_signatures;
  rv.message = rct::hash2rct(prefix_hash);
  rv.mixRing.assign(1, {});
  for (const uint64_t global_index : relative_output_offsets_to_absolute(in.key_offsets))
    rv.mixRing[0].push_back(outputs_db.at(global_index));
  ASSERT_EQ(rv.p.CLSAGs.size(), 1u);
  rv.p.CLSAGs[0].I = rct::ki2rct(in.k_image);
  EXPECT_TRUE(rct::verRctSemanticsSimple(rv));
  EXPECT_TRUE(rct::verRctNonSemanticsSimple(rv, PRE_FORK >= feature::PRIVACY_TOKENS));

  // Wallets read tx_extra with the version-less reader; it agrees with the daemon's.
  const crypto::public_key tx_pub = get_tx_pub_key_from_extra(tx.extra, PRE_FORK);
  ASSERT_NE(tx_pub, crypto::null_pkey);
  EXPECT_EQ(get_tx_pub_key_from_extra(tx), tx_pub);

  // Decrypt, as wallet2 scans: find the outputs that belong to the wallet and
  // decode their amounts; decodeRctSimple checks each against its commitment.
  auto received = [&](const account_base& wallet) {
    crypto::key_derivation derivation;
    EXPECT_TRUE(crypto::generate_key_derivation(tx_pub, wallet.get_keys().m_view_secret_key, derivation));
    uint64_t total = 0;
    for (size_t i = 0; i < tx.vout.size(); ++i)
    {
      crypto::public_key expected;
      EXPECT_TRUE(crypto::derive_public_key(derivation, i, wallet.get_keys().m_account_address.m_spend_public_key, expected));
      if (var::get<txout_to_key>(tx.vout[i].target).key != expected)
        continue;
      crypto::secret_key scalar;
      hwdev.derivation_to_scalar(derivation, i, scalar);
      rct::key mask;
      total += rct::decodeRctSimple(rv, rct::sk2rct(scalar), i, mask, hwdev);
    }
    return total;
  };
  EXPECT_EQ(received(bob), send);
  EXPECT_EQ(received(alice), in_amount - send - fee);
}
