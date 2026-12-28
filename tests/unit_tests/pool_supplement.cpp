// Copyright (c) 2026, The Beldex Project
#include "gtest/gtest.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_core/tx_verification_utils.h"
#include "cryptonote_protocol/block_entry_utils.h"
#include "ringct/rctOps.h"

namespace {
using namespace cryptonote;

// A transfer that parses and hashes but carries no real proofs.
transaction transfer(uint64_t nonce)
{
  transaction tx{};
  tx.version = txversion::v4_tx_types;
  tx.type = txtype::standard;
  tx.unlock_time = nonce;
  txin_to_key input{};
  input.k_image = rct::rct2ki(rct::scalarmultBase(rct::d2h(nonce)));
  input.key_offsets = {1};
  tx.vin.emplace_back(input);
  tx.rct_signatures.type = rct::RCTType::Simple;
  tx.rct_signatures.txnFee = 1;
  tx.rct_signatures.pseudoOuts.resize(1);
  tx.rct_signatures.p.MGs.resize(1);
  tx.rct_signatures.p.MGs[0].ss.assign(1, rct::keyV(2));
  return tx;
}

block block_binding(const std::vector<transaction>& txs)
{
  block blk{};
  for (const auto& tx : txs)
    blk.tx_hashes.push_back(get_transaction_hash(tx));
  return blk;
}

block_complete_entry entry_for(const block& blk, const std::vector<transaction>& txs)
{
  block_complete_entry entry{};
  entry.block = block_to_blob(blk);
  for (const auto& tx : txs)
    entry.txs.push_back(tx_to_blob(tx));
  return entry;
}

constexpr uint64_t WEIGHT_LIMIT = 300000;
} // namespace

// A supplement takes only transactions the block names.
TEST(PoolSupplement, AcceptsOnlyTheBlocksOwnTransactions)
{
  const std::vector<transaction> txs{transfer(1), transfer(2)};
  const block blk = block_binding(txs);

  pool_supplement ps;
  ASSERT_TRUE(make_full_pool_supplement_from_block_entry(entry_for(blk, txs), blk, ps));
  EXPECT_EQ(ps.size(), 2);
  EXPECT_NE(ps.find(get_transaction_hash(txs[0])), ps.end());
  EXPECT_NE(ps.find(get_transaction_hash(txs[1])), ps.end());

  // not in the block
  pool_supplement stowaway;
  EXPECT_FALSE(make_full_pool_supplement_from_block_entry(entry_for(blk, {txs[0], transfer(3)}), blk, stowaway));

  // duplicate
  pool_supplement twice;
  EXPECT_FALSE(make_full_pool_supplement_from_block_entry(entry_for(blk, {txs[0], txs[0]}), blk, twice));

  // too many blobs
  pool_supplement extra;
  EXPECT_FALSE(make_full_pool_supplement_from_block_entry(entry_for(blk, {txs[0], txs[1], transfer(3)}), blk, extra));

  // unparsable blob
  block_complete_entry garbage = entry_for(blk, {txs[0]});
  garbage.txs.push_back("not a transaction");
  pool_supplement malformed;
  EXPECT_FALSE(make_full_pool_supplement_from_block_entry(garbage, blk, malformed));
}

// A fluffy block may carry a subset; a sync entry must carry every transaction.
TEST(PoolSupplement, FullEntryNeedsEveryTransaction)
{
  const std::vector<transaction> txs{transfer(1), transfer(2)};
  const block blk = block_binding(txs);

  const std::unordered_set<crypto::hash> binding(blk.tx_hashes.begin(), blk.tx_hashes.end());
  pool_supplement partial;
  EXPECT_TRUE(make_pool_supplement_from_block_entry(entry_for(blk, {txs[1]}).txs, binding, partial));
  EXPECT_EQ(partial.size(), 1);

  pool_supplement full;
  EXPECT_FALSE(make_full_pool_supplement_from_block_entry(entry_for(blk, {txs[1]}), blk, full));
}

// A transfer without real RingCT proofs fails verification.
TEST(PoolSupplement, VerificationRejectsATransferWithoutProofs)
{
  const std::vector<transaction> txs{transfer(1)};
  const block blk = block_binding(txs);
  pool_supplement ps;
  ASSERT_TRUE(make_full_pool_supplement_from_block_entry(entry_for(blk, txs), blk, ps));

  tx_verification_context tvc{};
  EXPECT_FALSE(ver_non_input_consensus(ps, tvc, hf::hf21_bulletproof_plus, WEIGHT_LIMIT));
  EXPECT_TRUE(tvc.m_verifivation_failed);
}

// A duplicate key image fails the semantic rules.
TEST(PoolSupplement, VerificationRejectsATransferSpendingAKeyImageTwice)
{
  transaction tx = transfer(1);
  tx.vin.push_back(tx.vin.front());
  tx.rct_signatures.pseudoOuts.resize(2);
  tx.rct_signatures.p.MGs.resize(2);
  tx.rct_signatures.p.MGs[1].ss.assign(1, rct::keyV(2));
  tx_verification_context tvc{};
  EXPECT_FALSE(ver_non_input_consensus(tx, tvc, hf::hf21_bulletproof_plus, WEIGHT_LIMIT));
  EXPECT_TRUE(tvc.m_verifivation_failed);
}

// A transaction without inputs or RingCT content (a state change) passes the non-input rules.
TEST(PoolSupplement, VerificationPassesATransactionWithNothingToProve)
{
  transaction tx{};
  tx.version = txversion::v4_tx_types;
  tx.type = txtype::state_change;
  const block blk = block_binding({tx});
  pool_supplement ps;
  ASSERT_TRUE(make_full_pool_supplement_from_block_entry(entry_for(blk, {tx}), blk, ps));

  tx_verification_context tvc{};
  EXPECT_TRUE(ver_non_input_consensus(ps, tvc, hf::hf21_bulletproof_plus, WEIGHT_LIMIT));
  EXPECT_FALSE(tvc.m_verifivation_failed);
}
