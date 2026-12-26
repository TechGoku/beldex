// Copyright (c) 2026, The Beldex Project
#include "gtest/gtest.h"
#include "cryptonote_core/cryptonote_core.h"
#include "cryptonote_core/tx_pool.h"
#include "cryptonote_core/uptime_proof.h"
#include "common/lock.h"
#include "blockchain_db/lmdb/db_lmdb.h"
#include "cryptonote_basic/token_descriptor_operation_utils.h"
#include "cryptonote_core/token_history_utils.h"
#include "crypto/token_proofs.h"
#include "ringct/rctOps.h"
#include "ringct/rctSigs.h"
#include "beldex_economy.h"
#include "random_path.h"

namespace cryptonote {
struct tx_pool_test_access
{
  static void validated(tx_memory_pool& pool, const crypto::hash& id)
  {
    pool.m_input_cache[id] = {true, tx_verification_context{}, 0, crypto::null_hash};
  }
  static bool duplicate(const tx_memory_pool& pool, const transaction& tx)
  {
    return pool.have_duplicated_non_standard_tx(tx, feature::PRIVACY_TOKENS);
  }
  // Records `id` as flash-approved without building quorum signatures: the
  // flash list is only a txid -> flash data map.
  static void flash_approved(tx_memory_pool& pool, const crypto::hash& id)
  {
    auto lock = pool.flash_unique_lock();
    // Height must be large enough for a valid base flash quorum height
    // (> FLASH_QUORUM_LAG), or flash_tx's constructor asserts in debug builds.
    pool.m_flashes[id] = std::make_shared<flash_tx>(100, id);
  }
  static bool in_flash_list(const tx_memory_pool& pool, const crypto::hash& id)
  {
    auto lock = pool.flash_shared_lock();
    return pool.has_flash(id);
  }
  // The pass that drops flashes mined into immutable blocks; it is the only
  // place the flash list is pruned.
  static void prune_flash_list(const tx_memory_pool& pool)
  {
    pool.get_flash_hashes_and_mined_heights();
  }
  static void recompute_fees(tx_memory_pool& pool, hf version)
  {
    auto locks = tools::unique_locks(pool.m_transactions_lock, pool.m_blockchain);
    pool.recompute_fees(version);
  }
  // The fee per weight the pool orders `id` by, or -1 if it is not indexed.
  static double indexed_fee_per_weight(const tx_memory_pool& pool, const crypto::hash& id)
  {
    for (const auto& entry : pool.m_txs_by_fee_and_receive_time)
      if (entry.second == id)
        return std::get<1>(entry.first);
    return -1;
  }
};
}
namespace {
using namespace cryptonote;
const txtype pool_types[] = {txtype::register_privacy_token, txtype::mint_token,
    txtype::update_token, txtype::burn_token};
const token_descriptor_operation_type pool_ops[] = {
    token_descriptor_operation_type::register_token, token_descriptor_operation_type::mint_token,
    token_descriptor_operation_type::update_token, token_descriptor_operation_type::burn_token};

class TokenPool : public testing::Test
{
protected:
  fs::path path = random_tmp_file();
  tx_memory_pool pool{chain};
  master_nodes::master_node_list nodes{chain};
  Blockchain chain{pool, nodes};
  BlockchainLMDB* db = nullptr; // Owned by chain after init.
  std::vector<hard_fork> saved_forks;

  void SetUp() override
  {
    saved_forks = fakechain_hardforks;
    db = new BlockchainLMDB;
    db->open(path, FAKECHAIN);
    // Seed genesis directly: these tests exercise the pool, not block admission.
    block genesis{};
    generate_genesis_block(genesis, FAKECHAIN);
    {
      db_wtxn_guard guard(db);
      db->add_block({genesis, block_to_blob(genesis)}, 1, 1, 1, 1, {});
      guard.stop();
    }
    const test_options options{{{hf::hf1, 0, 0, 0}}, 0};
    ASSERT_TRUE(chain.init(db, nullptr, FAKECHAIN, true, &options));
    ASSERT_TRUE(pool.init(0));
  }
  void TearDown() override
  {
    chain.deinit();
    fakechain_hardforks = saved_forks;
    fs::remove_all(path);
  }
  static constexpr uint64_t FEE = 10000 * beldex::COIN;
  transaction tx(size_t kind, unsigned token, uint64_t nonce)
  {
    tx_extra_token_descriptor_operation registration{};
    registration.operation_type = token_descriptor_operation_type::register_token;
    registration.fields = token_field_descriptor;
    registration.descriptor.ticker = "TOKEN" + std::to_string(token);
    registration.descriptor.full_name = "Template test";
    registration.descriptor.owner = rct::rct2pk(rct::scalarmultBase(rct::d2h(7)));
    registration.descriptor.total_max_supply = 100;
    auto op = registration;
    op.operation_type = pool_ops[kind];
    if (kind)
    {
      op.fields |= token_field_token_id;
      op.token_id = get_or_calculate_token_id(registration);
    }
    transaction result{};
    result.version = txversion::v4_tx_types;
    result.type = pool_types[kind];
    result.unlock_time = nonce;
    txin_to_key input{};
    input.k_image = rct::rct2ki(rct::scalarmultBase(rct::d2h(nonce)));
    input.key_offsets = {1};
    result.vin.emplace_back(input);
    // The fee the template pays comes from the tx itself, not the pool metadata, so the tx
    // carries it: a minimal RingCT body (no range proofs needed without outputs), sized for one
    // input with a one-member ring. Spend validation is substituted, so its contents are unused.
    result.rct_signatures.type = rct::RCTType::Simple;
    result.rct_signatures.txnFee = FEE;
    result.rct_signatures.pseudoOuts.resize(1);
    result.rct_signatures.p.MGs.resize(1);
    result.rct_signatures.p.MGs[0].ss.assign(1, rct::keyV(2));
    if (!add_token_descriptor_operation_to_tx_extra(result.extra, op))
      throw std::runtime_error("Cannot encode pool fixture");
    return result;
  }
  // A registration that genuinely passes validate_tx_token_operations_against_db,
  // so an eviction of it is attributable to nothing but the collateral window:
  // zero initial supply (the declared amount commits to 0 and no mint fan-out
  // is required), a real composition proof, a real ownership signature by the
  // declared owner (secret scalar 7), and a collateral lock pointing at a
  // native output locked until `collateral_unlock`.
  transaction registration_with_collateral(unsigned token, uint64_t collateral_unlock, uint64_t nonce)
  {
    tx_extra_token_descriptor_operation op{};
    op.operation_type = token_descriptor_operation_type::register_token;
    op.fields = token_field_descriptor | token_field_amount_commitment;
    op.descriptor.ticker = "TOKEN" + std::to_string(token);
    op.descriptor.full_name = "Template test";
    op.descriptor.owner = rct::rct2pk(rct::scalarmultBase(rct::d2h(7)));
    op.descriptor.total_max_supply = 100;
    const rct::key commitment_mask = rct::d2h(11);
    const rct::key C = rct::scalarmultBase(commitment_mask); // C = 0*token_id + mask*G + 0*X
    op.amount_commitment = rct::rct2pk(C);

    transaction result{};
    result.version = txversion::v4_tx_types;
    result.type = txtype::register_privacy_token;
    txin_to_key input{};
    input.k_image = rct::rct2ki(rct::scalarmultBase(rct::d2h(nonce)));
    result.vin.emplace_back(input);
    tx_out zy_out{};
    zy_out.target = tx_out_zyphora{}; // backs the declared amount
    result.vout.push_back(zy_out);
    tx_out collateral_out{};
    collateral_out.target = txout_to_key{};
    result.vout.push_back(collateral_out);
    result.output_unlock_times = {0, collateral_unlock};

    tx_extra_collateral_lock lock{};
    lock.output_index = 1;
    if (!add_token_descriptor_operation_to_tx_extra(result.extra, op) ||
        !add_collateral_lock_to_tx_extra(result.extra, lock))
      throw std::runtime_error("Cannot encode pool fixture");

    // Both proofs sign the finished prefix (extra, outputs, unlock heights).
    crypto::hash prefix_hash;
    get_transaction_prefix_hash(result, prefix_hash);

    rct::token_operation_proof aop{};
    aop.flags = 1;
    if (!crypto::generate_linear_composition_proof(rct::hash2rct(prefix_hash), C,
            commitment_mask, rct::zero(), aop.composition_proof))
      throw std::runtime_error("Cannot prove pool fixture commitment");
    result.token_proofs.emplace_back(aop);

    rct::token_operation_ownership_proof own{};
    const rct::key own_msg =
        rct::get_hf22_token_ownership_message(rct::hash2rct(prefix_hash), result.token_proofs);
    if (!crypto::generate_schnorr_sig(own_msg, rct::pk2rct(op.descriptor.owner), rct::d2h(7), own.sig))
      throw std::runtime_error("Cannot sign pool fixture registration");
    result.token_proofs.emplace_back(own);
    return result;
  }
  // `verified` models whether the tx passed its input check when it entered
  // the pool; a tx delivered inside a block is stored even when it did not.
  crypto::hash insert(transaction tx, uint64_t received, bool verified = true, bool kept_by_block = true)
  {
    const auto id = get_transaction_hash(tx);
    txpool_tx_meta_t meta{};
    meta.fee = FEE;
    meta.weight = 1000;
    meta.receive_time = received;
    meta.relayed = true;
    // Default models transactions restored after a detach; admission dedup is bypassed.
    meta.kept_by_block = kept_by_block;
    if (verified)
    {
      meta.max_used_block_height = 0;
      meta.max_used_block_id = db->get_block_hash_from_height(0);
    }
    db_wtxn_guard guard(db);
    db->add_txpool_tx(id, tx_to_blob(tx), meta);
    guard.stop();
    if (!pool.init(0)) throw std::runtime_error("Cannot reload test pool");
    // Only spend validation is substituted; the real template builder handles
    // parsing, fees, weights, token conflicts and the final selection.
    tx_pool_test_access::validated(pool, id);
    return id;
  }
  // A standard tx paying `fee`, of which it declares `burn` burned, with a collateral lock field
  // after the burn: the burn reads as absent before the privacy-token fork (pre-fork releases
  // cannot parse that extra) and as present from it.
  transaction burning_tx(uint64_t nonce, uint64_t fee, uint64_t burn)
  {
    transaction result = tx(0, 1, nonce);
    result.type = txtype::standard;
    result.extra.clear();
    result.rct_signatures.txnFee = fee;
    if (!add_burned_amount_to_tx_extra(result.extra, burn) ||
        !add_collateral_lock_to_tx_extra(result.extra, tx_extra_collateral_lock{}))
      throw std::runtime_error("Cannot encode burning tx");
    return result;
  }
  // Stamps `id` as failed at the genesis block, as is_transaction_ready_to_go does.
  void stamp_failed(const crypto::hash& id)
  {
    txpool_tx_meta_t meta;
    if (!db->get_txpool_tx_meta(id, meta))
      throw std::runtime_error("tx not in the pool");
    meta.last_failed_height = 0;
    meta.last_failed_id = db->get_block_hash_from_height(0);
    db_wtxn_guard guard(db);
    db->update_txpool_tx(id, meta);
    guard.stop();
  }
  // A BNS tx for `name`: a buy, or an update of an existing record. Its signature is not
  // checked here; only spend validation is substituted and this fixture never reaches the
  // name database.
  transaction bns_tx(bool buy, unsigned name, uint64_t nonce)
  {
    transaction result = tx(0, 1, nonce);
    result.type = txtype::beldex_name_system;
    result.extra.clear();
    crypto::hash name_hash{};
    name_hash.data[0] = static_cast<char>(name);
    bns::generic_owner owner{};
    owner.type = bns::generic_owner_sig_type::monero;
    const auto entry = buy
        ? tx_extra_beldex_name_system::make_buy(owner, nullptr, bns::mapping_years::bns_1year,
              name_hash, "bchat", "", "", "", crypto::null_hash)
        : tx_extra_beldex_name_system::make_update(bns::generic_signature{}, name_hash,
              "bchat", "", "", "", nullptr, nullptr, crypto::null_hash);
    add_beldex_name_system_to_tx_extra(result.extra, entry);
    return result;
  }
  // The reward of a template built for `version`.
  uint64_t template_reward(hf version)
  {
    block result{};
    size_t weight;
    uint64_t fee, reward, governance;
    if (!pool.fill_block_template(result, 300000, beldex::COIN, weight, fee, reward, version, 100, governance))
      throw std::runtime_error("Cannot build test template");
    return reward;
  }
  uint64_t meta_fee(const crypto::hash& id)
  {
    txpool_tx_meta_t meta;
    if (!db->get_txpool_tx_meta(id, meta))
      throw std::runtime_error("tx not in the pool");
    return meta.fee;
  }
  block block_template()
  {
    block result{};
    size_t weight;
    uint64_t fee, reward, governance;
    if (!pool.fill_block_template(result, 300000, beldex::COIN, weight, fee,
            reward, feature::PRIVACY_TOKENS, 100, governance))
      throw std::runtime_error("Cannot build test template");
    return result;
  }
  void clear()
  {
    std::vector<crypto::hash> ids;
    pool.get_transaction_hashes(ids);
    db_wtxn_guard guard(db);
    for (const auto& id : ids) db->remove_txpool_tx(id);
    guard.stop();
    ASSERT_TRUE(pool.init(0));
  }
};

// M10 regression: a pooled token operation that the new block has invalidated
// must be evicted at that block, releasing the token's pending slot, instead
// of squatting it for MEMPOOL_TX_LIVETIME (3 days). kept_by_block txs are
// exempt: they may belong to an alt chain the node could still reorg onto.
// (The fixture's proof-less ops fail re-validation, standing in for ops that
// a mined block made permanently stale.)
TEST_F(TokenPool, StaleTokenOpsAreEvictedOnNewBlockReleasingTheSlot)
{
  const auto stale = insert(tx(1, 1, 1), 1, /*verified=*/true, /*kept_by_block=*/false);
  const auto alt   = insert(tx(1, 2, 2), 2, /*verified=*/true, /*kept_by_block=*/true);
  ASSERT_EQ(pool.get_transactions_count(), 2);
  // Both tokens' slots are held before the block arrives.
  EXPECT_TRUE(tx_pool_test_access::duplicate(pool, tx(2, 1, 3)));
  EXPECT_TRUE(tx_pool_test_access::duplicate(pool, tx(2, 2, 3)));

  block blk{};
  blk.major_version = feature::PRIVACY_TOKENS;
  blk.miner_tx.vin.emplace_back(txin_gen{101});
  ASSERT_TRUE(pool.on_blockchain_inc(blk));

  // The relayed stale op is gone and token 1's slot is free again...
  EXPECT_EQ(pool.get_transactions_count(), 1);
  EXPECT_FALSE(tx_pool_test_access::duplicate(pool, tx(2, 1, 3)));
  // ...while the kept_by_block op survives and token 2's slot stays held.
  EXPECT_TRUE(tx_pool_test_access::duplicate(pool, tx(2, 2, 3)));
}

// A flash-approved token operation that a new block invalidates is evicted
// from the pool like any other stale op. Its flash list entry has to go with
// it: the tx will never be mined, so the pass that prunes mined flashes never
// removes it, and a leftover entry makes the node refuse the tx as an
// already-known flash until it restarts.
TEST_F(TokenPool, EvictedStaleTokenOpLeavesTheFlashList)
{
  const auto stale = insert(tx(1, 1, 1), 1, /*verified=*/true, /*kept_by_block=*/false);
  tx_pool_test_access::flash_approved(pool, stale);
  ASSERT_TRUE(tx_pool_test_access::in_flash_list(pool, stale));

  block blk{};
  blk.major_version = feature::PRIVACY_TOKENS;
  blk.miner_tx.vin.emplace_back(txin_gen{101});
  ASSERT_TRUE(pool.on_blockchain_inc(blk));

  // The op is out of the pool...
  ASSERT_EQ(pool.get_transactions_count(), 0);
  // ...so it must be out of the flash list too, also after the regular prune.
  EXPECT_FALSE(tx_pool_test_access::in_flash_list(pool, stale));
  tx_pool_test_access::prune_flash_list(pool);
  EXPECT_FALSE(tx_pool_test_access::in_flash_list(pool, stale));
}

// Token operations must never become flashes: their validity depends on
// token registry state (supply caps, the owner key, the per-token pending
// and per-block slots) that the flash rollback machinery cannot restore, so
// a flash finality promise for one cannot be kept. add_new_flash is the pool
// half of that rule (the quorum half lives in quorumnet's handle_flash); it
// must refuse the tx up front, before any validation, and record nothing in
// the flash list or the pool.
TEST_F(TokenPool, TokenOpsAreRefusedAsFlashes)
{
  for (size_t kind = 0; kind < 4; ++kind)
  {
    auto op_tx = tx(kind, 1, kind + 1);
    const auto id = get_transaction_hash(op_tx);
    auto flash_ptr = std::make_shared<flash_tx>(100);
    flash_ptr->tx = op_tx;

    tx_verification_context tvc{};
    bool flash_exists = true;
    EXPECT_FALSE(pool.add_new_flash(flash_ptr, tvc, flash_exists)) << "tx type index " << kind;
    EXPECT_FALSE(flash_exists) << "tx type index " << kind;
    EXPECT_TRUE(tvc.m_verifivation_failed) << "tx type index " << kind;
    EXPECT_EQ(tvc.m_verbose_error, "token operations cannot be flash transactions");
    EXPECT_FALSE(tx_pool_test_access::in_flash_list(pool, id)) << "tx type index " << kind;
    EXPECT_EQ(pool.get_transactions_count(), 0u) << "tx type index " << kind;
  }
}

// The collateral unlock window slides up one block
// per block, so a pooled registration whose unlock height falls below the
// next block's minimum can never be mined again -- yet it still passes the
// registry re-validation, which knows nothing of chain height. It must be
// evicted at the block that lapses it, releasing its token's pending slot
// and key images, instead of squatting them for MEMPOOL_TX_LIVETIME.
// kept_by_block registrations stay exempt: on an alt chain the height, and
// with it the window, may differ.
TEST_F(TokenPool, LapsedCollateralWindowEvictsPooledRegistration)
{
  // on_blockchain_inc below delivers the block of height 101, so the next
  // block is validated at chain height 102.
  const uint64_t min_unlock = tokens::registration_collateral_min_unlock_height(102);
  const auto lapsed = registration_with_collateral(1, min_unlock - 1, 1);
  const auto fresh  = registration_with_collateral(2, min_unlock, 2);
  const auto alt    = registration_with_collateral(3, min_unlock - 1, 3);

  // All three pass the registry re-validation, so any eviction below is
  // attributable to the collateral window alone.
  for (const transaction* t : {&lapsed, &fresh, &alt})
  {
    std::string why;
    ASSERT_TRUE(validate_tx_token_operations_against_db(*db, *t, why, feature::PRIVACY_TOKENS)) << why;
  }

  const auto lapsed_id = insert(lapsed, 1, /*verified=*/true, /*kept_by_block=*/false);
  const auto fresh_id  = insert(fresh, 2, /*verified=*/true, /*kept_by_block=*/false);
  const auto alt_id    = insert(alt, 3, /*verified=*/true, /*kept_by_block=*/true);
  ASSERT_EQ(pool.get_transactions_count(), 3);

  block blk{};
  blk.major_version = feature::PRIVACY_TOKENS;
  blk.miner_tx.vin.emplace_back(txin_gen{101});
  ASSERT_TRUE(pool.on_blockchain_inc(blk));

  std::vector<crypto::hash> ids;
  pool.get_transaction_hashes(ids);
  // The lapsed registration is gone and its token's pending slot is free...
  EXPECT_EQ(std::count(ids.begin(), ids.end(), lapsed_id), 0);
  EXPECT_FALSE(tx_pool_test_access::duplicate(pool, tx(1, 1, 9)));
  // ...the one still minable in the next block survives, slot held...
  EXPECT_EQ(std::count(ids.begin(), ids.end(), fresh_id), 1);
  EXPECT_TRUE(tx_pool_test_access::duplicate(pool, tx(1, 2, 9)));
  // ...and the kept_by_block one is exempt despite its lapsed window.
  EXPECT_EQ(std::count(ids.begin(), ids.end(), alt_id), 1);
  EXPECT_EQ(ids.size(), 2u);
}

TEST_F(TokenPool, SameTokenPairsConflictExceptBurnsIncludingReorgRestores)
{
  for (size_t first = 0; first < 4; ++first)
    for (size_t second = 0; second < 4; ++second)
    {
      SCOPED_TRACE("first=" + std::to_string(first) + " second=" + std::to_string(second));
      auto a = insert(tx(first, 1, 1), 1);
      auto b = insert(tx(second, 1, 2), 2);
      auto other = insert(tx(second, 2, 3), 3);
      // M9: a burn never occupies the token's per-block slot -- it only moves
      // current_supply, which no other operation reads from its own descriptor
      // -- so any pair involving a burn coexists in one template. Otherwise a
      // dust-holder's burns could outbid the owner's mint/update every block.
      const bool has_burn = first == 3 || second == 3;
      for (size_t attempt = 0; attempt < 2; ++attempt)
      {
        auto result = block_template();
        if (has_burn)
        {
          ASSERT_EQ(result.tx_hashes.size(), 3);
          EXPECT_EQ(std::count(result.tx_hashes.begin(), result.tx_hashes.end(), a), 1);
          EXPECT_EQ(std::count(result.tx_hashes.begin(), result.tx_hashes.end(), b), 1);
          EXPECT_EQ(std::count(result.tx_hashes.begin(), result.tx_hashes.end(), other), 1);
        }
        else
        {
          ASSERT_EQ(result.tx_hashes.size(), 2);
          EXPECT_EQ(std::count(result.tx_hashes.begin(), result.tx_hashes.end(), other), 1);
          EXPECT_EQ(std::count(result.tx_hashes.begin(), result.tx_hashes.end(), a) +
                    std::count(result.tx_hashes.begin(), result.tx_hashes.end(), b), 1);
        }
      }
      // Template selection skips any loser; it must not mutate pool contents.
      EXPECT_EQ(pool.get_transactions_count(), 3);
      clear();
    }
}

// A token op stamped as failed at template time can become valid once a later
// block changes the registry, so a new block must clear the stamp; otherwise
// the op is never mined and holds its token's pending slot until it expires.
TEST_F(TokenPool, NewBlockClearsTheFailureStampOfAPooledTokenOp)
{
  const auto mint = insert(tx(1, 1, 1), 1, /*verified=*/true, /*kept_by_block=*/true);
  ASSERT_EQ(block_template().tx_hashes, std::vector<crypto::hash>{mint});

  stamp_failed(mint);
  EXPECT_TRUE(block_template().tx_hashes.empty());
  EXPECT_TRUE(tx_pool_test_access::duplicate(pool, tx(1, 1, 2)));

  block blk{};
  blk.major_version = feature::PRIVACY_TOKENS;
  blk.miner_tx.vin.emplace_back(txin_gen{101});
  ASSERT_TRUE(pool.on_blockchain_inc(blk));
  // The block cleared the substituted spend validation; restore it.
  tx_pool_test_access::validated(pool, mint);

  EXPECT_EQ(block_template().tx_hashes, std::vector<crypto::hash>{mint});
  txpool_tx_meta_t meta;
  ASSERT_TRUE(db->get_txpool_tx_meta(mint, meta));
  EXPECT_EQ(meta.last_failed_height, 0);
  EXPECT_EQ(meta.last_failed_id, crypto::null_hash);
  EXPECT_TRUE(meta.kept_by_block);
}

// Two BNS txs for one name cannot both be valid in one block: the second buy
// finds the name taken, and the second update finds its prev_txid replaced.
// The template must hold at most one per name whatever the BNS type; two
// updates of one name slipped past the buy-only rule and the block they were
// put into failed to validate.
TEST_F(TokenPool, OneBnsTxPerNameInATemplateWhateverItsType)
{
  for (bool first_buy : {false, true})
    for (bool second_buy : {false, true})
    {
      SCOPED_TRACE("first_buy=" + std::to_string(first_buy) + " second_buy=" + std::to_string(second_buy));
      const auto a = insert(bns_tx(first_buy, 1, 1), 1);
      const auto b = insert(bns_tx(second_buy, 1, 2), 2);
      const auto other = insert(bns_tx(second_buy, 2, 3), 3);
      const auto result = block_template();
      ASSERT_EQ(result.tx_hashes.size(), 2);
      EXPECT_EQ(std::count(result.tx_hashes.begin(), result.tx_hashes.end(), other), 1);
      EXPECT_EQ(std::count(result.tx_hashes.begin(), result.tx_hashes.end(), a) +
                std::count(result.tx_hashes.begin(), result.tx_hashes.end(), b), 1);
      // The loser stays in the pool for a later block.
      EXPECT_EQ(pool.get_transactions_count(), 3);
      clear();
    }
}

TEST_F(TokenPool, MintAdmissionDedupUsesTokenId)
{
  insert(tx(1, 1, 1), 1);
  EXPECT_TRUE(tx_pool_test_access::duplicate(pool, tx(1, 1, 2)));
  EXPECT_FALSE(tx_pool_test_access::duplicate(pool, tx(1, 2, 3)));
  clear();
  EXPECT_FALSE(tx_pool_test_access::duplicate(pool, tx(1, 1, 2)));
}
// A tx that was stored without passing its input check (which is where the
// ownership proof is verified) must not hold the per-token pending slot, or
// anyone could keep the owner's own operation out of the pool.
TEST_F(TokenPool, UnverifiedOperationDoesNotHoldThePendingSlot)
{
  for (size_t kind = 0; kind < 3; ++kind) // register, mint, update
  {
    SCOPED_TRACE(kind);
    insert(tx(kind, 1, 1), 1, false /*verified*/);
    EXPECT_FALSE(tx_pool_test_access::duplicate(pool, tx(kind, 1, 2)));
    clear();
    insert(tx(kind, 1, 1), 1, true /*verified*/);
    EXPECT_TRUE(tx_pool_test_access::duplicate(pool, tx(kind, 1, 2)));
    clear();
  }
}
} // namespace

// Path A of the tx_extra parse-rule report: the fee the pool caches for a tx
// when it arrives was read under the rules of the block expected then. The
// block template must pay what the block it builds will be validated with,
// computed from the tx under that block's version, not the cached value.
TEST_F(TokenPool, TemplatePaysTheFeeUnderItsOwnVersion)
{
  constexpr uint64_t F = 30 * beldex::COIN, BURN = 2 * beldex::COIN;
  const auto id = insert(burning_tx(1, F + BURN, BURN), 1, /*verified=*/true, /*kept_by_block=*/false);
  // The fixture chain is at hf1: no burn is subtracted under its rules.
  ASSERT_EQ(meta_fee(id), F + BURN);

  EXPECT_EQ(template_reward(hf::hf21_bulletproof_plus), F + BURN);
  EXPECT_EQ(template_reward(feature::PRIVACY_TOKENS), F);
}

// The cached fees follow the next block's version, also for a tx that arrived
// under another one, and the fee order is rebuilt with them.
TEST_F(TokenPool, CachedFeesAreRecomputedWhenTheVersionChanges)
{
  constexpr uint64_t F = 30 * beldex::COIN, BURN = 2 * beldex::COIN;
  const auto id = insert(burning_tx(1, F + BURN, BURN), 1, /*verified=*/true, /*kept_by_block=*/false);
  ASSERT_EQ(meta_fee(id), F + BURN);
  txpool_tx_meta_t meta;
  ASSERT_TRUE(db->get_txpool_tx_meta(id, meta));

  tx_pool_test_access::recompute_fees(pool, feature::PRIVACY_TOKENS);
  EXPECT_EQ(meta_fee(id), F);
  EXPECT_DOUBLE_EQ(tx_pool_test_access::indexed_fee_per_weight(pool, id), F / (double)meta.weight);

  tx_pool_test_access::recompute_fees(pool, hf::hf21_bulletproof_plus);
  EXPECT_EQ(meta_fee(id), F + BURN);
  EXPECT_DOUBLE_EQ(tx_pool_test_access::indexed_fee_per_weight(pool, id), (F + BURN) / (double)meta.weight);
}
