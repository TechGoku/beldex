// Copyright (c) 2026, The Beldex Project
#include "gtest/gtest.h"
#include "cryptonote_basic/account.h"
#include "cryptonote_core/cryptonote_core.h"
#include "cryptonote_core/cryptonote_tx_utils.h"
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

// The fee the pool caches for a tx when it arrives was read under the rules
// of the block expected then. The block template must pay what the block it
// builds will be validated with, computed from the tx under that block's
// version, not the cached value.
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

// The ringct message covers the Bulletproof+ proof from the privacy-token fork. Native txs signed
// over the earlier message stay minable for LEGACY_RCT_MESSAGE_GRACE_BLOCKS blocks. These tests
// spend real outputs of the fixture chain, so nothing in the input check is substituted.
class LegacyRctWindow : public TokenPool
{
protected:
  static constexpr uint64_t FORK = 60;
  static constexpr uint64_t WINDOW_END = FORK + LEGACY_RCT_MESSAGE_GRACE_BLOCKS;
  static constexpr uint64_t BEFORE = FORK - 1; // The next block is the last one before the fork.
  static constexpr hf OLD = hf::hf21_bulletproof_plus, NEW = feature::PRIVACY_TOKENS;
  static constexpr size_t RING = TX_OUTPUT_DECOYS + 1;
  static constexpr uint64_t AMOUNT = 1000 * beldex::COIN;
  account_base alice, bob;
  struct coin { uint64_t index; crypto::public_key tx_pub, key; };
  std::vector<coin> coins; // Alice's coinbase outputs, in chain order.

  void SetUp() override
  {
    TokenPool::SetUp();
    if (HasFatalFailure()) return;
    alice.generate();
    bob.generate();
    fakechain_hardforks = {{hf::hf1, 0, 0, 0}, {OLD, 0, 1, 0}, {NEW, 0, FORK, 0}};
    ASSERT_TRUE(pool.init(0));
    grow_to(BEFORE);
  }
  // Adds blocks, each paying Alice, until the next block is `height`.
  void grow_to(uint64_t height)
  {
    while (db->height() < height)
    {
      append_block({});
      if (HasFatalFailure()) return;
    }
  }
  // Adds the next block, paying Alice and holding `txs`, which are taken out of the pool first as
  // block admission does. Without `tell_pool` the pool is not told, as on a node that stopped right
  // after storing the block.
  void append_block(const std::vector<transaction>& txs, bool tell_pool = true)
  {
    const uint64_t h = db->height();
    const keypair tx_key{hw::get_device("default")};
    crypto::key_derivation derivation;
    coin c{db->get_num_outputs(0), tx_key.pub, {}};
    ASSERT_TRUE(crypto::generate_key_derivation(alice.get_keys().m_account_address.m_view_public_key, tx_key.sec, derivation));
    ASSERT_TRUE(crypto::derive_public_key(derivation, 0, alice.get_keys().m_account_address.m_spend_public_key, c.key));
    block blk{};
    blk.major_version = get_network_version(FAKECHAIN, h);
    blk.timestamp = h;
    blk.prev_id = db->top_block_hash();
    blk.miner_tx.version = txversion::v4_tx_types;
    blk.miner_tx.vin.emplace_back(txin_gen{h});
    blk.miner_tx.vout.push_back(tx_out{AMOUNT, txout_to_key{c.key}});
    blk.miner_tx.output_unlock_times = {0};
    add_tx_extra<tx_extra_pub_key>(blk.miner_tx, tx_key.pub);
    std::vector<std::pair<transaction, blobdata>> block_txs;
    for (const auto& in : txs)
    {
      const auto id = get_transaction_hash(in);
      if (pool.have_tx(id))
      {
        transaction taken;
        blobdata blob;
        size_t weight;
        uint64_t fee;
        bool relayed, do_not_relay, double_spend_seen;
        ASSERT_TRUE(pool.take_tx(id, taken, blob, weight, fee, relayed, do_not_relay, double_spend_seen));
      }
      blk.tx_hashes.push_back(id);
      block_txs.emplace_back(reload(in), tx_to_blob(in));
    }
    {
      db_wtxn_guard guard(db);
      db->add_block({blk, block_to_blob(blk)}, 1, 1, h + 1, h + 1, block_txs);
      guard.stop();
    }
    coins.push_back(c);
    ASSERT_EQ(db->height(), h + 1);
    if (tell_pool)
      ASSERT_TRUE(pool.on_blockchain_inc(blk));
  }
  // Alice spends coins[real] to Bob, signed the way a wallet does at `version`.
  // `paid` is the whole fee and `burn` the part of it that is burned; `extra` is passed to the
  // tx builder.
  transaction spend(size_t real, hf version, uint64_t paid = 20 * beldex::COIN, uint64_t burn = 15 * beldex::COIN,
      const std::vector<uint8_t>& extra = {})
  {
    constexpr uint64_t SEND = 10 * beldex::COIN;
    const auto& bob_addr = bob.get_keys().m_account_address;
    const auto& alice_addr = alice.get_keys().m_account_address;
    tx_source_entry src{};
    for (size_t i = 0; i < RING; ++i)
      src.outputs.emplace_back(coins[i].index, rct::ctkey{rct::pk2rct(coins[i].key), rct::zeroCommit(AMOUNT)});
    src.real_output = real;
    src.real_out_tx_key = coins[real].tx_pub;
    src.real_output_in_tx_index = 0;
    src.amount = AMOUNT;
    src.rct = true;
    src.mask = rct::identity();
    const tx_destination_entry change{AMOUNT - SEND - paid, alice_addr, false};
    std::vector<tx_destination_entry> destinations{{SEND, bob_addr, false}, change};
    std::vector<tx_source_entry> sources{src};
    beldex_construct_tx_params params;
    params.hf_version = version;
    params.tx_type = txtype::standard;
    params.burn_fixed = burn;
    transaction built;
    crypto::secret_key tx_key;
    std::vector<crypto::secret_key> additional_tx_keys;
    if (!construct_tx_and_get_tx_key(alice.get_keys(), {{alice_addr.m_spend_public_key, {0, 0}}}, sources, destinations,
            change, extra, built, 0, tx_key, additional_tx_keys, {rct::RangeProofType::PaddedBulletproof, 4}, nullptr, params))
      throw std::runtime_error("Cannot build a transfer");
    return reload(built);
  }
  // An extra holding a collateral lock field. Next to the burn of spend(), it makes the burn
  // unreadable under the rules from before the fork and readable from it.
  static std::vector<uint8_t> collateral_lock_extra()
  {
    std::vector<uint8_t> extra;
    if (!add_collateral_lock_to_tx_extra(extra, tx_extra_collateral_lock{}))
      throw std::runtime_error("Cannot encode a collateral lock");
    return extra;
  }
  // The miner fee a block of `version` pays for `in`: what block validation computes for it.
  static uint64_t fee_under(const transaction& in, hf version)
  {
    uint64_t fee = 0;
    if (!get_tx_miner_fee(in, fee, version))
      throw std::runtime_error("Cannot compute a miner fee");
    return fee;
  }
  // A template for the next block, built for its own version.
  struct built_template { std::vector<crypto::hash> txs; uint64_t raw_fee, reward; };
  built_template template_for_next_block()
  {
    block result{};
    size_t weight;
    uint64_t raw_fee, reward, governance;
    const uint64_t height = db->height();
    if (!pool.fill_block_template(result, 300000, beldex::COIN, weight, raw_fee, reward,
            get_network_version(FAKECHAIN, height), height, governance))
      throw std::runtime_error("Cannot build test template");
    return {result.tx_hashes, raw_fee, reward};
  }
  // The smallest miner fee the rate from before the fork asks of a transfer like spend()'s. Only
  // meaningful while the chain is still before the fork.
  uint64_t pre_fork_fee()
  {
    const auto rate = chain.get_dynamic_base_fee_estimate(0);
    const auto weight = get_transaction_weight(spend(0, OLD));
    const auto mask = Blockchain::get_fee_quantization_mask();
    return (weight * rate.first + 2 * rate.second + mask - 1) / mask * mask;
  }
  bool refused_for_fee(const transaction& in, tx_pool_options opts = tx_pool_options::from_peer())
  {
    transaction copy = reload(in);
    tx_verification_context tvc{};
    return !pool.add_tx(copy, tvc, opts, chain.get_network_version()) && tvc.m_fee_too_low;
  }
  // As a node receives it.
  static transaction reload(const transaction& in)
  {
    transaction out;
    if (!parse_and_validate_tx_from_blob(tx_to_blob(in), out))
      throw std::runtime_error("Cannot parse a transfer");
    return out;
  }
  // The input check a block at the current height runs.
  bool minable(const transaction& in, tx_verification_context& tvc)
  {
    transaction copy = reload(in);
    uint64_t height;
    crypto::hash id;
    return chain.check_tx_inputs(copy, height, id, tvc);
  }
  bool minable(const transaction& in)
  {
    tx_verification_context tvc{};
    return minable(in, tvc);
  }
  bool relay(const transaction& in, tx_pool_options opts = tx_pool_options::from_peer())
  {
    transaction copy = reload(in);
    tx_verification_context tvc{};
    return pool.add_tx(copy, tvc, opts, chain.get_network_version());
  }
  // The admission a flash quorum member runs before it signs.
  bool quorum_accepts(const transaction& in, tx_verification_context& tvc)
  {
    auto flash = std::make_shared<flash_tx>(chain.get_current_blockchain_height());
    flash->tx = reload(in);
    bool exists = false;
    return pool.add_new_flash(flash, tvc, exists);
  }
  bool in_template(const transaction& in)
  {
    const block blk = block_template();
    const auto id = get_transaction_hash(in);
    return std::find(blk.tx_hashes.begin(), blk.tx_hashes.end(), id) != blk.tx_hashes.end();
  }
};

TEST_F(LegacyRctWindow, OldSignaturesAreAcceptedForExactlyTheWindow)
{
  const auto old_tx = spend(0, OLD), new_tx = spend(1, NEW);
  EXPECT_TRUE(minable(old_tx));
  EXPECT_FALSE(minable(new_tx));
  for (uint64_t height = FORK; height < WINDOW_END; ++height)
  {
    grow_to(height);
    tx_verification_context old_tvc{}, new_tvc{};
    EXPECT_TRUE(minable(old_tx, old_tvc)) << height;
    EXPECT_TRUE(old_tvc.m_legacy_rct_message) << height;
    EXPECT_TRUE(minable(new_tx, new_tvc)) << height;
    EXPECT_FALSE(new_tvc.m_legacy_rct_message) << height;
  }
  grow_to(WINDOW_END);
  tx_verification_context tvc{};
  EXPECT_FALSE(minable(old_tx, tvc));
  EXPECT_TRUE(tvc.m_invalid_rct_signature);
  EXPECT_TRUE(minable(new_tx));
}

// Neither a broken signature nor privacy-token content gets the old-format fallback.
TEST_F(LegacyRctWindow, TheFallbackIsOnlyForValidNativeTransactions)
{
  grow_to(FORK);
  const auto old_tx = spend(0, OLD);
  ASSERT_TRUE(minable(old_tx));

  auto broken = old_tx;
  broken.invalidate_hashes();
  broken.rct_signatures.p.CLSAGs[0].s[0] = rct::skGen();
  tx_verification_context broken_tvc{};
  EXPECT_FALSE(minable(broken, broken_tvc));
  EXPECT_TRUE(broken_tvc.m_invalid_rct_signature);

  auto token = old_tx;
  token.invalidate_hashes();
  token.token_proofs.emplace_back(rct::token_operation_ownership_proof{});
  ASSERT_TRUE(tx_has_privacy_token_content(token));
  tx_verification_context token_tvc{};
  uint64_t height;
  crypto::hash id;
  // Checked as it is: a standard tx without token outputs does not serialize this section.
  EXPECT_FALSE(chain.check_tx_inputs(token, height, id, token_tvc));
  EXPECT_TRUE(token_tvc.m_invalid_rct_signature) << token_tvc.m_verbose_error;
}

// A quorum member must not promise finality for a tx that stops being minable when the window ends.
TEST_F(LegacyRctWindow, QuorumRefusesOldSignaturesFromTheFork)
{
  {
    tx_verification_context tvc{};
    EXPECT_TRUE(quorum_accepts(spend(0, OLD), tvc)) << print_tx_verification_context(tvc);
  }
  for (const uint64_t height : {FORK, WINDOW_END - 1})
  {
    grow_to(height);
    const auto old_tx = spend(1, OLD);
    tx_verification_context tvc{};
    EXPECT_FALSE(quorum_accepts(old_tx, tvc)) << height;
    EXPECT_EQ(tvc.m_verbose_error, "flash transactions must be signed in the current ringct format") << height;
    EXPECT_FALSE(pool.have_tx(get_transaction_hash(old_tx))) << height;
  }
  tx_verification_context tvc{};
  EXPECT_TRUE(quorum_accepts(spend(1, NEW), tvc)) << print_tx_verification_context(tvc);
}

// The refusal is about new promises only: a flash the quorum approved is still taken, and an
// ordinary relayed tx is still accepted while a block may carry it.
TEST_F(LegacyRctWindow, ApprovedFlashesAndOrdinaryTxsAreStillTaken)
{
  grow_to(FORK);
  const auto flash = spend(0, OLD), ordinary = spend(1, OLD);
  EXPECT_TRUE(relay(flash, tx_pool_options::new_flash(/*approved=*/true, NEW)));
  EXPECT_TRUE(relay(ordinary));
  EXPECT_TRUE(in_template(flash));
  EXPECT_TRUE(in_template(ordinary));
}

// A flash approved in the last block before the fork can be mined in every block of the window.
TEST_F(LegacyRctWindow, FlashApprovedBeforeTheForkStaysMinable)
{
  const auto flash = spend(0, OLD);
  tx_verification_context tvc{};
  ASSERT_TRUE(quorum_accepts(flash, tvc)) << print_tx_verification_context(tvc);
  for (uint64_t height = FORK; height < WINDOW_END; ++height)
  {
    grow_to(height);
    EXPECT_TRUE(in_template(flash)) << height;
  }
}

// A tx signed before the fork pays the pre-fork fee, so that rate is taken for it during the window.
TEST_F(LegacyRctWindow, PreForkFeeIsAcceptedForOldSignaturesInTheWindow)
{
  const uint64_t fee = pre_fork_fee();
  const auto first = spend(0, OLD, fee, 0), last = spend(1, OLD, fee, 0);
  // A flash burns twice the miner fee on top of it.
  const auto flash = spend(2, OLD, 3 * fee, 2 * fee);

  grow_to(FORK);
  EXPECT_TRUE(relay(first));
  EXPECT_TRUE(relay(flash, tx_pool_options::new_flash(/*approved=*/true, NEW)));
  EXPECT_TRUE(in_template(first));
  EXPECT_TRUE(in_template(flash));
  grow_to(WINDOW_END - 1);
  EXPECT_TRUE(relay(last));
}

// Nothing else gets the pre-fork rate.
TEST_F(LegacyRctWindow, PreForkFeeIsRefusedOtherwise)
{
  const uint64_t fee = pre_fork_fee();
  const auto current = spend(0, NEW, fee, 0), late = spend(1, OLD, fee, 0), too_low = spend(2, OLD, fee / 2, 0);

  grow_to(FORK);
  EXPECT_TRUE(refused_for_fee(current));
  EXPECT_TRUE(refused_for_fee(too_low));
  EXPECT_FALSE(pool.have_tx(get_transaction_hash(current)));
  grow_to(WINDOW_END);
  EXPECT_TRUE(refused_for_fee(late));
}

// When the window closes, the txs it strands leave the pool and the flash list, so the sender can
// submit a re-signed one. Txs kept by block stay: they may belong to an alt chain.
TEST_F(LegacyRctWindow, StrandedTxsLeaveThePoolWhenTheWindowCloses)
{
  grow_to(FORK);
  const auto stranded = spend(0, OLD), current = spend(1, NEW), from_block = spend(2, OLD);
  const auto stranded_id = get_transaction_hash(stranded);
  ASSERT_TRUE(relay(stranded));
  ASSERT_TRUE(relay(current));
  ASSERT_TRUE(relay(from_block, tx_pool_options::from_block()));
  tx_pool_test_access::flash_approved(pool, stranded_id);

  grow_to(WINDOW_END - 1);
  EXPECT_EQ(pool.get_transactions_count(), 3u);
  const auto resigned = spend(0, NEW);
  EXPECT_FALSE(relay(resigned)); // Its key image is still held.

  grow_to(WINDOW_END);
  EXPECT_FALSE(pool.have_tx(stranded_id));
  EXPECT_FALSE(tx_pool_test_access::in_flash_list(pool, stranded_id));
  EXPECT_TRUE(pool.have_tx(get_transaction_hash(current)));
  EXPECT_TRUE(pool.have_tx(get_transaction_hash(from_block)));
  EXPECT_TRUE(relay(resigned));
}

// A node that stopped before it could clean up does so when it starts.
TEST_F(LegacyRctWindow, StrandedTxsAreRemovedAtStartup)
{
  grow_to(WINDOW_END);
  const auto stranded = insert(spend(0, OLD), 1, /*verified=*/true, /*kept_by_block=*/false);
  const auto current = insert(spend(1, NEW), 1, /*verified=*/true, /*kept_by_block=*/false);
  EXPECT_FALSE(pool.have_tx(stranded));
  EXPECT_TRUE(pool.have_tx(current));
}

// A collateral lock field next to the burn makes the burn unreadable under the rules from before the
// privacy-token fork, so the miner fee of such a tx is the whole fee before the fork and the fee less
// the burn from it. A tx stored before the fork kept the pre-fork number, and the first block of the
// fork was built and checked with it: nodes that had stored the tx accepted a coinbase that also paid
// out the burn, and every other node, and every later sync, rejected it. A block pays each tx's fee
// computed under the block's own version.
//
// Here the tx is signed under the fork's rules and kept from a block (as a reorg returns txs to the
// pool, and as older releases stored the txs of a block message) in the last block before the fork:
// it is stored although its inputs fail.
TEST_F(LegacyRctWindow, TxKeptFromABlockBeforeTheForkIsPaidUnderTheForkRules)
{
  constexpr uint64_t PAID = 20 * beldex::COIN, BURN = 15 * beldex::COIN;
  const auto tx = spend(0, NEW, PAID, BURN, collateral_lock_extra());
  const auto id = get_transaction_hash(tx);
  ASSERT_EQ(fee_under(tx, OLD), PAID);
  ASSERT_EQ(fee_under(tx, NEW), PAID - BURN);
  ASSERT_FALSE(minable(tx));

  ASSERT_TRUE(relay(tx, tx_pool_options::from_block()));
  EXPECT_EQ(meta_fee(id), PAID);

  grow_to(FORK);
  ASSERT_TRUE(minable(tx));
  EXPECT_EQ(meta_fee(id), PAID - BURN);
  const auto first = template_for_next_block();
  EXPECT_EQ(first.txs, std::vector<crypto::hash>{id});
  EXPECT_EQ(first.raw_fee, PAID - BURN);
  EXPECT_EQ(first.reward, PAID - BURN) << "the coinbase must not pay out the burn";
}

// Since the grace window, a tx signed before the fork and relayed the ordinary way also crosses it:
// stored with the pre-fork fee, mined in the first block of the fork.
TEST_F(LegacyRctWindow, TxRelayedBeforeTheForkIsPaidUnderTheForkRulesInTheWindow)
{
  constexpr uint64_t PAID = 20 * beldex::COIN, BURN = 15 * beldex::COIN;
  const auto tx = spend(0, OLD, PAID, BURN, collateral_lock_extra());
  const auto id = get_transaction_hash(tx);
  ASSERT_TRUE(relay(tx));
  EXPECT_EQ(meta_fee(id), PAID);

  grow_to(FORK);
  EXPECT_EQ(meta_fee(id), PAID - BURN);
  const auto first = template_for_next_block();
  EXPECT_EQ(first.txs, std::vector<crypto::hash>{id});
  EXPECT_EQ(first.raw_fee, PAID - BURN);
  EXPECT_EQ(first.reward, PAID - BURN) << "the coinbase must not pay out the burn";
}

// A node that stopped after storing the last block before the fork, before its pool was told,
// computes the fees again when it starts.
TEST_F(LegacyRctWindow, PoolRestartedAcrossTheForkUsesTheForkRules)
{
  constexpr uint64_t PAID = 20 * beldex::COIN, BURN = 15 * beldex::COIN;
  const auto tx = spend(0, NEW, PAID, BURN, collateral_lock_extra());
  const auto id = get_transaction_hash(tx);
  ASSERT_TRUE(relay(tx, tx_pool_options::from_block()));
  ASSERT_EQ(meta_fee(id), PAID);

  append_block({}, /*tell_pool=*/false);
  ASSERT_EQ(db->height(), FORK);
  ASSERT_TRUE(pool.init(0));
  EXPECT_EQ(meta_fee(id), PAID - BURN);
  const auto first = template_for_next_block();
  EXPECT_EQ(first.txs, std::vector<crypto::hash>{id});
  EXPECT_EQ(first.reward, PAID - BURN);
}

// A reorg back across the fork returns the first fork block's txs to the pool under the rules of the
// block they are now expected in, and the fees follow each further step back.
TEST_F(LegacyRctWindow, ReorgAcrossTheForkFollowsTheRules)
{
  constexpr uint64_t PAID = 20 * beldex::COIN, BURN = 15 * beldex::COIN;
  const auto tx = spend(0, NEW, PAID, BURN, collateral_lock_extra());
  const auto id = get_transaction_hash(tx);
  ASSERT_TRUE(relay(tx, tx_pool_options::from_block()));
  grow_to(FORK);
  append_block({tx});
  ASSERT_EQ(db->height(), FORK + 1);
  ASSERT_FALSE(pool.have_tx(id));

  // Pop the first fork block: its tx is expected in a fork block again.
  chain.pop_blocks(1);
  ASSERT_EQ(db->height(), FORK);
  ASSERT_TRUE(pool.have_tx(id));
  EXPECT_EQ(meta_fee(id), PAID - BURN);
  const auto again = template_for_next_block();
  EXPECT_EQ(again.txs, std::vector<crypto::hash>{id});
  EXPECT_EQ(again.reward, PAID - BURN);

  // Pop the last block before the fork: the next block reads the burn as absent, as a node that
  // first sees the tx in it does.
  chain.pop_blocks(1);
  ASSERT_EQ(db->height(), BEFORE);
  EXPECT_EQ(meta_fee(id), PAID);
  EXPECT_EQ(fee_under(tx, get_network_version(FAKECHAIN, BEFORE)), PAID);
}

// Control: without the collateral lock field the burn reads the same under both versions, and
// nothing changes at the fork.
TEST_F(LegacyRctWindow, BurnWithoutTheLockFieldIsPaidTheSameOnBothSides)
{
  constexpr uint64_t PAID = 20 * beldex::COIN, BURN = 15 * beldex::COIN;
  const auto tx = spend(0, OLD, PAID, BURN);
  const auto id = get_transaction_hash(tx);
  ASSERT_EQ(fee_under(tx, OLD), PAID - BURN);
  ASSERT_EQ(fee_under(tx, NEW), PAID - BURN);
  ASSERT_TRUE(relay(tx));
  EXPECT_EQ(meta_fee(id), PAID - BURN);
  EXPECT_EQ(template_for_next_block().reward, PAID - BURN);

  grow_to(FORK);
  EXPECT_EQ(meta_fee(id), PAID - BURN);
  const auto first = template_for_next_block();
  EXPECT_EQ(first.txs, std::vector<crypto::hash>{id});
  EXPECT_EQ(first.reward, PAID - BURN);
}

// The pool lookup reported a tx it does not hold as found, with an empty blob. A POS
// validator then built the signed block with that empty blob, the fluffy-block handler never asked
// for the missing tx, and a peer asking for txs got empty blobs back.
TEST_F(TokenPool, PoolLookupReportsAnUnknownTxAsMissing)
{
  const auto id = insert(tx(0, 1, 1), 1);
  const blobdata pooled_blob = tx_to_blob(tx(0, 1, 1));
  const auto unknown = crypto::rand<crypto::hash>();

  blobdata blob = "untouched";
  EXPECT_FALSE(pool.get_transaction(unknown, blob));
  EXPECT_EQ(blob, "untouched");
  ASSERT_TRUE(pool.get_transaction(id, blob));
  EXPECT_EQ(blob, pooled_blob);

  std::vector<blobdata> found;
  EXPECT_EQ(pool.find_transactions({id, unknown}, found), 1);
  EXPECT_EQ(found, std::vector<blobdata>{pooled_blob});

  // a peer asking for both gets the pooled tx only
  NOTIFY_REQUEST_GET_TXS::request request{};
  request.txs = {unknown, id};
  NOTIFY_NEW_TRANSACTIONS::request reply{};
  ASSERT_TRUE(chain.handle_get_txs(request, reply));
  EXPECT_EQ(reply.txs, std::vector<blobdata>{pooled_blob});
}

// From POS_EMPTY_TEMPLATE_ROUND a block producer builds an empty block, which needs
// nothing from any pool, whatever its own pool holds.
TEST_F(TokenPool, TemplateWithoutTxsIsAnEmptyBlock)
{
  constexpr uint64_t F = 30 * beldex::COIN, BURN = 2 * beldex::COIN;
  const auto id = insert(burning_tx(1, F + BURN, BURN), 1, /*verified=*/true, /*kept_by_block=*/false);
  auto fill = [&](bool without_txs, block& result) {
    size_t weight = 1;
    uint64_t fee = 1, reward = 1, governance = 1;
    EXPECT_TRUE(pool.fill_block_template(result, 300000, beldex::COIN, weight, fee, reward,
        feature::PRIVACY_TOKENS, 100, governance, false, without_txs));
    return std::make_tuple(weight, fee, reward, governance);
  };

  block full{};
  const auto [full_weight, full_fee, full_reward, full_governance] = fill(false, full);
  EXPECT_EQ(full.tx_hashes, std::vector<crypto::hash>{id});
  EXPECT_EQ(full_reward, F);

  block empty{};
  const auto [weight, fee, reward, governance] = fill(true, empty);
  EXPECT_TRUE(empty.tx_hashes.empty());
  EXPECT_EQ(weight, 0u);
  EXPECT_EQ(fee, 0u);
  EXPECT_EQ(governance, 0u);
  EXPECT_EQ(pool.get_transactions_count(), 1u) << "the tx stays in the pool for a later block";

  // the same as the template of an empty pool
  clear();
  block none{};
  const auto [none_weight, none_fee, none_reward, none_governance] = fill(false, none);
  EXPECT_TRUE(none.tx_hashes.empty());
  EXPECT_EQ(reward, none_reward);
}

namespace {
// The same pool, on a chain whose next block is an HF21 (POS-era) block.
class PosTemplatePool : public TokenPool
{
protected:
  void SetUp() override
  {
    saved_forks = fakechain_hardforks;
    db = new BlockchainLMDB;
    db->open(path, FAKECHAIN);
    // Genesis and one more v1 block, stored directly: height 1 would get the premine reward.
    block genesis{};
    generate_genesis_block(genesis, FAKECHAIN);
    block second{};
    second.major_version = hf::hf1;
    second.prev_id = get_block_hash(genesis);
    second.timestamp = genesis.timestamp + 30;
    second.miner_tx.version = txversion::v1;
    second.miner_tx.vin.emplace_back(txin_gen{1});
    {
      db_wtxn_guard guard(db);
      db->add_block({genesis, block_to_blob(genesis)}, 1, 1, 1, 1, {});
      db->add_block({second, block_to_blob(second)}, 1, 1, 2, 1000 * beldex::COIN, {});
      guard.stop();
    }
    // the next block, at height 2, is HF21
    const test_options options{{{hf::hf1, 0, 0, 0}, {hf::hf21_bulletproof_plus, 0, 2, 0}}, 0};
    ASSERT_TRUE(chain.init(db, nullptr, FAKECHAIN, true, &options));
    ASSERT_TRUE(pool.init(0));
  }
};
} // namespace

// The block producer's POS template carries the pool's txs in rounds 0 to
// POS_EMPTY_TEMPLATE_ROUND - 1 and none from that round on; its coinbase is then the empty block's.
// The rounds are visited in an order that would show a template served from the cache for the
// wrong round.
TEST_F(PosTemplatePool, PosTemplateLeavesOutPoolTxsFromTheEmptyTemplateRound)
{
  constexpr uint64_t F = 30 * beldex::COIN, BURN = 2 * beldex::COIN;
  const auto id = insert(burning_tx(1, F + BURN, BURN), 1, /*verified=*/true, /*kept_by_block=*/false);
  account_base producer_wallet;
  producer_wallet.generate();
  master_nodes::payout producer{};
  producer.key = producer_wallet.get_keys().m_account_address.m_spend_public_key;
  producer.payouts = {{producer_wallet.get_keys().m_account_address, old::STAKING_PORTIONS}};

  auto coinbase_total = [](const block& b) {
    uint64_t total = 0;
    for (const auto& out : b.miner_tx.vout)
      total += out.amount;
    return total;
  };
  constexpr uint8_t E = master_nodes::POS_EMPTY_TEMPLATE_ROUND;
  std::optional<uint64_t> full_coinbase, empty_coinbase;
  for (uint8_t round : {uint8_t{0}, E, uint8_t{0}, uint8_t{E - 1}, uint8_t{E + 1}, E, uint8_t{255}})
  {
    SCOPED_TRACE(+round);
    block b{};
    uint64_t height = 0;
    ASSERT_TRUE(chain.create_next_POS_block_template(b, producer, round, master_nodes::POS_validator_bit_mask(), height));
    EXPECT_EQ(height, 2u);
    EXPECT_EQ(b.major_version, hf::hf21_bulletproof_plus);
    EXPECT_EQ(b.POS.round, round);
    if (round < E)
    {
      EXPECT_EQ(b.tx_hashes, std::vector<crypto::hash>{id});
      full_coinbase = coinbase_total(b);
    }
    else
    {
      EXPECT_TRUE(b.tx_hashes.empty());
      empty_coinbase = coinbase_total(b);
    }
  }
  ASSERT_TRUE(full_coinbase && empty_coinbase);
  EXPECT_EQ(*full_coinbase - *empty_coinbase, F + BURN) << "the empty block pays the same, less the tx's fee";
  EXPECT_EQ(pool.get_transactions_count(), 1u);
}
