// Copyright (c) 2026, The Beldex Project
//
// Blocks are stored in database batches (block sync, pop_blocks, chain switches). When a batch is
// aborted the database goes back to where it was, but the master node list, BNS (its own SQLite
// file), the pool's in-memory indexes and the block caches are kept outside it. These tests run a
// real chain, master node list, BNS database and pool, push blocks through the same batch calls
// block sync makes, and check that all of them agree with the database after an abort.
#include "gtest/gtest.h"

#include <fstream>
#include <optional>
#include <stdexcept>

#include "blockchain_db/lmdb/db_lmdb.h"
#include "cryptonote_basic/account.h"
#include "cryptonote_basic/hardfork.h"
#include "cryptonote_core/beldex_name_system.h"
#include "cryptonote_core/blockchain.h"
#include "cryptonote_core/cryptonote_core.h"
#include "cryptonote_core/cryptonote_tx_utils.h"
#include "cryptonote_core/master_node_list.h"
#include "cryptonote_core/tx_pool.h"
#include "cryptonote_core/tx_verification_utils.h"
#include "cryptonote_core/uptime_proof.h"
#include "cryptonote_protocol/cryptonote_protocol_defs.h"
#include "ringct/rctOps.h"
#include "random_path.h"

namespace {
using namespace cryptonote;

// LMDB that fails once at a chosen height, as a full disk or a failing device would. A failing
// block write first writes the block, so the abort also has to remove a written block.
class flaky_lmdb : public BlockchainLMDB
{
public:
  std::optional<uint64_t> fail_add_at; // chain height at which storing the next block throws
  std::optional<uint64_t> fail_pop_at; // chain height at which popping the top block throws

  uint64_t add_block(const std::pair<block, blobdata>& blk, size_t block_weight, uint64_t long_term_block_weight,
      const difficulty_type& cumulative_difficulty, const uint64_t& coins_generated,
      const std::vector<std::pair<transaction, blobdata>>& txs) override
  {
    const bool fail = fail_add_at && height() == *fail_add_at;
    const uint64_t result = BlockchainLMDB::add_block(blk, block_weight, long_term_block_weight, cumulative_difficulty, coins_generated, txs);
    if (fail)
    {
      fail_add_at.reset();
      throw DB_ERROR("test: block write failed");
    }
    return result;
  }

  void pop_block(block& blk, std::vector<transaction>& txs) override
  {
    if (fail_pop_at && height() == *fail_pop_at)
    {
      fail_pop_at.reset();
      throw DB_ERROR("test: block pop failed");
    }
    BlockchainLMDB::pop_block(blk, txs);
  }
};

class BatchAbort : public testing::Test
{
protected:
  // Master node rules from height 1. hf11 is the last version whose mined blocks need no
  // security signature, so the test can mine its own blocks.
  static constexpr hf VERSION = hf::hf11_infinite_staking;
  static constexpr size_t RING = TX_OUTPUT_DECOYS + 1;
  // Enough blocks for the coinbase outputs of the first RING blocks to be spendable.
  static constexpr size_t SPENDABLE = RING + MINED_MONEY_UNLOCK_WINDOW + 5;

  fs::path dir = random_tmp_file();
  tx_memory_pool pool{chain};
  master_nodes::master_node_list nodes{chain};
  Blockchain chain{pool, nodes};
  flaky_lmdb* db = nullptr; // Owned by chain after init.
  std::vector<hard_fork> saved_forks;
  account_base alice, bob;
  struct coin { uint64_t index; crypto::public_key key, tx_pub; size_t out_index; uint64_t amount; };
  std::vector<coin> coins; // Alice's coinbase outputs, in chain order.

  void SetUp() override
  {
    saved_forks = fakechain_hardforks;
    alice.generate();
    bob.generate();
    fs::create_directories(dir);
    db = new flaky_lmdb;
    db->open(dir / "lmdb", FAKECHAIN);
    block genesis{};
    generate_genesis_block(genesis, FAKECHAIN);
    {
      db_wtxn_guard guard(db);
      db->add_block({genesis, block_to_blob(genesis)}, 1, 1, 1, get_outs_money_amount(genesis.miner_tx), {});
      guard.stop();
    }
    // As the daemon wires them (cryptonote_core.cpp).
    chain.hook_blockchain_detached([this](const auto& info) { nodes.blockchain_detached(info.height); });
    chain.hook_init([this] { nodes.init(); });
    chain.hook_validate_miner_tx([this](const auto& info) { nodes.validate_miner_tx(info); });
    chain.hook_alt_block_add([this](const auto& info) { nodes.alt_block_add(info); });
    sqlite3* bns = bns::init_beldex_name_system(dir / "bns.db", false);
    ASSERT_NE(bns, nullptr);
    const test_options options{{{hf::hf1, 0, 0, 0}, {VERSION, 0, 1, 0}}, 0};
    ASSERT_TRUE(chain.init(db, bns, FAKECHAIN, true, &options, 1 /*fixed difficulty*/));
    ASSERT_TRUE(pool.init(0));
  }
  void TearDown() override
  {
    chain.deinit();
    fakechain_hardforks = saved_forks;
    fs::remove_all(dir);
  }

  static block reparse(const block& in)
  {
    block out;
    if (!parse_and_validate_block_from_blob(block_to_blob(in), out))
      throw std::runtime_error("Cannot parse a test block");
    return out;
  }
  static transaction reload(const transaction& in)
  {
    transaction out;
    if (!parse_and_validate_tx_from_blob(tx_to_blob(in), out))
      throw std::runtime_error("Cannot parse a test tx");
    return out;
  }

  // A block as a miner builds it, paying Alice and holding the pool's txs: on the top, or on
  // `parent` for a side branch. `tag` goes into the coinbase so that two branches from one
  // parent get different blocks.
  block template_block(const std::string& tag = {}, const crypto::hash* parent = nullptr)
  {
    block b;
    difficulty_type diffic;
    uint64_t height, expected_reward;
    const auto& address = alice.get_keys().m_account_address;
    const bool ok = parent
        ? chain.create_miner_block_template(b, parent, address, diffic, height, expected_reward, tag)
        : chain.create_next_miner_block_template(b, address, diffic, height, expected_reward, tag);
    if (!ok)
      throw std::runtime_error("Cannot build a block template");
    return reparse(b);
  }

  struct delivery { size_t added = 0; bool failed = false; bool threw = false; bool cleanup_ok = false; };
  // Hands `blocks` to the chain in one batch the way block sync does
  // (cryptonote_protocol_handler.inl): each block's txs travel with it and the batch stops at the
  // first block that fails.
  delivery deliver(const std::vector<block>& blocks, const std::vector<std::vector<transaction>>& txs = {})
  {
    std::vector<block_complete_entry> entries;
    for (size_t i = 0; i < blocks.size(); ++i)
    {
      block_complete_entry entry{};
      entry.block = block_to_blob(blocks[i]);
      if (i < txs.size())
        for (const auto& tx : txs[i])
          entry.txs.push_back(tx_to_blob(tx));
      entries.push_back(std::move(entry));
    }
    delivery result;
    std::vector<block> parsed;
    if (!chain.prepare_handle_incoming_blocks(entries, parsed))
    {
      result.failed = true;
      result.cleanup_ok = chain.cleanup_handle_incoming_blocks();
      return result;
    }
    for (size_t i = 0; i < blocks.size(); ++i)
    {
      pool_supplement supplement;
      if (i < txs.size())
        for (const auto& tx : txs[i])
          supplement.add_tx(get_transaction_hash(tx), reload(tx), tx_to_blob(tx));
      block_verification_context bvc{};
      try
      {
        chain.add_new_block(blocks[i], bvc, nullptr, supplement);
      }
      catch (const std::exception&)
      {
        result.threw = true;
        result.failed = true;
        break;
      }
      if (bvc.m_verifivation_failed || bvc.m_marked_as_orphaned)
      {
        result.failed = true;
        break;
      }
      if (bvc.m_added_to_main_chain)
        ++result.added;
    }
    result.cleanup_ok = chain.cleanup_handle_incoming_blocks(true);
    return result;
  }

  // Mines `count` blocks on the top, one batch each, and returns them.
  std::vector<block> mine(size_t count, const std::string& tag = {})
  {
    std::vector<block> result;
    for (size_t i = 0; i < count; ++i)
    {
      block b = template_block(tag);
      if (deliver({b}).added != 1)
        throw std::runtime_error("Cannot add a mined test block");
      result.push_back(b);
    }
    return result;
  }

  // Mines `count` blocks and records Alice's coinbase output of each.
  void grow(size_t count)
  {
    for (const block& b : mine(count))
      record_coin(b);
  }

  void record_coin(const block& b)
  {
    const auto& keys = alice.get_keys();
    const crypto::public_key tx_pub = get_tx_pub_key_from_extra(b.miner_tx);
    crypto::key_derivation derivation;
    if (!crypto::generate_key_derivation(tx_pub, keys.m_view_secret_key, derivation))
      throw std::runtime_error("Cannot derive a coinbase key");
    std::vector<uint64_t> indexes;
    if (!chain.get_tx_outputs_gindexs(get_transaction_hash(b.miner_tx), indexes))
      throw std::runtime_error("Cannot find coinbase output indexes");
    for (size_t i = 0; i < b.miner_tx.vout.size(); ++i)
    {
      crypto::public_key expected;
      if (!crypto::derive_public_key(derivation, i, keys.m_account_address.m_spend_public_key, expected))
        throw std::runtime_error("Cannot derive a coinbase key");
      const auto* out = std::get_if<txout_to_key>(&b.miner_tx.vout[i].target);
      if (out && out->key == expected)
      {
        coins.push_back({indexes[i], out->key, tx_pub, i, b.miner_tx.vout[i].amount});
        return;
      }
    }
    throw std::runtime_error("No coinbase output to Alice");
  }

  // Alice spends coins[real] to Bob with coins[0..RING) as the ring, as a wallet does at VERSION.
  // `nonce` changes the amount sent, so two spends of one coin are different txs.
  transaction spend(size_t real, uint64_t nonce = 0)
  {
    const coin& c = coins.at(real);
    const uint64_t send = c.amount / 4 + nonce, fee = c.amount / 4;
    tx_source_entry src{};
    for (size_t i = 0; i < RING; ++i)
      src.outputs.emplace_back(coins.at(i).index, rct::ctkey{rct::pk2rct(coins[i].key), rct::zeroCommit(coins[i].amount)});
    src.real_output = real;
    src.real_out_tx_key = c.tx_pub;
    src.real_output_in_tx_index = c.out_index;
    src.amount = c.amount;
    src.rct = true;
    src.mask = rct::identity();
    const auto& alice_addr = alice.get_keys().m_account_address;
    const tx_destination_entry change{c.amount - send - fee, alice_addr, false};
    std::vector<tx_destination_entry> destinations{{send, bob.get_keys().m_account_address, false}, change};
    std::vector<tx_source_entry> sources{src};
    beldex_construct_tx_params params;
    params.hf_version = VERSION;
    params.tx_type = txtype::standard;
    transaction built;
    crypto::secret_key tx_key;
    std::vector<crypto::secret_key> additional_tx_keys;
    if (!construct_tx_and_get_tx_key(alice.get_keys(), {{alice_addr.m_spend_public_key, {0, 0}}}, sources, destinations,
            change, {}, built, 0, tx_key, additional_tx_keys, {rct::RangeProofType::PaddedBulletproof, 2}, nullptr, params))
      throw std::runtime_error("Cannot build a transfer");
    return reload(built);
  }

  // The master node list and BNS describe exactly the stored chain.
  void expect_subsystems_on_top()
  {
    const uint64_t top = db->height() - 1;
    EXPECT_EQ(nodes.height(), top);
    EXPECT_EQ(nodes.top_block_hash(), db->top_block_hash());
    EXPECT_EQ(chain.name_system_db().height(), top);
    EXPECT_FALSE(chain.needs_restart());
  }
};

TEST_F(BatchAbort, KeyImageSpentTwiceInOneBlockIsRefusedBeforeItIsStored)
{
  grow(SPENDABLE);
  const uint64_t start = db->height();

  // Two blocks: an honest one, then one whose two txs spend the same coin. Each tx alone is
  // valid. The second block is built on the first, which is then taken off again so that both
  // arrive in one batch.
  const block first = mine(1).front();
  block second = template_block();
  chain.pop_blocks(1);
  ASSERT_EQ(db->height(), start);
  const transaction a = spend(3, 0), b = spend(3, 1);
  ASSERT_NE(get_transaction_hash(a), get_transaction_hash(b));
  second.tx_hashes = {get_transaction_hash(a), get_transaction_hash(b)};
  second = reparse(second);

  const auto r = deliver({first, second}, {{}, {a, b}});
  EXPECT_EQ(r.added, 1u);
  EXPECT_TRUE(r.failed);
  EXPECT_TRUE(r.cleanup_ok);
  // The second block was refused before the write, so the batch was kept with the first block.
  EXPECT_EQ(db->height(), start + 1);
  EXPECT_EQ(db->top_block_hash(), get_block_hash(first));
  EXPECT_FALSE(db->block_exists(get_block_hash(second)));
  expect_subsystems_on_top();
}

TEST_F(BatchAbort, FailedWriteInASyncBatchRestoresListBnsAndPool)
{
  grow(SPENDABLE);
  const uint64_t start = db->height();

  // A pooled transfer, mined in the first of four honest blocks. The blocks are taken off
  // again to arrive in one batch; that puts the transfer back in the pool.
  const transaction t = spend(4);
  const crypto::hash t_id = get_transaction_hash(t);
  tx_verification_context tvc{};
  transaction copy = reload(t);
  ASSERT_TRUE(pool.add_tx(copy, tvc, tx_pool_options::new_tx(), chain.get_network_version()));
  const std::vector<block> blocks = mine(4);
  ASSERT_EQ(blocks[0].tx_hashes, std::vector<crypto::hash>{t_id});
  const std::vector<std::vector<transaction>> txs{{t}, {}, {}, {}};
  chain.pop_blocks(4);
  ASSERT_EQ(db->height(), start);
  ASSERT_TRUE(pool.have_tx(t_id));
  const size_t pool_weight = pool.get_txpool_weight();
  ASSERT_GT(pool_weight, 0u);

  // Storing the fourth block fails: the database drops the whole batch.
  db->fail_add_at = start + 3;
  auto r = deliver(blocks, txs);
  EXPECT_EQ(r.added, 3u);
  EXPECT_TRUE(r.failed);
  EXPECT_TRUE(r.cleanup_ok);
  EXPECT_EQ(db->height(), start);
  expect_subsystems_on_top();
  // The transfer is pooled again, and the next block template holds it.
  EXPECT_TRUE(pool.have_tx(t_id));
  EXPECT_EQ(pool.get_txpool_weight(), pool_weight);
  EXPECT_EQ(template_block().tx_hashes, std::vector<crypto::hash>{t_id});

  // The same blocks are accepted again and followed by everything.
  r = deliver(blocks, txs);
  EXPECT_EQ(r.added, 4u);
  EXPECT_FALSE(r.failed);
  EXPECT_EQ(db->height(), start + 4);
  expect_subsystems_on_top();
  EXPECT_EQ(pool.get_txpool_weight(), 0u);
}

TEST_F(BatchAbort, FailedPopRestoresBnsAndPool)
{
  grow(SPENDABLE);
  // The top block holds a transfer.
  const transaction t = spend(5);
  tx_verification_context tvc{};
  transaction copy = reload(t);
  ASSERT_TRUE(pool.add_tx(copy, tvc, tx_pool_options::new_tx(), chain.get_network_version()));
  ASSERT_EQ(mine(1).front().tx_hashes, std::vector<crypto::hash>{get_transaction_hash(t)});
  ASSERT_EQ(pool.get_txpool_weight(), 0u);
  const uint64_t height = db->height();
  const crypto::hash top = db->top_block_hash();

  // Popping two blocks: the first pop puts the transfer back in the pool and drops BNS's top,
  // then the second fails and the database takes the first one back.
  db->fail_pop_at = height - 1;
  chain.pop_blocks(2);
  EXPECT_EQ(db->height(), height);
  EXPECT_EQ(db->top_block_hash(), top);
  expect_subsystems_on_top();
  // The transfer is in the chain, not in the pool.
  EXPECT_FALSE(pool.have_tx(get_transaction_hash(t)));
  EXPECT_EQ(pool.get_txpool_weight(), 0u);

  // The next block is taken and followed.
  mine(1);
  expect_subsystems_on_top();
}

// A failed pop inside a rollback that owns its batch (flash conflicts, checkpoint files): the batch
// must be aborted and the subsystems restored. Left open, every later batch_start() fails and block
// sync waits for ever.
TEST_F(BatchAbort, FailedPopInAFlashRollbackRestoresAndLeavesNoBatchOpen)
{
  grow(SPENDABLE);
  const transaction t = spend(6);
  tx_verification_context tvc{};
  transaction copy = reload(t);
  ASSERT_TRUE(pool.add_tx(copy, tvc, tx_pool_options::new_tx(), chain.get_network_version()));
  ASSERT_EQ(mine(1).front().tx_hashes, std::vector<crypto::hash>{get_transaction_hash(t)});
  const uint64_t height = db->height();
  const crypto::hash top = db->top_block_hash();

  db->fail_pop_at = height - 1; // the second of the two pops
  bool threw = false, rolled_back = true;
  try
  {
    rolled_back = chain.flash_rollback(height - 2);
  }
  catch (const std::exception&)
  {
    threw = true;
  }
  EXPECT_FALSE(threw);
  EXPECT_FALSE(rolled_back);
  const bool started = db->batch_start();
  ASSERT_TRUE(started) << "the rollback left its batch open";
  db->batch_stop();
  EXPECT_EQ(db->height(), height);
  EXPECT_EQ(db->top_block_hash(), top);
  expect_subsystems_on_top();
  EXPECT_EQ(pool.get_txpool_weight(), 0u);
  mine(1);
  expect_subsystems_on_top();
}

TEST_F(BatchAbort, FailedPopInACheckpointRollbackRestoresAndLeavesNoBatchOpen)
{
  grow(8);
  const uint64_t height = db->height();
  const crypto::hash top = db->top_block_hash();
  // A checkpoint file that disagrees with a block three below the top: the node rolls back to two
  // blocks before it, and the second pop fails.
  const fs::path file = dir / "checkpoints.json";
  {
    std::ofstream out{file};
    out << R"({"hashlines":[{"height":)" << height - 3 << R"(,"hash":")" << std::string(64, '1') << R"("}]})";
  }
  db->fail_pop_at = height - 1;
  bool threw = false, passed = true;
  try
  {
    passed = chain.update_checkpoints_from_json_file(file);
  }
  catch (const std::exception&)
  {
    threw = true;
  }
  EXPECT_FALSE(threw);
  EXPECT_FALSE(passed);
  const bool started = db->batch_start();
  ASSERT_TRUE(started) << "the rollback left its batch open";
  db->batch_stop();
  EXPECT_EQ(db->height(), height);
  EXPECT_EQ(db->top_block_hash(), top);
  expect_subsystems_on_top();
}

TEST_F(BatchAbort, FailedWriteDuringAChainSwitchKeepsTheOldChainAndAllowsTheNewOneLater)
{
  grow(5);
  const uint64_t split = db->height();
  // Branch A (3 blocks) and the heavier branch B (4 blocks) from the same parent. Each is mined
  // on the top and taken off again; A is then put back.
  const std::vector<block> a = mine(3, "A");
  chain.pop_blocks(3);
  const std::vector<block> b = mine(4, "B");
  chain.pop_blocks(4);
  ASSERT_EQ(deliver(a).added, 3u);
  const crypto::hash a_top = db->top_block_hash();

  // B arrives in one batch. Its fourth block makes it heavier, the node switches, and storing
  // B's second block fails.
  db->fail_add_at = split + 1;
  auto r = deliver(b);
  EXPECT_TRUE(r.failed);
  EXPECT_FALSE(r.threw);
  EXPECT_TRUE(r.cleanup_ok);
  EXPECT_EQ(db->height(), split + 3);
  EXPECT_EQ(db->top_block_hash(), a_top);
  expect_subsystems_on_top();

  // A failed write says nothing against B: when B arrives again the node switches to it.
  r = deliver(b);
  EXPECT_FALSE(r.failed);
  EXPECT_EQ(db->top_block_hash(), get_block_hash(b.back()));
  expect_subsystems_on_top();
}

TEST_F(BatchAbort, InvalidBlockInAChainSwitchDropsTheBlocksBuiltOnIt)
{
  grow(5);
  const crypto::hash parent = db->top_block_hash();
  ASSERT_EQ(mine(3, "A").size(), 3u);
  const crypto::hash a_top = db->top_block_hash();

  // Side branch B from the same parent, delivered as alternative blocks. B2 pays its miner more
  // than allowed, which only the switch checks; B3 and B4 are built on it.
  const block b1 = template_block("B", &parent);
  ASSERT_FALSE(deliver({b1}).failed);
  const crypto::hash b1_id = get_block_hash(b1);
  block b2 = template_block("B", &b1_id);
  b2.miner_tx.vout[0].amount += beldex::COIN; // past the 1 atomic unit the reward check tolerates
  b2 = reparse(b2);
  ASSERT_FALSE(deliver({b2}).failed);
  const crypto::hash b2_id = get_block_hash(b2);
  const block b3 = template_block("B", &b2_id);
  ASSERT_FALSE(deliver({b3}).failed);
  const crypto::hash b3_id = get_block_hash(b3);
  const block b4 = template_block("B", &b3_id);

  // B4 makes B heavier: the switch fails at B2, the node goes back to A, and B2, B3 and B4 are
  // all dropped from the alternative blocks.
  const auto r = deliver({b4});
  EXPECT_TRUE(r.failed);
  EXPECT_FALSE(r.threw);
  EXPECT_EQ(db->top_block_hash(), a_top);
  expect_subsystems_on_top();
  for (const crypto::hash& id : {b2_id, b3_id, get_block_hash(b4)})
    EXPECT_FALSE(db->get_alt_block(id, nullptr, nullptr, nullptr)) << id;
}

TEST_F(BatchAbort, AltBlockStateIsKeptOnlyIfTheBlockVerifies)
{
  grow(5);
  // A side block next to the top. A mined block must not set a POS round, so this one fails
  // verification.
  const crypto::hash parent = db->get_block_hash_from_height(db->height() - 2);
  block alt = template_block("alt", &parent);
  alt.POS.round = 1;
  alt.invalidate_hashes();
  const std::vector<transaction> no_txs;
  const block_add_info refused{alt, no_txs, nullptr};
  EXPECT_THROW(nodes.alt_block_add(refused), std::runtime_error);
  // A second copy is verified again rather than let through because a state was stored.
  EXPECT_THROW(nodes.alt_block_add(refused), std::runtime_error);

  alt.POS.round = 0;
  alt.invalidate_hashes();
  const block_add_info honest{alt, no_txs, nullptr};
  EXPECT_NO_THROW(nodes.alt_block_add(honest));
}

TEST_F(BatchAbort, MasterNodeListRefusesABlockThatDoesNotFollowItsState)
{
  grow(5);
  const uint64_t list_height = nodes.height();
  const crypto::hash list_top = nodes.top_block_hash();
  const block next = template_block();
  // The same block, but claiming the height after the next one.
  block skipping = next;
  skipping.miner_tx.vin[0] = txin_gen{db->height() + 1};
  skipping = reparse(skipping);
  const std::vector<transaction> no_txs;
  EXPECT_THROW(nodes.block_add(skipping, no_txs, nullptr), std::runtime_error);
  EXPECT_EQ(nodes.height(), list_height);
  EXPECT_EQ(nodes.top_block_hash(), list_top);

  // The block that does follow is still taken.
  EXPECT_EQ(deliver({next}).added, 1u);
  expect_subsystems_on_top();
}

TEST_F(BatchAbort, BnsRecordsItsTopWhenBlocksAreDetached)
{
  grow(6);
  chain.pop_blocks(2);
  // What a restart reads back: without it the stored top is a block that is no longer on the
  // chain, and BNS drops every table and rescans.
  const auto settings = chain.name_system_db().get_settings();
  ASSERT_TRUE(settings.loaded);
  EXPECT_EQ(settings.top_height, db->height() - 1);
  EXPECT_EQ(settings.top_hash, db->top_block_hash());
  expect_subsystems_on_top();
}

} // namespace
