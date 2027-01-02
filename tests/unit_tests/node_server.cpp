// Copyright (c) 2014-2018, The Monero Project
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
// Parts of this file are originally copyright (c) 2012-2013 The Cryptonote developers

#include <ctime>
#include <functional>
#include <optional>
#include <unordered_set>

#include "gtest/gtest.h"
#include "cryptonote_core/cryptonote_core.h"
#include "p2p/net_node.h"
#include "p2p/net_node.inl"
#include "cryptonote_protocol/cryptonote_protocol_handler.h"
#include "cryptonote_protocol/cryptonote_protocol_handler.inl"
#include "cryptonote_core/blockchain.h"

#include <poll.h>
#include <sys/socket.h>
#include <thread>

using namespace std::literals;

#define MAKE_IPV4_ADDRESS(a,b,c,d) epee::net_utils::ipv4_network_address{MAKE_IP(a,b,c,d),0}
#define MAKE_IPV4_ADDRESS_PORT(a,b,c,d,e) epee::net_utils::ipv4_network_address{MAKE_IP(a,b,c,d),e}
#define MAKE_IPV4_SUBNET(a,b,c,d,e) epee::net_utils::ipv4_network_subnet{MAKE_IP(a,b,c,d),e}

namespace cryptonote {
  class blockchain_storage;
}

class test_core
{
public:
  void on_synchronized(){}
  void safesyncmode(const bool){}
  uint64_t get_current_blockchain_height() const {return height;}
  void set_target_blockchain_height(uint64_t h) { target_height = h; }
  bool init(const boost::program_options::variables_map& vm) {return true ;}
  bool deinit(){return true;}
  bool get_short_chain_history(std::list<crypto::hash>& ids) const { return true; }
  bool have_block(const crypto::hash& id) const { return !known_blocks || known_blocks->count(id); }
  std::pair<uint64_t, crypto::hash> get_blockchain_top() const { return {height - 1, top_hash}; }
  uint64_t get_top_block_timestamp() const { return top_timestamp; }
  std::vector<cryptonote::core::tx_verification_batch_info> parse_incoming_txs(const std::vector<cryptonote::blobdata>& tx_blobs, const cryptonote::tx_pool_options &opts) { return {}; }
  bool handle_parsed_txs(std::vector<cryptonote::core::tx_verification_batch_info> &parsed_txs, const cryptonote::tx_pool_options &opts, uint64_t *flash_rollback_height = nullptr) { if (flash_rollback_height) *flash_rollback_height = 0; return true; }
  std::vector<cryptonote::core::tx_verification_batch_info> handle_incoming_txs(const std::vector<cryptonote::blobdata>& tx_blobs, const cryptonote::tx_pool_options &opts) { return {}; }
  bool handle_incoming_tx(const cryptonote::blobdata& tx_blob, cryptonote::tx_verification_context& tvc, const cryptonote::tx_pool_options &opts) { return true; }
  std::pair<std::vector<std::shared_ptr<cryptonote::flash_tx>>, std::unordered_set<crypto::hash>> parse_incoming_flashes(const std::vector<cryptonote::serializable_flash_metadata> &flashes) { return {}; }
  int add_flashes(const std::vector<std::shared_ptr<cryptonote::flash_tx>> &flashes) { return 0; }
  bool handle_incoming_block(const cryptonote::blobdata& block_blob, const cryptonote::block *block, cryptonote::block_verification_context& bvc, cryptonote::checkpoint_t const *checkpoint, bool update_miner_blocktemplate = true) { return true; }
  bool handle_incoming_block(const cryptonote::blobdata& block_blob, const cryptonote::block *block, cryptonote::block_verification_context& bvc, cryptonote::checkpoint_t const *checkpoint, cryptonote::pool_supplement& extra_block_txs, bool update_miner_blocktemplate = true)
  {
    if (!known_blocks)
      return true;
    cryptonote::block b;
    crypto::hash h;
    if (!cryptonote::parse_and_validate_block_from_blob(block_blob, b, h))
      throw std::runtime_error("test_core: unparsable block");
    if (block_hook)
      block_hook(b, extra_block_txs, bvc);
    if (!bvc.m_verifivation_failed && !bvc.m_marked_as_orphaned)
    {
      known_blocks->insert(h);
      blocks_added.push_back(h);
    }
    return true;
  }
  // Span tests. With known_blocks set, have_block() answers from it and every
  // block handled without failure is added to it. The hooks can throw or report failures; the
  // block hook also sees the txs the block carried.
  std::optional<std::unordered_set<crypto::hash>> known_blocks;
  std::function<void(const cryptonote::block&, const cryptonote::pool_supplement&, cryptonote::block_verification_context&)> block_hook;
  std::vector<crypto::hash> blocks_added;
  std::function<bool(const std::vector<cryptonote::block_complete_entry>&)> prepare_hook;
  bool process_spans = true; // false: queue received spans without adding them
  uint64_t target_height = 1;
  uint64_t height = 1;
  crypto::hash top_hash = crypto::null_hash;
  uint64_t top_timestamp = 0;
  int uptime_proofs_seen = 0;
  int btencoded_uptime_proofs_seen = 0;
  bool handle_uptime_proof(const cryptonote::NOTIFY_UPTIME_PROOF::request &proof, bool &my_uptime_proof_confirmation) { ++uptime_proofs_seen; return false; }
  bool handle_btencoded_uptime_proof(const cryptonote::NOTIFY_BTENCODED_UPTIME_PROOF::request &proof, bool &my_uptime_proof_confirmation) { ++btencoded_uptime_proofs_seen; return false; }
  void pause_mine(){}
  void resume_mine(){}
  bool on_idle(){return true;}
  bool find_blockchain_supplement(const std::list<crypto::hash>& qblock_ids, cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request& resp){return true;}
  bool handle_get_blocks(cryptonote::NOTIFY_REQUEST_GET_BLOCKS::request& arg, cryptonote::NOTIFY_RESPONSE_GET_BLOCKS::request& rsp, cryptonote::cryptonote_connection_context& context){return true;}
  cryptonote::Blockchain &get_blockchain_storage() { throw std::runtime_error("Called invalid member function: please never call get_blockchain_storage on the TESTING class test_core."); }
  bool get_test_drop_download() const { return process_spans; }
  bool get_test_drop_download_height() const {return true;}
  bool prepare_handle_incoming_blocks(const std::vector<cryptonote::block_complete_entry>  &blocks_entry, std::vector<cryptonote::block> &blocks) { return prepare_hook ? prepare_hook(blocks_entry) : true; }
  bool cleanup_handle_incoming_blocks(bool force_sync = false) { return true; }
  uint64_t get_target_blockchain_height() const { return target_height; }
  size_t get_block_sync_size(uint64_t height) const { return cryptonote::BLOCKS_SYNCHRONIZING_DEFAULT_COUNT; }
  virtual crypto::hash on_transaction_relayed(const cryptonote::blobdata& tx) { return crypto::null_hash; }
  cryptonote::network_type get_nettype() const { return cryptonote::MAINNET; }
  bool get_blocks(uint64_t start_offset, size_t count, std::vector<std::pair<cryptonote::blobdata, cryptonote::block>>& blocks, std::vector<cryptonote::blobdata>& txs) const { return false; }
  bool get_transactions(const std::vector<crypto::hash>& txs_ids, std::vector<cryptonote::transaction>& txs, std::unordered_set<crypto::hash>* missed_txs = nullptr) const { return false; }
  bool get_block_by_hash(const crypto::hash &h, cryptonote::block &blk, bool *orphan = NULL) const { return false; }
  uint8_t get_ideal_hard_fork_version() const { return 0; }
  uint8_t get_ideal_hard_fork_version(uint64_t height) const { return 0; }
  uint8_t get_hard_fork_version(uint64_t height) const { return 0; }
  uint64_t get_earliest_ideal_height_for_version(cryptonote::hf version) const { return 0; }
  cryptonote::difficulty_type get_block_cumulative_difficulty(uint64_t height) const { return 0; }
  uint64_t prevalidate_block_hashes(uint64_t height, const std::vector<crypto::hash> &hashes) { return 0; }
  bool pad_transactions() { return false; }
  uint32_t get_blockchain_pruning_seed() const { return 0; }
  bool prune_blockchain(uint32_t pruning_seed = 0) { return true; }
  void stop() {}

  // TODO(beldex): Write tests
  bool add_master_node_vote(const master_nodes::quorum_vote_t& vote, cryptonote::vote_verification_context &vvc) { return false; }
  void set_master_node_votes_relayed(const std::vector<master_nodes::quorum_vote_t> &votes) {}

  bool handle_incoming_flashes(const std::vector<cryptonote::serializable_flash_metadata> &flashes, std::vector<crypto::hash> *bad_flashes = nullptr, std::vector<crypto::hash> *missing_txs = nullptr) { return true; }

  struct fake_lock { ~fake_lock() { /* avoid unused variable warning by having a destructor */ } };
  fake_lock incoming_tx_lock() { return {}; }

  class fake_pool {
  public:
      void add_missing_flash_hashes(const std::map<uint64_t, std::vector<crypto::hash>> &potential) {}
      template <typename... Args>
      int flash_shared_lock(Args &&...args) { return 42; }
      void lock() {}
      void unlock() {}
      bool try_lock() { return true; }
      std::shared_ptr<cryptonote::flash_tx> get_flash(crypto::hash &) { return nullptr; }
      bool get_transaction(const crypto::hash& id, cryptonote::blobdata& tx_blob) const { return false; }
      bool have_tx(const crypto::hash &txid) const { return false; }
      std::map<uint64_t, crypto::hash> get_flash_checksums() const { return {}; }
      std::vector<crypto::hash> get_mined_flashes(const std::set<uint64_t> &) const { return {}; }
      void keep_missing_flashes(std::vector<crypto::hash> &tx_hashes) const {}
  };
  fake_pool &get_pool() { return m_pool; }

private:
  fake_pool m_pool;
};

typedef nodetool::node_server<cryptonote::t_cryptonote_protocol_handler<test_core>> Server;

static bool is_blocked(Server &server, const epee::net_utils::network_address &address, time_t *t = NULL)
{
  std::map<std::string, time_t> hosts = server.get_blocked_hosts();
  for (auto rec: hosts)
  {
    if (rec.first == address.host_str())
    {
      if (t)
        *t = rec.second;
      return true;
    }
  }
  return false;
}

// Uptime proofs are decoded by the core; a peer that has not finished the handshake must not get
// that far (a nested proof crashed nodes without any handshake).
TEST(uptime_proof_gate, dropped_before_the_handshake_handled_after)
{
  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);

  cryptonote::NOTIFY_BTENCODED_UPTIME_PROOF::request bt_req;
  bt_req.proof = "de";
  bt_req.sig.assign(sizeof(crypto::signature), '\0');
  bt_req.ed_sig.assign(sizeof(crypto::ed25519_signature), '\0');
  const std::string bt_blob = epee::serialization::store_t_to_binary(bt_req);
  cryptonote::NOTIFY_UPTIME_PROOF::request old_req{};
  const std::string old_blob = epee::serialization::store_t_to_binary(old_req);

  auto deliver = [&](cryptonote::cryptonote_connection_context& ctx) {
    std::string out;
    bool handled = false;
    cprotocol.handle_invoke_map(true, cryptonote::NOTIFY_BTENCODED_UPTIME_PROOF::ID, epee::strspan<uint8_t>(bt_blob), out, ctx, handled);
    EXPECT_TRUE(handled);
    handled = false;
    cprotocol.handle_invoke_map(true, cryptonote::NOTIFY_UPTIME_PROOF::ID, epee::strspan<uint8_t>(old_blob), out, ctx, handled);
    EXPECT_TRUE(handled);
  };

  cryptonote::cryptonote_connection_context ctx;
  ASSERT_EQ(ctx.m_state, cryptonote::cryptonote_connection_context::state_before_handshake);
  deliver(ctx);
  EXPECT_EQ(pr_core.btencoded_uptime_proofs_seen, 0);
  EXPECT_EQ(pr_core.uptime_proofs_seen, 0);

  // a syncing peer has finished the handshake: its proofs are handled
  ctx.m_state = cryptonote::cryptonote_connection_context::state_synchronizing;
  deliver(ctx);
  EXPECT_EQ(pr_core.btencoded_uptime_proofs_seen, 1);
  EXPECT_EQ(pr_core.uptime_proofs_seen, 1);

  ctx.m_state = cryptonote::cryptonote_connection_context::state_normal;
  deliver(ctx);
  EXPECT_EQ(pr_core.btencoded_uptime_proofs_seen, 2);
}

// A sync span that cannot be added must leave the block queue (the queue always
// hands out its lowest filled span first, so a span left there blocks every later one), and only
// the peer that sent it is dropped, not the connection whose reply started the adding.
namespace
{
  struct recording_p2p : nodetool::p2p_endpoint_stub<cryptonote::cryptonote_connection_context>
  {
    std::map<epee::connection_id_t, cryptonote::cryptonote_connection_context*> peers;
    std::vector<epee::connection_id_t> dropped;
    int host_fails = 0;

    bool invoke_notify_to_peer(int, const epee::span<const uint8_t>, const epee::net_utils::connection_context_base&) override { return true; }
    bool drop_connection(const epee::net_utils::connection_context_base& c) override { dropped.push_back(c.m_connection_id); return true; }
    bool add_host_fail(const epee::net_utils::network_address&) override { ++host_fails; return true; }
    bool for_connection(const epee::connection_id_t& id, std::function<bool(cryptonote::cryptonote_connection_context&, nodetool::peerid_type)> f) override
    {
      auto it = peers.find(id);
      return it != peers.end() && f(*it->second, 0);
    }
    bool was_dropped(const cryptonote::cryptonote_connection_context& c) const
    {
      return std::find(dropped.begin(), dropped.end(), c.m_connection_id) != dropped.end();
    }
  };

  cryptonote::transaction span_tx(uint64_t tag)
  {
    cryptonote::transaction tx;
    tx.version = cryptonote::txversion::v2_ringct;
    tx.vin.emplace_back(cryptonote::txin_gen{tag});
    return tx;
  }

  cryptonote::block_complete_entry span_entry(uint64_t height, const crypto::hash& prev, uint64_t tx_tag, cryptonote::block* out = nullptr)
  {
    cryptonote::block b{};
    b.major_version = cryptonote::hf::hf7;
    b.minor_version = 7;
    b.timestamp = 1600000000 + height;
    b.prev_id = prev;
    b.miner_tx.version = cryptonote::txversion::v2_ringct;
    b.miner_tx.vin.emplace_back(cryptonote::txin_gen{height});
    const cryptonote::transaction tx = span_tx(tx_tag);
    b.tx_hashes.push_back(cryptonote::get_transaction_hash(tx));
    cryptonote::block_complete_entry e;
    e.block = cryptonote::t_serializable_object_to_blob(b);
    e.txs.push_back(cryptonote::t_serializable_object_to_blob(tx));
    if (out)
      *out = b;
    return e;
  }

  crypto::hash entry_hash(const cryptonote::block_complete_entry& e)
  {
    cryptonote::block b;
    crypto::hash h;
    if (!cryptonote::parse_and_validate_block_from_blob(e.block, b, h))
      throw std::runtime_error("unparsable test block");
    return h;
  }

  // Peer A's span (height 10) is queued but not yet added. Peer B's span (height 20) then arrives
  // and starts the adding, which reaches A's span first.
  struct sync_span_test : ::testing::Test
  {
    test_core core;
    cryptonote::t_cryptonote_protocol_handler<test_core> proto{core};
    recording_p2p p2p;
    const crypto::hash parent_a = crypto::rand<crypto::hash>();
    const crypto::hash parent_b = crypto::rand<crypto::hash>();
    cryptonote::cryptonote_connection_context a, b;
    cryptonote::block_complete_entry a_entry = span_entry(10, parent_a, 1);
    cryptonote::block_complete_entry b_entry = span_entry(20, parent_b, 2);

    sync_span_test()
    {
      proto.set_p2p_endpoint(&p2p);
      // above every peer's height, so nothing here asks for more chain or reports "synchronized"
      // (both need a real blockchain)
      core.target_height = 1000;
      core.known_blocks.emplace();
      core.known_blocks->insert(parent_a);
      core.known_blocks->insert(parent_b);
      // two incoming connections with their own ids and addresses
      static_cast<epee::net_utils::connection_context_base&>(a) =
          epee::net_utils::connection_context_base{epee::connection_id_t::random(), MAKE_IPV4_ADDRESS(10,0,0,1), true};
      static_cast<epee::net_utils::connection_context_base&>(b) =
          epee::net_utils::connection_context_base{epee::connection_id_t::random(), MAKE_IPV4_ADDRESS(10,0,0,2), true};
      p2p.peers[a.m_connection_id] = &a;
      p2p.peers[b.m_connection_id] = &b;
    }

    // what a peer sends after we asked it for exactly these blocks
    void receive(cryptonote::cryptonote_connection_context& from, const std::vector<cryptonote::block_complete_entry>& entries)
    {
      from.m_state = cryptonote::cryptonote_connection_context::state_synchronizing;
      from.m_last_request_time = std::chrono::steady_clock::now();
      from.m_requested_objects.clear();
      for (const auto& e : entries)
        from.m_requested_objects.insert(entry_hash(e));
      cryptonote::NOTIFY_RESPONSE_GET_BLOCKS::request arg{};
      arg.blocks = entries;
      arg.current_blockchain_height = 1;
      const std::string blob = epee::serialization::store_t_to_binary(arg);
      std::string out;
      bool handled = false;
      proto.handle_invoke_map(true, cryptonote::NOTIFY_RESPONSE_GET_BLOCKS::ID, epee::strspan<uint8_t>(blob), out, from, handled);
    }

    size_t spans_from(const cryptonote::cryptonote_connection_context& c) const
    {
      size_t n = 0;
      proto.get_block_queue().foreach([&](const cryptonote::block_queue::span& sp) {
        if (sp.connection_id == c.m_connection_id && !sp.blocks.empty())
          ++n;
        return true;
      });
      return n;
    }

    void run()
    {
      core.process_spans = false;
      receive(a, {a_entry});
      ASSERT_EQ(spans_from(a), 1u);
      core.process_spans = true;
      EXPECT_NO_THROW(receive(b, {b_entry}));
    }

    void expect_bad_span_gone(bool fail_score)
    {
      EXPECT_TRUE(p2p.was_dropped(a));
      EXPECT_FALSE(p2p.was_dropped(b));
      EXPECT_EQ(spans_from(a), 0u);
      EXPECT_EQ(p2p.host_fails, fail_score ? 1 : 0);
      EXPECT_TRUE(std::find(core.blocks_added.begin(), core.blocks_added.end(), entry_hash(a_entry)) == core.blocks_added.end());

      // B keeps sending: everything it sent is added, in order, and it is never dropped
      const auto b_next = span_entry(21, entry_hash(b_entry), 3);
      EXPECT_NO_THROW(receive(b, {b_next}));
      EXPECT_FALSE(p2p.was_dropped(b));
      EXPECT_EQ(core.blocks_added, (std::vector<crypto::hash>{entry_hash(b_entry), entry_hash(b_next)}));
    }
  };
}

TEST_F(sync_span_test, exception_in_its_txs)
{
  // the block handler checks the txs the block carried
  const crypto::hash a_tx = cryptonote::get_transaction_hash(span_tx(1));
  core.block_hook = [&](const cryptonote::block&, const cryptonote::pool_supplement& txs, cryptonote::block_verification_context&) {
    for (const auto& [id, tx] : txs)
      if (id == a_tx)
        throw std::runtime_error("ge_frombytes_vartime failed");
  };
  run();
  expect_bad_span_gone(false);
}

TEST_F(sync_span_test, exception_in_a_block)
{
  core.block_hook = [&](const cryptonote::block& blk, const cryptonote::pool_supplement&, cryptonote::block_verification_context&) {
    if (blk.prev_id == parent_a)
      throw std::runtime_error("test exception");
  };
  run();
  expect_bad_span_gone(false);
}

TEST_F(sync_span_test, prepare_fails)
{
  core.prepare_hook = [&](const std::vector<cryptonote::block_complete_entry>& entries) {
    return entries.front().block != a_entry.block; // e.g. the same key image twice in A's span
  };
  run();
  expect_bad_span_gone(false);
}

TEST_F(sync_span_test, checkpoint_that_does_not_parse)
{
  a_entry.checkpoint = "not a checkpoint";
  run();
  expect_bad_span_gone(true);
}

TEST_F(sync_span_test, txs_that_do_not_parse_are_never_queued)
{
  // refused on arrival, so the span never reaches the queue
  a_entry.txs[0] = "not a transaction";
  core.process_spans = false;
  EXPECT_NO_THROW(receive(a, {a_entry}));
  EXPECT_EQ(spans_from(a), 0u);
  core.process_spans = true;
  EXPECT_NO_THROW(receive(b, {b_entry}));
  expect_bad_span_gone(false);
}

TEST_F(sync_span_test, a_tx_the_block_does_not_list_is_never_queued)
{
  // A sync peer sends the real block but swaps its tx for another valid one (for example a
  // token tx from after a fork, which this node would refuse while it is still before the fork).
  // The count still matches, so only the hashes tell. The reply must be refused on arrival, with
  // nothing queued and nothing shown to the core, and the sender dropped. An honest peer's copy
  // of the same block must then be accepted.
  const cryptonote::transaction real_tx = span_tx(1);
  const cryptonote::transaction swapped_tx = span_tx(99);
  ASSERT_NE(cryptonote::get_transaction_hash(swapped_tx), cryptonote::get_transaction_hash(real_tx));
  cryptonote::block_complete_entry tampered = a_entry;
  tampered.txs[0] = cryptonote::t_serializable_object_to_blob(swapped_tx);

  std::vector<crypto::hash> txs_seen_by_core;
  core.block_hook = [&](const cryptonote::block&, const cryptonote::pool_supplement& txs, cryptonote::block_verification_context&) {
    for (const auto& [id, tx] : txs)
      txs_seen_by_core.push_back(id);
  };

  core.process_spans = false;
  EXPECT_NO_THROW(receive(a, {tampered}));
  EXPECT_TRUE(p2p.was_dropped(a));
  EXPECT_EQ(spans_from(a), 0u);

  core.process_spans = true;
  EXPECT_NO_THROW(receive(b, {a_entry}));
  EXPECT_FALSE(p2p.was_dropped(b));
  EXPECT_EQ(core.blocks_added, (std::vector<crypto::hash>{entry_hash(a_entry)}));
  EXPECT_EQ(txs_seen_by_core, (std::vector<crypto::hash>{cryptonote::get_transaction_hash(real_tx)}));
  EXPECT_EQ(p2p.host_fails, 0);
}

TEST_F(sync_span_test, block_verification_fails)
{
  core.block_hook = [&](const cryptonote::block& blk, const cryptonote::pool_supplement&, cryptonote::block_verification_context& bvc) {
    if (blk.prev_id == parent_a)
      bvc.m_verifivation_failed = true;
  };
  run();
  expect_bad_span_gone(true);
}

TEST_F(sync_span_test, kept_when_stopping)
{
  // shutting down is the one way out that keeps the span
  const auto first = span_entry(10, parent_a, 1);
  const auto second = span_entry(11, entry_hash(first), 4);
  core.block_hook = [&](const cryptonote::block&, const cryptonote::pool_supplement&, cryptonote::block_verification_context&) {
    proto.stop();
  };
  EXPECT_NO_THROW(receive(a, {first, second}));
  EXPECT_EQ(spans_from(a), 1u);
  EXPECT_FALSE(p2p.was_dropped(a));
  EXPECT_EQ(core.blocks_added.size(), 1u);
}

// A peer states its chain height in the handshake and in every timed sync, and nothing proves those
// blocks exist until it sends them. Such a claim must not raise the target height beyond what can
// plausibly exist, must not stay in it once the peer stops answering, and must not keep the node out
// of the synchronized state.
namespace
{
  struct connected_p2p : recording_p2p
  {
    void for_each_connection(std::function<bool(cryptonote::cryptonote_connection_context&, nodetool::peerid_type)> f) override
    {
      for (auto& [id, c] : peers)
        if (!f(*c, 1))
          break;
    }
  };

  struct false_height_test : ::testing::Test
  {
    test_core core;
    cryptonote::t_cryptonote_protocol_handler<test_core> proto{core};
    connected_p2p p2p;
    cryptonote::cryptonote_connection_context liar, out_a, out_b, in_c;
    const uint64_t now = static_cast<uint64_t>(std::time(nullptr));

    false_height_test()
    {
      proto.set_p2p_endpoint(&p2p);
      core.height = 1000;
      core.top_hash = crypto::rand<crypto::hash>();
      core.top_timestamp = now;
      core.target_height = 0;
      core.known_blocks.emplace();
      core.known_blocks->insert(core.top_hash);
      connect(liar, MAKE_IPV4_ADDRESS(10,0,0,9), true);
      connect(out_a, MAKE_IPV4_ADDRESS(10,0,0,1), false);
      connect(out_b, MAKE_IPV4_ADDRESS(10,0,0,2), false);
      connect(in_c, MAKE_IPV4_ADDRESS(10,0,0,3), true);
    }

    void connect(cryptonote::cryptonote_connection_context& c, const epee::net_utils::ipv4_network_address& addr, bool incoming)
    {
      static_cast<epee::net_utils::connection_context_base&>(c) =
          epee::net_utils::connection_context_base{epee::connection_id_t::random(), addr, incoming};
      p2p.peers[c.m_connection_id] = &c;
    }

    // the handshake of a peer that states this chain height and a top block we do not have
    void handshake_claiming(cryptonote::cryptonote_connection_context& from, uint64_t height)
    {
      cryptonote::CORE_SYNC_DATA hshd{};
      hshd.current_height = height;
      hshd.top_id = crypto::rand<crypto::hash>();
      hshd.top_version = cryptonote::get_network_version(core.get_nettype(), height - 1);
      ASSERT_TRUE(proto.process_payload_sync_data(std::move(hshd), from, true));
    }

    // a peer we have synchronized with that is at our height
    void at_our_height(cryptonote::cryptonote_connection_context& c)
    {
      c.m_state = cryptonote::cryptonote_connection_context::state_normal;
      c.m_remote_blockchain_height = core.height;
    }

    void chain_entry(cryptonote::cryptonote_connection_context& from, uint64_t start, uint64_t total, const std::vector<crypto::hash>& ids)
    {
      from.m_state = cryptonote::cryptonote_connection_context::state_synchronizing;
      from.m_last_request_time = std::chrono::steady_clock::now();
      cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::request arg{};
      arg.start_height = start;
      arg.total_height = total;
      arg.m_block_ids = ids;
      const std::string blob = epee::serialization::store_t_to_binary(arg);
      std::string out;
      bool handled = false;
      proto.handle_invoke_map(true, cryptonote::NOTIFY_RESPONSE_CHAIN_ENTRY::ID, epee::strspan<uint8_t>(blob), out, from, handled);
    }

    void request_times_out(cryptonote::cryptonote_connection_context& c)
    {
      c.m_state = cryptonote::cryptonote_connection_context::state_synchronizing;
      c.m_last_request_time = std::chrono::steady_clock::now() - 11min;
      proto.kick_idle_peers();
    }
  };
}

TEST_F(false_height_test, a_claim_raises_the_target_only_as_far_as_is_plausible)
{
  // our top block is new, so at most the margin of 120 blocks can be above it
  handshake_claiming(out_a, 1050);
  EXPECT_EQ(core.target_height, 1050u);
  handshake_claiming(liar, 1000 + 100'000);
  EXPECT_EQ(core.target_height, 1120u);
  EXPECT_EQ(liar.m_state, cryptonote::cryptonote_connection_context::state_synchronizing);
}

TEST_F(false_height_test, the_limit_grows_with_the_time_since_our_top_block)
{
  // two hours without a new block: up to 480 blocks at the fastest block time, plus the margin
  core.top_timestamp = now - 2 * 3600;
  handshake_claiming(out_a, 1500);
  EXPECT_EQ(core.target_height, 1500u);
  handshake_claiming(liar, 1000 + 100'000);
  EXPECT_EQ(core.target_height, 1600u);
}

TEST_F(false_height_test, a_peer_that_leaves_two_requests_unanswered_is_dropped)
{
  handshake_claiming(liar, 1000 + 100'000);
  at_our_height(out_a);
  ASSERT_EQ(core.target_height, 1120u);

  request_times_out(liar);
  EXPECT_FALSE(p2p.was_dropped(liar));
  EXPECT_EQ(liar.m_state, cryptonote::cryptonote_connection_context::state_standby);
  EXPECT_EQ(core.target_height, 1000u); // its claim no longer counts

  request_times_out(liar); // asked again, and again no answer
  EXPECT_TRUE(p2p.was_dropped(liar));
  EXPECT_EQ(p2p.host_fails, 1);
}

TEST_F(false_height_test, a_peer_that_answers_in_between_is_kept)
{
  // a slow peer: one request times out, the next one is answered
  request_times_out(out_a);
  ASSERT_EQ(out_a.m_unanswered_requests, 1u);
  const auto entry = span_entry(1000, core.top_hash, 1);
  core.process_spans = false;
  out_a.m_state = cryptonote::cryptonote_connection_context::state_synchronizing;
  out_a.m_last_request_time = std::chrono::steady_clock::now();
  out_a.m_requested_objects = {entry_hash(entry)};
  cryptonote::NOTIFY_RESPONSE_GET_BLOCKS::request arg{};
  arg.blocks = {entry};
  arg.current_blockchain_height = 1001;
  const std::string blob = epee::serialization::store_t_to_binary(arg);
  std::string out;
  bool handled = false;
  proto.handle_invoke_map(true, cryptonote::NOTIFY_RESPONSE_GET_BLOCKS::ID, epee::strspan<uint8_t>(blob), out, out_a, handled);
  EXPECT_EQ(out_a.m_unanswered_requests, 0u);

  request_times_out(out_a);
  EXPECT_FALSE(p2p.was_dropped(out_a));
  EXPECT_EQ(p2p.host_fails, 0);
}

TEST_F(false_height_test, a_peer_that_claims_more_but_lists_only_blocks_we_have_is_dropped)
{
  // first time: it may have answered from an old block of its own, so ask again from our top
  chain_entry(liar, 999, 1000 + 100'000, {core.top_hash});
  EXPECT_FALSE(p2p.was_dropped(liar));
  EXPECT_TRUE(liar.m_sent_stale_chain);
  EXPECT_EQ(liar.m_callback_request_count.load(), 1u); // asks the chain again from our top

  // the answer to that is no better
  chain_entry(liar, 999, 1000 + 100'000, {core.top_hash});
  EXPECT_TRUE(p2p.was_dropped(liar));
  EXPECT_EQ(p2p.host_fails, 1);
}

TEST_F(false_height_test, outgoing_peers_at_our_height_show_we_are_synchronized)
{
  handshake_claiming(liar, 1000 + 100'000);
  ASSERT_LT(core.height, core.target_height); // the claim alone would keep us "syncing"

  EXPECT_FALSE(proto.tip_confirmed_by_outgoing_peers());
  at_our_height(out_a);
  EXPECT_FALSE(proto.tip_confirmed_by_outgoing_peers()); // one is not enough
  at_our_height(in_c);
  EXPECT_FALSE(proto.tip_confirmed_by_outgoing_peers()); // a peer that connected to us does not count
  at_our_height(out_b);
  EXPECT_TRUE(proto.tip_confirmed_by_outgoing_peers());

  core.top_timestamp = now - 3600; // our top block is old: we may be behind
  EXPECT_FALSE(proto.tip_confirmed_by_outgoing_peers());
}

TEST(ban, add)
{
  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);

  // starts empty
  ASSERT_TRUE(server.get_blocked_hosts().empty());
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));

  // add an IP
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 1);
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));

  // add the same, should not change
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 1);
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));

  // remove an unblocked IP, should not change
  ASSERT_FALSE(server.unblock_host(MAKE_IPV4_ADDRESS(1,2,3,5)));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 1);
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));

  // remove the IP, ends up empty
  ASSERT_TRUE(server.unblock_host(MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 0);
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));

  // remove the IP from an empty list, still empty
  ASSERT_FALSE(server.unblock_host(MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 0);
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));

  // add two for known amounts of time, they're both blocked
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4), 1));
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,5), 3));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 2);
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));
  ASSERT_TRUE(server.unblock_host(MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(server.unblock_host(MAKE_IPV4_ADDRESS(1,2,3,5)));

  // these tests would need to call is_remote_ip_allowed, which is private
#if 0
  // after two seconds, the first IP is unblocked, but not the second yet
  sleep(2);
  ASSERT_TRUE(server.get_blocked_hosts().size() == 1);
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));

  // after two more seconds, the second IP is also unblocked
  sleep(2);
  ASSERT_TRUE(server.get_blocked_hosts().size() == 0);
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));
#endif

  // add an IP again, then re-ban for longer, then shorter
  time_t t;
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4), 2));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 1);
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4), &t));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));
  ASSERT_TRUE(t >= 1);
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4), 9));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 1);
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4), &t));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));
  ASSERT_TRUE(t >= 8);
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4), 5));
  ASSERT_TRUE(server.get_blocked_hosts().size() == 1);
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4), &t));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,5)));
  ASSERT_TRUE(t >= 4);
}

TEST(ban, limit)
{
  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);

  // starts empty
  ASSERT_TRUE(server.get_blocked_hosts().empty());
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4), std::numeric_limits<time_t>::max() - 1));
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS(1,2,3,4), 1));
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS(1,2,3,4)));
}

TEST(ban, subnet)
{
  time_t seconds;
  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);

  ASSERT_TRUE(server.block_subnet(MAKE_IPV4_SUBNET(1,2,3,4,24), 10));
  ASSERT_TRUE(server.get_blocked_subnets().size() == 1);
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,2,3,4), &seconds));
  ASSERT_TRUE(seconds >= 9);
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,2,3,255), &seconds));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,2,3,0), &seconds));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,2,4,0), &seconds));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,2,2,0), &seconds));
  ASSERT_TRUE(server.unblock_subnet(MAKE_IPV4_SUBNET(1,2,3,8,24)));
  ASSERT_TRUE(server.get_blocked_subnets().size() == 0);
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,2,3,255), &seconds));
  ASSERT_FALSE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,2,3,0), &seconds));
  ASSERT_TRUE(server.block_subnet(MAKE_IPV4_SUBNET(1,2,3,4,8), 10));
  ASSERT_TRUE(server.get_blocked_subnets().size() == 1);
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,255,3,255), &seconds));
  ASSERT_TRUE(server.is_host_blocked(MAKE_IPV4_ADDRESS(1,0,3,255), &seconds));
  ASSERT_FALSE(server.unblock_subnet(MAKE_IPV4_SUBNET(1,2,3,8,24)));
  ASSERT_TRUE(server.get_blocked_subnets().size() == 1);
  ASSERT_TRUE(server.block_subnet(MAKE_IPV4_SUBNET(1,2,3,4,8), 10));
  ASSERT_TRUE(server.get_blocked_subnets().size() == 1);
  ASSERT_TRUE(server.unblock_subnet(MAKE_IPV4_SUBNET(1,255,0,0,8)));
  ASSERT_TRUE(server.get_blocked_subnets().size() == 0);
}

TEST(ban, ignores_port)
{
  time_t seconds;
  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);

  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS_PORT(1,2,3,4,5)));
  ASSERT_TRUE(server.block_host(MAKE_IPV4_ADDRESS_PORT(1,2,3,4,5), std::numeric_limits<time_t>::max() - 1));
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS_PORT(1,2,3,4,5)));
  ASSERT_TRUE(is_blocked(server,MAKE_IPV4_ADDRESS_PORT(1,2,3,4,6)));
  ASSERT_TRUE(server.unblock_host(MAKE_IPV4_ADDRESS_PORT(1,2,3,4,5)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS_PORT(1,2,3,4,5)));
  ASSERT_FALSE(is_blocked(server,MAKE_IPV4_ADDRESS_PORT(1,2,3,4,6)));
}

TEST(node_server, bind_same_p2p_port)
{
  struct test_data_t
  {
    test_core pr_core;
    cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol;
    std::unique_ptr<Server> server;

    test_data_t(): cprotocol(pr_core)
    {
      server.reset(new Server(cprotocol));
      cprotocol.set_p2p_endpoint(server.get());
    }
  };

  const auto new_node = []() -> std::unique_ptr<test_data_t> {
    test_data_t *d = new test_data_t;
    return std::unique_ptr<test_data_t>(d);
  };

  const auto init = [](const std::unique_ptr<test_data_t>& server, const char* port) -> bool {
    boost::program_options::options_description desc_options("Command line options");
    boost::program_options::options_description hidden("Hidden options");
    cryptonote::core::init_options(desc_options);
    Server::init_options(desc_options, hidden);

    const char *argv[2] = {nullptr, nullptr};
    boost::program_options::variables_map vm;
    boost::program_options::store(boost::program_options::parse_command_line(1, argv, desc_options), vm);

    vm.find(nodetool::arg_p2p_bind_port.name)->second = boost::program_options::variable_value(std::string(port), false);

    boost::program_options::notify(vm);

    return server->server->init(vm);
  };

  constexpr char port[] = "48080";
  constexpr char port_another[] = "58080";

  const auto node = new_node();
  EXPECT_TRUE(init(node, port));

  EXPECT_FALSE(init(new_node(), port));
  EXPECT_TRUE(init(new_node(), port_another));
}

namespace nodetool {
struct node_server_test_access
{
  static bool handle_remote_peerlist(Server& server, const std::vector<peerlist_entry>& peerlist, const epee::net_utils::connection_context_base& context)
  {
    return server.handle_remote_peerlist(peerlist, context);
  }
  static auto& public_net_server(Server& server)
  {
    return server.m_network_zones.at(epee::net_utils::zone::public_).m_net_server;
  }
  static size_t incoming_connections(Server& server)
  {
    return server.get_incoming_connections_count();
  }
};
}

// `count` distinct public addresses in first_octet.0.0.0/8
static std::vector<nodetool::peerlist_entry> public_peers(uint32_t count, uint8_t first_octet)
{
  std::vector<nodetool::peerlist_entry> peers;
  peers.reserve(count);
  for (uint32_t i = 1; i <= count; ++i)
  {
    nodetool::peerlist_entry pe{};
    pe.adr = MAKE_IPV4_ADDRESS_PORT(first_octet, (i >> 16) & 0xff, (i >> 8) & 0xff, i & 0xff, 19090);
    pe.id = i;
    peers.push_back(pe);
  }
  return peers;
}

TEST(peerlist, oversized_remote_list_is_refused_and_the_gray_list_kept)
{
  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);
  server.add_zone(epee::net_utils::zone::public_);

  const epee::net_utils::connection_context_base ctx{epee::connection_id_t{}, MAKE_IPV4_ADDRESS_PORT(198,51,100,1,19090), false};
  const auto gray_peers = [&] {
    std::vector<nodetool::peerlist_entry> gray, white;
    server.get_peerlist(gray, white);
    return gray;
  };
  constexpr uint32_t max = cryptonote::p2p::MAX_PEERS_IN_HANDSHAKE;

  // the honest maximum is merged
  ASSERT_TRUE(nodetool::node_server_test_access::handle_remote_peerlist(server, public_peers(max, 203), ctx));
  ASSERT_EQ(gray_peers().size(), max);

  // one entry more is refused, and a list long enough to flush the gray list too
  for (const uint32_t count : {max + 1, static_cast<uint32_t>(cryptonote::p2p::LOCAL_GRAY_PEERLIST_LIMIT) + 1000})
  {
    EXPECT_FALSE(nodetool::node_server_test_access::handle_remote_peerlist(server, public_peers(count, 198), ctx)) << count;
    const auto gray = gray_peers();
    EXPECT_EQ(gray.size(), max) << count;
    for (const auto& pe : gray)
      EXPECT_EQ(pe.adr.as<epee::net_utils::ipv4_network_address>().ip() & 0xff, 203u) << pe.adr.str();
  }
}

// One host could fill every inbound slot with sockets that never handshake.

TEST(inbound_limits, ipv6_hosts_are_grouped_by_64)
{
  const auto v6 = [](const char* ip) {
    return epee::net_utils::network_address{epee::net_utils::ipv6_network_address{boost::asio::ip::make_address_v6(ip), 19090}};
  };
  EXPECT_TRUE(nodetool::is_same_host_group(v6("2001:db8:1:2::1"), v6("2001:db8:1:2:ffff::9")));
  EXPECT_FALSE(nodetool::is_same_host_group(v6("2001:db8:1:2::1"), v6("2001:db8:1:3::1")));
  // IPv4-mapped addresses are single IPv4 hosts, not one big /64
  EXPECT_FALSE(nodetool::is_same_host_group(v6("::ffff:198.51.100.1"), v6("::ffff:198.51.100.2")));
  EXPECT_TRUE(nodetool::is_same_host_group(v6("::ffff:198.51.100.1"), v6("::ffff:198.51.100.1")));
  // IPv4 still compares the whole address, and the two families never match
  EXPECT_TRUE(nodetool::is_same_host_group(MAKE_IPV4_ADDRESS_PORT(198,51,100,1,1), MAKE_IPV4_ADDRESS_PORT(198,51,100,1,2)));
  EXPECT_FALSE(nodetool::is_same_host_group(MAKE_IPV4_ADDRESS_PORT(198,51,100,1,1), MAKE_IPV4_ADDRESS_PORT(198,51,100,2,1)));
  EXPECT_FALSE(nodetool::is_same_host_group(MAKE_IPV4_ADDRESS_PORT(198,51,100,1,1), v6("::ffff:198.51.100.1")));
}

namespace {
  // Opens a TCP connection to 127.0.0.1:port from the source address 127.0.0.<host>.
  boost::asio::ip::tcp::socket connect_from(boost::asio::io_context& io, uint8_t host, uint16_t port)
  {
    using boost::asio::ip::tcp;
    tcp::socket sock{io};
    sock.open(tcp::v4());
    sock.bind(tcp::endpoint{boost::asio::ip::make_address_v4("127.0.0." + std::to_string(host)), 0});
    sock.connect(tcp::endpoint{boost::asio::ip::address_v4::loopback(), port});
    return sock;
  }

  // True if the server closes the socket within `timeout`.
  bool closed_by_server(boost::asio::ip::tcp::socket& sock, std::chrono::milliseconds timeout)
  {
    pollfd pfd{sock.native_handle(), POLLIN, 0};
    if (::poll(&pfd, 1, timeout.count()) <= 0)
      return false;
    char c;
    return ::recv(sock.native_handle(), &c, 1, MSG_PEEK | MSG_DONTWAIT) <= 0;
  }

  template <typename F>
  bool wait_for(F&& cond, std::chrono::milliseconds timeout = 5s)
  {
    const auto end = std::chrono::steady_clock::now() + timeout;
    while (!cond())
    {
      if (std::chrono::steady_clock::now() > end)
        return false;
      std::this_thread::sleep_for(10ms);
    }
    return true;
  }
}

TEST(inbound_limits, idle_sockets_are_capped_per_host_and_the_oldest_evicted)
{
  test_core pr_core;
  cryptonote::t_cryptonote_protocol_handler<test_core> cprotocol(pr_core);
  Server server(cprotocol);
  cprotocol.set_p2p_endpoint(&server);

  boost::program_options::options_description desc_options("Command line options");
  boost::program_options::options_description hidden("Hidden options");
  cryptonote::core::init_options(desc_options);
  Server::init_options(desc_options, hidden);
  const char *argv[2] = {nullptr, nullptr};
  boost::program_options::variables_map vm;
  boost::program_options::store(boost::program_options::parse_command_line(1, argv, desc_options), vm);
  constexpr uint16_t port = 48091;
  vm.find(nodetool::arg_p2p_bind_port.name)->second = boost::program_options::variable_value(std::to_string(port), false);
  vm.find(nodetool::arg_p2p_bind_ip.name)->second = boost::program_options::variable_value(std::string("127.0.0.1"), false);
  boost::program_options::notify(vm);
  ASSERT_TRUE(server.init(vm));

  auto& net_server = nodetool::node_server_test_access::public_net_server(server);
  ASSERT_TRUE(net_server.run_server(2, false));
  const auto inbound = [&] { return nodetool::node_server_test_access::incoming_connections(server); };

  boost::asio::io_context io;

  // Mainnet allows as many inbound sockets per host as master nodes per IP, checked before
  // any handshake.
  {
    const size_t per_host = nodetool::max_inbound_per_host(cryptonote::network_type::MAINNET);
    ASSERT_EQ(per_host, static_cast<size_t>(master_nodes::MAX_ALLOWED_MASTERNODES_PER_IP));
    std::vector<boost::asio::ip::tcp::socket> allowed;
    for (size_t i = 0; i < per_host; ++i)
    {
      allowed.push_back(connect_from(io, 2, port));
      ASSERT_TRUE(wait_for([&] { return inbound() == i + 1; })) << i;
    }
    auto extra = connect_from(io, 2, port);
    EXPECT_TRUE(closed_by_server(extra, 5s));
    for (auto& s : allowed)
      EXPECT_FALSE(closed_by_server(s, 200ms));
    EXPECT_EQ(inbound(), per_host);
  }
  ASSERT_TRUE(wait_for([&] { return inbound() == 0; }));

  // Idle sockets from many hosts never exceed the pending cap; the oldest are closed to make
  // room, so a new peer always gets in.
  const size_t max_pending = std::max<size_t>(cryptonote::p2p::DEFAULT_CONNECTIONS_COUNT_IN, nodetool::MIN_PENDING_INBOUND_CONNECTIONS);
  const size_t extra = 8;
  std::vector<boost::asio::ip::tcp::socket> socks;
  for (size_t i = 0; i < max_pending + extra; ++i)
  {
    socks.push_back(connect_from(io, static_cast<uint8_t>(10 + i), port));
    ASSERT_TRUE(wait_for([&] { return inbound() == std::min(i + 1, max_pending); })) << i << ": " << inbound();
  }
  for (size_t i = 0; i < extra; ++i)
    EXPECT_TRUE(closed_by_server(socks[i], 5s)) << i;
  for (size_t i = extra; i < socks.size(); ++i)
    EXPECT_FALSE(closed_by_server(socks[i], 50ms)) << i;
  EXPECT_EQ(inbound(), max_pending);

  socks.clear();
  server.send_stop_signal();
  net_server.server_stop();
}

namespace nodetool { template class node_server<cryptonote::t_cryptonote_protocol_handler<test_core>>; }
namespace cryptonote { template class t_cryptonote_protocol_handler<test_core>; }
