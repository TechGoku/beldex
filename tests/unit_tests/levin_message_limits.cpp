// Limits on what an unauthenticated P2P peer can make a node buffer and decode.
//
// The binary portable-storage format bounds an array's element count only by the bytes left, but an
// empty section costs one wire byte and tens of bytes of heap, so one large Levin message of empty
// entries used to allocate many times its size and could kill a node. Two layers close that:
//  - the Levin handler applies LEVIN_INITIAL_MAX_PACKET_SIZE (256 KB) until the connection's
//    handshake completes, then the configured limit (100 MB);
//  - every message parsed off a Levin connection is decoded with levin_parse_limits, capping the
//    sections, fields and strings one parse may create.
// These tests check both layers, and that honest messages (a handshake response with a full
// peerlist, a large block span carrying flash metadata) stay well inside them.

#include "gtest/gtest.h"

#include <memory>
#include <string>
#include <vector>

#include "cryptonote_basic/connection_context.h"
#include "cryptonote_protocol/cryptonote_protocol_defs.h"
#include "epee/net/levin_protocol_handler_async.h"
#include "epee/storages/levin_abstract_invoke2.h"
#include "epee/storages/portable_storage.h"
#include "epee/storages/portable_storage_template_helper.h"
#include "p2p/p2p_protocol_defs.h"

namespace
{

using epee::serialization::parse_limits;
using epee::serialization::portable_storage;
using epee::serialization::section;
using epee::net_utils::levin_parse_limits;

// ── parser ────────────────────────────────────────────────────────────────────────────────────

// A blob whose root holds one array of `n` empty sections: one wire byte per element.
std::string empty_section_array(size_t n)
{
  portable_storage ps;
  auto* arr = ps.make_array_t<section>("a", nullptr);
  arr->resize(n);
  std::string blob;
  EXPECT_TRUE(ps.store_to_binary(blob));
  return blob;
}

bool parses(const std::string& blob, const parse_limits& limits)
{
  portable_storage ps;
  return ps.load_from_binary(blob, limits);
}

} // namespace

// The attack shape: an array of empty sections. The root section counts too, so the cap admits
// 65535 array elements and refuses 65536. Without limits (every non-P2P caller) it still parses.
TEST(LevinMessageLimits, EmptySectionArrayIsCappedAtTheLevinLimit)
{
  ASSERT_EQ(levin_parse_limits.max_sections, 65536u);
  const std::string at_cap = empty_section_array(65535);
  const std::string over_cap = empty_section_array(65536);
  EXPECT_TRUE(parses(at_cap, levin_parse_limits));
  EXPECT_FALSE(parses(over_cap, levin_parse_limits));
  EXPECT_TRUE(parses(over_cap, parse_limits{}));
}

// Each named entry in any section counts as one field.
TEST(LevinMessageLimits, FieldCapCountsNamedEntries)
{
  portable_storage ps;
  for (int i = 0; i < 4; ++i)
    ps.set_value("f" + std::to_string(i), uint8_t(i), nullptr);
  std::string blob;
  ASSERT_TRUE(ps.store_to_binary(blob));
  EXPECT_TRUE(parses(blob, parse_limits{0, 4, 0}));
  EXPECT_FALSE(parses(blob, parse_limits{0, 3, 0}));
}

// String values count, as plain values and as array elements; field names do not.
TEST(LevinMessageLimits, StringCapCountsValuesAndArrayElements)
{
  portable_storage ps;
  ps.set_value("long_field_name_not_a_string_value", std::string{"one"}, nullptr);
  auto* arr = ps.make_array_t<std::string>("strings", nullptr);
  arr->push_back("");
  arr->push_back("");
  std::string blob;
  ASSERT_TRUE(ps.store_to_binary(blob));
  EXPECT_TRUE(parses(blob, parse_limits{0, 0, 3}));
  EXPECT_FALSE(parses(blob, parse_limits{0, 0, 2}));
}

// Nested sections count toward the section cap, the root included.
TEST(LevinMessageLimits, SectionCapCountsTheRootAndNestedSections)
{
  portable_storage ps;
  ps.open_section("child", nullptr, true);
  std::string blob;
  ASSERT_TRUE(ps.store_to_binary(blob));
  EXPECT_TRUE(parses(blob, parse_limits{2, 0, 0}));
  EXPECT_FALSE(parses(blob, parse_limits{1, 0, 0}));
}

// A large honest block span: 100 blocks of 100 txs, every tx with flash metadata (the most
// object-heavy honest payload). It parses with the Levin caps.
TEST(LevinMessageLimits, HonestBlockSpanWithFlashMetadataParses)
{
  cryptonote::NOTIFY_RESPONSE_GET_BLOCKS::request req{};
  req.current_blockchain_height = 1000;
  for (int b = 0; b < 100; ++b)
  {
    cryptonote::block_complete_entry bce{};
    bce.block.assign(2000, 'b');
    for (int t = 0; t < 100; ++t)
    {
      bce.txs.emplace_back(1500, 't');
      cryptonote::serializable_flash_metadata fm{};
      fm.height = 900 + b;
      fm.quorum.assign(10, 1);
      fm.position.assign(10, 2);
      fm.signature.resize(10);
      bce.flashes.push_back(std::move(fm));
    }
    req.blocks.push_back(std::move(bce));
  }
  std::string blob;
  ASSERT_TRUE(epee::serialization::store_t_to_binary(req, blob));

  portable_storage ps;
  ASSERT_TRUE(ps.load_from_binary(blob, levin_parse_limits));
  cryptonote::NOTIFY_RESPONSE_GET_BLOCKS::request back{};
  ASSERT_TRUE(back.load(ps));
  EXPECT_EQ(back.blocks.size(), 100u);
  EXPECT_EQ(back.blocks.back().txs.size(), 100u);
  EXPECT_EQ(back.blocks.back().flashes.size(), 100u);
}

// The largest honest message on a not-yet-handshaked connection is the handshake response with a
// full peerlist. It fits the pre-handshake packet limit with a wide margin, and parses with the caps.
TEST(LevinMessageLimits, HonestHandshakeResponseFitsThePreHandshakeLimit)
{
  nodetool::COMMAND_HANDSHAKE::response rsp{};
  rsp.node_data.my_port = 19090;
  rsp.node_data.peer_id = 0x1234567890abcdefULL;
  rsp.payload_data.current_height = 3000000;
  for (uint64_t h = 0; h < 50; ++h)
  {
    rsp.payload_data.flash_blocks.push_back(2999950 + h);
    rsp.payload_data.flash_hash.emplace_back();
  }
  for (uint32_t i = 0; i < cryptonote::p2p::DEFAULT_PEERS_IN_HANDSHAKE; ++i)
  {
    nodetool::peerlist_entry pe{};
    pe.adr = epee::net_utils::network_address{epee::net_utils::ipv4_network_address{0x0a000000u + i, 19090}};
    pe.id = 1000 + i;
    pe.last_seen = 1700000000 + i;
    pe.pruning_seed = 0;
    rsp.local_peerlist_new.push_back(pe);
  }
  std::string blob;
  ASSERT_TRUE(epee::serialization::store_t_to_binary(rsp, blob));
  EXPECT_LT(blob.size() + sizeof(epee::levin::bucket_head2), size_t{LEVIN_INITIAL_MAX_PACKET_SIZE} / 4)
      << "handshake response is " << blob.size() << " bytes";

  portable_storage ps;
  ASSERT_TRUE(ps.load_from_binary(blob, levin_parse_limits));
  nodetool::COMMAND_HANDSHAKE::response back{};
  ASSERT_TRUE(back.load(ps));
  EXPECT_EQ(back.local_peerlist_new.size(), cryptonote::p2p::DEFAULT_PEERS_IN_HANDSHAKE);
}

// ── Levin handler: pre-handshake packet limit ─────────────────────────────────────────────────

namespace
{

// A connection context that tracks the handshake the way cryptonote_connection_context does.
struct hs_context : epee::net_utils::connection_context_base
{
  bool handshake_done = false;
  bool handshake_complete() const noexcept { return handshake_done; }
};

// Marks the handshake complete when it sees the "handshake" command, as the P2P layer does when a
// handshake succeeds; counts everything else.
struct hs_commands_handler : epee::levin::levin_commands_handler<hs_context>
{
  static constexpr int handshake_cmd = 1001;
  size_t notifies = 0;
  int invoke(int, const epee::span<const uint8_t>, std::string&, hs_context&) override { return 1; }
  int notify(int command, const epee::span<const uint8_t>, hs_context& ctx) override
  {
    ++notifies;
    if (command == handshake_cmd)
      ctx.handshake_done = true;
    return 1;
  }
  void callback(hs_context&) override {}
  void on_connection_new(hs_context&) override {}
  void on_connection_close(hs_context&) override {}
};

class hs_endpoint : public epee::net_utils::i_service_endpoint
{
public:
  explicit hs_endpoint(boost::asio::io_service& io) : m_io{io} {}
  bool do_send(epee::shared_sv) override { return true; }
  bool close() override { return true; }
  bool send_done() override { return true; }
  bool call_run_once_service_io() override { return true; }
  bool request_callback() override { return true; }
  boost::asio::io_service& get_io_service() override { return m_io; }
  bool add_ref() override { return true; }
  bool release() override { return true; }
private:
  boost::asio::io_service& m_io;
};

std::string levin_notify_head(int command, uint64_t body_size)
{
  epee::levin::bucket_head2 h{};
  h.m_signature = SWAP64LE(LEVIN_SIGNATURE);
  h.m_cb = SWAP64LE(body_size);
  h.m_have_to_return_data = false;
  h.m_command = SWAP32LE(command);
  h.m_return_code = SWAP32LE(LEVIN_OK);
  h.m_flags = SWAP32LE(LEVIN_PACKET_REQUEST);
  h.m_protocol_version = SWAP32LE(LEVIN_PROTOCOL_VER_1);
  return std::string(reinterpret_cast<const char*>(&h), sizeof(h));
}

class LevinPreHandshakeLimit : public ::testing::Test
{
protected:
  static constexpr uint64_t configured_limit = 100'000'000;

  LevinPreHandshakeLimit()
  {
    m_handler = new hs_commands_handler();
    m_config.set_handler(m_handler, [](epee::levin::levin_commands_handler<hs_context>* h) { delete h; });
    m_config.m_max_packet_size = configured_limit;
    m_conn = std::make_unique<epee::levin::async_protocol_handler<hs_context>>(&m_endpoint, m_config, m_ctx);
    EXPECT_TRUE(m_conn->after_init_connection());
  }

  // The Levin config's destructor is not noexcept; gtest's fixture base requires one that is.
  ~LevinPreHandshakeLimit() noexcept override { m_conn.reset(); }

  bool recv(const std::string& data) { return m_conn->handle_recv(data.data(), data.size()); }

  boost::asio::io_service m_io;
  hs_endpoint m_endpoint{m_io};
  epee::levin::async_protocol_handler_config<hs_context> m_config;
  hs_commands_handler* m_handler;
  hs_context m_ctx;
  std::unique_ptr<epee::levin::async_protocol_handler<hs_context>> m_conn;
};

} // namespace

TEST(LevinMessageLimits, OnlyHandshakeTrackingContextsGetTheSmallLimit)
{
  static_assert(epee::levin::detail::has_handshake_complete<cryptonote::cryptonote_connection_context>);
  static_assert(epee::levin::detail::has_handshake_complete<hs_context>);
  static_assert(!epee::levin::detail::has_handshake_complete<epee::net_utils::connection_context_base>);
  cryptonote::cryptonote_connection_context ctx;
  EXPECT_FALSE(ctx.handshake_complete());
  ctx.m_state = cryptonote::cryptonote_connection_context::state_synchronizing;
  EXPECT_TRUE(ctx.handshake_complete());
}

// Before the handshake, a header announcing more than 256 KB drops the connection.
TEST_F(LevinPreHandshakeLimit, OversizedPacketBeforeHandshakeIsRejected)
{
  EXPECT_FALSE(recv(levin_notify_head(2002, LEVIN_INITIAL_MAX_PACKET_SIZE + 1)));
  EXPECT_EQ(m_handler->notifies, 0u);
}

// A packet of exactly 256 KB before the handshake is accepted and delivered.
TEST_F(LevinPreHandshakeLimit, PacketAtTheLimitBeforeHandshakeIsAccepted)
{
  const uint64_t body = LEVIN_INITIAL_MAX_PACKET_SIZE - sizeof(epee::levin::bucket_head2);
  EXPECT_TRUE(recv(levin_notify_head(2002, body) + std::string(body, 'x')));
  EXPECT_EQ(m_handler->notifies, 1u);
}

// Raw data beyond 256 KB in one read before the handshake also drops the connection.
TEST_F(LevinPreHandshakeLimit, OversizedReadBeforeHandshakeIsRejected)
{
  EXPECT_FALSE(recv(std::string(LEVIN_INITIAL_MAX_PACKET_SIZE + 1, 'x')));
}

// After the handshake the configured limit applies again.
TEST_F(LevinPreHandshakeLimit, LargePacketAfterHandshakeIsAccepted)
{
  m_ctx.handshake_done = true;
  EXPECT_TRUE(recv(levin_notify_head(2002, 10'000'000)));
}

// A handshake handled earlier in the same read raises the limit for the next packet in that read.
TEST_F(LevinPreHandshakeLimit, HandshakeInTheSameReadRaisesTheLimit)
{
  const std::string data = levin_notify_head(hs_commands_handler::handshake_cmd, 4) + "ping" +
                           levin_notify_head(2002, 10'000'000);
  EXPECT_TRUE(recv(data));
  EXPECT_TRUE(m_ctx.handshake_done);
  EXPECT_EQ(m_handler->notifies, 1u);
}

// Without the handshake, the same back-to-back read is rejected at the second header.
TEST_F(LevinPreHandshakeLimit, SecondLargePacketWithoutHandshakeIsRejected)
{
  const std::string data = levin_notify_head(2002, 4) + "ping" + levin_notify_head(2002, 10'000'000);
  EXPECT_FALSE(recv(data));
  EXPECT_EQ(m_handler->notifies, 1u);
}
