// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// Uptime proofs (relayed over P2P with no handshake needed), quorumnet messages and bt-encoded RPC
// bodies were decoded with oxenc, whose decoder, skip functions and value destructor recurse once
// per nested list/dict. A proof of tens of thousands of 'l' bytes exhausted the stack and killed
// the daemon. tools::check_bt_depth now walks the data iteratively first and refuses more than
// BT_MAX_DEPTH levels; a received proof must also have plausible sizes before it is decoded.

#include "gtest/gtest.h"

#include <pthread.h>
#include <functional>
#include <string>

#include "common/bt_depth.h"
#include "cryptonote_core/uptime_proof.h"

using oxenc::bt_deserialize_invalid;
using tools::BT_MAX_DEPTH;
using tools::check_bt_depth;

namespace {

std::string lists(size_t depth, bool closed = true)
{
  return std::string(depth, 'l') + (closed ? std::string(depth, 'e') : std::string{});
}

std::string dicts(size_t depth, bool closed = true)
{
  std::string s;
  for (size_t i = 0; i < depth; i++) s += "d1:a";
  s += "i1e";
  if (closed) s += std::string(depth, 'e');
  return s;
}

std::string mixed(size_t depth)
{
  std::string s;
  for (size_t i = 0; i < depth; i++) s += (i % 2) ? "l" : "d1:k";
  s += "i0e";
  for (size_t i = depth; i-- > 0; ) s += "e";
  return s;
}

std::string honest_proof()
{
  uptime_proof::Proof p;
  p.version = {7, 0, 4};
  p.storage_server_version = {2, 1, 0};
  p.belnet_version = {0, 9, 11};
  p.timestamp = 1766600000;
  p.public_ip = 0x0100007f;
  p.storage_https_port = 22021;
  p.storage_omq_port = 22020;
  p.qnet_port = 19095;
  crypto::secret_key ignored;
  crypto::generate_keys(p.pubkey, ignored);
  for (size_t i = 0; i < sizeof(p.pubkey_ed25519.data); i++) p.pubkey_ed25519.data[i] = static_cast<unsigned char>(i + 1);
  return oxenc::bt_serialize(p.bt_encode_uptime_proof());
}

// Runs `f` on a thread with a 512 KiB stack, the size where deep nesting crashed macOS builds.
void on_small_stack(const std::function<void()>& f)
{
  struct ctx { const std::function<void()>* f; };
  ctx c{&f};
  pthread_attr_t attr;
  ASSERT_EQ(pthread_attr_init(&attr), 0);
  ASSERT_EQ(pthread_attr_setstacksize(&attr, 512 * 1024), 0);
  pthread_t t;
  ASSERT_EQ(pthread_create(&t, &attr, [](void* p) -> void* { (*static_cast<ctx*>(p)->f)(); return nullptr; }, &c), 0);
  pthread_join(t, nullptr);
  pthread_attr_destroy(&attr);
}

}

TEST(BtDepthLimits, honest_proof_passes_and_round_trips)
{
  const std::string bt = honest_proof();
  EXPECT_LT(bt.size(), 400u);
  EXPECT_NO_THROW(check_bt_depth(bt));
  uptime_proof::Proof p{bt};
  EXPECT_EQ(p.qnet_port, 19095);
  EXPECT_EQ(p.version[0], 7);
}

TEST(BtDepthLimits, depth_at_the_limit_is_accepted)
{
  EXPECT_NO_THROW(check_bt_depth(lists(10)));
  EXPECT_NO_THROW(check_bt_depth(lists(BT_MAX_DEPTH)));
  EXPECT_NO_THROW(check_bt_depth(dicts(BT_MAX_DEPTH)));
  EXPECT_NO_THROW(check_bt_depth(mixed(BT_MAX_DEPTH)));
}

TEST(BtDepthLimits, one_level_too_deep_is_refused)
{
  EXPECT_THROW(check_bt_depth(lists(BT_MAX_DEPTH + 1)), bt_deserialize_invalid);
  EXPECT_THROW(check_bt_depth(dicts(BT_MAX_DEPTH + 1)), bt_deserialize_invalid);
  EXPECT_THROW(check_bt_depth(mixed(BT_MAX_DEPTH + 1)), bt_deserialize_invalid);
}

// The reported attack shapes: 'd1:a' then tens of thousands of 'l', closed or not.
TEST(BtDepthLimits, attack_depths_are_refused)
{
  for (size_t depth : {1000, 100000, 1000000})
  {
    EXPECT_THROW(check_bt_depth(lists(depth)), bt_deserialize_invalid) << depth;
    EXPECT_THROW(check_bt_depth(lists(depth, false)), bt_deserialize_invalid) << depth;
    EXPECT_THROW(check_bt_depth(dicts(depth, false)), bt_deserialize_invalid) << depth;
    EXPECT_THROW(check_bt_depth("d1:a" + std::string(depth, 'l')), bt_deserialize_invalid) << depth;
  }
  EXPECT_THROW(check_bt_depth(mixed(100000)), bt_deserialize_invalid);
}

TEST(BtDepthLimits, string_contents_are_not_counted)
{
  const std::string payload(1000, 'l');
  EXPECT_NO_THROW(check_bt_depth("d1:s1000:" + payload + "e"));
  EXPECT_NO_THROW(check_bt_depth("l4:dddd4:eeeee"));
}

TEST(BtDepthLimits, data_that_is_not_bt_encoded_is_refused)
{
  for (std::string bad : {"x", "i12", "5:ab", "e", "le" "e", "3ab", "99999999999999999999:a"})
    EXPECT_THROW(check_bt_depth(bad), bt_deserialize_invalid) << bad;
  EXPECT_NO_THROW(check_bt_depth(""));
}

// Proof(string) checks the depth itself, so the decoder never sees deep data, even on a small stack.
TEST(BtDepthLimits, deep_proof_throws_instead_of_crashing_on_a_small_stack)
{
  bool threw_all = true;
  on_small_stack([&] {
    for (const std::string& bad : {"d1:a" + std::string(100000, 'l'), lists(1000000), dicts(100000)})
    {
      try { uptime_proof::Proof p{bad}; threw_all = false; }
      catch (const std::exception&) {}
    }
  });
  EXPECT_TRUE(threw_all);
}

TEST(BtDepthLimits, received_proof_sizes_are_checked_before_decoding)
{
  cryptonote::NOTIFY_BTENCODED_UPTIME_PROOF::request req;
  req.proof = honest_proof();
  req.sig.assign(sizeof(crypto::signature), '\0');
  req.ed_sig.assign(sizeof(crypto::ed25519_signature), '\0');
  EXPECT_TRUE(uptime_proof::request_sizes_ok(req));

  auto big = req;
  big.proof.assign(uptime_proof::MAX_SERIALIZED_SIZE, 'x');
  EXPECT_TRUE(uptime_proof::request_sizes_ok(big));
  big.proof.push_back('x');
  EXPECT_FALSE(uptime_proof::request_sizes_ok(big));

  auto short_sig = req;
  short_sig.sig.pop_back();
  EXPECT_FALSE(uptime_proof::request_sizes_ok(short_sig));
  auto long_ed = req;
  long_ed.ed_sig.push_back('\0');
  EXPECT_FALSE(uptime_proof::request_sizes_ok(long_ed));
}
