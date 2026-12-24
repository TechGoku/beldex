// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// A ring holds outputs of one kind only: consensus rejects a token member in
// a native ring and a native member in a token ring. Decoy indices are picked
// per kind, so an honest daemon never returns a mismatch, but a lying daemon
// or a ring saved by the old unsegregated picker can. tx_add_fake_output is
// the one place every ring-building path goes through, so it refuses a decoy
// whose kind differs from the real output's, which is always the ring's first
// entry.

#include "gtest/gtest.h"

#include "wallet_accessor_test.h"
#include "ringct/rctOps.h"

namespace
{
  class WalletDecoyKind : public ::testing::Test
  {
  protected:
    void SetUp() override
    {
      w.generate("", "testpass", crypto::secret_key(), true, false);
    }

    // Starts a ring whose real output is of the given kind, at index 1000.
    void start_ring(bool token)
    {
      outs.emplace_back();
      outs.back().emplace_back(real_index, rct::rct2pk(rct::pkGen()), rct::pkGen(),
                               token ? some_token_id() : crypto::null_tid);
    }

    bool add_decoy(uint64_t index, bool token, bool unlocked = true)
    {
      return wallet_accessor_test::add_fake_output(w, outs, index, rct::rct2pk(rct::pkGen()), rct::pkGen(),
                                                   real_index, unlocked, token ? some_token_id() : crypto::null_tid);
    }

    static crypto::token_id some_token_id() { return rct::rct2tid(rct::pkGen()); }

    tools::wallet2 w{cryptonote::network_type::TESTNET, 1, true};
    std::vector<std::vector<tools::wallet2::get_outs_entry>> outs;
    const uint64_t real_index = 1000;
  };

  TEST_F(WalletDecoyKind, native_ring_refuses_a_token_decoy)
  {
    start_ring(/*token=*/false);
    EXPECT_FALSE(add_decoy(1, /*token=*/true));
    EXPECT_EQ(outs.back().size(), 1u);
    EXPECT_TRUE(add_decoy(2, /*token=*/false));
    EXPECT_EQ(outs.back().size(), 2u);
  }

  TEST_F(WalletDecoyKind, token_ring_refuses_a_native_decoy)
  {
    start_ring(/*token=*/true);
    EXPECT_FALSE(add_decoy(1, /*token=*/false));
    EXPECT_EQ(outs.back().size(), 1u);
    EXPECT_TRUE(add_decoy(2, /*token=*/true));
    EXPECT_EQ(outs.back().size(), 2u);
  }

  // The earlier refusals still apply, in either kind of ring.
  TEST_F(WalletDecoyKind, locked_real_and_duplicate_decoys_are_still_refused)
  {
    start_ring(/*token=*/true);
    EXPECT_FALSE(add_decoy(1, /*token=*/true, /*unlocked=*/false));
    EXPECT_FALSE(add_decoy(real_index, /*token=*/true));
    EXPECT_EQ(outs.back().size(), 1u);

    const auto decoy = std::make_tuple(uint64_t{2}, rct::rct2pk(rct::pkGen()), rct::pkGen(), some_token_id());
    EXPECT_TRUE(wallet_accessor_test::add_fake_output(w, outs, std::get<0>(decoy), std::get<1>(decoy), std::get<2>(decoy),
                                                      real_index, true, std::get<3>(decoy)));
    EXPECT_FALSE(wallet_accessor_test::add_fake_output(w, outs, std::get<0>(decoy), std::get<1>(decoy), std::get<2>(decoy),
                                                       real_index, true, std::get<3>(decoy)));
    EXPECT_EQ(outs.back().size(), 2u);
  }

  // Each ring is judged by its own real output: a token ring and a native
  // ring in the same transaction each accept only their own kind.
  TEST_F(WalletDecoyKind, mixed_transaction_keeps_each_ring_homogeneous)
  {
    start_ring(/*token=*/true);
    EXPECT_TRUE(add_decoy(1, /*token=*/true));
    start_ring(/*token=*/false);
    EXPECT_FALSE(add_decoy(1, /*token=*/true));
    EXPECT_TRUE(add_decoy(2, /*token=*/false));
    EXPECT_EQ(outs[0].size(), 2u);
    EXPECT_EQ(outs[1].size(), 2u);
  }
}
