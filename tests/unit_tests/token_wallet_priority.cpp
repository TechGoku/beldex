// Copyright (c) 2026, The Beldex Project
// All rights reserved.
//
// Wallet-side priority resolution for privacy-token operations
// (wallet2::get_fee_percent): with no explicit priority, a token operation
// must resolve to unimportant (100%) regardless of the wallet-wide default
// priority -- its cost is dominated by the consensus-fixed burn/governance
// amounts, and the one-pending-operation-per-token and one-operation-per-
// token-per-block rules leave no fee race for a higher multiplier to win.
// An explicit priority stays honored, and flash stays refused for every
// token type (token operations are not flash-eligible; the daemon enforces
// the same rule in quorumnet's handle_flash).
#include "gtest/gtest.h"
#include "wallet/wallet2.h"
#include "wallet/wallet_errors.h"

namespace
{

constexpr cryptonote::txtype token_types[] = {
    cryptonote::txtype::register_privacy_token, cryptonote::txtype::mint_token,
    cryptonote::txtype::update_token, cryptonote::txtype::burn_token};

constexpr uint64_t percent_of[] = {100, 500, 2500, 12500}; // priorities 1..4

TEST(TokenWalletPriority, DefaultIsUnimportantForTokenOperations)
{
  tools::wallet2 w;
  for (const auto type : token_types)
    for (const uint32_t wallet_default : {0u, 1u, 2u, 3u, 4u, (uint32_t) tools::tx_priority_flash})
    {
      w.set_default_priority(wallet_default);
      EXPECT_EQ(w.get_fee_percent(0 /*no explicit priority*/, type), 100u)
          << "tx type " << (int) type << ", wallet default priority " << wallet_default;
    }
}

TEST(TokenWalletPriority, ExplicitPriorityHonoredButFlashRefused)
{
  tools::wallet2 w;
  for (const auto type : token_types)
  {
    for (uint32_t priority = 1; priority <= 4; ++priority)
      EXPECT_EQ(w.get_fee_percent(priority, type), percent_of[priority - 1])
          << "tx type " << (int) type << ", priority " << priority;
    EXPECT_THROW(w.get_fee_percent(tools::tx_priority_flash, type), tools::error::invalid_priority);
  }
}

} // namespace
