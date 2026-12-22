// Copyright (c) 2026, The Beldex Project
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

// Coinbase master node payouts that round down to 0. A 0 payout listed before a non-zero one
// used to be written in place by construct_miner_tx while the checker (validate_miner_tx) only
// walks the non-zero payouts, so every coinbase for that block leader was rejected.

#include "gtest/gtest.h"

#include <optional>
#include <vector>

#include "beldex_economy.h"
#include "cryptonote_basic/account.h"
#include "cryptonote_config.h"
#include "cryptonote_core/cryptonote_tx_utils.h"
#include "cryptonote_core/master_node_list.h"

using cryptonote::account_public_address;
using cryptonote::hf;

namespace
{
  constexpr uint64_t HEIGHT      = 5000;
  constexpr uint64_t GENERATED   = 100'000'000 * beldex::COIN;
  constexpr uint64_t REQUIREMENT = 10'000 * beldex::COIN;
  constexpr uint64_t SP          = cryptonote::old::STAKING_PORTIONS;
  constexpr uint64_t R           = beldex::MN_REWARD_HF17_POS;
  constexpr uint64_t GOVERNANCE  = 3 * beldex::COIN;
  constexpr hf BEFORE_FORK       = hf::hf21_bulletproof_plus;
  constexpr hf FROM_FORK         = cryptonote::feature::NO_ZERO_MN_COINBASE_PAYOUTS;

  static_assert(BEFORE_FORK < FROM_FORK);

  account_public_address new_address()
  {
    cryptonote::account_base acc;
    acc.generate();
    return acc.get_keys().m_account_address;
  }

  struct contributor
  {
    account_public_address address;
    uint64_t amount;
  };

  // A master node with these contributors (the first is the operator), paid out exactly as the
  // chain does it (master_node_info_to_payout).
  master_nodes::payout node_payout(std::vector<contributor> const &contributors, uint64_t operator_portions = 0)
  {
    master_nodes::master_node_info info{};
    info.staking_requirement   = REQUIREMENT;
    info.portions_for_operator = operator_portions;
    info.operator_address      = contributors.front().address;
    for (auto const &c : contributors)
    {
      master_nodes::master_node_info::contributor_t entry{};
      entry.address = c.address;
      entry.amount  = c.amount;
      info.contributors.push_back(entry);
    }
    crypto::public_key key;
    crypto::secret_key sec;
    crypto::generate_keys(key, sec);
    return master_nodes::master_node_info_to_payout(key, info);
  }

  std::vector<uint64_t> split(master_nodes::payout const &p, uint64_t total)
  {
    return cryptonote::distribute_reward_by_portions(p.payouts, total, true);
  }

  // The output key the checker expects for `address` at coinbase position `index`.
  crypto::public_key expected_key(account_public_address const &address, size_t index)
  {
    crypto::public_key key{};
    EXPECT_TRUE(cryptonote::get_deterministic_output_key(address, cryptonote::get_deterministic_keypair_from_height(HEIGHT), index, key));
    return key;
  }

  bool output_matches(cryptonote::transaction const &tx, size_t index, account_public_address const &address, uint64_t amount, bool allow_one_off)
  {
    if (index >= tx.vout.size()) return false;
    uint64_t const have = tx.vout[index].amount;
    uint64_t const diff = have > amount ? have - amount : amount - have;
    if (allow_one_off ? diff > 1 : diff != 0) return false;
    auto const *out = std::get_if<cryptonote::txout_to_key>(&tx.vout[index].target);
    return out && out->key == expected_key(address, index);
  }

  struct payouts_to_check
  {
    std::optional<master_nodes::payout> producer; // alternative-round producer paid the fee
    uint64_t producer_reward = 0;
    master_nodes::payout leader;
    uint64_t leader_reward = 0;
    size_t first_mn_output = 0; // 1 when a PoW miner output comes first
    bool governance        = true;
  };

  // The master node coinbase walk of validate_miner_tx before NO_ZERO_MN_COINBASE_PAYOUTS (code
  // unchanged by the fix): every payout is counted, only non-zero payouts are checked and move
  // the output position, the amount may be one off.
  bool old_rule_accepts(cryptonote::transaction const &tx, payouts_to_check const &c)
  {
    size_t expected = c.first_mn_output + c.leader.payouts.size() + c.governance + (c.producer ? c.producer->payouts.size() : 0);
    if (tx.vout.size() != expected) return false;
    size_t index = c.first_mn_output;
    auto walk = [&](master_nodes::payout const &p, uint64_t total) {
      auto amounts = split(p, total);
      for (size_t i = 0; i < p.payouts.size(); i++)
        if (amounts[i])
        {
          if (!output_matches(tx, index, p.payouts[i].address, amounts[i], true)) return false;
          index++;
        }
      return true;
    };
    if (c.producer && !walk(*c.producer, c.producer_reward)) return false;
    return walk(c.leader, c.leader_reward);
  }

  // The rule from NO_ZERO_MN_COINBASE_PAYOUTS: exactly the shared list, each payout at its own position.
  bool new_rule_accepts(cryptonote::transaction const &tx, payouts_to_check const &c)
  {
    auto payouts = cryptonote::master_node_coinbase_payouts(FROM_FORK, c.producer ? &*c.producer : nullptr, c.producer_reward, c.leader, c.leader_reward, true);
    if (tx.vout.size() != c.first_mn_output + payouts.size() + c.governance) return false;
    size_t index = c.first_mn_output;
    for (auto const &p : payouts)
      if (!output_matches(tx, index++, p.address, p.amount, false)) return false;
    return true;
  }

  cryptonote::transaction build_pos(hf version, master_nodes::payout const &producer, master_nodes::payout const &leader, uint64_t fee, bool governance = true)
  {
    auto ctx = cryptonote::beldex_miner_tx_context::POS_block(cryptonote::FAKECHAIN, producer, leader);
    ctx.batched_governance = governance ? GOVERNANCE : 0;
    cryptonote::transaction tx;
    EXPECT_TRUE(cryptonote::construct_miner_tx(HEIGHT, 300000, GENERATED, 1000, fee, tx, ctx, {}, version));
    return tx;
  }

  cryptonote::transaction build_pow(hf version, account_public_address const &miner, master_nodes::payout const &leader, uint64_t fee)
  {
    auto ctx = cryptonote::beldex_miner_tx_context::miner_block(cryptonote::FAKECHAIN, miner, leader);
    ctx.batched_governance = GOVERNANCE;
    cryptonote::transaction tx;
    EXPECT_TRUE(cryptonote::construct_miner_tx(HEIGHT, 300000, GENERATED, 1000, fee, tx, ctx, {}, version));
    return tx;
  }

  std::vector<uint64_t> amounts(cryptonote::transaction const &tx)
  {
    std::vector<uint64_t> result;
    for (auto const &out : tx.vout) result.push_back(out.amount);
    return result;
  }

  struct attack_node
  {
    account_public_address a = new_address(), b = new_address(), c = new_address();
    // The mainnet tiny-stake case: operator stakes all but 2,700 atomic units, then 1,000 and 1,700.
    master_nodes::payout payout = node_payout({{a, REQUIREMENT - 2700}, {b, 1000}, {c, 1700}});
  };
}

TEST(CoinbaseZeroPayouts, TinyStakesGiveAZeroBeforeANonZeroShare)
{
  attack_node n;
  EXPECT_EQ(split(n.payout, R), (std::vector<uint64_t>{R - 1, 0, 1}));
}

TEST(CoinbaseZeroPayouts, OperatorFeeJustUnder100PercentGivesTheSameSplit)
{
  // BELDEXAC-1364: normal stakes, fee of 100% minus 8,000,000,000 portions.
  auto a = new_address(), b = new_address(), c = new_address();
  auto p = node_payout({{a, 2500 * beldex::COIN}, {b, 2500 * beldex::COIN}, {c, 5000 * beldex::COIN}}, SP - 8'000'000'000);
  EXPECT_EQ(split(p, R), (std::vector<uint64_t>{R - 1, 0, 1}));
}

TEST(CoinbaseZeroPayouts, SharedListPutsZerosLastBeforeTheFork)
{
  attack_node n;
  auto list = cryptonote::master_node_coinbase_payouts(BEFORE_FORK, nullptr, 0, n.payout, R, true);
  ASSERT_EQ(list.size(), 3u);
  EXPECT_EQ(list[0].address, n.a); EXPECT_EQ(list[0].amount, R - 1);
  EXPECT_EQ(list[1].address, n.c); EXPECT_EQ(list[1].amount, 1u);
  EXPECT_EQ(list[2].address, n.b); EXPECT_EQ(list[2].amount, 0u);
}

TEST(CoinbaseZeroPayouts, SharedListDropsZerosFromTheFork)
{
  attack_node n;
  auto list = cryptonote::master_node_coinbase_payouts(FROM_FORK, nullptr, 0, n.payout, R, true);
  ASSERT_EQ(list.size(), 2u);
  EXPECT_EQ(list[0].address, n.a);
  EXPECT_EQ(list[1].address, n.c);
}

TEST(CoinbaseZeroPayouts, SharedListKeepsContributorOrderWithoutZeros)
{
  auto a = new_address(), b = new_address(), c = new_address(), d = new_address();
  auto p = node_payout({{a, 4000 * beldex::COIN}, {b, 3000 * beldex::COIN}, {c, 2000 * beldex::COIN}, {d, 1000 * beldex::COIN}});
  for (hf v : {BEFORE_FORK, FROM_FORK})
  {
    auto list = cryptonote::master_node_coinbase_payouts(v, nullptr, 0, p, R, true);
    auto want = split(p, R);
    ASSERT_EQ(list.size(), 4u);
    for (size_t i = 0; i < 4; i++)
    {
      EXPECT_EQ(list[i].address, p.payouts[i].address);
      EXPECT_EQ(list[i].amount, want[i]);
    }
  }
}

TEST(CoinbaseZeroPayouts, SharedListOrdersProducerThenLeaderThenZeros)
{
  attack_node n;
  auto p1 = new_address(), p0 = new_address();
  auto producer = node_payout({{p1, REQUIREMENT - 100}, {p0, 100}});
  uint64_t const fee = beldex::COIN;
  ASSERT_EQ(split(producer, fee), (std::vector<uint64_t>{fee, 0}));

  auto before = cryptonote::master_node_coinbase_payouts(BEFORE_FORK, &producer, fee, n.payout, R, true);
  ASSERT_EQ(before.size(), 5u);
  EXPECT_EQ(before[0].address, p1);
  EXPECT_EQ(before[1].address, n.a);
  EXPECT_EQ(before[2].address, n.c);
  EXPECT_EQ(before[3].address, p0);  EXPECT_EQ(before[3].amount, 0u);
  EXPECT_EQ(before[4].address, n.b); EXPECT_EQ(before[4].amount, 0u);

  auto from = cryptonote::master_node_coinbase_payouts(FROM_FORK, &producer, fee, n.payout, R, true);
  ASSERT_EQ(from.size(), 3u);
  EXPECT_EQ(from[0].address, p1);
  EXPECT_EQ(from[1].address, n.a);
  EXPECT_EQ(from[2].address, n.c);
}

TEST(CoinbaseZeroPayouts, PosLeaderBlockBeforeTheForkPassesTheUnchangedChecker)
{
  attack_node n;
  auto tx = build_pos(BEFORE_FORK, n.payout, n.payout, 0);
  EXPECT_EQ(amounts(tx), (std::vector<uint64_t>{R - 1, 1, 0, GOVERNANCE}));
  EXPECT_TRUE(output_matches(tx, 0, n.a, R - 1, false));
  EXPECT_TRUE(output_matches(tx, 1, n.c, 1, false));
  EXPECT_TRUE(output_matches(tx, 2, n.b, 0, false));
  EXPECT_TRUE(old_rule_accepts(tx, {std::nullopt, 0, n.payout, R}));
}

TEST(CoinbaseZeroPayouts, PosLeaderBlockFromTheForkHasNoZeroOutputs)
{
  attack_node n;
  auto tx = build_pos(FROM_FORK, n.payout, n.payout, 0);
  EXPECT_EQ(amounts(tx), (std::vector<uint64_t>{R - 1, 1, GOVERNANCE}));
  EXPECT_TRUE(new_rule_accepts(tx, {std::nullopt, 0, n.payout, R}));
}

TEST(CoinbaseZeroPayouts, AlternativeRoundWithZeroSharesOnBothNodes)
{
  attack_node n;
  auto p1 = new_address(), p0 = new_address();
  auto producer = node_payout({{p1, REQUIREMENT - 100}, {p0, 100}});
  uint64_t const fee = beldex::COIN;

  auto before = build_pos(BEFORE_FORK, producer, n.payout, fee);
  EXPECT_EQ(amounts(before), (std::vector<uint64_t>{fee, R - 1, 1, 0, 0, GOVERNANCE}));
  EXPECT_TRUE(old_rule_accepts(before, {producer, fee, n.payout, R}));

  auto from = build_pos(FROM_FORK, producer, n.payout, fee);
  EXPECT_EQ(amounts(from), (std::vector<uint64_t>{fee, R - 1, 1, GOVERNANCE}));
  EXPECT_TRUE(new_rule_accepts(from, {producer, fee, n.payout, R}));
}

TEST(CoinbaseZeroPayouts, PowFallbackKeepsTheMinerOutputFirst)
{
  attack_node n;
  auto miner = new_address();
  uint64_t const fee = beldex::COIN;

  auto before = build_pow(BEFORE_FORK, miner, n.payout, fee);
  ASSERT_EQ(before.vout.size(), 5u);
  EXPECT_EQ(before.vout[0].amount, fee);
  EXPECT_EQ(amounts(before), (std::vector<uint64_t>{fee, R - 1, 1, 0, GOVERNANCE}));
  EXPECT_TRUE(old_rule_accepts(before, {std::nullopt, 0, n.payout, R, 1}));

  auto from = build_pow(FROM_FORK, miner, n.payout, fee);
  EXPECT_EQ(amounts(from), (std::vector<uint64_t>{fee, R - 1, 1, GOVERNANCE}));
  EXPECT_TRUE(new_rule_accepts(from, {std::nullopt, 0, n.payout, R, 1}));
}

TEST(CoinbaseZeroPayouts, GovernanceStaysLastAndIsOmittedWhenNotDue)
{
  attack_node n;
  auto with = build_pos(BEFORE_FORK, n.payout, n.payout, 0, true);
  EXPECT_EQ(with.vout.back().amount, GOVERNANCE);
  auto without = build_pos(BEFORE_FORK, n.payout, n.payout, 0, false);
  EXPECT_EQ(amounts(without), (std::vector<uint64_t>{R - 1, 1, 0}));
  EXPECT_TRUE(old_rule_accepts(without, {std::nullopt, 0, n.payout, R, 0, false}));
}

TEST(CoinbaseZeroPayouts, BlocksWithoutAZeroInTheMiddleAreUnchanged)
{
  // Every block already on chain has this shape: the layout is exactly the contributor order.
  auto a = new_address(), b = new_address(), c = new_address();
  auto normal   = node_payout({{a, 5000 * beldex::COIN}, {b, 3000 * beldex::COIN}, {c, 2000 * beldex::COIN}});
  auto trailing = node_payout({{a, REQUIREMENT - 2700}, {b, 1700}, {c, 1000}});
  ASSERT_EQ(split(trailing, R), (std::vector<uint64_t>{R - 1, 1, 0}));

  for (auto const *p : {&normal, &trailing})
  {
    auto tx   = build_pos(BEFORE_FORK, *p, *p, 0);
    auto want = split(*p, R);
    ASSERT_EQ(tx.vout.size(), 4u);
    for (size_t i = 0; i < 3; i++)
      EXPECT_TRUE(output_matches(tx, i, p->payouts[i].address, want[i], false));
    EXPECT_TRUE(old_rule_accepts(tx, {std::nullopt, 0, *p, R}));
  }
}

TEST(CoinbaseZeroPayouts, TestnetPathHf20ToHf22)
{
  // Testnet switches from HF20 straight to HF22: HF20 blocks use the zero-last layout the
  // unchanged checker accepts, HF22 blocks drop the zero output.
  attack_node n;
  auto hf20 = build_pos(hf::hf20_bulletproof_plus, n.payout, n.payout, 0);
  EXPECT_EQ(amounts(hf20), (std::vector<uint64_t>{R - 1, 1, 0, GOVERNANCE}));
  EXPECT_TRUE(old_rule_accepts(hf20, {std::nullopt, 0, n.payout, R}));
  auto hf22 = build_pos(hf::hf22_privacy_tokens, n.payout, n.payout, 0);
  EXPECT_EQ(amounts(hf22), (std::vector<uint64_t>{R - 1, 1, GOVERNANCE}));
  EXPECT_TRUE(new_rule_accepts(hf22, {std::nullopt, 0, n.payout, R}));
}

TEST(CoinbaseZeroPayouts, OldCheckerRejectsAZeroWrittenInPlace)
{
  // The layout the builder used to write: [A, B(0), C, governance], keys by position.
  attack_node n;
  auto tx = build_pos(BEFORE_FORK, n.payout, n.payout, 0);
  ASSERT_EQ(tx.vout.size(), 4u);
  std::swap(tx.vout[1], tx.vout[2]);
  var::get<cryptonote::txout_to_key>(tx.vout[1].target).key = expected_key(n.b, 1);
  var::get<cryptonote::txout_to_key>(tx.vout[2].target).key = expected_key(n.c, 2);
  EXPECT_EQ(amounts(tx), (std::vector<uint64_t>{R - 1, 0, 1, GOVERNANCE}));
  EXPECT_FALSE(old_rule_accepts(tx, {std::nullopt, 0, n.payout, R}));
}
