// Copyright (c) 2018, The Beldex Project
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

#include "gtest/gtest.h"
#include "cryptonote_core/master_node_list.h"
#include "cryptonote_core/master_node_voting.h"
#include "cryptonote_core/master_node_quorum_cop.h"
#include "cryptonote_core/cryptonote_tx_utils.h"
#include "cryptonote_basic/cryptonote_basic.h"
#include "cryptonote_basic/verification_context.h"
#include "cryptonote_config.h"
#include <algorithm>
#include <array>

TEST(master_nodes, staking_requirement)
{
  // NOTE: Thanks for the values @Sonofotis
  const uint64_t atomic_epsilon = cryptonote::config::DEFAULT_DUST_THRESHOLD;

  // LHS of Equation
  // Try underflow
  {
    uint64_t height = 100;
    uint64_t mainnet_requirement   = master_nodes::get_staking_requirement(height);
    ASSERT_EQ(mainnet_requirement,  (45000 * beldex::COIN));
  }

  // Starting height for mainnet
  {
    // NOTE: The maximum staking requirement is 50,000, in atomic units is 50,000,000,000,000 < int64 range (2^63-1)
    // so casting is safe.
    uint64_t height = 101250;
    int64_t mainnet_requirement  = (int64_t)master_nodes::get_staking_requirement(height);

    ASSERT_EQ(mainnet_requirement,  (45000 * beldex::COIN));
  }

  // Check the requirements are decreasing
  {
    uint64_t height = 209250;
    int64_t mainnet_requirement  = (int64_t)master_nodes::get_staking_requirement(height);
    int64_t  mainnet_expected = (int64_t)((29643 * beldex::COIN) + 670390000);
    int64_t  mainnet_delta    = std::abs(mainnet_requirement - mainnet_expected);
    ASSERT_LT(mainnet_delta, atomic_epsilon);
  }

  // NOTE: Staking Requirement Algorithm Switch 2
  // Sliftly after the boundary when the scheme switches over to a smooth emissions curve to 15k
  {
    uint64_t height = 230704;
    int64_t  mainnet_requirement  = (int64_t)master_nodes::get_staking_requirement(height);

    int64_t  mainnet_expected = (int64_t)((27164 * beldex::COIN) + 648610000);
    int64_t  mainnet_delta    = std::abs(mainnet_requirement - mainnet_expected);
    ASSERT_LT(mainnet_delta, atomic_epsilon);
  }

  // Check staking requirement on height whose value is different with different floating point rounding modes, we expect FE_TONEAREST.
  {
    uint64_t height = 373200;
    int64_t  mainnet_requirement  = (int64_t)master_nodes::get_staking_requirement(height);

    int64_t  mainnet_expected = (int64_t)((20839 * beldex::COIN) + 644149350);
    ASSERT_EQ(mainnet_requirement, mainnet_expected);
  }

  // NOTE: Staking Requirement Algorithm Switch: Integer Math Variant ^____^
  {
    uint64_t height = 450000;
    uint64_t mainnet_requirement  = master_nodes::get_staking_requirement(height);

    uint64_t  mainnet_expected = (18898 * beldex::COIN) + 351896001;
    ASSERT_EQ(mainnet_requirement, mainnet_expected);
  }

  // Just before 15k boundary
  {
    uint64_t height = 999999;
    uint64_t mainnet_requirement  = master_nodes::get_staking_requirement(height);

    uint64_t mainnet_expected = (15000 * beldex::COIN) + 3122689;
    ASSERT_EQ(mainnet_requirement, mainnet_expected);
  }

  // 15k requirement boundary
  {
    uint64_t height = 1000000;
    uint64_t mainnet_requirement  = master_nodes::get_staking_requirement(height);

    uint64_t mainnet_expected = 15000 * beldex::COIN;
    ASSERT_EQ(mainnet_requirement, mainnet_expected);
  }
}

static bool verify_vote(master_nodes::quorum_vote_t const &vote,
                        uint64_t latest_height,
                        cryptonote::vote_verification_context &vvc,
                        master_nodes::quorum const &quorum)
{
  bool result = master_nodes::verify_vote_age(vote, latest_height,vvc, cryptonote::hf::hf17_POS);
  result &= master_nodes::verify_vote_signature(cryptonote::hf::hf20_bulletproof_plus, vote, vvc, quorum);
  return result;
}

TEST(master_nodes, vote_validation)
{
  // Generate a quorum and the voter
  cryptonote::keypair master_node_voter{hw::get_device("default")};
  int voter_index = 0;

  master_nodes::master_node_keys voter_keys;
  voter_keys.pub = master_node_voter.pub;
  voter_keys.key = master_node_voter.sec;

  master_nodes::quorum state = {};
  {
    state.validators.resize(10);
    state.workers.resize(state.validators.size());

    for (size_t i = 0; i < state.validators.size(); ++i)
    {
      state.validators[i] = (i == voter_index) ? master_node_voter.pub : cryptonote::keypair{hw::get_device("default")}.pub;
      state.workers[i] = cryptonote::keypair{hw::get_device("default")}.pub;
    }
  }

  // Valid vote
  uint64_t block_height = 70;
  master_nodes::quorum_vote_t valid_vote = master_nodes::make_state_change_vote(block_height, voter_index, 1 /*worker_index*/, master_nodes::new_state::decommission,0, voter_keys);
  {
    cryptonote::vote_verification_context vvc = {};
    bool result = verify_vote(valid_vote, block_height, vvc, state);
    if (!result)
      std::cout << cryptonote::print_vote_verification_context(vvc, &valid_vote) << std::endl;

    ASSERT_TRUE(result);
  }

  // Voters validator index out of bounds
  {
    auto vote           = valid_vote;
    vote.index_in_group = state.validators.size() + 10;
    vote.signature      = master_nodes::make_signature_from_vote(vote, voter_keys);

    cryptonote::vote_verification_context vvc = {};
    bool result                               = verify_vote(vote, block_height, vvc, state);
    ASSERT_FALSE(result);
  }

  // Voters worker index out of bounds
  {
    auto vote                      = valid_vote;
    vote.state_change.worker_index = state.workers.size() + 10;
    vote.signature = master_nodes::make_signature_from_vote(vote, voter_keys);

    cryptonote::vote_verification_context vvc = {};
    bool result = verify_vote(vote, block_height, vvc, state);
    ASSERT_FALSE(result);
  }

  // Signature not valid
  {
    auto vote                       = valid_vote;
    cryptonote::keypair other_voter{hw::get_device("default")};
    vote.signature                  = {};

    cryptonote::vote_verification_context vvc = {};
    bool result                               = verify_vote(vote, block_height, vvc, state);
    ASSERT_FALSE(result);
  }

  // Vote too old
  {
    cryptonote::vote_verification_context vvc = {};
    bool result                               = verify_vote(valid_vote, 1 /*latest_height*/, vvc, state);
    ASSERT_FALSE(result);
  }

  // Vote too far in the future
  {
    cryptonote::vote_verification_context vvc = {};
    bool result                               = verify_vote(valid_vote, block_height + 10000, vvc, state);
    ASSERT_FALSE(result);
  }
}

TEST(master_nodes, tx_extra_state_change_validation)
{
  // Generate a quorum and the voter
  std::array<master_nodes::master_node_keys, 10> voters = {};

  master_nodes::quorum state = {};
  {
    state.validators.resize(voters.size());
    state.workers.resize(voters.size());

    for (size_t i = 0; i < state.validators.size(); ++i)
    {
      cryptonote::keypair voter{hw::get_device("default")};
      voters[i].pub = voter.pub;
      voters[i].key = voter.sec;
      state.validators[i] = voters[i].pub;
      state.workers[i]    = cryptonote::keypair{hw::get_device("default")}.pub;
    }
  }

  // Valid state_change
  cryptonote::tx_extra_master_node_state_change valid_state_change = {};
  cryptonote::hf hf_version = cryptonote::hf::hf11_infinite_staking;
  const uint64_t HEIGHT = 100;
  {
    valid_state_change.block_height       = HEIGHT - 1;
    valid_state_change.master_node_index = 1;
    valid_state_change.votes.reserve(voters.size());
    for (size_t i = 0; i < voters.size(); ++i)
    {
      cryptonote::tx_extra_master_node_state_change::vote vote = {};
      vote.validator_index                                    = i;
      vote.signature = master_nodes::make_signature_from_tx_state_change(valid_state_change, voters[i]);
      valid_state_change.votes.push_back(vote);
    }

    cryptonote::tx_verification_context tvc = {};
    bool result = master_nodes::verify_tx_state_change(valid_state_change, HEIGHT, tvc, state, hf_version);
    if (!result)
      std::cout << cryptonote::print_tx_verification_context(tvc) << std::endl;
    ASSERT_TRUE(result);
  }

  // State Change has insufficient votes
  {
    auto state_change = valid_state_change;
    while (state_change.votes.size() >= master_nodes::STATE_CHANGE_MIN_VOTES_TO_CHANGE_STATE)
      state_change.votes.pop_back();

    cryptonote::tx_verification_context tvc = {};
    bool result = master_nodes::verify_tx_state_change(state_change, HEIGHT, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change has duplicated voter
  {
    auto state_change     = valid_state_change;
    state_change.votes[0] = state_change.votes[1];

    cryptonote::tx_verification_context tvc = {};
    bool result = master_nodes::verify_tx_state_change(state_change, HEIGHT, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change has one voter with invalid signature
  {
    auto state_change               = valid_state_change;
    state_change.votes[0].signature = state_change.votes[1].signature;

    cryptonote::tx_verification_context tvc = {};
    bool result = master_nodes::verify_tx_state_change(state_change, HEIGHT, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change has one voter with index out of bounds
  {
    auto state_change                     = valid_state_change;
    state_change.votes[0].validator_index = state.validators.size() + 10;

    cryptonote::tx_verification_context tvc = {};
    bool result = master_nodes::verify_tx_state_change(state_change, HEIGHT, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change master node index is out of bounds
  {
    auto state_change               = valid_state_change;
    state_change.master_node_index = state.workers.size() + 10;

    cryptonote::tx_verification_context tvc = {};
    bool result = master_nodes::verify_tx_state_change(state_change, HEIGHT, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change too old
  {
    auto state_change                         = valid_state_change;
    cryptonote::tx_verification_context tvc = {};
    bool result                               = master_nodes::verify_tx_state_change(state_change, 0, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change too new
  {
    auto state_change                         = valid_state_change;
    cryptonote::tx_verification_context tvc = {};
    bool result                               = master_nodes::verify_tx_state_change(state_change, HEIGHT + 1000, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }
}

TEST(master_nodes, min_portions)
{

  cryptonote::hf hf_version = cryptonote::hf::hf9_master_nodes;
  // Test new contributors can *NOT* stake to a registration with under 25% of the total stake if there is more than 25% available.
  {
    ASSERT_FALSE(master_nodes::check_master_node_portions(hf_version, {0, cryptonote::old::STAKING_PORTIONS}));
  }
  // Test new contributors *CAN* stake as the last person with under 25% if there is less than 25% available.

  // Two contributers
  {
    const auto large = 4 * (cryptonote::old::STAKING_PORTIONS / 5);
    const auto rest = cryptonote::old::STAKING_PORTIONS - large;
    bool result = master_nodes::check_master_node_portions(hf_version, {large, rest});
    ASSERT_TRUE(result);
  }

  // Three contributers
  {
    const auto half = cryptonote::old::STAKING_PORTIONS / 2 - 1;
    const auto rest = cryptonote::old::STAKING_PORTIONS - 2 * half;
    bool result = master_nodes::check_master_node_portions(hf_version, {half, half, rest});
    ASSERT_TRUE(result);
  }

  // Four contributers
  {
    const auto third = cryptonote::old::STAKING_PORTIONS / 3 - 1;
    const auto rest = cryptonote::old::STAKING_PORTIONS - 3 * third;
    bool result = master_nodes::check_master_node_portions(hf_version, {third, third, third, rest});
    ASSERT_TRUE(result);
  }

  // ===== After hard fork v11 =====
  hf_version = cryptonote::hf::hf11_infinite_staking;

  {
    ASSERT_FALSE(master_nodes::check_master_node_portions(hf_version, {0, cryptonote::old::STAKING_PORTIONS}));
  }

  {
    const auto small = cryptonote::old::STAKING_PORTIONS / 8;
    const auto rest = cryptonote::old::STAKING_PORTIONS - small - cryptonote::old::STAKING_PORTIONS / 2;
    ASSERT_FALSE(master_nodes::check_master_node_portions(hf_version, {cryptonote::old::STAKING_PORTIONS / 2, small, rest}));
  }

  // Test new contributors *CAN* stake as the last person with under 25% if there is less than 25% available.

  // Two contributers
  {
    const auto large = 4 * (cryptonote::old::STAKING_PORTIONS / 5);
    const auto rest = cryptonote::old::STAKING_PORTIONS - large;
    bool result = master_nodes::check_master_node_portions(hf_version, {large, rest});
    ASSERT_TRUE(result);
  }

  // Three contributers
  {
    const auto half = cryptonote::old::STAKING_PORTIONS / 2 - 1;
    const auto rest = cryptonote::old::STAKING_PORTIONS - 2 * half;
    bool result = master_nodes::check_master_node_portions(hf_version, {half, half, rest});
    ASSERT_TRUE(result);
  }

  // Four contributers
  {
    const auto third = cryptonote::old::STAKING_PORTIONS / 3 - 1;
    const auto rest = cryptonote::old::STAKING_PORTIONS - 3 * third;
    bool result = master_nodes::check_master_node_portions(hf_version, {third, third, third, rest});
    ASSERT_TRUE(result);
  }

  // New test for hf_v11: allow less than 25% stake in the presence of large existing contributions
  {
    const auto large = cryptonote::old::STAKING_PORTIONS / 2;
    const auto small_1 = cryptonote::old::STAKING_PORTIONS / 6;
    const auto small_2 = cryptonote::old::STAKING_PORTIONS / 6;
    const auto rest = cryptonote::old::STAKING_PORTIONS - large - small_1 - small_2;
    bool result = master_nodes::check_master_node_portions(hf_version, {large, small_1, small_2, rest});
    ASSERT_TRUE(result);
  }

}


// Test minimum stake contributions (should test pre and post this change)
TEST(master_nodes, min_stake_amount)
{
  /// pre v11
  uint64_t height            = 101250;
  cryptonote::hf hf_version         = cryptonote::hf::hf9_master_nodes;
  uint64_t stake_requirement = master_nodes::get_staking_requirement(height);
  {
    const uint64_t reserved = stake_requirement / 2;
    const uint64_t min_stake = master_nodes::get_min_node_contribution(hf_version, stake_requirement, reserved, 1);
    ASSERT_EQ(min_stake, stake_requirement / 4);
  }

  {
    const uint64_t reserved = 5 * stake_requirement / 6;
    const uint64_t min_stake = master_nodes::get_min_node_contribution(hf_version, stake_requirement, reserved, 1);
    ASSERT_EQ(min_stake, stake_requirement / 6);
  }

  /// post v11
  hf_version = cryptonote::hf::hf11_infinite_staking;
  stake_requirement = master_nodes::get_staking_requirement(height);
  {
    // 50% reserved, with 1 contribution, max of 4- the minimum stake should be (50% / 3)
    const uint64_t reserved  = stake_requirement / 2;
    const uint64_t remaining = stake_requirement - reserved;
    uint64_t min_stake = master_nodes::get_min_node_contribution(hf_version, stake_requirement, reserved, 1 /*num_contributions_locked*/);
    ASSERT_EQ(min_stake, remaining / 3);

    // As above, but with 2 contributions locked up, minimum stake should be (50% / 2)
    min_stake = master_nodes::get_min_node_contribution(hf_version, stake_requirement, reserved, 2 /*num_contributions_locked*/);
    ASSERT_EQ(min_stake, remaining / 2);
  }

  {
    /// Cannot contribute less than 25% under normal circumstances
    const uint64_t reserved = stake_requirement / 4;
    const uint64_t min_stake = master_nodes::get_min_node_contribution(hf_version, stake_requirement, reserved, 1);
    ASSERT_FALSE(min_stake <= stake_requirement / 6);
  }

  {
    // Cannot contribute less than 25% as first contributor
    const uint64_t min_stake = master_nodes::get_min_node_contribution(hf_version, stake_requirement, 0, 0/*num_contributions_locked*/);
    ASSERT_TRUE(min_stake >= stake_requirement / 4);
  }

}

// Test master node receive rewards proportionate to the amount they contributed.
TEST(master_nodes, master_node_rewards_proportional_to_portions)
{
  {
    const auto reward_a = cryptonote::get_portion_of_reward(cryptonote::old::STAKING_PORTIONS/2, beldex::COIN);
    const auto reward_b = cryptonote::get_portion_of_reward(cryptonote::old::STAKING_PORTIONS, beldex::COIN);
    ASSERT_TRUE(2 * reward_a == reward_b);
  }

}

TEST(master_nodes, master_node_get_locked_key_image_unlock_height)
{
  uint64_t lock_duration = master_nodes::staking_num_lock_blocks(cryptonote::MAINNET, cryptonote::hf::hf17_POS) / 2;

  {
    uint64_t curr_height   = 100;
    uint64_t expected      = curr_height + lock_duration;
    uint64_t unlock_height = master_nodes::get_locked_key_image_unlock_height(cryptonote::MAINNET, curr_height, cryptonote::hf::hf17_POS);
    ASSERT_EQ(unlock_height, expected);
  }

  {
    uint64_t curr_height   = lock_duration - 1;
    uint64_t expected      = curr_height + lock_duration;
    uint64_t unlock_height = master_nodes::get_locked_key_image_unlock_height(cryptonote::MAINNET, curr_height, cryptonote::hf::hf17_POS);
    ASSERT_EQ(unlock_height, expected);
  }

  {
    uint64_t curr_height   = lock_duration + 100;
    uint64_t expected      = curr_height + lock_duration;
    uint64_t unlock_height = master_nodes::get_locked_key_image_unlock_height(cryptonote::MAINNET, curr_height, cryptonote::hf::hf17_POS);
    ASSERT_EQ(unlock_height, expected);
  }

  {
    uint64_t expected      = lock_duration + lock_duration;
    uint64_t unlock_height = master_nodes::get_locked_key_image_unlock_height(cryptonote::MAINNET, lock_duration, cryptonote::hf::hf17_POS);
    ASSERT_EQ(unlock_height, expected);
  }

  {
    uint64_t register_height = lock_duration + 1;
    uint64_t curr_height     = register_height + 2;
    uint64_t expected        = curr_height + lock_duration;
    uint64_t unlock_height   = master_nodes::get_locked_key_image_unlock_height(cryptonote::MAINNET,curr_height, cryptonote::hf::hf17_POS);
    ASSERT_EQ(unlock_height, expected);
  }
}

// The per-IP limit counts the IP each node writes in its own uptime proof, and nobody checks that
// claim. Registrations that were never fully funded are never tested themselves and cost nothing to
// keep, so three of them registered early and claiming a newer node's IP used to make that node the
// fourth on its own address: honest validators then decommissioned it and deregistered it.
namespace {
using namespace std::literals;
constexpr uint32_t IP = 0x0a0b0c0d, OTHER_IP = 0x0a0b0c0e;
constexpr uint64_t NOW = 1'800'000'000;
constexpr auto VALIDITY = 2h + 5min;
constexpr size_t LIMIT = master_nodes::MAX_ALLOWED_MASTERNODES_PER_IP;

crypto::public_key key(uint8_t n)
{
  crypto::public_key k{};
  k.data[0] = n;
  return k;
}

master_nodes::ip_limit_node funded(uint8_t n, uint64_t height, uint32_t ip = IP)
{
  return {key(n), height, /*fully_funded=*/true, /*active=*/true, ip, NOW - 60};
}

master_nodes::ip_limit_node unfunded(uint8_t n, uint64_t height, uint32_t ip = IP)
{
  return {key(n), height, /*fully_funded=*/false, /*active=*/false, ip, NOW - 60};
}

size_t rank_of(const std::vector<master_nodes::ip_limit_node> &nodes, const master_nodes::ip_limit_node &node)
{
  return master_nodes::ip_limit_rank(master_nodes::build_ip_limit_table(nodes, NOW, VALIDITY), node.proof_ip, node.pubkey, node.registration_height);
}
} // namespace

TEST(master_nodes_ip_limit, unfunded_claimants_do_not_count)
{
  const auto victim = funded(9, 500);
  const std::vector<master_nodes::ip_limit_node> nodes{unfunded(1, 100), unfunded(2, 101), unfunded(3, 102), victim};
  EXPECT_EQ(rank_of(nodes, victim), 0u);
}

TEST(master_nodes_ip_limit, three_earlier_funded_nodes_still_fail_a_fourth)
{
  auto fourth = funded(9, 500);
  std::vector<master_nodes::ip_limit_node> nodes{funded(1, 100), funded(2, 101), funded(3, 102), fourth};
  EXPECT_EQ(rank_of(nodes, fourth), LIMIT);
  // The first three pass.
  for (size_t i = 0; i < 3; ++i)
    EXPECT_EQ(rank_of(nodes, nodes[i]), i);

  // Decommissioned for failing, the fourth keeps failing rather than being recommissioned.
  fourth.active = false;
  nodes.back() = fourth;
  EXPECT_EQ(rank_of(nodes, fourth), LIMIT);
}

TEST(master_nodes_ip_limit, stale_proofs_and_inactive_nodes_do_not_count)
{
  const auto fourth = funded(9, 500);
  auto stale = funded(1, 100);
  stale.proof_timestamp = NOW - std::chrono::seconds{VALIDITY}.count() - 1;
  auto decommissioned = funded(2, 101);
  decommissioned.active = false;
  auto future = funded(3, 102);
  future.proof_timestamp = NOW + 3600;
  const std::vector<master_nodes::ip_limit_node> nodes{stale, decommissioned, future, funded(4, 103), fourth};
  // Only node 4 counts before the fourth.
  EXPECT_EQ(rank_of(nodes, fourth), 1u);

  // A proof exactly at the validity limit still counts.
  auto edge = funded(5, 99);
  edge.proof_timestamp = NOW - std::chrono::seconds{VALIDITY}.count();
  auto with_edge = nodes;
  with_edge.push_back(edge);
  EXPECT_EQ(rank_of(with_edge, fourth), 2u);
}

TEST(master_nodes_ip_limit, only_the_node_s_own_ip_counts)
{
  const auto node = funded(9, 500);
  const std::vector<master_nodes::ip_limit_node> nodes{
      funded(1, 100, OTHER_IP), funded(2, 101, OTHER_IP), funded(3, 102, OTHER_IP), funded(4, 103, /*ip=*/0), node};
  EXPECT_EQ(rank_of(nodes, node), 0u);
}

TEST(master_nodes_ip_limit, equal_registration_heights_rank_the_same_for_any_input_order)
{
  std::vector<master_nodes::ip_limit_node> nodes{funded(5, 200), funded(3, 200), funded(4, 200), funded(1, 100), funded(2, 300)};
  std::array<size_t, 6> expected{}; // by key
  expected[1] = 0;                  // height 100
  expected[3] = 1; expected[4] = 2; expected[5] = 3; // height 200, by pubkey
  expected[2] = 4;                  // height 300
  std::sort(nodes.begin(), nodes.end(), [](const auto &a, const auto &b) { return a.pubkey < b.pubkey; });
  size_t orders = 0;
  do
  {
    for (const auto &n : nodes)
      ASSERT_EQ(rank_of(nodes, n), expected[n.pubkey.data[0]]) << "key " << +n.pubkey.data[0];
    ++orders;
  } while (std::next_permutation(nodes.begin(), nodes.end(), [](const auto &a, const auto &b) { return a.pubkey < b.pubkey; }));
  EXPECT_EQ(orders, 120u);
}

// The quorum cop votes on a height only while its block is recent by the local clock, and never
// because of a chain height a peer has claimed.
TEST(master_nodes_vote_age, only_blocks_younger_than_the_limit_are_voted_on)
{
  using namespace std::literals;
  EXPECT_EQ(master_nodes::VOTE_MAX_BLOCK_AGE, 1h);
  const uint64_t now = 1'700'000'000;
  EXPECT_TRUE(master_nodes::block_recent_enough_to_vote(now, now));
  EXPECT_TRUE(master_nodes::block_recent_enough_to_vote(now + 300, now)); // clocks differ a little
  EXPECT_TRUE(master_nodes::block_recent_enough_to_vote(now - 3599, now));
  EXPECT_FALSE(master_nodes::block_recent_enough_to_vote(now - 3600, now));
  EXPECT_FALSE(master_nodes::block_recent_enough_to_vote(now - 2 * 3600, now));
}

// A node that is still catching up must not send votes that the nodes at the tip refuse as too old:
// they drop a peer that sends one. Whatever block such a node has just added, with the chain made at
// the normal, the slowest or the fastest POS block time, every height it votes on must be inside the
// vote window of a node at the tip.
TEST(master_nodes_vote_age, a_node_catching_up_never_sends_a_vote_the_tip_refuses)
{
  const uint64_t now = 1'700'000'000;
  const uint64_t tip = 100'000; // chain height of the nodes at the tip; their top block is made now
  auto votes_refused_at_tip = [&](std::chrono::seconds block_time, std::chrono::seconds max_age) {
    auto timestamp = [&](uint64_t height) { return now - (tip - 1 - height) * block_time.count(); };
    auto recent = [&](uint64_t ts) { return ts + max_age.count() > now; };
    size_t votes = 0, refused = 0;
    for (uint64_t chain_height = tip - 2000; chain_height <= tip; ++chain_height)
    {
      const uint64_t block = chain_height - 1; // the block the catching-up node has just added
      if (!recent(timestamp(block)))
        continue;
      // process_quorums votes on heights from chain_height - VOTE_LIFETIME up to the new block
      for (uint64_t height = chain_height - master_nodes::VOTE_LIFETIME; height < block; ++height)
      {
        if (!recent(timestamp(height)))
          continue;
        master_nodes::quorum_vote_t vote{};
        vote.block_height = height;
        cryptonote::vote_verification_context vvc{};
        ++votes;
        if (!master_nodes::verify_vote_age(vote, tip, vvc, cryptonote::hf::hf17_POS))
          ++refused;
      }
    }
    EXPECT_GT(votes, 0u);
    return refused;
  };
  for (auto block_time : {master_nodes::POS_MIN_TARGET_BLOCK_TIME, cryptonote::TARGET_BLOCK_TIME, master_nodes::POS_MAX_TARGET_BLOCK_TIME})
    EXPECT_EQ(votes_refused_at_tip(block_time, master_nodes::VOTE_MAX_BLOCK_AGE), 0u) << "block time " << block_time.count() << "s";

  // A two-hour limit is not enough: at the fastest block time such a node sends refused votes.
  EXPECT_GT(votes_refused_at_tip(master_nodes::POS_MIN_TARGET_BLOCK_TIME, std::chrono::hours{2}), 0u);
}
