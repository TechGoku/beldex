// A deregister state change needs 7 of 10 obligation-quorum signatures. Honest voters only vote to
// deregister a node that has run out of decommission credit, and only on a height a reorg safety
// buffer behind the tip, but the chain checked neither, so 7 colluding members could deregister a
// healthy node. From HF22 master_node_info::can_transition_to_state enforces both. These tests cover
// the rule, its boundaries, and that it never rejects what an honest voter would sign.

#include "gtest/gtest.h"

#include "cryptonote_config.h"
#include "cryptonote_core/master_node_list.h"
#include "cryptonote_core/master_node_quorum_cop.h"
#include "cryptonote_core/master_node_rules.h"

using cryptonote::hf;
using master_nodes::master_node_info;
using master_nodes::new_state;
using namespace master_nodes; // DECOMMISSION_* and REORG_SAFETY_BUFFER_BLOCKS_POST_HF12

namespace
{

constexpr hf PRE = hf::hf21_bulletproof_plus;
constexpr hf POST = hf::hf22_privacy_tokens;
constexpr uint64_t BUFFER = REORG_SAFETY_BUFFER_BLOCKS_POST_HF12;

// An active, fully funded node registered at 1000 that became active at `active_since` with
// `credit` blocks of decommission credit.
master_node_info active_node(int64_t credit, int64_t active_since = 1000)
{
  master_node_info info{};
  info.staking_requirement = 100;
  info.total_contributed = 100;
  info.registration_height = 1000;
  info.active_since_height = active_since;
  info.recommission_credit = credit;
  return info;
}

// A node decommissioned at `decomm_height`, having been active from `decomm_height` (so it earned
// nothing beyond its stored `credit` before the downtime started).
master_node_info decommissioned_node(int64_t credit, uint64_t decomm_height)
{
  master_node_info info = active_node(credit);
  info.active_since_height = -int64_t(decomm_height);
  info.last_decommission_height = decomm_height;
  info.decommission_count = 1;
  return info;
}

bool can_dereg(const master_node_info& n, hf v, uint64_t vote, uint64_t current)
{
  return n.can_transition_to_state(v, vote, new_state::deregister, current);
}

} // namespace

// The attack: a healthy node with full credit. Rejected from HF22, accepted before it.
TEST(MasterNodeDeregCredit, HealthyActiveNodeCannotBeDeregisteredFromHf22)
{
  auto n = active_node(DECOMMISSION_INITIAL_CREDIT_V18);
  const uint64_t vote = 2000, current = vote + BUFFER + 1;
  EXPECT_FALSE(can_dereg(n, POST, vote, current));
  EXPECT_TRUE(can_dereg(n, PRE, vote, current));
}

// A node registered with the initial credit already has more than DECOMMISSION_MINIMUM, so honest
// voters decommission it first; the chain now requires the same.
TEST(MasterNodeDeregCredit, FreshNodeMustBeDecommissionedFirst)
{
  static_assert(DECOMMISSION_INITIAL_CREDIT_V18 >= DECOMMISSION_MINIMUM);
  auto n = active_node(DECOMMISSION_INITIAL_CREDIT_V18, 1001);
  EXPECT_FALSE(can_dereg(n, POST, 1002, 1002 + BUFFER + 1));
  EXPECT_TRUE(n.can_transition_to_state(POST, 1002, new_state::decommission, 1002 + BUFFER + 1));
}

// Boundary for an active node: credit == DECOMMISSION_MINIMUM is refused, one below is allowed.
TEST(MasterNodeDeregCredit, ActiveNodeBoundaryAtDecommissionMinimum)
{
  const uint64_t vote = 2000, current = vote + BUFFER + 1;
  // active one block before the vote (a vote must be after active_since; one block earns no credit)
  EXPECT_FALSE(can_dereg(active_node(DECOMMISSION_MINIMUM, vote - 1), POST, vote, current));
  EXPECT_TRUE(can_dereg(active_node(DECOMMISSION_MINIMUM - 1, vote - 1), POST, vote, current));
}

// An active node's credit grows over time; it is read at the vote height, so an honest vote cast
// while credit was below the minimum still passes even if credit has since crossed it.
TEST(MasterNodeDeregCredit, ActiveCreditIsReadAtTheVoteHeight)
{
  const uint64_t vote = 2000;
  auto n = active_node(DECOMMISSION_MINIMUM - 1, vote - 1);
  const uint64_t later = vote + 10 * cryptonote::BLOCKS_PER_DAY / DECOMMISSION_CREDIT_PER_DAY; // +10 blocks of credit
  ASSERT_GE(n.decommission_credit(later), DECOMMISSION_MINIMUM);
  EXPECT_TRUE(can_dereg(n, POST, vote, later));
}

// A decommissioned node: refused while it still has credit at the inclusion height, allowed once
// the credit is gone.
TEST(MasterNodeDeregCredit, DecommissionedNodeNeedsExhaustedCredit)
{
  const uint64_t decomm = 2000;
  auto n = decommissioned_node(100, decomm);
  EXPECT_FALSE(can_dereg(n, POST, decomm + 1, decomm + 100)); // credit 0 left
  EXPECT_TRUE(can_dereg(n, POST, decomm + 1, decomm + 101));  // credit -1
  EXPECT_TRUE(can_dereg(n, PRE, decomm + 1, decomm + 50));    // before the fork: no credit rule
}

// A decommissioned node's credit shrinks; it is read at the inclusion height, so a vote cast when
// credit had just run out stays valid when mined later.
TEST(MasterNodeDeregCredit, DecommissionedCreditIsReadAtTheInclusionHeight)
{
  const uint64_t decomm = 2000;
  auto n = decommissioned_node(20, decomm);
  const uint64_t vote = decomm + 1, voted_at_tip = decomm + 21; // credit -1 when the voter checked
  ASSERT_LT(n.decommission_credit(voted_at_tip), 0);
  EXPECT_TRUE(can_dereg(n, POST, vote, voted_at_tip + 5));
}

// The reorg safety buffer applies to every state change from HF22.
TEST(MasterNodeDeregCredit, VoteInsideTheReorgBufferIsRefused)
{
  auto low = active_node(0, 1500);
  const uint64_t current = 3000;
  EXPECT_FALSE(can_dereg(low, POST, current - BUFFER, current));
  EXPECT_TRUE(can_dereg(low, POST, current - BUFFER - 1, current));
  auto healthy = active_node(DECOMMISSION_INITIAL_CREDIT_V18);
  EXPECT_FALSE(healthy.can_transition_to_state(POST, current - BUFFER, new_state::decommission, current));
  EXPECT_TRUE(healthy.can_transition_to_state(POST, current - BUFFER - 1, new_state::decommission, current));
  EXPECT_TRUE(can_dereg(low, PRE, current - 1, current)); // before the fork: no buffer rule
}

// The credit rule is for deregister only; decommission and recommission keep their old rules.
TEST(MasterNodeDeregCredit, OtherStateChangesAreNotCreditChecked)
{
  const uint64_t vote = 2000, current = vote + BUFFER + 1;
  EXPECT_TRUE(active_node(DECOMMISSION_MAX_CREDIT).can_transition_to_state(POST, vote, new_state::decommission, current));
  auto d = decommissioned_node(DECOMMISSION_MAX_CREDIT, 1900);
  EXPECT_TRUE(d.can_transition_to_state(POST, vote, new_state::recommission, current));
}

// Voters and consensus share one credit definition.
TEST(MasterNodeDeregCredit, VoterAndConsensusUseTheSameCredit)
{
  for (int64_t credit : {int64_t{0}, DECOMMISSION_MINIMUM - 1, DECOMMISSION_MINIMUM, DECOMMISSION_MAX_CREDIT})
    for (uint64_t h : {uint64_t{1500}, uint64_t{5000}, uint64_t{100000}})
    {
      auto a = active_node(credit);
      EXPECT_EQ(a.decommission_credit(h), master_nodes::quorum_cop::calculate_decommission_credit(a, h, POST));
      auto d = decommissioned_node(credit, 1400);
      EXPECT_EQ(d.decommission_credit(h), master_nodes::quorum_cop::calculate_decommission_credit(d, h, POST));
    }
}
