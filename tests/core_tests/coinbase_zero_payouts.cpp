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

#include "coinbase_zero_payouts.h"

#include <sstream>

#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_basic/hardfork.h"
#include "cryptonote_core/cryptonote_tx_utils.h"
#include "cryptonote_core/master_node_list.h"
#include "cryptonote_core/master_node_rules.h"
#include "cryptonote_core/uptime_proof.h"

namespace
{
  std::string amounts_str(const cryptonote::transaction &tx)
  {
    std::ostringstream s;
    s << "[";
    for (size_t i = 0; i < tx.vout.size(); ++i)
      s << (i ? ", " : "") << tx.vout[i].amount;
    s << "]";
    return s.str();
  }

  crypto::public_key mn_output_key(const cryptonote::account_public_address &addr, uint64_t height, size_t index)
  {
    crypto::public_key out{};
    if (!cryptonote::get_deterministic_output_key(addr, cryptonote::get_deterministic_keypair_from_height(height), index, out))
      throw std::runtime_error("key derivation failed");
    return out;
  }

  // The block with its master node outputs replaced by `amounts` paid to `payouts`, in this
  // order, keyed by position; outputs after the master node ones (governance) are kept.
  cryptonote::block with_mn_outputs(cryptonote::block blk, uint64_t height, size_t mn_outputs_now,
                                    std::vector<master_nodes::payout_entry> const &payouts, std::vector<uint64_t> const &amounts)
  {
    std::vector<cryptonote::tx_out> tail(blk.miner_tx.vout.begin() + mn_outputs_now, blk.miner_tx.vout.end());
    std::vector<uint64_t> tail_unlock(blk.miner_tx.output_unlock_times.begin() + mn_outputs_now, blk.miner_tx.output_unlock_times.end());
    uint64_t const unlock = blk.miner_tx.output_unlock_times.front();
    blk.miner_tx.vout.clear();
    blk.miner_tx.output_unlock_times.clear();
    for (size_t i = 0; i < payouts.size(); ++i)
    {
      cryptonote::tx_out out{};
      out.amount = amounts[i];
      out.target = cryptonote::txout_to_key{mn_output_key(payouts[i].address, height, i)};
      blk.miner_tx.vout.push_back(out);
      blk.miner_tx.output_unlock_times.push_back(unlock);
    }
    blk.miner_tx.vout.insert(blk.miner_tx.vout.end(), tail.begin(), tail.end());
    blk.miner_tx.output_unlock_times.insert(blk.miner_tx.output_unlock_times.end(), tail_unlock.begin(), tail_unlock.end());
    blk.miner_tx.invalidate_hashes();
    return blk;
  }

  bool zero_share_leader_test(std::vector<test_event_entry> &events, cryptonote::hf version)
  {
    // Genesis is a v1 block, so v7 starts at height 1. The node under test reads the same table
    // from the test events when it starts; the generator runs before that and needs it now.
    const std::vector<cryptonote::hard_fork> hard_forks = {
      {cryptonote::hf::hf7,        0, 1,  0},
      {cryptonote::hf::hf15_flash, 0, 2,  0},
      {version,                    0, 62, 0},
    };
    cryptonote::fakechain_hardforks = hard_forks;
    beldex_chain_generator gen(events, hard_forks);
    gen.add_blocks_until_version(version);
    gen.add_mined_money_unlock_blocks();

    const uint64_t req = master_nodes::get_staking_requirement(gen.height() + 1);
    cryptonote::account_base staker = gen.add_account();

    const size_t n_honest = master_nodes::POS_min_master_nodes(cryptonote::network_type::FAKECHAIN);
    std::vector<cryptonote::account_base> operators;
    gen.create_and_add_next_block({gen.create_and_add_tx(gen.first_miner(), staker.get_keys().m_account_address,
                                                         (n_honest + 2) * (req + MK_COINS(60)) + MK_COINS(200))});
    gen.create_and_add_next_block();
    for (size_t i = 0; i < n_honest; ++i)
    {
      operators.push_back(gen.add_account());
      gen.create_and_add_next_block({gen.create_and_add_tx(staker, operators.back().get_keys().m_account_address, req + MK_COINS(10))});
      gen.create_and_add_next_block();
    }
    {
      std::vector<cryptonote::transaction> reg;
      for (const auto &op : operators) reg.push_back(gen.create_and_add_registration_tx(op));
      gen.create_and_add_next_block(reg);
      gen.create_and_add_next_block();
    }

    cryptonote::account_base op_atk = gen.add_account(), atk_c = gen.add_account(), atk_d = gen.add_account();
    gen.create_and_add_next_block({gen.create_and_add_tx(staker, op_atk.get_keys().m_account_address, req + MK_COINS(50))});
    gen.create_and_add_next_block();
    for (const auto *acc : {&atk_c, &atk_d})
    {
      gen.create_and_add_next_block({gen.create_and_add_tx(staker, acc->get_keys().m_account_address, MK_COINS(5))});
      gen.create_and_add_next_block();
    }
    for (int i = 0; i < 12; ++i)
      gen.create_and_add_next_block();

    // Leader reward per block, from an empty POS round-0 block led by a one-contributor node.
    const cryptonote::block &tip = gen.top().block;
    if (!cryptonote::block_has_POS_components(tip) || !tip.tx_hashes.empty()) throw std::runtime_error("tip is not an empty POS block");
    const uint64_t R = tip.miner_tx.vout.at(0).amount;

    // The operator reserves all but G = 3k; contributor C stakes k (0 share), D stakes 2k (share 1).
    const uint64_t k  = 3 * (req / R) / 4;
    uint64_t op_amount   = req - 3 * k;
    uint64_t op_portions = master_nodes::get_portions_to_make_amount(req, op_amount);
    while (master_nodes::portions_to_amount(op_portions, req) < op_amount) ++op_portions;
    op_amount = master_nodes::portions_to_amount(op_portions, req);
    const uint64_t G = req - op_amount;
    const uint64_t c_amount = G / 3, d_amount = G - G / 3;

    const cryptonote::keypair mn_atk{hw::get_device("default")};
    {
      const cryptonote::transaction reg = gen.create_registration_tx(op_atk, mn_atk, op_portions, 0, {}, 0);
      gen.add_tx(reg);
      gen.create_and_add_next_block({reg});
      const cryptonote::transaction s1 = gen.create_staking_tx(mn_atk.pub, atk_c, c_amount);
      gen.add_tx(s1);
      gen.create_and_add_next_block({s1});
      const cryptonote::transaction s2 = gen.create_staking_tx(mn_atk.pub, atk_d, d_amount);
      gen.add_tx(s2);
      gen.create_and_add_next_block({s2});
    }

    // Run until the zero-share node is the next block leader.
    for (int guard = 0;; ++guard)
    {
      if (guard > 200) throw std::runtime_error("zero-share node never became block leader");
      if (gen.next_block_params().block_leader.key == mn_atk.pub) break;
      gen.create_and_add_next_block();
    }
    const uint64_t leader_height = gen.height() + 1;
    beldex_create_block_params p0 = gen.next_block_params();
    const auto &payouts = p0.block_leader.payouts;
    const auto split    = cryptonote::distribute_reward_by_portions(payouts, R, true);
    if (split.size() != 3 || split[0] == 0 || split[1] != 0 || split[2] == 0) throw std::runtime_error("precondition: shares are not [x, 0, >0]");

    beldex_blockchain_entry e0{};
    if (!gen.create_block(e0, p0, {})) throw std::runtime_error("create_block round 0");
    const cryptonote::block built = e0.block;
    const bool no_zero_outputs    = version >= cryptonote::feature::NO_ZERO_MN_COINBASE_PAYOUTS;
    const size_t mn_outputs       = no_zero_outputs ? 2 : 3;
    std::cout << "FIX TEST zero share (hf" << static_cast<int>(version) << "): leader at height " << leader_height << " has shares "
              << split[0] << " " << split[1] << " " << split[2] << " | coinbase built " << amounts_str(built.miner_tx) << std::endl;

    // What the builder writes: non-zero payouts first; the 0 one last before HF22, left out from it.
    if (built.miner_tx.vout.size() < mn_outputs || built.miner_tx.vout[0].amount != split[0] || built.miner_tx.vout[1].amount != split[2])
      throw std::runtime_error("the builder did not put the non-zero payouts first");
    if (!no_zero_outputs && built.miner_tx.vout[2].amount != 0)
      throw std::runtime_error("the builder did not put the 0 payout after the non-zero ones");

    // The layout the builder wrote before the fix ([A, B(0), C], keys by position), and the
    // pre-HF22 layout ([A, C, B(0)]).
    const cryptonote::block zero_in_place = with_mn_outputs(built, leader_height, mn_outputs, payouts, split);
    const cryptonote::block zero_last     = with_mn_outputs(built, leader_height, mn_outputs,
                                                            {payouts[0], payouts[2], payouts[1]}, {split[0], split[2], split[1]});

    beldex_register_callback(events, "zero_share_checker", [=](cryptonote::core &core, size_t)
    {
      DEFINE_TESTS_ERROR_CONTEXT("zero_share_checker");
      auto &bc = core.get_blockchain_storage();
      CHECK_TEST_CONDITION(core.get_master_node_list().get_block_leader().key == mn_atk.pub);
      cryptonote::beldex_block_reward_context ctx{};
      ctx.fee    = 0;
      ctx.height = leader_height;
      CHECK_TEST_CONDITION(bc.calc_batched_governance_reward(leader_height, ctx.batched_governance));
      cryptonote::block_reward_parts parts{};
      CHECK_TEST_CONDITION(cryptonote::get_beldex_block_reward(bc.get_current_cumulative_block_weight_median(),
                                                               cryptonote::get_transaction_weight(built.miner_tx),
                                                               bc.get_db().get_block_already_generated_coins(leader_height - 1),
                                                               built.major_version, parts, ctx));
      auto check = [&](cryptonote::block const &b) -> std::string {
        try { core.get_master_node_list().validate_miner_tx(cryptonote::miner_tx_info{b, parts}); }
        catch (const std::exception &e) { return std::string{"rejected: "} + e.what(); }
        return "accepted";
      };
      const std::string in_place = check(zero_in_place), last = check(zero_last), as_built = check(built);
      std::cout << "FIX TEST zero share: checker on the old layout " << amounts_str(zero_in_place.miner_tx) << ": " << in_place << std::endl;
      std::cout << "FIX TEST zero share: checker on the zero-last layout " << amounts_str(zero_last.miner_tx) << ": " << last << std::endl;
      std::cout << "FIX TEST zero share: checker on the block as built " << amounts_str(built.miner_tx) << ": " << as_built << std::endl;
      CHECK_TEST_CONDITION(in_place != "accepted");
      CHECK_TEST_CONDITION(as_built == "accepted");
      if (no_zero_outputs)
        CHECK_TEST_CONDITION(last != "accepted"); // from HF22 a 0 output is not allowed at all
      else
        CHECK_TEST_CONDITION(last == "accepted"); // before HF22 the unchanged checker accepts it
      return true;
    });

    gen.add_block(e0, true);
    // The node keeps leading in later turns and the chain keeps going.
    int zero_share_leads = 1;
    for (int i = 0; i < 40; ++i)
    {
      zero_share_leads += gen.next_block_params().block_leader.key == mn_atk.pub;
      gen.create_and_add_next_block();
    }
    const uint64_t final_height    = gen.height();
    const crypto::hash final_hash  = cryptonote::get_block_hash(gen.top().block);
    beldex_register_callback(events, "zero_share_chain_runs", [=](cryptonote::core &core, size_t)
    {
      DEFINE_TESTS_ERROR_CONTEXT("zero_share_chain_runs");
      auto [top_height, top_hash] = core.get_blockchain_top();
      std::cout << "FIX TEST zero share: chain at height " << top_height << " (leader height " << leader_height
                << "), zero-share node led " << zero_share_leads << " block(s)" << std::endl;
      CHECK_EQ(top_height, final_height);
      CHECK_TEST_CONDITION(top_hash == final_hash);
      CHECK_TEST_CONDITION(zero_share_leads >= 2);
      return true;
    });
    return true;
  }
}

bool beldex_core_zero_share_leader_hf20::generate(std::vector<test_event_entry> &events)
{
  return zero_share_leader_test(events, cryptonote::hf::hf20_bulletproof_plus);
}

bool beldex_core_zero_share_leader_hf21::generate(std::vector<test_event_entry> &events)
{
  return zero_share_leader_test(events, cryptonote::hf::hf21_bulletproof_plus);
}

bool beldex_core_zero_share_leader_hf22::generate(std::vector<test_event_entry> &events)
{
  return zero_share_leader_test(events, cryptonote::hf::hf22_privacy_tokens);
}
