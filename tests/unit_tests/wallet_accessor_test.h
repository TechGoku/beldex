// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// wallet2 declares this class a friend so tests can reach its private members.
// It is defined once here so every test file sees the same class.

#pragma once

#include "wallet/wallet2.h"
#include "cryptonote_basic/cryptonote_format_utils.h"

class wallet_accessor_test
{
public:
  static void check_once(const tools::wallet2& w, const cryptonote::tx_out& o, const crypto::key_derivation& derivation,
      tools::wallet2::tx_scan_info_t& info, bool& already_seen)
  {
    w.check_acc_out_precomp_once(o, derivation, {}, 0, nullptr, info, already_seen);
  }

  static void add_transfer(tools::wallet2& w, const wallet::transfer_details& td)
  {
    w.m_transfers.push_back(td);
  }

  static bool add_fake_output(const tools::wallet2& w, std::vector<std::vector<tools::wallet2::get_outs_entry>>& outs,
      uint64_t global_index, const crypto::public_key& key, const rct::key& mask, uint64_t real_index, bool unlocked,
      const crypto::token_id& blinded_token_id)
  {
    return w.tx_add_fake_output(outs, global_index, key, mask, real_index, unlocked, blinded_token_id);
  }

  using parsed_block = tools::wallet2::parsed_block;

  static tools::hashchain& chain(tools::wallet2& w) { return w.m_blockchain; }
  static void sync_cached_height(tools::wallet2& w) { w.m_cached_height = w.m_blockchain.size(); }
  static size_t transfer_count(const tools::wallet2& w) { return w.m_transfers.size(); }
  static size_t payment_count(const tools::wallet2& w) { return w.m_payments.size(); }

  static uint64_t process_blocks(tools::wallet2& w, uint64_t start_height,
      const std::vector<cryptonote::block_complete_entry>& blocks, const std::vector<parsed_block>& parsed)
  {
    uint64_t added = 0;
    w.process_parsed_blocks(start_height, blocks, parsed, added);
    return added;
  }

  static void new_blockchain_entry(tools::wallet2& w, const cryptonote::block_complete_entry& bche, const parsed_block& pb, uint64_t height)
  {
    w.process_new_blockchain_entry(pb.block, bche, pb, pb.hash, height, {}, 0);
  }
};
