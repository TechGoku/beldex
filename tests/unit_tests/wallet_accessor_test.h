// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// wallet2 declares this class a friend so tests can reach its private members.
// It is defined once here so every test file sees the same class.

#pragma once

#include "wallet/wallet2.h"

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
};
