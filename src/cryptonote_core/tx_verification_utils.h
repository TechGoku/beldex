// Copyright (c) 2023-2024, The Monero Project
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

#pragma once

#include <cstdint>
#include <unordered_map>
#include <utility>

#include "cryptonote_basic/blobdatatype.h"
#include "cryptonote_basic/cryptonote_basic.h"
#include "cryptonote_basic/hardfork.h"
#include "cryptonote_basic/verification_context.h"

namespace cryptonote
{

/**
 * @brief Transactions delivered with a block, kept out of the pool until the block is accepted.
 *
 * The block handler reads a transaction from the pool first and from here second. A rejected
 * block drops its supplement.
 */
struct pool_supplement
{
public:
  using txs_by_txid_t = std::unordered_map<crypto::hash, std::pair<transaction, blobdata>>;

  bool add_tx(const crypto::hash& id, transaction&& tx, const blobdata& blob)
  {
    nic_verified_hf_version = hf::none;

    return txs_by_txid.emplace(id, std::make_pair(std::move(tx), blob)).second;
  }

  void clear()
  {
    txs_by_txid.clear();
    nic_verified_hf_version = hf::none;
  }

  txs_by_txid_t::iterator begin() { return txs_by_txid.begin(); }
  txs_by_txid_t::iterator end()   { return txs_by_txid.end(); }

  txs_by_txid_t::const_iterator begin() const { return txs_by_txid.begin(); }
  txs_by_txid_t::const_iterator end()   const { return txs_by_txid.end(); }

  txs_by_txid_t::iterator find(const crypto::hash& id) { return txs_by_txid.find(id); }

  txs_by_txid_t::iterator erase(txs_by_txid_t::iterator it) { return txs_by_txid.erase(it); }

  size_t size() const { return txs_by_txid.size(); }
  bool empty() const { return txs_by_txid.empty(); }

private:
  friend bool ver_non_input_consensus(pool_supplement& ps, tx_verification_context& tvc, hf hf_version, uint64_t block_weight_limit);

  txs_by_txid_t txs_by_txid;
  // Hard fork every tx here was verified for; hf::none when unverified. Adding a tx resets it.
  hf nic_verified_hf_version = hf::none;
};

/**
 * @brief Verify the non-input consensus rules of non-coinbase transactions: blob size, semantic
 * rules and RingCT semantics (batched where possible). Inputs are checked by the block handler.
 *
 * A supplement already verified for hf_version is not verified again.
 *
 * @param[inout] tvc set on failure
 * @param block_weight_limit the current cumulative block weight limit
 * @return true if every transaction verifies
 */
bool ver_non_input_consensus(const transaction& tx, tx_verification_context& tvc, hf hf_version, uint64_t block_weight_limit);

bool ver_non_input_consensus(pool_supplement& ps, tx_verification_context& tvc, hf hf_version, uint64_t block_weight_limit);

} // namespace cryptonote
