// Copyright (c) 2024, The Monero Project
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

#include <unordered_set>
#include <vector>

#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_core/tx_verification_utils.h"
#include "cryptonote_protocol_defs.h"
#include "epee/misc_log_ex.h"

namespace cryptonote
{
  /**
   * @brief Parse the transaction blobs carried with a block into a pool supplement.
   *
   * @param blk_tx_hashes the block's tx_hashes, as a set or map keyed by hash
   * @return false if any blob is malformed, not in the block, or repeated
   */
  template <class CryptoHashContainer>
  inline bool make_pool_supplement_from_block_entry(
    const std::vector<blobdata>& tx_blobs,
    const CryptoHashContainer& blk_tx_hashes,
    pool_supplement& pool_supplement)
  {
    if (tx_blobs.size() > blk_tx_hashes.size())
    {
      MCERROR("verify", "Failed to make pool supplement: too many transaction blobs");
      return false;
    }

    for (const blobdata& tx_blob : tx_blobs)
    {
      transaction tx;
      crypto::hash tx_hash;
      if (tx_blob.size() > MAX_TX_SIZE || !parse_and_validate_tx_from_blob(tx_blob, tx, tx_hash))
      {
        MCERROR("verify", "Failed to parse and/or validate transaction: blob_size=" << tx_blob.size());
        return false;
      }
      if (!blk_tx_hashes.count(tx_hash))
      {
        MCERROR("verify", "Transaction " << tx_hash << " not in block");
        return false;
      }
      if (!pool_supplement.add_tx(tx_hash, std::move(tx), tx_blob))
      {
        MCERROR("verify", "Duplicate transaction " << tx_hash << " in block entry");
        return false;
      }
    }

    return true;
  }

  /**
   * @brief Parse a complete block entry (sync and import) into a pool supplement.
   *
   * @return false if the entry does not carry exactly the block's transactions
   */
  inline bool make_full_pool_supplement_from_block_entry(
    const block_complete_entry& blk_entry,
    const block& blk,
    pool_supplement& pool_supplement)
  {
    const std::unordered_set<crypto::hash> blk_tx_hashes(blk.tx_hashes.cbegin(), blk.tx_hashes.cend());

    if (blk_tx_hashes.size() != blk.tx_hashes.size())
    {
      MCERROR("verify", "Sent bad block entry: duplicate tx hashes in block " << get_block_hash(blk)
        << ", tx_hashes=" << blk.tx_hashes.size() << ", unique_tx_hashes=" << blk_tx_hashes.size());
      return false;
    }
    if (blk_tx_hashes.size() != blk_entry.txs.size())
    {
      MCERROR("verify", "Sent bad block entry: number of hashes is not equal number of tx blobs: block "
        << get_block_hash(blk) << ", tx_hashes=" << blk.tx_hashes.size() << ", tx_blobs=" << blk_entry.txs.size());
      return false;
    }

    return make_pool_supplement_from_block_entry(blk_entry.txs, blk_tx_hashes, pool_supplement);
  }

  inline bool make_full_pool_supplement_from_block_entry(
    const block_complete_entry& blk_entry,
    pool_supplement& pool_supplement)
  {
    block blk;
    if (!parse_and_validate_block_from_blob(blk_entry.block, blk))
    {
      MCERROR("verify", "Sent bad block: failed to parse and/or validate block: blob_size=" << blk_entry.block.size());
      return false;
    }
    return make_full_pool_supplement_from_block_entry(blk_entry, blk, pool_supplement);
  }
} // namespace cryptonote
