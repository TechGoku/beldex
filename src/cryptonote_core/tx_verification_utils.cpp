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

#include "tx_verification_utils.h"

#include "cryptonote_config.h"
#include "cryptonote_core/cryptonote_core.h"
#include "ringct/rctSigs.h"

#undef BELDEX_DEFAULT_LOG_CATEGORY
#define BELDEX_DEFAULT_LOG_CATEGORY "verify"

#define MERROR_VER(x) MCERROR("verify", x)

namespace cryptonote
{

namespace
{

bool is_canonical_bulletproof_layout(const std::vector<rct::Bulletproof>& proofs)
{
  if (proofs.size() != 1)
    return false;
  const size_t sz = proofs[0].V.size();
  return sz != 0 && sz <= TX_BULLETPROOF_MAX_OUTPUTS;
}

bool is_canonical_bulletproof_plus_layout(const std::vector<rct::BulletproofPlus>& proofs)
{
  if (proofs.size() != 1)
    return false;
  const size_t sz = proofs[0].V.size();
  return sz != 0 && sz <= TX_BULLETPROOF_PLUS_MAX_OUTPUTS;
}

// RingCT semantics for a group of txs; the bulletproof types are verified in one batch.
bool ver_mixed_rct_semantics(std::vector<const rct::rctSig*> rvv)
{
  size_t batch_size = 0; // batchable sigs are compacted to the front of rvv
  for (const rct::rctSig* rvp : rvv)
  {
    const rct::rctSig& rv = *rvp;
    bool batchable = false;
    switch (rv.type)
    {
      case rct::RCTType::Null:
        MERROR_VER("Unexpected Null rctSig type");
        return false;
      case rct::RCTType::Simple:
        if (!rct::verRctSemanticsSimple(rv))
        {
          MERROR_VER("rct signature semantics check failed: type simple");
          return false;
        }
        break;
      case rct::RCTType::Full:
        if (!rct::verRct(rv, /*semantics=*/true))
        {
          MERROR_VER("rct signature semantics check failed: type full");
          return false;
        }
        break;
      case rct::RCTType::Bulletproof:
      case rct::RCTType::Bulletproof2:
      case rct::RCTType::CLSAG:
        if (!is_canonical_bulletproof_layout(rv.p.bulletproofs))
        {
          MERROR_VER("Bulletproof does not have canonical form");
          return false;
        }
        batchable = true;
        break;
      case rct::RCTType::BulletproofPlus:
        if (!is_canonical_bulletproof_plus_layout(rv.p.bulletproofs_plus))
        {
          MERROR_VER("Bulletproof_plus does not have canonical form");
          return false;
        }
        batchable = true;
        break;
      default:
        MERROR_VER("Unknown rct type: " << (int)rv.type);
        return false;
    }
    if (batchable)
      rvv[batch_size++] = rvp;
  }

  if (batch_size)
  {
    rvv.resize(batch_size);
    if (!rct::verRctSemanticsSimple(rvv))
    {
      MERROR_VER("rct signature semantics check failed: batch verification failed");
      return false;
    }
  }
  return true;
}

template <class TxPairForwardIt>
bool ver_non_input_consensus_templated(TxPairForwardIt begin, TxPairForwardIt end,
    tx_verification_context& tvc, hf hf_version, uint64_t block_weight_limit)
{
  std::vector<const rct::rctSig*> rvv;
  rvv.reserve(static_cast<size_t>(std::distance(begin, end)));

  for (; begin != end; ++begin)
  {
    const transaction& tx = *begin->first;
    const size_t blob_size = begin->second;

    if (blob_size > MAX_TX_SIZE)
    {
      MERROR_VER("tx " << get_transaction_hash(tx) << " is too big: " << blob_size);
      tvc.m_verifivation_failed = true;
      tvc.m_too_big = true;
      return false;
    }

    // Checked as a block transaction: the block's own weight is checked with the block.
    if (core::check_tx_semantic_rules(tx, /*kept_by_block=*/true, hf_version, block_weight_limit)
        != core::semantic_check_result::ok)
    {
      tvc.m_verifivation_failed = true;
      return false;
    }

    if (tx.is_transfer())
      rvv.push_back(&tx.rct_signatures);
  }

  if (!ver_mixed_rct_semantics(std::move(rvv)))
  {
    tvc.m_verifivation_failed = true;
    tvc.m_invalid_input = true;
    return false;
  }
  return true;
}

} // anonymous namespace

bool ver_non_input_consensus(const transaction& tx, tx_verification_context& tvc, hf hf_version, uint64_t block_weight_limit)
{
  const std::pair<const transaction*, size_t> one{&tx, get_object_blobsize(tx)};
  return ver_non_input_consensus_templated(&one, &one + 1, tvc, hf_version, block_weight_limit);
}

bool ver_non_input_consensus(pool_supplement& ps, tx_verification_context& tvc, hf hf_version, uint64_t block_weight_limit)
{
  if (ps.nic_verified_hf_version == hf_version && hf_version != hf::none)
    return true;

  std::vector<std::pair<const transaction*, size_t>> txs;
  txs.reserve(ps.txs_by_txid.size());
  for (const auto& [id, tx_and_blob] : ps.txs_by_txid)
    txs.emplace_back(&tx_and_blob.first, tx_and_blob.second.size());

  const bool verified = ver_non_input_consensus_templated(txs.begin(), txs.end(), tvc, hf_version, block_weight_limit);
  if (verified)
    ps.nic_verified_hf_version = hf_version;
  return verified;
}

} // namespace cryptonote
