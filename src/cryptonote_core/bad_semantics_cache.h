// Copyright (c) 2026, The Beldex Project
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.

#pragma once

#include <cstddef>
#include <mutex>
#include <optional>
#include <unordered_set>
#include <utility>

#include "crypto/hash.h"
#include "cryptonote_basic/hardfork.h"

namespace cryptonote
{
  /// Remembers the hashes of transactions that failed the semantic checks, so
  /// a tx that is relayed again is refused without re-running them.
  ///
  /// Only failures that depend on the transaction bytes alone may be stored
  /// here. The cache is also tied to the network version it was filled under:
  /// when the version changes (fork activation, or a reorg back across a
  /// fork) every entry is dropped, so a tx refused under one set of rules is
  /// checked again under the next.
  ///
  /// Entries live in two rotating sets: when the newer one reaches max_size
  /// it becomes the older one and the previous older set is discarded.
  class bad_semantics_cache
  {
  public:
    explicit bad_semantics_cache(size_t max_size) : m_max_size{max_size} {}

    /// True if tx_hash was stored under network_version. A different version
    /// than the one the cache was filled under empties it first.
    bool contains(const crypto::hash& tx_hash, hf network_version)
    {
      std::lock_guard lock{m_lock};
      sync_version(network_version);
      return m_sets[0].count(tx_hash) || m_sets[1].count(tx_hash);
    }

    void insert(const crypto::hash& tx_hash, hf network_version)
    {
      std::lock_guard lock{m_lock};
      sync_version(network_version);
      m_sets[0].insert(tx_hash);
      if (m_sets[0].size() >= m_max_size)
      {
        std::swap(m_sets[0], m_sets[1]);
        m_sets[0].clear();
      }
    }

    void clear()
    {
      std::lock_guard lock{m_lock};
      m_sets[0].clear();
      m_sets[1].clear();
    }

  private:
    // Caller holds m_lock.
    void sync_version(hf network_version)
    {
      if (m_version != network_version)
      {
        m_sets[0].clear();
        m_sets[1].clear();
        m_version = network_version;
      }
    }

    const size_t m_max_size;
    std::mutex m_lock;
    std::unordered_set<crypto::hash> m_sets[2];
    std::optional<hf> m_version;
  };
}
