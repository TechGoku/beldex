// Copyright (c) 2019-2020, The Beldex Project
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

// This file (plus .cpp) contains the glue layer between cryptonote_core and oxen-mq.

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "crypto/hash.h"

namespace master_nodes {
    struct quorum_vote_t;
};

namespace quorumnet {

/// Sets the cryptonote::quorumnet_* function pointers (allowing core to avoid linking to
/// cryptonote_protocol).
void init_core_callbacks();

/// POS.template_txs: a validator asks the block producer of a round for txs of its block template.
struct template_txs_request
{
    crypto::hash top_hash; // the chain tip the template builds on
    uint8_t round;         // the POS round of the template
    std::vector<crypto::hash> tx_hashes;
};
std::string serialize_template_txs_request(template_txs_request const &request);
/// Throws std::exception on a malformed request, or one asking for more than
/// POS::TEMPLATE_TXS_MAX_PER_REQUEST txs.
template_txs_request parse_template_txs_request(std::string_view data);
std::string serialize_template_txs_reply(std::vector<std::string> const &blobs);
/// The tx blobs of a reply; empty if the request failed or the reply is malformed. Never throws.
std::vector<std::string> parse_template_txs_reply(bool success, std::vector<std::string> const &data);

/// Everything else is in a hidden namespace with internal linkage.

}
