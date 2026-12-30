#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "crypto/crypto.h"

namespace cryptonote
{
class core;
class transaction;
class Blockchain;
struct block;
struct checkpoint_t;
struct pool_supplement;
};

namespace master_nodes
{
struct master_node_keys;
};

namespace POS
{
using clock      = std::chrono::system_clock;
using time_point = std::chrono::time_point<clock>;

enum struct message_type : uint8_t
{
  invalid,
  handshake,
  handshake_bitset,
  block_template,
  random_value_hash,
  random_value,
  signed_block,
};

constexpr std::string_view message_type_string(message_type type)
{
  switch(type)
  {
    case message_type::invalid: return "Invalid"sv;
    case message_type::handshake: return "Handshake"sv;
    case message_type::handshake_bitset: return "Handshake Bitset"sv;
    case message_type::block_template: return "Block Template"sv;
    case message_type::random_value_hash: return "Random Value Hash"sv;
    case message_type::random_value: return "Random Value"sv;
    case message_type::signed_block: return "Signed Block"sv;
  }
  return "Invalid2"sv;
}

struct message
{
  message_type type;
  uint16_t quorum_position;
  uint8_t  round;
  crypto::signature signature; // Signs the contents of the message, proving it came from the node at quorum_position

  struct
  {
    uint16_t validator_bitset; // Set if type is handshake_bitset, otherwise 0.
  } handshakes;

  struct
  {
    std::string blob;
  } block_template;

  struct
  {
    crypto::hash hash;
  } random_value_hash;

  struct
  {
    cryptonote::POS_random_value value;
  } random_value;

  struct
  {
    crypto::signature signature_of_final_block_hash;
  } signed_block;
};

void main(void *quorumnet_state, cryptonote::core &core);
void handle_message(void *quorumnet_state, POS::message const &msg);

// Called on the POS thread with the block producer's reply to quorumnet_POS_request_template_txs:
// the blobs of txs of its template for round `round` on top of `top_hash` (empty if the request
// failed).
void handle_template_txs(void *quorumnet_state, crypto::hash const &top_hash, uint8_t round, std::vector<std::string> const &blobs);

// Fetching template txs from the block producer. A validator asks for at most this many hashes per
// request; it asks again for the rest after each reply that brought at least one of them.
constexpr size_t TEMPLATE_TXS_MAX_PER_REQUEST = 1024;
// The most a reply carries: under quorumnet's 1 MiB message limit, and above MAX_TX_SIZE, so any
// single tx fits.
constexpr size_t TEMPLATE_TXS_REPLY_BUDGET = 1024 * 1024 - 16 * 1024;

// A block producer's record of the txs of the templates it sent. It serves validators only those
// txs, by hash. Thread safe: the POS thread records, quorumnet serves.
class template_tx_server
{
public:
  // Remember the txs of the template sent for `round` on top of `top_hash` (the oldest of the
  // remembered templates is forgotten).
  void record(crypto::hash const &top_hash, uint8_t round, std::vector<crypto::hash> const &tx_hashes);

  // The blobs, looked up with `lookup`, of the `wanted` txs that are in the recorded template for
  // (`top_hash`, `round`), in request order and each once, up to `byte_budget` bytes in all.
  std::vector<std::string> serve(crypto::hash const &top_hash, uint8_t round, std::vector<crypto::hash> const &wanted,
                                 size_t byte_budget, std::function<bool(crypto::hash const &, std::string &)> const &lookup) const;

private:
  struct entry
  {
    bool used = false;
    crypto::hash top_hash = {};
    uint8_t round = 0;
    std::unordered_set<crypto::hash> tx_hashes;
  };
  mutable std::mutex m_mutex;
  std::array<entry, 4> m_entries;
  size_t m_next = 0;
};

// This node's record, used when it is a block producer.
template_tx_server &served_templates();

// From txs a block producer sent: takes each one that parses, is in `wanted` and was not already
// taken, moving its hash out of `wanted` and the tx into `txs`. Returns how many it took.
size_t accept_template_txs(std::unordered_set<crypto::hash> &wanted, std::vector<std::string> const &blobs, cryptonote::pool_supplement &txs);

struct timings
{
  POS::time_point genesis_timestamp;
  POS::time_point prev_timestamp;

  POS::time_point ideal_timestamp;
  POS::time_point r0_timestamp;
  POS::time_point miner_fallback_timestamp;
};

// Calculate the current POS round active depending on the 'time' elapsed since round 0 started for a block.
// r0_timestamp: The timestamp that round 0 starts at for the desired block (this timestamp can be calculated via 'POS::get_round_timings').
// round: (Optional) Set to the round that is currently active when the function returns true.
// return: False when enough 'time' has elapsed such that POS round has overflowed 255 and POS blocks are no longer possible to generate.
bool convert_time_to_round(POS::time_point const &time, POS::time_point const &r0_timestamp, uint8_t *round);
bool get_round_timings(cryptonote::Blockchain const &blockchain, uint64_t height, uint64_t prev_timestamp, POS::timings &times);

} // namespace POS
