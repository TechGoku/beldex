#pragma once

#include <cstdint>

namespace cryptonote {

enum class txversion : uint16_t {
    v0 = 0,
    v1,
    v2_ringct,
    v3_per_output_unlock_times,
    v4_tx_types,
    _count,
  };
  enum class txtype : uint16_t {
    standard,
    state_change,
    key_image_unlock,
    stake,
    beldex_name_system,
    coin_burn,
    register_privacy_token,
    mint_token,
    update_token,
    burn_token,
    _count
  };

  // The four privacy-token lifecycle types: the transactions that carry a
  // token descriptor operation and move the token registry (HF22+). Their
  // validity depends on mutable registry state (supply caps, the current
  // owner key, the one-pending-operation-per-token rule), not only on key
  // images, so they are excluded from flash: flash's conflict model can only
  // repair key-image double-spends by rolling back recent blocks, and would
  // otherwise end up guaranteeing a tx that registry movement has made
  // permanently unminable.
  constexpr bool is_token_operation_tx(txtype type)
  {
    return type == txtype::register_privacy_token || type == txtype::mint_token ||
           type == txtype::update_token || type == txtype::burn_token;
  }

}
