// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.

#pragma once

#include <cstddef>
#include <string>
#include <string_view>

#include <oxenc/bt_serialize.h>

namespace tools {

/// Deepest nesting of lists/dicts accepted in bt-encoded data from other nodes or clients. Honest
/// messages nest a few levels. The oxenc decoder, its skip functions and a decoded value's
/// destructor all recurse once per level, so unbounded nesting would exhaust the thread stack.
inline constexpr int BT_MAX_DEPTH = 64;

/// Walks bt-encoded `data` without recursion (string contents are skipped, not inspected) and
/// throws oxenc::bt_deserialize_invalid if lists/dicts nest deeper than `max_depth`, or if the data
/// is not bt-encoded at all. Call it on data from the network before any oxenc decoder sees it.
inline void check_bt_depth(std::string_view data, int max_depth = BT_MAX_DEPTH)
{
  using oxenc::bt_deserialize_invalid;
  int depth = 0;
  size_t i = 0;
  while (i < data.size())
  {
    const char c = data[i];
    if (c == 'l' || c == 'd')
    {
      if (++depth > max_depth)
        throw bt_deserialize_invalid{"bt-encoded data nested deeper than " + std::to_string(max_depth) + " levels"};
      ++i;
    }
    else if (c == 'e')
    {
      if (depth == 0)
        throw bt_deserialize_invalid{"bt-encoded data has an unmatched end marker"};
      --depth;
      ++i;
    }
    else if (c == 'i')
    {
      const auto end = data.find('e', i + 1);
      if (end == std::string_view::npos)
        throw bt_deserialize_invalid{"bt-encoded integer is not terminated"};
      i = end + 1;
    }
    else if (c >= '0' && c <= '9')
    {
      size_t len = 0, j = i;
      for (; j < data.size() && data[j] >= '0' && data[j] <= '9'; ++j)
      {
        len = len * 10 + static_cast<size_t>(data[j] - '0');
        if (len > data.size())
          throw bt_deserialize_invalid{"bt-encoded string is longer than the data"};
      }
      if (j >= data.size() || data[j] != ':' || len > data.size() - j - 1)
        throw bt_deserialize_invalid{"bt-encoded string is malformed or truncated"};
      i = j + 1 + len;
    }
    else
      throw bt_deserialize_invalid{"not bt-encoded data"};
  }
}

}  // namespace tools
