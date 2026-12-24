// get_transaction_stats() spreads pool txs over a 10-bin age histogram. A tx received in the
// current second has age 0, and the bin formula (age * factor - 1) / delta used to wrap that to a
// huge index and write past the end of the histogram. histogram_bin() now picks the bin; these
// tests cover it in both histogram layouts.

#include "gtest/gtest.h"

#include <cstdint>
#include <limits>
#include <map>
#include <vector>

#include "cryptonote_core/tx_pool.h"

using cryptonote::tx_memory_pool;

namespace {

constexpr size_t BINS = 10;

// Mirrors the binning loop of get_transaction_stats(): ages below `end_age` go through
// histogram_bin, the rest (the oldest 2% in the 98th-percentile layout) go in bin `factor`.
std::vector<uint32_t> fill(const std::map<uint64_t, uint32_t>& ages, uint64_t factor, uint64_t delta, uint64_t end_age)
{
  std::vector<uint32_t> histo(BINS);
  for (auto& [age, n] : ages)
  {
    size_t i = age < end_age ? tx_memory_pool::histogram_bin(age, factor, delta, BINS) : factor;
    EXPECT_LT(i, BINS);
    if (i < BINS)
      histo[i] += n;
  }
  return histo;
}

uint32_t sum(const std::vector<uint32_t>& v)
{
  uint32_t s = 0;
  for (auto x : v) s += x;
  return s;
}

}

// The crash: age 0 used to wrap to about 2^64 / delta.
TEST(TxPoolStats, AgeZeroGoesInFirstBin)
{
  for (uint64_t factor : {9, 10})
    for (uint64_t delta : {1, 2, 4, 8, 16, 3, 600, 86400})
      EXPECT_EQ(tx_memory_pool::histogram_bin(0, factor, delta, BINS), 0u) << "factor " << factor << " delta " << delta;
}

// Every other age keeps the original formula, so bin boundaries do not move.
TEST(TxPoolStats, NonZeroAgesKeepTheOriginalBins)
{
  for (uint64_t factor : {9, 10})
    for (uint64_t delta : {1, 7, 100, 3600})
      for (uint64_t age = 1; age <= delta; age++)
      {
        size_t expected = (age * factor - 1) / delta;
        if (factor == 9 && age == delta)
          continue; // in the 98th-percentile layout an age equal to delta never reaches the formula
        EXPECT_EQ(tx_memory_pool::histogram_bin(age, factor, delta, BINS), expected);
      }
}

// Spread over all 10 bins, the oldest tx (age == delta) lands in the last bin.
TEST(TxPoolStats, OldestTxGoesInLastBin)
{
  for (uint64_t delta : {1, 5, 600})
    EXPECT_EQ(tx_memory_pool::histogram_bin(delta, 10, delta, BINS), BINS - 1);
}

// Anything that would compute past the end is clamped to the last bin.
TEST(TxPoolStats, OutOfRangeAgeIsClamped)
{
  EXPECT_EQ(tx_memory_pool::histogram_bin(1000, 10, 1, BINS), BINS - 1);
  EXPECT_EQ(tx_memory_pool::histogram_bin(std::numeric_limits<uint32_t>::max(), 10, 1, BINS), BINS - 1);
  EXPECT_EQ(tx_memory_pool::histogram_bin(5, 10, 1, 1), 0u);
}

// The sheet's scenario: two txs, one received this second, ages spread over 10 bins.
TEST(TxPoolStats, TwoTxsOneJustReceived)
{
  for (uint64_t delta : {1, 2, 4, 8, 16})
  {
    std::map<uint64_t, uint32_t> ages{{0, 1}, {delta, 1}};
    auto h = fill(ages, 10, delta, std::numeric_limits<uint64_t>::max());
    EXPECT_EQ(h[0], 1u);
    EXPECT_EQ(h[9], 1u);
    EXPECT_EQ(sum(h), 2u);
  }
}

// A busy pool in the 98th-percentile layout: 9 bins plus the oldest 2% in bin 9.
TEST(TxPoolStats, BusyPoolCountsAddUp)
{
  std::map<uint64_t, uint32_t> ages;
  uint32_t total = 0;
  for (uint64_t age = 0; age < 300; age++) { ages[age] = 1 + age % 3; total += ages[age]; }
  const uint64_t pc98 = 290;
  auto h = fill(ages, 9, pc98, pc98);
  EXPECT_EQ(sum(h), total);
  EXPECT_GT(h[0], 0u);
  EXPECT_GT(h[9], 0u);
}

// All txs received in the same second: get_transaction_stats raises delta from 0 to 1.
TEST(TxPoolStats, AllTxsSameSecond)
{
  std::map<uint64_t, uint32_t> ages{{0, 5}};
  auto h = fill(ages, 10, 1, std::numeric_limits<uint64_t>::max());
  EXPECT_EQ(h[0], 5u);
  EXPECT_EQ(sum(h), 5u);
}
