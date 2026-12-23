// Every active master node probes a random registered master node for its clock over OxenMQ
// ("quorum.timestamp"). The reply comes from that other node, which may be hostile, and OxenMQ
// hands a REPLY with no data parts to the callback as success with an empty vector. The callback
// used to read data[0] regardless, which crashed the probing node. parse_timestamp_reply now decides
// whether a reply is usable; these tests cover it and the variance calculation.

#include "gtest/gtest.h"

#include <string>
#include <vector>

#include "cryptonote_core/cryptonote_core.h"

using cryptonote::parse_timestamp_reply;
using cryptonote::timestamp_variance;

// The reply that used to crash: success with no data parts at all.
TEST(MasterNodeTimestampReply, EmptySuccessfulReplyIsRejected)
{
  EXPECT_FALSE(parse_timestamp_reply(true, {}).has_value());
}

TEST(MasterNodeTimestampReply, ValidReplyGivesTheTimestamp)
{
  auto v = parse_timestamp_reply(true, {"1766534400"});
  ASSERT_TRUE(v.has_value());
  EXPECT_EQ(*v, 1766534400);
}

// An honest responder sends exactly one part; extra parts are ignored (future-compatible).
TEST(MasterNodeTimestampReply, ExtraPartsAreIgnored)
{
  auto v = parse_timestamp_reply(true, {"1766534400", "extra"});
  ASSERT_TRUE(v.has_value());
  EXPECT_EQ(*v, 1766534400);
}

TEST(MasterNodeTimestampReply, MalformedFirstPartIsRejected)
{
  EXPECT_FALSE(parse_timestamp_reply(true, {""}).has_value());
  EXPECT_FALSE(parse_timestamp_reply(true, {"abc"}).has_value());
  EXPECT_FALSE(parse_timestamp_reply(true, {"12a"}).has_value());
  EXPECT_FALSE(parse_timestamp_reply(true, {" 12"}).has_value());
  EXPECT_FALSE(parse_timestamp_reply(true, {"99999999999999999999"}).has_value()); // overflows int64
  EXPECT_FALSE(parse_timestamp_reply(true, {std::string(21, '1')}).has_value());   // over 20 chars
  EXPECT_FALSE(parse_timestamp_reply(true, {std::string(1 << 20, '1')}).has_value());
}

// A failed request (timeout, unreachable node) is never used, whatever the data says.
TEST(MasterNodeTimestampReply, FailedRequestIsRejected)
{
  EXPECT_FALSE(parse_timestamp_reply(false, {"TIMEOUT"}).has_value());
  EXPECT_FALSE(parse_timestamp_reply(false, {"1766534400"}).has_value());
  EXPECT_FALSE(parse_timestamp_reply(false, {}).has_value());
}

TEST(MasterNodeTimestampReply, NegativeAndLimitValuesParse)
{
  EXPECT_EQ(parse_timestamp_reply(true, {"-5"}).value_or(0), -5);
  EXPECT_EQ(parse_timestamp_reply(true, {"9223372036854775807"}).value_or(0), INT64_MAX);
  EXPECT_EQ(parse_timestamp_reply(true, {"-9223372036854775808"}).value_or(0), INT64_MIN);
}

TEST(MasterNodeTimestampVariance, ExactAndClamped)
{
  EXPECT_EQ(timestamp_variance(1000, 1000), 0);
  EXPECT_EQ(timestamp_variance(1000, 1030), 30);
  EXPECT_EQ(timestamp_variance(1030, 1000), 30);
  EXPECT_EQ(timestamp_variance(100000, 100000 + 65535), 65535);
  EXPECT_EQ(timestamp_variance(100000, 100000 - 65535), 65535);
  EXPECT_EQ(timestamp_variance(100000, 100000 + 65536), 65535);
  EXPECT_EQ(timestamp_variance(100000, 100000 - 65536), 65535);
  EXPECT_EQ(timestamp_variance(1766534400, 0), 65535);
}
