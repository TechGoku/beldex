// The daemon's JSON RPC parsed request bodies with no nesting limit. Parsing itself is iterative,
// but the parsed value was then copied (params) and dumped into every reply (id) by recursive code,
// so a body nested tens of thousands of levels deep overflowed the RPC thread stack.
// parse_json_request now refuses more than RPC_MAX_JSON_DEPTH levels before anything is built from
// the body, and valid_jsonrpc_id only lets a null, number or string id through.

#include "gtest/gtest.h"

#include <string>

using namespace std::literals; // rpc_command.h expects its includer to provide these
#include "rpc/common/rpc_command.h"

using namespace cryptonote::rpc;

namespace {

std::string nested_arrays(size_t depth, const std::string& inner = "1")
{
  return std::string(depth, '[') + inner + std::string(depth, ']');
}

std::string nested_objects(size_t depth)
{
  std::string s;
  for (size_t i = 0; i < depth; i++) s += "{\"a\":";
  s += "1";
  s += std::string(depth, '}');
  return s;
}

}

TEST(RpcJsonLimits, NormalRequestParsesAsBefore)
{
  const std::string body = R"({"jsonrpc":"2.0","id":"0","method":"get_transactions",)"
                           R"("params":{"txs_hashes":["aa","bb"],"decode_as_json":true,"fields":{"a":[1,{"b":[2]}]}}})";
  EXPECT_EQ(parse_json_request(body), json::parse(body));
}

TEST(RpcJsonLimits, DepthAtTheLimitIsAccepted)
{
  EXPECT_NO_THROW(parse_json_request(nested_arrays(RPC_MAX_JSON_DEPTH)));
  EXPECT_NO_THROW(parse_json_request(nested_objects(RPC_MAX_JSON_DEPTH)));
  // the request object itself counts as one level
  EXPECT_NO_THROW(parse_json_request(R"({"id":0,"params":)" + nested_arrays(RPC_MAX_JSON_DEPTH - 1) + "}"));
}

TEST(RpcJsonLimits, OneLevelTooDeepIsRefused)
{
  EXPECT_THROW(parse_json_request(nested_arrays(RPC_MAX_JSON_DEPTH + 1)), json_too_deep);
  EXPECT_THROW(parse_json_request(nested_objects(RPC_MAX_JSON_DEPTH + 1)), json_too_deep);
  EXPECT_THROW(parse_json_request(R"({"id":0,"params":)" + nested_arrays(RPC_MAX_JSON_DEPTH) + "}"), json_too_deep);
}

// The reported attack: params or id nested ~100k levels deep. Refused without building anything.
TEST(RpcJsonLimits, AttackDepthIsRefused)
{
  EXPECT_THROW(parse_json_request(R"({"jsonrpc":"2.0","id":0,"method":"get_info","params":)" + nested_arrays(100000) + "}"), json_too_deep);
  EXPECT_THROW(parse_json_request(R"({"jsonrpc":"2.0","method":"x","id":)" + nested_objects(100000) + "}"), json_too_deep);
  // unterminated, as a truncated attack body would be: refused at the limit, not at the end
  EXPECT_THROW(parse_json_request(std::string(1000000, '[')), json_too_deep);
}

TEST(RpcJsonLimits, BracketsInsideStringsDoNotCount)
{
  auto j = parse_json_request(R"({"s":")" + std::string(1000, '[') + R"("})");
  EXPECT_EQ(j["s"].get<std::string>().size(), 1000u);
}

TEST(RpcJsonLimits, InvalidJsonIsStillAParseError)
{
  EXPECT_THROW(parse_json_request("{\"a\":"), json::parse_error);
  EXPECT_THROW(parse_json_request("not json"), json::parse_error);
}

TEST(RpcJsonLimits, CustomDepth)
{
  EXPECT_NO_THROW(parse_json_request("[[1]]", 2));
  EXPECT_THROW(parse_json_request("[[[1]]]", 2), json_too_deep);
}

TEST(RpcJsonLimits, JsonRpcIdMustBeNullNumberOrString)
{
  EXPECT_TRUE(valid_jsonrpc_id(nullptr));
  EXPECT_TRUE(valid_jsonrpc_id(0));
  EXPECT_TRUE(valid_jsonrpc_id(-7));
  EXPECT_TRUE(valid_jsonrpc_id(1.5));
  EXPECT_TRUE(valid_jsonrpc_id("abc"));
  EXPECT_FALSE(valid_jsonrpc_id(json::object()));
  EXPECT_FALSE(valid_jsonrpc_id(json::array()));
  EXPECT_FALSE(valid_jsonrpc_id(json::parse("[[[1]]]")));
  EXPECT_FALSE(valid_jsonrpc_id(true));
}

TEST(RpcJsonLimits, BodyCapLeavesRoomForLargeRealRequests)
{
  // a maximum-size transaction (1 MB) as hex in send_raw_transaction is about 2 MB
  EXPECT_GE(RPC_MAX_REQUEST_BODY, 4u * 1000 * 1000);
}
