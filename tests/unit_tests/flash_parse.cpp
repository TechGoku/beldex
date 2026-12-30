// Copyright (c) 2026, The Beldex Project
#include "gtest/gtest.h"
#include <boost/program_options.hpp>
#include "cryptonote_core/cryptonote_core.h"
#include "cryptonote_core/uptime_proof.h"
#include "cryptonote_protocol/quorumnet.h"
#include "blockchain_db/blockchain_db.h"
#include "random_path.h"

namespace {
using namespace cryptonote;

// A real core on a throwaway data directory, with flashes live from the first
// block after genesis.
class FlashParse : public testing::Test
{
protected:
  fs::path path = random_tmp_file();
  std::string data_dir = path.string();
  core node;
  bool up = false;

  void SetUp() override
  {
    fs::create_directories(path);
    quorumnet::init_core_callbacks();
    long_poll_trigger = [](tx_memory_pool&) {};
    boost::program_options::options_description desc;
    core::init_options(desc);
    const char* argv[] = {"unit_tests", "--data-dir", data_dir.c_str()};
    boost::program_options::variables_map vm;
    boost::program_options::store(boost::program_options::parse_command_line(3, argv, desc), vm);
    boost::program_options::notify(vm);
    // As on mainnet the first fork sits above the genesis height, which genesis is checked against.
    const test_options options{{{feature::FLASH, 0, 1, 0}}, 0};
    ASSERT_TRUE(up = node.init(vm, &options));
    ASSERT_GE(node.get_blockchain_storage().get_network_version(), feature::FLASH);
  }
  void TearDown() override
  {
    if (up)
      node.deinit();
    fs::remove_all(path);
  }

  // A certificate as a peer would send it; signatures are irrelevant to the
  // missing-tx check, so it carries none.
  static serializable_flash_metadata certificate(const crypto::hash& tx)
  {
    serializable_flash_metadata meta{};
    meta.tx_hash = tx;
    meta.height = 100;
    return meta;
  }

  // Records a tx id in the pool table without going through admission; only
  // the id lookup matters here, so the stored blob is a placeholder.
  crypto::hash pooled_tx()
  {
    const auto id = crypto::rand<crypto::hash>();
    auto& db = node.get_blockchain_storage().get_db();
    db_wtxn_guard guard(&db);
    db.add_txpool_tx(id, "placeholder", txpool_tx_meta_t{});
    guard.stop();
    return id;
  }
};

TEST_F(FlashParse, CertificateForAnUnknownTxIsReportedMissing)
{
  const auto unknown = crypto::rand<crypto::hash>();
  auto [flashes, missing] = node.parse_incoming_flashes({certificate(unknown)});
  // The entry is still parsed: the caller keeps it only if the tx arrives alongside.
  ASSERT_EQ(flashes.size(), 1u);
  EXPECT_EQ(flashes[0]->get_txhash(), unknown);
  EXPECT_EQ(missing.count(unknown), 1u);
}

TEST_F(FlashParse, CertificateForAPooledTxIsNotMissing)
{
  const auto pooled = pooled_tx();
  auto [flashes, missing] = node.parse_incoming_flashes({certificate(pooled)});
  ASSERT_EQ(flashes.size(), 1u);
  EXPECT_TRUE(missing.empty());
}

TEST_F(FlashParse, OnlyTheUnknownTxOfAMixedMessageIsMissing)
{
  const auto pooled = pooled_tx();
  const auto unknown = crypto::rand<crypto::hash>();
  auto [flashes, missing] = node.parse_incoming_flashes({certificate(pooled), certificate(unknown)});
  EXPECT_EQ(flashes.size(), 2u);
  EXPECT_EQ(missing, std::unordered_set<crypto::hash>{unknown});
}

} // namespace
