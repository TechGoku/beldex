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

// BELDEXAC-1370: a flash is recorded only together with its tx.

// A flash with the approvals it needs in every subquorum; the signatures are not checked here.
std::shared_ptr<flash_tx> approve(std::shared_ptr<flash_tx> btx)
{
  for (uint8_t q = 0; q < tools::enum_count<flash_tx::subquorum>; q++)
    for (int position = 0; position < master_nodes::FLASH_MIN_VOTES; position++)
      btx->add_prechecked_signature(static_cast<flash_tx::subquorum>(q), position, true, crypto::signature{});
  if (!btx->approved())
    throw std::runtime_error("test flash is not approved");
  return btx;
}
std::shared_ptr<flash_tx> approved_flash(const crypto::hash& txid) { return approve(std::make_shared<flash_tx>(100, txid)); }
std::shared_ptr<flash_tx> approved_flash(const transaction& tx)
{
  auto btx = std::make_shared<flash_tx>(100);
  btx->tx = tx;
  return approve(btx);
}

// A parseable tx with its own hash
transaction tagged_tx(uint64_t tag, txtype type = txtype::standard)
{
  transaction tx;
  tx.version = type == txtype::standard ? txversion::v2_ringct : txversion::v4_tx_types;
  tx.type = type;
  tx.vin.emplace_back(txin_gen{tag});
  return tx;
}

TEST_F(FlashParse, ApprovedFlashOfAnUnknownTxIsNotRecorded)
{
  const auto unknown = crypto::rand<crypto::hash>();
  EXPECT_EQ(node.add_flashes({approved_flash(unknown)}), 0);
  EXPECT_FALSE(node.get_pool().get_flash(unknown));
}

TEST_F(FlashParse, ApprovedFlashOfAPooledTxIsRecorded)
{
  const auto pooled = pooled_tx();
  const auto unknown = crypto::rand<crypto::hash>();
  EXPECT_EQ(node.add_flashes({approved_flash(unknown), approved_flash(pooled)}), 1);
  EXPECT_TRUE(node.get_pool().get_flash(pooled));
  EXPECT_FALSE(node.get_pool().get_flash(unknown));
}

TEST_F(FlashParse, QuorumApprovalIsRecordedWithItsPooledTx)
{
  const transaction tx = tagged_tx(1);
  const auto txid = get_transaction_hash(tx);
  {
    auto& db = node.get_blockchain_storage().get_db();
    db_wtxn_guard guard(&db);
    db.add_txpool_tx(txid, tx_to_blob(tx), txpool_tx_meta_t{});
    guard.stop();
  }
  EXPECT_TRUE(node.add_quorum_approved_flash(approved_flash(tx), tx));
  EXPECT_TRUE(node.get_pool().get_flash(txid));
  EXPECT_TRUE(node.add_quorum_approved_flash(approved_flash(tx), tx)) << "already recorded";
}

TEST_F(FlashParse, QuorumApprovalOfATxThatCannotBeAddedIsNotRecorded)
{
  // not in the pool or chain, and refused by the pool (a coinbase-style input in a plain tx)
  const transaction tx = tagged_tx(5);
  const auto txid = get_transaction_hash(tx);
  const size_t pool_before = node.get_pool().get_transactions_count();
  EXPECT_FALSE(node.add_quorum_approved_flash(approved_flash(tx), tx));
  EXPECT_FALSE(node.get_pool().get_flash(txid));
  EXPECT_EQ(node.get_pool().get_transactions_count(), pool_before);
}

TEST_F(FlashParse, QuorumApprovalIsRefusedForATokenOperationOrAnotherTx)
{
  const transaction token_op = tagged_tx(2, txtype::register_privacy_token);
  EXPECT_FALSE(node.add_quorum_approved_flash(approved_flash(token_op), token_op));
  EXPECT_FALSE(node.get_pool().get_flash(get_transaction_hash(token_op)));

  const transaction tx = tagged_tx(3), other = tagged_tx(4);
  EXPECT_FALSE(node.add_quorum_approved_flash(approved_flash(tx), other));
  EXPECT_FALSE(node.get_pool().get_flash(get_transaction_hash(tx)));
  EXPECT_FALSE(node.get_pool().get_flash(get_transaction_hash(other)));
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
