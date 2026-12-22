// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// A flash transaction is credited to the wallet's transfers and payments the
// moment it is seen in the pool (m_unmined_flash). If the pool later drops it
// without mining it, remove_obsolete_pool_txs must drop those credits again --
// and must leave mined entries, still-pooled flashes and spent records alone.
//
// refresh() reads the pool before it pulls that round's blocks, so a flash
// mined since the last refresh is missing from the pool too, and still
// flagged unmined. Pruning it there would drop a good deposit and credit it
// again from the block. So a first absence only records the height, and the
// credit is dropped once the wallet has scanned past it with the flag still
// set; the tests below drive that chain progress explicitly.

#include "gtest/gtest.h"

#include "wallet/wallet2.h"

// wallet2 grants `friend class ::wallet_accessor_test` for tests.
class wallet_accessor_test
{
public:
  static tools::wallet2::transfer_container& transfers(tools::wallet2& w) { return w.m_transfers; }
  static tools::wallet2::payment_container& payments(tools::wallet2& w) { return w.m_payments; }
  static void add_block(tools::wallet2& w)
  {
    w.m_blockchain.push_back(crypto::rand<crypto::hash>());
    w.m_cached_height = w.m_blockchain.size();
  }
  static std::unordered_map<crypto::key_image, size_t>& key_images(tools::wallet2& w) { return w.m_key_images; }
  static std::unordered_map<crypto::public_key, size_t>& pub_keys(tools::wallet2& w) { return w.m_pub_keys; }
};

namespace
{
  struct removed_recorder final : tools::i_wallet2_callback
  {
    std::vector<crypto::hash> removed;
    void on_pool_tx_removed(const crypto::hash& txid) override { removed.push_back(txid); }
  };

  class WalletFlashPrune : public ::testing::Test
  {
  protected:
    void SetUp() override
    {
      w.generate("", "testpass", crypto::secret_key(), true, false);
      w.callback(&recorder);
    }

    // Adds an incoming output the way process_new_transaction records one,
    // with the index maps kept in step, plus its payment record.
    crypto::hash add_transfer(uint64_t amount, bool unmined_flash, bool spent = false)
    {
      auto& transfers = wallet_accessor_test::transfers(w);

      tools::wallet2::transfer_details td{};
      td.m_block_height = unmined_flash ? 0 : 100;
      td.m_internal_output_index = 0;
      td.m_global_output_index = 0;
      td.m_txid = crypto::rand<crypto::hash>();
      td.m_key_image = crypto::rand<crypto::key_image>();
      td.m_key_image_known = true;
      td.m_amount = amount;
      td.m_spent = spent;
      td.m_unmined_flash = unmined_flash;
      td.m_was_flash = unmined_flash;
      td.m_subaddr_index = {0, 0};

      cryptonote::txout_to_key target{};
      target.key = crypto::rand<crypto::public_key>();
      cryptonote::tx_out out{};
      out.amount = amount;
      out.target = target;
      td.m_tx.vout.push_back(out);

      transfers.push_back(td);
      wallet_accessor_test::key_images(w)[td.m_key_image] = transfers.size() - 1;
      wallet_accessor_test::pub_keys(w)[target.key] = transfers.size() - 1;

      tools::wallet2::payment_details pd{};
      pd.m_tx_hash = td.m_txid;
      pd.m_amount = amount;
      pd.m_block_height = td.m_block_height;
      pd.m_unmined_flash = unmined_flash;
      pd.m_was_flash = unmined_flash;
      wallet_accessor_test::payments(w).emplace(crypto::null_hash, pd);

      return td.m_txid;
    }

    size_t payments_for(const crypto::hash& txid)
    {
      size_t n = 0;
      for (const auto& p : wallet_accessor_test::payments(w))
        if (p.second.m_tx_hash == txid)
          ++n;
      return n;
    }

    removed_recorder recorder;
    tools::wallet2 w;
  };
}

TEST_F(WalletFlashPrune, EvictedUnminedFlashIsPrunedAndIndexMapsSurvive)
{
  const crypto::hash evicted = add_transfer(70, true);   // flash dropped from the pool
  const crypto::hash mined   = add_transfer(100, false); // ordinary mined output
  const crypto::hash pooled  = add_transfer(30, true);   // flash still in the pool
  EXPECT_EQ(w.balance_all(false), 200u);

  // first absence only records the height: nothing is dropped yet
  w.remove_obsolete_pool_txs({pooled});
  EXPECT_EQ(wallet_accessor_test::transfers(w).size(), 3u);
  EXPECT_EQ(w.balance_all(false), 200u);
  EXPECT_TRUE(recorder.removed.empty());

  // a block is scanned and it is still unmined and still out of the pool,
  // so it really was evicted
  wallet_accessor_test::add_block(w);
  w.remove_obsolete_pool_txs({pooled});

  auto& transfers = wallet_accessor_test::transfers(w);
  ASSERT_EQ(transfers.size(), 2u);
  EXPECT_EQ(transfers[0].m_txid, mined);
  EXPECT_EQ(transfers[1].m_txid, pooled);
  EXPECT_EQ(w.balance_all(false), 130u);

  EXPECT_EQ(payments_for(evicted), 0u);
  EXPECT_EQ(payments_for(mined), 1u);
  EXPECT_EQ(payments_for(pooled), 1u);

  // the index maps shrank with the vector and point at the shifted positions
  auto& kis = wallet_accessor_test::key_images(w);
  auto& pks = wallet_accessor_test::pub_keys(w);
  ASSERT_EQ(kis.size(), 2u);
  ASSERT_EQ(pks.size(), 2u);
  for (size_t i = 0; i < transfers.size(); ++i)
  {
    EXPECT_EQ(kis.at(transfers[i].m_key_image), i);
    EXPECT_EQ(pks.at(transfers[i].get_public_key()), i);
  }

  ASSERT_EQ(recorder.removed.size(), 1u);
  EXPECT_EQ(recorder.removed[0], evicted);
}

TEST_F(WalletFlashPrune, MinedEntriesAreNotPruned)
{
  // an ordinary mined output is absent from the pool forever; it must never
  // be touched, however many checks run
  add_transfer(100, false);
  w.remove_obsolete_pool_txs({});
  wallet_accessor_test::add_block(w);
  w.remove_obsolete_pool_txs({});
  EXPECT_EQ(wallet_accessor_test::transfers(w).size(), 1u);
  EXPECT_EQ(wallet_accessor_test::payments(w).size(), 1u);
  EXPECT_EQ(w.balance_all(false), 100u);
  EXPECT_TRUE(recorder.removed.empty());
}

TEST_F(WalletFlashPrune, FlashMinedSinceTheLastRefreshIsKept)
{
  // the normal path: refresh reads the pool first, so a flash mined since the
  // last refresh is already out of the pool while still flagged unmined. The
  // block pull that follows clears the flag. Nothing may be dropped, or the
  // deposit would be credited (and notified) a second time from the block.
  const crypto::hash flash = add_transfer(100, true);

  w.remove_obsolete_pool_txs({}); // pool read: gone from the pool, still flagged

  // ...the block pull of that same refresh finds it mined
  wallet_accessor_test::add_block(w);
  auto& td = wallet_accessor_test::transfers(w)[0];
  td.m_unmined_flash = false;
  td.m_block_height = 500;
  for (auto& p : wallet_accessor_test::payments(w))
    if (p.second.m_tx_hash == flash)
    {
      p.second.m_unmined_flash = false;
      p.second.m_block_height = 500;
    }

  w.remove_obsolete_pool_txs({}); // next refresh: must leave the deposit alone

  EXPECT_EQ(wallet_accessor_test::transfers(w).size(), 1u);
  EXPECT_EQ(payments_for(flash), 1u);
  EXPECT_EQ(w.balance_all(false), 100u);
  EXPECT_TRUE(recorder.removed.empty());
}

TEST_F(WalletFlashPrune, AbortedRefreshDoesNotCountAsProofOfEviction)
{
  // refresh() can throw after reading the pool and before processing blocks
  // (a node going away mid-pull). However many times that happens, no block
  // has been scanned, so the flash may still turn out to be mined and must
  // be kept: only real chain progress licenses the prune.
  add_transfer(100, true);

  for (int aborted_refresh = 0; aborted_refresh < 5; ++aborted_refresh)
    w.remove_obsolete_pool_txs({});

  EXPECT_EQ(wallet_accessor_test::transfers(w).size(), 1u);
  EXPECT_EQ(w.balance_all(false), 100u);
  EXPECT_TRUE(recorder.removed.empty());

  // once a block does get scanned and it is still unmined, it goes
  wallet_accessor_test::add_block(w);
  w.remove_obsolete_pool_txs({});
  EXPECT_TRUE(wallet_accessor_test::transfers(w).empty());
  EXPECT_EQ(recorder.removed.size(), 1u);
}

TEST_F(WalletFlashPrune, SpentTransferRecordIsKept)
{
  // an unmined flash can never be spent, so a spent record marked unmined
  // flash is an inconsistency; keep the output record rather than disturb the
  // spent accounting (its payment entry, a pure history record, is dropped)
  const crypto::hash spent = add_transfer(40, true, /*spent=*/true);

  w.remove_obsolete_pool_txs({});
  wallet_accessor_test::add_block(w);
  w.remove_obsolete_pool_txs({});

  EXPECT_EQ(wallet_accessor_test::transfers(w).size(), 1u);
  EXPECT_EQ(payments_for(spent), 0u);
}
