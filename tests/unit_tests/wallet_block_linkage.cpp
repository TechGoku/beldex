// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// The wallet appended blocks from its node without checking that each one names the block before
// it as its parent. A node could return an invented block (with a payment that was never mined)
// followed by the genuine next block; the wallet scanned the fake payment and kept the fake hash,
// and later refreshes never looked at it again. process_parsed_blocks now checks the whole batch
// is one chain hanging off the block the wallet holds below it before anything is scanned, and
// repairs a wallet that already holds a hash that is not the parent of the block above it.

#include "gtest/gtest.h"

#include <ctime>
#include <optional>

#include "wallet_accessor_test.h"

namespace
{
  using parsed_block = wallet_accessor_test::parsed_block;
  using tools::error::block_linkage_error;

  constexpr uint64_t AMOUNT = 1'000'000'000;

  struct test_block
  {
    cryptonote::block_complete_entry entry;
    parsed_block parsed;
    const crypto::hash& hash() const { return parsed.hash; }
  };

  class WalletBlockLinkage : public ::testing::Test
  {
  protected:
    void SetUp() override
    {
      w.generate("", "testpass", crypto::secret_key(), true, false);
      w.set_refresh_from_block_height(0);
      // A genuine chain 0..CHAIN-1, already held by the wallet. Old timestamps: not scanned.
      auto& c = wallet_accessor_test::chain(w);
      c.clear();
      crypto::hash prev{};
      for (uint64_t h = 0; h < CHAIN; ++h)
      {
        genuine.push_back(make_block(prev, h, false, 0));
        prev = genuine.back().hash();
        c.push_back(prev);
      }
      wallet_accessor_test::sync_cached_height(w);
    }

    // A block at `height` whose parent is `prev`; its coinbase pays this wallet when `pay`.
    // Blocks are new (scanned by the wallet) unless a timestamp is given.
    test_block make_block(const crypto::hash& prev, uint64_t height, bool pay, std::optional<uint64_t> timestamp = std::nullopt, uint32_t nonce = 0)
    {
      cryptonote::transaction tx;
      tx.version = cryptonote::txversion::v2_ringct;
      tx.vin.push_back(cryptonote::txin_gen{height});
      crypto::public_key tx_pub, out_key;
      crypto::secret_key tx_sec;
      crypto::generate_keys(tx_pub, tx_sec);
      if (pay)
      {
        const auto& addr = w.get_account().get_keys().m_account_address;
        crypto::key_derivation d;
        EXPECT_TRUE(crypto::generate_key_derivation(addr.m_view_public_key, tx_sec, d));
        EXPECT_TRUE(crypto::derive_public_key(d, 0, addr.m_spend_public_key, out_key));
      }
      else
      {
        crypto::secret_key ignored;
        crypto::generate_keys(out_key, ignored);
      }
      tx.vout.push_back(cryptonote::tx_out{AMOUNT, cryptonote::txout_to_key{out_key}});
      cryptonote::add_tx_extra<cryptonote::tx_extra_pub_key>(tx, tx_pub);
      tx.rct_signatures.type = rct::RCTType::Null;

      test_block t;
      auto& b = t.parsed.block;
      b.major_version = cryptonote::hf::hf7;
      b.minor_version = 7;
      b.timestamp = timestamp ? *timestamp : static_cast<uint64_t>(std::time(nullptr));
      b.prev_id = prev;
      b.nonce = nonce;
      b.miner_tx = tx;
      t.parsed.hash = cryptonote::get_block_hash(b);
      t.parsed.o_indices = nlohmann::json{{"indices", nlohmann::json::array({nlohmann::json{{"indices", nlohmann::json::array({1000 + height})}}})}};
      t.parsed.error = false;
      t.entry.block = cryptonote::block_to_blob(b);
      return t;
    }

    uint64_t process(uint64_t start_height, const std::vector<const test_block*>& batch)
    {
      std::vector<cryptonote::block_complete_entry> entries;
      std::vector<parsed_block> parsed;
      for (auto* t : batch)
      {
        entries.push_back(t->entry);
        parsed.push_back(t->parsed);
      }
      return wallet_accessor_test::process_blocks(w, start_height, entries, parsed);
    }

    std::vector<crypto::hash> held() { auto& c = wallet_accessor_test::chain(w); std::vector<crypto::hash> v; for (size_t i = c.offset(); i < c.size(); ++i) v.push_back(c[i]); return v; }

    static constexpr uint64_t CHAIN = 10;
    tools::wallet2 w{cryptonote::network_type::TESTNET, 1, true};
    std::vector<test_block> genuine;
  };

  // Positive control: a linked batch is accepted and its payment is scanned.
  TEST_F(WalletBlockLinkage, linked_batch_is_accepted_and_scanned)
  {
    auto b10 = make_block(genuine[9].hash(), 10, true);
    auto b11 = make_block(b10.hash(), 11, false);
    EXPECT_EQ(process(9, {&genuine[9], &b10, &b11}), 2u);
    auto& c = wallet_accessor_test::chain(w);
    ASSERT_EQ(c.size(), 12u);
    EXPECT_EQ(c[10], b10.hash());
    EXPECT_EQ(c[11], b11.hash());
    EXPECT_EQ(wallet_accessor_test::transfer_count(w), 1u);
  }

  // The reported attack: an invented block H paying the wallet, then the genuine H+1.
  TEST_F(WalletBlockLinkage, invented_block_before_genuine_one_is_refused)
  {
    auto real10 = make_block(genuine[9].hash(), 10, false);
    auto real11 = make_block(real10.hash(), 11, false);
    auto fake10 = make_block(genuine[9].hash(), 10, true, std::nullopt, 1);
    const auto before = held();
    EXPECT_THROW(process(9, {&genuine[9], &fake10, &real11}), block_linkage_error);
    EXPECT_EQ(held(), before);
    EXPECT_EQ(wallet_accessor_test::transfer_count(w), 0u);
    EXPECT_EQ(wallet_accessor_test::payment_count(w), 0u);
  }

  // The first block of a batch must hang off the block we hold below it.
  TEST_F(WalletBlockLinkage, first_block_with_wrong_parent_is_refused)
  {
    auto stranger = make_block(crypto::rand<crypto::hash>(), 9, true);
    const auto before = held();
    EXPECT_THROW(process(9, {&stranger}), block_linkage_error);
    EXPECT_EQ(held(), before);
    EXPECT_EQ(wallet_accessor_test::transfer_count(w), 0u);
  }

  // A block is only ever added at the next height.
  TEST_F(WalletBlockLinkage, block_for_the_wrong_height_is_refused)
  {
    auto b11 = make_block(genuine[9].hash(), 11, true);
    EXPECT_THROW(wallet_accessor_test::new_blockchain_entry(w, b11.entry, b11.parsed, 11), tools::error::wallet_internal_error);
    EXPECT_EQ(wallet_accessor_test::chain(w).size(), CHAIN);
    EXPECT_EQ(wallet_accessor_test::transfer_count(w), 0u);
  }

  // A real reorg inside a batch (common block, then the other branch) still works.
  TEST_F(WalletBlockLinkage, reorg_inside_a_batch_still_works)
  {
    auto a10 = make_block(genuine[9].hash(), 10, true);
    auto a11 = make_block(a10.hash(), 11, false);
    EXPECT_EQ(process(9, {&genuine[9], &a10, &a11}), 2u);
    EXPECT_EQ(wallet_accessor_test::transfer_count(w), 1u);

    auto b10 = make_block(genuine[9].hash(), 10, false, std::nullopt, 2);
    auto b11 = make_block(b10.hash(), 11, false, std::nullopt, 2);
    auto b12 = make_block(b11.hash(), 12, false, std::nullopt, 2);
    process(9, {&genuine[9], &b10, &b11, &b12});
    auto& c = wallet_accessor_test::chain(w);
    ASSERT_EQ(c.size(), 13u);
    EXPECT_EQ(c[10], b10.hash());
    EXPECT_EQ(c[12], b12.hash());
    EXPECT_EQ(wallet_accessor_test::transfer_count(w), 0u); // the payment was on the losing branch
  }

  // A fake block at the tip cannot be told apart, but the honest node's next batch (which starts
  // at the common block below it) replaces it through the normal reorg path.
  TEST_F(WalletBlockLinkage, fake_tip_is_replaced_by_the_honest_chain)
  {
    auto fake10 = make_block(genuine[9].hash(), 10, true, std::nullopt, 1);
    process(9, {&genuine[9], &fake10});
    EXPECT_EQ(wallet_accessor_test::transfer_count(w), 1u);

    auto real10 = make_block(genuine[9].hash(), 10, false);
    auto real11 = make_block(real10.hash(), 11, false);
    process(9, {&genuine[9], &real10, &real11});
    EXPECT_EQ(wallet_accessor_test::chain(w)[10], real10.hash());
    EXPECT_EQ(wallet_accessor_test::transfer_count(w), 0u);
  }

  // A wallet that already holds a fake hash directly below a genuine one (stored before the fix):
  // the next batch starts at the genuine block, whose parent is not the stored hash. The wallet
  // detaches the bad hash and everything above it, and syncs again from below.
  TEST_F(WalletBlockLinkage, stored_fake_hash_below_the_batch_is_repaired)
  {
    auto fake10 = make_block(genuine[9].hash(), 10, true, std::nullopt, 1);
    process(9, {&genuine[9], &fake10});
    auto real10 = make_block(genuine[9].hash(), 10, false);
    auto real11 = make_block(real10.hash(), 11, false);
    auto real12 = make_block(real11.hash(), 12, false);
    // what an unfixed wallet did with [fake10, real11]: kept both
    wallet_accessor_test::chain(w).push_back(real11.hash());
    wallet_accessor_test::sync_cached_height(w);
    ASSERT_EQ(wallet_accessor_test::transfer_count(w), 1u);

    EXPECT_THROW(process(11, {&real11, &real12}), block_linkage_error);
    EXPECT_EQ(wallet_accessor_test::chain(w).size(), 10u); // fake 10 and everything above detached
    EXPECT_EQ(wallet_accessor_test::transfer_count(w), 0u);

    EXPECT_EQ(process(9, {&genuine[9], &real10, &real11, &real12}), 3u);
    EXPECT_EQ(wallet_accessor_test::chain(w)[10], real10.hash());
    EXPECT_EQ(wallet_accessor_test::chain(w).size(), 13u);
  }

  // A stranger whose hash is not the one we hold is refused without detaching anything.
  TEST_F(WalletBlockLinkage, no_repair_unless_the_first_block_is_the_one_we_hold)
  {
    auto stranger9 = make_block(crypto::rand<crypto::hash>(), 9, false);
    auto next = make_block(stranger9.hash(), 10, true);
    const auto before = held();
    EXPECT_THROW(process(9, {&stranger9, &next}), block_linkage_error);
    EXPECT_EQ(held(), before);
  }

  // Below a checkpoint the hash chain is trimmed: there is no stored parent to compare with.
  TEST_F(WalletBlockLinkage, trimmed_chain_gives_no_false_refusal)
  {
    auto& c = wallet_accessor_test::chain(w);
    c.trim(9); // keeps only height 9 onwards
    ASSERT_EQ(c.offset(), 9u);
    auto b10 = make_block(genuine[9].hash(), 10, false);
    EXPECT_EQ(process(9, {&genuine[9], &b10}), 1u);
    EXPECT_EQ(c.size(), 11u);
  }

  // A batch from height 0 has no parent to check.
  TEST_F(WalletBlockLinkage, batch_from_genesis_is_accepted)
  {
    auto& c = wallet_accessor_test::chain(w);
    c.clear();
    c.push_back(genuine[0].hash());
    wallet_accessor_test::sync_cached_height(w);
    EXPECT_EQ(process(0, {&genuine[0], &genuine[1], &genuine[2]}), 2u);
    EXPECT_EQ(c.size(), 3u);
  }

  // A null placeholder below the batch is not compared.
  TEST_F(WalletBlockLinkage, null_placeholder_below_is_not_compared)
  {
    wallet_accessor_test::chain(w)[8] = crypto::null_hash;
    auto b10 = make_block(genuine[9].hash(), 10, false);
    EXPECT_EQ(process(9, {&genuine[9], &b10}), 1u);
  }
}
