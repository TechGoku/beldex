#include "gtest/gtest.h"

#include "wallet/wallet2.h"

namespace
{
  using wallet::transfer_details;

  // The rule the wallet RPC's token balances follow for each output record.
  class WalletTokenBalance : public ::testing::Test
  {
  protected:
    void SetUp() override
    {
      w.generate("", "testpass", crypto::secret_key(), true, false);
    }

    static transfer_details token_output()
    {
      transfer_details td{};
      td.m_token_id = rct::rct2tid(rct::scalarmultBase(rct::d2h(29)));
      td.m_amount = 1000;
      return td;
    }

    tools::wallet2 w{cryptonote::network_type::TESTNET, 1, true};
  };

  TEST_F(WalletTokenBalance, unspent_unfrozen_token_output_counts)
  {
    const auto td = token_output();
    EXPECT_TRUE(w.is_token_balance_output(td, false));
    EXPECT_TRUE(w.is_token_balance_output(td, true));
  }

  TEST_F(WalletTokenBalance, frozen_token_output_does_not_count)
  {
    auto td = token_output();
    td.m_frozen = true;
    EXPECT_FALSE(w.is_token_balance_output(td, false));
    EXPECT_FALSE(w.is_token_balance_output(td, true));
  }

  TEST_F(WalletTokenBalance, strict_counts_only_confirmed_spends)
  {
    auto td = token_output();
    td.m_spent = true;
    td.m_spent_height = 0; // spent by a transaction still in the pool
    EXPECT_FALSE(w.is_token_balance_output(td, false));
    EXPECT_TRUE(w.is_token_balance_output(td, true));

    td.m_spent_height = 10;
    EXPECT_FALSE(w.is_token_balance_output(td, false));
    EXPECT_FALSE(w.is_token_balance_output(td, true));
  }

  TEST_F(WalletTokenBalance, native_output_is_not_a_token_balance)
  {
    auto td = token_output();
    td.m_token_id = crypto::null_tid;
    EXPECT_FALSE(w.is_token_balance_output(td, false));
  }
}
