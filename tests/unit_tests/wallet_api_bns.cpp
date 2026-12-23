// The wallet library (GUI and mobile apps) accepts a .bdx name as a recipient and used to resolve it
// through whatever node it was connected to, even a remote node it had itself marked untrusted. A BNS
// record is encrypted with a key derived from the name alone, so that node could answer with its own
// address and receive the payment. createTransactionMultDest now resolves names only through a trusted
// daemon (as the CLI and wallet RPC do), and an unresolvable name is an error instead of a crash.

#include "gtest/gtest.h"

#include <memory>
#include <string>

#include "common/fs.h"
#include "wallet/api/wallet2_api.h"

namespace
{

class WalletApiBns : public ::testing::Test
{
protected:
  void SetUp() override
  {
    m_dir = fs::temp_directory_path() / ("wallet_api_bns_" + std::to_string(::getpid()) + "_" +
                                         ::testing::UnitTest::GetInstance()->current_test_info()->name());
    fs::create_directories(m_dir);
    m_mgr = Wallet::WalletManagerFactory::getWalletManager();
    m_wallet = m_mgr->createWallet((m_dir / "w").string(), "", "English", Wallet::NetworkType::TESTNET);
    ASSERT_NE(m_wallet, nullptr);
    ASSERT_TRUE(m_wallet->good()) << m_wallet->status().second;
  }

  void TearDown() override
  {
    if (m_wallet)
      m_mgr->closeWallet(m_wallet, false);
    std::error_code ec;
    fs::remove_all(m_dir, ec);
  }

  // Status error string of a send to `dest`; empty when the call succeeded.
  std::string send_error(const std::string& dest)
  {
    std::unique_ptr<Wallet::PendingTransaction> tx{
        m_wallet->createTransactionMultDest({dest}, std::vector<uint64_t>{1000000000})};
    if (!tx)
      return "null PendingTransaction";
    return tx->good() ? "" : tx->status().second;
  }

  fs::path m_dir;
  Wallet::WalletManagerBase* m_mgr = nullptr;
  Wallet::Wallet* m_wallet = nullptr;
};

} // namespace

// With an untrusted daemon (the library's setting for any remote node) a name is never resolved.
TEST_F(WalletApiBns, NameIsRefusedWithAnUntrustedDaemon)
{
  m_wallet->setTrustedDaemon(false);
  EXPECT_EQ(send_error("someone.bdx"), "BNS names can only be resolved with a trusted daemon");
}

// A raw address needs no daemon to parse, so the gate does not apply to it: the send gets past
// destination parsing (and then fails for an unrelated reason, there is no daemon or balance here).
TEST_F(WalletApiBns, RawAddressIsNotAffectedByTheGate)
{
  m_wallet->setTrustedDaemon(false);
  const std::string err = send_error(m_wallet->address());
  EXPECT_EQ(err.find("trusted daemon"), std::string::npos) << err;
  EXPECT_EQ(err.find("Invalid destination address"), std::string::npos) << err;
}

// With a trusted daemon a name that cannot be resolved (here: no daemon answers) is an error, not
// a dereference of an empty optional (BELDEXAC-1267).
TEST_F(WalletApiBns, UnresolvableNameWithTrustedDaemonIsAnError)
{
  m_wallet->setTrustedDaemon(true);
  EXPECT_EQ(send_error("nobody-has-this.bdx"), "Invalid destination address");
}

// Something that is neither an address nor a valid name is still rejected cleanly.
TEST_F(WalletApiBns, GarbageDestinationIsAnError)
{
  m_wallet->setTrustedDaemon(true);
  EXPECT_EQ(send_error("not an address!"), "Invalid destination address");
  m_wallet->setTrustedDaemon(false);
  EXPECT_EQ(send_error("not an address!"), "Invalid destination address");
}
