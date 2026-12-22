// Multisig wallets and privacy tokens: a token input's ZY_sig and the owner signature of
// register/mint/update need the whole spend key and have no multisig mode, so a multisig
// wallet must refuse every token operation up front (and its members must refuse to co-sign
// one), while BDX keeps working. Tokens already held can be recovered by any M members.

#include "gtest/gtest.h"

#include <algorithm>
#include <vector>

#include "crypto/crypto.h"
#include "ringct/rctOps.h"
#include "wallet/wallet2.h"
#include "wallet/wallet_errors.h"

using cryptonote::txtype;

namespace
{

void make_plain_wallet(tools::wallet2& wallet)
{
  wallet.init("");
  wallet.set_subaddress_lookahead(1, 1);
  crypto::secret_key spendkey = rct::rct2sk(rct::skGen());
  wallet.generate("", "", spendkey, true, false);
}

// N wallets turned into one M-of-N multisig wallet. Keys are left decrypted.
void make_multisig_wallets(std::vector<tools::wallet2>& wallets, unsigned int M)
{
  std::vector<std::string> infos(wallets.size());
  for (size_t i = 0; i < wallets.size(); ++i)
  {
    make_plain_wallet(wallets[i]);
    wallets[i].decrypt_keys("");
    infos[i] = wallets[i].get_multisig_info();
    wallets[i].encrypt_keys("");
  }

  std::vector<std::string> round;
  for (auto& w : wallets)
    round.push_back(w.make_multisig("", infos, M));
  while (!round[0].empty())
  {
    std::vector<std::string> next;
    for (auto& w : wallets)
      next.push_back(w.exchange_multisig_keys("", round));
    round = std::move(next);
  }

  for (auto& w : wallets)
  {
    bool ready = false;
    uint32_t threshold = 0, total = 0;
    ASSERT_TRUE(w.multisig(&ready, &threshold, &total));
    ASSERT_TRUE(ready);
    ASSERT_EQ(threshold, M);
    ASSERT_EQ(total, wallets.size());
    ASSERT_EQ(w.get_account().get_keys().m_account_address.m_spend_public_key,
              wallets[0].get_account().get_keys().m_account_address.m_spend_public_key);
    w.decrypt_keys("");
  }
}

epee::wipeable_string decoded_seed(const tools::wallet2& w)
{
  epee::wipeable_string hex;
  EXPECT_TRUE(w.get_multisig_seed(hex));
  auto bytes = hex.parse_hexstr();
  EXPECT_TRUE(bytes.has_value());
  return bytes ? *bytes : epee::wipeable_string{};
}

// every way of picking k of n members
std::vector<std::vector<size_t>> subsets(size_t n, size_t k)
{
  std::vector<std::vector<size_t>> out;
  std::vector<bool> pick(n, false);
  std::fill(pick.begin(), pick.begin() + k, true);
  do
  {
    std::vector<size_t> s;
    for (size_t i = 0; i < n; ++i)
      if (pick[i])
        s.push_back(i);
    out.push_back(s);
  } while (std::prev_permutation(pick.begin(), pick.end()));
  return out;
}

cryptonote::tx_destination_entry token_destination(const tools::wallet2& w)
{
  cryptonote::tx_destination_entry d;
  d.addr = w.get_account().get_keys().m_account_address;
  d.amount = 1000;
  d.token_id = crypto::rand<crypto::token_id>();
  return d;
}

cryptonote::tx_destination_entry bdx_destination(const tools::wallet2& w)
{
  cryptonote::tx_destination_entry d;
  d.addr = w.get_account().get_keys().m_account_address;
  d.amount = 1000;
  return d;
}

constexpr txtype TOKEN_OPS[] = {txtype::register_privacy_token, txtype::mint_token, txtype::update_token, txtype::burn_token};

void check_recovery(size_t N, unsigned int M)
{
  std::vector<tools::wallet2> wallets(N);
  make_multisig_wallets(wallets, M);
  const auto& group = wallets[0].get_account().get_keys().m_account_address;

  std::vector<epee::wipeable_string> seeds;
  for (const auto& w : wallets)
  {
    seeds.push_back(decoded_seed(w));
    ASSERT_FALSE(seeds.back().empty()) << "get_multisig_seed returned an empty seed";
  }

  for (const auto& members : subsets(N, M))
  {
    std::vector<epee::wipeable_string> chosen;
    for (size_t i : members)
      chosen.push_back(seeds[i]);
    cryptonote::account_public_address address;
    crypto::secret_key view;
    const crypto::secret_key spend = tools::wallet2::recover_multisig_spend_key(chosen, address, view);
    crypto::public_key spend_pub;
    ASSERT_TRUE(crypto::secret_key_to_public_key(spend, spend_pub));
    EXPECT_EQ(spend_pub, group.m_spend_public_key);
    EXPECT_EQ(address.m_spend_public_key, group.m_spend_public_key);
    EXPECT_EQ(address.m_view_public_key, group.m_view_public_key);
    EXPECT_EQ(view, wallets[0].get_account().get_keys().m_view_secret_key);

    // With M < N the members' signer keys overlap, so their plain sum is not the spend key:
    // the distinct multisig keys (from the seeds) are needed.
    if (M < N)
    {
      rct::key sum = rct::zero();
      for (size_t i : members)
        sc_add(sum.bytes, sum.bytes, rct::sk2rct(wallets[i].get_account().get_keys().m_spend_secret_key).bytes);
      crypto::public_key sum_pub;
      ASSERT_TRUE(crypto::secret_key_to_public_key(rct::rct2sk(sum), sum_pub));
      EXPECT_NE(sum_pub, group.m_spend_public_key);
    }
  }

  // M-1 members are not enough
  std::vector<epee::wipeable_string> too_few(seeds.begin(), seeds.begin() + (M - 1));
  cryptonote::account_public_address address;
  crypto::secret_key view;
  EXPECT_THROW(tools::wallet2::recover_multisig_spend_key(too_few, address, view), tools::error::wallet_internal_error);

  // the same member twice does not count as two
  std::vector<epee::wipeable_string> repeated(M, seeds[0]);
  EXPECT_THROW(tools::wallet2::recover_multisig_spend_key(repeated, address, view), tools::error::wallet_internal_error);
}

} // namespace

// ── recovery threshold ─────────────────────────────────────────────────────────────
TEST(MultisigTokens, RecoveryFrom2of2)  { check_recovery(2, 2); }
TEST(MultisigTokens, RecoveryFrom2of3)  { check_recovery(3, 2); }
TEST(MultisigTokens, RecoveryFrom3of4)  { check_recovery(4, 3); }

TEST(MultisigTokens, RecoveryRejectsSeedsFromAnotherWallet)
{
  std::vector<tools::wallet2> a(3), b(3);
  make_multisig_wallets(a, 2);
  make_multisig_wallets(b, 2);
  std::vector<epee::wipeable_string> mixed{decoded_seed(a[0]), decoded_seed(b[1])};
  cryptonote::account_public_address address;
  crypto::secret_key view;
  EXPECT_THROW(tools::wallet2::recover_multisig_spend_key(mixed, address, view), tools::error::wallet_internal_error);
}

// ── the refusal ────────────────────────────────────────────────────────────────────
TEST(MultisigTokens, MultisigWalletRefusesEveryTokenOperation)
{
  std::vector<tools::wallet2> wallets(3);
  make_multisig_wallets(wallets, 2);
  tools::wallet2& w = wallets[0];

  for (const txtype t : TOKEN_OPS)
  {
    EXPECT_TRUE(w.needs_token_signature(t, {}, {}));
    EXPECT_THROW(w.throw_if_multisig_token_op(t, {}), tools::error::multisig_tokens_unsupported);
  }
  // a token destination in an ordinary transfer
  EXPECT_THROW(w.throw_if_multisig_token_op(txtype::standard, {token_destination(w)}), tools::error::multisig_tokens_unsupported);
  EXPECT_THROW(w.throw_if_multisig_token_op(txtype::standard, {bdx_destination(w), token_destination(w)}), tools::error::multisig_tokens_unsupported);
  // a token sweep
  EXPECT_THROW(w.throw_if_multisig_token_request(crypto::rand<crypto::token_id>()), tools::error::multisig_tokens_unsupported);
}

TEST(MultisigTokens, TokenEntryPointsRefuseBeforeTalkingToTheDaemon)
{
  // no daemon is configured: the multisig refusal must come first, not a daemon error
  std::vector<tools::wallet2> wallets(2);
  make_multisig_wallets(wallets, 2);
  tools::wallet2& w = wallets[0];
  const crypto::token_id tid = crypto::rand<crypto::token_id>();
  const auto& addr = w.get_account().get_keys().m_account_address;

  EXPECT_THROW(w.create_privacy_token_registration_tx({token_destination(w)}, tid, 9, 0, {}, 0, {}), tools::error::multisig_tokens_unsupported);
  EXPECT_THROW(w.create_token_mint_tx({token_destination(w)}, tid, 9, 0, {}, 0, {}), tools::error::multisig_tokens_unsupported);
  EXPECT_THROW(w.create_token_update_tx(tid, 9, 0, {}, 0, {}), tools::error::multisig_tokens_unsupported);
  EXPECT_THROW(w.create_token_burn_tx(tid, 1, 9, 0, {}, 0, {}), tools::error::multisig_tokens_unsupported);

  cryptonote::beldex_construct_tx_params params{};
  params.tx_type = txtype::standard;
  EXPECT_THROW(w.create_transactions_2({token_destination(w)}, 9, 0, 0, {}, 0, {}, params), tools::error::multisig_tokens_unsupported);
  EXPECT_THROW(w.create_transactions_all(0, addr, false, 1, 9, 0, 0, {}, 0, {}, tid), tools::error::multisig_tokens_unsupported);
  EXPECT_THROW(w.create_transactions_single(crypto::key_image{}, addr, false, 1, 9, 0, 0, {}, tid), tools::error::multisig_tokens_unsupported);
  EXPECT_THROW(w.create_unmixable_sweep_transactions(tid), tools::error::multisig_tokens_unsupported);
}

TEST(MultisigTokens, MultisigWalletStillAllowsBdx)
{
  std::vector<tools::wallet2> wallets(3);
  make_multisig_wallets(wallets, 2);
  tools::wallet2& w = wallets[0];

  for (const txtype t : {txtype::standard, txtype::stake, txtype::beldex_name_system, txtype::coin_burn})
  {
    EXPECT_FALSE(w.needs_token_signature(t, {bdx_destination(w)}, {}));
    EXPECT_NO_THROW(w.throw_if_multisig_token_op(t, {bdx_destination(w)}));
  }
  EXPECT_NO_THROW(w.throw_if_multisig_token_request(std::nullopt));
  EXPECT_FALSE(w.multisig_holds_unspendable_tokens()); // holds nothing
}

TEST(MultisigTokens, OrdinaryWalletIsNotAffected)
{
  tools::wallet2 w;
  make_plain_wallet(w);
  ASSERT_FALSE(w.multisig());

  for (const txtype t : TOKEN_OPS)
    EXPECT_NO_THROW(w.throw_if_multisig_token_op(t, {token_destination(w)}));
  EXPECT_NO_THROW(w.throw_if_multisig_token_op(txtype::standard, {token_destination(w)}));
  EXPECT_NO_THROW(w.throw_if_multisig_token_request(crypto::rand<crypto::token_id>()));
  EXPECT_FALSE(w.multisig_holds_unspendable_tokens());
}

// ── co-signing ─────────────────────────────────────────────────────────────────────
TEST(MultisigTokens, PendingTxTokenDetection)
{
  tools::wallet2::pending_tx bdx{};
  bdx.construction_data.sources.resize(1);
  bdx.construction_data.splitted_dsts.resize(1);
  EXPECT_FALSE(tools::wallet2::pending_tx_has_tokens(bdx));

  auto token_source = bdx;
  token_source.construction_data.sources[0].token_id = crypto::rand<crypto::token_id>();
  EXPECT_TRUE(tools::wallet2::pending_tx_has_tokens(token_source));

  auto token_dest = bdx;
  token_dest.construction_data.splitted_dsts[0].token_id = crypto::rand<crypto::token_id>();
  EXPECT_TRUE(tools::wallet2::pending_tx_has_tokens(token_dest));

  auto token_change = bdx;
  token_change.change_dts.token_id = crypto::rand<crypto::token_id>();
  EXPECT_TRUE(tools::wallet2::pending_tx_has_tokens(token_change));

  for (const txtype t : TOKEN_OPS)
  {
    auto op = bdx;
    op.construction_data.tx_type = t;
    EXPECT_TRUE(tools::wallet2::pending_tx_has_tokens(op));
  }

  auto token_out = bdx;
  token_out.tx.vout.emplace_back();
  token_out.tx.vout.back().target = cryptonote::tx_out_zyphora{};
  EXPECT_TRUE(tools::wallet2::pending_tx_has_tokens(token_out));
}

TEST(MultisigTokens, CosignerRefusesATokenSet)
{
  std::vector<tools::wallet2> wallets(3);
  make_multisig_wallets(wallets, 2);
  tools::wallet2& cosigner = wallets[1];
  std::vector<crypto::hash> txids;

  tools::wallet2::pending_tx bdx{};
  bdx.construction_data.sources.resize(1);
  bdx.construction_data.splitted_dsts.resize(1);

  auto token_source = bdx;
  token_source.construction_data.sources[0].token_id = crypto::rand<crypto::token_id>();
  tools::wallet2::multisig_tx_set with_token_input;
  with_token_input.m_ptx = {bdx, token_source}; // one token tx anywhere in the set is enough
  EXPECT_THROW(cosigner.sign_multisig_tx(with_token_input, txids), tools::error::multisig_tokens_unsupported);

  auto mint = bdx;
  mint.construction_data.tx_type = txtype::mint_token;
  tools::wallet2::multisig_tx_set with_mint;
  with_mint.m_ptx = {mint};
  EXPECT_THROW(cosigner.sign_multisig_tx(with_mint, txids), tools::error::multisig_tokens_unsupported);

  // a BDX set gets past the token check (and then fails for its own reason: it has no signatures)
  tools::wallet2::multisig_tx_set bdx_only;
  bdx_only.m_ptx = {bdx};
  try
  {
    cosigner.sign_multisig_tx(bdx_only, txids);
    ADD_FAILURE() << "an unsigned set should not sign";
  }
  catch (const tools::error::multisig_tokens_unsupported&)
  {
    ADD_FAILURE() << "a BDX-only set was refused as a token set";
  }
  catch (const std::exception&)
  {
  }
}
