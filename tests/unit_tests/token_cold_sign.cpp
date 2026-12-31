// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// Cold-signing view of a token operation: wallet2::get_token_operation_details
// decodes the operation from the unsigned transaction's extra, and refuses a
// transaction whose type and operation disagree.
//
// Cold-signing change claims: wallet2::sign_tx must refuse, on every signing
// path (CLI, RPC and API all funnel through it), an unsigned transaction whose
// change_dts does not really return to this wallet, because the ownership
// identity comparison alone cannot see a third-party output labelled as
// change (it is neither claimed as ours nor decodes to us).
//
// Cold-signing amounts: wallet2::summarize_loaded_txs works out what the
// signing prompt shows (spent, sent, change, fee) for a file of transactions.
// Token change is what a transaction spends of a token minus what it sends
// and burns of it, taken off only where the transaction really pays it back.

#include "gtest/gtest.h"

#include "wallet/wallet2.h"
#include "wallet/tx_construction_data.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_basic/token_descriptor_operation_utils.h"

namespace
{
  using op_type = cryptonote::token_descriptor_operation_type;
  using cryptonote::txtype;

  class TokenColdSign : public ::testing::Test
  {
  protected:
    void SetUp() override
    {
      w.generate("", "testpass", crypto::secret_key(), true, false);
      own_key = w.get_account().get_keys().m_account_address.m_spend_public_key;
      crypto::secret_key ignored;
      crypto::generate_keys(other_key, ignored);
      token_id.data[0] = 0x42;
    }

    cryptonote::tx_extra_token_descriptor_operation update_op(const crypto::public_key& owner) const
    {
      cryptonote::tx_extra_token_descriptor_operation op{};
      op.operation_type = op_type::update_token;
      op.fields = static_cast<uint8_t>(cryptonote::token_field_descriptor | cryptonote::token_field_token_id);
      op.token_id = token_id;
      op.descriptor.ticker = "TEST";
      op.descriptor.full_name = "Test Token";
      op.descriptor.total_max_supply = 1000;
      op.descriptor.meta_info = "new info";
      op.descriptor.owner = owner;
      return op;
    }

    cryptonote::tx_extra_token_descriptor_operation amount_op(op_type type, uint64_t amount) const
    {
      cryptonote::tx_extra_token_descriptor_operation op{};
      op.operation_type = type;
      op.fields = static_cast<uint8_t>(cryptonote::token_field_token_id | cryptonote::token_field_amount);
      op.token_id = token_id;
      op.amount = amount;
      return op;
    }

    static wallet::tx_construction_data make_cd(txtype type, const std::vector<cryptonote::tx_extra_token_descriptor_operation>& ops)
    {
      wallet::tx_construction_data cd{};
      cd.tx_type = type;
      for (const auto& op : ops)
        EXPECT_TRUE(cryptonote::add_token_descriptor_operation_to_tx_extra(cd.extra, op));
      return cd;
    }

    static bool any_line_contains(const std::vector<std::string>& lines, const std::string& text)
    {
      for (const auto& line : lines)
        if (line.find(text) != std::string::npos)
          return true;
      return false;
    }

    tools::wallet2 w;
    crypto::public_key own_key, other_key;
    crypto::token_id token_id{};
  };
}

TEST_F(TokenColdSign, StandardTxHasNoOperation)
{
  tools::wallet2::token_operation_details d;
  std::string error;
  ASSERT_TRUE(w.get_token_operation_details(make_cd(txtype::standard, {}), d, error)) << error;
  EXPECT_FALSE(d.present);
  EXPECT_TRUE(w.describe_token_operation(d).empty());
}

TEST_F(TokenColdSign, UpdateKeepingOwnerIsShownAsOwn)
{
  tools::wallet2::token_operation_details d;
  std::string error;
  ASSERT_TRUE(w.get_token_operation_details(make_cd(txtype::update_token, {update_op(own_key)}), d, error)) << error;
  ASSERT_TRUE(d.present);
  EXPECT_EQ(d.type, op_type::update_token);
  EXPECT_EQ(d.token_id, token_id);
  EXPECT_TRUE(d.owner_is_this_wallet);
  const auto lines = w.describe_token_operation(d);
  EXPECT_TRUE(any_line_contains(lines, tools::type_to_hex(token_id)));
  EXPECT_TRUE(any_line_contains(lines, "new info"));
  EXPECT_FALSE(any_line_contains(lines, "TRANSFERS OWNERSHIP"));
}

TEST_F(TokenColdSign, UpdateChangingOwnerIsFlagged)
{
  tools::wallet2::token_operation_details d;
  std::string error;
  ASSERT_TRUE(w.get_token_operation_details(make_cd(txtype::update_token, {update_op(other_key)}), d, error)) << error;
  ASSERT_TRUE(d.present);
  EXPECT_FALSE(d.owner_is_this_wallet);
  const auto lines = w.describe_token_operation(d);
  EXPECT_TRUE(any_line_contains(lines, "TRANSFERS OWNERSHIP"));
  EXPECT_TRUE(any_line_contains(lines, tools::type_to_hex(other_key)));
}

TEST_F(TokenColdSign, MintAndBurnShowAmountAndTokenId)
{
  for (const auto& [type, op] : {std::pair{txtype::mint_token, op_type::mint_token}, std::pair{txtype::burn_token, op_type::burn_token}})
  {
    tools::wallet2::token_operation_details d;
    std::string error;
    ASSERT_TRUE(w.get_token_operation_details(make_cd(type, {amount_op(op, 123456)}), d, error)) << error;
    ASSERT_TRUE(d.present);
    EXPECT_TRUE(d.has_amount);
    EXPECT_EQ(d.amount, 123456u);
    EXPECT_EQ(d.token_id, token_id);
    // the wallet has not scanned this token's registration: the amount is shown raw
    EXPECT_FALSE(d.decimal_point.has_value());
    const auto lines = w.describe_token_operation(d);
    EXPECT_TRUE(any_line_contains(lines, "123456"));
    EXPECT_TRUE(any_line_contains(lines, tools::type_to_hex(token_id)));
  }
}

TEST_F(TokenColdSign, RegistrationShowsDescriptor)
{
  cryptonote::tx_extra_token_descriptor_operation op{};
  op.operation_type = op_type::register_token;
  op.fields = static_cast<uint8_t>(cryptonote::token_field_descriptor | cryptonote::token_field_token_id_salt);
  op.token_id_salt = 7;
  op.descriptor.ticker = "TEST";
  op.descriptor.full_name = "Test Token";
  op.descriptor.decimal_point = 2;
  op.descriptor.total_max_supply = 100000;
  op.descriptor.current_supply = 1000;
  op.descriptor.owner = own_key;

  tools::wallet2::token_operation_details d;
  std::string error;
  ASSERT_TRUE(w.get_token_operation_details(make_cd(txtype::register_privacy_token, {op}), d, error)) << error;
  ASSERT_TRUE(d.present);
  EXPECT_EQ(d.token_id, cryptonote::get_or_calculate_token_id(op));
  EXPECT_EQ(d.amount, 1000u);
  ASSERT_TRUE(d.decimal_point.has_value());
  EXPECT_EQ(*d.decimal_point, 2);
  EXPECT_TRUE(d.owner_is_this_wallet);
  EXPECT_TRUE(any_line_contains(w.describe_token_operation(d), "TEST"));
}

TEST_F(TokenColdSign, RefusesTypeAndOperationMismatch)
{
  tools::wallet2::token_operation_details d;
  std::string error;
  // declared as an update, carries a mint
  EXPECT_FALSE(w.get_token_operation_details(make_cd(txtype::update_token, {amount_op(op_type::mint_token, 5)}), d, error));
  EXPECT_FALSE(error.empty());
  // declared as a mint, carries an update
  EXPECT_FALSE(w.get_token_operation_details(make_cd(txtype::mint_token, {update_op(other_key)}), d, error));
}

TEST_F(TokenColdSign, RefusesOperationInNonTokenTx)
{
  tools::wallet2::token_operation_details d;
  std::string error;
  EXPECT_FALSE(w.get_token_operation_details(make_cd(txtype::standard, {update_op(other_key)}), d, error));
  EXPECT_FALSE(error.empty());
}

TEST_F(TokenColdSign, RefusesTokenTxWithoutExactlyOneOperation)
{
  tools::wallet2::token_operation_details d;
  std::string error;
  EXPECT_FALSE(w.get_token_operation_details(make_cd(txtype::update_token, {}), d, error));
  EXPECT_FALSE(w.get_token_operation_details(make_cd(txtype::update_token, {update_op(own_key), update_op(other_key)}), d, error));
}

TEST_F(TokenColdSign, RefusesOperationMissingItsFields)
{
  tools::wallet2::token_operation_details d;
  std::string error;
  auto op = amount_op(op_type::mint_token, 5);
  op.fields = static_cast<uint8_t>(cryptonote::token_field_token_id); // no amount
  EXPECT_FALSE(w.get_token_operation_details(make_cd(txtype::mint_token, {op}), d, error));
  auto upd = update_op(own_key);
  upd.fields = static_cast<uint8_t>(cryptonote::token_field_token_id); // no descriptor
  EXPECT_FALSE(w.get_token_operation_details(make_cd(txtype::update_token, {upd}), d, error));
}

namespace
{
  cryptonote::tx_destination_entry dest_to(const cryptonote::account_public_address& addr, uint64_t amount,
      const crypto::token_id& token = crypto::null_tid)
  {
    cryptonote::tx_destination_entry e{};
    e.addr = addr;
    e.amount = amount;
    e.token_id = token;
    return e;
  }

  // Runs the given construction data through the shared signing routine (the
  // one the RPC and API call with no further checks) and returns the error it
  // refused with, or "" if it signed. The dummy source cannot be constructed
  // into a transaction, so a run that passes every pre-construction check
  // still fails -- with an error that names none of the checks under test.
  std::string sign_error(tools::wallet2& w, const wallet::tx_construction_data& cd)
  {
    tools::wallet2::unsigned_tx_set set{};
    set.txes.push_back(cd);
    std::vector<tools::wallet2::pending_tx> ptx;
    tools::wallet2::signed_tx_set signed_txes{};
    try { w.sign_tx(set, ptx, signed_txes); }
    catch (const std::exception& e) { return e.what(); }
    return "";
  }

  wallet::tx_construction_data standard_cd()
  {
    wallet::tx_construction_data cd{};
    cd.tx_type = txtype::standard;
    cd.sources.emplace_back();
    return cd;
  }
}

TEST_F(TokenColdSign, RefusesChangeAddressedToAThirdParty)
{
  cryptonote::account_base attacker;
  attacker.generate();
  for (const auto& tid : {crypto::null_tid, token_id})
  {
    // the attack: the only real output pays the attacker, and the very same
    // output is labelled as this wallet's change, so a describing front-end
    // shows "nothing sent, only change"
    auto cd = standard_cd();
    cd.splitted_dsts.push_back(dest_to(attacker.get_keys().m_account_address, 1000, tid));
    cd.change_dts = cd.splitted_dsts.back();
    const std::string err = sign_error(w, cd);
    EXPECT_NE(err.find("claimed change address does not belong to this wallet"), std::string::npos) << err;
  }
}

TEST_F(TokenColdSign, RefusesChangeTheTransactionDoesNotPayBack)
{
  const auto own = w.get_account().get_keys().m_account_address;

  // claims more change than the transaction pays to our address
  auto cd = standard_cd();
  cd.splitted_dsts.push_back(dest_to(own, 40));
  cd.change_dts = dest_to(own, 100);
  std::string err = sign_error(w, cd);
  EXPECT_NE(err.find("claimed change does not match any output of the transaction"), std::string::npos) << err;

  // same address and amount, but a different asset does not back the claim
  cd = standard_cd();
  cd.splitted_dsts.push_back(dest_to(own, 100));
  cd.change_dts = dest_to(own, 100, token_id);
  err = sign_error(w, cd);
  EXPECT_NE(err.find("claimed change does not match any output of the transaction"), std::string::npos) << err;
}

TEST_F(TokenColdSign, HonestChangeClaimPassesTheChangeChecks)
{
  // change fully backed by a payment to our own address gets past the change
  // checks; the dummy source then fails tx construction, proving sign_tx got
  // through them rather than refusing earlier
  const auto own = w.get_account().get_keys().m_account_address;
  auto cd = standard_cd();
  cd.splitted_dsts.push_back(dest_to(own, 100));
  cd.change_dts = dest_to(own, 100);
  const std::string err = sign_error(w, cd);
  EXPECT_EQ(err.find("claimed change"), std::string::npos) << err;
  EXPECT_FALSE(err.empty());
}

TEST_F(TokenColdSign, ZeroChangeToDummyAddressIsNotRefused)
{
  // wallets deliberately route zero change to a freshly generated dummy
  // address; only a non-zero change claim must belong to this wallet
  cryptonote::account_base dummy;
  dummy.generate();
  auto cd = standard_cd();
  cd.splitted_dsts.push_back(dest_to(dummy.get_keys().m_account_address, 0));
  cd.change_dts = cd.splitted_dsts.back();
  const std::string err = sign_error(w, cd);
  EXPECT_EQ(err.find("claimed change"), std::string::npos) << err;
}

namespace
{
  constexpr uint64_t MAX_AMOUNT = std::numeric_limits<uint64_t>::max();

  cryptonote::tx_source_entry source_of(uint64_t amount, const crypto::token_id& token = crypto::null_tid)
  {
    cryptonote::tx_source_entry s{};
    s.amount = amount;
    s.token_id = token;
    s.outputs.resize(10);
    return s;
  }

  // an address of nobody in the test: a payee, or the dummy address the
  // wallet puts zero change on
  cryptonote::account_public_address new_address()
  {
    cryptonote::account_base a;
    a.generate();
    return a.get_keys().m_account_address;
  }

  class TokenColdSummary : public TokenColdSign
  {
  protected:
    void SetUp() override
    {
      TokenColdSign::SetUp();
      own = w.get_address();
      bob = new_address();
      other_token.data[0] = 0x43;
    }

    // A token burn as transfer_selected_rct builds it: the only destination is
    // a zero dummy; BDX change (if any) and token change go to the account's
    // main address; with no BDX change the change entry carries a dummy
    // address; a burn left with a single output gets a second, zero one.
    wallet::tx_construction_data burn(uint64_t token_in, uint64_t burned, uint64_t bdx_in, uint64_t bdx_change, uint32_t account = 0) const
    {
      auto cd = make_cd(txtype::burn_token, {amount_op(op_type::burn_token, burned)});
      const auto change_addr = w.get_subaddress({account, 0});
      cd.subaddr_account = account;
      cd.sources = {source_of(bdx_in), source_of(token_in, token_id)};
      cd.dests.push_back(dest_to(cryptonote::account_public_address{}, 0));
      cd.change_dts = bdx_change > 0 ? dest_to(change_addr, bdx_change) : dest_to(new_address(), 0);
      cd.splitted_dsts.push_back(cd.change_dts);
      if (token_in > burned)
        cd.splitted_dsts.push_back(dest_to(change_addr, token_in - burned, token_id));
      if (cd.splitted_dsts.size() < 2)
        cd.splitted_dsts.push_back(dest_to(new_address(), 0));
      return cd;
    }

    // A transfer of `sent` of `token` to `to` from account 0. With one
    // destination, zero BDX change goes to a dummy address.
    wallet::tx_construction_data token_transfer(const crypto::token_id& token, uint64_t token_in, uint64_t sent,
        const cryptonote::account_public_address& to, uint64_t bdx_in, uint64_t bdx_change) const
    {
      wallet::tx_construction_data cd{};
      cd.tx_type = txtype::standard;
      cd.sources = {source_of(bdx_in), source_of(token_in, token)};
      cd.dests.push_back(dest_to(to, sent, token));
      cd.splitted_dsts = cd.dests;
      cd.change_dts = bdx_change > 0 ? dest_to(own, bdx_change) : dest_to(new_address(), 0);
      cd.splitted_dsts.push_back(cd.change_dts);
      if (token_in > sent)
        cd.splitted_dsts.push_back(dest_to(own, token_in - sent, token));
      return cd;
    }

    wallet::tx_construction_data bdx_transfer(uint64_t sent, const cryptonote::account_public_address& to, uint64_t bdx_in, uint64_t bdx_change) const
    {
      wallet::tx_construction_data cd{};
      cd.tx_type = txtype::standard;
      cd.sources = {source_of(bdx_in)};
      cd.dests.push_back(dest_to(to, sent));
      cd.splitted_dsts = cd.dests;
      cd.change_dts = dest_to(own, bdx_change);
      cd.splitted_dsts.push_back(cd.change_dts);
      return cd;
    }

    bool summarize(const std::vector<wallet::tx_construction_data>& txs)
    {
      error.clear();
      return w.summarize_loaded_txs(txs.size(), [&txs](size_t n) -> const wallet::tx_construction_data& { return txs[n]; },
          summary, error);
    }

    // what the prompt shows as sent to `addr`, change taken off
    std::map<crypto::token_id, uint64_t> sent_to(const cryptonote::account_public_address& addr) const
    {
      const auto it = summary.destinations.find(addr);
      return it == summary.destinations.end() ? std::map<crypto::token_id, uint64_t>{} : it->second.amounts;
    }

    size_t dummy_outputs() const
    {
      return std::count_if(summary.destinations.begin(), summary.destinations.end(),
          [](const auto& d) { return d.second.amounts.empty(); });
    }

    using amounts = std::map<crypto::token_id, uint64_t>;

    cryptonote::account_public_address own, bob;
    crypto::token_id other_token{};
    tools::wallet2::loaded_txs_summary summary;
    std::string error;
  };
}

TEST_F(TokenColdSummary, BurnLeavingTokenChangeShowsThatChangeAndNothingSentToSelf)
{
  // spend a 100-unit output, burn 60, get 40 back
  ASSERT_TRUE(summarize({burn(100, 60, 1000, 900)})) << error;
  EXPECT_EQ(summary.change, (amounts{{crypto::null_tid, 900}, {token_id, 40}}));
  EXPECT_TRUE(sent_to(own).empty());
  ASSERT_TRUE(summary.change_address.has_value());
  EXPECT_EQ(*summary.change_address, own);
  EXPECT_FALSE(summary.change_is_subaddress);
  EXPECT_EQ(summary.inputs, (amounts{{crypto::null_tid, 1000}, {token_id, 100}}));
  EXPECT_EQ(summary.fee, 100u);
}

TEST_F(TokenColdSummary, BurnOfTheWholeInputHasNoTokenChange)
{
  ASSERT_TRUE(summarize({burn(100, 100, 1000, 900)})) << error;
  EXPECT_EQ(summary.change, (amounts{{crypto::null_tid, 900}}));
  EXPECT_TRUE(sent_to(own).empty());
  EXPECT_EQ(dummy_outputs(), 1u);
  EXPECT_EQ(summary.fee, 100u);
}

TEST_F(TokenColdSummary, BurnWithNoBdxChangeIsAcceptedAndShowsTheRealChangeAddress)
{
  // the BDX inputs exactly cover the fee, so change_dts carries a dummy address
  ASSERT_TRUE(summarize({burn(100, 60, 100, 0)})) << error;
  EXPECT_EQ(summary.change, (amounts{{token_id, 40}}));
  ASSERT_TRUE(summary.change_address.has_value());
  EXPECT_EQ(*summary.change_address, own);
  EXPECT_TRUE(sent_to(own).empty());
  EXPECT_EQ(dummy_outputs(), 1u);
  EXPECT_EQ(summary.fee, 100u);
}

TEST_F(TokenColdSummary, BurnFromAnotherAccountTakesTheChangeThere)
{
  w.add_subaddress_account("second");
  const auto account1 = w.get_subaddress({1, 0});
  ASSERT_TRUE(summarize({burn(100, 60, 1000, 900, 1)})) << error;
  EXPECT_EQ(summary.change, (amounts{{crypto::null_tid, 900}, {token_id, 40}}));
  ASSERT_TRUE(summary.change_address.has_value());
  EXPECT_EQ(*summary.change_address, account1);
  EXPECT_TRUE(summary.change_is_subaddress);
  EXPECT_TRUE(sent_to(account1).empty());
}

TEST_F(TokenColdSummary, TokenTransferWithNoBdxChangeIsAccepted)
{
  ASSERT_TRUE(summarize({token_transfer(token_id, 100, 30, bob, 100, 0)})) << error;
  EXPECT_EQ(sent_to(bob), (amounts{{token_id, 30}}));
  EXPECT_EQ(summary.change, (amounts{{token_id, 70}}));
  ASSERT_TRUE(summary.change_address.has_value());
  EXPECT_EQ(*summary.change_address, own);
  EXPECT_EQ(dummy_outputs(), 1u);
}

TEST_F(TokenColdSummary, TokenTransferToTwoPayeesWithNoBdxChangeShowsTheTokenChange)
{
  // with two destinations and no BDX change the wallet adds no change entry at all
  const auto carol = new_address();
  wallet::tx_construction_data cd{};
  cd.tx_type = txtype::standard;
  cd.sources = {source_of(100), source_of(100, token_id)};
  cd.dests = {dest_to(bob, 30, token_id), dest_to(carol, 10, token_id)};
  cd.splitted_dsts = cd.dests;
  cd.splitted_dsts.push_back(dest_to(own, 60, token_id));
  ASSERT_TRUE(summarize({cd})) << error;
  EXPECT_EQ(sent_to(bob), (amounts{{token_id, 30}}));
  EXPECT_EQ(sent_to(carol), (amounts{{token_id, 10}}));
  EXPECT_TRUE(sent_to(own).empty());
  EXPECT_EQ(summary.change, (amounts{{token_id, 60}}));
}

TEST_F(TokenColdSummary, TwoTransfersOfOneTokenInOneFile)
{
  ASSERT_TRUE(summarize({token_transfer(token_id, 100, 30, bob, 1000, 900),
                         token_transfer(token_id, 50, 20, bob, 1000, 900)})) << error;
  EXPECT_EQ(sent_to(bob), (amounts{{token_id, 50}}));
  EXPECT_TRUE(sent_to(own).empty());
  EXPECT_EQ(summary.change, (amounts{{crypto::null_tid, 1800}, {token_id, 100}}));
  EXPECT_EQ(summary.inputs, (amounts{{crypto::null_tid, 2000}, {token_id, 150}}));
  EXPECT_EQ(summary.fee, 200u);
}

TEST_F(TokenColdSummary, TransfersOfTwoTokensInOneFile)
{
  ASSERT_TRUE(summarize({token_transfer(token_id, 100, 30, bob, 1000, 900),
                         token_transfer(other_token, 50, 20, bob, 1000, 900)})) << error;
  EXPECT_EQ(sent_to(bob), (amounts{{token_id, 30}, {other_token, 20}}));
  EXPECT_TRUE(sent_to(own).empty());
  EXPECT_EQ(summary.change, (amounts{{crypto::null_tid, 1800}, {token_id, 70}, {other_token, 30}}));
}

TEST_F(TokenColdSummary, TokenTransferAndBdxPaymentToYourselfInOneFile)
{
  ASSERT_TRUE(summarize({token_transfer(token_id, 100, 30, bob, 1000, 900), bdx_transfer(500, own, 1000, 400)})) << error;
  EXPECT_EQ(sent_to(bob), (amounts{{token_id, 30}}));
  EXPECT_EQ(sent_to(own), (amounts{{crypto::null_tid, 500}}));
  EXPECT_EQ(summary.change, (amounts{{crypto::null_tid, 1300}, {token_id, 70}}));
  EXPECT_EQ(summary.fee, 200u);
}

TEST_F(TokenColdSummary, TokenTransferAndBdxTransferInOneFile)
{
  ASSERT_TRUE(summarize({token_transfer(token_id, 100, 30, bob, 1000, 900), bdx_transfer(500, bob, 1000, 400)})) << error;
  EXPECT_EQ(sent_to(bob), (amounts{{crypto::null_tid, 500}, {token_id, 30}}));
  EXPECT_TRUE(sent_to(own).empty());
  EXPECT_EQ(summary.change, (amounts{{crypto::null_tid, 1300}, {token_id, 70}}));
}

TEST_F(TokenColdSummary, TokensSentToYourOwnAddressStayShownBesideTheChange)
{
  ASSERT_TRUE(summarize({token_transfer(token_id, 100, 30, own, 1000, 900)})) << error;
  EXPECT_EQ(sent_to(own), (amounts{{token_id, 30}}));
  EXPECT_EQ(summary.change, (amounts{{crypto::null_tid, 900}, {token_id, 70}}));
}

TEST_F(TokenColdSummary, RefusesSendingAndBurningMoreThanItSpends)
{
  auto cd = burn(100, 60, 1000, 900);
  cd.dests.push_back(dest_to(bob, 50, token_id));
  cd.splitted_dsts.push_back(dest_to(bob, 50, token_id));
  EXPECT_FALSE(summarize({cd}));
  EXPECT_NE(error.find("sends and burns more of token"), std::string::npos) << error;
}

TEST_F(TokenColdSummary, RefusesTokenChangeThatIsNotPaidBack)
{
  // the change output is 10 short, and the 10 go to someone else
  auto cd = burn(100, 60, 1000, 900);
  cd.splitted_dsts.back().amount = 30;
  cd.splitted_dsts.push_back(dest_to(bob, 10, token_id));
  EXPECT_FALSE(summarize({cd}));
  EXPECT_NE(error.find("does not pay this wallet back the token change"), std::string::npos) << error;

  // the whole change goes to someone else
  cd = burn(100, 60, 1000, 900);
  cd.splitted_dsts.back().addr = bob;
  EXPECT_FALSE(summarize({cd}));
  EXPECT_NE(error.find("does not pay this wallet back the token change"), std::string::npos) << error;
}

TEST_F(TokenColdSummary, RefusesSumsThatOverflow)
{
  // inputs of one transaction
  auto cd = bdx_transfer(500, bob, 1000, 400);
  cd.sources.push_back(source_of(MAX_AMOUNT));
  EXPECT_FALSE(summarize({cd}));
  EXPECT_NE(error.find("overflow"), std::string::npos) << error;

  // inputs over the file
  auto big = bdx_transfer(500, bob, MAX_AMOUNT / 2 + 1, MAX_AMOUNT / 2 + 1 - 600);
  EXPECT_FALSE(summarize({big, big}));
  EXPECT_NE(error.find("overflow"), std::string::npos) << error;

  // outputs paid to one address: a real payment must not wrap to a small number
  cd = bdx_transfer(500, bob, 1000, 400);
  cd.splitted_dsts.push_back(dest_to(bob, MAX_AMOUNT));
  EXPECT_FALSE(summarize({cd}));
  EXPECT_NE(error.find("overflow"), std::string::npos) << error;

  // the token amount sent plus the burn
  cd = burn(100, 60, 1000, 900);
  cd.dests.push_back(dest_to(bob, MAX_AMOUNT, token_id));
  EXPECT_FALSE(summarize({cd}));
  EXPECT_NE(error.find("overflow"), std::string::npos) << error;
}

TEST_F(TokenColdSummary, RefusesChangeToMoreThanOneAddress)
{
  w.add_subaddress_account("second");
  EXPECT_FALSE(summarize({burn(100, 60, 1000, 900, 0), burn(100, 60, 1000, 900, 1)}));
  EXPECT_NE(error.find("more than one address"), std::string::npos) << error;
}

TEST_F(TokenColdSummary, RefusesBdxChangeToAThirdParty)
{
  auto cd = bdx_transfer(500, bob, 1000, 400);
  cd.change_dts.addr = bob;
  cd.splitted_dsts.back().addr = bob;
  EXPECT_FALSE(summarize({cd}));
  EXPECT_NE(error.find("claimed change address does not belong to this wallet"), std::string::npos) << error;
}

TEST_F(TokenColdSummary, FeeCountsOnlyBdx)
{
  // 1000 BDX in, 900 BDX change: the fee is 100 whatever the burned tokens
  EXPECT_EQ(tools::wallet2::native_fee(burn(100, 60, 1000, 900)), 100u);
  EXPECT_EQ(tools::wallet2::native_fee(token_transfer(token_id, 100, 30, bob, 1000, 900)), 100u);
}
