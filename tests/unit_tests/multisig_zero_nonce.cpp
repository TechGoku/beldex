// Multisig signing nonces. Each signer adds k - c*mu_p*x to the signature, where x is its key share
// and k a one-time secret nonce from its own exported multisig info; the proposer names the nonce
// by its point k*G in used_L. A zero nonce makes that share -c*mu_p*x, so the proposer, who knows c
// and mu_p, reads x from it. Wallets used to wipe old nonces to zero but keep them in the list,
// and the identity point (0*G) in used_L selected one. These tests check that no zero nonce is
// kept, none is handed out, a set asking for one is refused, and the signer refuses k = 0.

#include "gtest/gtest.h"

#include <vector>

#include "common/combinator.h"
#include "crypto/crypto.h"
#include "ringct/rctOps.h"
#include "ringct/rctSigs.h"
#include "wallet/wallet2.h"
#include "wallet/wallet_errors.h"

class multisig_nonce_accessor
{
public:
  static tools::wallet2::transfer_container& transfers(tools::wallet2& w) { return w.m_transfers; }
  static rct::key get_multisig_k(tools::wallet2& w, size_t idx, const std::unordered_set<rct::key>& used_L)
  {
    return w.get_multisig_k(idx, used_L);
  }
};

namespace
{

using acc = multisig_nonce_accessor;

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
    ASSERT_TRUE(w.multisig(&ready));
    ASSERT_TRUE(ready);
    w.decrypt_keys("");
  }
}

// An output of the multisig wallet, enough for export_multisig to make nonces for it.
void add_output(tools::wallet2& w)
{
  tools::wallet2::transfer_details td{};
  td.m_block_height = 100;
  td.m_internal_output_index = 0;
  td.m_txid = crypto::rand<crypto::hash>();
  td.m_key_image = crypto::rand<crypto::key_image>();
  td.m_key_image_known = true;
  td.m_amount = 1000;
  td.m_rct = true;
  td.m_subaddr_index = {0, 0};
  cryptonote::txout_to_key target{};
  target.key = rct::rct2pk(rct::pkGen());
  cryptonote::tx_out out{};
  out.target = target;
  td.m_tx.vout.push_back(out);
  acc::transfers(w).push_back(td);
}

size_t zero_count(const std::vector<rct::key>& ks)
{
  size_t n = 0;
  for (const auto& k : ks)
    n += k == rct::zero();
  return n;
}

rct::key point(const rct::key& k)
{
  rct::key L;
  rct::scalarmultBase(L, k);
  return L;
}

// Nonces per output in one export: one per way to pick the other signers.
size_t nonces_per_export(size_t M, size_t N) { return tools::combinations_count(N - M, N - 1); }

struct case_mn { unsigned M, N; };
const case_mn shapes[] = {{2, 2}, {2, 3}, {3, 3}};

} // namespace

// The victim's set-up: export twice in one session (or sign, then export again).
TEST(MultisigZeroNonce, ExportTwiceLeavesNoZeroNonce)
{
  for (const auto& c : shapes)
  {
    SCOPED_TRACE(std::to_string(c.M) + "-of-" + std::to_string(c.N));
    std::vector<tools::wallet2> wallets(c.N);
    make_multisig_wallets(wallets, c.M);
    auto& victim = wallets[0];
    add_output(victim);
    add_output(victim);

    victim.export_multisig();
    victim.export_multisig();

    for (const auto& td : acc::transfers(victim))
    {
      EXPECT_EQ(zero_count(td.m_multisig_k), 0u);
      EXPECT_EQ(td.m_multisig_k.size(), nonces_per_export(c.M, c.N));
    }
  }
}

// The attack: the proposer puts the identity point (0*G) in used_L.
TEST(MultisigZeroNonce, IdentityInUsedLSelectsNoNonce)
{
  std::vector<tools::wallet2> wallets(2);
  make_multisig_wallets(wallets, 2);
  auto& victim = wallets[0];
  add_output(victim);
  victim.export_multisig();
  victim.export_multisig();

  EXPECT_THROW(acc::get_multisig_k(victim, 0, {rct::identity()}), tools::error::multisig_export_needed);
  EXPECT_EQ(acc::transfers(victim)[0].m_multisig_k.size(), 1u);
}

// A nonce the proposer names by its real point is still handed out, once.
TEST(MultisigZeroNonce, OwnNonceIsSelectedOnce)
{
  std::vector<tools::wallet2> wallets(2);
  make_multisig_wallets(wallets, 2);
  auto& victim = wallets[0];
  add_output(victim);
  victim.export_multisig();
  victim.export_multisig();

  const rct::key k = acc::transfers(victim)[0].m_multisig_k.front();
  const rct::key L = point(k);
  EXPECT_EQ(acc::get_multisig_k(victim, 0, {rct::identity(), L}), k);
  EXPECT_TRUE(acc::transfers(victim)[0].m_multisig_k.empty());
  EXPECT_THROW(acc::get_multisig_k(victim, 0, {L}), tools::error::multisig_export_needed);
}

// A zero entry that got in by another path is skipped and dropped, never returned.
TEST(MultisigZeroNonce, ZeroEntryIsSkippedAndDropped)
{
  std::vector<tools::wallet2> wallets(2);
  make_multisig_wallets(wallets, 2);
  auto& victim = wallets[0];
  add_output(victim);
  victim.export_multisig();

  auto& ks = acc::transfers(victim)[0].m_multisig_k;
  const rct::key k = ks.front();
  ks.insert(ks.begin(), rct::zero());

  EXPECT_EQ(acc::get_multisig_k(victim, 0, {rct::identity(), point(k)}), k);
  EXPECT_EQ(zero_count(ks), 0u);

  ks.assign(1, rct::zero());
  EXPECT_THROW(acc::get_multisig_k(victim, 0, {rct::identity()}), tools::error::multisig_export_needed);
  EXPECT_TRUE(ks.empty());
}

// sign_multisig_tx refuses a set whose used_L contains the identity point, before using any nonce.
TEST(MultisigZeroNonce, SignMultisigTxRefusesIdentityInUsedL)
{
  std::vector<tools::wallet2> wallets(2);
  make_multisig_wallets(wallets, 2);
  auto& victim = wallets[0];
  add_output(victim);
  victim.export_multisig();
  victim.export_multisig();

  tools::wallet2::multisig_tx_set set;
  set.m_ptx.resize(1);
  auto& ptx = set.m_ptx[0];
  ptx.construction_data.selected_transfers = {0};
  ptx.construction_data.sources.resize(1);
  ptx.multisig_sigs.resize(1);
  ptx.multisig_sigs[0].used_L = {rct::identity()};
  set.m_signers.insert(wallets[1].get_multisig_signer_public_key());

  std::vector<crypto::hash> txids;
  try
  {
    victim.sign_multisig_tx(set, txids);
    FAIL() << "a set asking for a zero nonce was signed";
  }
  catch (const tools::error::wallet_internal_error& e)
  {
    EXPECT_NE(std::string{e.what()}.find("zero nonce"), std::string::npos) << e.what();
  }
  EXPECT_EQ(acc::transfers(victim)[0].m_multisig_k.size(), 1u);
  EXPECT_EQ(zero_count(acc::transfers(victim)[0].m_multisig_k), 0u);
}

// Saving a prepared set drops the proposer's used nonces for its inputs, leaving no zeros.
TEST(MultisigZeroNonce, SaveMultisigTxDropsUsedNonces)
{
  std::vector<tools::wallet2> wallets(2);
  make_multisig_wallets(wallets, 2);
  auto& proposer = wallets[0];
  add_output(proposer);
  add_output(proposer);
  proposer.export_multisig();

  tools::wallet2::multisig_tx_set set;
  set.m_ptx.resize(1);
  set.m_ptx[0].construction_data.selected_transfers = {0};
  proposer.save_multisig_tx(set);

  EXPECT_TRUE(acc::transfers(proposer)[0].m_multisig_k.empty());
  EXPECT_EQ(acc::transfers(proposer)[1].m_multisig_k.size(), 1u);
}

namespace
{
// Signature parts for one input: ring of 11, the real input at position 3.
rct::multisig_out make_msout(bool clsag)
{
  rct::multisig_out msout;
  msout.c.push_back(rct::skGen());
  if (clsag)
    msout.mu_p.push_back(rct::skGen());
  return msout;
}

rct::rctSig make_clsag_sig()
{
  rct::rctSig rv;
  rv.type = rct::RCTType::CLSAG;
  rv.p.CLSAGs.resize(1);
  rv.p.CLSAGs[0].s.resize(11);
  for (auto& s : rv.p.CLSAGs[0].s)
    s = rct::skGen();
  return rv;
}

rct::rctSig make_mlsag_sig()
{
  rct::rctSig rv;
  rv.type = rct::RCTType::Bulletproof2;
  rv.p.MGs.resize(1);
  rv.p.MGs[0].ss.resize(11);
  for (auto& row : rv.p.MGs[0].ss)
    row = {rct::skGen(), rct::skGen()};
  return rv;
}
// 1/a mod l, as a^(l-2).
rct::key sc_inverse(const rct::key& a)
{
  static const unsigned char l_minus_2[32] = {0xeb, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10};
  rct::key r = rct::identity(); // scalar 1
  for (int i = 255; i >= 0; --i)
  {
    sc_mul(r.bytes, r.bytes, r.bytes);
    if (l_minus_2[i / 8] >> (i % 8) & 1)
      sc_mul(r.bytes, r.bytes, a.bytes);
  }
  return r;
}
} // namespace

// Why a zero nonce is fatal: the signer's share of s gives its key share straight away.
TEST(MultisigZeroNonce, ZeroNonceShareRevealsTheKeyShare)
{
  const rct::key x = rct::skGen(), c = rct::skGen(), mu = rct::skGen();
  rct::key cmu, share, neg, inv, recovered;
  sc_mul(cmu.bytes, c.bytes, mu.bytes);
  sc_mulsub(share.bytes, cmu.bytes, x.bytes, rct::zero().bytes); // 0 - c*mu*x
  sc_sub(neg.bytes, rct::zero().bytes, share.bytes);              // c*mu*x
  inv = sc_inverse(cmu);
  sc_mul(recovered.bytes, neg.bytes, inv.bytes);
  EXPECT_EQ(recovered, x);
}

TEST(MultisigZeroNonce, SignMultisigClsagRefusesZeroK)
{
  const std::vector<unsigned int> indices{3};
  const rct::multisig_out msout = make_msout(true);
  const rct::key x = rct::skGen();

  rct::rctSig rv = make_clsag_sig();
  const rct::key before = rv.p.CLSAGs[0].s[3];
  EXPECT_FALSE(rct::signMultisig(rv, indices, {rct::zero()}, msout, x));
  EXPECT_EQ(rv.p.CLSAGs[0].s[3], before);

  rct::rctSig ok = make_clsag_sig();
  EXPECT_TRUE(rct::signMultisig(ok, indices, {rct::skGen()}, msout, x));
}

TEST(MultisigZeroNonce, SignMultisigMlsagRefusesZeroK)
{
  const std::vector<unsigned int> indices{3};
  const rct::multisig_out msout = make_msout(false);
  const rct::key x = rct::skGen();

  rct::rctSig rv = make_mlsag_sig();
  const rct::key before = rv.p.MGs[0].ss[3][0];
  EXPECT_FALSE(rct::signMultisig(rv, indices, {rct::zero()}, msout, x));
  EXPECT_EQ(rv.p.MGs[0].ss[3][0], before);

  rct::rctSig ok = make_mlsag_sig();
  EXPECT_TRUE(rct::signMultisig(ok, indices, {rct::skGen()}, msout, x));
}
