// A multisig co-signer rebuilds the transaction from the proposer's construction data but used to
// check only that the prefix hash matched. The prefix hash does not cover the RingCT base - output
// commitments, encrypted amounts, pseudo-outputs and fee - and native output amounts are zeroed
// before it is taken, so a malicious proposer could show one payment in the construction data and
// collect a valid signature for a transaction paying a different amount elsewhere. sign_multisig_tx
// now refuses to sign unless the base it rebuilt matches the base in the set. These tests cover the
// comparison that decides that: an untouched base matches, and any change to an amount-bearing
// field is rejected, while the ring signature scalars (which accumulate across rounds) are ignored.

#include "gtest/gtest.h"

#include "ringct/rctOps.h"
#include "ringct/rctTypes.h"
#include "wallet/wallet2.h"

class multisig_binding_accessor
{
public:
  static bool base_matches(const rct::rctSig& a, const rct::rctSig& b)
  {
    return tools::wallet2::multisig_rct_base_matches(a, b);
  }
};

namespace
{

// A CLSAG RingCT signature with a filled base (two inputs, two outputs) and some ring signature
// scalars, enough to exercise every field the comparison looks at.
rct::rctSig make_sig()
{
  rct::rctSig rv{};
  rv.type = rct::RCTType::CLSAG;
  rv.txnFee = 1000;

  rv.ecdhInfo.resize(2);
  for (auto& e : rv.ecdhInfo)
  {
    e.mask = rct::skGen();
    e.amount = rct::skGen();
  }

  rv.outPk.resize(2);
  for (auto& o : rv.outPk)
  {
    o.dest = rct::pkGen();
    o.mask = rct::pkGen();
  }

  rv.p.pseudoOuts.resize(2);
  for (auto& p : rv.p.pseudoOuts)
    p = rct::pkGen();

  // Ring signature scalars: present, and meant to be ignored by the comparison.
  rv.p.CLSAGs.resize(2);
  for (auto& clsag : rv.p.CLSAGs)
  {
    clsag.s.resize(11);
    for (auto& s : clsag.s)
      s = rct::skGen();
    clsag.c1 = rct::skGen();
    clsag.D = rct::pkGen();
  }
  return rv;
}

} // namespace

// An untouched copy of the base matches.
TEST(MultisigTxBinding, IdenticalBaseMatches)
{
  rct::rctSig a = make_sig();
  rct::rctSig b = a;
  EXPECT_TRUE(multisig_binding_accessor::base_matches(a, b));
}

// The ring signature scalars accumulate as co-signers add their shares; a difference there is not
// a tampered base and must not be rejected.
TEST(MultisigTxBinding, DifferentSignatureScalarsStillMatch)
{
  rct::rctSig a = make_sig();
  rct::rctSig b = a;
  b.p.CLSAGs[0].s[3] = rct::skGen(); // as if another signer had added a share
  b.p.CLSAGs[1].c1 = rct::skGen();
  EXPECT_TRUE(multisig_binding_accessor::base_matches(a, b));
}

// Changing the encrypted amount of an output - the core of the attack - is rejected.
TEST(MultisigTxBinding, ChangedEncryptedAmountRejected)
{
  rct::rctSig a = make_sig();
  rct::rctSig b = a;
  b.ecdhInfo[1].amount = rct::skGen();
  EXPECT_FALSE(multisig_binding_accessor::base_matches(a, b));
}

// Changing an output commitment (the Pedersen commitment to the amount) is rejected.
TEST(MultisigTxBinding, ChangedOutputCommitmentRejected)
{
  rct::rctSig a = make_sig();
  rct::rctSig b = a;
  b.outPk[1].mask = rct::pkGen();
  EXPECT_FALSE(multisig_binding_accessor::base_matches(a, b));
}

// The output one-time key (outPk.dest) and the ecdhInfo mask are not serialised in a multisig set
// (dest is restored from tx.vout and covered by the prefix hash; the mask is dropped for CLSAG),
// so the comparison does not look at them and a difference there is not a mismatch.
TEST(MultisigTxBinding, UnserialisedFieldsAreIgnored)
{
  rct::rctSig a = make_sig();
  rct::rctSig b = a;
  b.outPk[0].dest = rct::pkGen();
  b.ecdhInfo[0].mask = rct::skGen();
  EXPECT_TRUE(multisig_binding_accessor::base_matches(a, b));
}

// Input pseudo-output masks are freshly random in each construction (genRctSimple), so a co-signer
// rebuilding the transaction gets different pseudo-outputs than the proposer; they only balance
// inputs against outputs and cannot redirect funds, so a difference there must still match.
TEST(MultisigTxBinding, DifferentPseudoOutsStillMatch)
{
  rct::rctSig a = make_sig();
  rct::rctSig b = a;
  b.p.pseudoOuts[0] = rct::pkGen();
  b.p.pseudoOuts.push_back(rct::pkGen()); // even a different count is not a base mismatch
  EXPECT_TRUE(multisig_binding_accessor::base_matches(a, b));
}

// Changing the fee is rejected.
TEST(MultisigTxBinding, ChangedFeeRejected)
{
  rct::rctSig a = make_sig();
  rct::rctSig b = a;
  b.txnFee += 1;
  EXPECT_FALSE(multisig_binding_accessor::base_matches(a, b));
}

// A base with a different number of outputs is rejected (no out-of-range read).
TEST(MultisigTxBinding, DifferentOutputCountRejected)
{
  rct::rctSig a = make_sig();
  rct::rctSig b = a;
  b.ecdhInfo.pop_back();
  b.outPk.pop_back();
  EXPECT_FALSE(multisig_binding_accessor::base_matches(a, b));
}

// A different RingCT type is rejected.
TEST(MultisigTxBinding, DifferentTypeRejected)
{
  rct::rctSig a = make_sig();
  rct::rctSig b = a;
  b.type = rct::RCTType::Bulletproof2;
  EXPECT_FALSE(multisig_binding_accessor::base_matches(a, b));
}
