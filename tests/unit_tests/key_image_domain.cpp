// Copyright (c) 2026, The Beldex Project
//
// All rights reserved.
//
// Peer-supplied curve points that are not points at all must be refused, not thrown on: a key
// image in a tx input, and an output commitment read while parsing a tx (BELDEXAC-1482).

#include "gtest/gtest.h"

#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_core/cryptonote_core.h"
#include "crypto/crypto-ops.h"
#include "ringct/rctOps.h"

namespace
{
  // 32 bytes that do not decode to a curve point.
  rct::key not_a_point()
  {
    rct::key k = rct::zero();
    for (unsigned i = 2; i < 256; ++i)
    {
      k.bytes[0] = static_cast<unsigned char>(i);
      ge_p3 p;
      if (ge_frombytes_vartime(&p, k.bytes) != 0)
        return k;
    }
    throw std::runtime_error("no non-point found");
  }

  // (0, -1): a curve point of order 2, so not in the prime-order subgroup.
  rct::key order_two_point()
  {
    rct::key k;
    std::memset(k.bytes, 0xff, sizeof(k.bytes));
    k.bytes[0] = 0xec;
    k.bytes[31] = 0x7f;
    return k;
  }

  crypto::key_image real_key_image()
  {
    crypto::public_key pub;
    crypto::secret_key sec;
    crypto::generate_keys(pub, sec);
    crypto::key_image ki;
    crypto::generate_key_image(pub, sec, ki);
    return ki;
  }

  crypto::key_image as_key_image(const rct::key& k) { return rct::rct2ki(k); }

  cryptonote::transaction tx_with_inputs(const std::vector<crypto::key_image>& kis, bool token)
  {
    cryptonote::transaction tx;
    for (const auto& ki : kis)
    {
      if (token)
      {
        cryptonote::txin_zy_input in;
        in.key_offsets = {1};
        in.k_image = ki;
        tx.vin.emplace_back(in);
      }
      else
      {
        cryptonote::txin_to_key in;
        in.amount = 0;
        in.key_offsets = {1};
        in.k_image = ki;
        tx.vin.emplace_back(in);
      }
    }
    return tx;
  }

  // A native one-in one-out bulletproof+ tx whose single output commitment is `mask`.
  cryptonote::blobdata tx_blob_with_commitment(const rct::key& mask)
  {
    cryptonote::transaction tx;
    tx.version = cryptonote::txversion::v4_tx_types;
    tx.type = cryptonote::txtype::standard;
    tx.unlock_time = 0;

    cryptonote::txin_to_key in;
    in.amount = 0;
    in.key_offsets = {1, 2};
    in.k_image = real_key_image();
    tx.vin.emplace_back(in);

    cryptonote::tx_out out;
    out.amount = 0;
    out.target = cryptonote::txout_to_key{rct::rct2pk(rct::scalarmultBase(rct::skGen()))};
    tx.vout.push_back(out);
    tx.output_unlock_times = {0};

    rct::rctSig& rv = tx.rct_signatures;
    rv.type = rct::RCTType::BulletproofPlus;
    rv.txnFee = 1;
    rv.ecdhInfo.resize(1);
    rv.outPk.resize(1);
    rv.outPk[0].mask = mask;

    rct::BulletproofPlus bpp;
    bpp.A = bpp.A1 = bpp.B = rct::identity();
    bpp.r1 = bpp.s1 = bpp.d1 = rct::zero();
    bpp.L = rct::keyV(6, rct::identity());
    bpp.R = rct::keyV(6, rct::identity());
    rv.p.bulletproofs_plus.push_back(bpp);

    rct::clsag sig;
    sig.s = rct::keyV(2, rct::zero());
    sig.c1 = rct::zero();
    sig.D = rct::identity();
    rv.p.CLSAGs.push_back(sig);
    rv.p.pseudoOuts.push_back(rct::identity());

    return cryptonote::t_serializable_object_to_blob(tx);
  }
}

TEST(key_image_domain, refuses_non_points_without_throwing)
{
  const crypto::key_image good = real_key_image();
  const crypto::key_image junk = as_key_image(not_a_point());
  const crypto::key_image small_order = as_key_image(order_two_point());
  const crypto::key_image with_torsion = as_key_image(rct::addKeys(rct::ki2rct(good), order_two_point()));

  for (bool token : {false, true})
  {
    SCOPED_TRACE(token ? "token input" : "native input");
    bool ok = true;
    EXPECT_NO_THROW(ok = cryptonote::core::check_tx_inputs_keyimages_domain(tx_with_inputs({junk}, token)));
    EXPECT_FALSE(ok);
    EXPECT_NO_THROW(ok = cryptonote::core::check_tx_inputs_keyimages_domain(tx_with_inputs({small_order}, token)));
    EXPECT_FALSE(ok);
    EXPECT_NO_THROW(ok = cryptonote::core::check_tx_inputs_keyimages_domain(tx_with_inputs({with_torsion}, token)));
    EXPECT_FALSE(ok);
    EXPECT_NO_THROW(ok = cryptonote::core::check_tx_inputs_keyimages_domain(tx_with_inputs({good}, token)));
    EXPECT_TRUE(ok);
    // one bad input among good ones
    EXPECT_NO_THROW(ok = cryptonote::core::check_tx_inputs_keyimages_domain(tx_with_inputs({good, junk, real_key_image()}, token)));
    EXPECT_FALSE(ok);
  }
}

TEST(key_image_domain, same_answer_as_multiplying_by_the_curve_order)
{
  // The check must accept exactly what the former check (multiply by the curve order, compare
  // with the identity) accepted, for every input that is a point.
  for (int i = 0; i < 64; ++i)
  {
    rct::key p = rct::scalarmultBase(rct::skGen());
    if (i % 2)
      p = rct::addKeys(p, order_two_point());
    const bool before = rct::scalarmultKey(p, rct::curveOrder()) == rct::identity();
    EXPECT_EQ(cryptonote::core::check_tx_inputs_keyimages_domain(tx_with_inputs({rct::rct2ki(p)}, false)), before);
  }
}

TEST(key_image_domain, tx_with_non_point_commitment_fails_to_parse_without_throwing)
{
  // control: the same tx with a real commitment parses, so a failure below comes from the
  // commitment alone
  const cryptonote::blobdata good = tx_blob_with_commitment(rct::scalarmultBase(rct::skGen()));
  {
    cryptonote::transaction tx;
    crypto::hash h;
    ASSERT_TRUE(cryptonote::parse_and_validate_tx_from_blob(good, tx));
    ASSERT_TRUE(cryptonote::parse_and_validate_tx_from_blob(good, tx, h));
  }

  const cryptonote::blobdata bad = tx_blob_with_commitment(not_a_point());
  cryptonote::transaction tx;
  crypto::hash h, prefix_h;
  bool ok = true;
  EXPECT_NO_THROW(ok = cryptonote::parse_and_validate_tx_from_blob(bad, tx));
  EXPECT_FALSE(ok);
  ok = true;
  EXPECT_NO_THROW(ok = cryptonote::parse_and_validate_tx_from_blob(bad, tx, h));
  EXPECT_FALSE(ok);
  ok = true;
  EXPECT_NO_THROW(ok = cryptonote::parse_and_validate_tx_from_blob(bad, tx, h, prefix_h));
  EXPECT_FALSE(ok);
  // the base parse never reads the commitments as points
  EXPECT_NO_THROW(ok = cryptonote::parse_and_validate_tx_base_from_blob(bad, tx));
  EXPECT_TRUE(ok);
}
