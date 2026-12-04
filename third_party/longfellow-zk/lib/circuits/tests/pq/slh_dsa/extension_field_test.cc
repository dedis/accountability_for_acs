// GF2_128Ext (not upstream): field axioms on random elements, the defining
// relation of y, serialization, the subfield, and the coordinate-wise
// Reed-Solomon code against LCH14 over the extension itself.

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "algebra/reed_solomon_componentwise.h"
#include "gf2k/gf2_128.h"
#include "gf2k/gf2_128_ext.h"
#include "gf2k/lch14_gf16.h"
#include "gf2k/lch14_reed_solomon.h"
#include "ligero/ligero_verifier.h"
#include "random/transcript.h"
#include "gtest/gtest.h"

namespace proofs {
namespace {

template <size_t D>
void CheckField() {
  using Field = GF2_128Ext<D>;
  using Elt = typename Field::Elt;
  const Field F;
  Transcript rng((uint8_t*)"ext", 3);

  // Schoolbook product, reduced by y^2 = y + alpha or y^3 = alpha.
  auto schoolbook = [&](const Elt& x, const Elt& y) {
    const auto& B = F.base_field();
    typename Field::Scalar c[2 * D - 1];
    for (auto& ck : c) ck = B.zero();
    for (size_t i = 0; i < D; ++i) {
      for (size_t j = 0; j < D; ++j) B.add(c[i + j], B.mulf(x.e[i], y.e[j]));
    }
    for (size_t k = 2 * D - 1; k-- > D;) {
      B.add(c[k - D], B.mulf(F.alpha(), c[k]));
      if (D == 2) B.add(c[k - D + 1], c[k]);
    }
    Elt r;
    for (size_t i = 0; i < D; ++i) r.e[i] = c[i];
    return r;
  };

  // y^D reduces by the modulus.
  Elt y = F.zero();
  y.e[1] = F.base_field().one();
  Elt yd = F.one();
  for (size_t i = 0; i < D; ++i) yd = F.mulf(yd, y);
  Elt want = F.of_base(F.alpha());
  if (D == 2) want = F.addf(want, y);
  EXPECT_EQ(yd, want);

  for (size_t trial = 0; trial < 200; ++trial) {
    const Elt a = rng.elt(F), b = rng.elt(F), c = rng.elt(F);
    EXPECT_EQ(F.mulf(a, b), schoolbook(a, b));
    EXPECT_EQ(F.mulf(F.mulf(a, b), c), F.mulf(a, F.mulf(b, c)));
    EXPECT_EQ(F.mulf(a, b), F.mulf(b, a));
    EXPECT_EQ(F.mulf(a, F.addf(b, c)), F.addf(F.mulf(a, b), F.mulf(a, c)));
    EXPECT_EQ(F.mulf(a, F.one()), a);
    ASSERT_NE(a, F.zero());
    EXPECT_EQ(F.mulf(a, F.invertf(a)), F.one());

    uint8_t buf[Field::kBytes];
    F.to_bytes_field(buf, a);
    EXPECT_EQ(F.of_bytes_field(buf).value(), a);
    EXPECT_FALSE(F.in_subfield(a));

    const Elt s = rng.subfield_elt(F);
    EXPECT_TRUE(F.in_subfield(s));
    uint8_t sbuf[Field::kSubFieldBytes];
    F.to_bytes_subfield(sbuf, s);
    EXPECT_EQ(F.of_bytes_subfield(sbuf).value(), s);
  }
  // The subfield is that of the base field.
  for (uint64_t u : {0ull, 1ull, 2ull, 12345ull, 65535ull}) {
    EXPECT_EQ(F.of_scalar(u), F.of_base(F.base_field().of_scalar(u)));
  }
}

// GF2_128 subfield membership and bytes (solve() by table; not upstream):
// every element of GF(2^16) round-trips through its two bytes; an element
// plus x^k, for x^k outside the subfield, and random elements are outside.
TEST(GF2_128, SubfieldBytes) {
  const GF2_128<> F;
  for (uint64_t u = 0; u < 65536; ++u) {
    const uint8_t ab[2] = {uint8_t(u), uint8_t(u >> 8)};
    const auto e = F.of_bytes_subfield(ab);
    ASSERT_TRUE(e.has_value());
    ASSERT_TRUE(F.in_subfield(e.value())) << u;
    uint8_t got[2];
    F.to_bytes_subfield(got, e.value());
    ASSERT_EQ(uint64_t(got[0] | got[1] << 8), u);
    for (size_t k : {1, 17, 64, 127}) {
      std::array<uint64_t, 2> xk = {0, 0};
      xk[k / 64] = uint64_t(1) << (k % 64);
      const auto x = F.of_scalar_field(xk);
      if (!F.in_subfield(x) && u % 251 == 0) {
        EXPECT_FALSE(F.in_subfield(F.addf(e.value(), x))) << u << " " << k;
      }
    }
  }
  Transcript rng((uint8_t*)"sub", 3);
  for (size_t i = 0; i < 1000; ++i) EXPECT_FALSE(F.in_subfield(rng.elt(F)));
}

// GF2_128Ext::Acc (not upstream) against sums of mulf().
template <size_t D>
void CheckAccumulator() {
  const GF2_128Ext<D> F;
  Transcript rng((uint8_t*)"acc", 3);
  auto a = F.acc();
  auto want = F.zero();
  EXPECT_EQ(F.reduce(a), want);
  for (size_t i = 0; i < 1000; ++i) {
    const auto x = rng.elt(F), y = rng.elt(F);
    F.mac(a, x, y);
    F.add(want, F.mulf(x, y));
  }
  EXPECT_EQ(F.reduce(a), want);
}

TEST(GF2_128Ext, Accumulator) {
  CheckAccumulator<2>();
  CheckAccumulator<3>();
}

TEST(GF2_128Ext, Degree2) { CheckField<2>(); }
TEST(GF2_128Ext, Degree3) { CheckField<3>(); }

template <size_t D>
void CheckReedSolomon(size_t n, size_t m) {
  using Field = GF2_128Ext<D>;
  using Elt = typename Field::Elt;
  const Field F;
  const LCH14ReedSolomonFactory<GF2_128<>> base(F.base_field());
  const ComponentwiseReedSolomonFactory<Field, LCH14ReedSolomonFactory<GF2_128<>>>
      cw(base);
  const LCH14ReedSolomonFactory<Field> direct(F);
  Transcript rng((uint8_t*)"rs", 2);
  std::vector<Elt> got(m), want(m);
  for (size_t i = 0; i < n; ++i) got[i] = want[i] = rng.elt(F);
  cw.make(n, m)->interpolate(&got[0]);
  direct.make(n, m)->interpolate(&want[0]);
  EXPECT_EQ(got, want);

  // Also verify pruned interpolate_at on unsorted positions across all cosets.
  auto cw_rs = cw.make(n, m);
  std::vector<size_t> pos;
  for (size_t k = m; k-- > n; ) {
    if ((k * 7 + 3) % 5 == 0) pos.push_back(k);
  }
  std::vector<Elt> got_at(pos.size());
  cw_rs->interpolate_at(got.data(), pos.size(), pos.data(), got_at.data(), F);
  for (size_t t = 0; t < pos.size(); ++t) {
    EXPECT_EQ(got_at[t], want[pos[t]]) << "pos=" << pos[t];
  }
}

// Both LCH14ReedSolomon and ComponentwiseReedSolomon support pruned interpolate_at.
static_assert(InterpolatesAt<LCH14ReedSolomon<GF2_128<>>, GF2_128<>>::value);
static_assert(InterpolatesAt<
              ComponentwiseReedSolomon<GF2_128Ext<2>,
                                       LCH14ReedSolomonFactory<GF2_128<>>>,
              GF2_128Ext<2>>::value);
static_assert(InterpolatesAt<
              ComponentwiseReedSolomon<GF2_128Ext<3>,
                                       LCH14ReedSolomonFactory<GF2_128<>>>,
              GF2_128Ext<3>>::value);

TEST(GF2_128Ext, ComponentwiseReedSolomon) {
  CheckReedSolomon<2>(37, 200);
  CheckReedSolomon<3>(64, 300);
  CheckReedSolomon<3>(129, 700);
}

TEST(GF2_128Ext, LCH14GF16MatchesBaseField) {
  const GF2_128<> F;
  const uint16_t poly = static_cast<uint16_t>(F.subfield_poly());
  LCH14GF16 mul_check(16, 64, poly);
  Transcript rng((uint8_t*)"gf16", 4);
  for (size_t i = 0; i < 512; ++i) {
    uint8_t b[4];
    rng.bytes(b, 4);
    const uint16_t a = static_cast<uint16_t>(b[0] | (uint16_t(b[1]) << 8));
    const uint16_t c = static_cast<uint16_t>(b[2] | (uint16_t(b[3]) << 8));
    EXPECT_EQ(F.of_scalar(mul_check.mul(a, c)),
              F.mulf(F.of_scalar(a), F.of_scalar(c)));
  }

  const std::pair<size_t, size_t> cases[] = {
      {37, 200}, {64, 300}, {129, 600}, {1728, 8192}};
  for (auto [n, m] : cases) {
    LCH14GF16 rs16(n, m, poly);
    LCH14ReedSolomon<GF2_128<>> rs128(n, m, F);
    std::vector<uint16_t> got(m, 0);
    std::vector<GF2_128<>::Elt> want(m);
    std::vector<uint8_t> raw(2 * n);
    rng.bytes(raw.data(), raw.size());
    for (size_t i = 0; i < n; ++i) {
      got[i] = static_cast<uint16_t>(raw[2 * i] | (uint16_t(raw[2 * i + 1]) << 8));
      want[i] = F.of_scalar(got[i]);
    }
    rs16.interpolate(got.data());
    rs128.interpolate(want.data());
    for (size_t i = 0; i < m; ++i) {
      ASSERT_EQ(F.of_scalar(got[i]), want[i]) << "n=" << n << " m=" << m << " i=" << i;
    }

    // Verify pruned interpolate_at on both LCH14GF16 and LCH14ReedSolomon.
    std::vector<size_t> pos;
    for (size_t k = n; k < m; k += 19) pos.push_back(k);
    std::vector<uint16_t> out16(pos.size());
    std::vector<GF2_128<>::Elt> out128(pos.size());
    rs16.interpolate_at(got.data(), pos.size(), pos.data(), out16.data());
    rs128.interpolate_at(want.data(), pos.size(), pos.data(), out128.data(), F);
    for (size_t t = 0; t < pos.size(); ++t) {
      ASSERT_EQ(out16[t], got[pos[t]]);
      ASSERT_EQ(out128[t], want[pos[t]]);
    }
  }
}

}  // namespace
}  // namespace proofs
