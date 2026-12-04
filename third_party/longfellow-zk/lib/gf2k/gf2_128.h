// Copyright 2026 Google LLC.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#ifndef PRIVACY_PROOFS_ZK_LIB_GF2K_GF2_128_H_
#define PRIVACY_PROOFS_ZK_LIB_GF2K_GF2_128_H_

#include <stdio.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <utility>
#include <vector>

#include "gf2k/gf2poly.h"
#include "gf2k/sysdep.h"
#include "util/panic.h"

namespace proofs {

struct BinaryFieldTypeTag {};

template <size_t subfield_log_bits = 4>
class GF2_128 {
  // avoid writing static_cast<size_t>(1) all the time.
  static constexpr size_t k1 = 1;

 public:
  using TypeTag = BinaryFieldTypeTag;

  // Fast representation of the field element via the system-dependent
  // SIMD type.
  using N = gf2_128_elt_t;

  // "Slow" representation of the field element as array of
  // C++ integral types.
  using N1 = GF2Poly<2>;

  static constexpr size_t kNPolyEvaluationPoints = 6;
  static constexpr size_t kLogBits = 7;
  static constexpr size_t kBits = k1 << kLogBits;
  static constexpr size_t kBytes = kBits / 8u;

  static constexpr size_t kSubFieldLogBits = subfield_log_bits;
  static constexpr size_t kSubFieldBits = k1 << kSubFieldLogBits;
  static constexpr size_t kSubFieldBytes = kSubFieldBits / 8u;

  static_assert(kBits == 8u * kBytes);
  static_assert(kSubFieldBits == 8u * kSubFieldBytes);
  static constexpr bool kCharacteristicTwo = true;

  struct Elt {
    N n;

    Elt() : n{} {}
    explicit Elt(N n_) : n(n_) {}

    bool operator==(const Elt& y) const { return gf2_128_eq(n, y.n); }
    bool operator!=(const Elt& y) const { return !gf2_128_eq(n, y.n); }

    // Returns the coefficient of x^i in the polynomial.
    uint8_t operator[](size_t i) const {
      auto n1 = uint64x2_of_gf2_128(n);
      if (i < 64) {
        return static_cast<uint8_t>((n1[0] >> i) & 0x1);
      } else if (i < 128) {
        return static_cast<uint8_t>((n1[1] >> (i - 64)) & 0x1);
      } else {
        return 0;
      }
    }

    N1 unpack() const { return N1(uint64x2_of_gf2_128(n)); }
  };

  explicit GF2_128() {
    kone_ = of_scalar_field(0b1);
    kx_ = of_scalar_field(0b10);

    // x^{-1} = x^127 + x^6 + x + 1
    std::array<uint64_t, 2> invx = {
        (1ull << 6) | (1ull << 1) | (1ull << 0),
        (1ull << (127 - 64)),
    };
    kinvx_ = of_scalar_field(invx);

    Elt g = subfield_generator();
    kg_ = g;
    kinvg_ = invertf(g);

    // basis of the subfield = {1, g, g^2, ...}
    beta_[0] = one();
    for (size_t i = 1; i < kSubFieldBits; ++i) {
      beta_[i] = mulf(beta_[i - 1], g);
    }

    // 8 KB byte-lookup tables for branchless of_scalar() (kSubFieldBits <= 16).
    for (size_t b = 0; b < kSubFieldBytes; ++b) {
      of_scalar_lut_[b][0] = zero();
      for (size_t bit = 0; bit < 8; ++bit) {
        const Elt& bk = beta_[8 * b + bit];
        const size_t step = size_t(1) << bit;
        for (size_t v = 0; v < step; ++v) {
          of_scalar_lut_[b][v + step] = addf(of_scalar_lut_[b][v], bk);
        }
      }
    }

    // Reduce the basis to row-echelon form
    beta_ref();

    // The table of solve() (not upstream): the solutions of each byte value
    // at each byte position.
    solved_.resize(kBytes * 256);
    for (size_t k = 0; k < kBytes; ++k) {
      for (uint64_t v = 0; v < 256; ++v) {
        std::array<uint64_t, 2> a = {0, 0};
        a[k / 8] = v << (8 * (k % 8));
        const auto eu = solve_by_elimination(of_scalar_field(a));
        const std::array<uint64_t, 2> r = eu.first.u64();
        solved_[256 * k + v] = Solved{{r[0], r[1]}, eu.second};
      }
    }

    // Minimal polynomial of subfield generator g: g^{kSubFieldBits} = of_scalar(subfield_poly_).
    {
      const auto eu = solve(mulf(beta_[kSubFieldBits - 1], g));
      check(eu.first == N1{}, "subfield minimal polynomial");
      subfield_poly_ = eu.second;
    }

    // Evaluation points.  We use g^i for these as well
    poly_evaluation_points_[0] = zero();
    Elt gi = one();
    for (size_t i = 1; i < kNPolyEvaluationPoints; ++i) {
      poly_evaluation_points_[i] = gi;
      mul(gi, g);
    }

    for (size_t i = 1; i < kNPolyEvaluationPoints; i++) {
      for (size_t k = kNPolyEvaluationPoints; k-- > i;) {
        auto dx =
            subf(poly_evaluation_points_[k], poly_evaluation_points_[k - i]);
        check(dx != zero(), "dx != zero()");
        newton_denominators_[k][i] = invertf(dx);
      }
    }

    // basis of counters
    Elt cgi(g);  // = g ^ {2^i}, initially i = 0
    for (size_t i = 0; i < kSubFieldBits; ++i) {
      counter_beta_[i] = cgi;
      mul(cgi, cgi);
    }
  }

  GF2_128(const GF2_128&) = delete;
  GF2_128& operator=(const GF2_128&) = delete;

  // The bits of u are the coordinates with respect to the basis
  // beta_[] of the subfield.
  Elt of_scalar(uint64_t u) const {
    check((u >> kSubFieldBits) == 0, "of_scalar(u), too many bits");
    Elt t = of_scalar_lut_[0][u & 0xff];
    for (size_t b = 1; b < kSubFieldBytes; ++b) {
      add(t, of_scalar_lut_[b][(u >> (8 * b)) & 0xff]);
    }
    return t;
  }

  Elt of_scalar_field(uint64_t n) const {
    std::array<uint64_t, 2> u = {n, 0};
    return of_scalar_field(u);
  }
  Elt of_scalar_field(const std::array<uint64_t, 2>& u) const {
    return Elt(gf2_128_of_uint64x2(u));
  }

  // The base_only flag is a placeholder that takes meaning when F is an
  // extension field.
  std::optional<Elt> of_bytes_field(const uint8_t ab[/* kBytes */],
                                    bool base_only = true) const {
    N1 an = N1::of_bytes(ab);
    return of_scalar_field(an.u64());
  }

  void to_bytes_field(uint8_t ab[/* kBytes */], const Elt& x) const {
    x.unpack().to_bytes(ab);
  }

  Elt sample(
      const std::function<void(size_t n, uint8_t buf[])>& fill_bytes) const {
    // Every 128-bit sequence is a valid field element.
    uint8_t buf[kBytes];
    fill_bytes(sizeof(buf), buf);
    std::optional<Elt> maybe = of_bytes_field(buf);
    check(maybe.has_value(), "of_bytes_field failed unexpectedly");
    return maybe.value();
  }

  Elt sample_subfield(
      const std::function<void(size_t n, uint8_t buf[])>& fill_bytes) const {
    uint8_t buf[kSubFieldBytes];
    fill_bytes(sizeof(buf), buf);
    std::optional<Elt> maybe = of_bytes_subfield(buf);
    check(maybe.has_value(), "of_bytes_subfield failed unexpectedly");
    return maybe.value();
  }

  bool in_subfield(Elt e) const {
    auto eu = solve(e);
    return eu.first == N1{};
  }

  std::optional<Elt> of_bytes_subfield(
      const uint8_t ab[/* kSubFieldBytes */]) const {
    uint64_t u = 0;
    for (size_t i = kSubFieldBytes; i-- > 0;) {
      u <<= 8;
      u |= ab[i];
    }
    return of_scalar(u);
  }

  void to_bytes_subfield(uint8_t ab[/* kSubFieldBytes */], const Elt& x) const {
    auto eu = solve(x);
    check(eu.first == N1{}, "eu.first == N1{}");
    uint64_t u = eu.second;
    for (size_t i = 0; i < kSubFieldBytes; ++i) {
      ab[i] = u & 0xFFu;
      u >>= 8;
    }
  }

  uint64_t subfield_poly() const { return subfield_poly_; }

  uint64_t to_scalar_subfield(const Elt& x) const {
    auto eu = solve(x);
    check(eu.first == N1{}, "eu.first == N1{}");
    return eu.second;
  }

  // functional interface
  Elt addf(const Elt& x, const Elt& y) const {
    return Elt{gf2_128_add(x.n, y.n)};
  }
  Elt subf(const Elt& x, const Elt& y) const {
    return Elt{gf2_128_add(x.n, y.n)};
  }
  Elt mulf(const Elt& x, const Elt& y) const {
    return Elt{gf2_128_mul(x.n, y.n)};
  }
  Elt negf(const Elt& x) const { return x; }

  // two-operands interface
  void add(Elt& a, const Elt& y) const { a = addf(a, y); }
  void sub(Elt& a, const Elt& y) const { a = subf(a, y); }
  void mul(Elt& a, const Elt& y) const { a = mulf(a, y); }

  // Unreduced 256-bit product lo + x^128 * hi (32 bytes, 2 SIMD registers).
  struct Wide {
    N lo, hi;
  };
  static Wide zero_wide() {
    const N z = gf2_128_of_uint64x2({0, 0});
    return Wide{z, z};
  }
  static Wide mul_wide(const Elt& x, const Elt& y) {
    Wide w;
    gf2_128_mul_wide(x.n, y.n, w.lo, w.hi);
    return w;
  }
  static Wide add_wide(const Wide& a, const Wide& b) {
    return Wide{gf2_128_add(a.lo, b.lo), gf2_128_add(a.hi, b.hi)};
  }
  static Elt reduce_wide(const Wide& w) {
    return Elt{gf2_128_reduce_wide(w.lo, w.hi)};
  }
  // Multiplies unreduced 255-bit Wide by x (pure SIMD).
  static Wide shift_wide_1(const Wide& w) {
    Wide r;
    gf2_128_shift_wide_1(w.lo, w.hi, r.lo, r.hi);
    return r;
  }
  // Multiplies 128-bit x by x^121 into Wide (pure SIMD).
  static Wide shift_121(const Elt& x) {
    Wide r;
    gf2_128_shift_121(x.n, r.lo, r.hi);
    return r;
  }
  // General x^K * X for K < 128.
  static Wide shift_wide(const Elt& x, size_t k) {
    if (k == 121) return shift_121(x);
    if (k == 1) return shift_wide_1(Wide{x.n, gf2_128_of_uint64x2({0, 0})});
    const std::array<uint64_t, 2> a = uint64x2_of_gf2_128(x.n);
    uint64_t s[4] = {0, 0, 0, 0};
    const size_t w = k / 64, b = k % 64;
    for (size_t i = 0; i < 2; ++i) {
      s[i + w] ^= a[i] << b;
      if (b != 0) s[i + w + 1] ^= a[i] >> (64 - b);
    }
    return Wide{gf2_128_of_uint64x2({s[0], s[1]}),
                gf2_128_of_uint64x2({s[2], s[3]})};
  }
  void neg(Elt& a) const { /* noop */ }
  void invert(Elt& a) const { a = invertf(a); }

  Elt zero() const { return Elt{}; }
  Elt one() const { return kone_; }
  Elt mone() const { return kone_; }
  Elt x() const { return kx_; }
  Elt invx() const { return kinvx_; }
  Elt g() const { return kg_; }
  Elt invg() const { return kinvg_; }
  Elt beta(size_t i) const {
    check(i < kSubFieldBits, "i < kSubFieldBits");
    return beta_[i];
  }

  Elt poly_evaluation_point(size_t i) const {
    check(i < kNPolyEvaluationPoints, "i < kNPolyEvaluationPoints");
    return poly_evaluation_points_[i];
  }

  // return (X[k] - X[k - i])^{-1}, were X[i] is the
  // i-th poly evalaluation point.
  Elt newton_denominator(size_t k, size_t i) const {
    check(k < kNPolyEvaluationPoints, "k < kNPolyEvaluationPoints");
    check(i <= k, "i <= k");
    check(k != (k - i), "k != (k - i)");
    return newton_denominators_[k][i];
  }

  Elt invertf(Elt x) const {
    N1 a = x.unpack();
    // Let POLY be the generator of GF(2^128) as GF(2)[x]/(POLY(x)).
    // The Euclid algorithm would initialize B = POLY, but we cannot
    // store POLY in one N1.  Instead, we use the invariant that B is
    // always "odd" throughout the algorithm, and we represent B =
    // BM1OX * X + 1, or BM1OX = (B - 1) / X.  For B = POLY, BM1OX =
    // 1/X initially.
    N1 bm1ox = kinvx_.unpack();
    Elt u = one();
    Elt v = zero();
    while (a != N1(0)) {
      if (a.bit(0) == 0) {
        a.shiftr(1);
        byinvx(u);
      } else {
        // Now A is "odd".  Write A = AM1OX * X + 1.  This operation
        // be done in-place in the A variable, but we use another
        // name for clarity.
        N1 am1ox = a;
        am1ox.shiftr(1);

        // Normalize to the partial order degree(A) >= degree(B).
        // We use the stronger total order "<" which is consistent
        // with the partial order that we care about.
        if (am1ox < bm1ox) {
          std::swap(am1ox, bm1ox);
          std::swap(u, v);
        }
        am1ox.sub(bm1ox);
        sub(u, v);
        byinvx(u);
        a = am1ox;
      }
    }
    return v;
  }

  // Type for counters.  We represent unsigned integer n as g^n
  // where g is the generator of the subfield.
  struct CElt {
    Elt e;

    bool operator==(const CElt& y) const { return e == y.e; }
    bool operator!=(const CElt& y) const { return !operator==(y); }
  };
  CElt as_counter(uint64_t a) const {
    // 2^{bits} - 2 fits, 2^{bits} - 1 does not
    check((a + 1u) != 0, "as_counter() arg too large");
    check(((a + 1u) >> kSubFieldBits) == 0, "as_counter() arg too large");
    Elt r(one());
    for (size_t i = 0; i < kSubFieldBits; ++i) {
      if ((a >> i) & 1) {
        mul(r, counter_beta(i));
      }
    }
    return CElt{r};
  }
  Elt counter_beta(size_t i) const {
    check(i < kSubFieldBits, "i < kSubFieldBits");
    return counter_beta_[i];
  }

  // Convert a counter into *some* field element such that the counter is
  // zero (as a counter) iff the field element is zero.  Since
  // n as a counter is g^n, we have ((g^n - 1) = 0) <=> (n = 0)
  Elt znz_indicator(const CElt& celt) const { return subf(celt.e, one()); }

 private:
  Elt kone_;
  Elt kx_;
  Elt kinvx_;  // x^{-1}
  Elt kg_;
  Elt kinvg_;                        // g^{-1}
  Elt beta_[kSubFieldBits];          // basis of the subfield viewed as a
                                     // vector space over GF(2)
  Elt counter_beta_[kSubFieldBits];  // basis of the multiplicative group
                                     // of counters.

  // LU decomposition of beta_, in unpacked format.  We store L^{-1}
  // instead of L, see comments in beta_ref()
  N1 u_[kSubFieldBits];
  uint64_t linv_[kSubFieldBits];

  // ldnz_[i] stores the column index of the leading nonzero in u_[i].
  // This array is in principle redundant, since one can always
  // reconstruct it from u_, but we cache it for efficiency.
  size_t ldnz_[kSubFieldBits];

  // solve_by_elimination() of byte value V at byte position K, at
  // 256 K + V (not upstream).
  struct Solved {
    uint64_t r[2];
    uint64_t u;
  };
  std::vector<Solved> solved_;
  Elt of_scalar_lut_[kSubFieldBytes][256];
  uint64_t subfield_poly_ = 0;

  Elt poly_evaluation_points_[kNPolyEvaluationPoints];
  Elt newton_denominators_[kNPolyEvaluationPoints][kNPolyEvaluationPoints];

  void byinvx(Elt& u) const { mul(u, kinvx_); }

  Elt subfield_generator() {
    // Let k = kSubFieldLogBits and n = kLogBits.
    // Let x be the generator of Field.

    // The generator r of the subfield is then
    //    x^{(2^{2^n}-1)/(2^{2^k}-1)}

    // Compute r via the identity
    //   (2^{2^n}-1)/(2^{2^k}-1) =
    //      (2^{2^k}+1)*(2^{2^(k+1)}+1)*...*(2^{2^(n-1)}+1)
    Elt r(kx_);
    for (size_t i = kSubFieldLogBits; i < kLogBits; ++i) {
      // s <- r^{2^(2^i))
      Elt s(r);
      for (size_t j = 0; j < (1u << i); ++j) {
        mul(s, s);
      }
      // r <- r^{2^(2^i)+1)
      mul(r, s);
    }

    return r;
  }

  // beta_ref() is a just a variant of Gaussian elimination, but
  // because many such variants exist, we now explain the exact
  // mechanics of the algorithm.
  //
  // The problem that we need to solve is the inversion of
  // of_scalar(): given e = of_scalar(u), solve for u.  The constraint
  // we have is that e and u are arrays of bits, conveniently stored
  // in uint64_t, and ideally we want to perform parallel bitwise
  // operations, as opposed to extracting individual bits.
  //
  // Consider the following block matrix, or tableau:
  //
  //     [ B | -I ]
  //     [ ------ ]
  //     [ e | u  ]
  //
  // Here e and u are reinterpreted as row vectors of GF(2) elements;
  // I is the identity matrix; B is such that B[i] (the i-th row of b)
  // is beta(i) (the i-th element of the basis of the subfield), and
  // beta(i) is interpreted as a row vector of 128 GF(2) elements.
  // (The minus sign in -I is irrelevant over GF(2), but would be
  // necessary over other fields.)
  //
  // We now postulate that the only allowed operation on the tableau
  // is "axpy": add one row to another, which we can do efficiently
  // via bitwise xor.
  //
  // of_scalar(u) can be reinterpreted in terms axpy as follows.
  // Start with a tableau with e=0.  Reduce u to 0 via axpy
  // operations, e.g., for all i such that u[i] = 1, add row i to the
  // last row.  Because this is exactly what of_scalar() does, at the
  // end of the process we have e = of_scalar(u).  Because I is
  // full-rank, any sequence of axpy's that reduces u to 0 produces
  // the same e.
  //
  // We now want to invert the of_scalar() process.  We cannot apply
  // the axpy operations in of_scalar() in reverse order, because we
  // don't know u, and thus we don't know which operations
  // of_scalar(u) would apply.  However, because B is a basis, any
  // sequence of axpy operations that starts with u=0 and reduces e to
  // 0 reconstructs the same u.
  //
  // For lack of a better idea, we choose the following sequence of
  // axpy operations.  First reduce B to row-echelon form via axpy
  // operations on B, and then reduce e to zero via additional axpy
  // operations.  A matrix U is in row-echelon form if the following
  // condition holds: i' > i implies that U[i'][ldnz[i]] = 0, where
  // ldnz[i] is the column index of the leading nonzero in row i.
  //
  // Since B is constant, we choose to pre-compute the row-echelon
  // form of B in beta_ref(), and finish the process in solve() when e
  // is known, for multiple values of e.
  //
  // As it happens, reducing B to row-echelon transforms the -I
  // in the upper-right block to -L^{-1}, where B=LU is the LU
  // factorization of B.  We don't use this correspondence anywhere
  // in the code other than in the choice of the name Linv for the block.
  //
  void beta_ref() {
    for (size_t i = 0; i < kSubFieldBits; ++i) {
      // B in the tableau, becomes U at the end.
      u_[i] = beta_[i].unpack();

      // -I in the tableau, becomes -L^{-1} at the end.
      // Ignore the minus sign over GF(2).
      linv_[i] = (static_cast<uint64_t>(1) << i);
    }

    // Reduce B to row-echelon form.
    //
    // Invariant: B([0,RNK), [0,J)) is already in row-echelon form.
    // The loop body extends this property to J+1 and possibly RNK+1.
    size_t rnk = 0;
    for (size_t j = 0; rnk < kSubFieldBits && j < kBits; ++j) {
      // find pivot at row >= RNK in column J
      for (size_t i = rnk; i < kSubFieldBits; ++i) {
        if (u_[i].bit(j)) {
          std::swap(u_[rnk], u_[i]);
          std::swap(linv_[rnk], linv_[i]);
          goto have_pivot;
        }
      }
      // If we get here there is no pivot.  Keep the rank RNK the same
      // and proceed to the next column ++J
      continue;

    have_pivot:
      ldnz_[rnk] = j;

      // Pivot on [rnk][j].
      for (size_t i1 = rnk + 1; i1 < kSubFieldBits; ++i1) {
        if (u_[i1].bit(j)) {
          u_[i1].add(u_[rnk]);      // axpy on U
          linv_[i1] ^= linv_[rnk];  // axpy on Linv
        }
      }
      ++rnk;
    }

    // the basis is indeed a basis:
    check(rnk == kSubFieldBits, "rnk == kSubFieldBits");
  }

  // solve() is GF(2)-linear in the 128 bits of E (an elimination with
  // fixed pivots), so it is the XOR of the solutions of the 16 bytes of E,
  // read from a table (not upstream): 16 loads instead of 16 dependent
  // steps.
  std::pair<N1, uint64_t> solve(const Elt& e) const {
    const std::array<uint64_t, 2> a = uint64x2_of_gf2_128(e.n);
    std::array<uint64_t, 2> r = {0, 0};
    uint64_t u = 0;
    for (size_t k = 0; k < kBytes; ++k) {
      const Solved& t = solved_[256 * k + ((a[k / 8] >> (8 * (k % 8))) & 0xff)];
      r[0] ^= t.r[0];
      r[1] ^= t.r[1];
      u ^= t.u;
    }
    return std::pair(N1(r), u);
  }

  std::pair<N1, uint64_t> solve_by_elimination(const Elt& e) const {
    uint64_t u = 0;
    N1 ue = e.unpack();
    for (size_t rnk = 0; rnk < kSubFieldBits; ++rnk) {
      size_t j = ldnz_[rnk];
      if (ue.bit(j)) {
        ue.add(u_[rnk]);
        u ^= linv_[rnk];
      }
    }

    return std::pair(ue, u);
  }
};

}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_GF2K_GF2_128_H_
