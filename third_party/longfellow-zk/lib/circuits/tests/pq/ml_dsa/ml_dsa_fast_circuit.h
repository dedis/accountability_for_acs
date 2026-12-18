// Fast ML-DSA ZK circuit components (not upstream):
//
// 1. Transpose NTT (NttT) + Freivalds Ligero linear row replacing all K + L + 1
//    in-circuit NTTs and A_hat * z - c * t1 * 2^d matrix products when the
//    public key is public.
// 2. MlDsaSpongeStep: compact rate-136 SHAKE256 step circuit shared across all
//    1 + kCPrimeTildeBlocks Keccak-f[1600] calls as one ZkMulti part.
// 3. MlDsaBodyCircuit: slimmed nc = 1 body circuit using overlapping-interval
//    4-bit limb range checks for ||z||, r0 (UseHint), and w1 (eliminating all
//    comparator trees and cutting ~39k-54k committed witnesses), plus an
//    O(128 + 256 + tau) offline-memory SampleInBall.

#ifndef PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_ML_DSA_ML_DSA_FAST_CIRCUIT_H_
#define PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_ML_DSA_ML_DSA_FAST_CIRCUIT_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "arrays/packed_layer.h"
#include "circuits/tests/pq/ml_dsa/ml_dsa_circuit.h"
#include "circuits/tests/pq/ml_dsa/ml_dsa_shared.h"
#include "circuits/tests/sha3/sha3_circuit.h"
#include "circuits/tests/sha3/sha3_slicing.h"
#include "circuits/tests/sha3/sha3_witness.h"
#include "ligero/ligero_param.h"
#include "util/panic.h"
#include "zk/zk_multi.h"

namespace proofs {
namespace ml_dsa {

// Exact transpose of ml_dsa::Ntt(x) over an extension field of Fq:
//   <NttT(y), x> == <y, Ntt(x)> for all x in Fq^256, y in Field^256.
template <class Field>
void NttT(std::array<typename Field::Elt, N>& a, const Field& F) {
  using Elt = typename Field::Elt;
  const auto& bf = F.base_field();
  for (size_t len = 1; len <= 128; len <<= 1) {
    const size_t k_base = 128 / len;
    size_t blk = 0;
    for (size_t start = 0; start < N; start += 2 * len, ++blk) {
      const auto zeta = bf.of_scalar(kZetas[k_base + blk]);
      for (size_t j = start; j < start + len; ++j) {
        const Elt u = a[j];
        const Elt v = a[j + len];
        a[j] = F.addf(u, v);
        a[j + len] = F.mulf(F.subf(u, v), zeta);
      }
    }
  }
}

constexpr size_t kSha3Slices = []() constexpr {
  size_t s = 0;
  for (size_t r = 0; r < 24; ++r) s += sha3_slice_at(r) ? 1 : 0;
  return s;
}();

// Rate-136 SHAKE256 sponge layout for MlDsaSpongeStep.
// Public inputs: const-1, pub[136*8].
// Private inputs (from first private input):
//   s_in[1600], data[136*8], bw[kSha3Slices * 1600] (last 1600 = s_out).
// Copies that start a new sponge constrain s_in == 0 via Ligero unit rows,
// and padding bytes constrain data == 0 via Ligero unit rows, so pub + data
// is disjoint and absorbs into s_in in a single layer (no cont/mask gates).
struct MlDsaSpongeLayout {
  static constexpr size_t kRate = 136;
  static constexpr size_t kNPub = 1 + 8 * kRate;
  static constexpr size_t kSIn = 0;
  static constexpr size_t kData = 1600;
  static constexpr size_t kBw = kData + 8 * kRate;
  static constexpr size_t kSOut = kBw + (kSha3Slices - 1) * 1600;
  static constexpr size_t kNPriv = kBw + kSha3Slices * 1600;

  static constexpr size_t state_bit(size_t byte_i, size_t b) {
    return ((byte_i / 8) % 5 * 5 + (byte_i / 8) / 5) * 64 + 8 * (byte_i % 8) + b;
  }
};

template <class LogicCircuit>
class MlDsaSpongeStep {
  using BitW = typename LogicCircuit::BitW;
  using v8 = typename LogicCircuit::v8;
  using v64 = typename LogicCircuit::v64;
  static constexpr size_t kRate = MlDsaSpongeLayout::kRate;

 public:
  explicit MlDsaSpongeStep(const LogicCircuit& lc) : lc_(lc) {}

  struct Public {
    std::array<v8, kRate> pub;
    void input(const LogicCircuit& lc) {
      for (auto& x : pub) x = lc.template vpublic_input<8>();
    }
  };

  struct Private {
    std::array<v64, 25> s_in;
    std::array<v8, kRate> data;
    typename Sha3Circuit<LogicCircuit>::BlockWitness bw;
    void input(const LogicCircuit& lc) {
      for (auto& x : s_in) x = lc.template vinput<64>();
      for (auto& x : data) x = lc.template vinput<8>();
      bw.input(lc);
    }
  };

  void assert_step(const Public& u, const Private& w) const {
    v64 A[5][5];
    for (size_t x = 0; x < 5; ++x) {
      for (size_t y = 0; y < 5; ++y) {
        A[x][y] = w.s_in[5 * x + y];
      }
    }
    for (size_t i = 0; i < kRate; ++i) {
      const size_t lane = i / 8;
      for (size_t b = 0; b < 8; ++b) {
        // u.pub[i] and w.data[i] are disjoint (enforced by Ligero unit rows
        // setting w.data[i] == 0 on padding bytes), so u.pub + w.data is a bit.
        const BitW in_b(lc_.add(lc_.eval(u.pub[i][b]), lc_.eval(w.data[i][b])),
                        lc_.f_);
        auto& bit = A[lane % 5][lane / 5][8 * (i % 8) + b];
        bit = lc_.lxor(bit, in_b);
      }
    }
    Sha3Circuit<LogicCircuit>(lc_).keccak_f_1600(A, w.bw);
  }

 private:
  const LogicCircuit& lc_;
};

// Exact private-input offsets and overlapping-interval limb parameters of
// MlDsaBodyCircuit<..., Params>.
template <typename Params>
struct MlDsaBodyLayout {
  static constexpr size_t bit_width(size_t x) {
    return x == 0 ? 0 : 1 + bit_width(x >> 1);
  }
  static constexpr size_t kOmegaBits = bit_width(Params::omega);
  static constexpr size_t kTsBits = 6;  // tau <= 60 < 64
  static constexpr size_t kSibBytes = 128;

  // Limb bit width for overlapping-interval range checks (2 = 2 muls/2 bits,
  // 3 = 4 muls/3 bits, 4 = 8 muls/4 bits).
  static constexpr size_t kLimbBits = 3;
  static constexpr uint64_t kLimbMask = (uint64_t(1) << kLimbBits) - 1;

  // Overlapping-interval limb parameters for z in [-(g1-b-1), g1-b-1]:
  //   z + (g1 - b - 1) = u + kZShift * w, with u in [0, 2^kZHalfBits - 1],
  //   w in {0, 1}. Union of [0, 2^kZHalfBits - 1] and [kZShift, kZMax] covers
  //   [0, kZMax] with zero gaps and zero comparator gates.
  static constexpr uint64_t kZMax = 2 * (Params::gamma_1 - Params::beta) - 2;
  static constexpr size_t kZHalfBits = bit_width(kZMax) - 1;  // 17 (44), 19 (65/87)
  static constexpr uint64_t kZHalfMax = (uint64_t(1) << kZHalfBits) - 1;
  static constexpr uint64_t kZShift = kZMax - kZHalfMax;
  static constexpr size_t kZLimbs = (kZHalfBits + kLimbBits - 1) / kLimbBits;
  static constexpr size_t kZTopBits = kZHalfBits - kLimbBits * (kZLimbs - 1);
  static constexpr size_t kZWitPerCoeff = kZLimbs + 1;
  static_assert(kZShift <= kZHalfMax + 1, "z intervals must overlap");

  // Overlapping-interval limb parameters for r0 delta in [-gamma_2, +gamma_2]:
  //   delta = u + kR0Shift * r0_w + gamma_2 * s_pos - is_neg_g2 - (gamma_2 - 1),
  //   with u in [0, 2^kR0HalfBits - 1], r0_w, s_pos, is_neg_g2 in {0, 1},
  //   and s_pos * is_neg_g2 == 0.
  //   - s_pos == 0 => delta in [-gamma_2, 0]
  //   - s_pos == 1 => delta in [+1, +gamma_2]
  static constexpr size_t kR0HalfBits =
      bit_width(Params::gamma_2 - 1) - 1;  // 16 (44), 17 (65/87)
  static constexpr uint64_t kR0HalfMax = (uint64_t(1) << kR0HalfBits) - 1;
  static constexpr uint64_t kR0Shift = (Params::gamma_2 - 1) - kR0HalfMax;
  static constexpr size_t kR0Limbs = (kR0HalfBits + kLimbBits - 1) / kLimbBits;
  static constexpr size_t kR0TopBits = kR0HalfBits - kLimbBits * (kR0Limbs - 1);
  static constexpr size_t kR0WitPerCoeff = kR0Limbs + 3;  // u[..], w, s_pos, is_neg_g2
  static_assert(kR0Shift <= kR0HalfMax + 1, "r0 intervals must overlap");

  // Compact w1 in [0, M - 1]:
  //   - ML-DSA-65/87 (M = 16): two 2-bit limbs (2 witnesses/coeff, 4 muls, depth 2).
  //   - ML-DSA-44 (M = 44): u in [0, 31] (two 2-bit + one 1-bit) + 12 * w (4 witnesses).
  static constexpr bool kW1IsPow16 = (Params::M == 16);
  static constexpr size_t kW1Limbs = kW1IsPow16 ? 2 : 3;
  static constexpr size_t kW1WitPerCoeff = kW1IsPow16 ? 2 : 4;
  static constexpr uint64_t kW1Shift = kW1IsPow16 ? 0 : (Params::M - 1 - 31);

  // Public inputs: const-1, alpha, beta, gamma, delta1, delta2.
  static constexpr size_t kNPub = 6;

  // Private inputs (all in Fq):
  static constexpr size_t kZ = 0;
  static constexpr size_t kH = kZ + Params::L * N * kZWitPerCoeff;
  static constexpr size_t kW1 = kH + Params::K * N;
  static constexpr size_t kR0 = kW1 + Params::K * N * kW1WitPerCoeff;
  static constexpr size_t kWPrime1Bits = kR0 + Params::K * N * kR0WitPerCoeff;
  static constexpr size_t kHSumBits =
      kWPrime1Bits + Params::K * N * Params::r1_bits;
  static constexpr size_t kSibSigns = kHSumBits + kOmegaBits;
  static constexpr size_t kSibOut = kSibSigns + Params::tau;
  static constexpr size_t kSibAcc = kSibOut + kSibBytes * 8;
  static constexpr size_t kSibSBits = kSibAcc + kSibBytes;
  static constexpr size_t kJVals = kSibSBits + kSibBytes * kTsBits;
  static constexpr size_t kVJ = kJVals + Params::tau;
  static constexpr size_t kEqI = kVJ + Params::tau;
  static constexpr size_t kTsJ = kEqI + Params::tau;
  static constexpr size_t kFinalTs = kTsJ + Params::tau * kTsBits;
  static constexpr size_t kCCoeffs = kFinalTs + N * kTsBits;
  static constexpr size_t kNPriv = kCCoeffs + N;

  static constexpr size_t z_slot(size_t l, size_t j, size_t s) {
    return kZ + (l * N + j) * kZWitPerCoeff + s;
  }
  static constexpr size_t w1_slot(size_t k, size_t j, size_t s) {
    return kW1 + (k * N + j) * kW1WitPerCoeff + s;
  }
  static constexpr size_t r0_slot(size_t k, size_t j, size_t s) {
    return kR0 + (k * N + j) * kR0WitPerCoeff + s;
  }
  static constexpr size_t w_prime_1_bit(size_t k, size_t j, size_t b) {
    return kWPrime1Bits + (k * N + j) * Params::r1_bits + b;
  }
  static constexpr size_t sib_sign(size_t s) { return kSibSigns + s; }
  static constexpr size_t sib_out_bit(size_t byte_k, size_t b) {
    return kSibOut + byte_k * 8 + b;
  }
  static constexpr size_t c_coeff(size_t k) { return kCCoeffs + k; }
};

// Compact nc = 1 ML-DSA body circuit (all non-Keccak, non-NTT checks).
// Uses Fq^12 Fiat-Shamir challenges (alpha, beta, gamma, delta1, delta2) drawn
// after committing to all private witnesses.
template <class LogicCircuit, class Field, typename Params>
class MlDsaBodyCircuit {
  using L = MlDsaBodyLayout<Params>;
  using Verify = MLDSAVerify<LogicCircuit, Field, Params>;
  using EltW = typename LogicCircuit::EltW;
  using BitW = typename LogicCircuit::BitW;
  using v8 = typename LogicCircuit::v8;
  using v6 = typename LogicCircuit::template bitvec<L::kTsBits>;
  using v_r1 = typename LogicCircuit::template bitvec<Params::r1_bits>;
  using v_h_sum = typename LogicCircuit::template bitvec<L::kOmegaBits>;

 public:
  struct Public {
    EltW alpha, beta, gamma, delta1, delta2;
    void input(const LogicCircuit& lc) {
      alpha = lc.eltw_input();
      beta = lc.eltw_input();
      gamma = lc.eltw_input();
      delta1 = lc.eltw_input();
      delta2 = lc.eltw_input();
    }
  };

  struct ZCoeffW {
    std::array<EltW, L::kZLimbs> d;
    BitW w;
    void input(const LogicCircuit& lc) {
      for (size_t i = 0; i < L::kZLimbs; ++i) d[i] = lc.eltw_input();
      w = lc.input();
    }
  };

  struct W1CoeffW {
    std::array<EltW, L::kW1WitPerCoeff> s;
    void input(const LogicCircuit& lc) {
      for (size_t i = 0; i < L::kW1WitPerCoeff; ++i) s[i] = lc.eltw_input();
    }
  };

  struct R0CoeffW {
    std::array<EltW, L::kR0Limbs> d;
    BitW w, s_pos, is_neg_g2;
    void input(const LogicCircuit& lc) {
      for (size_t i = 0; i < L::kR0Limbs; ++i) d[i] = lc.eltw_input();
      w = lc.input();
      s_pos = lc.input();
      is_neg_g2 = lc.input();
    }
  };

  struct Private {
    std::array<std::array<ZCoeffW, N>, Params::L> z;
    std::array<std::array<BitW, N>, Params::K> h;
    std::array<std::array<W1CoeffW, N>, Params::K> w1;
    std::array<std::array<R0CoeffW, N>, Params::K> r0;
    std::array<std::array<v_r1, N>, Params::K> w_prime_1_bits;
    v_h_sum h_sum_bits;
    std::array<BitW, Params::tau> sib_signs;
    std::array<v8, L::kSibBytes> sib_out;
    std::array<BitW, L::kSibBytes> sib_acc;
    std::array<v6, L::kSibBytes> sib_s_bits;
    std::array<EltW, Params::tau> j_vals;
    std::array<EltW, Params::tau> v_j;
    std::array<BitW, Params::tau> eq_i;
    std::array<v6, Params::tau> ts_j;
    std::array<v6, N> final_ts;
    std::array<EltW, N> c_coeffs;

    void input(const LogicCircuit& lc) {
      for (auto& p : z)
        for (auto& x : p) x.input(lc);
      for (auto& p : h)
        for (auto& x : p) x = lc.input();
      for (auto& p : w1)
        for (auto& x : p) x.input(lc);
      for (auto& p : r0)
        for (auto& x : p) x.input(lc);
      for (auto& p : w_prime_1_bits)
        for (auto& x : p) x = lc.template vinput<Params::r1_bits>();
      h_sum_bits = lc.template vinput<L::kOmegaBits>();
      for (auto& x : sib_signs) x = lc.input();
      for (auto& x : sib_out) x = lc.template vinput<8>();
      for (auto& x : sib_acc) x = lc.input();
      for (auto& x : sib_s_bits) x = lc.template vinput<L::kTsBits>();
      for (auto& x : j_vals) x = lc.eltw_input();
      for (auto& x : v_j) x = lc.eltw_input();
      for (auto& x : eq_i) x = lc.input();
      for (auto& x : ts_j) x = lc.template vinput<L::kTsBits>();
      for (auto& x : final_ts) x = lc.template vinput<L::kTsBits>();
      for (auto& x : c_coeffs) x = lc.eltw_input();
    }
  };

  explicit MlDsaBodyCircuit(const LogicCircuit& lc) : lc_(lc), v_(lc) {}

  void assert_body(const Public& pub, const Private& w) const {
    const EltW zero = lc_.konst(lc_.f_.zero());
    const EltW one = lc_.konst(lc_.f_.one());
    const EltW mone = lc_.konst(lc_.f_.mone());

    // 1. ||z||_infty < gamma_1 - beta via overlapping-interval limbs.
    for (size_t l = 0; l < Params::L; ++l) {
      for (size_t j = 0; j < N; ++j) {
        for (size_t m = 0; m + 1 < L::kZLimbs; ++m) {
          assert_range_nbits<L::kLimbBits>(w.z[l][j].d[m]);
        }
        assert_range_nbits<L::kZTopBits>(w.z[l][j].d[L::kZLimbs - 1]);
      }
    }

    // 2. UseHint + hint Hamming weight <= omega via overlapping-interval
    //    limbs for r0 and w1 (zero comparators, depth 3).
    const EltW m_sq = lc_.konst(lc_.f_.of_scalar(Params::M * Params::M));
    EltW h_sum = zero;
    for (size_t k = 0; k < Params::K; ++k) {
      for (size_t j = 0; j < N; ++j) {
        const auto& r0c = w.r0[k][j];
        for (size_t m = 0; m + 1 < L::kR0Limbs; ++m) {
          assert_range_nbits<L::kLimbBits>(r0c.d[m]);
        }
        assert_range_nbits<L::kR0TopBits>(r0c.d[L::kR0Limbs - 1]);
        lc_.assert0(lc_.land(r0c.s_pos, r0c.is_neg_g2));

        EltW r1_raw;
        if constexpr (L::kW1IsPow16) {
          assert_range_nbits<2>(w.w1[k][j].s[0]);
          assert_range_nbits<2>(w.w1[k][j].s[1]);
          r1_raw = lc_.axpy(w.w1[k][j].s[0], lc_.f_.of_scalar(4),
                            w.w1[k][j].s[1]);
        } else {
          // ML-DSA-44: w1 = d0 (2-bit) + 4*d1 (2-bit) + 16*d2 (1-bit) + 12*w.
          assert_range_nbits<2>(w.w1[k][j].s[0]);
          assert_range_nbits<2>(w.w1[k][j].s[1]);
          assert_range_nbits<1>(w.w1[k][j].s[2]);
          assert_range_nbits<1>(w.w1[k][j].s[3]);
          r1_raw = lc_.axpy(
              lc_.axpy(lc_.axpy(w.w1[k][j].s[0], lc_.f_.of_scalar(4),
                                w.w1[k][j].s[1]),
                       lc_.f_.of_scalar(16), w.w1[k][j].s[2]),
              lc_.f_.of_scalar(L::kW1Shift), w.w1[k][j].s[3]);
          lc_.assert1(v_.vleq_const(w.w_prime_1_bits[k][j].data(),
                                    Params::r1_bits, Params::M - 1));
        }

        const EltW h_elt = lc_.eval(w.h[k][j]);
        h_sum = lc_.add(h_sum, h_elt);
        // s_pos == 1 (delta > 0) => +h; s_pos == 0 (delta <= 0) => -h.
        const EltW c_elt = lc_.mux(r0c.s_pos, h_elt, lc_.sub(zero, h_elt));
        const EltW hinted_r1 = lc_.as_scalar(w.w_prime_1_bits[k][j]);
        const EltW diff = lc_.add(lc_.sub(r1_raw, hinted_r1), c_elt);
        // diff * (diff - M) * (diff + M) = diff * (diff^2 - M^2).
        const EltW diff_sq = lc_.sub(lc_.mul(diff, diff), m_sq);
        lc_.assert0(lc_.mul(diff, diff_sq));
      }
    }
    lc_.assert1(v_.vleq_const(w.h_sum_bits.data(), L::kOmegaBits, Params::omega));
    lc_.assert_eq(h_sum, lc_.as_scalar(w.h_sum_bits));

    // 3. SampleInBall Part A: O(128) rejection-sampling scan + multiset link
    //    between accepted (s[k], out[k]) and (s, j_vals[s]).
    EltW run = zero;
    std::vector<EltW> scan_lhs;
    scan_lhs.reserve(L::kSibBytes);
    for (size_t k = 0; k < L::kSibBytes; ++k) {
      const EltW s_elt = lc_.as_scalar(w.sib_s_bits[k]);
      lc_.assert_eq(s_elt, run);
      run = lc_.add(run, lc_.eval(w.sib_acc[k]));

      const BitW done = lc_.veq(w.sib_s_bits[k], Params::tau);
      lc_.assert0(lc_.land(done, w.sib_acc[k]));

      // Compute i_k = (256 - tau) + s_k with a depth-4 carry-lookahead adder.
      const v8 i_k = vadd_const8(w.sib_s_bits[k], N - Params::tau);
      const BitW is_le = lc_.vleq(w.sib_out[k], i_k);
      // (!done) => (sib_acc[k] == is_le) in 1 layer: (1 - done)*(acc - is_le)==0.
      lc_.assert0(lc_.mul(
          lc_.eval(lc_.lnot(done)),
          lc_.sub(lc_.eval(w.sib_acc[k]), lc_.eval(is_le))));

      const EltW out_elt = lc_.as_scalar(w.sib_out[k]);
      const EltW term =
          lc_.add(pub.alpha, lc_.add(lc_.mul(pub.beta, s_elt), out_elt));
      scan_lhs.push_back(lc_.mux(w.sib_acc[k], term, one));
    }
    lc_.assert_eq(run, lc_.konst(lc_.f_.of_scalar(Params::tau)));

    std::vector<EltW> scan_rhs;
    scan_rhs.reserve(Params::tau);
    for (size_t s = 0; s < Params::tau; ++s) {
      const EltW s_k = lc_.konst(lc_.f_.of_scalar(s));
      scan_rhs.push_back(
          lc_.add(pub.alpha, lc_.add(lc_.mul(pub.beta, s_k), w.j_vals[s])));
    }
    lc_.assert_eq(mul_tree(scan_lhs), mul_tree(scan_rhs));

    // 4. SampleInBall Part B: O(256 + tau) offline-memory Fisher-Yates shuffle.
    //    H(addr, val, ts) = gamma + delta1 * addr + delta2 * val + ts.
    auto hash_tuple = [&](const EltW& addr, const EltW& val,
                          const EltW& ts) -> EltW {
      return lc_.add(
          pub.gamma,
          lc_.add(lc_.mul(pub.delta1, addr),
                  lc_.add(lc_.mul(pub.delta2, val), ts)));
    };

    // Pre-reduce depth-0 initial writes by 2 levels (207 -> 52 depth-2 terms)
    // and depth-1 final reads by 1 level (256 -> 128 depth-2 terms) so the
    // grand products finish in depth 10 instead of 12.
    std::vector<EltW> w_init;
    w_init.reserve(N - Params::tau);
    for (size_t k = 0; k < N - Params::tau; ++k) {
      const EltW addr = lc_.konst(lc_.f_.of_scalar(k));
      w_init.push_back(lc_.add(pub.gamma, lc_.mul(pub.delta1, addr)));
    }
    w_init = mul_pass(mul_pass(w_init));

    std::vector<EltW> r_final;
    r_final.reserve(N);
    for (size_t k = 0; k < N; ++k) {
      const EltW addr = lc_.konst(lc_.f_.of_scalar(k));
      const EltW ts_elt = lc_.as_scalar(w.final_ts[k]);
      r_final.push_back(hash_tuple(addr, w.c_coeffs[k], ts_elt));
    }
    r_final = mul_pass(r_final);

    std::vector<EltW> w_set;
    std::vector<EltW> r_set;
    w_set.reserve(w_init.size() + 2 * Params::tau);
    r_set.reserve(r_final.size() + Params::tau);
    w_set.insert(w_set.end(), w_init.begin(), w_init.end());
    r_set.insert(r_set.end(), r_final.begin(), r_final.end());

    for (size_t s = 0; s < Params::tau; ++s) {
      const size_t i = N - Params::tau + s;
      const EltW i_elt = lc_.konst(lc_.f_.of_scalar(i));
      const EltW t_elt = lc_.konst(lc_.f_.of_scalar(s + 1));
      const EltW sign_s = lc_.mux(w.sib_signs[s], mone, one);

      lc_.assert0(lc_.mul(lc_.eval(w.eq_i[s]), lc_.sub(w.j_vals[s], i_elt)));
      lc_.assert1(v_.vleq_const(w.ts_j[s].data(), L::kTsBits, s));

      const EltW ts_elt = lc_.as_scalar(w.ts_j[s]);
      const EltW r_j = hash_tuple(w.j_vals[s], w.v_j[s], ts_elt);
      const EltW w_j = hash_tuple(w.j_vals[s], sign_s, t_elt);
      const EltW w_i_val = lc_.mux(w.eq_i[s], sign_s, w.v_j[s]);
      const EltW w_i = hash_tuple(i_elt, w_i_val, t_elt);

      r_set.push_back(lc_.mux(w.eq_i[s], one, r_j));
      w_set.push_back(lc_.mux(w.eq_i[s], one, w_j));
      w_set.push_back(w_i);
    }

    lc_.assert_eq(mul_tree(w_set), mul_tree(r_set));
  }

 private:
  // Exact range check x in {0..15} in 8 muls, depth 4:
  //   t = x*(x - 15) takes {0, -14, -26, -36, -44, -50, -54, -56}.
  void assert_range_4bit(const EltW& x) const {
    const EltW t = lc_.mul(x, lc_.sub(x, lc_.konst(lc_.f_.of_scalar(15))));
    const EltW u0 = lc_.mul(t, lc_.add(t, lc_.konst(lc_.f_.of_scalar(56))));
    const EltW u1 = lc_.mul(lc_.add(t, lc_.konst(lc_.f_.of_scalar(14))),
                            lc_.add(t, lc_.konst(lc_.f_.of_scalar(54))));
    const EltW u2 = lc_.mul(lc_.add(t, lc_.konst(lc_.f_.of_scalar(26))),
                            lc_.add(t, lc_.konst(lc_.f_.of_scalar(50))));
    const EltW u3 = lc_.mul(lc_.add(t, lc_.konst(lc_.f_.of_scalar(36))),
                            lc_.add(t, lc_.konst(lc_.f_.of_scalar(44))));
    lc_.assert0(lc_.mul(lc_.mul(u0, u1), lc_.mul(u2, u3)));
  }

  // Exact range check x in {0..7} in 4 muls, depth 3.
  void assert_range_3bit(const EltW& x) const {
    const EltW t = lc_.mul(x, lc_.sub(x, lc_.konst(lc_.f_.of_scalar(7))));
    const EltW u = lc_.mul(t, lc_.add(t, lc_.konst(lc_.f_.of_scalar(12))));
    const EltW v = lc_.mul(lc_.add(t, lc_.konst(lc_.f_.of_scalar(6))),
                           lc_.add(t, lc_.konst(lc_.f_.of_scalar(10))));
    lc_.assert0(lc_.mul(u, v));
  }

  template <size_t Bits>
  void assert_range_nbits(const EltW& x) const {
    if constexpr (Bits == 1) {
      lc_.assert0(lc_.mul(x, lc_.sub(x, lc_.konst(lc_.f_.one()))));
    } else if constexpr (Bits == 2) {
      const EltW t = lc_.mul(x, lc_.sub(x, lc_.konst(lc_.f_.of_scalar(3))));
      lc_.assert0(lc_.mul(t, lc_.add(t, lc_.konst(lc_.f_.of_scalar(2)))));
    } else if constexpr (Bits == 3) {
      assert_range_3bit(x);
    } else if constexpr (Bits == 4) {
      assert_range_4bit(x);
    } else {
      static_assert(Bits >= 1 && Bits <= 4, "unsupported limb bit width");
    }
  }

  // Depth-4 Kogge-Stone 8-bit addition of 6-bit s and constant c (since g and
  // p are mutually exclusive, g | (p & g') == g + p * g' takes 1 layer).
  v8 vadd_const8(const v6& s, uint8_t c) const {
    auto disj_or_and = [&](const BitW& a, const BitW& b, const BitW& d) {
      return BitW(lc_.add(lc_.eval(a), lc_.mul(lc_.eval(b), lc_.eval(d))),
                  lc_.f_);
    };
    BitW p[8], g[8];
    for (size_t b = 0; b < 8; ++b) {
      const BitW sb = b < L::kTsBits ? s[b] : lc_.bit(0);
      if ((c >> b) & 1u) {
        p[b] = lc_.lnot(sb);
        g[b] = sb;
      } else {
        p[b] = sb;
        g[b] = lc_.bit(0);
      }
    }
    BitW g1[8], p1[8], g2[8], p2[8], carry[8];
    for (size_t b = 0; b < 8; ++b) {
      if (b == 0) {
        g1[0] = g[0];
        p1[0] = p[0];
      } else {
        g1[b] = disj_or_and(g[b], p[b], g[b - 1]);
        p1[b] = lc_.land(p[b], p[b - 1]);
      }
    }
    for (size_t b = 0; b < 8; ++b) {
      if (b < 2) {
        g2[b] = g1[b];
        p2[b] = p1[b];
      } else {
        g2[b] = disj_or_and(g1[b], p1[b], g1[b - 2]);
        p2[b] = lc_.land(p1[b], p1[b - 2]);
      }
    }
    for (size_t b = 0; b < 8; ++b) {
      if (b < 4) {
        carry[b] = g2[b];
      } else {
        carry[b] = disj_or_and(g2[b], p2[b], g2[b - 4]);
      }
    }
    v8 out;
    out[0] = p[0];
    for (size_t b = 1; b < 8; ++b) out[b] = lc_.lxor(p[b], carry[b - 1]);
    return out;
  }

  std::vector<EltW> mul_pass(const std::vector<EltW>& xs) const {
    std::vector<EltW> out;
    out.reserve((xs.size() + 1) / 2);
    for (size_t i = 0; i < xs.size(); i += 2) {
      if (i + 1 < xs.size()) {
        out.push_back(lc_.mul(xs[i], xs[i + 1]));
      } else {
        out.push_back(xs[i]);
      }
    }
    return out;
  }

  EltW mul_tree(const std::vector<EltW>& xs) const {
    check(!xs.empty(), "empty product tree");
    return mul_range(xs, 0, xs.size());
  }

  EltW mul_range(const std::vector<EltW>& xs, size_t lo, size_t hi) const {
    if (lo + 1 == hi) return xs[lo];
    const size_t mid = lo + (hi - lo) / 2;
    return lc_.mul(mul_range(xs, lo, mid), mul_range(xs, mid, hi));
  }

  const LogicCircuit& lc_;
  const Verify v_;
};

// Appends the single Freivalds Ligero linear row checking
//   NTT(w'_approx) == A_hat * NTT(z) - NTT(c) * nttt1
// directly over the committed 4-bit limb witnesses (z, w1, r0) and c_coeffs
// of part BODY_PART in LAY.
template <typename Params, class Field>
void AppendFreivaldsRow(
    const ZkMultiLayout<Field>& lay, size_t body_part,
    const typename MLDsaTypes<Params>::MatrixA& a_hat,
    const typename MLDsaTypes<Params>::RqK& nttt1,
    const typename Field::Elt& r_row, const typename Field::Elt& r_col,
    std::vector<LigeroLinearConstraint<Field>>& lin,
    std::vector<typename Field::Elt>& b, const Field& F) {
  using Elt = typename Field::Elt;
  using L = MlDsaBodyLayout<Params>;
  const auto& bf = F.base_field();

  std::array<Elt, Params::K> r_row_pow;
  r_row_pow[0] = F.one();
  for (size_t i = 1; i < Params::K; ++i) {
    r_row_pow[i] = F.mulf(r_row_pow[i - 1], r_row);
  }
  std::array<Elt, N> r_col_pow;
  r_col_pow[0] = F.one();
  for (size_t k = 1; k < N; ++k) {
    r_col_pow[k] = F.mulf(r_col_pow[k - 1], r_col);
  }

  std::array<Elt, N> u_w_base = r_col_pow;
  NttT(u_w_base, F);

  std::array<std::array<Elt, N>, Params::L> u_z;
  for (size_t j = 0; j < Params::L; ++j) {
    for (size_t k = 0; k < N; ++k) {
      auto acc = F.acc();
      for (size_t i = 0; i < Params::K; ++i) {
        F.mac(acc, r_row_pow[i], a_hat[i][j][k]);
      }
      u_z[j][k] = F.mulf(F.reduce(acc), r_col_pow[k]);
    }
    NttT(u_z[j], F);
  }

  std::array<Elt, N> u_c;
  for (size_t k = 0; k < N; ++k) {
    auto acc = F.acc();
    for (size_t i = 0; i < Params::K; ++i) {
      F.mac(acc, r_row_pow[i], nttt1[i][k]);
    }
    u_c[k] = F.negf(F.mulf(F.reduce(acc), r_col_pow[k]));
  }
  NttT(u_c, F);

  const size_t row = b.size();
  const size_t base = lay.first(body_part);
  constexpr size_t kMaxLimbs =
      L::kZLimbs > L::kR0Limbs ? L::kZLimbs : L::kR0Limbs;
  std::array<Fp24::Elt, kMaxLimbs> pow_limb;
  for (size_t m = 0; m < kMaxLimbs; ++m) {
    pow_limb[m] = bf.of_scalar(uint64_t(1) << (L::kLimbBits * m));
  }
  const Fp24::Elt z_shift = bf.of_scalar(L::kZShift);
  const Fp24::Elt r0_shift = bf.of_scalar(L::kR0Shift);
  const Fp24::Elt g2 = bf.of_scalar(Params::gamma_2);
  const Fp24::Elt two_g2 = bf.of_scalar(2 * Params::gamma_2);

  const size_t nterms =
      Params::L * N * L::kZWitPerCoeff + N +
      Params::K * N * (L::kW1WitPerCoeff + L::kR0WitPerCoeff);
  lin.reserve(lin.size() + nterms);

  // z = sum_m 2^(kLimbBits*m) * d_m + kZShift * w - (gamma_1 - beta - 1).
  Elt sum_u_z = F.zero();
  for (size_t j = 0; j < Params::L; ++j) {
    for (size_t k = 0; k < N; ++k) {
      F.add(sum_u_z, u_z[j][k]);
      for (size_t m = 0; m < L::kZLimbs; ++m) {
        lin.push_back({row, base + L::z_slot(j, k, m),
                       F.mulf(u_z[j][k], pow_limb[m])});
      }
      lin.push_back({row, base + L::z_slot(j, k, L::kZLimbs),
                     F.mulf(u_z[j][k], z_shift)});
    }
  }

  for (size_t k = 0; k < N; ++k) {
    lin.push_back({row, base + L::c_coeff(k), u_c[k]});
  }

  // -u_w * (2*gamma_2 * w1 + sum_m 2^(kLimbBits*m) * r0_d_m + kR0Shift * r0_w
  //         + gamma_2 * s_pos - is_neg_g2 - (gamma_2 - 1)).
  const Fp24::Elt w1_4_2g2 = bf.mulf(two_g2, bf.of_scalar(4));
  const Fp24::Elt w1_16_2g2 = bf.mulf(two_g2, bf.of_scalar(16));
  const Fp24::Elt w1_sh_2g2 = bf.mulf(two_g2, bf.of_scalar(L::kW1Shift));
  Elt sum_u_w = F.zero();
  for (size_t i = 0; i < Params::K; ++i) {
    for (size_t k = 0; k < N; ++k) {
      const Elt u_w = F.mulf(r_row_pow[i], u_w_base[k]);
      F.add(sum_u_w, u_w);
      const Elt neg_u_w = F.negf(u_w);
      if constexpr (L::kW1IsPow16) {
        lin.push_back({row, base + L::w1_slot(i, k, 0),
                       F.mulf(neg_u_w, two_g2)});
        lin.push_back({row, base + L::w1_slot(i, k, 1),
                       F.mulf(neg_u_w, w1_4_2g2)});
      } else {
        lin.push_back({row, base + L::w1_slot(i, k, 0),
                       F.mulf(neg_u_w, two_g2)});
        lin.push_back({row, base + L::w1_slot(i, k, 1),
                       F.mulf(neg_u_w, w1_4_2g2)});
        lin.push_back({row, base + L::w1_slot(i, k, 2),
                       F.mulf(neg_u_w, w1_16_2g2)});
        lin.push_back({row, base + L::w1_slot(i, k, 3),
                       F.mulf(neg_u_w, w1_sh_2g2)});
      }
      for (size_t m = 0; m < L::kR0Limbs; ++m) {
        lin.push_back({row, base + L::r0_slot(i, k, m),
                       F.mulf(neg_u_w, pow_limb[m])});
      }
      lin.push_back({row, base + L::r0_slot(i, k, L::kR0Limbs),
                     F.mulf(neg_u_w, r0_shift)});
      lin.push_back({row, base + L::r0_slot(i, k, L::kR0Limbs + 1),
                     F.mulf(neg_u_w, g2)});
      // -u_w * (-is_neg_g2) = +u_w * is_neg_g2.
      lin.push_back({row, base + L::r0_slot(i, k, L::kR0Limbs + 2), u_w});
    }
  }

  // RHS = (gamma_1 - beta - 1) * sum_u_z - (gamma_2 - 1) * sum_u_w.
  const Elt rhs = F.subf(
      F.mulf(sum_u_z, bf.of_scalar(Params::gamma_1 - Params::beta - 1)),
      F.mulf(sum_u_w, bf.of_scalar(Params::gamma_2 - 1)));
  b.push_back(rhs);
}

}  // namespace ml_dsa
}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_ML_DSA_ML_DSA_FAST_CIRCUIT_H_
