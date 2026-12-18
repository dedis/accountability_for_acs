// Prove/verify harness of the ML-DSA ZK benchmarks (not upstream), the
// counterpart of BM_CredentialCommitmentProveVerifyCombined_P256
// (circuits/tests/ec/prove_verify_test.cc): one pass per repetition, prove and
// verify wall times exported as the prove_ns and verify_ns counters, and the
// serialized proof size as proof_bytes.
//
// Statement: a valid ML-DSA signature on a private mu, under a public key.
// Uses a 2-part ZkMulti proof:
//   Part 0 (sponge, nc = 1 + kCPrimeTildeBlocks): MlDsaSpongeStep (Keccak-f)
//   Part 1 (body, nc = 1): MlDsaBodyCircuit (||z||, UseHint, offline-memory
//                          SampleInBall)
// plus unit cross-part links and 1 Freivalds Ligero linear row checking
//   NTT(w'_approx) == A_hat * NTT(z) - NTT(c) * nttt1.
// The proof field, Ligero queries (rate 8) and default SHAKE256 digest size
// follow the NIST category; callers may also pass a custom Crypto policy
// (e.g. Sha256Crypto or Shake256Crypto<N>).

#ifndef PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_ML_DSA_ML_DSA_ZK_HARNESS_H_
#define PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_ML_DSA_ML_DSA_ZK_HARNESS_H_

#include <array>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include "algebra/crt.h"
#include "algebra/crt_convolution.h"
#include "algebra/fp24.h"
#include "algebra/fp24_ext.h"
#include "algebra/fp24_ntt_convolution.h"
#include "algebra/reed_solomon.h"
#include "algebra/reed_solomon_componentwise.h"
#include "arrays/dense.h"
#include "arrays/packed_layer.h"
#include "circuits/compiler/compiler.h"
#include "circuits/logic/compiler_backend.h"
#include "circuits/logic/logic.h"
#include "circuits/tests/pq/circuit_cache.h"
#include "circuits/tests/pq/ml_dsa/ml_dsa_circuit.h"
#include "circuits/tests/pq/ml_dsa/ml_dsa_fast_circuit.h"
#include "circuits/tests/pq/ml_dsa/ml_dsa_ref.h"
#include "circuits/tests/pq/ml_dsa/ml_dsa_shared.h"
#include "circuits/tests/pq/ml_dsa/ml_dsa_witness.h"
#include "random/secure_random_engine.h"
#include "random/transcript.h"
#include "sumcheck/circuit.h"
#include "util/crypto.h"
#include "util/panic.h"
#include "util/readbuffer.h"
#include "zk/zk_common.h"
#include "zk/zk_multi.h"
#include "zk/zk_proof.h"
#include "zk/zk_soundness.h"
#include "benchmark/benchmark.h"

namespace proofs {

// Proof field (an extension of Fq, q = 8380417), Ligero queries (rate 8)
// and SHAKE256 digest size of a NIST category. ml_dsa_*_zk_test checks the
// soundness bits (zk/zk_soundness.h).
//   MlDsaZkCategory3: Fq^12 (276 bits), 200 queries, 48-byte digests: at
//                     least 192 bits.
//   MlDsaZkCategory5: Fq^12, 320 queries, 64-byte digests: at least 256 bits
//                     (the field terms give 263 bits).
struct MlDsaZkCategory3 {
  using Field = Fp24Ext<12>;
  static constexpr size_t kDegree = 12;
  static constexpr size_t kQueries = 200;
  static constexpr size_t kDigestBytes = 48;
};
struct MlDsaZkCategory5 {
  using Field = Fp24Ext<12>;
  static constexpr size_t kDegree = 12;
  static constexpr size_t kQueries = 320;
  static constexpr size_t kDigestBytes = 64;
};
// ML-DSA-87 (K = 8) is category 5; ML-DSA-44 and ML-DSA-65 get category 3.
template <typename Params>
using MlDsaZkDefault =
    std::conditional_t<Params::K == 8, MlDsaZkCategory5, MlDsaZkCategory3>;

// The Reed-Solomon code of a proof field: over Fq, coordinate by coordinate,
// using the native 32-bit Fp24 NTT convolution for sizes up to 8192.
template <class Field>
struct MlDsaRs {
  using Conv = Fp24NttConvolutionFactory;
  using Base = ReedSolomonFactory<Fp24, Conv>;
  using Factory = ComponentwiseReedSolomonFactory<Field, Base>;
  explicit MlDsaRs(const Fp24& f) : conv(f), base(conv, f), factory(base) {}
  const Conv conv;
  const Base base;
  const Factory factory;
};

template <typename Params, class Z = MlDsaZkDefault<Params>,
          class Crypto = Shake256Crypto<Z::kDigestBytes>>
class MlDsaZkHarness {
 public:
  using Field = typename Z::Field;
  using CryptoSuite = Crypto;

 private:
  using Elt = typename Field::Elt;
  using LogicCircuit = Logic<Field, CompilerBackend<Field>>;
  using SpongeCircuit = ml_dsa::MlDsaSpongeStep<LogicCircuit>;
  using BodyCircuit = ml_dsa::MlDsaBodyCircuit<LogicCircuit, Field, Params>;
  using SL = ml_dsa::MlDsaSpongeLayout;
  using BL = ml_dsa::MlDsaBodyLayout<Params>;
  using RSFactory = typename MlDsaRs<Field>::Factory;
  using Common = ZkCommon<Field>;
  using TranscriptType = TranscriptT<Crypto>;
  using ProofType = ZkMultiProof<Field, Crypto>;
  using ProverType = ZkMultiProver<Field, RSFactory, Crypto>;
  using VerifierType = ZkMultiVerifier<Field, RSFactory, Crypto>;

  static constexpr uint32_t kBeta = 7;
  static constexpr size_t kRate = 8;
  static constexpr size_t kQueries = Z::kQueries;
  // Keccak-f calls of SHAKE256(mu || w1Encode(w'_1)).
  static constexpr size_t kCPrimeTildeLen = 64 + Params::K * Params::w1_bytes;
  static constexpr size_t kCPrimeTildeBlocks = (kCPrimeTildeLen + 136) / 136;
  static constexpr size_t kSpongeCopies = 1 + kCPrimeTildeBlocks;

  struct Challenges {
    Elt r_row, r_col, alpha, beta, gamma, delta1, delta2;
  };

  static std::unique_ptr<Circuit<Field>> make_sponge_circuit(const Field& f) {
    QuadCircuit<Field> Q(f);
    const CompilerBackend<Field> cbk(&Q);
    const LogicCircuit LC(&cbk, f);
    SpongeCircuit step(LC);

    typename SpongeCircuit::Public pub;
    pub.input(LC);
    Q.private_input();
    typename SpongeCircuit::Private priv;
    priv.input(LC);
    Q.begin_full_field();

    step.assert_step(pub, priv);
    auto circ = Q.mkcircuit(kSpongeCopies);
    check(circ->npub_in == SL::kNPub, "sponge npub mismatch");
    check(circ->ninputs - circ->npub_in == SL::kNPriv, "sponge npriv mismatch");
    return circ;
  }

  static std::unique_ptr<Circuit<Field>> make_body_circuit(const Field& f) {
    QuadCircuit<Field> Q(f);
    const CompilerBackend<Field> cbk(&Q);
    const LogicCircuit LC(&cbk, f);
    BodyCircuit body(LC);

    auto pub = std::make_unique<typename BodyCircuit::Public>();
    pub->input(LC);
    Q.private_input();
    auto priv = std::make_unique<typename BodyCircuit::Private>();
    priv->input(LC);
    Q.begin_full_field();

    body.assert_body(*pub, *priv);
    auto circ = Q.mkcircuit(/*nc=*/1);
    check(circ->npub_in == BL::kNPub, "body npub mismatch");
    check(circ->ninputs - circ->npub_in == BL::kNPriv, "body npriv mismatch");
    return circ;
  }

  void fill_sponge_public(PackedLayer<Field>& layer) const {
    for (size_t c = 0; c < kSpongeCopies; ++c) {
      layer.set_bit(0, c, true);  // const-1 wire
    }
    // Copy 0: SampleInBall SHAKE256(c_tilde, 136).
    for (size_t i = Params::c_tilde_bytes; i < SL::kRate; ++i) {
      const uint8_t pad = (i == Params::c_tilde_bytes ? 0x1Fu : 0u) |
                          (i == SL::kRate - 1 ? 0x80u : 0u);
      for (size_t b = 0; b < 8; ++b) {
        if ((pad >> b) & 1u) layer.set_bit(1 + 8 * i + b, 0, true);
      }
    }
    // Copies 1..kCPrimeTildeBlocks: CTilde SHAKE256(mu || w1_packed).
    for (size_t blk = 0; blk < kCPrimeTildeBlocks; ++blk) {
      const size_t c = 1 + blk;
      for (size_t i = 0; i < SL::kRate; ++i) {
        const size_t pos = blk * SL::kRate + i;
        if (pos < kCPrimeTildeLen) continue;
        const uint8_t pad = (pos == kCPrimeTildeLen ? 0x1Fu : 0u) |
                            (i == SL::kRate - 1 ? 0x80u : 0u);
        for (size_t b = 0; b < 8; ++b) {
          if ((pad >> b) & 1u) layer.set_bit(1 + 8 * i + b, c, true);
        }
      }
    }
  }

  static void fill_sponge_bw(PackedLayer<Field>& layer, size_t copy,
                             const Sha3Witness::BlockWitness& bw) {
    size_t w = SL::kNPub + SL::kBw;
    for (size_t round = 0; round < 24; ++round) {
      if (!sha3_slice_at(round)) continue;
      for (size_t x = 0; x < 5; ++x) {
        for (size_t y = 0; y < 5; ++y) {
          const uint64_t val = bw.a_intermediate[round][x][y];
          for (size_t b = 0; b < 64; ++b, ++w) {
            if ((val >> b) & 1u) layer.set_bit(w, copy, true);
          }
        }
      }
    }
  }

  void fill_sponge_private(PackedLayer<Field>& layer,
                           const ml_dsa_witness<Params>& wit) const {
    // Copy 0: SampleInBall.
    for (size_t i = 0; i < Params::c_tilde_bytes; ++i) {
      const uint8_t byte = wit.c_tilde_[i];
      for (size_t b = 0; b < 8; ++b) {
        if ((byte >> b) & 1u) {
          layer.set_bit(SL::kNPub + SL::kData + 8 * i + b, 0, true);
        }
      }
    }
    fill_sponge_bw(layer, 0, wit.shake_bws_);

    // Copies 1..kCPrimeTildeBlocks: CTilde.
    for (size_t blk = 0; blk < kCPrimeTildeBlocks; ++blk) {
      const size_t c = 1 + blk;
      if (blk > 0) {
        size_t w = SL::kNPub + SL::kSIn;
        for (size_t x = 0; x < 5; ++x) {
          for (size_t y = 0; y < 5; ++y) {
            const uint64_t val =
                wit.c_prime_tilde_bws_[blk - 1].a_intermediate[23][x][y];
            for (size_t b = 0; b < 64; ++b, ++w) {
              if ((val >> b) & 1u) layer.set_bit(w, c, true);
            }
          }
        }
      }
      for (size_t i = 0; i < SL::kRate; ++i) {
        const size_t pos = blk * SL::kRate + i;
        if (pos >= kCPrimeTildeLen) break;
        const uint8_t byte =
            pos < 64 ? wit.mu_[pos] : wit.w1_tilde_[pos - 64];
        for (size_t b = 0; b < 8; ++b) {
          if ((byte >> b) & 1u) {
            layer.set_bit(SL::kNPub + SL::kData + 8 * i + b, c, true);
          }
        }
      }
      fill_sponge_bw(layer, c, wit.c_prime_tilde_bws_[blk]);
    }
  }

  void fill_body_private(PackedLayer<Field>& layer,
                         const ml_dsa_witness<Params>& wit) const {
    const Fp24& bf = f_.base_field();
    layer.set_bit(0, 0, true);  // const-1 wire

    size_t w = BL::kNPub;
    auto push_bits = [&](uint64_t val, size_t nbits) {
      for (size_t b = 0; b < nbits; ++b, ++w) {
        if ((val >> b) & 1u) layer.set_bit(w, 0, true);
      }
    };
    auto push_base = [&](const Fp24::Elt& v) {
      layer.set_base(w++, &v);
    };

    // 1. z overlapping-interval 4-bit limbs.
    for (size_t l = 0; l < Params::L; ++l) {
      for (size_t j = 0; j < ml_dsa::N; ++j) {
        const uint64_t z_sh = wit.z_bits_[l][j];
        check(z_sh <= BL::kZMax, "z out of range");
        uint64_t u;
        uint64_t wb;
        if (z_sh <= BL::kZHalfMax) {
          u = z_sh;
          wb = 0;
        } else {
          u = z_sh - BL::kZShift;
          wb = 1;
        }
        for (size_t m = 0; m < BL::kZLimbs; ++m) {
          push_base(bf.of_scalar((u >> (BL::kLimbBits * m)) & BL::kLimbMask));
        }
        push_bits(wb, 1);
      }
    }
    // 2. h bits.
    for (size_t k = 0; k < Params::K; ++k) {
      for (size_t j = 0; j < ml_dsa::N; ++j) {
        push_bits(wit.ref_sig_.h[k][j] ? 1u : 0u, 1);
      }
    }
    // 3. w1 compact 2-bit limbs.
    for (size_t k = 0; k < Params::K; ++k) {
      for (size_t j = 0; j < ml_dsa::N; ++j) {
        const uint64_t w1v = wit.w1_bits_[k][j];
        if constexpr (BL::kW1IsPow16) {
          push_base(bf.of_scalar(w1v & 3u));
          push_base(bf.of_scalar((w1v >> 2) & 3u));
        } else {
          uint64_t u, wb;
          if (w1v <= 31) {
            u = w1v;
            wb = 0;
          } else {
            u = w1v - BL::kW1Shift;
            wb = 1;
          }
          push_base(bf.of_scalar(u & 3u));
          push_base(bf.of_scalar((u >> 2) & 3u));
          push_base(bf.of_scalar((u >> 4) & 1u));
          push_base(bf.of_scalar(wb));
        }
      }
    }
    // 4. r0 overlapping-interval limbs.
    for (size_t k = 0; k < Params::K; ++k) {
      for (size_t j = 0; j < ml_dsa::N; ++j) {
        const uint64_t r0_sh =
            wit.hint_aux_bits_[k][j] & ((uint64_t(1) << Params::r0_bits) - 1);
        const int64_t delta =
            static_cast<int64_t>(r0_sh) - static_cast<int64_t>(Params::gamma_2);
        uint64_t u = 0, wb = 0, s_pos = 0, is_neg_g2 = 0;
        if (delta == -static_cast<int64_t>(Params::gamma_2)) {
          is_neg_g2 = 1;
        } else if (delta <= 0) {
          const uint64_t x =
              static_cast<uint64_t>(delta + static_cast<int64_t>(Params::gamma_2 - 1));
          if (x <= BL::kR0HalfMax) {
            u = x;
          } else {
            u = x - BL::kR0Shift;
            wb = 1;
          }
        } else {
          s_pos = 1;
          const uint64_t x = static_cast<uint64_t>(delta - 1);
          if (x <= BL::kR0HalfMax) {
            u = x;
          } else {
            u = x - BL::kR0Shift;
            wb = 1;
          }
        }
        for (size_t m = 0; m < BL::kR0Limbs; ++m) {
          push_base(bf.of_scalar((u >> (BL::kLimbBits * m)) & BL::kLimbMask));
        }
        push_bits(wb, 1);
        push_bits(s_pos, 1);
        push_bits(is_neg_g2, 1);
      }
    }
    for (size_t k = 0; k < Params::K; ++k) {
      for (size_t j = 0; j < ml_dsa::N; ++j) {
        push_bits(wit.w_prime_1_bits_[k][j], Params::r1_bits);
      }
    }
    push_bits(wit.h_sum_bits_, BL::kOmegaBits);

    // Extract SampleInBall SHAKE256 output directly from shake_bws_ round 23.
    std::array<uint8_t, SL::kRate> hash_out{};
    for (size_t i = 0; i < SL::kRate; ++i) {
      const size_t lane = i / 8;
      const uint64_t v =
          wit.shake_bws_.a_intermediate[23][lane % 5][lane / 5];
      hash_out[i] = static_cast<uint8_t>((v >> (8 * (i % 8))) & 0xFFu);
    }

    for (size_t s = 0; s < Params::tau; ++s) {
      push_bits((hash_out[s / 8] >> (s % 8)) & 1u, 1);
    }
    for (size_t k = 0; k < BL::kSibBytes; ++k) {
      push_bits(hash_out[8 + k], 8);
    }

    // Rejection-sampling scan trace.
    std::array<uint8_t, BL::kSibBytes> sib_acc{};
    std::array<uint8_t, BL::kSibBytes> sib_s{};
    size_t acc_cnt = 0;
    for (size_t k = 0; k < BL::kSibBytes; ++k) {
      sib_s[k] = static_cast<uint8_t>(acc_cnt);
      if (acc_cnt < Params::tau &&
          hash_out[8 + k] <= (ml_dsa::N - Params::tau + acc_cnt)) {
        sib_acc[k] = 1;
        ++acc_cnt;
      }
    }
    check(acc_cnt == Params::tau, "SampleInBall did not yield tau samples");

    for (size_t k = 0; k < BL::kSibBytes; ++k) push_bits(sib_acc[k], 1);
    for (size_t k = 0; k < BL::kSibBytes; ++k) push_bits(sib_s[k], BL::kTsBits);

    for (size_t s = 0; s < Params::tau; ++s) {
      push_base(bf.of_scalar(wit.j_vals_[s]));
    }

    // Offline-memory Fisher-Yates trace.
    std::array<Fp24::Elt, ml_dsa::N> mem_val;
    mem_val.fill(bf.zero());
    std::array<uint8_t, ml_dsa::N> mem_ts{};
    std::array<Fp24::Elt, Params::tau> v_j;
    std::array<uint8_t, Params::tau> eq_i{};
    std::array<uint8_t, Params::tau> ts_j{};
    for (size_t s = 0; s < Params::tau; ++s) {
      const size_t i = ml_dsa::N - Params::tau + s;
      const size_t j = wit.j_vals_[s];
      const bool sign_neg = ((hash_out[s / 8] >> (s % 8)) & 1u) != 0;
      const Fp24::Elt sign_elt = sign_neg ? bf.mone() : bf.one();
      if (j == i) {
        eq_i[s] = 1;
        v_j[s] = bf.zero();
        ts_j[s] = 0;
        mem_val[i] = sign_elt;
        mem_ts[i] = static_cast<uint8_t>(s + 1);
      } else {
        eq_i[s] = 0;
        v_j[s] = mem_val[j];
        ts_j[s] = mem_ts[j];
        mem_val[i] = mem_val[j];
        mem_ts[i] = static_cast<uint8_t>(s + 1);
        mem_val[j] = sign_elt;
        mem_ts[j] = static_cast<uint8_t>(s + 1);
      }
    }

    for (size_t s = 0; s < Params::tau; ++s) push_base(v_j[s]);
    for (size_t s = 0; s < Params::tau; ++s) push_bits(eq_i[s], 1);
    for (size_t s = 0; s < Params::tau; ++s) push_bits(ts_j[s], BL::kTsBits);
    for (size_t k = 0; k < ml_dsa::N; ++k) push_bits(mem_ts[k], BL::kTsBits);
    for (size_t k = 0; k < ml_dsa::N; ++k) {
      check(mem_val[k] == wit.c_coeffs_[k], "SampleInBall trace mismatch");
      push_base(wit.c_coeffs_[k]);
    }
    check(w == body_circ_->ninputs, "body private input count mismatch");
  }

  Challenges draw_challenges(
      TranscriptType& t,
      const typename ml_dsa::MLDsaTypes<Params>::MatrixA& a_hat,
      const typename ml_dsa::MLDsaTypes<Params>::RqK& nttt1,
      const std::array<uint8_t, 64>& tr) const {
    const Fp24& bf = f_.base_field();
    std::vector<uint8_t> pk_bytes;
    pk_bytes.reserve((Params::K * Params::L + Params::K) * ml_dsa::N * 4 + 64);
    auto put_elt = [&](const Fp24::Elt& e) {
      const uint32_t v = bf.from_montgomery(e).limb_[0];
      pk_bytes.push_back(static_cast<uint8_t>(v & 0xFFu));
      pk_bytes.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
      pk_bytes.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
      pk_bytes.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
    };
    for (size_t i = 0; i < Params::K; ++i) {
      for (size_t j = 0; j < Params::L; ++j) {
        for (size_t k = 0; k < ml_dsa::N; ++k) put_elt(a_hat[i][j][k]);
      }
    }
    for (size_t i = 0; i < Params::K; ++i) {
      for (size_t k = 0; k < ml_dsa::N; ++k) put_elt(nttt1[i][k]);
    }
    pk_bytes.insert(pk_bytes.end(), tr.begin(), tr.end());
    t.write(pk_bytes.data(), pk_bytes.size());

    Challenges ch;
    ch.r_row = t.elt(f_);
    ch.r_col = t.elt(f_);
    ch.alpha = t.elt(f_);
    ch.beta = t.elt(f_);
    ch.gamma = t.elt(f_);
    ch.delta1 = t.elt(f_);
    ch.delta2 = t.elt(f_);
    return ch;
  }

  typename Common::ExtraConstraints build_extra(
      const typename ml_dsa::MLDsaTypes<Params>::MatrixA& a_hat,
      const typename ml_dsa::MLDsaTypes<Params>::RqK& nttt1,
      const Challenges& ch) const {
    typename Common::ExtraConstraints extra;
    const size_t unit_rows =
        (kCPrimeTildeBlocks - 1) * 1600 + Params::c_tilde_bytes * 8 +
        Params::K * ml_dsa::N * Params::r1_bits + Params::tau +
        BL::kSibBytes * 8;
    extra.a.reserve(2 * unit_rows);
    extra.b.reserve(unit_rows + 1);

    auto add_eq = [&](size_t col_a, size_t col_b) {
      const uint32_t row = static_cast<uint32_t>(extra.b.size());
      extra.a.push_back({row, static_cast<uint32_t>(col_a), false});
      extra.a.push_back({row, static_cast<uint32_t>(col_b), true});
      extra.b.push_back(f_.zero());
    };

    auto add_zero = [&](size_t col) {
      const uint32_t row = static_cast<uint32_t>(extra.b.size());
      extra.a.push_back({row, static_cast<uint32_t>(col), false});
      extra.b.push_back(f_.zero());
    };

    // 0. Enforce s_in == 0 on fresh sponge copies (0 and 1) and data == 0 on
    //    padding bytes so pub + data is disjoint without cont/mask gates.
    for (size_t bit = 0; bit < 1600; ++bit) {
      add_zero(layout_.index(0, SL::kNPub + SL::kSIn + bit, 0));
      add_zero(layout_.index(0, SL::kNPub + SL::kSIn + bit, 1));
    }
    for (size_t i = Params::c_tilde_bytes; i < SL::kRate; ++i) {
      for (size_t b = 0; b < 8; ++b) {
        add_zero(layout_.index(0, SL::kNPub + SL::kData + 8 * i + b, 0));
      }
    }
    for (size_t blk = 0; blk < kCPrimeTildeBlocks; ++blk) {
      for (size_t i = 0; i < SL::kRate; ++i) {
        if (blk * SL::kRate + i < kCPrimeTildeLen) continue;
        for (size_t b = 0; b < 8; ++b) {
          add_zero(
              layout_.index(0, SL::kNPub + SL::kData + 8 * i + b, 1 + blk));
        }
      }
    }

    // 1. Chain CTilde sponge blocks 0 -> 1 -> ... -> kCPrimeTildeBlocks - 1.
    for (size_t blk = 1; blk < kCPrimeTildeBlocks; ++blk) {
      for (size_t bit = 0; bit < 1600; ++bit) {
        add_eq(layout_.index(0, SL::kNPub + SL::kSIn + bit, 1 + blk),
               layout_.index(0, SL::kNPub + SL::kSOut + bit, blk));
      }
    }

    // 2. Link CTilde output c_prime_tilde == SampleInBall input c_tilde.
    for (size_t i = 0; i < Params::c_tilde_bytes; ++i) {
      for (size_t b = 0; b < 8; ++b) {
        add_eq(layout_.index(0, SL::kNPub + SL::kSOut + SL::state_bit(i, b),
                             kCPrimeTildeBlocks),
               layout_.index(0, SL::kNPub + SL::kData + 8 * i + b, 0));
      }
    }

    // 3. Link body.w_prime_1_bits -> CTilde message bytes [64, kCPrimeTildeLen).
    for (size_t k = 0; k < Params::K; ++k) {
      for (size_t j = 0; j < ml_dsa::N; ++j) {
        for (size_t b = 0; b < Params::r1_bits; ++b) {
          const size_t idx = (k * ml_dsa::N + j) * Params::r1_bits + b;
          const size_t pos = 64 + idx / 8;
          const size_t blk = pos / SL::kRate;
          const size_t in_blk = pos % SL::kRate;
          const size_t bit = idx % 8;
          add_eq(layout_.index(1, BL::kNPub + BL::w_prime_1_bit(k, j, b), 0),
                 layout_.index(0, SL::kNPub + SL::kData + 8 * in_blk + bit,
                               1 + blk));
        }
      }
    }

    // 4. Link SampleInBall SHAKE256 output -> body (sib_signs, sib_out).
    for (size_t s = 0; s < Params::tau; ++s) {
      add_eq(layout_.index(0, SL::kNPub + SL::kSOut + SL::state_bit(s / 8, s % 8),
                           0),
             layout_.index(1, BL::kNPub + BL::sib_sign(s), 0));
    }
    for (size_t k = 0; k < BL::kSibBytes; ++k) {
      for (size_t b = 0; b < 8; ++b) {
        add_eq(
            layout_.index(0, SL::kNPub + SL::kSOut + SL::state_bit(8 + k, b), 0),
            layout_.index(1, BL::kNPub + BL::sib_out_bit(k, b), 0));
      }
    }

    // 5. Single Freivalds Ligero linear row checking
    //    NTT(w'_approx) == A_hat * NTT(z) - NTT(c) * nttt1.
    ml_dsa::AppendFreivaldsRow<Params>(layout_, /*body_part=*/1, a_hat, nttt1,
                                       ch.r_row, ch.r_col, extra.lin, extra.b,
                                       f_);
    return extra;
  }

  void set_body_challenges(PackedLayer<Field>& layer,
                           const Challenges& ch) const {
    layer.set_wire(1, &ch.alpha);
    layer.set_wire(2, &ch.beta);
    layer.set_wire(3, &ch.gamma);
    layer.set_wire(4, &ch.delta1);
    layer.set_wire(5, &ch.delta2);
  }

 public:
  MlDsaZkHarness(std::vector<uint8_t> pkey, std::vector<uint8_t> sig,
                 std::vector<uint8_t> msg, std::vector<uint8_t> ctx)
      : pkey_(std::move(pkey)),
        sig_(std::move(sig)),
        msg_(std::move(msg)),
        ctx_(std::move(ctx)) {
    // Pre-decode public key (a_hat, nttt1, tr) for the verifier.
    const auto pk = ml_dsa::pkDecode<Params>(pkey_);
    pk_a_hat_ = pk.a_hat;
    pk_tr_ = pk.tr;
    const Fp24& bf = ml_dsa::Fq();
    const Fp24::Elt scale = bf.of_scalar(1u << 13);
    for (size_t i = 0; i < Params::K; ++i) {
      ml_dsa::Rq t1_scaled = pk.t1[i];
      for (size_t j = 0; j < ml_dsa::N; ++j) bf.mul(t1_scaled[j], scale);
      pk_nttt1_[i] = t1_scaled;
      ml_dsa::Ntt(pk_nttt1_[i]);
    }
  }

  // Witness computation from the encoded key, signature and message, then
  // commit, draw post-commit challenges, and prove.
  bool Prove() {
    witness_ = std::make_unique<ml_dsa_witness<Params>>();
    check(witness_->compute_witness(pkey_, sig_, msg_, ctx_),
          "ML-DSA witness computation failed");

    PackedLayer<Field> w_sponge(kSpongeCopies, sponge_circ_->ninputs, f_);
    fill_sponge_public(w_sponge);
    fill_sponge_private(w_sponge, *witness_);

    PackedLayer<Field> w_body(1, body_circ_->ninputs, f_);
    fill_body_private(w_body, *witness_);

    zkpr_ = std::make_unique<ProofType>(layout_, kRate, kQueries);
    ProverType prover(layout_, f_, rs_.factory);
    TranscriptType tp(reinterpret_cast<const uint8_t*>("ml-dsa"), 6);
    prover.commit(*zkpr_, {&w_sponge, &w_body}, tp, rng_);

    const Challenges ch = draw_challenges(tp, witness_->ref_pk_.a_hat,
                                          witness_->nttt1_, witness_->tr_);
    set_body_challenges(w_body, ch);
    const auto extra =
        build_extra(witness_->ref_pk_.a_hat, witness_->nttt1_, ch);
    return prover.prove(*zkpr_, {&w_sponge, &w_body}, tp, extra);
  }

  // The verifier knows only the public key and receives the serialized proof.
  // With `tamper`, the first public key coefficient is changed, and
  // verification must fail.
  bool Verify(bool tamper = false) const {
    std::vector<uint8_t> bytes;
    zkpr_->write(bytes, f_);
    ProofType proof(layout_, kRate, kQueries);
    ReadBuffer rb(bytes);
    if (!proof.read(rb, f_)) return false;

    VerifierType verifier(layout_, rs_.factory, kRate, kQueries, f_);
    TranscriptType tv(reinterpret_cast<const uint8_t*>("ml-dsa"), 6);
    verifier.recv_commitment(proof, tv);

    auto a_hat = pk_a_hat_;
    if (tamper) {
      ml_dsa::Fq().add(a_hat[0][0][0], ml_dsa::Fq().one());
    }
    const Challenges ch = draw_challenges(tv, a_hat, pk_nttt1_, pk_tr_);

    PackedLayer<Field> pub_sponge(kSpongeCopies, sponge_circ_->npub_in, f_);
    fill_sponge_public(pub_sponge);

    PackedLayer<Field> pub_body(1, body_circ_->npub_in, f_);
    pub_body.set_bit(0, 0, true);
    set_body_challenges(pub_body, ch);

    const auto extra = build_extra(a_hat, pk_nttt1_, ch);
    return verifier.verify(proof, {&pub_sponge, &pub_body}, tv, extra);
  }

  // Soundness bits of the proof (zk/zk_soundness.h) including the Freivalds,
  // rejection-multiset, and offline-memory Schwartz-Zippel errors over Fq^12.
  ZkSoundness Soundness() const {
    const ProofType proof(layout_, kRate, kQueries);
    const double log2_f = Z::kDegree * std::log2(double(ml_dsa::Fq().m_));
    ZkSoundness s = zk_soundness(
        std::vector<const Circuit<Field>*>{sponge_circ_.get(),
                                           body_circ_.get()},
        proof.param, log2_f);
    // Additional interactive error over Fq^12:
    //   Freivalds (r_row, r_col): (K - 1 + 255) / |F|
    //   SampleInBall rejection multiset (alpha, beta): tau / |F|
    //   SampleInBall offline memory (gamma, delta1, delta2): (256 + tau) / |F|
    const double alg_deg =
        double(Params::K - 1 + 255 + Params::tau + ml_dsa::N + Params::tau);
    const double e_alg = alg_deg * std::exp2(-log2_f);
    const double e_sum = std::exp2(-s.sumcheck) + e_alg;
    const double e_tot = std::exp2(-s.total) + e_alg;
    s.sumcheck = -std::log2(e_sum);
    s.total = -std::log2(e_tot);
    return s;
  }

  // Size of the serialized proof of the last Prove().
  size_t ProofBytes() const {
    std::vector<uint8_t> buf;
    zkpr_->write(buf, f_);
    return buf.size();
  }

 private:
  const Field f_{ml_dsa::Fq(), kBeta};
  const MlDsaRs<Field> rs_{ml_dsa::Fq()};
  const std::unique_ptr<Circuit<Field>> sponge_circ_ = cached_circuit(
      f_,
      "ml_dsa_sponge_v3_p" + std::to_string(PROOFS_SHA3_SLICE_PERIOD) + "_n" +
          std::to_string(kSpongeCopies),
      [this] { return make_sponge_circuit(f_); });
  const std::unique_ptr<Circuit<Field>> body_circ_ = cached_circuit(
      f_,
      "ml_dsa_body_v5_b" + std::to_string(BL::kLimbBits) + "_k" +
          std::to_string(Params::K),
      [this] { return make_body_circuit(f_); });
  const ZkMultiLayout<Field> layout_{
      {sponge_circ_.get(), body_circ_.get()}, /*stride=*/{1, 1}};
  const std::vector<uint8_t> pkey_, sig_, msg_, ctx_;
  typename ml_dsa::MLDsaTypes<Params>::MatrixA pk_a_hat_;
  typename ml_dsa::MLDsaTypes<Params>::RqK pk_nttt1_;
  std::array<uint8_t, 64> pk_tr_{};
  SecureRandomEngine rng_;
  std::unique_ptr<ProofType> zkpr_;
  std::unique_ptr<ml_dsa_witness<Params>> witness_;
};

inline int64_t SteadyNsSince(const std::chrono::steady_clock::time_point& t0) {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::steady_clock::now() - t0)
      .count();
}

// Body of BM_MLDSA*ZK_Combined.
template <typename Harness>
void RunMlDsaZkBenchmark(benchmark::State& state, Harness& h) {
  for (auto _ : state) {
    const auto t_prove0 = std::chrono::steady_clock::now();
    const bool proved = h.Prove();
    const int64_t prove_ns = SteadyNsSince(t_prove0);
    check(proved, "ML-DSA proof failed");

    const auto t_verify0 = std::chrono::steady_clock::now();
    const bool verified = h.Verify();
    const int64_t verify_ns = SteadyNsSince(t_verify0);
    check(verified, "ML-DSA proof did not verify");

    state.counters["prove_ns"] = static_cast<double>(prove_ns);
    state.counters["verify_ns"] = static_cast<double>(verify_ns);
    state.counters["proof_bytes"] = static_cast<double>(h.ProofBytes());
  }
}

}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_ML_DSA_ML_DSA_ZK_HARNESS_H_
