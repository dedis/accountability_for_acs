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

#ifndef PRIVACY_PROOFS_ZK_LIB_SUMCHECK_CIRCUIT_H_
#define PRIVACY_PROOFS_ZK_LIB_SUMCHECK_CIRCUIT_H_

#include <stddef.h>

#include <array>
#include <cstdint>
#include <memory>
#include <vector>

#include "algebra/poly.h"
#include "arrays/affine.h"
#include "arrays/eqs.h"
#include "sumcheck/quad.h"
#include "util/crypto.h"

namespace proofs {
// Optional linear post-transform (theta + rho + pi of Keccak-f[1600]) applied
// in-place to 1,600 state wires at the output of a layer (not upstream).
// Keeps chi+iota sparse (~4,800 terms) instead of expanding theta's 11-way
// XOR into ~53,000 quad terms per round.
struct KeccakPost {
  // Output wire ID for bit z of lane (x, y) is wire[64 * (x + 5 * y) + z].
  uint32_t wire[1600];

  static constexpr std::array<std::array<uint8_t, 5>, 5> rot_table() {
    constexpr uint8_t rotc[24] = {1,  3,  6,  10, 15, 21, 28, 36,
                                  45, 55, 2,  14, 27, 41, 56, 8,
                                  25, 43, 62, 18, 39, 61, 20, 44};
    std::array<std::array<uint8_t, 5>, 5> r{};
    size_t x = 1, y = 0;
    for (size_t t = 0; t < 24; ++t) {
      r[x][y] = rotc[t];
      size_t nx = y, ny = (2 * x + 3 * y) % 5;
      x = nx;
      y = ny;
    }
    return r;
  }

  static constexpr size_t idx(size_t x, size_t y, size_t z) {
    return 64 * (x + 5 * y) + z;
  }

  // Applies the exact transpose of pi(rho(theta(.))) in place to EQG.
  template <class Field>
  void apply_adjoint(std::vector<typename Field::Elt>& eqg,
                     const Field& F) const {
    using Elt = typename Field::Elt;
    static constexpr auto rot = rot_table();
    std::vector<Elt> eq_r(1600), eq_b(1600);
    // pi^T: V[x][y] = R[(x + 3*y) % 5][x]
    for (size_t x = 0; x < 5; ++x) {
      for (size_t y = 0; y < 5; ++y) {
        const size_t rx = (x + 3 * y) % 5;
        for (size_t z = 0; z < 64; ++z) {
          eq_r[idx(rx, x, z)] = eqg[wire[idx(x, y, z)]];
        }
      }
    }
    // rho^T: R[x][y][(z + r) % 64] = B[x][y][z]
    for (size_t x = 0; x < 5; ++x) {
      for (size_t y = 0; y < 5; ++y) {
        const size_t r = rot[x][y];
        for (size_t z = 0; z < 64; ++z) {
          eq_b[idx(x, y, z)] = eq_r[idx(x, y, (z + r) & 63)];
        }
      }
    }
    // theta^T: P[x][z] = sum_y eq_b[x][y][z],
    //          D[x][z] = P[(x+1)%5][z] + P[(x+4)%5][(z+1)%64].
    std::vector<Elt> P(5 * 64);
    for (size_t x = 0; x < 5; ++x) {
      for (size_t z = 0; z < 64; ++z) {
        Elt s = eq_b[idx(x, 0, z)];
        for (size_t y = 1; y < 5; ++y) F.add(s, eq_b[idx(x, y, z)]);
        P[64 * x + z] = s;
      }
    }
    for (size_t x = 0; x < 5; ++x) {
      const size_t xp1 = (x + 1) % 5;
      const size_t xm1 = (x + 4) % 5;
      for (size_t z = 0; z < 64; ++z) {
        const Elt d = F.addf(P[64 * xp1 + z], P[64 * xm1 + ((z + 1) & 63)]);
        for (size_t y = 0; y < 5; ++y) {
          eqg[wire[idx(x, y, z)]] = F.addf(eq_b[idx(x, y, z)], d);
        }
      }
    }
  }
};

template <class Field>
struct Layer {
  using Elt = typename Field::Elt;
  corner_t nw;  // number of inputs
  size_t logw;  // number of binding rounds for the hand variables
  std::unique_ptr<const Quad<Field>> quad;
  std::unique_ptr<const KeccakPost> keccak_post;  // optional (not upstream)

  size_t nterms() const { return quad->size(); }

  std::unique_ptr<HQuad<Field>> bind_g(size_t logv, const Elt* G0,
                                       const Elt* G1, const Elt& alpha,
                                       const Elt& beta, const Field& F) const {
    if (keccak_post == nullptr) {
      return quad->bind_g(logv, G0, G1, alpha, beta, F);
    }
    const size_t nv = size_t(1) << logv;
    auto dot = Eqs<Field>::raw_eq2(logv, nv, G0, G1, alpha, F);
    keccak_post->apply_adjoint(dot, F);
    return quad->bind_g_dot(dot, beta, F);
  }

  Elt bind_gh_all(size_t logv, const Elt G0[/*logv*/], const Elt G1[/*logv*/],
                  const Elt& alpha, const Elt& beta, size_t logw_in,
                  const Elt H0[/*logw*/], const Elt H1[/*logw*/],
                  const Field& F) const {
    if (keccak_post == nullptr) {
      return quad->bind_gh_all(logv, G0, G1, alpha, beta, logw_in, H0, H1, F);
    }
    const size_t nv = size_t(1) << logv;
    auto eqg = Eqs<Field>::raw_eq2(logv, nv, G0, G1, alpha, F);
    keccak_post->apply_adjoint(eqg, F);
    return quad->bind_gh_dot(eqg, beta, logw_in, H0, H1, F);
  }
};

template <class Field>
struct Circuit {
  static constexpr size_t kMaxLayers = 10000;
  static constexpr corner_t kMaxCopies = 1ULL << 24;
  static constexpr corner_t kMaxOutputs = 1ULL << 24;

  corner_t nv;  // number of outputs for one copy
  size_t logv;  // number of G variables in V[G,C] in the final output
  corner_t nc;  // number of copies
  size_t logc;  // number of sumcheck rounds for the C variables
  size_t nl;    // number of layers

  size_t ninputs;  //  number of inputs
  size_t npub_in;  //  number of public inputs, index of first private input
  size_t subfield_boundary;  // Least input wire not known to be in the
                             // subfield

  // Not upstream: when true, the (ninputs - npub_in) private bit inputs of
  // each copy are committed packed 16 bits per GF(2^16) element (npriv_words
  // elements/copy) and opened at the GKR boundary via 16 Frobenius-conjugate
  // Ligero product rows (zero in-circuit Frobenius layers).
  bool gf16_packed_witness = false;
  size_t npriv_words = 0;

  std::vector<Layer<Field>> l;  // layers

  uint8_t id[kHashDigestSize];  // unique id for the circuit, created by the compiler

  size_t nterms() const {
    size_t n = 0;
    for (const auto& layer : l) {
      n += layer.nterms();
    }
    return n;
  }
};

template <class Field>
struct LayerProof {
  using Elt = typename Field::Elt;
  // For efficiency, we distinguish polynomials needed to bind copy
  // variables (CPoly, degree 3) from polynomials needed to bind
  // wire variables (WPoly, degree 2).
  using CPoly = SumcheckPoly<4, Field>;
  using WPoly = SumcheckPoly<3, Field>;
  using FWPoly = Poly<3, Field>;
  using FCPoly = Poly<4, Field>;

  // Maximum 2^40 gates/wires/copies per layer.
  static constexpr size_t kMaxBindings = 40;

  CPoly cp[kMaxBindings];  // polys for the C variables

  // The binding order we use is "for (round) { for (hand) ... }", and
  // thus one can organize this array as [kMaxBindings][2] for better
  // memory locality.
  // However, the corresponding challenges are organized as [2][kMaxBindings]
  // to allow easier binding by hand, and so it makes sense to keep this
  // array in the same order as the challenges.
  WPoly hp[2][kMaxBindings];  // polys for each hand \in {right,left}

  // prover provides W[R,C] and W[L,C], which serve as claims
  // for the next layer
  Elt wc[2];
};

template <class Field>
struct LayerChallenge {
  using Elt = typename Field::Elt;
  static constexpr size_t kMaxBindings = LayerProof<Field>::kMaxBindings;

  // verifier: coefficient for the random linear combination
  // claim[0] + alpha * claim[1] of the two input claims.
  Elt alpha;
  Elt beta;                 // random coefficient for assert-zero
  Elt cb[kMaxBindings];     // bindings for the C variables
  Elt hb[2][kMaxBindings];  // bindings for each hand
};

template <class Field>
struct Challenge {
  using Elt = typename Field::Elt;
  static constexpr size_t kMaxBindings = LayerProof<Field>::kMaxBindings;

  // verifier picks Q for EQ[Q|c]
  Elt q[kMaxBindings];  // [logC]

  // verifier picks G for V[G,c]
  Elt g[kMaxBindings];  // [logV]
  std::vector<LayerChallenge<Field>> l;
  explicit Challenge(size_t nl) : l(nl) {}
};

// Full proof:
template <class Field>
struct Proof {
  typedef typename LayerProof<Field>::CPoly CPoly;
  typedef typename LayerProof<Field>::WPoly WPoly;

  using Elt = typename Field::Elt;
  static constexpr size_t kMaxBindings = LayerProof<Field>::kMaxBindings;

  // then engage in sumcheck one per layer
  std::vector<LayerProof<Field>> l;

  // Blinded Frobenius-conjugate witness projections S_hat[0..15], present
  // when Circuit::gf16_packed_witness is true (not upstream).
  std::array<Elt, 16> s_hat{};

  explicit Proof(size_t nl) : l(nl) {}
  size_t size() const {
    return l.size() * (kMaxBindings * 4 + kMaxBindings * 3 * 2 + 2);
  }
};

// Auxiliary information generated by the prover to be
// used by the ZK prover
template <class Field>
struct ProofAux {
  using Elt = typename Field::Elt;
  std::vector<Elt> bound_quad;
  explicit ProofAux(size_t nl) : bound_quad(nl) {}
};
}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_SUMCHECK_CIRCUIT_H_
