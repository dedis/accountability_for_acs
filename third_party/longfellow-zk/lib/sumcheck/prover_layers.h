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

#ifndef PRIVACY_PROOFS_ZK_LIB_SUMCHECK_PROVER_LAYERS_H_
#define PRIVACY_PROOFS_ZK_LIB_SUMCHECK_PROVER_LAYERS_H_

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <utility>
#include <vector>

#include "algebra/base_coordinates.h"
#include "arrays/affine.h"
#include "arrays/dense.h"
#include "arrays/eqs.h"
#include "arrays/packed_layer.h"
#include "sumcheck/circuit.h"
#include "sumcheck/equad.h"
#include "sumcheck/hquad.h"
#include "sumcheck/quad.h"
#include "sumcheck/transcript_sumcheck.h"
#include "util/panic.h"

namespace proofs {

// A high level idea is partially described in chapter 4.6.7 "Leveraging Data
// Parallelism for Further Speedups" in the book "Proofs, Arguments, and
// Zero-Knowledge" by Justin Thaler.
template <class Field>
class ProverLayers {
  using Elt = typename Field::Elt;

 public:
  using inputs = std::vector<std::unique_ptr<Dense<Field>>>;
  using PackedLayer = proofs::PackedLayer<Field>;

  explicit ProverLayers(const Field& f) : f_(f) {}

 private:
  using Coords = BaseCoordinates<Field>;
  using Mac = MacOf<Field>;

 public:

  // Evaluate CIRCUIT on input wires W0.  This function stores the
  // input wires of each layer L into IN->at(L), and returns the
  // final output.  This asymmetry reflects the fact that for L
  // layers there are L+1 meaningful sets of wires, and that the
  // prover needs IN while the verifier needs the final output.
  std::unique_ptr<Dense<Field>> eval_circuit(inputs* in,
                                             const Circuit<Field>* circ,
                                             std::unique_ptr<Dense<Field>> W0,
                                             const Field& F) {
    if (in == nullptr || circ == nullptr || W0 == nullptr) return nullptr;

    std::unique_ptr<Dense<Field>> finalV;
    size_t nl = circ->nl, nc = circ->nc;
    check(nl >= 1, "nl >= 1");
    check(nc >= 1, "nc >= 1");

    Dense<Field>* W = W0.get();

    in->resize(nl);
    in->at(nl - 1).swap(W0);

    // Allocate memory and evaluate layer on input W and output V
    for (size_t l = nl; l-- > 0;) {
      Dense<Field>* V;
      if (l > 0) {
        // input of layer l-1 = output of layer l
        in->at(l - 1) = std::make_unique<Dense<Field>>(nc, circ->l[l - 1].nw);
        V = in->at(l - 1).get();
      } else {
        // final output = output of layer 0
        finalV = std::make_unique<Dense<Field>>(nc, circ->nv);
        V = finalV.get();
      }

      bool ok = eval_quad(circ->l[l].quad.get(), V, W, F,
                          circ->l[l].keccak_post.get());
      if (!ok) {
        // Early exit in case of assertion failure.
        // In this case IN is only partially allocated.
        // To avoid ambiguities, free all memory that we may have allocated.
        for (size_t i = 0; i < nl; ++i) {
          in->at(i) = nullptr;
        }
        finalV = nullptr;

        return /*finalV=*/nullptr;
      }

      W = V;
    }

    return finalV;
  }

 protected:
  const Field& f_;

  // A struct that collects the bindings generated while proving one
  // layer, to serve as initial bindings for the next layer.
  // This protected class must be defined before the public section.
  struct bindings {
    size_t logv;
    Elt q[Proof<Field>::kMaxBindings];
    Elt g[2][Proof<Field>::kMaxBindings];
    Elt wc[2];  // W[R,C] and W[L,C] of the last layer, without pad (not
                // upstream)
  };

  // Generate proof for circuit, as a protected member, the caller must
  // ensure that input parameters are valid.
  template <class Crypto>
  void prove(Proof<Field>* pr, const Proof<Field>* pad,
             const Circuit<Field>* circ, const inputs& in, ProofAux<Field>* aux,
             bindings& bnd, TranscriptSumcheck<Field, Crypto>& ts,
             const Field& F) {
    auto run = [&](size_t ly, Eqs<Field>* EQ, HQuad<Field>* EQUAD,
                   const Elt& /*alpha*/) {
      layer(pr, pad, ts, bnd, ly, circ->logc, circ->l[ly].logw, EQ, EQUAD,
            in.at(ly).get(), F);
    };
    prove_layers(pr, pad, circ, run, aux, bnd, ts, F);
  }

  // eval_circuit() followed by prove(), with the wires stored packed (not
  // upstream), on the packed inputs W0, which the caller keeps. The input of
  // every layer is a PackedLayer: a wire that is 0
  // or 1 in every copy takes one bit per copy instead of one field element.
  // Each layer is evaluated from its packed input into a packed output, one
  // output wire at a time (eval_layer). The sumcheck computes the first two
  // copy rounds from the packed input and binds them into a buffer of a
  // quarter of the copies, which holds the layer for the other rounds
  // (layer_packed). The proof is the same. Returns false if an assertion of
  // the circuit fails or an output is nonzero.
  //
  // Not upstream: the layers are checkpointed. The first evaluation keeps
  // only the inputs of the layers LY with LY % STRIDE == 0; when the
  // sumcheck reaches a segment of STRIDE layers, the segment is evaluated
  // again from the checkpoint below it. Peak layer storage is about
  // nl / STRIDE + STRIDE layers instead of nl, for one more evaluation of
  // every layer; the values, and so the proof, are the same. STRIDE = 0
  // takes ceil(sqrt(nl)); STRIDE = 1 keeps every layer.
  template <class Crypto>
  bool prove_low_memory(Proof<Field>* pr, const Proof<Field>* pad,
                        const Circuit<Field>* circ, const PackedLayer& W0,
                        ProofAux<Field>* aux, bindings& bnd,
                        TranscriptSumcheck<Field, Crypto>& ts, const Field& F,
                        size_t stride = 0) {
    const size_t nl = circ->nl;
    const corner_t nc = circ->nc;
    check(nl >= 1, "nl >= 1");
    check(nc >= 1, "nc >= 1");
    check(W0.n0() == nc, "input copies do not match the circuit");
    if (stride == 0) {
      stride = 1;
      while (stride * stride < nl) ++stride;
    }

    corner_t max_wires = std::max<corner_t>(circ->nv, W0.n1());
    size_t max_terms = 0;
    for (size_t l = 0; l < nl; ++l) {
      max_wires = std::max<corner_t>(max_wires, circ->l[l].nw);
      max_terms = std::max<size_t>(max_terms, circ->l[l].quad->size());
    }
    corner_t max_used = 0;
    {
      std::vector<uint32_t> seen(max_wires, 0);
      for (size_t l = 0; l < nl; ++l) {
        const uint32_t tag = static_cast<uint32_t>(l + 1);
        corner_t used = 0;
        for (const auto& ec : *circ->l[l].quad) {
          const corner_t r(ec.h[0]), ll(ec.h[1]);
          if (seen[r] != tag) {
            seen[r] = tag;
            ++used;
          }
          if (seen[ll] != tag) {
            seen[ll] = tag;
            ++used;
          }
        }
        max_used = std::max<corner_t>(max_used, used);
      }
    }

    // Evaluation; its buffers are allocated once for all layers.
    std::vector<ecorner> terms(max_terms);
    std::vector<size_t> start(max_wires + 1);
    std::vector<Elt> row(nc);
    // in[l]: the input of layer l, l < nl - 1; W0 is the input of the last.
    std::vector<std::unique_ptr<PackedLayer>> in(nl);
    auto input = [&](size_t l) -> const PackedLayer& {
      return l + 1 == nl ? W0 : *in[l];
    };
    // Evaluates layers HI, HI - 1, ..., LO + 1 (HI's input must be in IN),
    // storing the inputs in[HI - 1], ..., in[LO]. With KEEP_ALL false, an
    // input is dropped once the next layer is evaluated, unless it is a
    // checkpoint (index % STRIDE == 0).
    auto evaluate = [&](size_t hi, size_t lo, bool keep_all) {
      for (size_t l = hi; l > lo; --l) {
        const corner_t nv = circ->l[l - 1].nw;
        auto out = std::make_unique<PackedLayer>(nc, nv, F);
        if (!eval_layer(circ->l[l].quad.get(), nv, input(l), out.get(), terms,
                        start, row, F, circ->l[l].keccak_post.get())) {
          return false;
        }
        if (!keep_all && l + 1 < nl && l % stride != 0) in[l].reset();
        in[l - 1] = std::move(out);
      }
      return true;
    };
    // The first evaluation, then the outputs (layer 0), which must be zero.
    if (!evaluate(nl - 1, 0, /*keep_all=*/false)) return false;
    if (circ->l[0].keccak_post != nullptr) {
      PackedLayer out0(nc, circ->nv, F);
      if (!eval_layer(circ->l[0].quad.get(), circ->nv, input(0), &out0, terms,
                      start, row, F, circ->l[0].keccak_post.get())) {
        return false;
      }
      for (corner_t g = 0; g < circ->nv; ++g) {
        for (corner_t c = 0; c < nc; ++c) {
          if (out0.at(nc * g + c) != F.zero()) return false;
        }
      }
    } else if (!eval_layer(circ->l[0].quad.get(), circ->nv, input(0), nullptr,
                           terms, start, row, F)) {
      return false;
    }

    // Sumcheck, with one buffer of the layer after the packed copy rounds
    // (1/16 of the copies in characteristic two when logc >= 4, 1/8 when
    // logc == 3, a quarter for two packed rounds, half for one), storing only
    // wires referenced by EQUAD, plus EQ pair sums and a scaled-wire scratch
    // buffer.
    const corner_t nc_work =
        (Field::kCharacteristicTwo && circ->logc >= 4)
            ? (nc + 15) / 16
            : ((Field::kCharacteristicTwo && circ->logc >= 3)
                   ? (nc + 7) / 8
                   : (circ->logc >= 2 ? (nc + 3) / 4 : (nc + 1) / 2));
    const size_t work_cap =
        circ->logc <= 1
            ? size_t(nc_work) * max_wires
            : std::max<size_t>(max_wires, size_t(nc_work) * max_used);
    Dense<Field> work(1, work_cap);
    std::vector<Elt> eqx((nc + 1) / 2), scaled(nc_work);
    auto run = [&](size_t ly, Eqs<Field>* EQ, HQuad<Field>* EQUAD,
                   const Elt& alpha) {
      if (ly + 1 < nl && in[ly] == nullptr) {
        // The segment above the next checkpoint (or the inputs). It was
        // evaluated before, so it cannot fail now.
        const size_t hi = std::min(nl - 1, (ly / stride + 1) * stride);
        check(evaluate(hi, ly, /*keep_all=*/true), "segment evaluation");
      }
      // The claim of the layer: zero on the outputs, which are zero (checked
      // above), then W[R,C] + alpha W[L,C] of the layer before. The
      // assertions add beta times zero.
      const Elt claim =
          ly == 0 ? F.zero() : F.addf(bnd.wc[0], F.mulf(alpha, bnd.wc[1]));
      layer_packed(pr, pad, ts, bnd, ly, nc, circ->logc, circ->l[ly].logw, EQ,
                   EQUAD, input(ly), &work, eqx, scaled, claim, F);
      in[ly].reset();
    };
    prove_layers(pr, pad, circ, run, aux, bnd, ts, F);
    return true;
  }

  // The body of prove(). RUN(ly, EQ, EQUAD, alpha) proves layer LY (layer()
  // or layer_packed()); it is called for ly = 0, 1, ..., nl-1.
  template <class Run, class Crypto>
  void prove_layers(Proof<Field>* pr, const Proof<Field>* pad,
                    const Circuit<Field>* circ, const Run& run,
                    ProofAux<Field>* aux, bindings& bnd,
                    TranscriptSumcheck<Field, Crypto>& ts, const Field& F) {
    size_t logc = circ->logc;
    corner_t nc = circ->nc;

    check(circ->logv <= Proof<Field>::kMaxBindings,
          "CIRCUIT->logv <= kMaxBindings");
    check(pr->l.size() >= circ->nl, "Proof size must match circuit layers");
    if (pad != nullptr) {
      check(pad->l.size() >= circ->nl, "Pad size must match circuit layers");
    }
    if (aux != nullptr) {
      check(aux->bound_quad.size() >= circ->nl,
            "Aux size must match circuit layers");
    }
    bnd.logv = circ->logv;

    // obtain the initial Q and G[0] bindings from the verifier
    ts.begin_circuit(bnd.q, bnd.g[0]);

    // Duplicate the g[0] binding.
    // In general, the prover step takes two claims G[0], G[1] on the output
    // wires and reduces them to one claim on G[0] + alpha * G[1] for random
    // alpha. However, in the first step, there is only one claim, so we
    // need to make up G[1]. The code sets G[1] = G[0] and it doesn't affect
    // soundness.
    for (size_t i = 0; i < bnd.logv; ++i) {
      bnd.g[1][i] = bnd.g[0][i];
    }

    for (size_t ly = 0; ly < circ->nl; ++ly) {
      auto clr = &circ->l.at(ly);
      Elt alpha, beta;
      ts.begin_layer(alpha, beta, ly);
      Eqs<Field> EQ(logc, nc, bnd.q, F);
      auto EQUAD =
          clr->bind_g(bnd.logv, bnd.g[0], bnd.g[1], alpha, beta, F);

      run(ly, &EQ, EQUAD.get(), alpha);

      if (aux != nullptr) {
        aux->bound_quad[ly] = EQUAD->scalar();
      }
    }
  }

  static void apply_keccak_post_dense(Dense<Field>* V, const KeccakPost& kp,
                                      const Field& F) {
    static constexpr auto rot = KeccakPost::rot_table();
    const corner_t n0 = V->n0_;
    std::vector<Elt> u(1600), b(1600), r(1600), C(5 * 64);
    for (corner_t c = 0; c < n0; ++c) {
      for (size_t k = 0; k < 1600; ++k) u[k] = V->v_[n0 * kp.wire[k] + c];
      for (size_t x = 0; x < 5; ++x) {
        for (size_t z = 0; z < 64; ++z) {
          Elt s = u[KeccakPost::idx(x, 0, z)];
          for (size_t y = 1; y < 5; ++y) F.add(s, u[KeccakPost::idx(x, y, z)]);
          C[64 * x + z] = s;
        }
      }
      for (size_t x = 0; x < 5; ++x) {
        const size_t xm1 = (x + 4) % 5, xp1 = (x + 1) % 5;
        for (size_t z = 0; z < 64; ++z) {
          const Elt d = F.addf(C[64 * xm1 + z], C[64 * xp1 + ((z + 63) & 63)]);
          for (size_t y = 0; y < 5; ++y) {
            b[KeccakPost::idx(x, y, z)] =
                F.addf(u[KeccakPost::idx(x, y, z)], d);
          }
        }
      }
      for (size_t x = 0; x < 5; ++x) {
        for (size_t y = 0; y < 5; ++y) {
          const size_t sh = rot[x][y];
          for (size_t z = 0; z < 64; ++z) {
            r[KeccakPost::idx(x, y, (z + sh) & 63)] =
                b[KeccakPost::idx(x, y, z)];
          }
        }
      }
      for (size_t x = 0; x < 5; ++x) {
        for (size_t y = 0; y < 5; ++y) {
          const size_t rx = (x + 3 * y) % 5;
          for (size_t z = 0; z < 64; ++z) {
            V->v_[n0 * kp.wire[KeccakPost::idx(x, y, z)] + c] =
                r[KeccakPost::idx(rx, x, z)];
          }
        }
      }
    }
  }

  static void apply_keccak_post_packed(PackedLayer* out, const KeccakPost& kp,
                                       const Field& F) {
    static constexpr auto rot = KeccakPost::rot_table();
    const size_t words = out->words();
    if constexpr (Field::kCharacteristicTwo) {
      bool all_bits = true;
      for (size_t k = 0; k < 1600; ++k) {
        if (out->bits(kp.wire[k]) == nullptr) {
          all_bits = false;
          break;
        }
      }
      if (all_bits) {
        // Word-parallel 64-copies-at-a-time theta + rho + pi.
        std::vector<uint64_t> C(5 * 64 * words), B(1600 * words),
            R(1600 * words);
        for (size_t x = 0; x < 5; ++x) {
          for (size_t z = 0; z < 64; ++z) {
            const uint64_t* u0 = out->bits(kp.wire[KeccakPost::idx(x, 0, z)]);
            const uint64_t* u1 = out->bits(kp.wire[KeccakPost::idx(x, 1, z)]);
            const uint64_t* u2 = out->bits(kp.wire[KeccakPost::idx(x, 2, z)]);
            const uint64_t* u3 = out->bits(kp.wire[KeccakPost::idx(x, 3, z)]);
            const uint64_t* u4 = out->bits(kp.wire[KeccakPost::idx(x, 4, z)]);
            uint64_t* dst = &C[(64 * x + z) * words];
            for (size_t w = 0; w < words; ++w) {
              dst[w] = u0[w] ^ u1[w] ^ u2[w] ^ u3[w] ^ u4[w];
            }
          }
        }
        std::vector<uint64_t> D(words);
        for (size_t x = 0; x < 5; ++x) {
          const size_t xm1 = (x + 4) % 5, xp1 = (x + 1) % 5;
          for (size_t z = 0; z < 64; ++z) {
            const uint64_t* c0 = &C[(64 * xm1 + z) * words];
            const uint64_t* c1 = &C[(64 * xp1 + ((z + 63) & 63)) * words];
            for (size_t w = 0; w < words; ++w) D[w] = c0[w] ^ c1[w];
            for (size_t y = 0; y < 5; ++y) {
              const size_t id = KeccakPost::idx(x, y, z);
              const uint64_t* u = out->bits(kp.wire[id]);
              uint64_t* dst = &B[id * words];
              for (size_t w = 0; w < words; ++w) dst[w] = u[w] ^ D[w];
            }
          }
        }
        for (size_t x = 0; x < 5; ++x) {
          for (size_t y = 0; y < 5; ++y) {
            const size_t sh = rot[x][y];
            for (size_t z = 0; z < 64; ++z) {
              const size_t src_id = KeccakPost::idx(x, y, z);
              const size_t dst_id = KeccakPost::idx(x, y, (z + sh) & 63);
              std::copy(&B[src_id * words], &B[(src_id + 1) * words],
                        &R[dst_id * words]);
            }
          }
        }
        for (size_t x = 0; x < 5; ++x) {
          for (size_t y = 0; y < 5; ++y) {
            const size_t rx = (x + 3 * y) % 5;
            for (size_t z = 0; z < 64; ++z) {
              out->set_bits(kp.wire[KeccakPost::idx(x, y, z)],
                            &R[KeccakPost::idx(rx, x, z) * words]);
            }
          }
        }
        return;
      }
    }
    // General fallback: unpack, apply dense, re-pack.
    Dense<Field> tmp(out->n0(), out->n1());
    out->unpack(tmp);
    apply_keccak_post_dense(&tmp, kp, F);
    *out = PackedLayer(tmp, F);
  }

  // Evaluate the quadratic form
  //
  //         V[g,c] = QUAD[g|r,l] W[r,c] W[l,c]
  //
  // Returns false in the case the quad is an assert0 check that fails.
  bool eval_quad(const Quad<Field>* quad, Dense<Field>* V,
                 const Dense<Field>* W, const Field& F,
                 const KeccakPost* kp = nullptr) {
    check(V->n0_ == W->n0_, "V->n0_ == W->n0_");
    corner_t n0 = V->n0_;

    V->clear(F);
    for (const auto& ec : *quad) {
      const corner_t g(ec.g);
      const corner_t r(ec.h[0]);
      const corner_t l(ec.h[1]);
      for (corner_t c = 0; c < n0; ++c) {
        if (ec.v == F.zero()) {
          // assert that the computed W[l]W[r] is zero.
          Elt y = W->v_[n0 * l + c];
          F.mul(y, W->v_[n0 * r + c]);
          if (y != F.zero()) {
            return false;
          }
        } else {
          Elt x = ec.v;
          F.mul(x, W->v_[n0 * l + c]);
          F.mul(x, W->v_[n0 * r + c]);
          F.add(V->v_[n0 * g + c], x);
        }
      }
    }
    if (kp != nullptr) apply_keccak_post_dense(V, *kp, F);
    return true;
  }

  // The terms of a quad, with their coefficient.
  using ecorner = typename EQuad<Field>::ecorner;

  // V = QUAD(W) for the packed input W, by output wire (not upstream): the
  // terms are sorted by output wire into TERMS (counting sort; START[g] is
  // the first term of wire g), each output wire is accumulated in ROW, then
  // packed into OUT, or, if OUT is null (the circuit outputs), must be zero.
  // The values are those of eval_quad. When W[l] or W[r] is a bit wire, the
  // product W[l,c] W[r,c] is the other factor (or one) where the bit is set
  // and zero where it is not; it is selected, not multiplied. A coefficient
  // of one is not multiplied. In characteristic two, an output wire whose
  // terms are all bit products with coefficient one (or assertions) is
  // computed by words. The work and the branches depend only on which wires
  // are bit wires (the circuit structure), not on the bit values.
  // Returns false if an assertion fails or an output is nonzero.
  bool eval_layer(const Quad<Field>* quad, corner_t nv, const PackedLayer& W,
                  PackedLayer* out, std::vector<ecorner>& terms,
                  std::vector<size_t>& start, std::vector<Elt>& row,
                  const Field& F, const KeccakPost* kp = nullptr) {
    const corner_t n0 = W.n0();
    check(row.size() >= n0, "row buffer too small");
    check(terms.size() >= quad->size() && start.size() > nv,
          "term buffers too small");
    std::fill(start.begin(), start.begin() + nv + 1, 0);
    for (const auto& ec : *quad) {
      const corner_t g(ec.g);
      check(g < nv, "g < nv");
      ++start[g + 1];
    }
    for (corner_t g = 0; g < nv; ++g) start[g + 1] += start[g];
    for (const auto& ec : *quad) terms[start[corner_t(ec.g)]++] = ec;
    for (corner_t g = nv; g > 0; --g) start[g] = start[g - 1];
    start[0] = 0;

    const Elt zero = F.zero();
    Elt* Vg = &row[0];
    std::vector<uint64_t> acc(W.words());
    std::vector<typename Coords::Scalar> srow(Coords::kOn ? n0 : 0);
    for (corner_t g = 0; g < nv; ++g) {
      if constexpr (Field::kCharacteristicTwo) {
        // In characteristic two, a sum of products of bit wires with
        // coefficients one is their XOR, a bit wire: computed 64 copies per
        // word. Same values as eval_term.
        bool bits = true;
        for (size_t t = start[g]; t < start[g + 1]; ++t) {
          const ecorner& ec = terms[t];
          bits &= W.bits(corner_t(ec.h[0])) != nullptr &&
                  W.bits(corner_t(ec.h[1])) != nullptr &&
                  (ec.v == zero || ec.v == F.one());
        }
        if (bits) {
          std::fill(acc.begin(), acc.end(), 0);
          uint64_t fail = 0;
          for (size_t t = start[g]; t < start[g + 1]; ++t) {
            const ecorner& ec = terms[t];
            const uint64_t* a = W.bits(corner_t(ec.h[1]));
            const uint64_t* b = W.bits(corner_t(ec.h[0]));
            if (ec.v == zero) {  // an assertion
              for (size_t k = 0; k < acc.size(); ++k) fail |= a[k] & b[k];
            } else {
              for (size_t k = 0; k < acc.size(); ++k) acc[k] ^= a[k] & b[k];
            }
          }
          if (out == nullptr) {
            for (uint64_t x : acc) fail |= x;
          } else {
            out->set_bits(g, acc.data());
          }
          if (fail != 0) return false;
          continue;
        }
      }
      if constexpr (Coords::kOn) {
        // Terms with base-field coefficients on bit or base-coordinate
        // wires (ML-DSA over Fq^12 and GF(2^16) Frobenius layers over
        // GF2_128Ext): the output is computed in the base field.
        const auto zb = F.base_field().zero();
        bool base = true;
        for (size_t t = start[g]; t < start[g + 1]; ++t) {
          const ecorner& ec = terms[t];
          bool v_in_base = true;
          for (size_t k = 1; k < std::size(ec.v.e); ++k) {
            v_in_base &= ec.v.e[k] == zb;
          }
          base &= v_in_base && W.in_base(corner_t(ec.h[0])) &&
                  W.in_base(corner_t(ec.h[1]));
        }
        if (base) {
          if (!eval_base(terms, start[g], start[g + 1], W, srow, F)) {
            return false;
          }
          if (out != nullptr) {
            out->set_base(g, srow.data());
          } else {
            for (corner_t c = 0; c < n0; ++c) {
              if (srow[c] != zb) return false;
            }
          }
          continue;
        }
      }
      std::fill(Vg, Vg + n0, zero);
      for (size_t t = start[g]; t < start[g + 1]; ++t) {
        if (!eval_term(terms[t], Vg, W, F)) return false;
      }
      if (out != nullptr) {
        out->set_wire(g, Vg);
      } else {
        for (corner_t c = 0; c < n0; ++c) {
          if (Vg[c] != zero) return false;
        }
      }
    }
    if (kp != nullptr) {
      check(out != nullptr, "keccak_post requires output layer");
      apply_keccak_post_packed(out, *kp, F);
    }
    return true;
  }

  // The terms [T0, T1) of one output wire into S[0, n0), in the base field
  // (not upstream): every coefficient lies in the base field and every hand
  // is a bit or base-coordinate wire. False if an assertion fails.
  static bool eval_base(const std::vector<ecorner>& terms, size_t t0,
                        size_t t1, const PackedLayer& W,
                        std::vector<typename Coords::Scalar>& S,
                        const Field& F) {
    using Scalar = typename Coords::Scalar;
    const auto& B = F.base_field();
    const corner_t n0 = W.n0();
    const Scalar zero = B.zero(), one = B.one();
    const Scalar value[2] = {zero, one};
    std::fill(S.begin(), S.begin() + n0, zero);
    for (size_t t = t0; t < t1; ++t) {
      const ecorner& ec = terms[t];
      const Scalar v = ec.v.e[0];
      const bool assert0 = v == zero;
      const bool unit = v == one;
      const corner_t h1(ec.h[1]), h0(ec.h[0]);
      const uint64_t* ba = W.bits(h1);
      const uint64_t* bb = W.bits(h0);
      const Scalar* sa = W.base(h1);
      const Scalar* sb = W.base(h0);
      // Fast paths avoiding redundant multiplications by 1 (wire 0 and unit v).
      if (!assert0 && h0 == 0 && bb != nullptr && is_all_ones_bits(W, 0, n0)) {
        if (sa != nullptr) {
          if (unit) {
            for (corner_t c = 0; c < n0; ++c) B.add(S[c], sa[c]);
          } else {
            for (corner_t c = 0; c < n0; ++c) B.add(S[c], B.mulf(v, sa[c]));
          }
          continue;
        }
        if (ba != nullptr) {
          const Scalar pick[2] = {zero, v};
          for (corner_t c = 0; c < n0; ++c) {
            B.add(S[c], pick[(ba[c / 64] >> (c % 64)) & 1]);
          }
          continue;
        }
      }
      if (!assert0 && unit && sa != nullptr && sb != nullptr) {
        for (corner_t c = 0; c < n0; ++c) B.add(S[c], B.mulf(sa[c], sb[c]));
        continue;
      }
      bool nonzero = false;
      for (corner_t c = 0; c < n0; ++c) {
        const Scalar a =
            ba != nullptr ? value[(ba[c / 64] >> (c % 64)) & 1] : sa[c];
        const Scalar b =
            bb != nullptr ? value[(bb[c / 64] >> (c % 64)) & 1] : sb[c];
        const Scalar x = B.mulf(a, b);
        if (assert0) {
          nonzero |= x != zero;
        } else {
          B.add(S[c], unit ? x : B.mulf(v, x));
        }
      }
      if (nonzero) return false;
    }
    return true;
  }

  // Vg[c] += EC.v W[l,c] W[r,c] for all copies c, or, if EC.v is zero (an
  // assertion), false if some W[l,c] W[r,c] is nonzero. See eval_layer.
  bool eval_term(const ecorner& ec, Elt* Vg, const PackedLayer& W,
                 const Field& F) {
    const corner_t n0 = W.n0();
    const size_t words = W.words();
    const Elt zero = F.zero(), one = F.one();
    auto bit = [](const uint64_t* m, corner_t c) {
      return (m[c / 64] >> (c % 64)) & 1;
    };
    const corner_t r(ec.h[0]);
    const corner_t l(ec.h[1]);
    const bool assert0 = ec.v == zero, unit = ec.v == one;
    const uint64_t* a = W.bits(l);
    const uint64_t* b = W.bits(r);
    if (a != nullptr && b != nullptr) {
      // The product is the bit a & b.
      if (assert0) {
        uint64_t any = 0;
        for (size_t k = 0; k < words; ++k) any |= a[k] & b[k];
        return any == 0;
      }
      const Elt add[2] = {zero, ec.v};
      for (corner_t c = 0; c < n0; ++c) {
        F.add(Vg[c], add[bit(a, c) & bit(b, c)]);
      }
    } else if (a != nullptr || b != nullptr) {
      // The product is X where the bit is set, zero elsewhere.
      const uint64_t* m = a != nullptr ? a : b;
      const auto X = a != nullptr ? W.full(r) : W.full(l);
      bool nonzero = false;
      for (corner_t c = 0; c < n0; ++c) {
        const Elt pick[2] = {zero, X[c]};
        const Elt& x = pick[bit(m, c)];
        if (assert0) {
          nonzero |= x != zero;
        } else {
          F.add(Vg[c], unit ? x : F.mulf(ec.v, x));
        }
      }
      if (nonzero) return false;
    } else {
      const auto A = W.full(l);
      const auto B = W.full(r);
      bool nonzero = false;
      for (corner_t c = 0; c < n0; ++c) {
        const Elt x = F.mulf(A[c], B[c]);
        if (assert0) {
          nonzero |= x != zero;
        } else {
          F.add(Vg[c], unit ? x : F.mulf(ec.v, x));
        }
      }
      if (nonzero) return false;
    }
    return true;
  }

 private:
  using index_t = typename EQuad<Field>::index_t;
  using CPoly = typename LayerProof<Field>::CPoly;
  using WPoly = typename LayerProof<Field>::WPoly;
  using FCPoly = typename LayerProof<Field>::FCPoly;
  using FWPoly = typename LayerProof<Field>::FWPoly;
  using T2 = Poly<2, Field>;

  /*
  Engage in single-layer sumcheck on

          EQ[|c] QUAD[|r,l] W[r,c] W[l,c]

  Bind c to C, r to R, and l to L (in that order).  Store claims
  W[R,C] and W[L,C] in the proof, and set BND to the new bindings for
  the next layer.

  logw: number of sumcheck rounds in r, l
  logc: number of sumcheck rounds in c
  */
  template <class Crypto>
  void layer(Proof<Field>* pr, const Proof<Field>* pad,
             TranscriptSumcheck<Field, Crypto>& ts, bindings& bnd, size_t layer,
             size_t logc, size_t logw, Eqs<Field>* EQ, HQuad<Field>* EQUAD,
             Dense<Field>* W, const Field& F) {
    check(EQ->n() == W->n0_, "EQ->n() == W->n0_");

    check(logw <= Proof<Field>::kMaxBindings, "logw <= kMaxBindings");
    check(logc <= Proof<Field>::kMaxBindings, "logc <= kMaxBindings");

    // Bind the C variables to Q.
    // Note that binding C variables takes O(number_of_copies * circuit_size)
    // while binding R, L takes O(circuit_size * log(circuit_size)). In most
    // cases number_of_copies > log(circuit_size), so we don't have to
    // optimize binding R, L.
    for (size_t round = 0; round < logc; ++round) {
      CPoly sum{};

      // sum over r,l: QUAD[|r,l] EQ[|c] W[r,c] W[l,c]
      for (index_t i = 0; i < EQUAD->n_; i++) {
        const corner_t r(EQUAD->hc_[i].h[0]);
        const corner_t l(EQUAD->hc_[i].h[1]);

        // sum over c: EQ[|c] W[r,c] W[l,c]
        CPoly sumc{};

        // n0_ is the copy dimension, n1_ is the wire dimension.
        for (corner_t c = 0; c < W->n0_; c += 2) {
          const CPoly poly = cpoly_at_dense(EQ, c, 0, F)
                                 .mul(cpoly_at_dense(W, c, r, F), F)
                                 .mul(cpoly_at_dense(W, c, l, F), F);
          sumc.add(poly, F);
        }

        sumc.mul_scalar(EQUAD->vc_[i].v, F);
        sum.add(sumc, F);
      }

      Elt rnd = round_c(pr, pad, ts, layer, round, sum, F);
      bnd.q[round] = rnd;

      // bind the c variable in both EQ and W
      EQ->bind(rnd, F);
      W->bind(rnd, F);
    }

    hand_rounds(pr, pad, ts, bnd, layer, logw, EQ, EQUAD, W, F);
  }

  // The rounds of layer() after the copy rounds: bind r to R and l to L,
  // store the claims W[R,C] and W[L,C] in the proof and, without the pad,
  // in BND.wc (not upstream), and set BND to the new bindings. LAZY (the
  // packed prover) sums the round polynomials before their reduction.
  template <class Crypto>
  void hand_rounds(Proof<Field>* pr, const Proof<Field>* pad,
                   TranscriptSumcheck<Field, Crypto>& ts, bindings& bnd,
                   size_t layer, size_t logw, Eqs<Field>* EQ,
                   HQuad<Field>* EQUAD, Dense<Field>* W, const Field& F,
                   bool lazy = false, const PackedLayer* packed_w = nullptr) {
    bnd.logv = logw;
    Elt eq0 = EQ->scalar();

    const bool use_base0 = packed_w != nullptr && logw > 0 &&
                           Coords::kOn && !Field::kCharacteristicTwo;
    using Sub = typename Coords::Scalar;
    corner_t n0 = 0;
    std::vector<uint8_t> wkind;
    std::vector<Sub> wbase;
    if (use_base0) {
      if constexpr (Coords::kOn && !Field::kCharacteristicTwo) {
        n0 = packed_w->n1();
        W->n0_ = n0;
        W->n1_ = 1;
        wkind.resize(n0);
        wbase.resize(n0);
        const auto& bf = F.base_field();
        const Sub bz = bf.zero(), bo = bf.one();
        for (corner_t i = 0; i < n0; ++i) {
          if (const uint64_t* b = packed_w->bits(i)) {
            const uint8_t bit = static_cast<uint8_t>(b[0] & 1u);
            wkind[i] = bit;
            wbase[i] = bit ? bo : bz;
          } else if (const Sub* s = packed_w->base(i)) {
            wbase[i] = s[0];
            wkind[i] = s[0] == bz ? 0 : (s[0] == bo ? 1 : 2);
          } else {
            wkind[i] = 3;
            wbase[i] = bz;
            W->v_[i] = packed_w->full(i)[0];
          }
        }
      }
    } else {
      W->reshape(W->n1_);
      check(W->n1_ == 1, "W->n1_ == 1");
      n0 = W->n0_;
    }

    // To save memory, we avoid cloning W. Instead, we use a single temporary
    // buffer Wtmp of size N/2 and start with both hand-pointers WH[0,1]
    // pointing to W. In the first round of the loop, hand 0 is bound
    // out-of-place from W into Wtmp, and we then update WH[0] to point to Wtmp.
    // Hand 1 is then bound in-place in W. This strategy uses 1.5N space instead
    // of 2N.
    auto Wtmp = std::make_unique<Dense<Field>>((n0 + 1) / 2, 1);
    Dense<Field>* WH[2] = {W, W};

    // QW has at most W->n0_ elements; one allocation for all rounds (not
    // upstream).
    Dense<Field> QW(n0, 1);

    for (size_t round = 0; round < logw; ++round) {
      for (size_t hand = 0; hand < 2; hand++) {
        // In SUM_{l,r} Q[l,r] W[l] W[r], first precompute QW[l] =
        // SUM_{r} Q[l,r] W[r] as a dense array, and then compute
        // SUM_{l} QW[l] W[l].
        QW.n0_ = WH[hand]->n0_;
        QW.clear(F);
        size_t ohand = 1 - hand;

        // QW[l] = SUM_{r} Q[l,r] W[r]
        if (use_base0 && round == 0 && hand == 0) {
          if constexpr (Coords::kOn && !Field::kCharacteristicTwo) {
            for (index_t i = 0; i < EQUAD->n_; ++i) {
              const corner_t p1(EQUAD->hc_[i].h[ohand]);
              const uint8_t k = wkind[p1];
              if (k == 0) continue;
              const corner_t p0(EQUAD->hc_[i].h[hand]);
              if (k == 1) {
                F.add(QW.v_[p0], EQUAD->vc_[i].v);
              } else if (k == 2) {
                F.add(QW.v_[p0], F.mulf(EQUAD->vc_[i].v, wbase[p1]));
              } else {
                F.add(QW.v_[p0], F.mulf(EQUAD->vc_[i].v, W->v_[p1]));
              }
            }
          }
        } else {
          for (index_t i = 0; i < EQUAD->n_; ++i) {
            const corner_t p0(EQUAD->hc_[i].h[hand]);
            const corner_t p1(EQUAD->hc_[i].h[ohand]);
            F.add(QW.v_[p0], F.mulf(EQUAD->vc_[i].v, WH[ohand]->v_[p1]));
          }
        }

        // SUM_{l} QW[l] W[l].
        WPoly sum{};
        if (use_base0 && round == 0) {
          if constexpr (Coords::kOn && !Field::kCharacteristicTwo) {
            const auto& bf = F.base_field();
            const Sub bz = bf.zero();
            auto s0 = Mac::zero(F), s2 = Mac::zero(F);
            for (corner_t l = 0; l < QW.n0_; l += 2) {
              const FWPoly b = FWPoly::extend(QW.t2_at_corners(l, 0, F), F);
              const uint8_t k0 = wkind[l];
              const uint8_t k1 = (l + 1 < n0) ? wkind[l + 1] : 0;
              if (k0 < 3 && k1 < 3) {
                const Sub a0 = wbase[l];
                const Sub a1 = (l + 1 < n0) ? wbase[l + 1] : bz;
                const Sub a2 = bf.subf(bf.addf(a1, a1), a0);
                if (a0 != bz) Mac::mac(s0, b[0], a0, F);
                if (a2 != bz) Mac::mac(s2, b[2], a2, F);
              } else {
                const Elt w0 = k0 < 3 ? F.of_scalar(wbase[l]) : W->v_[l];
                const Elt w1 =
                    (l + 1 >= n0)
                        ? F.zero()
                        : (k1 < 3 ? F.of_scalar(wbase[l + 1]) : W->v_[l + 1]);
                const Elt a2 = F.subf(F.addf(w1, w1), w0);
                Mac::mac(s0, w0, b[0], F);
                Mac::mac(s2, a2, b[2], F);
              }
            }
            sum.t_[0] = Mac::reduce(s0, F);
            sum.t_[2] = Mac::reduce(s2, F);
          }
        } else if (lazy) {
          // At the points 0 and 2 (p(1) is implied), summed before the
          // reduction (not upstream; MacOf): the same polynomial.
          auto s0 = Mac::zero(F), s2 = Mac::zero(F);
          for (corner_t l = 0; l < QW.n0_; l += 2) {
            const FWPoly a =
                FWPoly::extend(WH[hand]->t2_at_corners(l, 0, F), F);
            const FWPoly b = FWPoly::extend(QW.t2_at_corners(l, 0, F), F);
            Mac::mac(s0, a[0], b[0], F);
            Mac::mac(s2, a[2], b[2], F);
          }
          sum.t_[0] = Mac::reduce(s0, F);
          sum.t_[2] = Mac::reduce(s2, F);
        } else {
          for (corner_t l = 0; l < QW.n0_; l += 2) {
            WPoly poly = wpoly_at_dense(WH[hand], l, 0, F)
                             .mul(wpoly_at_dense(&QW, l, 0, F), F);
            sum.add(poly, F);
          }
        }

        sum.mul_scalar(eq0, F);
        Elt rnd = round_h(pr, pad, ts, layer, hand, round, sum, F);
        bnd.g[hand][round] = rnd;

        // bind the r variable in W[hand] and QUAD
        if (use_base0 && round == 0) {
          if constexpr (Coords::kOn && !Field::kCharacteristicTwo) {
            Dense<Field>* dst = (hand == 0) ? Wtmp.get() : W;
            const auto& bf = F.base_field();
            const Sub bz = bf.zero(), bo = bf.one();
            const corner_t half = (n0 + 1) / 2;
            for (corner_t j = 0; j < half; ++j) {
              const corner_t l = 2 * j;
              const corner_t r = l + 1;
              const uint8_t k0 = wkind[l];
              const uint8_t k1 = (r < n0) ? wkind[r] : 0;
              if (k0 < 3 && k1 < 3) {
                const Sub a0 = wbase[l];
                const Sub a1 = (r < n0) ? wbase[r] : bz;
                const Sub d = bf.subf(a1, a0);
                if (d == bz) {
                  dst->v_[j] = F.of_scalar(a0);
                } else if (d == bo) {
                  dst->v_[j] = rnd;
                  bf.add(dst->v_[j].e[0], a0);
                } else {
                  dst->v_[j] = F.mulf(rnd, d);
                  bf.add(dst->v_[j].e[0], a0);
                }
              } else {
                const Elt w0 = k0 < 3 ? F.of_scalar(wbase[l]) : W->v_[l];
                const Elt w1 =
                    (r >= n0)
                        ? F.zero()
                        : (k1 < 3 ? F.of_scalar(wbase[r]) : W->v_[r]);
                dst->v_[j] = F.addf(w0, F.mulf(rnd, F.subf(w1, w0)));
              }
            }
            dst->n0_ = half;
            if (hand == 0) WH[0] = dst;
          }
        } else if (round == 0 && hand == 0) {
          WH[0] = Wtmp.get();
          WH[0]->bind(rnd, *W, F);
        } else {
          WH[hand]->bind(rnd, F);
        }
        EQUAD->bind_h(rnd, hand, F);
      }
    }

    EQUAD->scalar();  // for the side effect of assertions
    Elt WC[2] = {WH[0]->scalar(), WH[1]->scalar()};
    bnd.wc[0] = WC[0];
    bnd.wc[1] = WC[1];
    end_layer(pr, pad, ts, layer, WC, F);
  }

  // A copy round with the EQ factored out (not upstream; Gruen, "Some
  // Improvements for the PIOP for ZeroCheck", ePrint 2024/108). At round k,
  // entry j of EQ covers the copies [j 2^k, (j + 1) 2^k); if they are all
  // below nc, the entry is a product over the bits of j, so a pair of
  // entries 2p, 2p + 1 that both cover full blocks ("pure") is
  // ((1 - q) E[p], q E[p]) with E[p] their sum and q = Q[k]. All pairs but
  // the last are pure. The pure pairs add up to eq(q, X) H(X) with
  //
  //   H(X) = sum_terms v sum_pure E[p] W[r](X) W[l](X)
  //
  // of degree 2. The round needs H(T), for the endpoint T of the round, and
  // the coefficient H2 of X^2; the other endpoint follows from the claim
  // s(0) + s(1) of the round. A last pair that is not pure adds
  // EQ_L(X) P(X), with P(X) = sum_terms v W[r](X) W[l](X) on that pair. The
  // polynomial is that of layer(). T alternates between rounds (so both
  // ways are used), unless its coefficient (1 - q or q) is zero.
  struct Round {
    corner_t n0, npairs, nfull;  // copies, pairs, pure pairs
    size_t t;
    Elt q, el0, el1;  // EQ of the last pair, if not pure, or zero
  };
  struct Sums {
    Elt ht, h2;      // H(T) and H2
    Elt p0, p1, p2;  // P(0), P(1) and the coefficient of X^2 of P
  };

  // The round ROUND on EQ, with Q = Q[ROUND], for NC copies; EQX[p] = E[p].
  static Round begin_round(const Dense<Field>& EQ, size_t round, corner_t nc,
                           const Elt& q, std::vector<Elt>& eqx,
                           const Field& F) {
    Round rd;
    rd.n0 = EQ.n0_;
    rd.npairs = (rd.n0 + 1) / 2;
    // The last pair is pure if it covers 2 npairs 2^k copies, all below nc.
    rd.nfull = (2 * rd.npairs) << round == nc ? rd.npairs : rd.npairs - 1;
    check(eqx.size() >= rd.nfull, "eqx too small");
    rd.q = q;
    rd.t = round % 2;
    const Elt c[2] = {F.subf(F.one(), q), q};
    if (c[1 - rd.t] == F.zero()) rd.t = 1 - rd.t;
    for (corner_t p = 0; p < rd.nfull; ++p) {
      eqx[p] = F.addf(EQ.v_[2 * p], EQ.v_[2 * p + 1]);
    }
    rd.el0 = EQ.at_corners(2 * rd.nfull, 0, F);
    rd.el1 = EQ.at_corners(2 * rd.nfull + 1, 0, F);
    return rd;
  }

  // P(0), P(1), P2 of the last pair, if not pure, for wires with the values
  // (A0, A1) and (B0, B1) there (zero past the last copy).
  static void last_pair(const Round& rd, const Elt& a0, const Elt& a1,
                        const Elt& b0, const Elt& b1, const Elt& v, Sums& s,
                        const Field& F) {
    if (rd.nfull == rd.npairs) return;
    const Elt p0 = F.mulf(v, F.mulf(a0, b0));
    F.add(s.p0, p0);
    if (2 * rd.nfull + 1 < rd.n0) {
      F.add(s.p1, F.mulf(v, F.mulf(a1, b1)));
      F.add(s.p2, F.mulf(v, F.mulf(F.subf(a1, a0), F.subf(b1, b0))));
    } else {
      F.add(s.p2, p0);  // A1 = B1 = 0
    }
  }

  // Ends the round: the polynomial s from the sums and CLAIM, sent as in
  // round_c(); CLAIM becomes s(R) for the challenge R, which is returned.
  template <class Crypto>
  Elt end_round(Proof<Field>* pr, const Proof<Field>* pad,
                TranscriptSumcheck<Field, Crypto>& ts, size_t ly, size_t round,
                const Round& rd, const Sums& s, Elt& claim, const Field& F) {
    const Elt c[2] = {F.subf(F.one(), rd.q), rd.q};
    const Elt l0 = F.mulf(rd.el0, s.p0), l1 = F.mulf(rd.el1, s.p1);
    // c[0] H(0) + c[1] H(1) = claim - L(0) - L(1).
    Elt h[2];
    h[rd.t] = s.ht;
    h[1 - rd.t] =
        F.mulf(F.subf(F.subf(claim, F.addf(l0, l1)), F.mulf(c[rd.t], s.ht)),
               F.invertf(c[1 - rd.t]));
    const Elt h1 = F.subf(F.subf(h[1], h[0]), s.h2);  // coefficient of X
    const Elt p1 = F.subf(F.subf(s.p1, s.p0), s.p2);
    FCPoly full;
    for (size_t k = 0; k < 4; ++k) {
      const Elt x = F.poly_evaluation_point(k);
      const Elt hx = F.addf(h[0], F.mulf(x, F.addf(h1, F.mulf(x, s.h2))));
      const Elt px = F.addf(s.p0, F.mulf(x, F.addf(p1, F.mulf(x, s.p2))));
      const Elt eq = F.addf(c[0], F.mulf(x, F.subf(c[1], c[0])));
      const Elt el = F.addf(rd.el0, F.mulf(x, F.subf(rd.el1, rd.el0)));
      full[k] = F.addf(F.mulf(eq, hx), F.mulf(el, px));
    }
    CPoly sent(full);
    sent[1] = F.zero();  // as layer(): p(1) is implied
    const Elt rnd = round_c(pr, pad, ts, ly, round, sent, F);
    claim = full.eval_lagrange(rnd, F);
    return rnd;
  }

  static constexpr corner_t kUnusedWire = ~corner_t(0);

  struct GroupedTerm {
    corner_t l_slot;
    index_t eq_i;
  };

  // A 5-wire cyclic quadratic row (e.g. Keccak chi): 5 bit wires w[0..4] with
  // linear coefficients lv[x] on (0, w[x]) and quadratic coefficients qv[x] on
  // (w[x], w[(x+1)%5]). Automatically detected from EQUAD in characteristic 2.
  struct ChiRow {
    corner_t w[5];
    corner_t slot[5];
    Elt lv[5];
    Elt qv[5];
  };

  static void detect_chi_rows(const HQuad<Field>* EQUAD, const PackedLayer& W,
                              std::vector<ChiRow>& chi_rows,
                              std::vector<index_t>& rem_terms,
                              const Field& F) {
    chi_rows.clear();
    rem_terms.clear();
    if constexpr (!Field::kCharacteristicTwo) {
      rem_terms.resize(EQUAD->n_);
      for (index_t i = 0; i < EQUAD->n_; ++i) rem_terms[i] = i;
      return;
    }
    const corner_t nw = W.n1();
    if (nw < 6 || !is_all_ones_bits(W, 0, W.n0())) {
      rem_terms.resize(EQUAD->n_);
      for (index_t i = 0; i < EQUAD->n_; ++i) rem_terms[i] = i;
      return;
    }
    struct Edge {
      corner_t to;
      index_t eq_i;
    };
    std::vector<uint8_t> deg(nw, 0);
    std::vector<Edge> adj(2 * nw);
    constexpr index_t kNoTerm = ~index_t(0);
    std::vector<index_t> lin_term(nw, kNoTerm);
    for (index_t i = 0; i < EQUAD->n_; ++i) {
      const corner_t r(EQUAD->hc_[i].h[0]);
      const corner_t l(EQUAD->hc_[i].h[1]);
      if (r == 0) {
        if (l > 0 && l < nw) lin_term[l] = i;
        continue;
      }
      if (r == l) {
        deg[r] = 99;
        continue;
      }
      if (deg[r] < 2) adj[2 * r + deg[r]] = Edge{l, i};
      if (deg[r] < 99) ++deg[r];
      if (deg[l] < 2) adj[2 * l + deg[l]] = Edge{r, i};
      if (deg[l] < 99) ++deg[l];
    }
    std::vector<uint8_t> visited(nw, 0);
    std::vector<uint8_t> consumed(EQUAD->n_, 0);
    for (corner_t start = 1; start < nw; ++start) {
      if (visited[start] || deg[start] != 2 || W.bits(start) == nullptr) {
        continue;
      }
      corner_t cyc[5];
      index_t edges[5];
      cyc[0] = start;
      corner_t prev = start;
      corner_t cur = adj[2 * start].to;
      edges[0] = adj[2 * start].eq_i;
      bool ok = true;
      for (size_t step = 1; step < 5; ++step) {
        if (cur == start || visited[cur] || deg[cur] != 2 ||
            W.bits(cur) == nullptr) {
          ok = false;
          break;
        }
        cyc[step] = cur;
        const Edge& e0 = adj[2 * cur];
        const Edge& e1 = adj[2 * cur + 1];
        const Edge& nxt = (e0.to == prev) ? e1 : e0;
        edges[step] = nxt.eq_i;
        prev = cur;
        cur = nxt.to;
      }
      if (!ok || cur != start) continue;
      ChiRow row;
      for (size_t x = 0; x < 5; ++x) {
        visited[cyc[x]] = 1;
        row.w[x] = cyc[x];
        row.slot[x] = kUnusedWire;
        row.qv[x] = EQUAD->vc_[edges[x]].v;
        consumed[edges[x]] = 1;
        if (lin_term[cyc[x]] != kNoTerm) {
          row.lv[x] = EQUAD->vc_[lin_term[cyc[x]]].v;
          consumed[lin_term[cyc[x]]] = 1;
        } else {
          row.lv[x] = F.zero();
        }
      }
      chi_rows.push_back(row);
    }
    rem_terms.reserve(EQUAD->n_);
    for (index_t i = 0; i < EQUAD->n_; ++i) {
      if (!consumed[i]) rem_terms.push_back(i);
    }
  }

  // Folds a 32-entry bucket array indexed by 5-bit state s into the 5 quadratic
  // edge sums pq[x] = sum_{bits x,(x+1)%5 set} cls[s] (zero field muls).
  static void fold_chi32_quad(const Elt cls[32], Elt pq[5], const Field& F) {
    // 8 states have both bits x and (x+1)%5 set; sum pairwise with XORs.
    auto sum8 = [&](size_t a, size_t b, size_t c, size_t d, size_t e, size_t f,
                    size_t g, size_t h) {
      return F.addf(F.addf(F.addf(cls[a], cls[b]), F.addf(cls[c], cls[d])),
                    F.addf(F.addf(cls[e], cls[f]), F.addf(cls[g], cls[h])));
    };
    // Edge 0: bits 0,1 (mask 0x03) -> 3,7,11,15,19,23,27,31
    pq[0] = sum8(3, 7, 11, 15, 19, 23, 27, 31);
    // Edge 1: bits 1,2 (mask 0x06) -> 6,7,14,15,22,23,30,31
    pq[1] = sum8(6, 7, 14, 15, 22, 23, 30, 31);
    // Edge 2: bits 2,3 (mask 0x0c) -> 12,13,14,15,28,29,30,31
    pq[2] = sum8(12, 13, 14, 15, 28, 29, 30, 31);
    // Edge 3: bits 3,4 (mask 0x18) -> 24,25,26,27,28,29,30,31
    pq[3] = sum8(24, 25, 26, 27, 28, 29, 30, 31);
    // Edge 4: bits 4,0 (mask 0x11) -> 17,19,21,23,25,27,29,31
    pq[4] = sum8(17, 19, 21, 23, 25, 27, 29, 31);
  }

  // Folds a 32-entry bucket array into both the 5 linear bit sums pl[x] and
  // the 5 quadratic edge sums pq[x] (zero field muls).
  static void fold_chi32_lin_quad(const Elt cls[32], Elt pl[5], Elt pq[5],
                                  const Field& F) {
    fold_chi32_quad(cls, pq, F);
    // Sum over each single bit x (16 states per bit, grouped by pairs).
    Elt lo[16], hi[16];
    for (size_t k = 0; k < 16; ++k) {
      lo[k] = F.addf(cls[k], cls[k + 16]);
      hi[k] = cls[k + 16];
    }
    Elt s4 = F.zero();
    for (size_t k = 0; k < 16; ++k) F.add(s4, hi[k]);
    pl[4] = s4;
    Elt b0 = F.zero(), b1 = F.zero(), b2 = F.zero(), b3 = F.zero();
    for (size_t k = 1; k < 16; ++k) {
      if (k & 1) F.add(b0, lo[k]);
      if (k & 2) F.add(b1, lo[k]);
      if (k & 4) F.add(b2, lo[k]);
      if (k & 8) F.add(b3, lo[k]);
    }
    pl[0] = b0;
    pl[1] = b1;
    pl[2] = b2;
    pl[3] = b3;
  }

  // Evaluates all 5-bit ChiRows on pure pairs for packed copy round d
  // (K = 1 << d, d in {0, 1, 2, 3}) in characteristic 2 using the exact
  // polarization identity:
  //   F(sum L_i a_i) = sum_i L_i F(a_i) + sum_{i<j} L_i L_j Q(a_i ^ a_j)
  //   Q(sum L_i d_i) = sum_i L_i Q(d_i) + sum_{i<j} L_i L_j Q(d_i ^ d_j).
  // Accumulates the 5 linear and 5 quadratic channels across all (i, j) before
  // multiplying by lv[0..4] and qv[0..4] once per row (6x fewer muls).
  template <size_t K>
  static void chi_rows_packed(const std::vector<ChiRow>& chi_rows,
                              const PackedLayer& W, const Round& rd,
                              const std::vector<Elt>& eqx, const Elt L[K],
                              Sums& s, const Field& F) {
    if (chi_rows.empty() || rd.nfull == 0) return;
    const corner_t nfull = rd.nfull;
    const Elt zero = F.zero();
    std::vector<uint8_t> sa(K * nfull), sd(K * nfull);
    Elt cls_f[32], cls_q[32];

    for (const ChiRow& row : chi_rows) {
      const uint64_t* b0 = W.bits(row.w[0]);
      const uint64_t* b1 = W.bits(row.w[1]);
      const uint64_t* b2 = W.bits(row.w[2]);
      const uint64_t* b3 = W.bits(row.w[3]);
      const uint64_t* b4 = W.bits(row.w[4]);
      constexpr size_t kStep = 2 * K;
      constexpr size_t kPerWord = 64 / kStep;
      for (corner_t p0 = 0; p0 < nfull; p0 += kPerWord) {
        const size_t wi = p0 / kPerWord;
        uint64_t w0 = b0[wi], w1 = b1[wi], w2 = b2[wi], w3 = b3[wi],
                 w4 = b4[wi];
        const corner_t np = std::min<corner_t>(kPerWord, nfull - p0);
        for (corner_t q = 0; q < np; ++q) {
          uint8_t st[kStep];
          for (size_t c = 0; c < kStep; ++c) {
            st[c] = static_cast<uint8_t>((w0 & 1) | ((w1 & 1) << 1) |
                                         ((w2 & 1) << 2) | ((w3 & 1) << 3) |
                                         ((w4 & 1) << 4));
            w0 >>= 1;
            w1 >>= 1;
            w2 >>= 1;
            w3 >>= 1;
            w4 >>= 1;
          }
          const corner_t p = p0 + q;
          const size_t off = rd.t == 0 ? 0 : K;
          for (size_t i = 0; i < K; ++i) {
            sa[i * nfull + p] = st[off + i];
            sd[i * nfull + p] = static_cast<uint8_t>(st[i] ^ st[K + i]);
          }
        }
      }
      const auto mz = Mac::zero(F);
      typename Mac::Acc lin_acc[5] = {mz, mz, mz, mz, mz};
      typename Mac::Acc qt_acc[5] = {mz, mz, mz, mz, mz};
      typename Mac::Acc q2_acc[5] = {mz, mz, mz, mz, mz};
      Elt pl[5], pq[5], pq2[5];

      for (size_t i = 0; i < K; ++i) {
        for (size_t k = 0; k < 32; ++k) {
          cls_f[k] = zero;
          cls_q[k] = zero;
        }
        const uint8_t* sai = &sa[i * nfull];
        const uint8_t* sdi = &sd[i * nfull];
        for (corner_t p = 0; p < nfull; ++p) {
          F.add(cls_f[sai[p]], eqx[p]);
          F.add(cls_q[sdi[p]], eqx[p]);
        }
        fold_chi32_lin_quad(cls_f, pl, pq, F);
        fold_chi32_quad(cls_q, pq2, F);
        if constexpr (K == 1) {
          for (size_t x = 0; x < 5; ++x) {
            if (row.lv[x] != zero) F.add(s.ht, F.mulf(row.lv[x], pl[x]));
            F.add(s.ht, F.mulf(row.qv[x], pq[x]));
            F.add(s.h2, F.mulf(row.qv[x], pq2[x]));
          }
        } else {
          const Elt& li = L[i];
          for (size_t x = 0; x < 5; ++x) {
            Mac::mac(lin_acc[x], li, pl[x], F);
            Mac::mac(qt_acc[x], li, pq[x], F);
            Mac::mac(q2_acc[x], li, pq2[x], F);
          }
        }
      }
      for (size_t i = 0; i < K; ++i) {
        const uint8_t* sai = &sa[i * nfull];
        const uint8_t* sdi = &sd[i * nfull];
        for (size_t j = i + 1; j < K; ++j) {
          for (size_t k = 0; k < 32; ++k) {
            cls_f[k] = zero;
            cls_q[k] = zero;
          }
          const uint8_t* saj = &sa[j * nfull];
          const uint8_t* sdj = &sd[j * nfull];
          for (corner_t p = 0; p < nfull; ++p) {
            F.add(cls_f[sai[p] ^ saj[p]], eqx[p]);
            F.add(cls_q[sdi[p] ^ sdj[p]], eqx[p]);
          }
          fold_chi32_quad(cls_f, pq, F);
          fold_chi32_quad(cls_q, pq2, F);
          const Elt lij = F.mulf(L[i], L[j]);
          for (size_t x = 0; x < 5; ++x) {
            Mac::mac(qt_acc[x], lij, pq[x], F);
            Mac::mac(q2_acc[x], lij, pq2[x], F);
          }
        }
      }
      if constexpr (K > 1) {
        for (size_t x = 0; x < 5; ++x) {
          if (row.lv[x] != zero) {
            F.add(s.ht, F.mulf(row.lv[x], Mac::reduce(lin_acc[x], F)));
          }
          F.add(s.ht, F.mulf(row.qv[x], Mac::reduce(qt_acc[x], F)));
          F.add(s.h2, F.mulf(row.qv[x], Mac::reduce(q2_acc[x], F)));
        }
      }
    }
  }

  template <class Entry>
  static void chi_rows_last_pair(const std::vector<ChiRow>& chi_rows,
                                 const Round& rd, corner_t c,
                                 const Entry& entry, Sums& s, const Field& F) {
    if (chi_rows.empty()) return;
    const Elt z0 = entry(0, c), z1 = entry(0, c + 1);
    for (const ChiRow& row : chi_rows) {
      Elt x0[5], x1[5];
      for (size_t x = 0; x < 5; ++x) {
        x0[x] = entry(row.w[x], c);
        x1[x] = entry(row.w[x], c + 1);
      }
      for (size_t x = 0; x < 5; ++x) {
        if (row.lv[x] != F.zero()) {
          last_pair(rd, z0, z1, x0[x], x1[x], row.lv[x], s, F);
        }
        const size_t xn = (x + 1) % 5;
        last_pair(rd, x0[x], x1[x], x0[xn], x1[xn], row.qv[x], s, F);
      }
    }
  }

  static bool is_all_ones_bits(const PackedLayer& W, corner_t w,
                               corner_t nbits) {
    if (w >= W.n1()) return false;
    const uint64_t* b = W.bits(w);
    if (b == nullptr) return false;
    const size_t full_words = nbits / 64;
    for (size_t k = 0; k < full_words; ++k) {
      if (b[k] != ~uint64_t(0)) return false;
    }
    const size_t rem = nbits % 64;
    if (rem != 0) {
      const uint64_t mask = (uint64_t(1) << rem) - 1;
      if ((b[full_words] & mask) != mask) return false;
    }
    return true;
  }

  static void fold16(const Elt cls[16], Elt& o0, Elt& o1, Elt& o2, Elt& o3,
                     const Field& F) {
    Elt slo[4], shi[4];
    for (size_t a = 1; a < 4; ++a) {
      Elt sl = cls[a], sh = cls[a << 2];
      for (size_t b = 1; b < 4; ++b) {
        F.add(sl, cls[(b << 2) | a]);
        F.add(sh, cls[(a << 2) | b]);
      }
      slo[a] = sl;
      shi[a] = sh;
    }
    F.add(o0, F.addf(slo[1], slo[3]));
    F.add(o1, F.addf(slo[2], slo[3]));
    F.add(o2, F.addf(shi[1], shi[3]));
    F.add(o3, F.addf(shi[2], shi[3]));
  }

  static void fold64(const Elt cls[64], Elt& o0, Elt& o1, Elt& o2, Elt& o3,
                     Elt& o4, Elt& o5, const Field& F) {
    Elt slo[8], shi[8];
    for (size_t a = 1; a < 8; ++a) {
      Elt sl = cls[a], sh = cls[a << 3];
      for (size_t b = 1; b < 8; ++b) {
        F.add(sl, cls[(b << 3) | a]);
        F.add(sh, cls[(a << 3) | b]);
      }
      slo[a] = sl;
      shi[a] = sh;
    }
    F.add(o0, F.addf(F.addf(slo[1], slo[3]), F.addf(slo[5], slo[7])));
    F.add(o1, F.addf(F.addf(slo[2], slo[3]), F.addf(slo[6], slo[7])));
    F.add(o2, F.addf(F.addf(slo[4], slo[5]), F.addf(slo[6], slo[7])));
    F.add(o3, F.addf(F.addf(shi[1], shi[3]), F.addf(shi[5], shi[7])));
    F.add(o4, F.addf(F.addf(shi[2], shi[3]), F.addf(shi[6], shi[7])));
    F.add(o5, F.addf(F.addf(shi[4], shi[5]), F.addf(shi[6], shi[7])));
  }

  // The copy rounds FIRST, ..., LOGC - 1 of layer() on the dense W (containing
  // only the NUSED wires referenced by EQUAD, indexed by WIRE_SLOT), for NC
  // copies, with CLAIM the claim of round FIRST (Round). Terms are grouped by
  // wire r so each unique r forms one contiguous run: single-term runs avoid
  // the SCALED buffer, multi-term runs precompute SCALED_T and SCALED_D once,
  // and a constant-1 wire 0 skips SCALED and H2 completely.
  template <class Crypto>
  void copy_rounds(Proof<Field>* pr, const Proof<Field>* pad,
                   TranscriptSumcheck<Field, Crypto>& ts, bindings& bnd,
                   size_t ly, size_t first, corner_t nc, size_t logc,
                   Eqs<Field>* EQ, HQuad<Field>* EQUAD, Dense<Field>* W,
                   const std::vector<ChiRow>& chi_rows,
                   const std::vector<size_t>& r_start,
                   const std::vector<GroupedTerm>& gterms, corner_t slot0,
                   std::vector<Elt>& eqx, std::vector<Elt>& scaled, Elt claim,
                   const Field& F) {
    const corner_t nused = W->n1_;
    const Elt zero = F.zero(), one = F.one();
    for (size_t round = first; round < logc; ++round) {
      // BND.q[round] is still the copy binding of EQ: it is set below.
      const Round rd = begin_round(*EQ, round, nc, bnd.q[round], eqx, F);
      check(scaled.size() >= 2 * rd.nfull, "scaled buffer too small");
      const corner_t n0 = W->n0_;
      bool w0_ones = false;
      if (slot0 != kUnusedWire && rd.nfull > 0) {
        const Elt* a0 = &W->v_[n0 * slot0];
        w0_ones = true;
        for (corner_t c = 0; c < 2 * rd.nfull; ++c) {
          if (a0[c] != one) {
            w0_ones = false;
            break;
          }
        }
      }
      Sums s{zero, zero, zero, zero, zero};
      const corner_t last_c = 2 * rd.nfull;
      const bool has_last = last_c < n0;
      const Elt* a0_wire = slot0 != kUnusedWire ? &W->v_[n0 * slot0] : nullptr;
      for (const ChiRow& row : chi_rows) {
        const Elt* aw[5];
        for (size_t x = 0; x < 5; ++x) aw[x] = &W->v_[n0 * row.slot[x]];
        Elt lin[5] = {zero, zero, zero, zero, zero};
        const auto mz = Mac::zero(F);
        typename Mac::Acc ht[5] = {mz, mz, mz, mz, mz};
        typename Mac::Acc h2[5] = {mz, mz, mz, mz, mz};
        for (corner_t p = 0; p < rd.nfull; ++p) {
          const Elt& eqp = eqx[p];
          Elt at[5], da[5], eqt[5], eqd[5];
          for (size_t x = 0; x < 5; ++x) {
            const Elt v0 = aw[x][2 * p], v1 = aw[x][2 * p + 1];
            at[x] = rd.t == 0 ? v0 : v1;
            da[x] = F.subf(v1, v0);
            eqt[x] = F.mulf(eqp, at[x]);
            eqd[x] = F.mulf(eqp, da[x]);
            F.add(lin[x], eqt[x]);
          }
          for (size_t x = 0; x < 5; ++x) {
            const size_t xn = (x + 1) % 5;
            Mac::mac(ht[x], eqt[x], at[xn], F);
            Mac::mac(h2[x], eqd[x], da[xn], F);
          }
        }
        for (size_t x = 0; x < 5; ++x) {
          if (row.lv[x] != zero) F.add(s.ht, F.mulf(row.lv[x], lin[x]));
          F.add(s.ht, F.mulf(row.qv[x], Mac::reduce(ht[x], F)));
          F.add(s.h2, F.mulf(row.qv[x], Mac::reduce(h2[x], F)));
        }
        if (has_last) {
          const Elt z0 = a0_wire != nullptr ? a0_wire[last_c] : zero;
          const Elt z1 = (a0_wire != nullptr && last_c + 1 < n0)
                             ? a0_wire[last_c + 1]
                             : zero;
          Elt x0[5], x1[5];
          for (size_t x = 0; x < 5; ++x) {
            x0[x] = aw[x][last_c];
            x1[x] = last_c + 1 < n0 ? aw[x][last_c + 1] : zero;
          }
          for (size_t x = 0; x < 5; ++x) {
            if (row.lv[x] != zero) {
              last_pair(rd, z0, z1, x0[x], x1[x], row.lv[x], s, F);
            }
            const size_t xn = (x + 1) % 5;
            last_pair(rd, x0[x], x1[x], x0[xn], x1[xn], row.qv[x], s, F);
          }
        }
      }
      for (corner_t rs = 0; rs < nused; ++rs) {
        const size_t t0 = r_start[rs], t1 = r_start[rs + 1];
        if (t0 == t1) continue;
        const Elt* a = &W->v_[n0 * rs];
        if (rs == slot0 && w0_ones) {
          for (size_t t = t0; t < t1; ++t) {
            const Elt* b = &W->v_[n0 * gterms[t].l_slot];
            auto ht = Mac::zero(F);
            for (corner_t p = 0; p < rd.nfull; ++p) {
              Mac::mac(ht, eqx[p], b[2 * p + rd.t], F);
            }
            const Elt& v = EQUAD->vc_[gterms[t].eq_i].v;
            F.add(s.ht, F.mulf(v, Mac::reduce(ht, F)));
            if (has_last) {
              last_pair(rd, a[last_c], last_c + 1 < n0 ? a[last_c + 1] : zero,
                        b[last_c], last_c + 1 < n0 ? b[last_c + 1] : zero, v, s,
                        F);
            }
          }
        } else if (t1 - t0 == 1) {
          const Elt* b = &W->v_[n0 * gterms[t0].l_slot];
          auto ht = Mac::zero(F), h2 = Mac::zero(F);
          for (corner_t p = 0; p < rd.nfull; ++p) {
            const Elt& eqp = eqx[p];
            const Elt a0 = a[2 * p], a1 = a[2 * p + 1];
            const Elt b0 = b[2 * p], b1 = b[2 * p + 1];
            Mac::mac(ht, F.mulf(eqp, rd.t == 0 ? a0 : a1),
                     rd.t == 0 ? b0 : b1, F);
            Mac::mac(h2, F.mulf(eqp, F.subf(a1, a0)), F.subf(b1, b0), F);
          }
          const Elt& v = EQUAD->vc_[gterms[t0].eq_i].v;
          F.add(s.ht, F.mulf(v, Mac::reduce(ht, F)));
          F.add(s.h2, F.mulf(v, Mac::reduce(h2, F)));
          if (has_last) {
            last_pair(rd, a[last_c], last_c + 1 < n0 ? a[last_c + 1] : zero,
                      b[last_c], last_c + 1 < n0 ? b[last_c + 1] : zero, v, s,
                      F);
          }
        } else {
          for (corner_t p = 0; p < rd.nfull; ++p) {
            const Elt& eqp = eqx[p];
            const Elt a0 = a[2 * p], a1 = a[2 * p + 1];
            scaled[2 * p] = F.mulf(eqp, rd.t == 0 ? a0 : a1);
            scaled[2 * p + 1] = F.mulf(eqp, F.subf(a1, a0));
          }
          for (size_t t = t0; t < t1; ++t) {
            const Elt* b = &W->v_[n0 * gterms[t].l_slot];
            auto ht = Mac::zero(F), h2 = Mac::zero(F);
            for (corner_t p = 0; p < rd.nfull; ++p) {
              const Elt* x = &scaled[2 * p];
              const Elt* y = b + 2 * p;
              Mac::mac(ht, x[0], y[rd.t], F);
              Mac::mac(h2, x[1], F.subf(y[1], y[0]), F);
            }
            const Elt& v = EQUAD->vc_[gterms[t].eq_i].v;
            F.add(s.ht, F.mulf(v, Mac::reduce(ht, F)));
            F.add(s.h2, F.mulf(v, Mac::reduce(h2, F)));
            if (has_last) {
              last_pair(rd, a[last_c], last_c + 1 < n0 ? a[last_c + 1] : zero,
                        b[last_c], last_c + 1 < n0 ? b[last_c + 1] : zero, v, s,
                        F);
            }
          }
        }
      }
      const Elt rnd = end_round(pr, pad, ts, ly, round, rd, s, claim, F);
      bnd.q[round] = rnd;
      EQ->bind(rnd, F);
      W->bind(rnd, F);
    }
  }

  // Expands WORK from dense NUSED wires (after all copy rounds, n0_ == 1) back
  // to all W.n1() wires in-place, computing unused wires directly from W and
  // the final EQ(bnd.q, c).
  static void expand_unused_wires(const PackedLayer& W, size_t logc,
                                  corner_t nc, const bindings& bnd,
                                  const std::vector<corner_t>& wire_slot,
                                  corner_t nused, Dense<Field>* work,
                                  const Field& F) {
    check(work->n0_ == 1, "work->n0_ == 1");
    check(work->v_.size() >= W.n1(), "work buffer too small for expand");
    if (nused == W.n1()) return;
    Eqs<Field> eq_final(logc, nc, bnd.q, F);
    const Elt* eqv = static_cast<const Dense<Field>&>(eq_final).v_.data();
    const size_t words = W.words();
    // wire_slot[w] <= w for all used w, so reverse order is safe in-place.
    for (corner_t w = W.n1(); w-- > 0;) {
      if (wire_slot[w] != kUnusedWire) {
        work->v_[w] = work->v_[wire_slot[w]];
        continue;
      }
      if (const uint64_t* b = W.bits(w)) {
        Elt acc = F.zero();
        for (size_t k = 0; k < words; ++k) {
          uint64_t bits = b[k];
          while (bits != 0) {
            const unsigned bit = static_cast<unsigned>(__builtin_ctzll(bits));
            F.add(acc, eqv[64 * k + bit]);
            bits &= bits - 1;
          }
        }
        work->v_[w] = acc;
      } else if constexpr (HasBaseAcc<Field>::value) {
        if (const auto* sb = W.base(w)) {
          auto acc = F.base_acc();
          for (corner_t c = 0; c < nc; ++c) {
            F.mac_base(acc, eqv[c], sb[c]);
          }
          work->v_[w] = F.reduce_base(acc);
          continue;
        }
        const auto f = W.full(w);
        auto acc = Mac::zero(F);
        for (corner_t c = 0; c < nc; ++c) {
          Mac::mac(acc, eqv[c], f[c], F);
        }
        work->v_[w] = Mac::reduce(acc, F);
      } else if constexpr (Coords::kOn && !Field::kCharacteristicTwo) {
        if (const auto* sb = W.base(w)) {
          auto acc = Mac::zero(F);
          for (corner_t c = 0; c < nc; ++c) {
            Mac::mac(acc, eqv[c], sb[c], F);
          }
          work->v_[w] = Mac::reduce(acc, F);
          continue;
        }
        const auto f = W.full(w);
        auto acc = Mac::zero(F);
        for (corner_t c = 0; c < nc; ++c) {
          Mac::mac(acc, eqv[c], f[c], F);
        }
        work->v_[w] = Mac::reduce(acc, F);
      } else {
        const auto f = W.full(w);
        auto acc = Mac::zero(F);
        for (corner_t c = 0; c < nc; ++c) {
          Mac::mac(acc, eqv[c], f[c], F);
        }
        work->v_[w] = Mac::reduce(acc, F);
      }
    }
    work->n1_ = W.n1();
  }

  // layer() for the packed input W of NC copies (not upstream), with CLAIM
  // the claim of the layer. In characteristic two with logc >= 3, the first
  // three copy rounds read the packed wires directly and bind into 1/8 of the
  // copies (bind3()); otherwise the first two copy rounds read the packed
  // wires and bind into a quarter (bind2()), or one round into half. Only
  // wires referenced by EQUAD are stored in WORK during copy_rounds(); unused
  // wires are bound once directly from W before hand_rounds().
  template <class Crypto>
  void layer_packed(Proof<Field>* pr, const Proof<Field>* pad,
                    TranscriptSumcheck<Field, Crypto>& ts, bindings& bnd,
                    size_t ly, corner_t nc, size_t logc, size_t logw,
                    Eqs<Field>* EQ, HQuad<Field>* EQUAD, const PackedLayer& W,
                    Dense<Field>* work, std::vector<Elt>& eqx,
                    std::vector<Elt>& scaled, Elt claim, const Field& F) {
    check(logw <= Proof<Field>::kMaxBindings, "logw <= kMaxBindings");
    check(logc <= Proof<Field>::kMaxBindings, "logc <= kMaxBindings");
    check(EQ->n() == W.n0(), "EQ->n() == W.n0()");
    if (logc == 0) {
      check(work->v_.size() >= W.n1(), "work buffer too small");
      if constexpr (Coords::kOn && !Field::kCharacteristicTwo) {
        if (logw > 0) {
          hand_rounds(pr, pad, ts, bnd, ly, logw, EQ, EQUAD, work, F,
                      /*lazy=*/true, &W);
          return;
        }
      }
      W.unpack(*work);
      hand_rounds(pr, pad, ts, bnd, ly, logw, EQ, EQUAD, work, F,
                  /*lazy=*/true);
      return;
    }
    const corner_t n0 = W.n0();
    const Round rd = begin_round(*EQ, 0, nc, bnd.q[0], eqx, F);
    const Elt zero = F.zero();
    const Elt value[2] = {zero, F.one()};
    const bool w0_ones = is_all_ones_bits(W, 0, 2 * rd.nfull);
    // The values of wire I at copies C and C + 1 (zero past the last copy).
    auto pair = [&](corner_t i, corner_t c, Elt& x0, Elt& x1) {
      if (const uint64_t* b = W.bits(i)) {
        x0 = value[(b[c / 64] >> (c % 64)) & 1];
        x1 = value[(b[c / 64] >> (c % 64 + 1)) & 1];
      } else {
        const auto x = W.full(i);
        x0 = x[c];
        x1 = c + 1 < n0 ? x[c + 1] : zero;
      }
    };

    std::vector<ChiRow> chi_rows;
    std::vector<index_t> rem_terms;
    detect_chi_rows(EQUAD, W, chi_rows, rem_terms, F);

    Sums s{zero, zero, zero, zero, zero};
    if constexpr (Field::kCharacteristicTwo) {
      if (!chi_rows.empty()) {
        const Elt L1[1] = {F.one()};
        chi_rows_packed<1>(chi_rows, W, rd, eqx, L1, s, F);
        const corner_t c = 2 * rd.nfull;
        if (c < n0) {
          auto entry0 = [&](corner_t i, corner_t cc) {
            if (cc >= n0) return zero;
            if (const uint64_t* b = W.bits(i)) {
              return value[(b[cc / 64] >> (cc % 64)) & 1];
            }
            return W.full(i)[cc];
          };
          chi_rows_last_pair(chi_rows, rd, c, entry0, s, F);
        }
      }
    }
    for (index_t i : rem_terms) {
      const corner_t r(EQUAD->hc_[i].h[0]);
      const corner_t l(EQUAD->hc_[i].h[1]);
      Elt ht = zero, h2 = zero;
      if (!bit_pairs(r, l, r == 0 && w0_ones, W, rd, eqx, ht, h2, F) &&
          !base_pairs(r, l, r == 0 && w0_ones, W, rd, eqx, ht, h2, F)) {
        full_pairs(r, l, W, rd, eqx, ht, h2, F);
      }
      const Elt& v = EQUAD->vc_[i].v;
      F.add(s.ht, F.mulf(v, ht));
      F.add(s.h2, F.mulf(v, h2));
      const corner_t c = 2 * rd.nfull;
      if (c < n0) {
        Elt a0, a1, b0, b1;
        pair(r, c, a0, a1);
        pair(l, c, b0, b1);
        last_pair(rd, a0, a1, b0, b1, v, s, F);
      }
    }
    const Elt rnd = end_round(pr, pad, ts, ly, 0, rd, s, claim, F);
    bnd.q[0] = rnd;
    EQ->bind(rnd, F);

    if (logc >= 2) {
      // Build dense slot map for wires referenced by EQUAD and group residual
      // terms by r.
      std::vector<corner_t> wire_slot(W.n1(), kUnusedWire);
      for (index_t i = 0; i < EQUAD->n_; ++i) {
        wire_slot[corner_t(EQUAD->hc_[i].h[0])] = 0;
        wire_slot[corner_t(EQUAD->hc_[i].h[1])] = 0;
      }
      corner_t nused = 0;
      for (corner_t w = 0; w < W.n1(); ++w) {
        if (wire_slot[w] != kUnusedWire) wire_slot[w] = nused++;
      }
      for (ChiRow& row : chi_rows) {
        for (size_t x = 0; x < 5; ++x) row.slot[x] = wire_slot[row.w[x]];
      }
      std::vector<size_t> r_start(nused + 1, 0);
      for (index_t i : rem_terms) {
        ++r_start[wire_slot[corner_t(EQUAD->hc_[i].h[0])] + 1];
      }
      for (corner_t rs = 0; rs < nused; ++rs) r_start[rs + 1] += r_start[rs];
      std::vector<GroupedTerm> gterms(rem_terms.size());
      {
        std::vector<size_t> pos = r_start;
        for (index_t i : rem_terms) {
          const corner_t rs = wire_slot[corner_t(EQUAD->hc_[i].h[0])];
          const corner_t ls = wire_slot[corner_t(EQUAD->hc_[i].h[1])];
          gterms[pos[rs]++] = GroupedTerm{ls, i};
        }
      }
      const corner_t slot0 = W.n1() > 0 ? wire_slot[0] : kUnusedWire;

      round1(pr, pad, ts, bnd, ly, nc, EQ, EQUAD, W, chi_rows, rem_terms, rnd,
             eqx, claim, F);
      size_t first = 2;
      if constexpr (Field::kCharacteristicTwo) {
        if (logc >= 3) {
          round2(pr, pad, ts, bnd, ly, nc, EQ, EQUAD, W, chi_rows, rem_terms,
                 rnd, bnd.q[1], eqx, claim, F);
          if (logc >= 4) {
            round3(pr, pad, ts, bnd, ly, nc, EQ, EQUAD, W, chi_rows, rem_terms,
                   rnd, bnd.q[1], bnd.q[2], eqx, claim, F);
            bind4(W, rnd, bnd.q[1], bnd.q[2], bnd.q[3], wire_slot, nused, work,
                  F);
            first = 4;
          } else {
            bind3(W, rnd, bnd.q[1], bnd.q[2], wire_slot, nused, work, F);
            first = 3;
          }
        } else {
          bind2(W, rnd, bnd.q[1], wire_slot, nused, work, F);
        }
      } else {
        bind2(W, rnd, bnd.q[1], wire_slot, nused, work, F);
      }
      copy_rounds(pr, pad, ts, bnd, ly, first, nc, logc, EQ, EQUAD, work,
                  chi_rows, r_start, gterms, slot0, eqx, scaled, claim, F);
      expand_unused_wires(W, logc, nc, bnd, wire_slot, nused, work, F);
      hand_rounds(pr, pad, ts, bnd, ly, logw, EQ, EQUAD, work, F,
                  /*lazy=*/true);
      return;
    }

    // One copy round: bind it, WORK[w, p] = W[w, 2p] + rnd (W[w, 2p + 1]
    // - W[w, 2p]), with W[w, n0] = 0.
    const corner_t npairs = rd.npairs;
    check(work->v_.size() >= npairs * W.n1(), "work buffer too small");
    work->n0_ = npairs;
    work->n1_ = W.n1();
    Elt bound[4];
    for (size_t k = 0; k < 4; ++k) {
      bound[k] = affine_interpolation(rnd, value[k & 1], value[k >> 1], F);
    }
    for (corner_t i = 0; i < W.n1(); ++i) {
      Elt* x = &work->v_[npairs * i];
      if (const uint64_t* b = W.bits(i)) {
        for (corner_t p = 0; p < npairs; ++p) {
          const corner_t c = 2 * p;
          x[p] = bound[(b[c / 64] >> (c % 64)) & 3];
        }
      } else if (bind_base(rnd, W, i, x, F)) {
      } else {
        const auto f = W.full(i);
        for (corner_t p = 0; p < npairs; ++p) {
          const corner_t c = 2 * p;
          x[p] = c + 1 < n0 ? affine_interpolation(rnd, f[c], f[c + 1], F)
                            : affine_interpolation_nz_z(rnd, f[c], F);
        }
      }
    }
    hand_rounds(pr, pad, ts, bnd, ly, logw, EQ, EQUAD, work, F,
                /*lazy=*/true);
  }

  // The second copy round of layer_packed() (not upstream), from the packed
  // input W and the first challenge R0. After the first round, entry e of
  // a wire is v(e) = a + R0 d with a = W[2e] and d = W[2e + 1] - W[2e] (W
  // is zero past the last copy). For a pure pair of entries (2p, 2p + 1),
  // the products v_r(T) v_l(T) and dv_r dv_l, dv = v(2p + 1) - v(2p), are
  // c0 + R0 c1 + R0^2 c2, with c0, c1, c2 products of a and d: bits for bit
  // wires in characteristic two (round1_bits), base elements for bit and
  // base wires in odd characteristic (round1_base). Other wires take the
  // entries as elements (round1_full). CLAIM is the claim of the round.
  template <class Crypto>
  void round1(Proof<Field>* pr, const Proof<Field>* pad,
              TranscriptSumcheck<Field, Crypto>& ts, bindings& bnd, size_t ly,
              corner_t nc, Eqs<Field>* EQ, HQuad<Field>* EQUAD,
              const PackedLayer& W, const std::vector<ChiRow>& chi_rows,
              const std::vector<index_t>& rem_terms, const Elt& r0,
              std::vector<Elt>& eqx, Elt& claim, const Field& F) {
    // BND.q[1] is still the copy binding of EQ.
    const Round rd = begin_round(*EQ, 1, nc, bnd.q[1], eqx, F);
    const corner_t n0 = W.n0();
    const Elt zero = F.zero();
    const Elt value[2] = {zero, F.one()};
    const Elt r0sq = F.mulf(r0, r0);
    const bool w0_ones = is_all_ones_bits(W, 0, 4 * rd.nfull);
    // Entry E of wire I as an element (zero past the last entry).
    auto entry = [&](corner_t i, corner_t e) {
      const uint64_t* b = W.bits(i);
      auto at = [&](corner_t c) {
        if (c >= n0) return zero;
        if (b != nullptr) return value[(b[c / 64] >> (c % 64)) & 1];
        return W.full(i)[c];
      };
      const Elt x = at(2 * e);
      return F.addf(x, F.mulf(r0, F.subf(at(2 * e + 1), x)));
    };
    Sums s{zero, zero, zero, zero, zero};
    if constexpr (Field::kCharacteristicTwo) {
      if (!chi_rows.empty()) {
        const Elt L2[2] = {F.subf(F.one(), r0), r0};
        chi_rows_packed<2>(chi_rows, W, rd, eqx, L2, s, F);
        const corner_t c = 2 * rd.nfull;
        if (c < rd.n0) chi_rows_last_pair(chi_rows, rd, c, entry, s, F);
      }
    }
    for (index_t i : rem_terms) {
      const corner_t r(EQUAD->hc_[i].h[0]);
      const corner_t l(EQUAD->hc_[i].h[1]);
      // H[0]: the coefficients of sum E[p] v_r(T) v_l(T), H[1] of sum E[p]
      // dv_r dv_l.
      Elt h[2][3] = {{zero, zero, zero}, {zero, zero, zero}};
      const bool r_one = r == 0 && w0_ones;
      const Elt& v = EQUAD->vc_[i].v;
      if (round1_bits(r, l, r_one, W, rd, eqx, h, F)) {
        const Elt h0 = F.addf(
            h[0][0],
            r_one ? F.mulf(r0, h[0][1])
                  : F.addf(F.mulf(r0, h[0][1]), F.mulf(r0sq, h[0][2])));
        F.add(s.ht, F.mulf(v, h0));
        if (!r_one) {
          const Elt h1 = F.addf(
              h[1][0], F.addf(F.mulf(r0, h[1][1]), F.mulf(r0sq, h[1][2])));
          F.add(s.h2, F.mulf(v, h1));
        }
      } else {
        if (!round1_base(r, l, r_one, W, rd, eqx, h, F)) {
          round1_full(r, l, rd, eqx, entry, h, F);
        }
        for (size_t k = 0; k < 2; ++k) {
          const Elt hk = F.addf(
              h[k][0], F.addf(F.mulf(r0, h[k][1]), F.mulf(r0sq, h[k][2])));
          F.add(k == 0 ? s.ht : s.h2, F.mulf(v, hk));
        }
      }
      const corner_t c = 2 * rd.nfull;
      if (c < rd.n0) {
        last_pair(rd, entry(r, c), entry(r, c + 1), entry(l, c),
                  entry(l, c + 1), v, s, F);
      }
    }
    const Elt rnd = end_round(pr, pad, ts, ly, 1, rd, s, claim, F);
    bnd.q[1] = rnd;
    EQ->bind(rnd, F);
  }

  // round1() for bit wires R and L in characteristic two: the coefficients
  // are bits (AND for products, XOR for sums), computed for the 16 pairs of
  // a word at once. When R_ONE is true (wire R is all-1 on pure pairs), only
  // c0 and c1 are nonzero (4 classes, H[1] == 0). False otherwise.
  static bool round1_bits(corner_t r, corner_t l, bool r_one,
                          const PackedLayer& W, const Round& rd,
                          const std::vector<Elt>& eqx, Elt h[2][3],
                          const Field& F) {
    if constexpr (!Field::kCharacteristicTwo) {
      return false;
    } else {
      const uint64_t* br = W.bits(r);
      const uint64_t* bl = W.bits(l);
      if (br == nullptr || bl == nullptr) return false;
      constexpr uint64_t kM = 0x1111111111111111u;
      if (r_one) {
        Elt cls[4] = {F.zero(), F.zero(), F.zero(), F.zero()};
        for (corner_t p0 = 0; p0 < rd.nfull; p0 += 16) {
          const uint64_t x = bl[p0 / 16];
          const uint64_t b0 = x & kM, b1 = (x >> 1) & kM, b2 = (x >> 2) & kM,
                         b3 = (x >> 3) & kM;
          const uint64_t c0 = rd.t == 0 ? b0 : b2;
          const uint64_t c1 = rd.t == 0 ? (b0 ^ b1) : (b2 ^ b3);
          const uint64_t lo = c0 | (c1 << 1);
          const corner_t np = std::min<corner_t>(16, rd.nfull - p0);
          for (corner_t q = 0; q < np; ++q) {
            F.add(cls[(lo >> (4 * q)) & 3], eqx[p0 + q]);
          }
        }
        F.add(h[0][0], F.addf(cls[1], cls[3]));
        F.add(h[0][1], F.addf(cls[2], cls[3]));
        return true;
      }
      // Bit 4q of a plane is the value at pair q of a word (copies 4q to
      // 4q + 3, bits b0 to b3): A = a(2p + T), D = d(2p + T), and the
      // differences DA = a(2p + 1) - a(2p), DD = d(2p + 1) - d(2p).
      struct Planes {
        uint64_t a, d, da, dd;
      };
      auto planes = [&](uint64_t x) {
        const uint64_t b0 = x & kM, b1 = (x >> 1) & kM, b2 = (x >> 2) & kM,
                       b3 = (x >> 3) & kM;
        return Planes{rd.t == 0 ? b0 : b2, rd.t == 0 ? b0 ^ b1 : b2 ^ b3,
                      b0 ^ b2, b0 ^ b1 ^ b2 ^ b3};
      };
      Elt cls[64];
      for (Elt& x : cls) x = F.zero();
      for (corner_t p0 = 0; p0 < rd.nfull; p0 += 16) {
        const Planes x = planes(br[p0 / 16]), y = planes(bl[p0 / 16]);
        const uint64_t c0 = x.a & y.a, c1 = (x.a & y.d) ^ (x.d & y.a),
                       c2 = x.d & y.d;
        const uint64_t g0 = x.da & y.da, g1 = (x.da & y.dd) ^ (x.dd & y.da),
                       g2 = x.dd & y.dd;
        const uint64_t lo = c0 | c1 << 1 | c2 << 2 | g0 << 3;
        const uint64_t hi = g1 | g2 << 1;
        const corner_t np = std::min<corner_t>(16, rd.nfull - p0);
        for (corner_t q = 0; q < np; ++q) {
          const size_t k = ((lo >> (4 * q)) & 15) | (((hi >> (4 * q)) & 3) << 4);
          F.add(cls[k], eqx[p0 + q]);
        }
      }
      fold64(cls, h[0][0], h[0][1], h[0][2], h[1][0], h[1][1], h[1][2], F);
      return true;
    }
  }

  // The third copy round in characteristic two (logc >= 3), directly from the
  // packed input W and challenges (R0, R1). Each pure pair covers 8 copies
  // (1 byte of the bit vector), with 1-bit monomial coefficients in
  // {1, R0, R0^2} x {1, R1, R1^2} accumulated without field multiplications.
  template <class Crypto>
  void round2(Proof<Field>* pr, const Proof<Field>* pad,
              TranscriptSumcheck<Field, Crypto>& ts, bindings& bnd, size_t ly,
              corner_t nc, Eqs<Field>* EQ, HQuad<Field>* EQUAD,
              const PackedLayer& W, const std::vector<ChiRow>& chi_rows,
              const std::vector<index_t>& rem_terms, const Elt& r0,
              const Elt& r1, std::vector<Elt>& eqx, Elt& claim,
              const Field& F) {
    static_assert(Field::kCharacteristicTwo,
                  "round2 packed path requires characteristic two");
    const Round rd = begin_round(*EQ, 2, nc, bnd.q[2], eqx, F);
    const corner_t n0 = W.n0();
    const Elt zero = F.zero(), one = F.one();
    const Elt s0 = F.subf(one, r0), s1 = F.subf(one, r1);
    const Elt L[4] = {F.mulf(s0, s1), F.mulf(r0, s1), F.mulf(s0, r1),
                      F.mulf(r0, r1)};
    Elt table16[16];
    table16[0] = zero;
    for (size_t bit = 0; bit < 4; ++bit) {
      const size_t step = size_t(1) << bit;
      for (size_t k = 0; k < step; ++k) {
        table16[k + step] = F.addf(table16[k], L[bit]);
      }
    }
    const Elt r0sq = F.mulf(r0, r0), r1sq = F.mulf(r1, r1);
    const Elt M[9] = {one,
                      r0,
                      r0sq,
                      r1,
                      F.mulf(r0, r1),
                      F.mulf(r0sq, r1),
                      r1sq,
                      F.mulf(r0, r1sq),
                      F.mulf(r0sq, r1sq)};
    const bool w0_ones = is_all_ones_bits(W, 0, 8 * rd.nfull);

    auto entry = [&](corner_t i, corner_t e) {
      if (4 * e >= n0) return zero;
      if (const uint64_t* b = W.bits(i)) {
        return table16[(b[e / 16] >> (4 * (e % 16))) & 15];
      }
      if constexpr (HasBaseAcc<Field>::value) {
        if (const auto* sb = W.base(i)) {
          auto acc = F.base_acc();
          for (size_t j = 0; j < 4 && 4 * e + j < n0; ++j) {
            F.mac_base(acc, L[j], sb[4 * e + j]);
          }
          return F.reduce_base(acc);
        }
      }
      const auto f = W.full(i);
      Elt acc = zero;
      for (size_t j = 0; j < 4 && 4 * e + j < n0; ++j) {
        F.add(acc, F.mulf(L[j], f[4 * e + j]));
      }
      return acc;
    };

    Sums s{zero, zero, zero, zero, zero};
    if (!chi_rows.empty()) {
      chi_rows_packed<4>(chi_rows, W, rd, eqx, L, s, F);
      const corner_t c = 2 * rd.nfull;
      if (c < rd.n0) chi_rows_last_pair(chi_rows, rd, c, entry, s, F);
    }
    for (index_t i : rem_terms) {
      const corner_t r(EQUAD->hc_[i].h[0]);
      const corner_t l(EQUAD->hc_[i].h[1]);
      const Elt& v = EQUAD->vc_[i].v;
      const uint64_t* br = W.bits(r);
      const uint64_t* bl = W.bits(l);
      if (br != nullptr && bl != nullptr) {
        constexpr uint64_t kM = 0x0101010101010101u;
        if (r == 0 && w0_ones) {
          Elt h0[4] = {zero, zero, zero, zero};
          if (rd.nfull >= 16) {
            Elt cls[16];
            for (Elt& x : cls) x = zero;
            for (corner_t p0 = 0; p0 < rd.nfull; p0 += 8) {
              const uint64_t x = bl[p0 / 8] >> (rd.t == 0 ? 0 : 4);
              const uint64_t b0 = x & kM, b1 = (x >> 1) & kM,
                             b2 = (x >> 2) & kM, b3 = (x >> 3) & kM;
              const uint64_t w = b0 | ((b0 ^ b1) << 1) | ((b0 ^ b2) << 2) |
                                 ((b0 ^ b1 ^ b2 ^ b3) << 3);
              const corner_t np = std::min<corner_t>(8, rd.nfull - p0);
              for (corner_t q = 0; q < np; ++q) {
                F.add(cls[(w >> (8 * q)) & 15], eqx[p0 + q]);
              }
            }
            fold16(cls, h0[0], h0[1], h0[2], h0[3], F);
          } else {
            for (corner_t p0 = 0; p0 < rd.nfull; p0 += 8) {
              const uint64_t x = bl[p0 / 8] >> (rd.t == 0 ? 0 : 4);
              const uint64_t b0 = x & kM, b1 = (x >> 1) & kM,
                             b2 = (x >> 2) & kM, b3 = (x >> 3) & kM;
              const uint64_t w = b0 | ((b0 ^ b1) << 1) | ((b0 ^ b2) << 2) |
                                 ((b0 ^ b1 ^ b2 ^ b3) << 3);
              const corner_t np = std::min<corner_t>(8, rd.nfull - p0);
              for (corner_t q = 0; q < np; ++q) {
                const size_t k = (w >> (8 * q)) & 15;
                for (size_t j = 0; j < 4; ++j) {
                  if ((k >> j) & 1) F.add(h0[j], eqx[p0 + q]);
                }
              }
            }
          }
          auto acc = Mac::zero(F);
          Mac::mac(acc, r0, h0[1], F);
          Mac::mac(acc, r1, h0[2], F);
          Mac::mac(acc, M[4], h0[3], F);
          const Elt ht = F.addf(h0[0], Mac::reduce(acc, F));
          F.add(s.ht, F.mulf(v, ht));
        } else {
          struct Planes {
            uint64_t t00, t10, t01, t11, d00, d10, d01, d11;
          };
          auto planes = [&](uint64_t x) {
            const uint64_t b0 = x & kM, b1 = (x >> 1) & kM, b2 = (x >> 2) & kM,
                           b3 = (x >> 3) & kM, b4 = (x >> 4) & kM,
                           b5 = (x >> 5) & kM, b6 = (x >> 6) & kM,
                           b7 = (x >> 7) & kM;
            const uint64_t a00 = b0, a10 = b0 ^ b1, a01 = b0 ^ b2,
                           a11 = a10 ^ b2 ^ b3;
            const uint64_t c00 = b4, c10 = b4 ^ b5, c01 = b4 ^ b6,
                           c11 = c10 ^ b6 ^ b7;
            return Planes{rd.t == 0 ? a00 : c00, rd.t == 0 ? a10 : c10,
                          rd.t == 0 ? a01 : c01, rd.t == 0 ? a11 : c11,
                          a00 ^ c00,             a10 ^ c10,
                          a01 ^ c01,             a11 ^ c11};
          };
          Elt h[2][9];
          for (size_t k = 0; k < 2; ++k) {
            for (size_t j = 0; j < 9; ++j) h[k][j] = zero;
          }
          if (rd.nfull >= 64) {
            Elt cls0[64], cls1[64], cls2[64];
            for (size_t k = 0; k < 64; ++k) {
              cls0[k] = zero;
              cls1[k] = zero;
              cls2[k] = zero;
            }
            for (corner_t p0 = 0; p0 < rd.nfull; p0 += 8) {
              const Planes x = planes(br[p0 / 8]), y = planes(bl[p0 / 8]);
              const uint64_t m0 = x.t00 & y.t00;
              const uint64_t m1 = (x.t00 & y.t10) ^ (x.t10 & y.t00);
              const uint64_t m2 = x.t10 & y.t10;
              const uint64_t m3 = (x.t00 & y.t01) ^ (x.t01 & y.t00);
              const uint64_t m4 = (x.t00 & y.t11) ^ (x.t11 & y.t00) ^
                                  (x.t10 & y.t01) ^ (x.t01 & y.t10);
              const uint64_t m5 = (x.t10 & y.t11) ^ (x.t11 & y.t10);
              const uint64_t m6 = x.t01 & y.t01;
              const uint64_t m7 = (x.t01 & y.t11) ^ (x.t11 & y.t01);
              const uint64_t m8 = x.t11 & y.t11;

              const uint64_t g0 = x.d00 & y.d00;
              const uint64_t g1 = (x.d00 & y.d10) ^ (x.d10 & y.d00);
              const uint64_t g2 = x.d10 & y.d10;
              const uint64_t g3 = (x.d00 & y.d01) ^ (x.d01 & y.d00);
              const uint64_t g4 = (x.d00 & y.d11) ^ (x.d11 & y.d00) ^
                                  (x.d10 & y.d01) ^ (x.d01 & y.d10);
              const uint64_t g5 = (x.d10 & y.d11) ^ (x.d11 & y.d10);
              const uint64_t g6 = x.d01 & y.d01;
              const uint64_t g7 = (x.d01 & y.d11) ^ (x.d11 & y.d01);
              const uint64_t g8 = x.d11 & y.d11;

              const uint64_t w0 = m0 | (m1 << 1) | (m2 << 2) | (m3 << 3) |
                                  (m4 << 4) | (m5 << 5);
              const uint64_t w1 = g0 | (g1 << 1) | (g2 << 2) | (g3 << 3) |
                                  (g4 << 4) | (g5 << 5);
              const uint64_t w2 = m6 | (m7 << 1) | (m8 << 2) | (g6 << 3) |
                                  (g7 << 4) | (g8 << 5);
              const corner_t np = std::min<corner_t>(8, rd.nfull - p0);
              for (corner_t q = 0; q < np; ++q) {
                const Elt& eqp = eqx[p0 + q];
                const unsigned sh = static_cast<unsigned>(8 * q);
                F.add(cls0[(w0 >> sh) & 63], eqp);
                F.add(cls1[(w1 >> sh) & 63], eqp);
                F.add(cls2[(w2 >> sh) & 63], eqp);
              }
            }
            fold64(cls0, h[0][0], h[0][1], h[0][2], h[0][3], h[0][4], h[0][5],
                   F);
            fold64(cls1, h[1][0], h[1][1], h[1][2], h[1][3], h[1][4], h[1][5],
                   F);
            fold64(cls2, h[0][6], h[0][7], h[0][8], h[1][6], h[1][7], h[1][8],
                   F);
          } else {
            for (corner_t p0 = 0; p0 < rd.nfull; p0 += 8) {
              const Planes x = planes(br[p0 / 8]), y = planes(bl[p0 / 8]);
              const uint64_t m[9] = {
                  x.t00 & y.t00,
                  (x.t00 & y.t10) ^ (x.t10 & y.t00),
                  x.t10 & y.t10,
                  (x.t00 & y.t01) ^ (x.t01 & y.t00),
                  (x.t00 & y.t11) ^ (x.t11 & y.t00) ^ (x.t10 & y.t01) ^
                      (x.t01 & y.t10),
                  (x.t10 & y.t11) ^ (x.t11 & y.t10),
                  x.t01 & y.t01,
                  (x.t01 & y.t11) ^ (x.t11 & y.t01),
                  x.t11 & y.t11};
              const uint64_t g[9] = {
                  x.d00 & y.d00,
                  (x.d00 & y.d10) ^ (x.d10 & y.d00),
                  x.d10 & y.d10,
                  (x.d00 & y.d01) ^ (x.d01 & y.d00),
                  (x.d00 & y.d11) ^ (x.d11 & y.d00) ^ (x.d10 & y.d01) ^
                      (x.d01 & y.d10),
                  (x.d10 & y.d11) ^ (x.d11 & y.d10),
                  x.d01 & y.d01,
                  (x.d01 & y.d11) ^ (x.d11 & y.d01),
                  x.d11 & y.d11};
              const corner_t np = std::min<corner_t>(8, rd.nfull - p0);
              for (corner_t q = 0; q < np; ++q) {
                const Elt& eqp = eqx[p0 + q];
                const unsigned sh = static_cast<unsigned>(8 * q);
                for (size_t j = 0; j < 9; ++j) {
                  if ((m[j] >> sh) & 1) F.add(h[0][j], eqp);
                  if ((g[j] >> sh) & 1) F.add(h[1][j], eqp);
                }
              }
            }
          }
          for (size_t k = 0; k < 2; ++k) {
            auto acc = Mac::zero(F);
            for (size_t j = 1; j < 9; ++j) Mac::mac(acc, M[j], h[k][j], F);
            const Elt hk = F.addf(h[k][0], Mac::reduce(acc, F));
            F.add(k == 0 ? s.ht : s.h2, F.mulf(v, hk));
          }
        }
      } else {
        bool handled = false;
        if constexpr (HasBaseAcc<Field>::value) {
          const auto* sr = W.base(r);
          const auto* sl = W.base(l);
          if (r == 0 && w0_ones && sl != nullptr) {
            // Wire 0 is constant 1 on pure pairs: h2 == 0, and
            // ht = sum_{j=0..3} L[j] * sum_p eqx[p] * sl[8p + 4*t + j].
            const auto z = F.base_acc();
            typename Field::BaseAcc acc[4] = {z, z, z, z};
            const corner_t off = 4 * rd.t;
            for (corner_t p = 0; p < rd.nfull; ++p) {
              const Elt& eqp = eqx[p];
              const auto* srow = sl + 8 * p + off;
              F.mac_base(acc[0], eqp, srow[0]);
              F.mac_base(acc[1], eqp, srow[1]);
              F.mac_base(acc[2], eqp, srow[2]);
              F.mac_base(acc[3], eqp, srow[3]);
            }
            auto m = Mac::zero(F);
            for (size_t j = 0; j < 4; ++j) {
              Mac::mac(m, L[j], F.reduce_base(acc[j]), F);
            }
            F.add(s.ht, F.mulf(v, Mac::reduce(m, F)));
            handled = true;
          } else if (r == l && sr != nullptr) {
            // Squaring in characteristic 2: (sum L[j] s[j])^2 = sum L[j]^2 s[j]^2.
            const auto& B = F.base_field();
            const auto z = F.base_acc();
            typename Field::BaseAcc at[4] = {z, z, z, z};
            typename Field::BaseAcc a2[4] = {z, z, z, z};
            const corner_t off = 4 * rd.t;
            for (corner_t p = 0; p < rd.nfull; ++p) {
              const Elt& eqp = eqx[p];
              const auto* s0 = sr + 8 * p;
              const auto* s1 = s0 + 4;
              const auto* st_src = s0 + off;
              for (size_t j = 0; j < 4; ++j) {
                F.mac_base(at[j], eqp, B.mulf(st_src[j], st_src[j]));
                const auto d = B.addf(s0[j], s1[j]);
                F.mac_base(a2[j], eqp, B.mulf(d, d));
              }
            }
            auto mt = Mac::zero(F), m2 = Mac::zero(F);
            for (size_t j = 0; j < 4; ++j) {
              const Elt Lsq = F.mulf(L[j], L[j]);
              Mac::mac(mt, Lsq, F.reduce_base(at[j]), F);
              Mac::mac(m2, Lsq, F.reduce_base(a2[j]), F);
            }
            F.add(s.ht, F.mulf(v, Mac::reduce(mt, F)));
            F.add(s.h2, F.mulf(v, Mac::reduce(m2, F)));
            handled = true;
          }
        }
        if (!handled) {
          auto st = Mac::zero(F), s2 = Mac::zero(F);
          for (corner_t p = 0; p < rd.nfull; ++p) {
            const Elt x0 = entry(r, 2 * p), x1 = entry(r, 2 * p + 1);
            const Elt y0 = entry(l, 2 * p), y1 = entry(l, 2 * p + 1);
            Mac::mac(st, eqx[p],
                     F.mulf(rd.t == 0 ? x0 : x1, rd.t == 0 ? y0 : y1), F);
            Mac::mac(s2, eqx[p], F.mulf(F.subf(x1, x0), F.subf(y1, y0)), F);
          }
          F.add(s.ht, F.mulf(v, Mac::reduce(st, F)));
          F.add(s.h2, F.mulf(v, Mac::reduce(s2, F)));
        }
      }
      const corner_t c = 2 * rd.nfull;
      if (c < rd.n0) {
        last_pair(rd, entry(r, c), entry(r, c + 1), entry(l, c),
                  entry(l, c + 1), v, s, F);
      }
    }
    const Elt rnd = end_round(pr, pad, ts, ly, 2, rd, s, claim, F);
    bnd.q[2] = rnd;
    EQ->bind(rnd, F);
  }

  // The fourth copy round in characteristic two (logc >= 4), directly from the
  // packed input W and challenges (R0, R1, R2): 16 copies per pure pair.
  // ChiRows use the polarized 32-bucket bit-level kernel (zero field muls in
  // the inner loop); residual terms use a 256-entry L1 table over 8 bits.
  template <class Crypto>
  void round3(Proof<Field>* pr, const Proof<Field>* pad,
              TranscriptSumcheck<Field, Crypto>& ts, bindings& bnd, size_t ly,
              corner_t nc, Eqs<Field>* EQ, HQuad<Field>* EQUAD,
              const PackedLayer& W, const std::vector<ChiRow>& chi_rows,
              const std::vector<index_t>& rem_terms, const Elt& r0,
              const Elt& r1, const Elt& r2, std::vector<Elt>& eqx, Elt& claim,
              const Field& F) {
    static_assert(Field::kCharacteristicTwo,
                  "round3 packed path requires characteristic two");
    const Round rd = begin_round(*EQ, 3, nc, bnd.q[3], eqx, F);
    const corner_t n0 = W.n0();
    const Elt zero = F.zero(), one = F.one();
    const Elt s0 = F.subf(one, r0), s1 = F.subf(one, r1), s2 = F.subf(one, r2);
    const Elt L2[4] = {F.mulf(s0, s1), F.mulf(r0, s1), F.mulf(s0, r1),
                       F.mulf(r0, r1)};
    const Elt L[8] = {F.mulf(L2[0], s2), F.mulf(L2[1], s2), F.mulf(L2[2], s2),
                      F.mulf(L2[3], s2), F.mulf(L2[0], r2), F.mulf(L2[1], r2),
                      F.mulf(L2[2], r2), F.mulf(L2[3], r2)};
    Elt table256[256];
    table256[0] = zero;
    for (size_t bit = 0; bit < 8; ++bit) {
      const size_t step = size_t(1) << bit;
      for (size_t k = 0; k < step; ++k) {
        table256[k + step] = F.addf(table256[k], L[bit]);
      }
    }
    const bool w0_ones = is_all_ones_bits(W, 0, 16 * rd.nfull);

    auto entry = [&](corner_t i, corner_t e) {
      if (8 * e >= n0) return zero;
      if (const uint64_t* b = W.bits(i)) {
        return table256[(b[e / 8] >> (8 * (e % 8))) & 255];
      }
      if constexpr (HasBaseAcc<Field>::value) {
        if (const auto* sb = W.base(i)) {
          auto acc = F.base_acc();
          for (size_t j = 0; j < 8 && 8 * e + j < n0; ++j) {
            F.mac_base(acc, L[j], sb[8 * e + j]);
          }
          return F.reduce_base(acc);
        }
      }
      const auto f = W.full(i);
      auto acc = Mac::zero(F);
      for (size_t j = 0; j < 8 && 8 * e + j < n0; ++j) {
        Mac::mac(acc, L[j], f[8 * e + j], F);
      }
      return Mac::reduce(acc, F);
    };

    Sums s{zero, zero, zero, zero, zero};
    if (!chi_rows.empty()) {
      chi_rows_packed<8>(chi_rows, W, rd, eqx, L, s, F);
      const corner_t c = 2 * rd.nfull;
      if (c < rd.n0) chi_rows_last_pair(chi_rows, rd, c, entry, s, F);
    }
    for (index_t i : rem_terms) {
      const corner_t r(EQUAD->hc_[i].h[0]);
      const corner_t l(EQUAD->hc_[i].h[1]);
      const Elt& v = EQUAD->vc_[i].v;
      const uint64_t* br = W.bits(r);
      const uint64_t* bl = W.bits(l);
      if (r == 0 && w0_ones && bl != nullptr) {
        Elt cls_lo[16], cls_hi[16];
        for (size_t k = 0; k < 16; ++k) {
          cls_lo[k] = zero;
          cls_hi[k] = zero;
        }
        for (corner_t p = 0; p < rd.nfull; ++p) {
          const uint8_t byte = static_cast<uint8_t>(
              (bl[p / 4] >> (16 * (p % 4) + 8 * rd.t)) & 255);
          F.add(cls_lo[byte & 15], eqx[p]);
          F.add(cls_hi[byte >> 4], eqx[p]);
        }
        Elt h[8] = {zero, zero, zero, zero, zero, zero, zero, zero};
        fold16(cls_lo, h[0], h[1], h[2], h[3], F);
        fold16(cls_hi, h[4], h[5], h[6], h[7], F);
        auto acc = Mac::zero(F);
        for (size_t j = 0; j < 8; ++j) Mac::mac(acc, L[j], h[j], F);
        F.add(s.ht, F.mulf(v, Mac::reduce(acc, F)));
      } else if (br != nullptr && bl != nullptr) {
        auto st = Mac::zero(F), s2 = Mac::zero(F);
        for (corner_t p = 0; p < rd.nfull; ++p) {
          const unsigned sh = static_cast<unsigned>(16 * (p % 4));
          const uint16_t wr = static_cast<uint16_t>((br[p / 4] >> sh) & 0xffff);
          const uint16_t wl = static_cast<uint16_t>((bl[p / 4] >> sh) & 0xffff);
          const uint8_t r0b = wr & 255, r1b = wr >> 8;
          const uint8_t l0b = wl & 255, l1b = wl >> 8;
          const Elt& eqp = eqx[p];
          Mac::mac(st, eqp,
                   F.mulf(table256[rd.t == 0 ? r0b : r1b],
                          table256[rd.t == 0 ? l0b : l1b]),
                   F);
          Mac::mac(s2, eqp, F.mulf(table256[r0b ^ r1b], table256[l0b ^ l1b]),
                   F);
        }
        F.add(s.ht, F.mulf(v, Mac::reduce(st, F)));
        F.add(s.h2, F.mulf(v, Mac::reduce(s2, F)));
      } else {
        bool handled = false;
        if constexpr (HasBaseAcc<Field>::value) {
          const auto* sr = W.base(r);
          const auto* sl = W.base(l);
          if (r == 0 && w0_ones && sl != nullptr) {
            const auto z = F.base_acc();
            typename Field::BaseAcc acc[8] = {z, z, z, z, z, z, z, z};
            const corner_t off = 8 * rd.t;
            for (corner_t p = 0; p < rd.nfull; ++p) {
              const Elt& eqp = eqx[p];
              const auto* srow = sl + 16 * p + off;
              for (size_t j = 0; j < 8; ++j) F.mac_base(acc[j], eqp, srow[j]);
            }
            auto m = Mac::zero(F);
            for (size_t j = 0; j < 8; ++j) {
              Mac::mac(m, L[j], F.reduce_base(acc[j]), F);
            }
            F.add(s.ht, F.mulf(v, Mac::reduce(m, F)));
            handled = true;
          } else if (r == l && sr != nullptr) {
            const auto& B = F.base_field();
            const auto z = F.base_acc();
            typename Field::BaseAcc at[8] = {z, z, z, z, z, z, z, z};
            typename Field::BaseAcc a2[8] = {z, z, z, z, z, z, z, z};
            const corner_t off = 8 * rd.t;
            for (corner_t p = 0; p < rd.nfull; ++p) {
              const Elt& eqp = eqx[p];
              const auto* s0p = sr + 16 * p;
              const auto* s1p = s0p + 8;
              const auto* st_src = s0p + off;
              for (size_t j = 0; j < 8; ++j) {
                F.mac_base(at[j], eqp, B.mulf(st_src[j], st_src[j]));
                const auto d = B.addf(s0p[j], s1p[j]);
                F.mac_base(a2[j], eqp, B.mulf(d, d));
              }
            }
            auto mt = Mac::zero(F), m2 = Mac::zero(F);
            for (size_t j = 0; j < 8; ++j) {
              const Elt Lsq = F.mulf(L[j], L[j]);
              Mac::mac(mt, Lsq, F.reduce_base(at[j]), F);
              Mac::mac(m2, Lsq, F.reduce_base(a2[j]), F);
            }
            F.add(s.ht, F.mulf(v, Mac::reduce(mt, F)));
            F.add(s.h2, F.mulf(v, Mac::reduce(m2, F)));
            handled = true;
          }
        }
        if (!handled) {
          auto st = Mac::zero(F), s2 = Mac::zero(F);
          for (corner_t p = 0; p < rd.nfull; ++p) {
            const Elt x0 = entry(r, 2 * p), x1 = entry(r, 2 * p + 1);
            const Elt y0 = entry(l, 2 * p), y1 = entry(l, 2 * p + 1);
            Mac::mac(st, eqx[p],
                     F.mulf(rd.t == 0 ? x0 : x1, rd.t == 0 ? y0 : y1), F);
            Mac::mac(s2, eqx[p], F.mulf(F.subf(x1, x0), F.subf(y1, y0)), F);
          }
          F.add(s.ht, F.mulf(v, Mac::reduce(st, F)));
          F.add(s.h2, F.mulf(v, Mac::reduce(s2, F)));
        }
      }
      const corner_t c = 2 * rd.nfull;
      if (c < rd.n0) {
        last_pair(rd, entry(r, c), entry(r, c + 1), entry(l, c),
                  entry(l, c + 1), v, s, F);
      }
    }
    const Elt rnd = end_round(pr, pad, ts, ly, 3, rd, s, claim, F);
    bnd.q[3] = rnd;
    EQ->bind(rnd, F);
  }

  // round1() for bit or base-coordinate wires R and L in odd
  // characteristic: the coefficients are products in the base field, and
  // E[p] times them is summed before its reduction (MacOf). False (nothing
  // done) otherwise.
  static bool round1_base(corner_t r, corner_t l, bool r_one,
                          const PackedLayer& W, const Round& rd,
                          const std::vector<Elt>& eqx, Elt h[2][3],
                          const Field& F) {
    if constexpr (!Coords::kOn ||
                  (Field::kCharacteristicTwo && !HasBaseAcc<Field>::value)) {
      return false;
    } else {
      using Scalar = typename Coords::Scalar;
      const auto& B = F.base_field();
      if (!W.in_base(r) || !W.in_base(l)) return false;
      const uint64_t* br = W.bits(r);
      const uint64_t* bl = W.bits(l);
      const Scalar* sr = W.base(r);
      const Scalar* sl = W.base(l);
      const Scalar value[2] = {B.zero(), B.one()};
      if constexpr (HasBaseAcc<Field>::value) {
        if (r_one && sl != nullptr) {
          // Wire R is constant 1: h[0][2] == 0 and h[1][*] == 0.
          auto a0 = F.base_acc(), a1 = F.base_acc();
          const corner_t off = 2 * rd.t;
          for (corner_t p = 0; p < rd.nfull; ++p) {
            const Scalar w0 = sl[4 * p + off], w1 = sl[4 * p + off + 1];
            F.mac_base(a0, eqx[p], w0);
            F.mac_base(a1, eqx[p], B.subf(w1, w0));
          }
          h[0][0] = F.reduce_base(a0);
          h[0][1] = F.reduce_base(a1);
          return true;
        }
      }
      // a, d at entry 2p + T, and the differences da, dd.
      struct Coef {
        Scalar a, d, da, dd;
      };
      auto coef = [&](const uint64_t* b, const Scalar* s, corner_t c) {
        Scalar w[4];
        for (size_t k = 0; k < 4; ++k) {
          w[k] = b != nullptr ? value[(b[(c + k) / 64] >> ((c + k) % 64)) & 1]
                              : s[c + k];
        }
        const Scalar d0 = B.subf(w[1], w[0]), d1 = B.subf(w[3], w[2]);
        return Coef{rd.t == 0 ? w[0] : w[2], rd.t == 0 ? d0 : d1,
                    B.subf(w[2], w[0]), B.subf(d1, d0)};
      };
      if constexpr (HasBaseAcc<Field>::value) {
        const auto z = F.base_acc();
        typename Field::BaseAcc a[2][3] = {{z, z, z}, {z, z, z}};
        for (corner_t p = 0; p < rd.nfull; ++p) {
          const Coef x = coef(br, sr, 4 * p), y = coef(bl, sl, 4 * p);
          F.mac_base(a[0][0], eqx[p], B.mulf(x.a, y.a));
          F.mac_base(a[0][1], eqx[p],
                     B.addf(B.mulf(x.a, y.d), B.mulf(x.d, y.a)));
          F.mac_base(a[0][2], eqx[p], B.mulf(x.d, y.d));
          F.mac_base(a[1][0], eqx[p], B.mulf(x.da, y.da));
          F.mac_base(a[1][1], eqx[p],
                     B.addf(B.mulf(x.da, y.dd), B.mulf(x.dd, y.da)));
          F.mac_base(a[1][2], eqx[p], B.mulf(x.dd, y.dd));
        }
        for (size_t k = 0; k < 2; ++k) {
          for (size_t j = 0; j < 3; ++j) h[k][j] = F.reduce_base(a[k][j]);
        }
      } else {
        const auto z = Mac::zero(F);
        typename Mac::Acc a[2][3] = {{z, z, z}, {z, z, z}};
        for (corner_t p = 0; p < rd.nfull; ++p) {
          const Coef x = coef(br, sr, 4 * p), y = coef(bl, sl, 4 * p);
          Mac::mac(a[0][0], eqx[p], B.mulf(x.a, y.a), F);
          Mac::mac(a[0][1], eqx[p],
                   B.addf(B.mulf(x.a, y.d), B.mulf(x.d, y.a)), F);
          Mac::mac(a[0][2], eqx[p], B.mulf(x.d, y.d), F);
          Mac::mac(a[1][0], eqx[p], B.mulf(x.da, y.da), F);
          Mac::mac(a[1][1], eqx[p],
                   B.addf(B.mulf(x.da, y.dd), B.mulf(x.dd, y.da)), F);
          Mac::mac(a[1][2], eqx[p], B.mulf(x.dd, y.dd), F);
        }
        for (size_t k = 0; k < 2; ++k) {
          for (size_t j = 0; j < 3; ++j) h[k][j] = Mac::reduce(a[k][j], F);
        }
      }
      return true;
    }
  }

  // round1() for any wires R and L, with the entries as elements (ENTRY):
  // H[0][0] and H[1][0] are the sums, the other coefficients zero.
  template <class Entry>
  static void round1_full(corner_t r, corner_t l, const Round& rd,
                          const std::vector<Elt>& eqx, const Entry& entry,
                          Elt h[2][3], const Field& F) {
    auto st = Mac::zero(F), s2 = Mac::zero(F);
    for (corner_t p = 0; p < rd.nfull; ++p) {
      const Elt x0 = entry(r, 2 * p), x1 = entry(r, 2 * p + 1);
      const Elt y0 = entry(l, 2 * p), y1 = entry(l, 2 * p + 1);
      Mac::mac(st, eqx[p], F.mulf(rd.t == 0 ? x0 : x1, rd.t == 0 ? y0 : y1),
               F);
      Mac::mac(s2, eqx[p], F.mulf(F.subf(x1, x0), F.subf(y1, y0)), F);
    }
    h[0][0] = Mac::reduce(st, F);
    h[1][0] = Mac::reduce(s2, F);
  }

  // Binds the first two copy variables of W into WORK (not upstream), storing
  // only the NUSED wires referenced by EQUAD (indexed by WIRE_SLOT).
  static void bind2(const PackedLayer& W, const Elt& r0, const Elt& r1,
                    const std::vector<corner_t>& wire_slot, corner_t nused,
                    Dense<Field>* work, const Field& F) {
    const corner_t n0 = W.n0(), nq = (n0 + 3) / 4;
    check(work->v_.size() >= nq * nused, "work buffer too small");
    work->n0_ = nq;
    work->n1_ = nused;
    const Elt one = F.one();
    const Elt s0 = F.subf(one, r0), s1 = F.subf(one, r1);
    const Elt L[4] = {F.mulf(s0, s1), F.mulf(r0, s1), F.mulf(s0, r1),
                      F.mulf(r0, r1)};
    Elt table[16];
    table[0] = F.zero();
    for (size_t bit = 0; bit < 4; ++bit) {
      const size_t step = size_t(1) << bit;
      for (size_t k = 0; k < step; ++k) {
        table[k + step] = F.addf(table[k], L[bit]);
      }
    }
    for (corner_t i = 0; i < W.n1(); ++i) {
      const corner_t slot = wire_slot[i];
      if (slot == kUnusedWire) continue;
      Elt* x = &work->v_[nq * slot];
      if (const uint64_t* b = W.bits(i)) {
        for (corner_t k = 0; k < nq; ++k) {
          const corner_t c = 4 * k;
          x[k] = table[(b[c / 64] >> (c % 64)) & 15];
        }
        continue;
      }
      if constexpr (Coords::kOn && !Field::kCharacteristicTwo) {
        if (const auto* sb = W.base(i)) {
          for (corner_t k = 0; k < nq; ++k) {
            auto a = Mac::zero(F);
            for (size_t j = 0; j < 4 && 4 * k + j < n0; ++j) {
              Mac::mac(a, L[j], sb[4 * k + j], F);
            }
            x[k] = Mac::reduce(a, F);
          }
          continue;
        }
      }
      const auto f = W.full(i);
      for (corner_t k = 0; k < nq; ++k) {
        x[k] = F.zero();
        for (size_t j = 0; j < 4 && 4 * k + j < n0; ++j) {
          F.add(x[k], F.mulf(L[j], f[4 * k + j]));
        }
      }
    }
  }

  // Binds the first three copy variables of W into WORK (1/8 of the copies),
  // storing only the NUSED wires referenced by EQUAD. Each bit wire indexes a
  // 256-entry table by byte with zero field multiplications.
  static void bind3(const PackedLayer& W, const Elt& r0, const Elt& r1,
                    const Elt& r2, const std::vector<corner_t>& wire_slot,
                    corner_t nused, Dense<Field>* work, const Field& F) {
    const corner_t n0 = W.n0(), ne = (n0 + 7) / 8;
    check(work->v_.size() >= ne * nused, "work buffer too small");
    work->n0_ = ne;
    work->n1_ = nused;
    const Elt one = F.one();
    const Elt s0 = F.subf(one, r0), s1 = F.subf(one, r1), s2 = F.subf(one, r2);
    const Elt L2[4] = {F.mulf(s0, s1), F.mulf(r0, s1), F.mulf(s0, r1),
                       F.mulf(r0, r1)};
    const Elt L[8] = {F.mulf(L2[0], s2), F.mulf(L2[1], s2), F.mulf(L2[2], s2),
                      F.mulf(L2[3], s2), F.mulf(L2[0], r2), F.mulf(L2[1], r2),
                      F.mulf(L2[2], r2), F.mulf(L2[3], r2)};
    Elt table[256];
    table[0] = F.zero();
    for (size_t bit = 0; bit < 8; ++bit) {
      const size_t step = size_t(1) << bit;
      for (size_t k = 0; k < step; ++k) {
        table[k + step] = F.addf(table[k], L[bit]);
      }
    }
    for (corner_t i = 0; i < W.n1(); ++i) {
      const corner_t slot = wire_slot[i];
      if (slot == kUnusedWire) continue;
      Elt* x = &work->v_[ne * slot];
      if (const uint64_t* b = W.bits(i)) {
        for (corner_t k = 0; k < ne; ++k) {
          x[k] = table[(b[k / 8] >> (8 * (k % 8))) & 255];
        }
        continue;
      }
      if constexpr (HasBaseAcc<Field>::value) {
        if (const auto* sb = W.base(i)) {
          for (corner_t k = 0; k < ne; ++k) {
            auto acc = F.base_acc();
            for (size_t j = 0; j < 8 && 8 * k + j < n0; ++j) {
              F.mac_base(acc, L[j], sb[8 * k + j]);
            }
            x[k] = F.reduce_base(acc);
          }
          continue;
        }
      }
      const auto f = W.full(i);
      for (corner_t k = 0; k < ne; ++k) {
        auto acc = Mac::zero(F);
        for (size_t j = 0; j < 8 && 8 * k + j < n0; ++j) {
          Mac::mac(acc, L[j], f[8 * k + j], F);
        }
        x[k] = Mac::reduce(acc, F);
      }
    }
  }

  // Binds the first four copy variables of W into WORK (1/16 of the copies),
  // storing only the NUSED wires referenced by EQUAD. Each bit wire combines
  // two 256-entry L1 tables (one XOR per 16 copies, zero field muls).
  static void bind4(const PackedLayer& W, const Elt& r0, const Elt& r1,
                    const Elt& r2, const Elt& r3,
                    const std::vector<corner_t>& wire_slot, corner_t nused,
                    Dense<Field>* work, const Field& F) {
    const corner_t n0 = W.n0(), ne = (n0 + 15) / 16;
    check(work->v_.size() >= ne * nused, "work buffer too small");
    work->n0_ = ne;
    work->n1_ = nused;
    const Elt one = F.one();
    const Elt s0 = F.subf(one, r0), s1 = F.subf(one, r1), s2 = F.subf(one, r2),
              s3 = F.subf(one, r3);
    const Elt L2[4] = {F.mulf(s0, s1), F.mulf(r0, s1), F.mulf(s0, r1),
                       F.mulf(r0, r1)};
    const Elt L3[8] = {F.mulf(L2[0], s2), F.mulf(L2[1], s2), F.mulf(L2[2], s2),
                       F.mulf(L2[3], s2), F.mulf(L2[0], r2), F.mulf(L2[1], r2),
                       F.mulf(L2[2], r2), F.mulf(L2[3], r2)};
    Elt L[16];
    for (size_t j = 0; j < 8; ++j) {
      L[j] = F.mulf(L3[j], s3);
      L[j + 8] = F.mulf(L3[j], r3);
    }
    Elt tlo[256], thi[256];
    tlo[0] = F.zero();
    thi[0] = F.zero();
    for (size_t bit = 0; bit < 8; ++bit) {
      const size_t step = size_t(1) << bit;
      for (size_t k = 0; k < step; ++k) {
        tlo[k + step] = F.addf(tlo[k], L[bit]);
        thi[k + step] = F.addf(thi[k], L[bit + 8]);
      }
    }
    for (corner_t i = 0; i < W.n1(); ++i) {
      const corner_t slot = wire_slot[i];
      if (slot == kUnusedWire) continue;
      Elt* x = &work->v_[ne * slot];
      if (const uint64_t* b = W.bits(i)) {
        for (corner_t k = 0; k < ne; ++k) {
          const uint16_t u =
              static_cast<uint16_t>((b[k / 4] >> (16 * (k % 4))) & 0xffff);
          x[k] = F.addf(tlo[u & 255], thi[u >> 8]);
        }
        continue;
      }
      if constexpr (HasBaseAcc<Field>::value) {
        if (const auto* sb = W.base(i)) {
          for (corner_t k = 0; k < ne; ++k) {
            auto acc = F.base_acc();
            for (size_t j = 0; j < 16 && 16 * k + j < n0; ++j) {
              F.mac_base(acc, L[j], sb[16 * k + j]);
            }
            x[k] = F.reduce_base(acc);
          }
          continue;
        }
      }
      const auto f = W.full(i);
      for (corner_t k = 0; k < ne; ++k) {
        auto acc = Mac::zero(F);
        for (size_t j = 0; j < 16 && 16 * k + j < n0; ++j) {
          Mac::mac(acc, L[j], f[16 * k + j], F);
        }
        x[k] = Mac::reduce(acc, F);
      }
    }
  }

  // The binding of layer_packed() for wire I of W kept by base coordinates
  // S, in a field of odd characteristic (not upstream): X[p] = S[2p] + R
  // (S[2p + 1] - S[2p]), with S[n0] = 0, by products of R and base
  // elements. False (nothing done) otherwise.
  static bool bind_base(const Elt& R, const PackedLayer& W, corner_t i,
                        Elt* x, const Field& F) {
    if constexpr (!Coords::kOn || Field::kCharacteristicTwo) {
      return false;
    } else {
      const auto* s = W.base(i);
      if (s == nullptr) return false;
      const auto& B = F.base_field();
      const corner_t n0 = W.n0();
      for (corner_t c = 0; c < n0; c += 2) {
        if (c + 1 < n0) {
          x[c / 2] = F.mulf(R, B.subf(s[c + 1], s[c]));
          F.add(x[c / 2], F.of_scalar(s[c]));
        } else {
          x[c / 2] = F.subf(F.of_scalar(s[c]), F.mulf(R, s[c]));
        }
      }
      return true;
    }
  }

  // The pure pairs of the first round (layer_packed) for bit wires R and L:
  // HT += sum_p E[p] W[r](T) W[l](T) and H2 += sum_p E[p] dW[r] dW[l].
  // In characteristic two, computes 32-pair bitmasks per word and skips zero
  // masks (including all H2 work when R_ONE is true). False if a wire is not
  // a bit wire.
  static bool bit_pairs(corner_t r, corner_t l, bool r_one,
                        const PackedLayer& W, const Round& rd,
                        const std::vector<Elt>& eqx, Elt& ht, Elt& h2,
                        const Field& F) {
    const uint64_t* br = W.bits(r);
    const uint64_t* bl = W.bits(l);
    if (br == nullptr || bl == nullptr) return false;
    if constexpr (Field::kCharacteristicTwo) {
      constexpr uint64_t kEven = 0x5555555555555555u;
      if (r_one) {
        for (corner_t p0 = 0; p0 < rd.nfull; p0 += 32) {
          uint64_t mt = (bl[p0 / 32] >> rd.t) & kEven;
          const corner_t np = std::min<corner_t>(32, rd.nfull - p0);
          if (np < 32) mt &= (uint64_t(1) << (2 * np)) - 1;
          while (mt != 0) {
            const unsigned b = static_cast<unsigned>(__builtin_ctzll(mt));
            F.add(ht, eqx[p0 + (b >> 1)]);
            mt &= mt - 1;
          }
        }
        return true;
      }
      Elt cls[4] = {F.zero(), F.zero(), F.zero(), F.zero()};
      for (corner_t p0 = 0; p0 < rd.nfull; p0 += 32) {
        const uint64_t wr = br[p0 / 32], wl = bl[p0 / 32];
        const uint64_t r0 = wr & kEven, r1 = (wr >> 1) & kEven;
        const uint64_t l0 = wl & kEven, l1 = (wl >> 1) & kEven;
        uint64_t mt = rd.t == 0 ? (r0 & l0) : (r1 & l1);
        uint64_t m2 = (r0 ^ r1) & (l0 ^ l1);
        const corner_t np = std::min<corner_t>(32, rd.nfull - p0);
        if (np < 32) {
          const uint64_t keep = (uint64_t(1) << (2 * np)) - 1;
          mt &= keep;
          m2 &= keep;
        }
        uint64_t active = mt | m2;
        while (active != 0) {
          const unsigned b = static_cast<unsigned>(__builtin_ctzll(active));
          const size_t idx = ((mt >> b) & 1) | (((m2 >> b) & 1) << 1);
          F.add(cls[idx], eqx[p0 + (b >> 1)]);
          active &= active - 1;
        }
      }
      F.add(ht, F.addf(cls[1], cls[3]));
      F.add(h2, F.addf(cls[2], cls[3]));
      return true;
    }
    Elt cls[16];
    for (Elt& x : cls) x = F.zero();
    for (corner_t p = 0; p < rd.nfull; ++p) {
      const corner_t c = 2 * p;  // c and c + 1 are in one word
      const size_t k = ((br[c / 64] >> (c % 64)) & 3) |
                       (((bl[c / 64] >> (c % 64)) & 3) << 2);
      F.add(cls[k], eqx[p]);
    }
    // k = r0 | r1 << 1 | l0 << 2 | l1 << 3.
    for (size_t k = 0; k < 16; ++k) {
      if (((k >> rd.t) & (k >> (2 + rd.t)) & 1) != 0) F.add(ht, cls[k]);
      const int d = (int((k >> 1) & 1) - int(k & 1)) *
                    (int((k >> 3) & 1) - int((k >> 2) & 1));
      if (d == 1) F.add(h2, cls[k]);
      if (d == -1) F.sub(h2, cls[k]);
    }
    return true;
  }

  // bit_pairs() when both wires are bits or kept by base coordinates (not
  // upstream): the products W[r] W[l] in the base field (Fq for Fq^12), and
  // E[p] times a base element (K base multiplications instead of K^2).
  // False (nothing done) if the field has no base coordinates or a wire is
  // outside its base field.
  static bool base_pairs(corner_t r, corner_t l, bool r_one,
                         const PackedLayer& W, const Round& rd,
                         const std::vector<Elt>& eqx, Elt& ht, Elt& h2,
                         const Field& F) {
    using Coords = BaseCoordinates<Field>;
    if constexpr (!Coords::kOn ||
                  (Field::kCharacteristicTwo && !HasBaseAcc<Field>::value)) {
      return false;
    } else {
      using Scalar = typename Coords::Scalar;
      const auto& B = F.base_field();
      const uint64_t* br = W.bits(r);
      const uint64_t* bl = W.bits(l);
      const Scalar* sr = W.base(r);
      const Scalar* sl = W.base(l);
      if ((br == nullptr && sr == nullptr) || (bl == nullptr && sl == nullptr)) {
        return false;
      }
      const Scalar value[2] = {B.zero(), B.one()};
      auto at = [&](const uint64_t* b, const Scalar* s, corner_t c) {
        return b != nullptr ? value[(b[c / 64] >> (c % 64)) & 1] : s[c];
      };
      if constexpr (HasBaseAcc<Field>::value) {
        if (r_one && sl != nullptr) {
          auto st = F.base_acc();
          for (corner_t p = 0; p < rd.nfull; ++p) {
            F.mac_base(st, eqx[p], sl[2 * p + rd.t]);
          }
          F.add(ht, F.reduce_base(st));
          return true;
        }
        auto st = F.base_acc(), s2 = F.base_acc();
        for (corner_t p = 0; p < rd.nfull; ++p) {
          const corner_t c = 2 * p;
          const Scalar r0 = at(br, sr, c), r1 = at(br, sr, c + 1);
          const Scalar l0 = at(bl, sl, c), l1 = at(bl, sl, c + 1);
          const Scalar pt = B.mulf(rd.t == 0 ? r0 : r1, rd.t == 0 ? l0 : l1);
          const Scalar p2 = B.mulf(B.subf(r1, r0), B.subf(l1, l0));
          F.mac_base(st, eqx[p], pt);
          F.mac_base(s2, eqx[p], p2);
        }
        F.add(ht, F.reduce_base(st));
        F.add(h2, F.reduce_base(s2));
      } else {
        auto st = Mac::zero(F), s2 = Mac::zero(F);
        for (corner_t p = 0; p < rd.nfull; ++p) {
          const corner_t c = 2 * p;
          const Scalar r0 = at(br, sr, c), r1 = at(br, sr, c + 1);
          const Scalar l0 = at(bl, sl, c), l1 = at(bl, sl, c + 1);
          const Scalar pt = B.mulf(rd.t == 0 ? r0 : r1, rd.t == 0 ? l0 : l1);
          const Scalar p2 = B.mulf(B.subf(r1, r0), B.subf(l1, l0));
          Mac::mac(st, eqx[p], pt, F);
          Mac::mac(s2, eqx[p], p2, F);
        }
        F.add(ht, Mac::reduce(st, F));
        F.add(h2, Mac::reduce(s2, F));
      }
      return true;
    }
  }

  // The pure pairs of the first round for any wires R and L. A bit wire
  // selects the other factor, without a multiplication.
  static void full_pairs(corner_t r, corner_t l, const PackedLayer& W,
                         const Round& rd, const std::vector<Elt>& eqx,
                         Elt& ht, Elt& h2, const Field& F) {
    const uint64_t* br = W.bits(r);
    const uint64_t* bl = W.bits(l);
    if (br != nullptr || bl != nullptr) {
      // One bit wire B and one full wire X: B(T) X(T) and dB dX, with dB in
      // {-1, 0, 1}.
      const uint64_t* b = br != nullptr ? br : bl;
      const auto x = br != nullptr ? W.full(l) : W.full(r);
      auto st = Mac::zero(F), s2 = Mac::zero(F);
      for (corner_t p = 0; p < rd.nfull; ++p) {
        const corner_t c = 2 * p;
        const size_t b0 = (b[c / 64] >> (c % 64)) & 1;
        const size_t b1 = (b[c / 64] >> (c % 64 + 1)) & 1;
        const Elt x0 = x[c], x1 = x[c + 1];
        const Elt dx = F.subf(x1, x0);
        const Elt pick[2] = {F.zero(), rd.t == 0 ? x0 : x1};
        const Elt diff[3] = {F.negf(dx), F.zero(), dx};
        Mac::mac(st, eqx[p], pick[rd.t == 0 ? b0 : b1], F);
        Mac::mac(s2, eqx[p], diff[1 + b1 - b0], F);
      }
      F.add(ht, Mac::reduce(st, F));
      F.add(h2, Mac::reduce(s2, F));
      return;
    }
    const auto a = W.full(r);
    const auto b = W.full(l);
    auto st = Mac::zero(F), s2 = Mac::zero(F);
    for (corner_t p = 0; p < rd.nfull; ++p) {
      const corner_t c = 2 * p;
      const Elt a0 = a[c], a1 = a[c + 1], b0 = b[c], b1 = b[c + 1];
      Mac::mac(st, eqx[p], F.mulf(rd.t == 0 ? a0 : a1, rd.t == 0 ? b0 : b1),
               F);
      Mac::mac(s2, eqx[p], F.mulf(F.subf(a1, a0), F.subf(b1, b0)), F);
    }
    F.add(ht, Mac::reduce(st, F));
    F.add(h2, Mac::reduce(s2, F));
  }

  template <class Crypto>
  Elt /*R*/ round_c(Proof<Field>* pr, const Proof<Field>* pad,
                    TranscriptSumcheck<Field, Crypto>& ts, size_t layer,
                    size_t round, CPoly poly, const Field& F) {
    check(round < Proof<Field>::kMaxBindings, "round < kMaxBindings");

    if (pad) {
      poly.sub(pad->l[layer].cp[round], F);
    }

    pr->l[layer].cp[round] = poly;
    return ts.round(poly);
  }

  template <class Crypto>
  Elt /*R*/ round_h(Proof<Field>* pr, const Proof<Field>* pad,
                    TranscriptSumcheck<Field, Crypto>& ts, size_t layer,
                    size_t hand, size_t round, WPoly poly, const Field& F) {
    check(round < Proof<Field>::kMaxBindings, "round < kMaxBindings");
    if (pad) {
      poly.sub(pad->l[layer].hp[hand][round], F);
    }
    pr->l[layer].hp[hand][round] = poly;
    return ts.round(poly);
  }

  template <class Crypto>
  void end_layer(Proof<Field>* pr, const Proof<Field>* pad,
                 TranscriptSumcheck<Field, Crypto>& ts, size_t layer,
                 const Elt wc[2], const Field& F) {
    Elt tt[2] = {wc[0], wc[1]};
    if (pad) {
      F.sub(tt[0], pad->l[layer].wc[0]);
      F.sub(tt[1], pad->l[layer].wc[1]);
    }

    pr->l[layer].wc[0] = tt[0];
    pr->l[layer].wc[1] = tt[1];

    ts.write(tt, 1, 2);
  }

  CPoly cpoly_at_dense(const Dense<Field>* D, corner_t p0, corner_t p1,
                       const Field& F) {
    auto tmp = FCPoly::extend(D->t2_at_corners(p0, p1, F), F);
    return CPoly(tmp);
  }

  WPoly wpoly_at_dense(const Dense<Field>* D, corner_t p0, corner_t p1,
                       const Field& F) {
    auto tmp = FWPoly::extend(D->t2_at_corners(p0, p1, F), F);
    return WPoly(tmp);
  }
};
}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_SUMCHECK_PROVER_LAYERS_H_
