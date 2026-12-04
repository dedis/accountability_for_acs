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

#ifndef PRIVACY_PROOFS_ZK_LIB_ZK_ZK_COMMON_H_
#define PRIVACY_PROOFS_ZK_LIB_ZK_ZK_COMMON_H_

#include <algorithm>
#include <array>
#include <cstddef>
#include <type_traits>
#include <vector>

#include "algebra/base_coordinates.h"

#include "arrays/dense.h"
#include "arrays/eq.h"
#include "arrays/eqs.h"
#include "arrays/packed_layer.h"
#include "ligero/ligero_param.h"
#include "random/random.h"
#include "random/transcript.h"
#include "sumcheck/circuit.h"
#include "sumcheck/circuit_id.h"
#include "sumcheck/quad.h"
#include "sumcheck/transcript_sumcheck.h"
#include "util/crypto.h"
#include "util/panic.h"

namespace proofs {

template <class Field>
// ZkCommon
//
// Used by prover and verifier to mimic the checks that the sumcheck verifier
// applies to the sumcheck transcript. The difference is that the transcript
// will now be encrypted with a random pad, and the checks will be verified
// by the Ligero proof system with respect to a hiding commitment scheme.
class ZkCommon {
  using index_t = typename Quad<Field>::index_t;
  using Llc = LigeroLinearConstraint<Field>;
  using Elt = typename Field::Elt;
  using CPoly = typename LayerProof<Field>::CPoly;
  using WPoly = typename LayerProof<Field>::WPoly;
  using FWPoly = typename LayerProof<Field>::FWPoly;
  using FCPoly = typename LayerProof<Field>::FCPoly;

 public:
  // Extra linear constraints A w = b on the committed private witness,
  // supplied by the statement (not upstream). Unit terms (+1 / -1) live in A
  // (LigeroUnitTerm, 12 bytes) and general weighted terms live in LIN
  // (LigeroLinearConstraint); both index rows [0, b.size()). ZkProver and
  // ZkVerifier append the rows after the sumcheck constraints and bind every
  // term and right-hand side into the Fiat-Shamir transcript (extra_hash).
  struct ExtraConstraints {
    std::vector<LigeroUnitTerm> a;
    std::vector<Elt> b;
    std::vector<Llc> lin;
  };

  // True if every row of E is below b.size() and every column is a private
  // input of CIRCUIT (not a pad element).
  static bool extra_valid(const ExtraConstraints& e,
                          const Circuit<Field>& circuit) {
    const size_t nw = num_witness(circuit);
    for (const auto& t : e.a) {
      if (t.c >= e.b.size() || t.w >= nw) return false;
    }
    for (const auto& t : e.lin) {
      if (t.c >= e.b.size() || t.w >= nw) return false;
    }
    return true;
  }

  // Hash of every term and right-hand side of E, written to the transcript
  // in place of Ligero's hash of the constraint matrix. The bytes are
  // hashed 4 KB at a time.
  template <class Crypto = DefaultCrypto>
  static LigeroHashT<Crypto> extra_hash(const ExtraConstraints& e,
                                        const Field& F) {
    typename Crypto::Hash h;
    h.Update8(e.a.size());
    h.Update8(e.b.size());
    uint8_t buf[4096];
    size_t len = 0;
    auto put = [&](size_t n) {
      if (len + n > sizeof(buf)) {
        h.Update(buf, len);
        len = 0;
      }
      len += n;
      return &buf[len - n];
    };
    auto put8 = [&](uint64_t x) {
      uint8_t* p = put(8);
      for (size_t i = 0; i < 8; ++i, x >>= 8) p[i] = x & 0xff;
    };
    for (const auto& t : e.a) {
      put8(t.c);
      put8(t.w);
      *put(1) = t.neg;
    }
    for (const auto& x : e.b) F.to_bytes_field(put(Field::kBytes), x);
    if (!e.lin.empty()) {
      put8(e.lin.size());
      for (const auto& t : e.lin) {
        put8(t.c);
        put8(t.w);
        F.to_bytes_field(put(Field::kBytes), t.k);
      }
    }
    h.Update(buf, len);
    LigeroHashT<Crypto> r;
    h.DigestData(r.bytes);
    return r;
  }

  // Index of private input I (I >= npub_in) of copy C in the committed
  // witness. The witness is laid out wire by wire, copies adjacent, as the
  // prover's input Dense array (not upstream).
  static size_t witness_index(const Circuit<Field>& circuit, size_t i,
                              size_t c) {
    // A copy index >= nc would alias input I + 1 of another copy.
    check(i >= circuit.npub_in && i < circuit.ninputs && c < circuit.nc,
          "witness_index out of range");
    return (i - circuit.npub_in) * circuit.nc + c;
  }

  // Number of committed private inputs over all copies.
  static size_t num_witness(const Circuit<Field>& circuit) {
    if (circuit.gf16_packed_witness) {
      return circuit.npriv_words * circuit.nc;
    }
    return (circuit.ninputs - circuit.npub_in) * circuit.nc;
  }

  // Index of packed GF(2^16) word W of copy C when gf16_packed_witness is set.
  static size_t packed_witness_index(const Circuit<Field>& circuit, size_t w,
                                     size_t c) {
    check(circuit.gf16_packed_witness && w < circuit.npriv_words &&
              c < circuit.nc,
          "packed_witness_index out of range");
    return w * circuit.nc + c;
  }

  // Number of Ligero quadratic constraints for CIRCUIT (not upstream).
  static size_t num_lqc(const Circuit<Field>& circuit) {
    return circuit.nl + (circuit.gf16_packed_witness ? 15 : 0);
  }

  // Number of linear constraint rows emitted by verifier_constraints() for
  // CIRCUIT (not upstream).
  static size_t num_rows(const Circuit<Field>& circuit) {
    return circuit.nl + 1 + (circuit.gf16_packed_witness ? 16 : 0);
  }

  // Number of terms that verifier_constraints() appends to A: the sumcheck
  // constraint of each layer and the pad terms of the input binding (not
  // upstream). Callers reserve A with it.
  static size_t num_terms(const Circuit<Field>& circuit) {
    size_t n = 2 + (circuit.gf16_packed_witness ? 32 : 0);
    for (size_t ly = 0; ly < circuit.nl; ++ly) {
      PadLayout pl(circuit.logc, circuit.l[ly].logw);
      // Layer 0 has no terms for CLAIM_PAD[layer - 1].
      n += pl.ovp_layer_size() - (ly == 0 ? pl.ovp_first() : 0);
    }
    return n;
  }

  // Single-row wrapper preserving existing callers (unpacked circuits).
  template <class Pub, class Crypto = DefaultCrypto>
  static size_t verifier_constraints(
      const Circuit<Field>& circuit, const Pub& pub,
      const Proof<Field>& proof, const ProofAux<Field>* aux,
      std::vector<Llc>& a, std::vector<typename Field::Elt>& b,
      LigeroProductRow<Field>& row, TranscriptT<Crypto>& tsv, size_t pi,
      const Field& F, size_t first = 0) {
    check(!circuit.gf16_packed_witness,
          "gf16_packed_witness requires multi-row verifier_constraints");
    std::vector<LigeroProductRow<Field>> rows;
    const size_t ci = verifier_constraints(circuit, pub, proof, aux, a, b, rows,
                                           tsv, pi, F, first);
    check(rows.size() == 1, "expected 1 product row");
    row = std::move(rows[0]);
    return ci;
  }

  // Multi-row verifier_constraints supporting gf16_packed_witness (not
  // upstream). On the prover, pass OUT_PROOF and PAD so S_hat[0..15] are
  // computed from PUB (all inputs, including private bits) and blinded.
  template <class Pub, class Crypto = DefaultCrypto>
  static size_t verifier_constraints(
      const Circuit<Field>& circuit, const Pub& pub,
      const Proof<Field>& proof, const ProofAux<Field>* aux,
      std::vector<Llc>& a, std::vector<typename Field::Elt>& b,
      std::vector<LigeroProductRow<Field>>& rows, TranscriptT<Crypto>& tsv,
      size_t pi, const Field& F, size_t first = 0,
      Proof<Field>* out_proof = nullptr, const Proof<Field>* pad = nullptr) {
    const size_t ninp = circuit.ninputs, npub = circuit.npub_in;

    Challenge<Field> ch(circuit.nl);
    TranscriptSumcheck<Field, Crypto> tss(tsv, F);

    tss.begin_circuit(ch.q, ch.g);
    Claims cla = Claims{
        .logv = circuit.logv,
        .claim = {F.zero(), F.zero()},
        .q = ch.q,
        .g = {ch.g, ch.g},
    };

    size_t ci = 0;  // Index of the next Ligero constraint.
    const size_t a0 = a.size();

    const typename FWPoly::dot_interpolation dot_wpoly(F);
    const typename FCPoly::dot_interpolation dot_cpoly(F);

    // Constraints from the sumcheck verifier.
    for (size_t ly = 0; ly < circuit.nl; ++ly) {
      auto clr = &circuit.l.at(ly);
      auto plr = &proof.l[ly];
      auto challenge = &ch.l[ly];

      tss.begin_layer(challenge->alpha, challenge->beta, ly);

      // The loop below assumes at least one round.
      check(clr->logw > 0, "clr->logw > 0");

      PadLayout pl(circuit.logc, clr->logw);
      ConstraintBuilder cb(pl, F);  // representing 0

      cb.first(challenge->alpha, cla.claim);
      // now cb contains claim_{-1} from the previous layer

      // Rounds binding the copy variables C (not upstream).
      for (size_t round = 0; round < circuit.logc; ++round) {
        const CPoly& cp = plr->cp[round];
        challenge->cb[round] = tss.round(cp);
        const FCPoly lag = dot_cpoly.coef(challenge->cb[round], F);
        cb.next_c(round, &lag[0], cp.t_);
      }

      for (size_t round = 0; round < clr->logw; ++round) {
        for (size_t hand = 0; hand < 2; ++hand) {
          size_t r = 2 * round + hand;
          const WPoly& hp = plr->hp[hand][round];
          challenge->hb[hand][round] = tss.round(hp);
          const FWPoly lag = dot_wpoly.coef(challenge->hb[hand][round], F);

          cb.next(r, &lag[0], hp.t_);
          // now cb contains a symbolic representation of claim_{r}
        }
      }

      // Verify
      //        claim = EQ[Q,C] QUAD[R,L] W[R,C] W[L,C]
      // by substituting in the symbolic constraint on p(1) from the relation:
      //      claim = <lag, (p(0), p(1), p(2))>.
      Elt quad = aux == nullptr ? bind_quad(clr, cla, challenge, F)
                                : aux->bound_quad[ly];
      // EQ binds the copy variables of the previous layer (CLA.Q), as in
      // VerifierLayers::layers.
      Elt eqv =
          Eq<Field>::eval(circuit.logc, circuit.nc, cla.q, challenge->cb, F);
      Elt eqq = F.mulf(eqv, quad);

      // Add the final constraint from above.
      cb.finalize(plr->wc, eqq, ci++, ly, pi, a, b);

      tss.write(&plr->wc[0], 1, 2);

      cla = Claims{
          .logv = clr->logw,
          .claim = {plr->wc[0], plr->wc[1]},
          .q = challenge->cb,
          .g = {challenge->hb[0], challenge->hb[1]},
      };

      pi += pl.layer_size();  // Update index to poly_pad(0,0) of the
                              // next layer
    }

    // Constraints induced by the input binding
    //   <eq0 + alpha.eq1, witness> = W_l + alpha.W_r
    Elt alpha = tsv.elt(F);
    auto plr = &proof.l[circuit.nl - 1];
    Elt got = F.addf(plr->wc[0], F.mulf(alpha, plr->wc[1]));

    ci = input_constraint(cla, circuit, pub, npub, ninp, pi, got, alpha, a, b,
                          rows, tsv, proof, out_proof, pad, ci, F, first);
    check(a.size() - a0 == num_terms(circuit), "num_terms is wrong");
    return ci;
  }

  // The transcript operations of verifier_constraints(), without building the
  // constraints (not upstream): leaves TSV in the state that
  // verifier_constraints() leaves it in.
  template <class Crypto = DefaultCrypto>
  static void replay_sumcheck(const Circuit<Field>& circuit,
                              const Proof<Field>& proof,
                              TranscriptT<Crypto>& tsv, const Field& F) {
    Challenge<Field> ch(circuit.nl);
    TranscriptSumcheck<Field, Crypto> tss(tsv, F);
    tss.begin_circuit(ch.q, ch.g);
    for (size_t ly = 0; ly < circuit.nl; ++ly) {
      const auto& plr = proof.l[ly];
      auto& challenge = ch.l[ly];
      tss.begin_layer(challenge.alpha, challenge.beta, ly);
      for (size_t round = 0; round < circuit.logc; ++round) {
        tss.round(plr.cp[round]);
      }
      for (size_t round = 0; round < circuit.l[ly].logw; ++round) {
        for (size_t hand = 0; hand < 2; ++hand) {
          tss.round(plr.hp[hand][round]);
        }
      }
      tss.write(&plr.wc[0], 1, 2);
    }
    tsv.elt(F);  // alpha of the input binding
    if (circuit.gf16_packed_witness) {
      tsv.write(proof.s_hat.data(), 1, 16, F);
    }
  }

  // Returns the size of the proof pad for circuit C.
  static size_t pad_size(const Circuit<Field>& C) {
    size_t sz = 0;
    for (size_t i = 0; i < C.nl; ++i) {
      PadLayout pl(C.logc, C.l[i].logw);
      sz += pl.layer_size();
    }
    if (C.gf16_packed_witness) sz += 31;  // h[0..15] + q[1..15]
    return sz;
  }

  // Setup lqc based on proof pad layout.
  static void setup_lqc(const Circuit<Field>& C,
                        std::vector<LigeroQuadraticConstraint>& lqc,
                        size_t start_pad) {
    size_t pi = start_pad;
    for (size_t i = 0; i < C.nl; ++i) {
      PadLayout pl(C.logc, C.l[i].logw);
      lqc[i].x = pi + pl.claim_pad(0);
      lqc[i].y = pi + pl.claim_pad(1);
      lqc[i].z = pi + pl.claim_pad(2);
      pi += pl.layer_size();
    }
    if (C.gf16_packed_witness) {
      // Horner squaring constraints: h[j] * h[j] = q[j] for j = 1..15.
      for (size_t j = 1; j < 16; ++j) {
        lqc[C.nl + (j - 1)] = {pi + j, pi + j, pi + 15 + j};
      }
    }
  }

  // Fill proof with random pad values for circuit C and append committed
  // pad elements to OUT.
  static void fill_pad(const Circuit<Field>& c, Proof<Field>& pad,
                       std::vector<Elt>& out, RandomEngine& rng,
                       const Field& F) {
    for (size_t i = 0; i < c.nl; ++i) {
      for (size_t j = 0; j < c.logc; ++j) {
        for (size_t k = 0; k < 4; ++k) {
          if (k != 1) {  // P(1) optimization
            Elt r = rng.elt(F);
            pad.l[i].cp[j].t_[k] = r;
            out.push_back(r);
          } else {
            pad.l[i].cp[j].t_[k] = F.zero();
          }
        }
      }
      for (size_t j = 0; j < c.l[i].logw; ++j) {
        for (size_t h = 0; h < 2; ++h) {
          for (size_t k = 0; k < 3; ++k) {
            if (k != 1) {  // P(1) optimization
              Elt r = rng.elt(F);
              pad.l[i].hp[h][j].t_[k] = r;
              out.push_back(r);
            } else {
              pad.l[i].hp[h][j].t_[k] = F.zero();
            }
          }
        }
      }
      for (size_t k = 0; k < 2; ++k) {
        Elt r = rng.elt(F);
        pad.l[i].wc[k] = r;
        out.push_back(r);
      }
      // Commit to product of pads for product proof.
      out.push_back(F.mulf(pad.l[i].wc[0], pad.l[i].wc[1]));
    }
    if (c.gf16_packed_witness) {
      // 16 uniform blinds p[0..15] stored in pad.s_hat; commit h[0..15] and
      // q[1..15] where q[j] = h[j]^2 and h[j-1] = q[j] + p[j-1], so
      // h[0] = sum_{j=0}^{15} p[j]^{2^j} and p[j] = h[j] + q[j+1].
      for (size_t j = 0; j < 16; ++j) pad.s_hat[j] = rng.elt(F);
      Elt h[16], q[16];
      h[15] = pad.s_hat[15];
      for (size_t j = 15; j >= 1; --j) {
        q[j] = F.mulf(h[j], h[j]);
        h[j - 1] = F.addf(q[j], pad.s_hat[j - 1]);
      }
      for (size_t j = 0; j < 16; ++j) out.push_back(h[j]);
      for (size_t j = 1; j < 16; ++j) out.push_back(q[j]);
    }
  }

  // append public parameters to the FS transcript
  // PUB: the public inputs in the layout of Dense, read with at() (Dense,
  // or PackedLayer for all the inputs; not upstream).
  template <class Pub, class Crypto = DefaultCrypto>
  static void initialize_sumcheck_fiat_shamir(TranscriptT<Crypto>& ts,
                                              const Circuit<Field>& circuit,
                                              const Pub& pub,
                                              const Field& F) {
    if constexpr (std::is_same_v<Crypto, DefaultCrypto>) {
      ts.write(circuit.id, sizeof(circuit.id));
    } else {
      uint8_t cid[Crypto::kDigestSize];
      circuit_id<Field, Crypto>(cid, circuit, F);
      ts.write(cid, sizeof(cid));
    }

    // Public inputs of every copy, wire by wire (not upstream): a wire that
    // is 0 or 1 in every copy as a byte string of its bits (copy c at bit
    // c % 8 of byte c / 8), any other wire as its elements (tagged as field
    // elements, unlike the byte string). The encoding is injective, as
    // upstream's (every element), with 8 (1 + Field::kBytes) times fewer
    // bytes for bits.
    const size_t nc = circuit.nc;
    const size_t nbytes = (nc + 7) / 8;
    std::vector<uint8_t> bits(nbytes);
    for (size_t w = 0; w < circuit.npub_in; ++w) {
      if constexpr (std::is_same_v<Pub, PackedLayer<Field>>) {
        if (const uint64_t* bw = pub.bits(w)) {
          for (size_t i = 0; i < nbytes; ++i) {
            bits[i] = static_cast<uint8_t>((bw[i / 8] >> (8 * (i % 8))) & 0xff);
          }
          ts.write(bits.data(), bits.size());
          continue;
        }
      }
      std::fill(bits.begin(), bits.end(), 0);
      bool is_bits = true;
      for (size_t c = 0; c < nc; ++c) {
        const Elt x = pub.at(w * nc + c);
        const bool one = x == F.one();
        is_bits &= one || x == F.zero();
        bits[c / 8] |= static_cast<uint8_t>(one) << (c % 8);
      }
      if (is_bits) {
        ts.write(bits.data(), bits.size());
      } else {
        ts.write_each(nc, [&](size_t c) { return pub.at(w * nc + c); }, F);
      }
    }

    // Outputs pro-forma:
    ts.write(F.zero(), F);

    // Enough zeroes for correlation intractability, one byte
    // per term.
    ts.write0(circuit.nterms());
  }

 private:
  // The claims struct mimics the same object in the sumcheck code. This
  // helps the verifier_constraints method above mimic the same steps as
  // the sumcheck verifier.
  struct Claims {
    size_t logv;
    Elt claim[2];
    const Elt* q;
    const Elt* g[2];
  };

  class PadLayout {
    size_t logc_;
    size_t logw_;

   public:
    PadLayout(size_t logc, size_t logw) : logc_(logc), logw_(logw) {}

    // Layout of padding in the expr_.symbolic array.
    //
    // A *claim pad* is a triple [dWC[0], dWC[1], dWC[0]*dWC[1]].
    //
    // A *poly pad* is a pair [dP(0), dP(2)], where "2" is a generic
    // name for the third evaluation point of the sumcheck round
    // polynomial (could be X for binary fields GF(2)[X] / (Q(X))).
    //
    // A *copy poly pad* is a triple [dP(0), dP(2), dP(3)] for a round
    // binding a copy variable (not upstream).
    //
    // The layout of expr_.symbolic is
    //  [CLAIM_PAD[layer - 1], CPOLY_PAD[0], .., CPOLY_PAD[LOGC - 1],
    //   POLY_PAD[0], POLY_PAD[1], .., POLY_PAD[LOGW - 1], CLAIM_PAD[layer]]
    //
    // which matches the order of ZkProver::fill_pad().
    //
    // The layout of adjacent layers thus overlaps.  For layer 0
    // we still lay out CLAIM_PAD[layer - 1] to keep the representation
    // uniform, but we don't output the corresponding Ligero terms.

    // Because of different use cases, we have two indexing schemes:
    //
    //  "with overlap":     the first element is CLAIM_PAD[layer - 1][0]
    //  "without overlap":  the first element is POLY_PAD[0][0]

    //------------------------------------------------------------
    // Indexing without overlap.
    //------------------------------------------------------------
    size_t cpoly_pad(size_t round, size_t point) const {
      check(point == 0 || point == 2 || point == 3,
            "unknown cpoly_pad() layout");
      return 3 * round + (point == 0 ? 0 : point - 1);
    }
    size_t poly_pad(size_t r, size_t point) const {
      check(point == 0 || point == 2, "unknown poly_pad() layout");
      if (point == 0) {
        return 3 * logc_ + 2 * r;
      } else if (point == 2) {
        return 3 * logc_ + 2 * r + 1;
      }
      return 0;  // silence noreturn warning
    }
    // index of CLAIM_PAD[layer][n]
    size_t claim_pad(size_t n) const { return poly_pad(2 * logw_, 0) + n; }

    // size of the layer
    size_t layer_size() const { return claim_pad(3); }

    //------------------------------------------------------------
    // Indexing with overlap.
    //------------------------------------------------------------
    // index of CLAIM_PAD[layer - 1][n]
    size_t ovp_claim_pad_m1(size_t n) const { return n; }
    size_t ovp_cpoly_pad(size_t round, size_t point) const {
      return 3 + cpoly_pad(round, point);
    }
    // First pad element of the layer after CLAIM_PAD[layer - 1].
    size_t ovp_first() const { return 3; }
    size_t ovp_poly_pad(size_t r, size_t point) const {
      return 3 + poly_pad(r, point);
    }
    size_t ovp_claim_pad(size_t n) const { return 3 + claim_pad(n); }
    size_t ovp_layer_size() const { return ovp_claim_pad(3); }
  };

  // Represent symbolic expressions of the form
  //
  // KNOWN + SUM_{i} SYMBOLIC[i] * WITNESS[i]
  //
  // and support simple linear operations on such quantities
  class Expression {
    Elt known_;
    std::vector<Elt> symbolic_;
    const Field& f_;

   public:
    Expression(size_t nvar, const Field& F)
        : known_(F.zero()), symbolic_(nvar, F.zero()), f_(F) {}

    Elt known() const { return known_; }
    std::vector<Elt>& symbolic() { return symbolic_; }

    void scale(const Elt& k) {
      f_.mul(known_, k);
      for (auto& e : symbolic_) {
        f_.mul(e, k);
      }
    }

    // We don't need the general case of combining two
    // Expressions.  Instead, we only need the two operations
    // below.

    // *this += k * (known_value + witness[var]).
    void axpy(size_t var, const Elt& known_value, const Elt& k) {
      f_.add(known_, f_.mulf(k, known_value));
      f_.add(symbolic_[var], k);
    }

    // *this -= k * (known_value + witness[var])
    void axmy(size_t var, const Elt& known_value, const Elt& k) {
      f_.sub(known_, f_.mulf(k, known_value));
      f_.sub(symbolic_[var], k);
    }
  };

  class ConstraintBuilder {
    Expression expr_;
    const PadLayout& pl_;
    const Field& f_;

   public:
    ConstraintBuilder(const PadLayout& pl, const Field& F)
        : expr_(pl.ovp_layer_size(), F), pl_(pl), f_(F) {}

    // For given unpadded variable X in the original non-ZK prover,
    // the transcript contains the padded variable Xhat = X - dX
    // where dX is the padding of X.  Thus the unpadded variable is
    //
    //    X = Xhat + dX
    //
    // The ZK verifier needs to compute linear combinations (and one
    // quadratic combination) of the X's, but it only has access to
    // the Xhat's and to a commitment to the dX's.  We also want to
    // discuss the verifier algorithm as if the verifier were
    // operating on X, in order to keep the discussion simple.
    //
    // To this end, the Expression class keeps a symbolic
    // representation of a variable X as
    //
    //     X = KNOWN + SUM_{i} SYMBOLIC[i] dX[i]
    //
    // which is sufficient to capture any linear combination of
    // X variables.  We do something special for the quadratic
    // combination in finalize().

    // We store only one quantity EXPR_ that represents either
    // p(1) at some certain round, or a claim at some round.
    // Comments make it clear which is which.

    // Initially, compute claim_{-1} = cl0 + alpha*cl1
    void first(Elt alpha, const Elt claims[]) {
      // expr_ contains zero
      expr_.axpy(pl_.ovp_claim_pad_m1(0), claims[0], f_.one());
      expr_.axpy(pl_.ovp_claim_pad_m1(1), claims[1], alpha);
      // expr_ contains claim_{-1} = cl0 + alpha*cl1
    }

    // Given the claim before copy round ROUND, compute the claim after it,
    // for the degree-3 polynomial p with p(1) = claim - p(0) (not upstream).
    void next_c(size_t round, const Elt lag[], const Elt tr[]) {
      expr_.axmy(pl_.ovp_cpoly_pad(round, 0), tr[0], f_.one());
      // expr contains p(1) = claim - p(0)
      expr_.scale(lag[1]);
      expr_.axpy(pl_.ovp_cpoly_pad(round, 0), tr[0], lag[0]);
      expr_.axpy(pl_.ovp_cpoly_pad(round, 2), tr[2], lag[2]);
      expr_.axpy(pl_.ovp_cpoly_pad(round, 3), tr[3], lag[3]);
      // expr_ contains <lag, p>
    }

    // Given claim_{r-1}, compute claim_{r}
    void next(size_t r, const Elt lag[], const Elt tr[]) {
      // expr contains claim_{r-1}
      expr_.axmy(pl_.ovp_poly_pad(r, 0), tr[0], f_.one());
      // expr contains p_{r}(1) = claim_{r-1} - p_{r}(0)

      // Compute the dot-product <lag_{r}, p_{r}> in place:
      //  claim_{r} = p_{r}(1) * lag[1], overwriting expr_
      //  claim_{r} += lag[0] * p_{r}(0)
      //  claim_{r} += lag[2] * p_{r}(2)
      expr_.scale(lag[1]);
      expr_.axpy(pl_.ovp_poly_pad(r, 0), tr[0], lag[0]);
      expr_.axpy(pl_.ovp_poly_pad(r, 2), tr[2], lag[2]);
      // expr_ contains claim_{r} = <lag_{r}, p_{r}>
    }

    // The finalize method uses the last sumcheck claim to
    // add a constraint on the dX's (the pad) to the Ligero system.
    //
    // Our goal is to verify that
    //
    //            CLAIM = EQQ * W[R,C] * W[L,C]
    //
    // where EQQ = EQ[Q,C] QUAD[R,L] and all variables are unpadded.
    //
    // We have a symbolic representation of CLAIM in expr_, the proof
    // contains W_hat[{R,L},C], the padding witnesses are at index pi,
    // pi+1, and their product is at index pi+2.
    //
    // Let CLAIM = KNOWN + SUM_{i} SYMBOLIC[i] dX[i] from the
    // Expression class.  Then
    //
    //     KNOWN + SUM_{i} SYMBOLIC[i] dX[i]
    //        = EQQ * (W_hat[R,C] + dW[R,C]) * (W_hat[L,C] + dW[L,C])
    //
    // Rearranging in the Ax = b form needed for ligero, we have
    //
    //  SUM_{i} SYMBOLIC[i] dX[i] - (EQQ * W[R, C]) dW[L, C]
    //      - (EQQ * W[L, C]) dW[R, C] - EQQ * dW[R,C] * dW[L,C]
    //   = EQQ * W[R,C] * W[L,C] - KNOWN
    void finalize(const Elt wc[], const Elt& eqq, size_t ci, size_t ly,
                  size_t pi, std::vector<Llc>& a, std::vector<Elt>& b) {
      // break the Expression abstraction and split into constituents.

      // EQQ * W[R,C] * W[L,C] - known
      Elt rhs = f_.subf(f_.mulf(eqq, f_.mulf(wc[0], wc[1])), expr_.known());

      // symbolic part
      std::vector<Elt>& lhs = expr_.symbolic();
      f_.sub(lhs[pl_.ovp_claim_pad(0)], f_.mulf(eqq, wc[1]));
      f_.sub(lhs[pl_.ovp_claim_pad(1)], f_.mulf(eqq, wc[0]));
      f_.sub(lhs[pl_.ovp_claim_pad(2)], eqq);

      b.push_back(rhs);

      // Layer 0 does not refer to CLAIM_PAD[layer - 1]
      size_t i0 = (ly == 0) ? pl_.ovp_first() : pl_.ovp_claim_pad_m1(0);

      for (size_t i = i0; i < lhs.size(); ++i) {
        // "i" is in the "with overlap" reference frame.
        // "pi" is in the "without overlap" reference frame.
        //
        // In theory at least, (pi - pl_.ovp_first())
        // could overflow, but (pi + i) - pl_.ovp_first() cannot.
        a.push_back(Llc{ci, (pi + i) - pl_.ovp_first(), lhs[i]});
      }
    }
  };

  // Computes x^{2^{Field::kBits - 15}} = x^{2^{-15}} in characteristic 2.
  static Elt frob_inv15(Elt x, const Field& F) {
    static_assert(Field::kCharacteristicTwo, "requires char 2");
    static_assert(Field::kBits > 15, "field too small");
    for (size_t s = 0; s < Field::kBits - 15; ++s) x = F.mulf(x, x);
    return x;
  }

  // Returns M_inv_shifted[k][j] = (M_inv[k][j])^{2^{-j}} where M[j][k] =
  // beta(k)^{2^j} is the 16x16 GF(2^16) Moore matrix.
  static std::array<std::array<Elt, 16>, 16> gf16_moore_inv_shifted(
      const Field& F) {
    static_assert(Field::kCharacteristicTwo, "requires char 2");
    check(Field::kSubFieldBits == 16, "requires GF(2^16) subfield");
    std::array<std::array<Elt, 16>, 16> M{};
    std::array<std::array<Elt, 16>, 16> inv{};
    for (size_t k = 0; k < 16; ++k) M[0][k] = F.beta(k);
    for (size_t j = 1; j < 16; ++j) {
      for (size_t k = 0; k < 16; ++k) {
        M[j][k] = F.mulf(M[j - 1][k], M[j - 1][k]);
      }
    }
    for (size_t i = 0; i < 16; ++i) {
      for (size_t j = 0; j < 16; ++j) inv[i][j] = (i == j) ? F.one() : F.zero();
    }
    for (size_t col = 0; col < 16; ++col) {
      size_t piv = col;
      while (piv < 16 && M[piv][col] == F.zero()) ++piv;
      check(piv < 16, "GF(2^16) Moore matrix singular");
      if (piv != col) {
        std::swap(M[piv], M[col]);
        std::swap(inv[piv], inv[col]);
      }
      const Elt scale = F.invertf(M[col][col]);
      for (size_t c = 0; c < 16; ++c) {
        F.mul(M[col][c], scale);
        F.mul(inv[col][c], scale);
      }
      for (size_t r = 0; r < 16; ++r) {
        if (r == col || M[r][col] == F.zero()) continue;
        const Elt factor = M[r][col];
        for (size_t c = 0; c < 16; ++c) {
          F.sub(M[r][c], F.mulf(factor, M[col][c]));
          F.sub(inv[r][c], F.mulf(factor, inv[col][c]));
        }
      }
    }
    // Every entry of inv lies in GF(2^16), so x^{2^{-j}} = x^{2^{16 - j}}.
    for (size_t k = 0; k < 16; ++k) {
      for (size_t j = 1; j < 16; ++j) {
        Elt x = inv[k][j];
        for (size_t s = 0; s < 16 - j; ++s) x = F.mulf(x, x);
        inv[k][j] = x;
      }
    }
    return inv;
  }

  // binding(inputs, R) = binding(pub_inputs, R_p) + binding(witness, R_w)
  // This method explicitly computes the public binding, and then adds the
  // constraints that
  //    binding(witness, R_w) = got - binding(pub_inputs, R_p)
  //
  // With copies, the binding also sums over the copies, weighted by
  // EQ[Q, c] for the copy bindings Q of the last layer (not upstream).
  // When circuit.gf16_packed_witness is true (characteristic 2, GF(2^16)
  // subfield), opens the bit-level binding against the 16x-packed GF(2^16)
  // witnesses via 16 Frobenius-conjugate product rows and blinded S_hat[0..15].
  template <class Pub, class Crypto>
  static size_t input_constraint(const Claims& cla,
                                 const Circuit<Field>& circuit,
                                 const Pub& pub, size_t pub_inputs,
                                 size_t num_inputs, size_t pi, Elt got,
                                 Elt alpha, std::vector<Llc>& a,
                                 std::vector<Elt>& b,
                                 std::vector<LigeroProductRow<Field>>& rows,
                                 TranscriptT<Crypto>& tsv,
                                 const Proof<Field>& proof,
                                 Proof<Field>* out_proof,
                                 const Proof<Field>* pad, size_t ci,
                                 const Field& F, size_t first) {
    const corner_t nc = circuit.nc;
    Eqs<Field> eqc(circuit.logc, nc, cla.q, F);
    Eqs<Field> eq0(cla.logv, num_inputs, cla.g[0], F);
    Eqs<Field> eq1(cla.logv, num_inputs, cla.g[1], F);
    Elt pub_binding = F.zero();
    std::vector<Elt> priv_u(num_inputs - pub_inputs);
    for (index_t i = 0; i < num_inputs; ++i) {
      Elt b_i = F.addf(eq0.at(i), F.mulf(alpha, eq1.at(i)));
      if (i < pub_inputs) {
        Elt wi = F.zero();
        if constexpr (std::is_same_v<Pub, PackedLayer<Field>>) {
          if (const uint64_t* bw = pub.bits(i)) {
            const size_t nwords = pub.words();
            for (size_t k = 0; k < nwords; ++k) {
              uint64_t word = bw[k];
              const size_t base = 64 * k;
              const size_t rem = nc - base;
              if (rem < 64) word &= (uint64_t(1) << rem) - 1;
              while (word != 0) {
                const size_t bit = static_cast<size_t>(__builtin_ctzll(word));
                F.add(wi, eqc.at(base + bit));
                word &= word - 1;
              }
            }
          } else {
            const auto wire = pub.full(i);
            for (corner_t c = 0; c < nc; ++c) {
              F.add(wi, F.mulf(eqc.at(c), wire[c]));
            }
          }
        } else {
          for (corner_t c = 0; c < nc; ++c) {
            F.add(wi, F.mulf(eqc.at(c), pub.at(nc * i + c)));
          }
        }
        F.add(pub_binding, F.mulf(b_i, wi));
      } else {
        priv_u[i - pub_inputs] = b_i;
      }
    }

    PadLayout pl(/*logc=*/0, /*logw=*/0);
    check(pi >= pl.ovp_first(), "pi >= pl.ovp_first()");
    const size_t claim_pad_m1 = pi - pl.ovp_first();

    if (!circuit.gf16_packed_witness) {
      LigeroProductRow<Field> row;
      row.c = ci;
      row.first = first;
      row.u = std::move(priv_u);
      row.v.resize(nc);
      for (corner_t c = 0; c < nc; ++c) row.v[c] = eqc.at(c);
      rows.push_back(std::move(row));
      a.push_back(Llc{ci, claim_pad_m1 + 0, F.mone()});
      a.push_back(Llc{ci, claim_pad_m1 + 1, F.negf(alpha)});
      b.push_back(F.subf(got, pub_binding));
      return ++ci;
    }

    if constexpr (Field::kCharacteristicTwo) {
      const size_t npriv = num_inputs - pub_inputs;
      const size_t nwords = circuit.npriv_words;
      check(nwords == (npriv + 15) / 16, "npriv_words mismatch");
      const auto minv = gf16_moore_inv_shifted(F);

      // Step j = 15 down to 0: q_cur = cla.q^{2^{-j}}, u_cur = priv_u^{2^{-j}}.
      std::vector<Elt> q_cur(circuit.logc);
      for (size_t i = 0; i < circuit.logc; ++i) {
        q_cur[i] = frob_inv15(cla.q[i], F);
      }
      std::vector<Elt> u_cur(npriv);
      for (size_t i = 0; i < npriv; ++i) u_cur[i] = frob_inv15(priv_u[i], F);

      std::array<LigeroProductRow<Field>, 16> prows;
      for (size_t j = 16; j-- > 0;) {
        prows[j].first = first;
        prows[j].u.assign(nwords, F.zero());
        for (size_t w = 0; w < nwords; ++w) {
          const size_t base = 16 * w;
          const size_t nb = std::min<size_t>(16, npriv - base);
          Elt sum = F.zero();
          for (size_t k = 0; k < nb; ++k) {
            F.add(sum, F.mulf(u_cur[base + k], minv[k][j]));
          }
          prows[j].u[w] = sum;
        }
        prows[j].v.resize(nc);
        if (j == 0) {
          for (corner_t c = 0; c < nc; ++c) prows[0].v[c] = eqc.at(c);
        } else {
          Eqs<Field> eqj(circuit.logc, nc, q_cur.data(), F);
          for (corner_t c = 0; c < nc; ++c) prows[j].v[c] = eqj.at(c);
        }
        if (j > 0) {
          for (size_t i = 0; i < circuit.logc; ++i) {
            q_cur[i] = F.mulf(q_cur[i], q_cur[i]);
          }
          for (size_t i = 0; i < npriv; ++i) {
            u_cur[i] = F.mulf(u_cur[i], u_cur[i]);
          }
        }
      }

      if (out_proof != nullptr && pad != nullptr) {
        // Prover: compute S_j = <u^(j) x v^(j), U> from packed bit inputs.
        std::vector<uint16_t> packed(nwords * nc, 0);
        for (size_t w = 0; w < nwords; ++w) {
          const size_t base = pub_inputs + 16 * w;
          const size_t nb = std::min<size_t>(16, num_inputs - base);
          uint16_t* dst = &packed[w * nc];
          if constexpr (std::is_same_v<Pub, PackedLayer<Field>>) {
            for (size_t k = 0; k < nb; ++k) {
              const uint64_t* bw = pub.bits(base + k);
              check(bw != nullptr, "gf16_packed_witness expects bit inputs");
              for (corner_t c = 0; c < nc; ++c) {
                dst[c] |= static_cast<uint16_t>(
                    ((bw[c / 64] >> (c % 64)) & 1u) << k);
              }
            }
          } else {
            for (size_t k = 0; k < nb; ++k) {
              for (corner_t c = 0; c < nc; ++c) {
                dst[c] |= static_cast<uint16_t>(
                    static_cast<uint16_t>(pub.at(nc * (base + k) + c) == F.one())
                    << k);
              }
            }
          }
        }
        for (size_t j = 0; j < 16; ++j) {
          Elt sj = F.zero();
          for (size_t w = 0; w < nwords; ++w) {
            const uint16_t* pw = &packed[w * nc];
            Elt inner = F.zero();
            if constexpr (HasBaseAcc<Field>::value) {
              auto acc = F.base_acc();
              for (corner_t c = 0; c < nc; ++c) {
                F.mac_base(acc, prows[j].v[c], F.of_scalar(pw[c]).e[0]);
              }
              inner = F.reduce_base(acc);
            } else {
              for (corner_t c = 0; c < nc; ++c) {
                F.add(inner, F.mulf(prows[j].v[c], F.of_scalar(pw[c])));
              }
            }
            F.add(sj, F.mulf(prows[j].u[w], inner));
          }
          out_proof->s_hat[j] = F.addf(sj, pad->s_hat[j]);
        }
      }

      const std::array<Elt, 16>& s_hat =
          out_proof != nullptr ? out_proof->s_hat : proof.s_hat;
      tsv.write(s_hat.data(), 1, 16, F);

      // Emit the 16 Frobenius-conjugate product rows:
      //   S_j + h[j] + q[j+1] = s_hat[j]  (with q[16] = 0).
      const size_t frob_pi = pi;
      for (size_t j = 0; j < 16; ++j) {
        prows[j].c = ci;
        rows.push_back(std::move(prows[j]));
        a.push_back(Llc{ci, frob_pi + j, F.one()});
        if (j < 15) {
          a.push_back(Llc{ci, frob_pi + 15 + (j + 1), F.one()});
        }
        b.push_back(s_hat[j]);
        ++ci;
      }

      // Final scalar constraint:
      //   pad_0 + alpha * pad_1 + h[0] = got + pub_binding + sum_j s_hat[j]^{2^j}.
      Elt s_hat_frob = s_hat[15];
      for (size_t j = 15; j-- > 0;) {
        s_hat_frob = F.addf(F.mulf(s_hat_frob, s_hat_frob), s_hat[j]);
      }
      a.push_back(Llc{ci, claim_pad_m1 + 0, F.mone()});
      a.push_back(Llc{ci, claim_pad_m1 + 1, F.negf(alpha)});
      a.push_back(Llc{ci, frob_pi + 0, F.one()});
      b.push_back(F.addf(F.subf(got, pub_binding), s_hat_frob));
      return ++ci;
    } else {
      check(false, "gf16_packed_witness requires characteristic two");
      return ci;
    }
  }

  static Elt bind_quad(const Layer<Field>* clr, const Claims& cla,
                       const LayerChallenge<Field>* chal, const Field& F) {
    return clr->bind_gh_all(
        // G
        cla.logv, cla.g[0], cla.g[1], chal->alpha, chal->beta,
        // H
        clr->logw, chal->hb[0], chal->hb[1],
        // Field
        F);
  }
};
}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_ZK_ZK_COMMON_H_
