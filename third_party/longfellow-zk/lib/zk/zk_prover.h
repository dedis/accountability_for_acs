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

#ifndef PRIVACY_PROOFS_ZK_LIB_ZK_ZK_PROVER_H_
#define PRIVACY_PROOFS_ZK_LIB_ZK_ZK_PROVER_H_

#include <stddef.h>

#include <memory>
#include <vector>

#include "arrays/dense.h"
#include "arrays/packed_layer.h"
#include "ligero/ligero_param.h"
#include "ligero/ligero_prover.h"
#include "random/random.h"
#include "random/transcript.h"
#include "sumcheck/circuit.h"
#include "sumcheck/prover_layers.h"
#include "sumcheck/transcript_sumcheck.h"
#include "util/log.h"
#include "util/panic.h"
#include "zk/zk_common.h"
#include "zk/zk_proof.h"

namespace proofs {
// ZK Prover
//
// This class implements a zero-knowledge argument over a sumcheck transcript
// by first committing to a sumcheck witness and a random pad to encrypt
// a sumcheck transcript, then running the sumcheck protocol over the original
// claim and witness, but outputting the encrypted transcript, and finally
// using a Ligero prover to prove the statement: "the committed witness and
// pad, when used to decrypt the encrypted sumcheck transcript satisfies the
// sumcheck verifier."
//
// While this statement is complex, it can be implemented easily because
// the sumcheck verifier essentially checks the evaluations of degree-2 or -3
// polynomials, and performs one multiplication per layer of the circuit. The
// Hyrax paper makes a similar observation, but uses an elliptic-curve based
// proof, whereas here we use the Ligero system.
template <class Field, class ReedSolomonFactory, class Crypto = DefaultCrypto>
class ZkProver : public ProverLayers<Field> {
  using super = ProverLayers<Field>;
  using typename super::bindings;
  using Elt = typename Field::Elt;
  using typename super::inputs;

 public:
  // LOW_MEMORY (not upstream): the sumcheck works on packed layers and keeps
  // every STRIDE-th layer (0: ceil(sqrt(layers)), 1: every layer kept),
  // evaluating the others again (ProverLayers::prove_low_memory), and the
  // Ligero prover encodes the witness rows again instead of keeping them
  // (LigeroProver). Otherwise every layer and the encoded rows are kept, as
  // upstream. The proof is the same.
  ZkProver(const Circuit<Field>& CIRCUIT, const Field& F,
           const ReedSolomonFactory& rs_factory, bool low_memory = false,
           size_t stride = 0)
      : ProverLayers<Field>(F),
        c_(CIRCUIT),
        n_witness_(ZkCommon<Field>::num_witness(c_)),
        f_(F),
        rsf_(rs_factory),
        low_memory_(low_memory),
        stride_(stride),
        pad_(c_.nl),
        lqc_(ZkCommon<Field>::num_lqc(c_)),
        lp_(nullptr) {}

  void commit(ZkProof<Field, Crypto>& zkp, const Dense<Field>& W,
              TranscriptT<Crypto>& tp, RandomEngine& rng) {
    commit(zkp, PackedLayer<Field>(W, f_), tp, rng);
  }

  // Not upstream: commits to the private inputs of W, read in place from
  // the packed inputs (no copy of the witness), and to the pad.
  void commit(ZkProof<Field, Crypto>& zkp, const PackedLayer<Field>& W,
              TranscriptT<Crypto>& tp, RandomEngine& rng) {
    log(INFO, "ZK Commit start");
    check(W.n0() == c_.nc && W.n1() == c_.ninputs,
          "inputs do not match the circuit");

    // Rebase the circuit SUBFIELD_BOUNDARY (if any) to start at
    // NPUB_IN, for all copies; packed GF(2^16) circuits align pads to a
    // full subfield row boundary so subfield_check covers every witness.
    pad_base_ = ZkProof<Field, Crypto>::pad_start(c_, zkp.param);
    size_t subfield_boundary = 0;
    if (c_.gf16_packed_witness) {
      subfield_boundary = pad_base_;
    } else if (c_.subfield_boundary >= c_.npub_in) {
      subfield_boundary = (c_.subfield_boundary - c_.npub_in) * c_.nc;
    }

    // Fill pad with random values, record lqc.
    std::vector<Elt> pad;
    pad.reserve(ZkCommon<Field>::pad_size(c_));
    fill_pad(rng, pad);
    ZkCommon<Field>::setup_lqc(c_, lqc_, pad_base_);

    // Commit to witness and pad. Layout of the com:
    // 0 ...<witnesses>... [zero align] pad_base <pad> len. W holds input I
    // of copy C at nc * I + C, so the private inputs of all copies are
    // contiguous from npub_in * nc (ZkCommon::witness_index).
    const Committed committed{c_, W, n_witness_, pad_base_, pad, f_};
    lp_ = std::make_unique<LigeroProver<Field, ReedSolomonFactory, Crypto>>(
        zkp.param, low_memory_);
    lp_->commit(zkp.com, tp, committed, subfield_boundary, &lqc_[0], rsf_,
                rng, f_);

    log(INFO, "ZK Commitment done");
  }

  // EXTRA: optional statement constraints on the private witness
  // (ZkCommon::ExtraConstraints, not upstream).
  bool prove(ZkProof<Field, Crypto>& zkp, const Dense<Field>& W,
             TranscriptT<Crypto>& tsp,
             const typename ZkCommon<Field>::ExtraConstraints* extra =
                 nullptr) {
    return prove(zkp, PackedLayer<Field>(W, f_), tsp, extra);
  }

  // Not upstream: proves from the packed inputs W, which commit() received.
  // The public inputs are read from W.
  bool prove(ZkProof<Field, Crypto>& zkp, const PackedLayer<Field>& W,
             TranscriptT<Crypto>& tsp,
             const typename ZkCommon<Field>::ExtraConstraints* extra =
                 nullptr) {
    // One prove per commit: a second one would reuse the pads (not
    // upstream).
    check(lp_ != nullptr, "must run commit before prove");
    const auto lp = std::move(lp_);
    check(W.n0() == c_.nc && W.n1() == c_.ninputs,
          "inputs do not match the circuit");
    if (extra != nullptr && !ZkCommon<Field>::extra_valid(*extra, c_)) {
      log(ERROR, "extra constraint index out of range");
      return false;
    }

    // Interpret W as public parameters, we only append
    // c_.npub_in elements of W to the transcript
    ZkCommon<Field>::initialize_sumcheck_fiat_shamir(tsp, c_, W, f_);
    TranscriptT<Crypto> tst = tsp.clone();

    // Run sumcheck to generate a padded proof. With LOW_MEMORY, from packed
    // layers of which every stride_-th is kept
    // (ProverLayers::prove_low_memory; not upstream); otherwise from every
    // layer, evaluated and kept as upstream.
    bindings bnd;
    ProofAux<Field> aux(c_.nl);
    TranscriptSumcheck<Field, Crypto> tsts(tst, f_);
    if (low_memory_) {
      if (!super::prove_low_memory(&zkp.proof, &pad_, &c_, W, &aux, bnd, tsts,
                                   f_, stride_)) {
        log(ERROR, "circuit evaluation failed or an output is nonzero");
        return false;
      }
    } else {
      auto W0 = std::make_unique<Dense<Field>>(c_.nc, c_.ninputs);
      W.unpack(*W0);
      inputs in;
      auto V = super::eval_circuit(&in, &c_, std::move(W0), f_);
      if (V == nullptr) {
        log(ERROR, "eval_circuit failed");
        return false;
      }
      for (size_t i = 0; i < V->n0_ * V->n1_; ++i) {
        if (V->v_[i] != f_.zero()) {
          log(ERROR, "an output is nonzero");
          return false;
        }
      }
      super::prove(&zkp.proof, &pad_, &c_, in, &aux, bnd, tsts, f_);
    }
    log(INFO, "ZK sumcheck done");

    // 5. Simulate the verifier to assemble constraints on the committed vals.
    //    Form the sparse matrix A and vector b such that A*w = b.
    std::vector<LigeroLinearConstraint<Field>> a;
    std::vector<Elt> b;
    std::vector<LigeroProductRow<Field>> rows;
    a.reserve(ZkCommon<Field>::num_terms(c_));
    b.reserve(ZkCommon<Field>::num_rows(c_));
    size_t ci = ZkCommon<Field>::verifier_constraints(
        c_, W, zkp.proof, &aux, a, b, rows, tsp, pad_base_, f_, /*first=*/0,
        &zkp.proof, &pad_);
    LigeroUnitSpan<Field> units;
    LigeroTermSpan<Field> spans[2] = {{a.data(), a.size(), 0}, {nullptr, 0, 0}};
    size_t nspans = 1;
    if (extra != nullptr) {
      units = {extra->a.data(), extra->a.size(), ci, nullptr};
      if (!extra->lin.empty()) {
        spans[1] = {extra->lin.data(), extra->lin.size(), ci};
        nspans = 2;
      }
      ci += extra->b.size();
    }
    log(INFO, "ZK constraints done");

    // 6. Produce proof over commitment.
    // For FS soundness, it is ok for hash_of_A to be any string.
    // In the interactive version, the verifier provides a challenge for the
    // com proof. The last prover message is the (wc_l,wc_r) pair, and this
    // has already been added to the transcript.
    // The sumcheck constraints follow from the transcript; the extra ones
    // are bound by their hash.
    const LigeroHashT<Crypto> hash_of_A =
        extra != nullptr ? ZkCommon<Field>::template extra_hash<Crypto>(*extra, f_)
                         : LigeroHashT<Crypto>{0xde, 0xad, 0xbe, 0xef};
    lp->prove(zkp.com_proof, tsp, ci, spans, nspans, units, hash_of_A, &lqc_[0],
              rsf_, f_, rows.data(), rows.size());

    log(INFO, "Prover Done: flag");
    return true;
  }

  // Fill proof with random pad values for a given circuit. PAD receives the
  // committed pad elements (not upstream).
  void fill_pad(RandomEngine& rng, std::vector<Elt>& pad) {
    ZkCommon<Field>::fill_pad(c_, pad_, pad, rng, f_);
  }

  const Circuit<Field>& c_;
  const size_t n_witness_;
  const Field& f_;
  const ReedSolomonFactory& rsf_;
  const bool low_memory_;
  const size_t stride_;
  Proof<Field> pad_;

  // The committed vector (not upstream): the private inputs of all copies,
  // read from the packed inputs in the layout of Dense (packed 16-to-1 when
  // gf16_packed_witness is set), optional zero alignment, then the pad.
  struct Committed {
    const Circuit<Field>& c;
    const PackedLayer<Field>& w;
    size_t n_witness, pad_base;
    const std::vector<Elt>& pad;
    const Field& f;
    Elt operator[](size_t j) const {
      if (j >= pad_base) return pad[j - pad_base];
      if (j >= n_witness) return f.zero();
      if (!c.gf16_packed_witness) return w.at(c.npub_in * c.nc + j);
      if constexpr (Field::kCharacteristicTwo) {
        const size_t word = j / c.nc;
        const size_t copy = j % c.nc;
        const size_t base = c.npub_in + 16 * word;
        const size_t nb = std::min<size_t>(16, c.ninputs - base);
        uint64_t u = 0;
        for (size_t k = 0; k < nb; ++k) {
          const uint64_t* bw = w.bits(base + k);
          check(bw != nullptr, "gf16_packed_witness expects bit inputs");
          u |= ((bw[copy / 64] >> (copy % 64)) & 1u) << k;
        }
        return f.of_scalar(u);
      } else {
        check(false, "gf16_packed_witness requires characteristic two");
        return f.zero();
      }
    }
  };
  size_t pad_base_ = 0;
  std::vector<LigeroQuadraticConstraint> lqc_;
  std::unique_ptr<LigeroProver<Field, ReedSolomonFactory, Crypto>> lp_;
};

}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_ZK_ZK_PROVER_H_
