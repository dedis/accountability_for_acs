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

#ifndef PRIVACY_PROOFS_ZK_LIB_ZK_ZK_VERIFIER_H_
#define PRIVACY_PROOFS_ZK_LIB_ZK_ZK_VERIFIER_H_

#include <stddef.h>

#include <vector>

#include "arrays/dense.h"
#include "arrays/packed_layer.h"
#include "ligero/ligero_param.h"
#include "ligero/ligero_verifier.h"
#include "random/transcript.h"
#include "sumcheck/circuit.h"
#include "util/log.h"
#include "zk/zk_common.h"
#include "zk/zk_proof.h"

namespace proofs {
// ZK Verifier
//
// Verifies a zk proof. See note in the prover for the design.
// To verify a proof, instantiate the class, then call recv_commitment with
// the commitment, and finally call verify. It is possible to receive several
// commitments, or run other protocols between the recv_commitment and verify
// calls. This allows composing two proofs in parallel.
// To support this, the interface to both accepts a raw Transcript.
template <class Field, class RSFactory, class Crypto = DefaultCrypto>
class ZkVerifier {
  using Elt = typename Field::Elt;

 public:
  explicit ZkVerifier(const Circuit<Field>& c, const RSFactory& rsf,
                      size_t rate, size_t nreq, const Field& F)
      : circ_(c),
        n_witness_(ZkCommon<Field>::num_witness(c)),
        param_(ZkProof<Field, Crypto>::make_param(c, rate, nreq)),
        pad_base_(ZkProof<Field, Crypto>::pad_start(c, param_)),
        lqc_(ZkCommon<Field>::num_lqc(c)),
        rsf_(rsf),
        f_(F) {
    ZkCommon<Field>::setup_lqc(c, lqc_, pad_base_);
  }

  explicit ZkVerifier(const Circuit<Field>& c, const RSFactory& rsf,
                      size_t rate, size_t nreq, size_t block_enc,
                      const Field& F)
      : circ_(c),
        n_witness_(ZkCommon<Field>::num_witness(c)),
        param_(ZkProof<Field, Crypto>::make_param(c, rate, nreq, block_enc)),
        pad_base_(ZkProof<Field, Crypto>::pad_start(c, param_)),
        lqc_(ZkCommon<Field>::num_lqc(c)),
        rsf_(rsf),
        f_(F) {
    ZkCommon<Field>::setup_lqc(c, lqc_, pad_base_);
  }

  static size_t copies(const Dense<Field>& d) { return d.n0_; }
  static size_t wires(const Dense<Field>& d) { return d.n1_; }
  static size_t copies(const PackedLayer<Field>& d) { return d.n0(); }
  static size_t wires(const PackedLayer<Field>& d) { return d.n1(); }

  void recv_commitment(const ZkProof<Field, Crypto>& zk,
                       TranscriptT<Crypto>& t) const {
    log(INFO, "verifier: recv commit");
    LigeroVerifier<Field, RSFactory, Crypto>::receive_commitment(zk.com, t);
  }

  // Verifies the proof. PUB holds exactly the public inputs of every copy
  // (npub_in wires), in the prover's Dense layout: a Dense or a PackedLayer
  // (not upstream). EXTRA: the statement constraints the prover used (not
  // upstream).
  template <class Pub>
  bool verify(const ZkProof<Field, Crypto>& zk, const Pub& pub,
              TranscriptT<Crypto>& tv,
              const typename ZkCommon<Field>::ExtraConstraints* extra =
                  nullptr) const {
    log(INFO, "verifier: verify");
    if (copies(pub) != circ_.nc || wires(pub) != circ_.npub_in) {
      log(INFO, "verifier: public inputs do not match the circuit copies");
      return false;
    }
    if (extra != nullptr && !ZkCommon<Field>::extra_valid(*extra, circ_)) {
      log(INFO, "verifier: extra constraint index out of range");
      return false;
    }

    const LigeroHashT<Crypto> hash_of_A =
        extra != nullptr ? ZkCommon<Field>::template extra_hash<Crypto>(*extra, f_)
                         : LigeroHashT<Crypto>{0xde, 0xad, 0xbe, 0xef};
    const size_t nrows = ZkCommon<Field>::num_rows(circ_) +
                         (extra != nullptr ? extra->b.size() : 0);

    // Reject bad subfield openings or Merkle proofs before running bind_quad.
    {
      TranscriptT<Crypto> tv_check = tv.clone();
      ZkCommon<Field>::initialize_sumcheck_fiat_shamir(tv_check, circ_, pub,
                                                       f_);
      ZkCommon<Field>::replay_sumcheck(circ_, zk.proof, tv_check, f_);
      if (!LigeroVerifier<Field, RSFactory, Crypto>::check_openings(
              param_, zk.com, zk.com_proof, tv_check, nrows, hash_of_A, f_)) {
        log(INFO, "verifier: openings check failed");
        return false;
      }
    }

    ZkCommon<Field>::initialize_sumcheck_fiat_shamir(tv, circ_, pub, f_);

    using Llc = LigeroLinearConstraint<Field>;
    std::vector<Llc> A;
    std::vector<Elt> b;
    std::vector<LigeroProductRow<Field>> rows;
    A.reserve(ZkCommon<Field>::num_terms(circ_));
    b.reserve(ZkCommon<Field>::num_rows(circ_));
    size_t cn = ZkCommon<Field>::verifier_constraints(
        circ_, pub, zk.proof, /*aux=*/nullptr, A, b, rows, tv, pad_base_, f_);
    LigeroUnitSpan<Field> units;
    units.row_offset = cn;
    LigeroTermSpan<Field> spans[2] = {{A.data(), A.size(), 0}, {nullptr, 0, 0}};
    size_t nspans = 1;
    if (extra != nullptr) {
      units = {extra->a.data(), extra->a.size(), cn, extra->b.data()};
      if (!extra->lin.empty()) {
        spans[1] = {extra->lin.data(), extra->lin.size(), cn};
        nspans = 2;
      }
      cn += extra->b.size();
    }
    check(cn == nrows, "constraint rows");

    const char* why = "";
    bool ok = LigeroVerifier<Field, RSFactory, Crypto>::verify(
        &why, param_, zk.com, zk.com_proof, tv, cn, spans, nspans, units,
        hash_of_A, b.data(), &lqc_[0], rsf_, f_, rows.data(), rows.size());

    log(INFO, "verify done: %s", why);
    return ok;
  }

 private:
  const Circuit<Field>& circ_;
  const size_t n_witness_;
  const LigeroParam<Field> param_;
  const size_t pad_base_;
  std::vector<LigeroQuadraticConstraint> lqc_;
  const RSFactory& rsf_;
  const Field& f_;
};
}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_ZK_ZK_VERIFIER_H_
