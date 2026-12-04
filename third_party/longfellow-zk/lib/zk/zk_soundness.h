// Soundness bits of a ZK proof (not upstream): -log2 of the bounds on the
// probability that the verifier accepts a false statement in the interactive
// protocol, per component:
//
//   sumcheck:  sum of the round degrees, plus one per random combination
//              (of the two claims and of the assertions of each layer, and
//              of the input binding), over |F| (union bound; Thaler, Proofs,
//              Arguments, and Zero-Knowledge, Prop. 4.1);
//   proximity, field: proximity of the committed witness/quadratic rows to
//              RS[n, k] (k = BLOCK, n = BLOCK_ENC - DBLOCK, t = NREQ, rho = k/n),
//              taking the tightest provable bound between:
//              (1) Unique-decoding regime (L = 1):
//                    e_prox  = C(floor((n + k) / 2), t) / C(n, t),
//                    e_field = (n + 1) / |F|;
//              (2) BCIKS20 Johnson list-decoding regime for affine spaces
//                  (ePrint 2020/654, Thm 1.6), for integer m >= 3 with
//                  alpha = (1 + 1 / (2m)) * sqrt(rho) < (1 + rho) / 2 and
//                  L = ceil((m + 1/2) / sqrt(rho)):
//                    e_prox  = C(floor(n * alpha), t) / C(n, t),
//                    e_field = ((m + 1/2)^7 / (3 * rho^(3/2))) * n^2 / |F|;
//   linear:    linear (dot_check) and quadratic (quadratic_check) tests over
//              RS[n, 2k - 1] (rate rho2 = (2k - 1) / n). Because the blinding
//              rows idot and iquad are not tested by low_degree_check, each
//              test uses the tightest provable RS[n, 2k - 1] list-size bound
//              between unique decoding (agree2 = floor((n + 2k - 1) / 2),
//              L2 = 1) and the classical Johnson bound (m2 >= 3,
//              alpha2 = (1 + 1 / (2m2)) * sqrt(rho2) < 1,
//              L2 = ceil((m2 + 1/2) / sqrt(rho2))):
//                    e_lin = L * (C(floor(n * alpha2), t) / C(n, t) + L2 / |F|).
//   subfield:  when p.nsub > 0, L * C(k - 1, t) / C(n, t) (probability that
//              all t queries hit the <= k - 1 subfield roots of a non-subfield
//              degree-(<k) codeword), included in TOTAL.
//
// TOTAL is -log2 of the sum of the bounds. LOG2_FIELD is log2 |F|. Note that
// Fiat-Shamir (classical grinding or quantum Grover search) requires an
// appropriate query/field margin above the interactive soundness target.

#ifndef PRIVACY_PROOFS_ZK_LIB_ZK_ZK_SOUNDNESS_H_
#define PRIVACY_PROOFS_ZK_LIB_ZK_ZK_SOUNDNESS_H_

#include <cmath>
#include <cstddef>
#include <vector>

#include "ligero/ligero_param.h"
#include "sumcheck/circuit.h"

namespace proofs {

struct ZkSoundness {
  double sumcheck, proximity, field, linear, total;
};

// Proof of the circuits C (several for zk/zk_multi.h) over one commitment
// with Ligero parameters P: the sumcheck terms add up over the circuits.
template <class Field>
ZkSoundness zk_soundness(const std::vector<const Circuit<Field>*>& cs,
                         const LigeroParam<Field>& p, double log2_field) {
  // log2 of the binomial coefficient C(n, k).
  auto lc = [](double n, double k) {
    if (k > n) return -1e300;
    return (std::lgamma(n + 1) - std::lgamma(k + 1) - std::lgamma(n - k + 1)) /
           std::log(2.0);
  };
  double degrees = 0;
  for (const Circuit<Field>* c : cs) {
    degrees += 1;  // the random combination of the input binding
    for (size_t ly = 0; ly < c->nl; ++ly) {
      degrees += 3.0 * c->logc + 4.0 * c->l[ly].logw + 2;
    }
  }
  const double n = p.block_enc - p.dblock, k = p.block, t = p.nreq;
  const double inv_f = std::exp2(-log2_field);
  const double e_sum = degrees * inv_f;
  const double lcn = lc(n, t);

  // Provable per-codeword error for dot_check and quadratic_check over
  // RS[n, 2k - 1] with untested blinding rows idot and iquad: tightest bound
  // between unique decoding and the classical Johnson list-size bound.
  const double rho2 = (2.0 * k - 1.0) / n;
  const double srho2 = std::sqrt(rho2);
  double base_lin =
      std::exp2(lc(std::floor((n + 2.0 * k - 1.0) / 2.0), t) - lcn) + inv_f;
  for (int m2 = 3; m2 <= 256; ++m2) {
    const double alpha2 = (1.0 + 1.0 / (2.0 * m2)) * srho2;
    if (alpha2 >= 1.0) continue;
    const double agree2 = std::floor(n * alpha2);
    if (agree2 <= 2.0 * k - 2.0) continue;
    const double L2 = std::ceil((m2 + 0.5) / srho2);
    const double el = std::exp2(lc(agree2, t) - lcn) + L2 * inv_f;
    if (el < base_lin) base_lin = el;
  }
  const double sub_query =
      p.nsub > 0 ? std::exp2(lc(k - 1.0, t) - lcn) : 0.0;

  // Regime 1: unique-decoding regime for RS[n, k] (L = 1).
  double best_prox = std::exp2(lc(std::floor((n + k) / 2.0), t) - lcn);
  double best_field = (n + 1.0) * inv_f;
  double best_lin = base_lin;
  double best_tot = e_sum + best_prox + best_field + 2.0 * best_lin + sub_query;

  // Regime 2: BCIKS20 Johnson list-decoding regime for affine spaces over
  // RS[n, k] (integer multiplicity m >= 3).
  const double rho = k / n;
  const double srho = std::sqrt(rho);
  const double uniq_alpha = 0.5 * (1.0 + rho);
  const double field_base = (n * n) / (3.0 * rho * srho) * inv_f;
  for (int m = 3; m <= 256; ++m) {
    const double alpha = (1.0 + 1.0 / (2.0 * m)) * srho;
    if (alpha >= uniq_alpha) continue;
    const double agree = std::floor(n * alpha);
    const double e_prox = std::exp2(lc(agree, t) - lcn);
    const double e_field = std::pow(m + 0.5, 7.0) * field_base;
    const double L = std::ceil((m + 0.5) / srho);
    const double e_lin = L * base_lin;
    const double tot = e_sum + e_prox + e_field + 2.0 * e_lin + L * sub_query;
    if (tot < best_tot) {
      best_tot = tot;
      best_prox = e_prox;
      best_field = e_field;
      best_lin = e_lin;
    }
  }

  return ZkSoundness{-std::log2(e_sum), -std::log2(best_prox),
                     -std::log2(best_field), -std::log2(best_lin),
                     -std::log2(best_tot)};
}

template <class Field>
ZkSoundness zk_soundness(const Circuit<Field>& c, const LigeroParam<Field>& p,
                         double log2_field) {
  return zk_soundness(std::vector<const Circuit<Field>*>{&c}, p, log2_field);
}

}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_ZK_ZK_SOUNDNESS_H_
