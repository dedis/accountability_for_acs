// Soundness bits of a ZK proof (not upstream): -log2 of the bounds on the
// probability that the verifier accepts a false statement, per component:
//
//   sumcheck:  sum of the round degrees, plus one per random combination
//              (of the two claims and of the assertions of each layer, and
//              of the input binding), over |F| (union bound; Thaler, Proofs,
//              Arguments, and Zero-Knowledge, Prop. 4.1);
//   proximity, field, linear: the tightest provable Ligero soundness bound
//              between:
//              (1) Unique-decoding regime (Ligero Inc. security review of
//                  Longfellow, Thm 4.3 & 4.4), with k = BLOCK,
//                  n = BLOCK_ENC - DBLOCK, t = NREQ:
//                    e_prox  = C(floor((n + k) / 2), t) / C(n, t),
//                    e_field = (n + 1) / |F|,
//                    e_lin   = C(2k - 2, t) / C(n, t) + 1 / |F|;
//              (2) Johnson list-decoding regime (BCIKS20, ePrint 2020/654,
//                  Thm 1.2 & Thm 1.6 for affine spaces), for integer m >= 3
//                  with rho = k / n, alpha = (1 + 1 / (2m)) * sqrt(rho) < (1 + rho) / 2,
//                  and list-size bound L = ceil((m + 1/2) / sqrt(rho)):
//                    e_prox  = C(floor(n * alpha), t) / C(n, t),
//                    e_field = ((m + 1/2)^7 / (3 * rho^(3/2))) * n^2 / |F|,
//                    e_lin   = L * (C(2k - 2, t) / C(n, t) + (n + 1) / |F|).
//
// TOTAL is -log2 of the sum of the bounds. LOG2_FIELD is log2 |F|.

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
  const double lin_query = std::exp2(lc(2 * k - 2, t) - lcn);

  // Baseline: unique-decoding regime.
  double best_prox = std::exp2(lc(std::floor((n + k) / 2), t) - lcn);
  double best_field = (n + 1) * inv_f;
  double best_lin = lin_query + inv_f;
  double best_tot = e_sum + best_prox + best_field + 2 * best_lin;

  // BCIKS20 Johnson list-decoding regime over integer multiplicity m >= 3.
  const double rho = k / n;
  const double srho = std::sqrt(rho);
  const double uniq_alpha = 0.5 * (1.0 + rho);
  const double field_base = (n * n) / (3.0 * rho * srho) * inv_f;
  for (int m = 3; m <= 256; ++m) {
    const double alpha = (1.0 + 1.0 / (2.0 * m)) * srho;
    if (alpha >= uniq_alpha) continue;
    const double agree = std::floor(n * alpha);
    if (agree <= 2 * k - 2) continue;
    const double e_prox = std::exp2(lc(agree, t) - lcn);
    const double e_field = std::pow(m + 0.5, 7.0) * field_base;
    const double L = std::ceil((m + 0.5) / srho);
    const double e_lin = L * (lin_query + (n + 1) * inv_f);
    const double tot = e_sum + e_prox + e_field + 2 * e_lin;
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
