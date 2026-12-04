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

#ifndef PRIVACY_PROOFS_ZK_LIB_GF2K_LCH14_H_
#define PRIVACY_PROOFS_ZK_LIB_GF2K_LCH14_H_

#include <stdio.h>

#include <vector>

#include "util/panic.h"

// The algorithm from [LCH14] following [DP24, Algorithm 2]
//
// [LCH14] Sian-Jheng Lin, Wei-Ho Chung, and Yunghsiang S. Han: Novel
// Polynomial Basis and Its Application to Reed-Solomon Erasure Codes,
// https://arxiv.org/pdf/1404.3458

// [DP24] Benjamin E. Diamond and Jim Posen, Polylogarithmic Proofs
// for Multilinears over Binary Towers, https://eprint.iacr.org/2024/504

namespace proofs {

template <class Field>
class LCH14 {
  using Elt = typename Field::Elt;

  // only works in binary fields
  static_assert(Field::kCharacteristicTwo);

 public:
  static constexpr size_t kSubFieldBits = Field::kSubFieldBits;

  explicit LCH14(const Field &F) : f_(F) {
    // Compute W_i(\beta_j) for all i, j.

    // We store the unnormalized W_[i][j] = W_i(\beta_j)
    // in the same memory as the normalized \hat{W}_i(\beta_j), since
    // the unnormalized values are not needed after normalization.

    // In an attempt to improve clarity, we syntactically distinguish
    // the unnormalized array W from the normalized array w_hat_,
    // but one must be mindful that the two names alias to the
    // same memory locations.
    auto W = w_hat_;

    // Base case: W_0(X) = X
    for (size_t j = 0; j < kSubFieldBits; ++j) {
      W[0][j] = f_.beta(j);
    }

    // Inductive case: W_{i+1}(X) = W_i(X)(W_i(X)+W_i(\beta_i))
    for (size_t i = 0; i + 1 < kSubFieldBits; ++i) {
      for (size_t j = 0; j < kSubFieldBits; ++j) {
        W[i + 1][j] = f_.mulf(W[i][j], f_.addf(W[i][j], W[i][i]));
      }
    }

    // normalized \hat{W}_i(\beta j)
    for (size_t i = 0; i < kSubFieldBits; ++i) {
      Elt scale = f_.invertf(W[i][i]);
      for (size_t j = 0; j < kSubFieldBits; ++j) {
        w_hat_[i][j] = f_.mulf(scale, W[i][j]);
      }
    }
  }

  // Computation of a single twiddle factor.
  // Implicit in [LCH14, III.E], explicit in [DP24, Algorithm 2].
  Elt twiddle(size_t i, size_t u) const {
    Elt t = f_.zero();
    for (size_t k = 0; u != 0; ++k, u >>= 1) {
      if (u & 1) {
        f_.add(t, w_hat_[i][k]);
      }
    }
    return t;
  }

  // linear-time computation of all twiddles at the same time
  void twiddles(size_t i, size_t l, size_t coset, Elt tw[]) const {
    tw[0] = twiddle(i, coset);
    for (size_t k = 0; (i + 1) + k < l; ++k) {
      Elt shift = w_hat_[i][(i + 1) + k];
      for (size_t u = 0; u < (k1 << k); ++u) {
        tw[u + (k1 << k)] = f_.addf(tw[u], shift);
      }
    }
  }

  size_t ntwiddles(size_t l) const { return l == 0 ? 0 : (k1 << (l - 1)); }

  // Notation from [DP24, Algorithm 2], except that we hardcode R=0
  // and add the coset parameter.
  void FFT(size_t l, size_t coset, Elt B[/* n = (1 << l) */]) const {
    check(l <= kSubFieldBits, "l <= kSubFieldBits");
    if (l > 0) {
      std::vector<Elt> tw(ntwiddles(l));
      FFT_with_tw(l, coset, B, tw.data());
    }
  }

  void IFFT(size_t l, size_t coset, Elt B[/* n = (1 << l) */]) const {
    check(l <= kSubFieldBits, "l <= kSubFieldBits");
    if (l > 0) {
      std::vector<Elt> tw(ntwiddles(l));
      IFFT_with_tw(l, coset, B, tw.data());
    }
  }

  void BidirectionalFFT(size_t l, size_t k, Elt B[/* n = (1 << l) */]) const {
    check(l <= kSubFieldBits, "l <= kSubFieldBits");
    std::vector<Elt> tw(ntwiddles(l));
    bidir_recur(/*i=*/l, /*coset=*/0, k, B, tw.data());
  }

  void FFT_with_tw(size_t l, size_t coset, Elt B[], Elt tw[]) const {
    const Elt zero = f_.zero();
    for (size_t i = l; i-- > 0;) {
      const size_t s = k1 << i;
      twiddles(i, l, coset, tw);
      for (size_t u = 0; (u << (i + 1)) < (k1 << l); ++u) {
        const Elt twu = tw[u];
        const size_t base = u << (i + 1);
        if (twu == zero) {
          for (size_t v = 0; v < s; ++v) f_.add(B[base + s + v], B[base + v]);
        } else {
          for (size_t v = 0; v < s; ++v) butterfly_fwd(B, base + v, s, twu);
        }
      }
    }
  }

  void IFFT_with_tw(size_t l, size_t coset, Elt B[], Elt tw[]) const {
    const Elt zero = f_.zero();
    for (size_t i = 0; i < l; ++i) {
      const size_t s = k1 << i;
      twiddles(i, l, coset, tw);
      for (size_t u = 0; (u << (i + 1)) < (k1 << l); ++u) {
        const Elt twu = tw[u];
        const size_t base = u << (i + 1);
        if (twu == zero) {
          for (size_t v = 0; v < s; ++v) f_.sub(B[base + s + v], B[base + v]);
        } else {
          for (size_t v = 0; v < s; ++v) butterfly_bwd(B, base + v, s, twu);
        }
      }
    }
  }

  void BidirectionalFFT_with_tw(size_t l, size_t k, Elt B[], Elt tw[]) const {
    check(l <= kSubFieldBits, "l <= kSubFieldBits");
    bidir_recur(l, 0, k, B, tw);
  }

  // Forward FFT using a precomputed flat twiddle plan of size (1 << l) - 1,
  // skipping zero-tail butterflies where B[nz..fftn-1] == 0.
  void FFT_plan(size_t l, const Elt* plan, size_t nz, Elt B[]) const {
    const Elt zero = f_.zero();
    size_t active_len = nz;
    for (size_t i = l; i-- > 0;) {
      const size_t s = k1 << i;
      const Elt* tw_i = plan + ((k1 << (l - 1 - i)) - 1);
      const size_t nblocks = k1 << (l - 1 - i);
      if (active_len <= s) {
        for (size_t u = 0; u < nblocks; ++u) {
          const size_t base = u << (i + 1);
          for (size_t v = 0; v < active_len; ++v) B[base + s + v] = B[base + v];
        }
      } else if (active_len < 2 * s) {
        const size_t full = active_len - s;
        for (size_t u = 0; u < nblocks; ++u) {
          const size_t base = u << (i + 1);
          const Elt twu = tw_i[u];
          if (twu == zero) {
            for (size_t v = 0; v < full; ++v) f_.add(B[base + s + v], B[base + v]);
          } else {
            for (size_t v = 0; v < full; ++v) butterfly_fwd(B, base + v, s, twu);
          }
          for (size_t v = full; v < s; ++v) B[base + s + v] = B[base + v];
        }
        active_len = s;
      } else {
        for (size_t u = 0; u < nblocks; ++u) {
          const size_t base = u << (i + 1);
          const Elt twu = tw_i[u];
          if (twu == zero) {
            for (size_t v = 0; v < s; ++v) f_.add(B[base + s + v], B[base + v]);
          } else {
            for (size_t v = 0; v < s; ++v) butterfly_fwd(B, base + v, s, twu);
          }
        }
        active_len = s;
      }
    }
  }

  // Pruned forward FFT evaluating only outputs at sorted_offs (within [0, 2^l)).
  void FFT_pruned(size_t l, const Elt* plan, size_t nz, Elt B[],
                  const std::vector<size_t>& sorted_offs) const {
    const Elt zero = f_.zero();
    size_t active_len = nz;
    for (size_t i = l; i-- > 0;) {
      const size_t s = k1 << i;
      const Elt* tw_i = plan + ((k1 << (l - 1 - i)) - 1);
      size_t prev_u = ~size_t(0);
      for (size_t off : sorted_offs) {
        const size_t u = off >> (i + 1);
        if (u == prev_u) continue;
        prev_u = u;
        const size_t base = u << (i + 1);
        if (active_len <= s) {
          for (size_t v = 0; v < active_len; ++v) B[base + s + v] = B[base + v];
        } else if (active_len < 2 * s) {
          const size_t full = active_len - s;
          const Elt twu = tw_i[u];
          if (twu == zero) {
            for (size_t v = 0; v < full; ++v) f_.add(B[base + s + v], B[base + v]);
          } else {
            for (size_t v = 0; v < full; ++v) butterfly_fwd(B, base + v, s, twu);
          }
          for (size_t v = full; v < s; ++v) B[base + s + v] = B[base + v];
        } else {
          const Elt twu = tw_i[u];
          if (twu == zero) {
            for (size_t v = 0; v < s; ++v) f_.add(B[base + s + v], B[base + v]);
          } else {
            for (size_t v = 0; v < s; ++v) butterfly_fwd(B, base + v, s, twu);
          }
        }
      }
      if (active_len > s) active_len = s;
    }
  }

  // Lockstep D-coordinate extension transforms sharing base-field twiddles.
  template <class ExtElt, size_t D>
  void BidirectionalFFT_ext(size_t l, size_t k, ExtElt B[], Elt tw[]) const {
    check(l <= kSubFieldBits, "l <= kSubFieldBits");
    bidir_recur_ext<ExtElt, D>(l, 0, k, B, tw);
  }

  template <class ExtElt, size_t D>
  void FFT_plan_ext(size_t l, const Elt* plan, size_t nz, ExtElt B[]) const {
    const Elt zero = f_.zero();
    size_t active_len = nz;
    for (size_t i = l; i-- > 0;) {
      const size_t s = k1 << i;
      const Elt* tw_i = plan + ((k1 << (l - 1 - i)) - 1);
      const size_t nblocks = k1 << (l - 1 - i);
      if (active_len <= s) {
        for (size_t u = 0; u < nblocks; ++u) {
          const size_t base = u << (i + 1);
          for (size_t v = 0; v < active_len; ++v) B[base + s + v] = B[base + v];
        }
      } else if (active_len < 2 * s) {
        const size_t full = active_len - s;
        for (size_t u = 0; u < nblocks; ++u) {
          const size_t base = u << (i + 1);
          const Elt twu = tw_i[u];
          if (twu == zero) {
            for (size_t v = 0; v < full; ++v) {
              for (size_t d = 0; d < D; ++d) {
                f_.add(B[base + s + v].e[d], B[base + v].e[d]);
              }
            }
          } else {
            for (size_t v = 0; v < full; ++v) {
              butterfly_fwd_ext<ExtElt, D>(B, base + v, s, twu);
            }
          }
          for (size_t v = full; v < s; ++v) B[base + s + v] = B[base + v];
        }
        active_len = s;
      } else {
        for (size_t u = 0; u < nblocks; ++u) {
          const size_t base = u << (i + 1);
          const Elt twu = tw_i[u];
          if (twu == zero) {
            for (size_t v = 0; v < s; ++v) {
              for (size_t d = 0; d < D; ++d) {
                f_.add(B[base + s + v].e[d], B[base + v].e[d]);
              }
            }
          } else {
            for (size_t v = 0; v < s; ++v) {
              butterfly_fwd_ext<ExtElt, D>(B, base + v, s, twu);
            }
          }
        }
        active_len = s;
      }
    }
  }

  template <class ExtElt, size_t D>
  void FFT_pruned_ext(size_t l, const Elt* plan, size_t nz, ExtElt B[],
                      const std::vector<size_t>& sorted_offs) const {
    const Elt zero = f_.zero();
    size_t active_len = nz;
    for (size_t i = l; i-- > 0;) {
      const size_t s = k1 << i;
      const Elt* tw_i = plan + ((k1 << (l - 1 - i)) - 1);
      size_t prev_u = ~size_t(0);
      for (size_t off : sorted_offs) {
        const size_t u = off >> (i + 1);
        if (u == prev_u) continue;
        prev_u = u;
        const size_t base = u << (i + 1);
        if (active_len <= s) {
          for (size_t v = 0; v < active_len; ++v) B[base + s + v] = B[base + v];
        } else if (active_len < 2 * s) {
          const size_t full = active_len - s;
          const Elt twu = tw_i[u];
          if (twu == zero) {
            for (size_t v = 0; v < full; ++v) {
              for (size_t d = 0; d < D; ++d) {
                f_.add(B[base + s + v].e[d], B[base + v].e[d]);
              }
            }
          } else {
            for (size_t v = 0; v < full; ++v) {
              butterfly_fwd_ext<ExtElt, D>(B, base + v, s, twu);
            }
          }
          for (size_t v = full; v < s; ++v) B[base + s + v] = B[base + v];
        } else {
          const Elt twu = tw_i[u];
          if (twu == zero) {
            for (size_t v = 0; v < s; ++v) {
              for (size_t d = 0; d < D; ++d) {
                f_.add(B[base + s + v].e[d], B[base + v].e[d]);
              }
            }
          } else {
            for (size_t v = 0; v < s; ++v) {
              butterfly_fwd_ext<ExtElt, D>(B, base + v, s, twu);
            }
          }
        }
      }
      if (active_len > s) active_len = s;
    }
  }

  // debug access to w_hat_
  Elt WHat_DEBUG(size_t i, size_t j) const { return w_hat_[i][j]; }

 private:
  // avoid writing static_cast<size_t>(1) all the time.
  static constexpr size_t k1 = 1;

  const Field &f_;

  // precomputed [i][j] -> \hat{W}(\beta_j)
  Elt w_hat_[kSubFieldBits][kSubFieldBits];

  void bidir_recur(size_t i, size_t coset, size_t k, Elt B[], Elt tw[]) const {
    if (i-- > 0) {
      const size_t s = k1 << i;
      const Elt twu = twiddle(i, coset);
      const bool z = twu == f_.zero();

      if (k < s) {
        if (z) {
          for (size_t uv = k; uv < s; ++uv) f_.add(B[uv + s], B[uv]);
        } else {
          for (size_t uv = k; uv < s; ++uv) butterfly_fwd(B, uv, s, twu);
        }

        bidir_recur(i, coset, k, B, tw);

        if (z) {
          for (size_t uv = 0; uv < k; ++uv) f_.add(B[uv + s], B[uv]);
        } else {
          for (size_t uv = 0; uv < k; ++uv) butterfly_diag(B, uv, s, twu);
        }

        FFT_with_tw(i, coset + s, B + s, tw);
      } else /* k >= s */ {
        IFFT_with_tw(i, coset, B, tw);

        if (z) {
          for (size_t uv = k - s; uv < s; ++uv) f_.add(B[uv + s], B[uv]);
        } else {
          for (size_t uv = k - s; uv < s; ++uv) butterfly_diag(B, uv, s, twu);
        }

        bidir_recur(i, coset + s, k - s, B + s, tw);

        if (z) {
          for (size_t uv = 0; uv < k - s; ++uv) f_.sub(B[uv + s], B[uv]);
        } else {
          for (size_t uv = 0; uv < k - s; ++uv) butterfly_bwd(B, uv, s, twu);
        }
      }
    }
  }

  template <class ExtElt, size_t D>
  void FFT_with_tw_ext(size_t l, size_t coset, ExtElt B[], Elt tw[]) const {
    const Elt zero = f_.zero();
    for (size_t i = l; i-- > 0;) {
      const size_t s = k1 << i;
      twiddles(i, l, coset, tw);
      for (size_t u = 0; (u << (i + 1)) < (k1 << l); ++u) {
        const Elt twu = tw[u];
        const size_t base = u << (i + 1);
        if (twu == zero) {
          for (size_t v = 0; v < s; ++v) {
            for (size_t d = 0; d < D; ++d) {
              f_.add(B[base + s + v].e[d], B[base + v].e[d]);
            }
          }
        } else {
          for (size_t v = 0; v < s; ++v) {
            butterfly_fwd_ext<ExtElt, D>(B, base + v, s, twu);
          }
        }
      }
    }
  }

  template <class ExtElt, size_t D>
  void IFFT_with_tw_ext(size_t l, size_t coset, ExtElt B[], Elt tw[]) const {
    const Elt zero = f_.zero();
    for (size_t i = 0; i < l; ++i) {
      const size_t s = k1 << i;
      twiddles(i, l, coset, tw);
      for (size_t u = 0; (u << (i + 1)) < (k1 << l); ++u) {
        const Elt twu = tw[u];
        const size_t base = u << (i + 1);
        if (twu == zero) {
          for (size_t v = 0; v < s; ++v) {
            for (size_t d = 0; d < D; ++d) {
              f_.sub(B[base + s + v].e[d], B[base + v].e[d]);
            }
          }
        } else {
          for (size_t v = 0; v < s; ++v) {
            butterfly_bwd_ext<ExtElt, D>(B, base + v, s, twu);
          }
        }
      }
    }
  }

  template <class ExtElt, size_t D>
  void bidir_recur_ext(size_t i, size_t coset, size_t k, ExtElt B[],
                       Elt tw[]) const {
    if (i-- > 0) {
      const size_t s = k1 << i;
      const Elt twu = twiddle(i, coset);
      const bool z = twu == f_.zero();

      if (k < s) {
        if (z) {
          for (size_t uv = k; uv < s; ++uv) {
            for (size_t d = 0; d < D; ++d) f_.add(B[uv + s].e[d], B[uv].e[d]);
          }
        } else {
          for (size_t uv = k; uv < s; ++uv) {
            butterfly_fwd_ext<ExtElt, D>(B, uv, s, twu);
          }
        }

        bidir_recur_ext<ExtElt, D>(i, coset, k, B, tw);

        if (z) {
          for (size_t uv = 0; uv < k; ++uv) {
            for (size_t d = 0; d < D; ++d) f_.add(B[uv + s].e[d], B[uv].e[d]);
          }
        } else {
          for (size_t uv = 0; uv < k; ++uv) {
            butterfly_diag_ext<ExtElt, D>(B, uv, s, twu);
          }
        }

        FFT_with_tw_ext<ExtElt, D>(i, coset + s, B + s, tw);
      } else {
        IFFT_with_tw_ext<ExtElt, D>(i, coset, B, tw);

        if (z) {
          for (size_t uv = k - s; uv < s; ++uv) {
            for (size_t d = 0; d < D; ++d) f_.add(B[uv + s].e[d], B[uv].e[d]);
          }
        } else {
          for (size_t uv = k - s; uv < s; ++uv) {
            butterfly_diag_ext<ExtElt, D>(B, uv, s, twu);
          }
        }

        bidir_recur_ext<ExtElt, D>(i, coset + s, k - s, B + s, tw);

        if (z) {
          for (size_t uv = 0; uv < k - s; ++uv) {
            for (size_t d = 0; d < D; ++d) f_.sub(B[uv + s].e[d], B[uv].e[d]);
          }
        } else {
          for (size_t uv = 0; uv < k - s; ++uv) {
            butterfly_bwd_ext<ExtElt, D>(B, uv, s, twu);
          }
        }
      }
    }
  }

  inline void butterfly_fwd(Elt B[], size_t uv, size_t s,
                            const Elt &twu) const {
    f_.add(B[uv], f_.mulf(twu, B[uv + s]));
    f_.add(B[uv + s], B[uv]);
  }

  inline void butterfly_bwd(Elt B[], size_t uv, size_t s,
                            const Elt &twu) const {
    f_.sub(B[uv + s], B[uv]);
    f_.sub(B[uv], f_.mulf(twu, B[uv + s]));
  }

  // forward at [uv + s], backward at [uv]
  inline void butterfly_diag(Elt B[], size_t uv, size_t s,
                             const Elt &twu) const {
    Elt b1 = B[uv + s];
    f_.add(B[uv + s], B[uv]);
    f_.sub(B[uv], f_.mulf(twu, b1));
  }

  template <class ExtElt, size_t D>
  inline void butterfly_fwd_ext(ExtElt B[], size_t uv, size_t s,
                                const Elt &twu) const {
    for (size_t d = 0; d < D; ++d) {
      f_.add(B[uv].e[d], f_.mulf(twu, B[uv + s].e[d]));
      f_.add(B[uv + s].e[d], B[uv].e[d]);
    }
  }

  template <class ExtElt, size_t D>
  inline void butterfly_bwd_ext(ExtElt B[], size_t uv, size_t s,
                                const Elt &twu) const {
    for (size_t d = 0; d < D; ++d) {
      f_.sub(B[uv + s].e[d], B[uv].e[d]);
      f_.sub(B[uv].e[d], f_.mulf(twu, B[uv + s].e[d]));
    }
  }

  template <class ExtElt, size_t D>
  inline void butterfly_diag_ext(ExtElt B[], size_t uv, size_t s,
                                 const Elt &twu) const {
    for (size_t d = 0; d < D; ++d) {
      const Elt b1 = B[uv + s].e[d];
      f_.add(B[uv + s].e[d], B[uv].e[d]);
      f_.sub(B[uv].e[d], f_.mulf(twu, b1));
    }
  }
};

}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_GF2K_LCH14_H_
