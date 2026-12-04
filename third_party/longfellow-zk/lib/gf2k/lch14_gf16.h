// Native GF(2^16) LCH14 additive FFT for subfield Reed-Solomon encoding.
// Produces outputs isomorphic to LCH14ReedSolomon<GF2_128<>> under
// F.of_scalar(uint16_t) / F.to_bytes_subfield().

#ifndef PRIVACY_PROOFS_ZK_LIB_GF2K_LCH14_GF16_H_
#define PRIVACY_PROOFS_ZK_LIB_GF2K_LCH14_GF16_H_

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#if defined(__aarch64__)
#include <arm_neon.h>
#elif defined(__x86_64__) && defined(__PCLMUL__)
#include <immintrin.h>
#endif

#include "util/panic.h"

namespace proofs {

class LCH14GF16 {
 public:
  static constexpr size_t kSubFieldBits = 16;

  LCH14GF16(size_t n, size_t m, uint16_t poly)
      : n_(n), m_(m), poly_(poly), mu_(compute_barrett_mu(poly)) {
    l_ = 0;
    fftn_ = 1;
    while (fftn_ < n_) {
      fftn_ <<= 1;
      ++l_;
    }
    check(l_ <= kSubFieldBits, "l <= kSubFieldBits");

    // Precompute normalized \hat{W}_i(\beta_j) in GF(2^16), where \beta_j = g^j = 1 << j.
    uint16_t W[kSubFieldBits][kSubFieldBits];
    for (size_t j = 0; j < kSubFieldBits; ++j) {
      W[0][j] = static_cast<uint16_t>(1u << j);
    }
    for (size_t i = 0; i + 1 < kSubFieldBits; ++i) {
      for (size_t j = 0; j < kSubFieldBits; ++j) {
        W[i + 1][j] = mul(W[i][j], static_cast<uint16_t>(W[i][j] ^ W[i][i]));
      }
    }
    for (size_t i = 0; i < kSubFieldBits; ++i) {
      const uint16_t scale = inv(W[i][i]);
      for (size_t j = 0; j < kSubFieldBits; ++j) {
        w_hat_[i][j] = mul(scale, W[i][j]);
      }
    }

    // Precompute twiddle tables for all non-zero cosets c = 1 .. ncosets - 1.
    ncosets_ = m_ == 0 ? 0 : (m_ + fftn_ - 1) / fftn_;
    plan_stride_ = fftn_ - 1;
    if (ncosets_ > 1 && plan_stride_ > 0) {
      coset_tw_.resize((ncosets_ - 1) * plan_stride_);
      for (size_t coset = 1; coset < ncosets_; ++coset) {
        uint16_t* plan = &coset_tw_[(coset - 1) * plan_stride_];
        for (size_t i = 0; i < l_; ++i) {
          const size_t off = (size_t(1) << (l_ - 1 - i)) - 1;
          twiddles(i, l_, coset << l_, plan + off);
        }
      }
    }

    c_.resize(fftn_);
    work_.resize(fftn_);
    tw_.resize(l_ == 0 ? 0 : (size_t(1) << (l_ - 1)));
  }

  // Given y[0..n_-1], fills y[n_..m_-1] with the LCH14 Reed-Solomon extension.
  void interpolate(uint16_t y[/*m*/]) const {
    if (m_ <= n_) return;
    std::memcpy(c_.data(), y, n_ * sizeof(uint16_t));
    std::memset(c_.data() + n_, 0, (fftn_ - n_) * sizeof(uint16_t));
    bidir_recur(l_, 0, n_, c_.data());

    const size_t first_end = std::min(m_, fftn_);
    if (first_end > n_) {
      std::memcpy(y + n_, c_.data() + n_, (first_end - n_) * sizeof(uint16_t));
    }
    if (m_ <= fftn_) return;
    std::memset(c_.data() + n_, 0, (fftn_ - n_) * sizeof(uint16_t));

    for (size_t coset = 1; coset < ncosets_; ++coset) {
      const size_t b = coset << l_;
      const uint16_t* plan =
          plan_stride_ > 0 ? &coset_tw_[(coset - 1) * plan_stride_] : nullptr;
      if (b + fftn_ <= m_) {
        std::memcpy(y + b, c_.data(), n_ * sizeof(uint16_t));
        std::memset(y + b + n_, 0, (fftn_ - n_) * sizeof(uint16_t));
        fft_plan(l_, plan, n_, y + b);
      } else {
        std::memcpy(work_.data(), c_.data(), n_ * sizeof(uint16_t));
        std::memset(work_.data() + n_, 0, (fftn_ - n_) * sizeof(uint16_t));
        fft_plan(l_, plan, n_, work_.data());
        std::memcpy(y + b, work_.data(), (m_ - b) * sizeof(uint16_t));
      }
    }
  }

  // Evaluates the extension of y[0..n_-1] at positions pos[0..npos-1] only.
  void interpolate_at(const uint16_t y[/*n*/], size_t npos, const size_t pos[],
                      uint16_t out[/*npos*/]) const {
    if (npos == 0) return;
    std::memcpy(c_.data(), y, n_ * sizeof(uint16_t));
    std::memset(c_.data() + n_, 0, (fftn_ - n_) * sizeof(uint16_t));
    bidir_recur(l_, 0, n_, c_.data());

    bool need_other_cosets = false;
    for (size_t t = 0; t < npos; ++t) {
      const size_t k = pos[t];
      check(k < m_, "interpolate_at: position out of range");
      if (k < n_) {
        out[t] = y[k];
      } else if (k < fftn_) {
        out[t] = c_[k];
      } else {
        need_other_cosets = true;
      }
    }
    if (!need_other_cosets) return;
    std::memset(c_.data() + n_, 0, (fftn_ - n_) * sizeof(uint16_t));

    // Group requested indices by coset >= 1 and run pruned FFT per active coset.
    std::vector<size_t> offs;
    offs.reserve(npos);
    const size_t mask = fftn_ - 1;
    for (size_t coset = 1; coset < ncosets_; ++coset) {
      offs.clear();
      for (size_t t = 0; t < npos; ++t) {
        if ((pos[t] >> l_) == coset) {
          offs.push_back(pos[t] & mask);
        }
      }
      if (offs.empty()) continue;
      std::sort(offs.begin(), offs.end());
      offs.erase(std::unique(offs.begin(), offs.end()), offs.end());

      std::memcpy(work_.data(), c_.data(), n_ * sizeof(uint16_t));
      std::memset(work_.data() + n_, 0, (fftn_ - n_) * sizeof(uint16_t));
      const uint16_t* plan =
          plan_stride_ > 0 ? &coset_tw_[(coset - 1) * plan_stride_] : nullptr;
      fft_pruned(l_, plan, n_, work_.data(), offs);
      for (size_t t = 0; t < npos; ++t) {
        if ((pos[t] >> l_) == coset) {
          out[t] = work_[pos[t] & mask];
        }
      }
    }
  }

  inline uint16_t mul(uint16_t a, uint16_t b) const {
#if (defined(__aarch64__) && defined(__ARM_FEATURE_CRYPTO)) || \
    (defined(__x86_64__) && defined(__PCLMUL__))
    const uint32_t p = static_cast<uint32_t>(clmul(a, b));
    const uint32_t q = static_cast<uint32_t>(clmul(p >> 16, mu_) >> 16);
    return static_cast<uint16_t>(p ^ static_cast<uint32_t>(clmul(q, poly_)));
#else
    uint16_t r = 0;
    for (size_t i = 0; i < 16; ++i) {
      if ((b >> i) & 1u) r ^= a;
      a = mul_g(a);
    }
    return r;
#endif
  }

  inline uint16_t mul_g(uint16_t x) const {
    return static_cast<uint16_t>((x << 1) ^ ((x & 0x8000u) ? poly_ : 0u));
  }

 private:
  static uint32_t compute_barrett_mu(uint16_t poly) {
    const uint32_t P = 0x10000u | static_cast<uint32_t>(poly);
    uint32_t mu = 0;
    uint64_t num = uint64_t(1) << 32;
    for (int i = 16; i >= 0; --i) {
      if ((num >> (i + 16)) & 1u) {
        mu |= uint32_t(1) << i;
        num ^= uint64_t(P) << i;
      }
    }
    return mu;
  }

#if defined(__aarch64__) && defined(__ARM_FEATURE_CRYPTO)
  static inline uint64_t clmul(uint32_t a, uint32_t b) {
    return static_cast<uint64_t>(
        vmull_p64(static_cast<poly64_t>(a), static_cast<poly64_t>(b)));
  }
#elif defined(__x86_64__) && defined(__PCLMUL__)
  static inline uint64_t clmul(uint32_t a, uint32_t b) {
    return static_cast<uint64_t>(
        _mm_cvtsi128_si64(_mm_clmulepi64_si128(
            _mm_cvtsi64_si128(a), _mm_cvtsi64_si128(b), 0)));
  }
#endif

  uint16_t inv(uint16_t a) const {
    check(a != 0, "GF16 inv(0)");
    // a^(2^16 - 2)
    uint16_t r = 1;
    uint16_t sq = mul(a, a);
    for (size_t i = 1; i < 16; ++i) {
      r = mul(r, sq);
      sq = mul(sq, sq);
    }
    return r;
  }

  uint16_t twiddle(size_t i, size_t u) const {
    uint16_t t = 0;
    for (size_t k = 0; u != 0; ++k, u >>= 1) {
      if (u & 1) t ^= w_hat_[i][k];
    }
    return t;
  }

  void twiddles(size_t i, size_t l, size_t coset, uint16_t tw[]) const {
    tw[0] = twiddle(i, coset);
    for (size_t k = 0; (i + 1) + k < l; ++k) {
      const uint16_t shift = w_hat_[i][(i + 1) + k];
      const size_t step = size_t(1) << k;
      for (size_t u = 0; u < step; ++u) {
        tw[u + step] = static_cast<uint16_t>(tw[u] ^ shift);
      }
    }
  }

#if defined(__aarch64__)
  struct NibbleLut {
    uint8x16_t lo[4];
    uint8x16_t hi[4];
  };

  inline NibbleLut make_nibble_lut(uint16_t twu) const {
    NibbleLut lut;
    uint16_t cur = twu;
    alignas(16) uint8_t lo[16], hi[16];
    for (size_t k = 0; k < 4; ++k) {
      uint16_t t[16];
      t[0] = 0;
      for (size_t bit = 0; bit < 4; ++bit) {
        const size_t step = size_t(1) << bit;
        for (size_t v = 0; v < step; ++v) {
          t[v + step] = static_cast<uint16_t>(t[v] ^ cur);
        }
        cur = mul_g(cur);
      }
      for (size_t v = 0; v < 16; ++v) {
        lo[v] = static_cast<uint8_t>(t[v] & 0xffu);
        hi[v] = static_cast<uint8_t>(t[v] >> 8);
      }
      lut.lo[k] = vld1q_u8(lo);
      lut.hi[k] = vld1q_u8(hi);
    }
    return lut;
  }

  static inline uint8x16x2_t mul_lut_16(const NibbleLut& lut,
                                        uint8x16x2_t x) {
    const uint8x16_t m0f = vdupq_n_u8(0x0fu);
    const uint8x16_t n0 = vandq_u8(x.val[0], m0f);
    const uint8x16_t n1 = vshrq_n_u8(x.val[0], 4);
    const uint8x16_t n2 = vandq_u8(x.val[1], m0f);
    const uint8x16_t n3 = vshrq_n_u8(x.val[1], 4);
    uint8x16x2_t p;
    p.val[0] = veorq_u8(
        veorq_u8(vqtbl1q_u8(lut.lo[0], n0), vqtbl1q_u8(lut.lo[1], n1)),
        veorq_u8(vqtbl1q_u8(lut.lo[2], n2), vqtbl1q_u8(lut.lo[3], n3)));
    p.val[1] = veorq_u8(
        veorq_u8(vqtbl1q_u8(lut.hi[0], n0), vqtbl1q_u8(lut.hi[1], n1)),
        veorq_u8(vqtbl1q_u8(lut.hi[2], n2), vqtbl1q_u8(lut.hi[3], n3)));
    return p;
  }
#endif

  inline void butterfly_fwd_range(uint16_t* a, uint16_t* b, size_t len,
                                  uint16_t twu) const {
    if (twu == 0) {
      for (size_t v = 0; v < len; ++v) b[v] ^= a[v];
      return;
    }
    size_t v = 0;
#if defined(__aarch64__)
    if (len >= 16) {
      const NibbleLut lut = make_nibble_lut(twu);
      auto* pa = reinterpret_cast<uint8_t*>(a);
      auto* pb = reinterpret_cast<uint8_t*>(b);
      for (; v + 16 <= len; v += 16) {
        uint8x16x2_t b0 = vld2q_u8(pa + 2 * v);
        uint8x16x2_t b1 = vld2q_u8(pb + 2 * v);
        const uint8x16x2_t prod = mul_lut_16(lut, b1);
        b0.val[0] = veorq_u8(b0.val[0], prod.val[0]);
        b0.val[1] = veorq_u8(b0.val[1], prod.val[1]);
        b1.val[0] = veorq_u8(b1.val[0], b0.val[0]);
        b1.val[1] = veorq_u8(b1.val[1], b0.val[1]);
        vst2q_u8(pa + 2 * v, b0);
        vst2q_u8(pb + 2 * v, b1);
      }
    }
#endif
    for (; v < len; ++v) {
      a[v] ^= mul(twu, b[v]);
      b[v] ^= a[v];
    }
  }

  inline void butterfly_bwd_range(uint16_t* a, uint16_t* b, size_t len,
                                  uint16_t twu) const {
    if (twu == 0) {
      for (size_t v = 0; v < len; ++v) b[v] ^= a[v];
      return;
    }
    size_t v = 0;
#if defined(__aarch64__)
    if (len >= 16) {
      const NibbleLut lut = make_nibble_lut(twu);
      auto* pa = reinterpret_cast<uint8_t*>(a);
      auto* pb = reinterpret_cast<uint8_t*>(b);
      for (; v + 16 <= len; v += 16) {
        uint8x16x2_t b0 = vld2q_u8(pa + 2 * v);
        uint8x16x2_t b1 = vld2q_u8(pb + 2 * v);
        b1.val[0] = veorq_u8(b1.val[0], b0.val[0]);
        b1.val[1] = veorq_u8(b1.val[1], b0.val[1]);
        const uint8x16x2_t prod = mul_lut_16(lut, b1);
        b0.val[0] = veorq_u8(b0.val[0], prod.val[0]);
        b0.val[1] = veorq_u8(b0.val[1], prod.val[1]);
        vst2q_u8(pa + 2 * v, b0);
        vst2q_u8(pb + 2 * v, b1);
      }
    }
#endif
    for (; v < len; ++v) {
      b[v] ^= a[v];
      a[v] ^= mul(twu, b[v]);
    }
  }

  inline void butterfly_diag_range(uint16_t* a, uint16_t* b, size_t len,
                                   uint16_t twu) const {
    if (twu == 0) {
      for (size_t v = 0; v < len; ++v) b[v] ^= a[v];
      return;
    }
    size_t v = 0;
#if defined(__aarch64__)
    if (len >= 16) {
      const NibbleLut lut = make_nibble_lut(twu);
      auto* pa = reinterpret_cast<uint8_t*>(a);
      auto* pb = reinterpret_cast<uint8_t*>(b);
      for (; v + 16 <= len; v += 16) {
        uint8x16x2_t b0 = vld2q_u8(pa + 2 * v);
        uint8x16x2_t b1 = vld2q_u8(pb + 2 * v);
        const uint8x16x2_t prod = mul_lut_16(lut, b1);
        b1.val[0] = veorq_u8(b1.val[0], b0.val[0]);
        b1.val[1] = veorq_u8(b1.val[1], b0.val[1]);
        b0.val[0] = veorq_u8(b0.val[0], prod.val[0]);
        b0.val[1] = veorq_u8(b0.val[1], prod.val[1]);
        vst2q_u8(pa + 2 * v, b0);
        vst2q_u8(pb + 2 * v, b1);
      }
    }
#endif
    for (; v < len; ++v) {
      const uint16_t b1 = b[v];
      b[v] ^= a[v];
      a[v] ^= mul(twu, b1);
    }
  }

  void fft_plan(size_t l, const uint16_t* plan, size_t nz, uint16_t B[]) const {
    size_t active_len = nz;
    for (size_t i = l; i-- > 0;) {
      const size_t s = size_t(1) << i;
      const uint16_t* tw_i = plan + ((size_t(1) << (l - 1 - i)) - 1);
      const size_t nblocks = size_t(1) << (l - 1 - i);
      if (active_len <= s) {
        for (size_t u = 0; u < nblocks; ++u) {
          uint16_t* base = B + (u << (i + 1));
          std::memcpy(base + s, base, active_len * sizeof(uint16_t));
        }
      } else if (active_len < 2 * s) {
        const size_t full = active_len - s;
        const size_t copy_len = s - full;
        for (size_t u = 0; u < nblocks; ++u) {
          uint16_t* base = B + (u << (i + 1));
          butterfly_fwd_range(base, base + s, full, tw_i[u]);
          std::memcpy(base + s + full, base + full,
                      copy_len * sizeof(uint16_t));
        }
        active_len = s;
      } else {
        for (size_t u = 0; u < nblocks; ++u) {
          uint16_t* base = B + (u << (i + 1));
          butterfly_fwd_range(base, base + s, s, tw_i[u]);
        }
        active_len = s;
      }
    }
  }

  void fft_pruned(size_t l, const uint16_t* plan, size_t nz, uint16_t B[],
                  const std::vector<size_t>& sorted_offs) const {
    size_t active_len = nz;
    for (size_t i = l; i-- > 0;) {
      const size_t s = size_t(1) << i;
      const uint16_t* tw_i = plan + ((size_t(1) << (l - 1 - i)) - 1);
      size_t prev_u = ~size_t(0);
      for (size_t off : sorted_offs) {
        const size_t u = off >> (i + 1);
        if (u == prev_u) continue;
        prev_u = u;
        uint16_t* base = B + (u << (i + 1));
        if (active_len <= s) {
          std::memcpy(base + s, base, active_len * sizeof(uint16_t));
        } else if (active_len < 2 * s) {
          const size_t full = active_len - s;
          butterfly_fwd_range(base, base + s, full, tw_i[u]);
          std::memcpy(base + s + full, base + full,
                      (s - full) * sizeof(uint16_t));
        } else {
          butterfly_fwd_range(base, base + s, s, tw_i[u]);
        }
      }
      if (active_len > s) active_len = s;
    }
  }

  void fft_sub(size_t l, size_t coset, uint16_t B[]) const {
    for (size_t i = l; i-- > 0;) {
      const size_t s = size_t(1) << i;
      twiddles(i, l, coset, tw_.data());
      const size_t nblocks = size_t(1) << (l - 1 - i);
      for (size_t u = 0; u < nblocks; ++u) {
        uint16_t* base = B + (u << (i + 1));
        butterfly_fwd_range(base, base + s, s, tw_[u]);
      }
    }
  }

  void ifft_sub(size_t l, size_t coset, uint16_t B[]) const {
    for (size_t i = 0; i < l; ++i) {
      const size_t s = size_t(1) << i;
      twiddles(i, l, coset, tw_.data());
      const size_t nblocks = size_t(1) << (l - 1 - i);
      for (size_t u = 0; u < nblocks; ++u) {
        uint16_t* base = B + (u << (i + 1));
        butterfly_bwd_range(base, base + s, s, tw_[u]);
      }
    }
  }

  void bidir_recur(size_t i, size_t coset, size_t k, uint16_t B[]) const {
    if (i-- > 0) {
      const size_t s = size_t(1) << i;
      const uint16_t twu = twiddle(i, coset);
      if (k < s) {
        butterfly_fwd_range(B + k, B + k + s, s - k, twu);
        bidir_recur(i, coset, k, B);
        butterfly_diag_range(B, B + s, k, twu);
        fft_sub(i, coset + s, B + s);
      } else {
        ifft_sub(i, coset, B);
        butterfly_diag_range(B + (k - s), B + k, 2 * s - k, twu);
        bidir_recur(i, coset + s, k - s, B + s);
        butterfly_bwd_range(B, B + s, k - s, twu);
      }
    }
  }

  size_t n_, m_, l_, fftn_, ncosets_, plan_stride_;
  uint16_t poly_;
  uint32_t mu_;
  uint16_t w_hat_[kSubFieldBits][kSubFieldBits];
  std::vector<uint16_t> coset_tw_;
  mutable std::vector<uint16_t> c_;
  mutable std::vector<uint16_t> work_;
  mutable std::vector<uint16_t> tw_;
};

}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_GF2K_LCH14_GF16_H_
