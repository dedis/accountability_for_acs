// Native 32-bit NTT convolution for Fp24 with q = 8380417 = 2^23 - 2^13 + 1
// (not upstream). Because 2^13 = 8192 divides q - 1, any convolution with
// padding <= 8192 runs directly in Fp24 using a bit-reversal-free DIF/DIT
// radix-2 NTT with 4-wide AArch64 NEON Montgomery butterflies instead of
// lifting into 64-bit CRT<1, Fp24>. Larger sizes or other moduli fall back to
// CRTConvolution<CRT<1, Fp24>, Fp24>.

#ifndef PRIVACY_PROOFS_ZK_LIB_ALGEBRA_FP24_NTT_CONVOLUTION_H_
#define PRIVACY_PROOFS_ZK_LIB_ALGEBRA_FP24_NTT_CONVOLUTION_H_

#include <stddef.h>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <vector>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

#include "algebra/convolution.h"
#include "algebra/crt.h"
#include "algebra/crt_convolution.h"
#include "algebra/fp24.h"
#include "util/panic.h"

namespace proofs {

class Fp24NttConvolution {
  using Elt = Fp24::Elt;
  using Fallback = CRTConvolution<CRT<1, Fp24>, Fp24>;

  static constexpr uint32_t kQ = 8380417u;
  static constexpr size_t kMaxNtt = 8192u;
  // Primitive 8192-th root of unity mod kQ: 7^1023 mod kQ.
  static constexpr uint32_t kOmega8192 = 3145688u;
  // (-kQ^{-1}) mod 2^32 so (a + ((uint32_t(a) * kQInvNeg) * kQ)) >> 32 == a * R^{-1} mod kQ.
  static constexpr uint32_t kQInvNeg = 0xfc7fdfffu;
  // 2^32 mod kQ.
  static constexpr uint32_t kRModQ = 4193792u;

  static inline uint32_t add_mod(uint32_t a, uint32_t b) {
    uint32_t s = a + b;
    return s >= kQ ? s - kQ : s;
  }

  static inline uint32_t sub_mod(uint32_t a, uint32_t b) {
    return a >= b ? a - b : a + kQ - b;
  }

  static inline uint32_t mont_mul(uint32_t a, uint32_t b) {
    const uint64_t p = uint64_t(a) * b;
    const uint32_t t = static_cast<uint32_t>(p) * kQInvNeg;
    const uint32_t r = static_cast<uint32_t>((p + uint64_t(t) * kQ) >> 32);
    return r >= kQ ? r - kQ : r;
  }

  static uint32_t pow_mod(uint32_t base, uint32_t exp) {
    uint64_t r = 1, b = base;
    while (exp > 0) {
      if (exp & 1) r = (r * b) % kQ;
      b = (b * b) % kQ;
      exp >>= 1;
    }
    return static_cast<uint32_t>(r);
  }

  static uint32_t to_mont(uint32_t a) {
    return static_cast<uint32_t>((uint64_t(a) * kRModQ) % kQ);
  }

#if defined(__aarch64__)
  static inline uint32x4_t add_mod4(uint32x4_t a, uint32x4_t b, uint32x4_t vq) {
    const uint32x4_t s = vaddq_u32(a, b);
    return vsubq_u32(s, vandq_u32(vcgeq_u32(s, vq), vq));
  }

  static inline uint32x4_t sub_mod4(uint32x4_t a, uint32x4_t b, uint32x4_t vq) {
    const uint32x4_t d = vsubq_u32(a, b);
    return vaddq_u32(d, vandq_u32(vcltq_u32(a, b), vq));
  }

  static inline uint32x4_t mont_mul4(uint32x4_t a, uint32x4_t b, uint32x4_t vq,
                                     uint32x2_t vq_lo, uint32x4_t vqinv) {
    uint64x2_t p0 = vmull_u32(vget_low_u32(a), vget_low_u32(b));
    uint64x2_t p1 = vmull_u32(vget_high_u32(a), vget_high_u32(b));
    const uint32x4_t plo =
        vuzp1q_u32(vreinterpretq_u32_u64(p0), vreinterpretq_u32_u64(p1));
    const uint32x4_t t = vmulq_u32(plo, vqinv);
    p0 = vmlal_u32(p0, vget_low_u32(t), vq_lo);
    p1 = vmlal_u32(p1, vget_high_u32(t), vq_lo);
    const uint32x4_t r =
        vuzp2q_u32(vreinterpretq_u32_u64(p0), vreinterpretq_u32_u64(p1));
    return vsubq_u32(r, vandq_u32(vcgeq_u32(r, vq), vq));
  }
#endif

  // Forward Decimation-In-Frequency NTT: natural order -> bit-reversed order.
  // Twiddles are stored in Montgomery form (w^j * R mod q), so elements stay
  // in standard [0, q).
  static void dif_ntt(uint32_t* a, size_t n, const uint32_t* tw) {
    const uint32_t* tp = tw;
#if defined(__aarch64__)
    const uint32x4_t vq = vdupq_n_u32(kQ);
    const uint32x2_t vq_lo = vdup_n_u32(kQ);
    const uint32x4_t vqinv = vdupq_n_u32(kQInvNeg);
#endif
    for (size_t len = n >> 1; len >= 1; len >>= 1) {
#if defined(__aarch64__)
      if (len >= 4) {
        for (size_t base = 0; base < n; base += 2 * len) {
          uint32_t* lo = a + base;
          uint32_t* hi = lo + len;
          for (size_t j = 0; j < len; j += 4) {
            const uint32x4_t u = vld1q_u32(lo + j);
            const uint32x4_t v = vld1q_u32(hi + j);
            const uint32x4_t w = vld1q_u32(tp + j);
            vst1q_u32(lo + j, add_mod4(u, v, vq));
            vst1q_u32(hi + j, mont_mul4(sub_mod4(u, v, vq), w, vq, vq_lo, vqinv));
          }
        }
        tp += len;
        continue;
      }
#endif
      if (len == 1) {
        for (size_t base = 0; base < n; base += 2) {
          const uint32_t u = a[base], v = a[base + 1];
          a[base] = add_mod(u, v);
          a[base + 1] = sub_mod(u, v);
        }
      } else {
        for (size_t base = 0; base < n; base += 2 * len) {
          uint32_t* lo = a + base;
          uint32_t* hi = lo + len;
          const uint32_t u0 = lo[0], v0 = hi[0];
          lo[0] = add_mod(u0, v0);
          hi[0] = sub_mod(u0, v0);
          for (size_t j = 1; j < len; ++j) {
            const uint32_t u = lo[j], v = hi[j];
            lo[j] = add_mod(u, v);
            hi[j] = mont_mul(sub_mod(u, v), tp[j]);
          }
        }
      }
      tp += len;
    }
  }

  // Inverse Decimation-In-Time NTT: bit-reversed order -> natural order.
  static void dit_intt(uint32_t* a, size_t n, const uint32_t* tw) {
    const uint32_t* tp = tw;
#if defined(__aarch64__)
    const uint32x4_t vq = vdupq_n_u32(kQ);
    const uint32x2_t vq_lo = vdup_n_u32(kQ);
    const uint32x4_t vqinv = vdupq_n_u32(kQInvNeg);
#endif
    for (size_t len = 1; len < n; len <<= 1) {
#if defined(__aarch64__)
      if (len >= 4) {
        for (size_t base = 0; base < n; base += 2 * len) {
          uint32_t* lo = a + base;
          uint32_t* hi = lo + len;
          for (size_t j = 0; j < len; j += 4) {
            const uint32x4_t u = vld1q_u32(lo + j);
            const uint32x4_t v = vld1q_u32(hi + j);
            const uint32x4_t w = vld1q_u32(tp + j);
            const uint32x4_t t = mont_mul4(v, w, vq, vq_lo, vqinv);
            vst1q_u32(lo + j, add_mod4(u, t, vq));
            vst1q_u32(hi + j, sub_mod4(u, t, vq));
          }
        }
        tp += len;
        continue;
      }
#endif
      if (len == 1) {
        for (size_t base = 0; base < n; base += 2) {
          const uint32_t u = a[base], v = a[base + 1];
          a[base] = add_mod(u, v);
          a[base + 1] = sub_mod(u, v);
        }
      } else {
        for (size_t base = 0; base < n; base += 2 * len) {
          uint32_t* lo = a + base;
          uint32_t* hi = lo + len;
          const uint32_t u0 = lo[0], v0 = hi[0];
          lo[0] = add_mod(u0, v0);
          hi[0] = sub_mod(u0, v0);
          for (size_t j = 1; j < len; ++j) {
            const uint32_t u = lo[j];
            const uint32_t t = mont_mul(hi[j], tp[j]);
            lo[j] = add_mod(u, t);
            hi[j] = sub_mod(u, t);
          }
        }
      }
      tp += len;
    }
  }

 public:
  Fp24NttConvolution(size_t n, size_t m, const Fp24& f, const Elt y[/*m*/])
      : n_(n), m_(m), pad_(choose_padding(m)) {
    if (f.m_ != kQ || pad_ > kMaxNtt) {
      fallback_ = std::make_unique<Fallback>(n, m, f, y);
      return;
    }
    tw_f_.reserve(pad_);
    tw_b_.reserve(pad_);
    const uint32_t w_n =
        pow_mod(kOmega8192, static_cast<uint32_t>(kMaxNtt / pad_));
    const uint32_t w_inv = pow_mod(w_n, kQ - 2);

    // Forward DIF stage twiddles: len = pad_/2 down to 1.
    for (size_t len = pad_ >> 1; len >= 1; len >>= 1) {
      const uint32_t step =
          pow_mod(w_n, static_cast<uint32_t>(pad_ / (2 * len)));
      uint64_t cur = 1;
      for (size_t j = 0; j < len; ++j) {
        tw_f_.push_back(to_mont(static_cast<uint32_t>(cur)));
        cur = (cur * step) % kQ;
      }
    }
    // Inverse DIT stage twiddles: len = 1 up to pad_/2.
    for (size_t len = 1; len < pad_; len <<= 1) {
      const uint32_t step =
          pow_mod(w_inv, static_cast<uint32_t>(pad_ / (2 * len)));
      uint64_t cur = 1;
      for (size_t j = 0; j < len; ++j) {
        tw_b_.push_back(to_mont(static_cast<uint32_t>(cur)));
        cur = (cur * step) % kQ;
      }
    }

    y_ntt_.assign(pad_, 0);
    for (size_t i = 0; i < m_; ++i) y_ntt_[i] = y[i].n;
    dif_ntt(y_ntt_.data(), pad_, tw_f_.data());
    // Pre-scale y_ntt by R / pad_ so mont_mul(x_ntt[i], y_ntt[i]) yields
    // x_ntt[i] * y_ntt[i] / pad_ in standard [0, q).
    const uint32_t inv_n = pow_mod(static_cast<uint32_t>(pad_), kQ - 2);
    const uint32_t scale = to_mont(inv_n);
    for (size_t i = 0; i < pad_; ++i) {
      y_ntt_[i] = static_cast<uint32_t>((uint64_t(y_ntt_[i]) * scale) % kQ);
    }
    buf_.resize(pad_);
  }

  void convolution(const Elt x[/*n_*/], Elt z[/*m_*/]) const {
    if (fallback_ != nullptr) {
      fallback_->convolution(x, z);
      return;
    }
    for (size_t i = 0; i < n_; ++i) buf_[i] = x[i].n;
    std::fill(buf_.begin() + n_, buf_.end(), 0u);
    dif_ntt(buf_.data(), pad_, tw_f_.data());
#if defined(__aarch64__)
    const uint32x4_t vq = vdupq_n_u32(kQ);
    const uint32x2_t vq_lo = vdup_n_u32(kQ);
    const uint32x4_t vqinv = vdupq_n_u32(kQInvNeg);
    size_t i = 0;
    for (; i + 4 <= pad_; i += 4) {
      const uint32x4_t a = vld1q_u32(buf_.data() + i);
      const uint32x4_t b = vld1q_u32(y_ntt_.data() + i);
      vst1q_u32(buf_.data() + i, mont_mul4(a, b, vq, vq_lo, vqinv));
    }
    for (; i < pad_; ++i) buf_[i] = mont_mul(buf_[i], y_ntt_[i]);
#else
    for (size_t i = 0; i < pad_; ++i) buf_[i] = mont_mul(buf_[i], y_ntt_[i]);
#endif
    dit_intt(buf_.data(), pad_, tw_b_.data());
    for (size_t j = 0; j < m_; ++j) z[j] = Elt{buf_[j]};
  }

 private:
  size_t n_, m_, pad_;
  std::unique_ptr<Fallback> fallback_;
  std::vector<uint32_t> tw_f_, tw_b_, y_ntt_;
  mutable std::vector<uint32_t> buf_;
};

class Fp24NttConvolutionFactory {
 public:
  using Convolver = Fp24NttConvolution;
  explicit Fp24NttConvolutionFactory(const Fp24& f) : f_(f) {}

  std::unique_ptr<const Convolver> make(size_t n, size_t m,
                                        const Fp24::Elt y[/*m*/]) const {
    return std::make_unique<const Convolver>(n, m, f_, y);
  }

 private:
  const Fp24& f_;
};

}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_ALGEBRA_FP24_NTT_CONVOLUTION_H_
