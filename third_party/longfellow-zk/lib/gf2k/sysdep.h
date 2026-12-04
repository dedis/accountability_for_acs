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

#ifndef PRIVACY_PROOFS_ZK_LIB_GF2K_SYSDEP_H_
#define PRIVACY_PROOFS_ZK_LIB_GF2K_SYSDEP_H_

#include <stddef.h>
#include <stdint.h>

#include <array>

// Hardcoded GF(2^128) SIMD arithmetic where
// GF(2^128) = GF(2)[x] / (x^128 + x^7 + x^2 + x + 1)

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>  // IWYU pragma: keep

namespace proofs {

using gf2_128_elt_t = __m128i;

static inline std::array<uint64_t, 2> uint64x2_of_gf2_128(gf2_128_elt_t x) {
  return std::array<uint64_t, 2>{static_cast<uint64_t>(x[0]),
                                 static_cast<uint64_t>(x[1])};
}

static inline gf2_128_elt_t gf2_128_of_uint64x2(
    const std::array<uint64_t, 2> &x) {
  // Cast to long long (as opposed to int64_t) is necessary because __m128i is
  // defined in terms of long long.
  return gf2_128_elt_t{static_cast<long long>(x[0]),
                       static_cast<long long>(x[1])};
}

static inline gf2_128_elt_t gf2_128_add(gf2_128_elt_t x, gf2_128_elt_t y) {
  return _mm_xor_si128(x, y);
}

static inline bool gf2_128_eq(gf2_128_elt_t x, gf2_128_elt_t y) {
  __m128i eq = _mm_cmpeq_epi8(x, y);
  return _mm_movemask_epi8(eq) == 0xffff;
}

// return t0 + x^64 * t1
static inline gf2_128_elt_t gf2_128_reduce(gf2_128_elt_t t0, gf2_128_elt_t t1) {
  const gf2_128_elt_t poly = {0x87};
  t0 = _mm_xor_si128(t0, _mm_slli_si128(t1, 8));
  t0 = _mm_xor_si128(t0, _mm_clmulepi64_si128(t1, poly, 0x01));
  return t0;
}

// 256-bit unreduced product (lo + x^128 * hi) via 3-way Karatsuba.
static inline void gf2_128_mul_wide(gf2_128_elt_t x, gf2_128_elt_t y,
                                    gf2_128_elt_t &lo, gf2_128_elt_t &hi) {
  const gf2_128_elt_t p0 = _mm_clmulepi64_si128(x, y, 0x00);
  const gf2_128_elt_t p2 = _mm_clmulepi64_si128(x, y, 0x11);
  const gf2_128_elt_t x01 = _mm_xor_si128(x, _mm_srli_si128(x, 8));
  const gf2_128_elt_t y01 = _mm_xor_si128(y, _mm_srli_si128(y, 8));
  const gf2_128_elt_t p1 = _mm_xor_si128(_mm_clmulepi64_si128(x01, y01, 0x00),
                                         _mm_xor_si128(p0, p2));
  lo = _mm_xor_si128(p0, _mm_slli_si128(p1, 8));
  hi = _mm_xor_si128(p2, _mm_srli_si128(p1, 8));
}

// Reduces any 256-bit polynomial lo + x^128 * hi mod (x^128 + x^7 + x^2 + x + 1).
static inline gf2_128_elt_t gf2_128_reduce_wide(gf2_128_elt_t lo,
                                                gf2_128_elt_t hi) {
  const gf2_128_elt_t poly = _mm_set1_epi64x(0x87);
  const gf2_128_elt_t r1 = _mm_clmulepi64_si128(hi, poly, 0x11);
  lo = _mm_xor_si128(lo, _mm_slli_si128(r1, 8));
  const gf2_128_elt_t h0 = _mm_xor_si128(hi, _mm_srli_si128(r1, 8));
  return _mm_xor_si128(lo, _mm_clmulepi64_si128(h0, poly, 0x00));
}

static inline gf2_128_elt_t gf2_128_mul(gf2_128_elt_t x, gf2_128_elt_t y) {
  gf2_128_elt_t lo, hi;
  gf2_128_mul_wide(x, y, lo, hi);
  return gf2_128_reduce_wide(lo, hi);
}

// Shifts 255-bit (lo, hi) left by 1 bit in SIMD (for GF2_128Ext<3> alpha = x).
static inline void gf2_128_shift_wide_1(gf2_128_elt_t lo, gf2_128_elt_t hi,
                                        gf2_128_elt_t &olo,
                                        gf2_128_elt_t &ohi) {
  const gf2_128_elt_t lo_c = _mm_srli_epi64(lo, 63);
  const gf2_128_elt_t hi_c = _mm_srli_epi64(hi, 63);
  olo = _mm_xor_si128(_mm_slli_epi64(lo, 1), _mm_slli_si128(lo_c, 8));
  ohi = _mm_xor_si128(_mm_slli_epi64(hi, 1),
                      _mm_xor_si128(_mm_srli_si128(lo_c, 8),
                                    _mm_slli_si128(hi_c, 8)));
}

// Shifts 128-bit x left by 121 bits into 256-bit (lo, hi) (for GF2_128Ext<2>).
static inline void gf2_128_shift_121(gf2_128_elt_t x, gf2_128_elt_t &olo,
                                     gf2_128_elt_t &ohi) {
  const gf2_128_elt_t shl57 = _mm_slli_epi64(x, 57);
  const gf2_128_elt_t shr7 = _mm_srli_epi64(x, 7);
  olo = _mm_slli_si128(shl57, 8);
  ohi = _mm_xor_si128(shr7, _mm_srli_si128(shl57, 8));
}
}  // namespace proofs
#elif defined(__aarch64__)
//
// Implementation for arm/neon with AES instructions.
// We assume that __aarch64__ implies AES, which isn't necessarily
// the case.  If this is a problem, change the defined(__aarch64__)
// above and the code will fall back to the non-AES implementation
// below.
//
#include <arm_neon.h>  // IWYU pragma: keep

namespace proofs {
using gf2_128_elt_t = poly64x2_t;

static inline std::array<uint64_t, 2> uint64x2_of_gf2_128(gf2_128_elt_t x) {
  return std::array<uint64_t, 2>{static_cast<uint64_t>(x[0]),
                                 static_cast<uint64_t>(x[1])};
}

static inline gf2_128_elt_t gf2_128_of_uint64x2(
    const std::array<uint64_t, 2>& x) {
  return gf2_128_elt_t{static_cast<poly64_t>(x[0]),
                       static_cast<poly64_t>(x[1])};
}

static inline gf2_128_elt_t vmull_low(gf2_128_elt_t t0, gf2_128_elt_t t1) {
  poly64_t tt0 = vgetq_lane_p64(t0, 0);
  poly64_t tt1 = vgetq_lane_p64(t1, 0);
  return vreinterpretq_p64_p128(vmull_p64(tt0, tt1));
}
static inline gf2_128_elt_t vmull_high(gf2_128_elt_t t0, gf2_128_elt_t t1) {
  return vreinterpretq_p64_p128(vmull_high_p64(t0, t1));
}

// return t0 + x^64 * t1
static inline gf2_128_elt_t gf2_128_reduce(gf2_128_elt_t t0, gf2_128_elt_t t1) {
  const gf2_128_elt_t poly = {0x0, 0x87};
  const gf2_128_elt_t zero = {0x0, 0x0};
  t0 = vaddq_p64(t0, vextq_p64(zero, t1, 1));
  t0 = vaddq_p64(t0, vmull_high(t1, poly));
  return t0;
}
static inline gf2_128_elt_t gf2_128_add(gf2_128_elt_t x, gf2_128_elt_t y) {
  return vaddq_p64(x, y);
}

static inline bool gf2_128_eq(gf2_128_elt_t x, gf2_128_elt_t y) {
  const uint32x4_t diff =
      vreinterpretq_u32_p64(vaddq_p64(x, y));
  return vmaxvq_u32(diff) == 0;
}

// 256-bit unreduced product (lo + x^128 * hi) via 3-way Karatsuba.
static inline void gf2_128_mul_wide(gf2_128_elt_t x, gf2_128_elt_t y,
                                    gf2_128_elt_t& lo, gf2_128_elt_t& hi) {
  const gf2_128_elt_t zero = {0x0, 0x0};
  const gf2_128_elt_t p0 = vmull_low(x, y);
  const gf2_128_elt_t p2 = vmull_high(x, y);
  const gf2_128_elt_t x01 = vaddq_p64(x, vextq_p64(x, zero, 1));
  const gf2_128_elt_t y01 = vaddq_p64(y, vextq_p64(y, zero, 1));
  const gf2_128_elt_t p1 = vaddq_p64(vmull_low(x01, y01), vaddq_p64(p0, p2));
  lo = vaddq_p64(p0, vextq_p64(zero, p1, 1));
  hi = vaddq_p64(p2, vextq_p64(p1, zero, 1));
}

// Reduces any 256-bit polynomial lo + x^128 * hi mod (x^128 + x^7 + x^2 + x + 1).
static inline gf2_128_elt_t gf2_128_reduce_wide(gf2_128_elt_t lo,
                                                gf2_128_elt_t hi) {
  const gf2_128_elt_t poly = {0x87, 0x87};
  const gf2_128_elt_t zero = {0x0, 0x0};
  const gf2_128_elt_t r1 = vmull_high(hi, poly);
  lo = vaddq_p64(lo, vextq_p64(zero, r1, 1));
  const gf2_128_elt_t h0 = vaddq_p64(hi, vextq_p64(r1, zero, 1));
  return vaddq_p64(lo, vmull_low(h0, poly));
}

static inline gf2_128_elt_t gf2_128_mul(gf2_128_elt_t x, gf2_128_elt_t y) {
  gf2_128_elt_t lo, hi;
  gf2_128_mul_wide(x, y, lo, hi);
  return gf2_128_reduce_wide(lo, hi);
}

// Shifts 255-bit (lo, hi) left by 1 bit in SIMD (for GF2_128Ext<3> alpha = x).
static inline void gf2_128_shift_wide_1(gf2_128_elt_t lo, gf2_128_elt_t hi,
                                        gf2_128_elt_t& olo,
                                        gf2_128_elt_t& ohi) {
  const uint64x2_t zero = vdupq_n_u64(0);
  const uint64x2_t l = vreinterpretq_u64_p64(lo);
  const uint64x2_t h = vreinterpretq_u64_p64(hi);
  const uint64x2_t lc = vshrq_n_u64(l, 63);
  const uint64x2_t hc = vshrq_n_u64(h, 63);
  olo = vreinterpretq_p64_u64(
      veorq_u64(vshlq_n_u64(l, 1), vextq_u64(zero, lc, 1)));
  ohi = vreinterpretq_p64_u64(
      veorq_u64(vshlq_n_u64(h, 1), vextq_u64(lc, hc, 1)));
}

// Shifts 128-bit x left by 121 bits into 256-bit (lo, hi) (for GF2_128Ext<2>).
static inline void gf2_128_shift_121(gf2_128_elt_t x, gf2_128_elt_t& olo,
                                     gf2_128_elt_t& ohi) {
  const uint64x2_t zero = vdupq_n_u64(0);
  const uint64x2_t u = vreinterpretq_u64_p64(x);
  const uint64x2_t shl57 = vshlq_n_u64(u, 57);
  const uint64x2_t shr7 = vshrq_n_u64(u, 7);
  olo = vreinterpretq_p64_u64(vextq_u64(zero, shl57, 1));
  ohi = vreinterpretq_p64_u64(veorq_u64(shr7, vextq_u64(shl57, zero, 1)));
}
}  // namespace proofs

#elif defined(__arm__) || defined(__aarch64__)
//
// Implementation for arm/neon without AES instructions
//
#include <arm_neon.h>  // IWYU pragma: keep

namespace proofs {
using gf2_128_elt_t = poly64x2_t;

static inline std::array<uint64_t, 2> uint64x2_of_gf2_128(gf2_128_elt_t x) {
  return std::array<uint64_t, 2>{static_cast<uint64_t>(x[0]),
                                 static_cast<uint64_t>(x[1])};
}

static inline gf2_128_elt_t gf2_128_of_uint64x2(
    const std::array<uint64_t, 2>& x) {
  return gf2_128_elt_t{static_cast<poly64_t>(x[0]),
                       static_cast<poly64_t>(x[1])};
}

static inline gf2_128_elt_t gf2_128_add(gf2_128_elt_t x, gf2_128_elt_t y) {
  return vaddq_p64(x, y);
}

// Emulate vmull_p64() with vmull_p8().
//
// This emulation is pretty naive and it performs a lot of permutations.
//
// A possibly better alternative appears in Danilo Câmara, Conrado
// Gouvêa, Julio López, Ricardo Dahab, "Fast Software Polynomial
// Multiplication on ARM Processors Using the NEON Engine", 1st
// Cross-Domain Conference and Workshop on Availability, Reliability,
// and Security in Information Systems (CD-ARES), Sep 2013,
// Regensburg, Germany. pp.137-154. ⟨hal-01506572⟩
//
// However, the code from that paper makes heavy use of type
// punning of 128-bit registers as two 64-bit registers, which
// I don't know how to express in C.
static inline poly8x16_t pmul64x8(poly8x8_t x, poly8_t y) {
  const poly8x16_t zero{};
  poly8x16_t prod = vmull_p8(x, vdup_n_p8(y));
  poly8x16x2_t uzp = vuzpq_p8(prod, zero);
  return vaddq_p8(uzp.val[0], vextq_p8(uzp.val[1], uzp.val[1], 15));
}

// multiply/add.  Return (cout, s) = cin + x * y where the final sum
// would be (cout << 8) + s.
static inline poly8x16x2_t pmac64x8(poly8x16_t cin, poly8x8_t x, poly8_t y) {
  const poly8x16_t zero{};
  poly8x16_t prod = vmull_p8(x, vdup_n_p8(y));
  poly8x16x2_t uzp = vuzpq_p8(prod, zero);
  uzp.val[0] = vaddq_p8(uzp.val[0], cin);
  return uzp;
}

static inline poly8x16_t pmul64x64(poly8x8_t x, poly8x8_t y) {
  poly8x16_t r{};

  poly8x16x2_t prod = pmac64x8(r, x, y[0]);
  r = prod.val[0];

  prod = pmac64x8(prod.val[1], x, y[1]);
  r = vaddq_p8(r, vextq_p8(prod.val[0], prod.val[0], 15));

  prod = pmac64x8(prod.val[1], x, y[2]);
  r = vaddq_p8(r, vextq_p8(prod.val[0], prod.val[0], 14));

  prod = pmac64x8(prod.val[1], x, y[3]);
  r = vaddq_p8(r, vextq_p8(prod.val[0], prod.val[0], 13));

  prod = pmac64x8(prod.val[1], x, y[4]);
  r = vaddq_p8(r, vextq_p8(prod.val[0], prod.val[0], 12));

  prod = pmac64x8(prod.val[1], x, y[5]);
  r = vaddq_p8(r, vextq_p8(prod.val[0], prod.val[0], 11));

  prod = pmac64x8(prod.val[1], x, y[6]);
  r = vaddq_p8(r, vextq_p8(prod.val[0], prod.val[0], 10));

  prod = pmac64x8(prod.val[1], x, y[7]);
  r = vaddq_p8(r, vextq_p8(prod.val[0], prod.val[0], 9));
  r = vaddq_p8(r, vextq_p8(prod.val[1], prod.val[1], 8));

  return r;
}

static inline gf2_128_elt_t vmull_low(gf2_128_elt_t t0, gf2_128_elt_t t1) {
  // vreinterpretq_p64_p8() seems not to be defined, use
  // static_cast<poly64x2_t>
  return static_cast<poly64x2_t>(pmul64x64(vget_low_p8(t0), vget_low_p8(t1)));
}
static inline gf2_128_elt_t vmull_high(gf2_128_elt_t t0, gf2_128_elt_t t1) {
  return static_cast<poly64x2_t>(pmul64x64(vget_high_p8(t0), vget_high_p8(t1)));
}

// vextq_p64() seems not to be defined.
static inline gf2_128_elt_t vextq_p64_1_emul(gf2_128_elt_t t0,
                                             gf2_128_elt_t t1) {
  return static_cast<poly64x2_t>(
      vextq_p8(static_cast<poly8x16_t>(t0), static_cast<poly8x16_t>(t1), 8));
}

// return t0 + x^64 * t1
static inline gf2_128_elt_t gf2_128_reduce(gf2_128_elt_t t0, gf2_128_elt_t t1) {
  const poly8_t poly = static_cast<poly8_t>(0x87);
  const gf2_128_elt_t zero = {0x0, 0x0};
  t0 = vaddq_p64(t0, vextq_p64_1_emul(zero, t1));
  t0 = vaddq_p64(t0, pmul64x8(vget_high_p8(t1), poly));
  return t0;
}

static inline gf2_128_elt_t gf2_128_mul(gf2_128_elt_t x, gf2_128_elt_t y) {
  gf2_128_elt_t swx = vextq_p64_1_emul(x, x);
  gf2_128_elt_t t1a = vmull_high(swx, y);
  gf2_128_elt_t t1b = vmull_low(swx, y);
  gf2_128_elt_t t1 = vaddq_p64(t1a, t1b);
  gf2_128_elt_t t2 = vmull_high(x, y);
  t1 = gf2_128_reduce(t1, t2);
  gf2_128_elt_t t0 = vmull_low(x, y);
  t0 = gf2_128_reduce(t0, t1);
  return t0;
}

static inline bool gf2_128_eq(gf2_128_elt_t x, gf2_128_elt_t y) {
  auto a = uint64x2_of_gf2_128(x);
  auto b = uint64x2_of_gf2_128(y);
  return ((a[0] ^ b[0]) | (a[1] ^ b[1])) == 0;
}

// 256-bit unreduced product (lo + x^128 * hi).
static inline void gf2_128_mul_wide(gf2_128_elt_t x, gf2_128_elt_t y,
                                    gf2_128_elt_t& lo, gf2_128_elt_t& hi) {
  const gf2_128_elt_t zero = {0x0, 0x0};
  gf2_128_elt_t swx = vextq_p64_1_emul(x, x);
  const gf2_128_elt_t p0 = vmull_low(x, y);
  const gf2_128_elt_t p1 = vaddq_p64(vmull_high(swx, y), vmull_low(swx, y));
  const gf2_128_elt_t p2 = vmull_high(x, y);
  lo = vaddq_p64(p0, vextq_p64_1_emul(zero, p1));
  hi = vaddq_p64(p2, vextq_p64_1_emul(p1, zero));
}

static inline gf2_128_elt_t gf2_128_reduce_wide(gf2_128_elt_t lo,
                                                gf2_128_elt_t hi) {
  const gf2_128_elt_t zero = {0x0, 0x0};
  return gf2_128_reduce(lo, gf2_128_reduce(zero, hi));
}

static inline void gf2_128_shift_wide_1(gf2_128_elt_t lo, gf2_128_elt_t hi,
                                        gf2_128_elt_t& olo,
                                        gf2_128_elt_t& ohi) {
  auto l = uint64x2_of_gf2_128(lo);
  auto h = uint64x2_of_gf2_128(hi);
  olo = gf2_128_of_uint64x2({l[0] << 1, (l[1] << 1) | (l[0] >> 63)});
  ohi = gf2_128_of_uint64x2(
      {(h[0] << 1) | (l[1] >> 63), (h[1] << 1) | (h[0] >> 63)});
}

static inline void gf2_128_shift_121(gf2_128_elt_t x, gf2_128_elt_t& olo,
                                     gf2_128_elt_t& ohi) {
  auto a = uint64x2_of_gf2_128(x);
  olo = gf2_128_of_uint64x2({0, a[0] << 57});
  ohi = gf2_128_of_uint64x2({(a[0] >> 7) ^ (a[1] << 57), a[1] >> 7});
}

}  // namespace proofs
#else

namespace proofs {
// Generic implementation assuming a 64x64->64 integer multiplier.
struct gf2_128_elt_t {
  uint64_t l[2];
};

static inline std::array<uint64_t, 2> uint64x2_of_gf2_128(gf2_128_elt_t x) {
  return std::array<uint64_t, 2>{x.l[0], x.l[1]};
}

static inline gf2_128_elt_t gf2_128_of_uint64x2(
    const std::array<uint64_t, 2>& x) {
  return gf2_128_elt_t{x[0], x[1]};
}

static inline gf2_128_elt_t gf2_128_add(gf2_128_elt_t x, gf2_128_elt_t y) {
  return gf2_128_elt_t{x.l[0] ^ y.l[0], x.l[1] ^ y.l[1]};
}

// 64x64->64 bit GF(2)[X] multiplication via Kronecker
// substitution.  Modeled after the Highway library
// https://github.com/google/highway/blob/master/hwy/ops/generic_ops-inl.h
// and the ghash implementation in BearSSL.
static inline uint64_t clmul64_lo(uint64_t x, uint64_t y) {
  uint64_t m0 = 0x1111111111111111ull, m1 = 0x2222222222222222ull,
           m2 = 0x4444444444444444ull, m3 = 0x8888888888888888ull;
  uint64_t x0 = x & m0, x1 = x & m1, x2 = x & m2, x3 = x & m3;
  uint64_t y0 = y & m0, y1 = y & m1, y2 = y & m2, y3 = y & m3;
  uint64_t z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
  uint64_t z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
  uint64_t z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
  uint64_t z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);
  return (z0 & m0) | (z1 & m1) | (z2 & m2) | (z3 & m3);
}

static inline uint64_t bitrev64(uint64_t n) {
  n = ((n >> 1) & 0x5555555555555555ull) | ((n & 0x5555555555555555ull) << 1);
  n = ((n >> 2) & 0x3333333333333333ull) | ((n & 0x3333333333333333ull) << 2);
  n = ((n >> 4) & 0x0f0f0f0f0f0f0f0full) | ((n & 0x0f0f0f0f0f0f0f0full) << 4);
  n = ((n >> 8) & 0x00ff00ff00ff00ffull) | ((n & 0x00ff00ff00ff00ffull) << 8);
  n = ((n >> 16) & 0x0000ffff0000ffffull) | ((n & 0x0000ffff0000ffffull) << 16);
  return (n << 32) | (n >> 32);
}

static inline uint64_t clmul64_hi(uint64_t x, uint64_t y) {
  return bitrev64(clmul64_lo(bitrev64(x), bitrev64(y))) >> 1;
}

// 64x64 -> 128
static inline gf2_128_elt_t clmul64(uint64_t x, uint64_t y) {
  return gf2_128_elt_t{clmul64_lo(x, y), clmul64_hi(x, y)};
}

// return (t0 + x^64 * t1)
static inline gf2_128_elt_t gf2_128_reduce(gf2_128_elt_t t0, gf2_128_elt_t t1) {
  uint64_t a = t1.l[1];
  t0.l[0] ^= a;
  t0.l[0] ^= a << 1;
  t0.l[1] ^= a >> 63;
  t0.l[0] ^= a << 2;
  t0.l[1] ^= a >> 62;
  t0.l[0] ^= a << 7;
  t0.l[1] ^= a >> 57;
  t0.l[1] ^= t1.l[0];
  return t0;
}
static inline gf2_128_elt_t gf2_128_mul(gf2_128_elt_t x, gf2_128_elt_t y) {
  // karatsuba
  gf2_128_elt_t t0 = clmul64(x.l[0], y.l[0]);
  gf2_128_elt_t t2 = clmul64(x.l[1], y.l[1]);
  gf2_128_elt_t t1 = clmul64(x.l[0] ^ x.l[1], y.l[0] ^ y.l[1]);
  t1 = gf2_128_add(t1, gf2_128_add(t0, t2));
  t1 = gf2_128_reduce(t1, t2);
  t0 = gf2_128_reduce(t0, t1);
  return t0;
}

static inline bool gf2_128_eq(gf2_128_elt_t x, gf2_128_elt_t y) {
  return ((x.l[0] ^ y.l[0]) | (x.l[1] ^ y.l[1])) == 0;
}

// 256-bit unreduced product (lo + x^128 * hi) via 3-way Karatsuba.
static inline void gf2_128_mul_wide(gf2_128_elt_t x, gf2_128_elt_t y,
                                    gf2_128_elt_t& lo, gf2_128_elt_t& hi) {
  const gf2_128_elt_t p0 = clmul64(x.l[0], y.l[0]);
  const gf2_128_elt_t p2 = clmul64(x.l[1], y.l[1]);
  gf2_128_elt_t p1 = clmul64(x.l[0] ^ x.l[1], y.l[0] ^ y.l[1]);
  p1 = gf2_128_add(p1, gf2_128_add(p0, p2));
  lo = gf2_128_elt_t{p0.l[0], p0.l[1] ^ p1.l[0]};
  hi = gf2_128_elt_t{p2.l[0] ^ p1.l[1], p2.l[1]};
}

static inline gf2_128_elt_t gf2_128_reduce_wide(gf2_128_elt_t lo,
                                                gf2_128_elt_t hi) {
  return gf2_128_reduce(lo, gf2_128_reduce(gf2_128_elt_t{0, 0}, hi));
}

static inline void gf2_128_shift_wide_1(gf2_128_elt_t lo, gf2_128_elt_t hi,
                                        gf2_128_elt_t& olo,
                                        gf2_128_elt_t& ohi) {
  olo = gf2_128_elt_t{lo.l[0] << 1, (lo.l[1] << 1) | (lo.l[0] >> 63)};
  ohi = gf2_128_elt_t{(hi.l[0] << 1) | (lo.l[1] >> 63),
                      (hi.l[1] << 1) | (hi.l[0] >> 63)};
}

static inline void gf2_128_shift_121(gf2_128_elt_t x, gf2_128_elt_t& olo,
                                     gf2_128_elt_t& ohi) {
  olo = gf2_128_elt_t{0, x.l[0] << 57};
  ohi = gf2_128_elt_t{(x.l[0] >> 7) ^ (x.l[1] << 57), x.l[1] >> 7};
}
}  // namespace proofs

#endif

#endif  // PRIVACY_PROOFS_ZK_LIB_GF2K_SYSDEP_H_
