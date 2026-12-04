// Direct flat-state Keccak-f[1600] (scalar 64-bit + ARMv8.2-A SHA3 2-way NEON)
// for zero-allocation SHAKE256 / ShakePRF hashing.

#ifndef PRIVACY_PROOFS_ZK_LIB_UTIL_KECCAK_H_
#define PRIVACY_PROOFS_ZK_LIB_UTIL_KECCAK_H_

#include <cstddef>
#include <cstdint>

#if defined(__aarch64__) && defined(__ARM_FEATURE_SHA3)
#include <arm_neon.h>
#endif

namespace proofs {
namespace keccak_detail {

inline constexpr uint64_t kRoundConst[24] = {
    0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808aull,
    0x8000000080008000ull, 0x000000000000808bull, 0x0000000080000001ull,
    0x8000000080008081ull, 0x8000000000008009ull, 0x000000000000008aull,
    0x0000000000000088ull, 0x0000000080008009ull, 0x000000008000000aull,
    0x000000008000808bull, 0x800000000000008bull, 0x8000000000008089ull,
    0x8000000000008003ull, 0x8000000000008002ull, 0x8000000000000080ull,
    0x000000000000800aull, 0x800000008000000aull, 0x8000000080008081ull,
    0x8000000000008080ull, 0x0000000080000001ull, 0x8000000080008008ull,
};

static inline uint64_t rotl64(uint64_t x, unsigned r) {
  return (x << r) | (x >> (64u - r));
}

// Single-state 24-round Keccak-f[1600] (FIPS 202), kept in 25 registers.
static inline void keccak_f1600(uint64_t st[25]) {
  uint64_t a00 = st[0],  a01 = st[1],  a02 = st[2],  a03 = st[3],  a04 = st[4];
  uint64_t a05 = st[5],  a06 = st[6],  a07 = st[7],  a08 = st[8],  a09 = st[9];
  uint64_t a10 = st[10], a11 = st[11], a12 = st[12], a13 = st[13], a14 = st[14];
  uint64_t a15 = st[15], a16 = st[16], a17 = st[17], a18 = st[18], a19 = st[19];
  uint64_t a20 = st[20], a21 = st[21], a22 = st[22], a23 = st[23], a24 = st[24];

  for (size_t round = 0; round < 24; ++round) {
    // Theta
    const uint64_t c0 = a00 ^ a05 ^ a10 ^ a15 ^ a20;
    const uint64_t c1 = a01 ^ a06 ^ a11 ^ a16 ^ a21;
    const uint64_t c2 = a02 ^ a07 ^ a12 ^ a17 ^ a22;
    const uint64_t c3 = a03 ^ a08 ^ a13 ^ a18 ^ a23;
    const uint64_t c4 = a04 ^ a09 ^ a14 ^ a19 ^ a24;

    const uint64_t d0 = c4 ^ rotl64(c1, 1);
    const uint64_t d1 = c0 ^ rotl64(c2, 1);
    const uint64_t d2 = c1 ^ rotl64(c3, 1);
    const uint64_t d3 = c2 ^ rotl64(c4, 1);
    const uint64_t d4 = c3 ^ rotl64(c0, 1);

    // Rho + Pi (b[x + 5*y] = rotl(a[src] ^ d[src%5], r[src]))
    const uint64_t b00 = a00 ^ d0;
    const uint64_t b01 = rotl64(a06 ^ d1, 44);
    const uint64_t b02 = rotl64(a12 ^ d2, 43);
    const uint64_t b03 = rotl64(a18 ^ d3, 21);
    const uint64_t b04 = rotl64(a24 ^ d4, 14);

    const uint64_t b05 = rotl64(a03 ^ d3, 28);
    const uint64_t b06 = rotl64(a09 ^ d4, 20);
    const uint64_t b07 = rotl64(a10 ^ d0, 3);
    const uint64_t b08 = rotl64(a16 ^ d1, 45);
    const uint64_t b09 = rotl64(a22 ^ d2, 61);

    const uint64_t b10 = rotl64(a01 ^ d1, 1);
    const uint64_t b11 = rotl64(a07 ^ d2, 6);
    const uint64_t b12 = rotl64(a13 ^ d3, 25);
    const uint64_t b13 = rotl64(a19 ^ d4, 8);
    const uint64_t b14 = rotl64(a20 ^ d0, 18);

    const uint64_t b15 = rotl64(a04 ^ d4, 27);
    const uint64_t b16 = rotl64(a05 ^ d0, 36);
    const uint64_t b17 = rotl64(a11 ^ d1, 10);
    const uint64_t b18 = rotl64(a17 ^ d2, 15);
    const uint64_t b19 = rotl64(a23 ^ d3, 56);

    const uint64_t b20 = rotl64(a02 ^ d2, 62);
    const uint64_t b21 = rotl64(a08 ^ d3, 55);
    const uint64_t b22 = rotl64(a14 ^ d4, 39);
    const uint64_t b23 = rotl64(a15 ^ d0, 41);
    const uint64_t b24 = rotl64(a21 ^ d1, 2);

    // Chi + Iota
    a00 = b00 ^ ((~b01) & b02) ^ kRoundConst[round];
    a01 = b01 ^ ((~b02) & b03);
    a02 = b02 ^ ((~b03) & b04);
    a03 = b03 ^ ((~b04) & b00);
    a04 = b04 ^ ((~b00) & b01);

    a05 = b05 ^ ((~b06) & b07);
    a06 = b06 ^ ((~b07) & b08);
    a07 = b07 ^ ((~b08) & b09);
    a08 = b08 ^ ((~b09) & b05);
    a09 = b09 ^ ((~b05) & b06);

    a10 = b10 ^ ((~b11) & b12);
    a11 = b11 ^ ((~b12) & b13);
    a12 = b12 ^ ((~b13) & b14);
    a13 = b13 ^ ((~b14) & b10);
    a14 = b14 ^ ((~b10) & b11);

    a15 = b15 ^ ((~b16) & b17);
    a16 = b16 ^ ((~b17) & b18);
    a17 = b17 ^ ((~b18) & b19);
    a18 = b18 ^ ((~b19) & b15);
    a19 = b19 ^ ((~b15) & b16);

    a20 = b20 ^ ((~b21) & b22);
    a21 = b21 ^ ((~b22) & b23);
    a22 = b22 ^ ((~b23) & b24);
    a23 = b23 ^ ((~b24) & b20);
    a24 = b24 ^ ((~b20) & b21);
  }

  st[0] = a00;  st[1] = a01;  st[2] = a02;  st[3] = a03;  st[4] = a04;
  st[5] = a05;  st[6] = a06;  st[7] = a07;  st[8] = a08;  st[9] = a09;
  st[10] = a10; st[11] = a11; st[12] = a12; st[13] = a13; st[14] = a14;
  st[15] = a15; st[16] = a16; st[17] = a17; st[18] = a18; st[19] = a19;
  st[20] = a20; st[21] = a21; st[22] = a22; st[23] = a23; st[24] = a24;
}

// 2-way parallel Keccak-f[1600]: uses ARMv8.2-A SHA3 instructions (EOR3,
// RAX1, XAR, BCAX) when available, falling back to two scalar permutations.
static inline void keccak_f1600_x2(uint64_t s0[25], uint64_t s1[25]) {
#if defined(__aarch64__) && defined(__ARM_FEATURE_SHA3)
  auto load2 = [&](size_t i) -> uint64x2_t {
    return vcombine_u64(vcreate_u64(s0[i]), vcreate_u64(s1[i]));
  };
  auto store2 = [&](size_t i, uint64x2_t v) {
    s0[i] = vgetq_lane_u64(v, 0);
    s1[i] = vgetq_lane_u64(v, 1);
  };

  uint64x2_t a00 = load2(0),  a01 = load2(1),  a02 = load2(2),  a03 = load2(3),  a04 = load2(4);
  uint64x2_t a05 = load2(5),  a06 = load2(6),  a07 = load2(7),  a08 = load2(8),  a09 = load2(9);
  uint64x2_t a10 = load2(10), a11 = load2(11), a12 = load2(12), a13 = load2(13), a14 = load2(14);
  uint64x2_t a15 = load2(15), a16 = load2(16), a17 = load2(17), a18 = load2(18), a19 = load2(19);
  uint64x2_t a20 = load2(20), a21 = load2(21), a22 = load2(22), a23 = load2(23), a24 = load2(24);

  for (size_t round = 0; round < 24; ++round) {
    const uint64x2_t c0 = veor3q_u64(veor3q_u64(a00, a05, a10), a15, a20);
    const uint64x2_t c1 = veor3q_u64(veor3q_u64(a01, a06, a11), a16, a21);
    const uint64x2_t c2 = veor3q_u64(veor3q_u64(a02, a07, a12), a17, a22);
    const uint64x2_t c3 = veor3q_u64(veor3q_u64(a03, a08, a13), a18, a23);
    const uint64x2_t c4 = veor3q_u64(veor3q_u64(a04, a09, a14), a19, a24);

    const uint64x2_t d0 = vrax1q_u64(c4, c1);
    const uint64x2_t d1 = vrax1q_u64(c0, c2);
    const uint64x2_t d2 = vrax1q_u64(c1, c3);
    const uint64x2_t d3 = vrax1q_u64(c2, c4);
    const uint64x2_t d4 = vrax1q_u64(c3, c0);

    // vxarq_u64(a, b, k) = rotr64(a ^ b, k) = rotl64(a ^ b, 64 - k)
    const uint64x2_t b00 = veorq_u64(a00, d0);
    const uint64x2_t b01 = vxarq_u64(a06, d1, 64 - 44);
    const uint64x2_t b02 = vxarq_u64(a12, d2, 64 - 43);
    const uint64x2_t b03 = vxarq_u64(a18, d3, 64 - 21);
    const uint64x2_t b04 = vxarq_u64(a24, d4, 64 - 14);

    const uint64x2_t b05 = vxarq_u64(a03, d3, 64 - 28);
    const uint64x2_t b06 = vxarq_u64(a09, d4, 64 - 20);
    const uint64x2_t b07 = vxarq_u64(a10, d0, 64 - 3);
    const uint64x2_t b08 = vxarq_u64(a16, d1, 64 - 45);
    const uint64x2_t b09 = vxarq_u64(a22, d2, 64 - 61);

    const uint64x2_t b10 = vxarq_u64(a01, d1, 64 - 1);
    const uint64x2_t b11 = vxarq_u64(a07, d2, 64 - 6);
    const uint64x2_t b12 = vxarq_u64(a13, d3, 64 - 25);
    const uint64x2_t b13 = vxarq_u64(a19, d4, 64 - 8);
    const uint64x2_t b14 = vxarq_u64(a20, d0, 64 - 18);

    const uint64x2_t b15 = vxarq_u64(a04, d4, 64 - 27);
    const uint64x2_t b16 = vxarq_u64(a05, d0, 64 - 36);
    const uint64x2_t b17 = vxarq_u64(a11, d1, 64 - 10);
    const uint64x2_t b18 = vxarq_u64(a17, d2, 64 - 15);
    const uint64x2_t b19 = vxarq_u64(a23, d3, 64 - 56);

    const uint64x2_t b20 = vxarq_u64(a02, d2, 64 - 62);
    const uint64x2_t b21 = vxarq_u64(a08, d3, 64 - 55);
    const uint64x2_t b22 = vxarq_u64(a14, d4, 64 - 39);
    const uint64x2_t b23 = vxarq_u64(a15, d0, 64 - 41);
    const uint64x2_t b24 = vxarq_u64(a21, d1, 64 - 2);

    // vbcaxq_u64(x, y, z) = x ^ (y & ~z)
    a00 = veorq_u64(vbcaxq_u64(b00, b02, b01), vdupq_n_u64(kRoundConst[round]));
    a01 = vbcaxq_u64(b01, b03, b02);
    a02 = vbcaxq_u64(b02, b04, b03);
    a03 = vbcaxq_u64(b03, b00, b04);
    a04 = vbcaxq_u64(b04, b01, b00);

    a05 = vbcaxq_u64(b05, b07, b06);
    a06 = vbcaxq_u64(b06, b08, b07);
    a07 = vbcaxq_u64(b07, b09, b08);
    a08 = vbcaxq_u64(b08, b05, b09);
    a09 = vbcaxq_u64(b09, b06, b05);

    a10 = vbcaxq_u64(b10, b12, b11);
    a11 = vbcaxq_u64(b11, b13, b12);
    a12 = vbcaxq_u64(b12, b14, b13);
    a13 = vbcaxq_u64(b13, b10, b14);
    a14 = vbcaxq_u64(b14, b11, b10);

    a15 = vbcaxq_u64(b15, b17, b16);
    a16 = vbcaxq_u64(b16, b18, b17);
    a17 = vbcaxq_u64(b17, b19, b18);
    a18 = vbcaxq_u64(b18, b15, b19);
    a19 = vbcaxq_u64(b19, b16, b15);

    a20 = vbcaxq_u64(b20, b22, b21);
    a21 = vbcaxq_u64(b21, b23, b22);
    a22 = vbcaxq_u64(b22, b24, b23);
    a23 = vbcaxq_u64(b23, b20, b24);
    a24 = vbcaxq_u64(b24, b21, b20);
  }

  store2(0, a00);  store2(1, a01);  store2(2, a02);  store2(3, a03);  store2(4, a04);
  store2(5, a05);  store2(6, a06);  store2(7, a07);  store2(8, a08);  store2(9, a09);
  store2(10, a10); store2(11, a11); store2(12, a12); store2(13, a13); store2(14, a14);
  store2(15, a15); store2(16, a16); store2(17, a17); store2(18, a18); store2(19, a19);
  store2(20, a20); store2(21, a21); store2(22, a22); store2(23, a23); store2(24, a24);
#else
  keccak_f1600(s0);
  keccak_f1600(s1);
#endif
}

}  // namespace keccak_detail
}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_UTIL_KECCAK_H_
