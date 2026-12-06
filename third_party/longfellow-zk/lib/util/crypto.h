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

#ifndef PRIVACY_PROOFS_ZK_LIB_UTIL_CRYPTO_H_
#define PRIVACY_PROOFS_ZK_LIB_UTIL_CRYPTO_H_

// Encapsulates all of the cryptographic primitives used by this library.
// Specifically, for the collision-resistant hash function, this library uses
// SHA256. For a pseudo-random function, this library uses AES in ECB mode.
// Finally, this library provides a method to generate random bytes using the
// openssl library.
//
// With PROOFS_SHAKE256 (the post-quantum build; not upstream), Hash is SHAKE256
// with a 48-byte output (192-bit collision resistance: NIST category 3 or 4,
// not 5; PROOFS_SHAKE256_DIGEST_BYTES=64 gives 256 bits for category 5) and
// PRF is keyed SHAKE256. Every translation unit of a program must agree on
// PROOFS_SHAKE256 and PROOFS_SHAKE256_DIGEST_BYTES.

#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "util/keccak.h"
#include "util/panic.h"
#include "openssl/sha.h"
#include "openssl/evp.h"
#include "openssl/aes.h"

namespace proofs {

constexpr size_t kSHA256DigestSize = 32;
// 48 bytes (192-bit collisions) by default; 64 for NIST category 5.
#ifndef PROOFS_SHAKE256_DIGEST_BYTES
#define PROOFS_SHAKE256_DIGEST_BYTES 48
#endif
constexpr size_t kSHAKE256DigestSize = PROOFS_SHAKE256_DIGEST_BYTES;
constexpr size_t kPRFInputSize = 16;

class SHA256 {
 public:
  static constexpr size_t kDigestSize = kSHA256DigestSize;

  SHA256() { SHA256_Init(&sha_); }

  // Disable copy for good measure.
  SHA256(const SHA256&) = delete;
  SHA256& operator=(const SHA256&) = delete;

  void Update(const uint8_t bytes[/*n*/], size_t n) {
    check(n < INT_MAX, "n < INT_MAX");
    SHA256_Update(&sha_, bytes, n);
  }
  void DigestData(uint8_t digest[/* kDigestSize */]) {
    SHA256_Final(digest, &sha_);
  }
  void CopyState(const SHA256& src) { sha_ = src.sha_; }

  void Update8(uint64_t x) {
    uint8_t buf[8];
    for (size_t i = 0; i < 8; ++i) {
      buf[i] = x & 0xff;
      x >>= 8;
    }
    Update(buf, 8);
  }

 private:
  SHA256_CTX sha_;
};

// SHAKE256 with a configurable digest size (default kSHAKE256DigestSize),
// using direct flat-state Keccak-f[1600] (zero heap allocations) with 2-way
// SIMD batching support. Not upstream.
template <size_t kDigestBytes = kSHAKE256DigestSize>
class SHAKE256T {
 public:
  static constexpr size_t kDigestSize = kDigestBytes;
  static constexpr size_t kRate = 136;
  static constexpr bool kHasBatch2 = true;

  SHAKE256T() = default;

  SHAKE256T(const SHAKE256T&) = delete;
  SHAKE256T& operator=(const SHAKE256T&) = delete;

  void Update(const uint8_t bytes[/*n*/], size_t n) {
    uint8_t* dst = reinterpret_cast<uint8_t*>(st_);
    if (pos_ != 0) {
      const size_t take = (n < kRate - pos_) ? n : (kRate - pos_);
      for (size_t i = 0; i < take; ++i) dst[pos_ + i] ^= bytes[i];
      pos_ += take;
      bytes += take;
      n -= take;
      if (pos_ == kRate) {
        keccak_detail::keccak_f1600(st_);
        pos_ = 0;
      }
    }
    while (n >= kRate) {
      for (size_t i = 0; i < 17; ++i) {
        uint64_t lane;
        std::memcpy(&lane, bytes + 8 * i, 8);
        st_[i] ^= lane;
      }
      keccak_detail::keccak_f1600(st_);
      bytes += kRate;
      n -= kRate;
    }
    for (size_t i = 0; i < n; ++i) dst[pos_ + i] ^= bytes[i];
    pos_ += n;
  }

  void DigestData(uint8_t digest[/* kDigestSize */]) {
    uint8_t* dst = reinterpret_cast<uint8_t*>(st_);
    dst[pos_] ^= 0x1fu;
    dst[kRate - 1] ^= 0x80u;
    keccak_detail::keccak_f1600(st_);
    if constexpr (kDigestSize <= kRate) {
      std::memcpy(digest, st_, kDigestSize);
    } else {
      size_t rem = kDigestSize;
      uint8_t* out = digest;
      while (rem > kRate) {
        std::memcpy(out, st_, kRate);
        out += kRate;
        rem -= kRate;
        keccak_detail::keccak_f1600(st_);
      }
      std::memcpy(out, st_, rem);
    }
    std::memset(st_, 0, sizeof(st_));
    pos_ = 0;
  }

  void CopyState(const SHAKE256T& src) {
    std::memcpy(st_, src.st_, sizeof(st_));
    pos_ = src.pos_;
  }

  void Update8(uint64_t x) {
    uint8_t buf[8];
    for (size_t i = 0; i < 8; ++i) {
      buf[i] = x & 0xff;
      x >>= 8;
    }
    Update(buf, 8);
  }

  // Absorbs N bytes into two states at the same byte offset in lockstep.
  static void Update2(SHAKE256T& a, const uint8_t* ba, SHAKE256T& b,
                      const uint8_t* bb, size_t n) {
    check(a.pos_ == b.pos_, "Update2: mismatched sponge offsets");
    size_t pos = a.pos_;
    uint8_t* da = reinterpret_cast<uint8_t*>(a.st_);
    uint8_t* db = reinterpret_cast<uint8_t*>(b.st_);
    if (pos != 0) {
      const size_t take = (n < kRate - pos) ? n : (kRate - pos);
      for (size_t i = 0; i < take; ++i) {
        da[pos + i] ^= ba[i];
        db[pos + i] ^= bb[i];
      }
      pos += take;
      ba += take;
      bb += take;
      n -= take;
      if (pos == kRate) {
        keccak_detail::keccak_f1600_x2(a.st_, b.st_);
        pos = 0;
      }
    }
    while (n >= kRate) {
      for (size_t i = 0; i < 17; ++i) {
        uint64_t la, lb;
        std::memcpy(&la, ba + 8 * i, 8);
        std::memcpy(&lb, bb + 8 * i, 8);
        a.st_[i] ^= la;
        b.st_[i] ^= lb;
      }
      keccak_detail::keccak_f1600_x2(a.st_, b.st_);
      ba += kRate;
      bb += kRate;
      n -= kRate;
    }
    for (size_t i = 0; i < n; ++i) {
      da[pos + i] ^= ba[i];
      db[pos + i] ^= bb[i];
    }
    a.pos_ = b.pos_ = pos + n;
  }

  // Finalizes two states at the same byte offset in lockstep.
  static void DigestData2(SHAKE256T& a, uint8_t out_a[/* kDigestSize */],
                          SHAKE256T& b, uint8_t out_b[/* kDigestSize */]) {
    check(a.pos_ == b.pos_, "DigestData2: mismatched sponge offsets");
    uint8_t* da = reinterpret_cast<uint8_t*>(a.st_);
    uint8_t* db = reinterpret_cast<uint8_t*>(b.st_);
    da[a.pos_] ^= 0x1fu;
    da[kRate - 1] ^= 0x80u;
    db[b.pos_] ^= 0x1fu;
    db[kRate - 1] ^= 0x80u;
    keccak_detail::keccak_f1600_x2(a.st_, b.st_);
    if constexpr (kDigestSize <= kRate) {
      std::memcpy(out_a, a.st_, kDigestSize);
      std::memcpy(out_b, b.st_, kDigestSize);
    } else {
      size_t rem = kDigestSize;
      uint8_t *pa = out_a, *pb = out_b;
      while (rem > kRate) {
        std::memcpy(pa, a.st_, kRate);
        std::memcpy(pb, b.st_, kRate);
        pa += kRate;
        pb += kRate;
        rem -= kRate;
        keccak_detail::keccak_f1600_x2(a.st_, b.st_);
      }
      std::memcpy(pa, a.st_, rem);
      std::memcpy(pb, b.st_, rem);
    }
    std::memset(a.st_, 0, sizeof(a.st_));
    std::memset(b.st_, 0, sizeof(b.st_));
    a.pos_ = b.pos_ = 0;
  }

  // Hashes two independent (L || R) pairs of length kDigestSize each.
  static void Hash2Pair(const uint8_t* l0, const uint8_t* r0, uint8_t* out0,
                        const uint8_t* l1, const uint8_t* r1, uint8_t* out1) {
    SHAKE256T h0, h1;
    Update2(h0, l0, h1, l1, kDigestSize);
    Update2(h0, r0, h1, r1, kDigestSize);
    DigestData2(h0, out0, h1, out1);
  }

 private:
  uint64_t st_[25]{};
  size_t pos_ = 0;
};

using SHAKE256 = SHAKE256T<kSHAKE256DigestSize>;

// A pseudo-random function interface. This implementation uses AES in ECB mode.
// The caller must ensure that arguments are not reused.
class AesPRF {
 public:
  static constexpr size_t kKeySize = 32;
  static constexpr size_t kOutputSize = 16;

  explicit AesPRF(const uint8_t key[/*kKeySize*/]) {
    ctx_ = EVP_CIPHER_CTX_new();
    int ret =
        EVP_EncryptInit_ex(ctx_, EVP_aes_256_ecb(), nullptr, key, nullptr);
    check(ret == 1, "EVP_EncryptInit_ex failed");
  }

  ~AesPRF() { EVP_CIPHER_CTX_free(ctx_); }

  // Disable copy for good measure.
  AesPRF(const AesPRF&) = delete;
  AesPRF& operator=(const AesPRF&) = delete;

  // Evaluate the PRF on the input and write the output to the output buffer.
  // This method should only be used internally by the Transcript class. The
  // caller must ensure that the input and output buffers are different.
  // This function implements a permutation, but we only need to exploit its
  // pseudo-random function property in this application.
  void Eval(uint8_t out[/*kOutputSize*/], uint8_t in[/*kPRFInputSize*/]) {
    int out_len = static_cast<int>(kOutputSize);
    int ret = EVP_EncryptUpdate(ctx_, out, &out_len, in,
                                static_cast<int>(kPRFInputSize));
    check(ret == 1, "EVP_EncryptUpdate failed");
  }

 private:
  EVP_CIPHER_CTX* ctx_;
};

// A pseudo-random function: SHAKE256(key || in), squeezed to one rate block
// (136 bytes), so that one Keccak-f call yields the whole output. Not upstream.
// The caller must ensure that arguments are not reused.
template <size_t kDigestBytes = kSHAKE256DigestSize>
class ShakePRFT {
 public:
  static constexpr size_t kKeySize = kDigestBytes;
  static constexpr size_t kOutputSize = 136;

  explicit ShakePRFT(const uint8_t key[/*kKeySize*/]) {
    keyed_.Update(key, kKeySize);
  }

  ShakePRFT(const ShakePRFT&) = delete;
  ShakePRFT& operator=(const ShakePRFT&) = delete;

  void Eval(uint8_t out[/*kOutputSize*/], uint8_t in[/*kPRFInputSize*/]) {
    SHAKE256T<kOutputSize> h;
    h.CopyState(keyed_);
    h.Update(in, kPRFInputSize);
    h.DigestData(out);
  }

 private:
  SHAKE256T<kOutputSize> keyed_;  // has absorbed the key
};

using ShakePRF = ShakePRFT<kSHAKE256DigestSize>;

// Hash + PRF suites for parameterizing the ZK proof system (not upstream).
struct Sha256Crypto {
  using Hash = SHA256;
  using PRF = AesPRF;
  static constexpr size_t kDigestSize = kSHA256DigestSize;
};

template <size_t kDigestBytes = kSHAKE256DigestSize>
struct Shake256Crypto {
  using Hash = SHAKE256T<kDigestBytes>;
  using PRF = ShakePRFT<kDigestBytes>;
  static constexpr size_t kDigestSize = kDigestBytes;
};

#ifdef PROOFS_SHAKE256
using DefaultCrypto = Shake256Crypto<kSHAKE256DigestSize>;
#else
using DefaultCrypto = Sha256Crypto;
#endif
using Hash = DefaultCrypto::Hash;
using PRF = DefaultCrypto::PRF;
constexpr size_t kHashDigestSize = DefaultCrypto::kDigestSize;

// Generate n random bytes, following the openssl API convention.
// This method will panic if the openssl library fails.
void rand_bytes(uint8_t out[/*n*/], size_t n);

void hex_to_str(char out[/* 2*n + 1*/], const uint8_t in[/*n*/], size_t n);

}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_UTIL_CRYPTO_H_
