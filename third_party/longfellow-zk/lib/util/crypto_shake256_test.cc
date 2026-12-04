// Known-answer tests for the SHAKE256 hash and PRF in util/crypto.h, which the
// pq build (PROOFS_SHAKE256) uses in the proof system. Not upstream. Expected
// values from Python's hashlib.shake_256.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <type_traits>

#include "util/crypto.h"
#include "gtest/gtest.h"

namespace proofs {
namespace {

static_assert(std::is_same_v<Hash, SHAKE256>, "build with PROOFS_SHAKE256");
static_assert(std::is_same_v<PRF, ShakePRF>, "build with PROOFS_SHAKE256");
static_assert(kHashDigestSize == 48, "build with PROOFS_SHAKE256");

std::string hex(const uint8_t* b, size_t n) {
  std::string s;
  char buf[3];
  for (size_t i = 0; i < n; ++i) {
    std::snprintf(buf, sizeof(buf), "%02x", b[i]);
    s += buf;
  }
  return s;
}

const uint8_t kAbc[] = {'a', 'b', 'c'};
const char kShakeAbc[] =
    "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef18"
    "6a5386c75744c0527e1faa";

TEST(SHAKE256, KnownAnswer) {
  SHAKE256 h;
  h.Update(kAbc, 3);
  uint8_t d[kSHAKE256DigestSize];
  h.DigestData(d);
  EXPECT_EQ(hex(d, sizeof(d)), kShakeAbc);
}

TEST(SHAKE256, CopyStateForksTheState) {
  SHAKE256 a;
  a.Update(kAbc, 1);
  SHAKE256 b;
  b.CopyState(a);
  a.Update(kAbc + 1, 2);
  b.Update(kAbc + 1, 2);
  uint8_t da[kSHAKE256DigestSize], db[kSHAKE256DigestSize];
  a.DigestData(da);
  b.DigestData(db);
  EXPECT_EQ(hex(da, sizeof(da)), kShakeAbc);
  EXPECT_EQ(hex(db, sizeof(db)), kShakeAbc);
}

TEST(SHAKE256, Update8IsLittleEndian) {
  const uint8_t bytes[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  SHAKE256 a, b;
  a.Update8(0x0807060504030201);
  b.Update(bytes, 8);
  uint8_t da[kSHAKE256DigestSize], db[kSHAKE256DigestSize];
  a.DigestData(da);
  b.DigestData(db);
  EXPECT_EQ(hex(da, sizeof(da)), hex(db, sizeof(db)));
}

// Eval(in) = SHAKE256(key || in), 136 bytes; key = 00..2f, in = le64(i) || 0^8
// as FSPRF builds it.
TEST(ShakePRF, KnownAnswer) {
  const char* kExpected[] = {
      "01eac8adb0f14f5b14bc5d50ce297f38e4cb360021f368d9c7591c067122f8fdde8c237f"
      "225aa329495c4e2ad1b305ec96f928705588b3169637f691137baf880fe0a3057f7b3202"
      "0c34741af729165179f2b702e18135979fb3922c65492c22879a485e9183c76d245e5bb1"
      "3f3b5db30cf9bf906ca1d84b3378715c6465c7367adcb819ce473c6b",
      "e45dc75b781237a28f047737c4c3454ca2bfee2ed4df7ad11f5f26f67ee6d30161808576"
      "9d0d6da786bd802ec719499f9bc66facf12cb9dc4148c3c3a7e947c7fcb30dac3c3c0338"
      "357dbed777e40574a09932a233592e032d91f666525b97a1e73d73ad69e15b1104806203"
      "98359153a220800da6d6d1e9824a1301d157638369a2b228587b0675",
  };
  uint8_t key[ShakePRF::kKeySize];
  for (size_t i = 0; i < ShakePRF::kKeySize; ++i) key[i] = static_cast<uint8_t>(i);
  ShakePRF prf(key);
  for (uint8_t i = 0; i < 2; ++i) {
    uint8_t in[kPRFInputSize] = {i};
    uint8_t out[ShakePRF::kOutputSize];
    prf.Eval(out, in);
    EXPECT_EQ(hex(out, sizeof(out)), kExpected[i]);
  }
}

TEST(SHAKE256, Batch2MatchesSingleAndOpenSSL) {
  uint8_t msg_a[600], msg_b[600];
  for (size_t i = 0; i < sizeof(msg_a); ++i) {
    msg_a[i] = static_cast<uint8_t>((i * 37 + 11) & 0xff);
    msg_b[i] = static_cast<uint8_t>((i * 73 + 5) & 0xff);
  }
  const size_t lengths[] = {0, 1, 48, 64, 135, 136, 137, 272, 413, 600};
  for (size_t len : lengths) {
    SHAKE256 sa, sb, ba, bb;
    // Feed in chunks (including non-rate-aligned prefix like Ligero nonces).
    const size_t split = len > 48 ? 48 : len / 2;
    sa.Update(msg_a, split);
    sa.Update(msg_a + split, len - split);
    sb.Update(msg_b, split);
    sb.Update(msg_b + split, len - split);
    SHAKE256::Update2(ba, msg_a, bb, msg_b, split);
    SHAKE256::Update2(ba, msg_a + split, bb, msg_b + split, len - split);

    uint8_t da1[kSHAKE256DigestSize], db1[kSHAKE256DigestSize];
    uint8_t da2[kSHAKE256DigestSize], db2[kSHAKE256DigestSize];
    sa.DigestData(da1);
    sb.DigestData(db1);
    SHAKE256::DigestData2(ba, da2, bb, db2);
    EXPECT_EQ(hex(da2, sizeof(da2)), hex(da1, sizeof(da1))) << "len=" << len;
    EXPECT_EQ(hex(db2, sizeof(db2)), hex(db1, sizeof(db1))) << "len=" << len;

    // Cross-check against OpenSSL EVP_shake256.
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    ASSERT_NE(ctx, nullptr);
    uint8_t ref[kSHAKE256DigestSize];
    ASSERT_EQ(EVP_DigestInit_ex(ctx, EVP_shake256(), nullptr), 1);
    ASSERT_EQ(EVP_DigestUpdate(ctx, msg_a, len), 1);
    ASSERT_EQ(EVP_DigestFinalXOF(ctx, ref, sizeof(ref)), 1);
    EVP_MD_CTX_free(ctx);
    EXPECT_EQ(hex(da1, sizeof(da1)), hex(ref, sizeof(ref))) << "len=" << len;
  }

  // Verify Hash2Pair against two single-lane hashes.
  uint8_t out0[kSHAKE256DigestSize], out1[kSHAKE256DigestSize];
  uint8_t ref0[kSHAKE256DigestSize], ref1[kSHAKE256DigestSize];
  SHAKE256::Hash2Pair(msg_a, msg_a + 48, out0, msg_b, msg_b + 48, out1);
  SHAKE256 r0, r1;
  r0.Update(msg_a, 96);
  r0.DigestData(ref0);
  r1.Update(msg_b, 96);
  r1.DigestData(ref1);
  EXPECT_EQ(hex(out0, sizeof(out0)), hex(ref0, sizeof(ref0)));
  EXPECT_EQ(hex(out1, sizeof(out1)), hex(ref1, sizeof(ref1)));
}

}  // namespace
}  // namespace proofs
