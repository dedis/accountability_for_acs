// Post-quantum credential + CFT + packed SHAKE256 Merkle revocation proofs
// (ml_dsa_cred.h, slh_dsa_cred.h, revocation.h). Built twice:
//   pq_revocation_test   (category 3, 48-byte SHAKE256: ML-DSA-65, SLH-DSA-192s/f)
//   pq_revocation_5_test (category 5, 64-byte SHAKE256: ML-DSA-87, SLH-DSA-256s/f)

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <string>
#include <type_traits>
#include <vector>

#include "circuits/tests/pq/credential/credential.h"
#include "circuits/tests/pq/credential/lwe.h"
#include "circuits/tests/pq/credential/ml_dsa_cred.h"
#include "circuits/tests/pq/credential/ossl_sig.h"
#include "circuits/tests/pq/credential/revocation.h"
#include "circuits/tests/pq/credential/slh_dsa_cred.h"
#include "random/secure_random_engine.h"
#include "random/transcript.h"
#include "util/crypto.h"
#include "util/log.h"
#include "util/panic.h"
#include "benchmark/benchmark.h"
#include "gtest/gtest.h"

namespace proofs {
namespace pq_cred {
namespace {

constexpr bool kCategory5 = kHashDigestSize == 64;
using MlDsaP =
    std::conditional_t<kCategory5, ml_dsa::MLDsa87Params, ml_dsa::MLDsa65Params>;
constexpr const char* kMlDsaName = kCategory5 ? "ML-DSA-87" : "ML-DSA-65";
using SlhS = std::conditional_t<kCategory5, slh_dsa::SlhDsaShake256s,
                                slh_dsa::SlhDsaShake192s>;
using SlhF = std::conditional_t<kCategory5, slh_dsa::SlhDsaShake256f,
                                slh_dsa::SlhDsaShake192f>;
constexpr const char* kSlhSName =
    kCategory5 ? "SLH-DSA-SHAKE-256s" : "SLH-DSA-SHAKE-192s";
constexpr const char* kSlhFName =
    kCategory5 ? "SLH-DSA-SHAKE-256f" : "SLH-DSA-SHAKE-192f";

Timestamps timestamps() {
  constexpr uint64_t kDay = 24 * 3600 * 1000ull, kYear = 365 * kDay;
  const uint64_t now = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
  return Timestamps{now, now - 18 * kYear, now - 30 * kYear, now - kDay,
                    now + kYear};
}

template <class Cred>
class RevocHarness {
  using LP = typename Cred::LP;

 public:
  RevocHarness(const char* sig_name, size_t revoc_log2,
               uint32_t revoc_idx = 600)
      : issuer_(sig_name),
        user_(sig_name),
        tree_(PackedStatusTree::make(revoc_log2)) {
    Transcript authority((uint8_t*)"cft authority", 13);
    Lwe<LP>::keygen(std::array<uint8_t, 32>{}, authority, lwe_pub_, lwe_sec_);
    cred_ = std::make_unique<Cred>(lwe_pub_, tree_.depth);
    const Timestamps ts = timestamps();
    id_ = shake256(user_.pk(), kIdBytes);
    sec_.cred = Credential::make(ts, id_, /*cft=*/true, rng_);
    sec_.cred.put_revoc_index(revoc_idx);
    sec_.ts = ts;
    sec_.issuer_sig = issuer_.sign(sec_.cred.digest());
    sec_.user_pk = user_.pk();
    sec_.revoc = RevocWitness::from_tree(tree_, revoc_idx);
    show_.issuer_pk = issuer_.pk();
    show_.now = ts.now;
    show_.max_birth = ts.max_birth;
    show_.revoc_root = tree_.root();
    rng_.bytes(show_.verifier.data(), 32);
  }

  void Refresh() {
    rng_.bytes(show_.rid.data(), 32);
    rng_.bytes(sec_.r2.data(), 32);
    sec_.user_sig = user_.sign(c4_message(
        event_tag(show_.now, show_.rid, show_.verifier), sec_.r2));
    std::array<uint8_t, kLweMsgBytes> m;
    std::copy(id_.begin(), id_.end(), m.begin());
    std::copy(sec_.r2.begin(), sec_.r2.end(), m.begin() + kIdBytes);
    show_.ct = Lwe<LP>::encrypt(lwe_pub_, m, rng_, sec_.rnd);
    show_.h = cft_binding(id_, sec_.r2);
  }

  bool Prove() {
    Refresh();
    return cred_->Prove(show_, sec_);
  }
  bool ProveCurrent() { return cred_->Prove(show_, sec_); }
  bool Verify() const { return cred_->Verify(show_); }
  size_t ProofBytes() const { return cred_->ProofBytes(); }
  const Cred& cred() const { return *cred_; }
  typename Cred::Show& show() { return show_; }
  typename Cred::Secret& secret() { return sec_; }

 private:
  SecureRandomEngine rng_;
  OsslKey issuer_, user_;
  PackedStatusTree tree_;
  LwePublic<LP> lwe_pub_;
  LweSecret<LP> lwe_sec_;
  std::unique_ptr<Cred> cred_;
  std::vector<uint8_t> id_;
  typename Cred::Show show_;
  typename Cred::Secret sec_;
};

template <class Cred>
void ExpectRevocationProvesAndRejects(const char* sig_name) {
  set_log_level(ERROR);
  RevocHarness<Cred> h(sig_name, /*revoc_log2=*/12, /*revoc_idx=*/600);
  ASSERT_TRUE(h.Prove());
  EXPECT_TRUE(h.Verify());

  // Changing the public revocation root must fail verification.
  const auto show = h.show();
  h.show().revoc_root[0] ^= 1;
  EXPECT_FALSE(h.Verify());
  h.show() = show;
  EXPECT_TRUE(h.Verify());

  // Setting the credential's status bit to 1 (revoked) violates RevocLeafCircuit.
  const auto sec = h.secret();
  const uint8_t bit_off = h.secret().revoc.bit_off;
  h.secret().revoc.leaf[bit_off / 8] |= uint8_t(1) << (bit_off % 8);
  EXPECT_FALSE(h.ProveCurrent());
  h.secret() = sec;

  // Substituting a different leaf_idx than revoc_idx / 253 violates RevocLeafCircuit.
  h.secret().revoc.leaf_idx ^= 1;
  EXPECT_FALSE(h.ProveCurrent());
  h.secret() = sec;
}

TEST(MlDsaRevocation, ProvesAndRejects) {
  ExpectRevocationProvesAndRejects<MlDsaCredential<MlDsaP, true>>(kMlDsaName);
}

TEST(SlhDsaRevocation, ProvesAndRejects) {
  ExpectRevocationProvesAndRejects<SlhDsaCredential<SlhS, true>>(kSlhSName);
}

TEST(MlDsaRevocation, Soundness) {
  using Cred = MlDsaCredential<MlDsaP, true>;
  using LP = typename Cred::LP;
  SecureRandomEngine rng;
  LwePublic<LP> pub;
  LweSecret<LP> sec;
  Lwe<LP>::keygen(std::array<uint8_t, 32>{}, rng, pub, sec);
  for (size_t log2 : {12, 16, 20, 24}) {
    const ZkSoundness s = Cred(pub, packed_revoc_depth(log2)).Soundness();
    std::printf("%s revoc 2^%zu (depth %zu): total %.1f\n", kMlDsaName, log2,
                packed_revoc_depth(log2), s.total);
    EXPECT_GE(s.total, kCategory5 ? 256.0 : 192.0) << "log2=" << log2;
  }
}

TEST(SlhDsaRevocation, Soundness) {
  using Cred = SlhDsaCredential<SlhS, true>;
  using LP = typename Cred::LP;
  SecureRandomEngine rng;
  LwePublic<LP> pub;
  LweSecret<LP> sec;
  Lwe<LP>::keygen(std::array<uint8_t, 32>{}, rng, pub, sec);
  const auto all = Cred(pub, packed_revoc_depth(12)).Soundness();
  for (const ZkSoundness& s : all) {
    EXPECT_GE(s.total, kCategory5 ? 256.0 : 192.0);
  }
}

int64_t SteadyNsSince(const std::chrono::steady_clock::time_point& t0) {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::steady_clock::now() - t0)
      .count();
}

template <class Cred>
void BM_CombinedRevoc(benchmark::State& state, const char* sig_name) {
  set_log_level(ERROR);
  const size_t revoc_log2 = static_cast<size_t>(state.range(0));
  RevocHarness<Cred> h(sig_name, revoc_log2);
  for (auto _ : state) {
    const auto t0 = std::chrono::steady_clock::now();
    const bool proved = h.Prove();
    const int64_t prove_ns = SteadyNsSince(t0);
    check(proved, "PQ revocation proof failed");
    const auto t1 = std::chrono::steady_clock::now();
    const bool verified = h.Verify();
    const int64_t verify_ns = SteadyNsSince(t1);
    check(verified, "PQ revocation proof did not verify");
    state.counters["prove_ns"] = static_cast<double>(prove_ns);
    state.counters["verify_ns"] = static_cast<double>(verify_ns);
    state.counters["proof_bytes"] = static_cast<double>(h.ProofBytes());
  }
}

void BM_Combined_PQRevoc_MLDSA(benchmark::State& state) {
  BM_CombinedRevoc<MlDsaCredential<MlDsaP, true>>(state, kMlDsaName);
}
void BM_Combined_PQRevoc_SLHs(benchmark::State& state) {
  BM_CombinedRevoc<SlhDsaCredential<SlhS, true>>(state, kSlhSName);
}
void BM_Combined_PQRevoc_SLHf(benchmark::State& state) {
  BM_CombinedRevoc<SlhDsaCredential<SlhF, true>>(state, kSlhFName);
}

BENCHMARK(BM_Combined_PQRevoc_MLDSA)
    ->Arg(12)
    ->Arg(16)
    ->Arg(20)
    ->Arg(24)
    ->Unit(benchmark::kMillisecond);
BENCHMARK(BM_Combined_PQRevoc_SLHs)
    ->Arg(12)
    ->Arg(16)
    ->Arg(20)
    ->Arg(24)
    ->Unit(benchmark::kMillisecond);
BENCHMARK(BM_Combined_PQRevoc_SLHf)
    ->Arg(12)
    ->Arg(16)
    ->Arg(20)
    ->Arg(24)
    ->Unit(benchmark::kMillisecond);

}  // namespace
}  // namespace pq_cred
}  // namespace proofs
