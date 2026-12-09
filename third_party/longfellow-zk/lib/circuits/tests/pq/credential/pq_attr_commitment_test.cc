// Post-quantum "Merkle vs flat SHAKE256 attribute commitment" benchmark over
// Fq^12 (q = 8380417) with full NIST category 3/5 Ligero soundness (not
// upstream). Replaces the hybrid Fp256Base / 128-bit Ligero sweep under pq.
//
// Built twice:
//   pq_attr_commitment_test   (category 3, 48-byte SHAKE256, >= 192-bit soundness)
//   pq_attr_commitment_5_test (category 5, 64-byte SHAKE256, >= 256-bit soundness)

#include <array>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "algebra/fp24.h"
#include "algebra/fp24_ext.h"
#include "arrays/packed_layer.h"
#include "circuits/compiler/compiler.h"
#include "circuits/logic/compiler_backend.h"
#include "circuits/logic/logic.h"
#include "circuits/tests/pq/circuit_cache.h"
#include "circuits/tests/pq/credential/credential.h"
#include "circuits/tests/pq/credential/revocation.h"
#include "circuits/tests/pq/credential/sponge.h"
#include "circuits/tests/pq/credential/statement.h"
#include "circuits/tests/pq/ml_dsa/ml_dsa_shared.h"
#include "circuits/tests/pq/ml_dsa/ml_dsa_zk_harness.h"
#include "circuits/tests/sha3/sha3_reference.h"
#include "random/secure_random_engine.h"
#include "random/transcript.h"
#include "sumcheck/circuit.h"
#include "util/crypto.h"
#include "util/log.h"
#include "util/panic.h"
#include "util/readbuffer.h"
#include "zk/zk_multi.h"
#include "zk/zk_soundness.h"
#include "benchmark/benchmark.h"
#include "gtest/gtest.h"

namespace proofs {
namespace pq_cred {
namespace {

constexpr bool kCategory5 = kHashDigestSize == 64;
using Field = Fp24Ext<12>;
using LC = Logic<Field, CompilerBackend<Field>>;
using RS = typename MlDsaRs<Field>::Factory;
constexpr size_t kRate = 8;
constexpr size_t kQueries = kCategory5 ? 320 : 200;
constexpr size_t kAttrLen = 32;

inline size_t log2_exact(size_t n) {
  check(n >= 2 && (n & (n - 1)) == 0, "power of two >= 2");
  size_t d = 0;
  while ((size_t(1) << d) < n) ++d;
  return d;
}

inline HashBytes shake_node(const HashBytes& l, const HashBytes& r) {
  std::array<uint8_t, 2 * kHashDigestSize> pair;
  std::copy(l.begin(), l.end(), pair.begin());
  std::copy(r.begin(), r.end(), pair.begin() + kHashDigestSize);
  HashBytes out;
  Sha3Reference::shake256Hash(pair.data(), pair.size(), out.data(), out.size());
  return out;
}

class PqAttrCommitment {
 public:
  PqAttrCommitment(bool merkle, size_t n_attrs, size_t k_used)
      : merkle_(merkle),
        n_attrs_(n_attrs),
        k_used_(k_used),
        depth_(merkle ? log2_exact(n_attrs) : 0) {
    check(k_used_ >= 1 && k_used_ <= n_attrs_, "1 <= k <= n");
    Built b(f_);
    build_statement(/*prover=*/false, b);
    sponge_ = make_sponge(b.sponge.copies().size());
    std::vector<const Circuit<Field>*> parts{sponge_.get()};
    if (merkle_) {
      mux_ = make_mux(k_used_ * depth_);
      parts.push_back(mux_.get());
    }
    lay_ = std::make_unique<ZkMultiLayout<Field>>(
        parts, std::vector<size_t>(parts.size(), 1));
    InitData();
  }

  void InitData() {
    attrs_.resize(n_attrs_);
    for (auto& a : attrs_) rng_.bytes(a.data(), a.size());
    if (!merkle_) {
      std::vector<uint8_t> flat;
      flat.reserve(n_attrs_ * kAttrLen);
      for (const auto& a : attrs_) flat.insert(flat.end(), a.begin(), a.end());
      root_ = shake256_digest(flat);
    } else {
      std::vector<HashBytes> level(n_attrs_);
      for (size_t i = 0; i < n_attrs_; ++i) {
        Sha3Reference::shake256Hash(attrs_[i].data(), attrs_[i].size(),
                                    level[i].data(), level[i].size());
      }
      tree_levels_.clear();
      tree_levels_.push_back(level);
      for (size_t d = 0; d < depth_; ++d) {
        std::vector<HashBytes> next(level.size() / 2);
        for (size_t i = 0; i < next.size(); ++i) {
          next[i] = shake_node(level[2 * i], level[2 * i + 1]);
        }
        level = std::move(next);
        tree_levels_.push_back(level);
      }
      root_ = level[0];
    }
  }

  bool Prove() {
    Built b(f_);
    build_statement(/*prover=*/true, b);
    const auto extra = b.links.resolve(*lay_);
    std::vector<std::unique_ptr<PackedLayer<Field>>> w;
    w.push_back(fill_sponge(b, false));
    if (merkle_) {
      w.push_back(std::make_unique<PackedLayer<Field>>(
          k_used_ * depth_, mux_->ninputs, f_));
      fill_merkle_mux(*w.back(), b.mux, false);
    }
    std::vector<const PackedLayer<Field>*> wp;
    for (const auto& x : w) wp.push_back(x.get());
    proof_ = std::make_unique<ZkMultiProof<Field>>(*lay_, kRate, kQueries);
    ZkMultiProver<Field, RS> prover(*lay_, f_, rs_.factory);
    Transcript tp((uint8_t*)"pq-attr-commit", 14);
    prover.commit(*proof_, wp, tp, rng_);
    return prover.prove(*proof_, wp, tp, extra);
  }

  bool Verify(const HashBytes& pub_root) const {
    std::vector<uint8_t> bytes;
    proof_->write(bytes, f_);
    ZkMultiProof<Field> proof(*lay_, kRate, kQueries);
    ReadBuffer rb(bytes);
    if (!proof.read(rb, f_)) return false;

    Built b(f_);
    build_statement(/*prover=*/false, b, &pub_root);
    const auto extra = b.links.resolve(*lay_);
    std::vector<std::unique_ptr<PackedLayer<Field>>> pub;
    pub.push_back(fill_sponge(b, true));
    if (merkle_) {
      pub.push_back(
          std::make_unique<PackedLayer<Field>>(k_used_ * depth_, 1, f_));
      for (size_t c = 0; c < k_used_ * depth_; ++c) {
        pub.back()->set_bit(0, c, true);
      }
    }
    std::vector<const PackedLayer<Field>*> pp;
    for (const auto& x : pub) pp.push_back(x.get());
    ZkMultiVerifier<Field, RS> verifier(*lay_, rs_.factory, kRate, kQueries,
                                        f_);
    Transcript tv((uint8_t*)"pq-attr-commit", 14);
    verifier.recv_commitment(proof, tv);
    return verifier.verify(proof, pp, tv, extra);
  }

  size_t ProofBytes() const {
    std::vector<uint8_t> buf;
    proof_->write(buf, f_);
    return buf.size();
  }

  const HashBytes& root() const { return root_; }

  ZkSoundness Soundness() const {
    std::vector<const Circuit<Field>*> cs;
    for (size_t p = 0; p < lay_->parts(); ++p) cs.push_back(&lay_->circuit(p));
    const ZkMultiProof<Field> proof(*lay_, kRate, kQueries);
    return zk_soundness(cs, proof.param,
                        12 * std::log2(double(ml_dsa::Fq().m_)));
  }

 private:
  enum Part : uint32_t { kSponge, kMux };

  struct Built {
    explicit Built(const Field& f) : links(f), sponge(kSponge, links) {}
    Links<Field> links;
    Sponge<Field> sponge;
    std::vector<MerkleMuxCopy> mux;
  };

  void build_statement(bool prover, Built& b,
                       const HashBytes* root_override = nullptr) const {
    const HashBytes zero_root{};
    const HashBytes& pub_root =
        root_override != nullptr ? *root_override : (prover ? root_ : zero_root);
    Sponge<Field>& sp = b.sponge;

    if (!merkle_) {
      std::vector<uint8_t> flat(n_attrs_ * kAttrLen, 0);
      if (prover) {
        for (size_t i = 0; i < n_attrs_; ++i) {
          std::copy(attrs_[i].begin(), attrs_[i].end(),
                    flat.begin() + i * kAttrLen);
        }
      }
      const Bytes digest = sp.shake(
          kShake256Rate, free_bytes(flat.data(), flat.size()), kHashDigestSize);
      for (size_t i = 0; i < digest.size(); ++i) {
        b.links.fixed(digest[i].r,
                      (pub_root[i / 8] >> (i % 8)) & 1 ? f_.one() : f_.zero());
      }
      return;
    }

    using MuxC = MerkleMuxCircuit<LC>;
    b.mux.clear();
    b.mux.reserve(k_used_ * depth_);
    for (size_t j = 0; j < k_used_; ++j) {
      std::array<uint8_t, kAttrLen> attr{};
      if (prover) attr = attrs_[j];
      Bytes cur = sp.shake(kShake256Rate, free_bytes(attr.data(), attr.size()),
                           kHashDigestSize);
      size_t idx = j;
      for (size_t d = 0; d < depth_; ++d) {
        const uint32_t copy = static_cast<uint32_t>(j * depth_ + d);
        const bool dir = (idx & 1) != 0;
        MerkleMuxCopy mc;
        mc.dir = prover ? dir : false;
        for (size_t i = 0; i < kHashDigestSize; ++i) {
          mc.cur[i] = byte_of(cur, i);
        }
        if (prover) mc.sib = tree_levels_[d][idx ^ 1];
        mc.left = mc.dir ? mc.sib : mc.cur;
        mc.right = mc.dir ? mc.cur : mc.sib;
        b.mux.push_back(mc);

        for (size_t i = 0; i < MuxC::kDigestBits; ++i) {
          b.links.bit(Ref{kMux, copy, uint32_t(MuxC::kCurOff + i)}, cur[i]);
        }
        Bytes left, right;
        left.reserve(MuxC::kDigestBits);
        right.reserve(MuxC::kDigestBits);
        for (size_t i = 0; i < MuxC::kDigestBits; ++i) {
          left.push_back(Bit::ref((mc.left[i / 8] >> (i % 8)) & 1,
                                  Ref{kMux, copy,
                                      uint32_t(MuxC::kLeftOff + i)}));
          right.push_back(Bit::ref((mc.right[i / 8] >> (i % 8)) & 1,
                                   Ref{kMux, copy,
                                       uint32_t(MuxC::kRightOff + i)}));
        }
        cur = sp.shake(kShake256Rate, cat({&left, &right}), kHashDigestSize);
        idx >>= 1;
      }
      for (size_t i = 0; i < cur.size(); ++i) {
        b.links.fixed(cur[i].r,
                      (pub_root[i / 8] >> (i % 8)) & 1 ? f_.one() : f_.zero());
      }
    }
  }

  std::unique_ptr<PackedLayer<Field>> fill_sponge(const Built& b,
                                                  bool public_only) const {
    const size_t nc = b.sponge.copies().size();
    check(nc == sponge_->nc, "sponge copies");
    auto w = std::make_unique<PackedLayer<Field>>(
        nc, public_only ? SpongeLayout::npub : sponge_->ninputs, f_);
    for (size_t c = 0; c < nc; ++c) b.sponge.fill(*w, c, public_only);
    return w;
  }

  template <class Body>
  std::unique_ptr<Circuit<Field>> compile(const std::string& name, size_t nc,
                                          const Body& body) const {
    return cached_circuit(
        f_,
        "pq_attr_d" + std::to_string(kHashDigestSize) + "_" + name + "_nc" +
            std::to_string(nc),
        [&] {
          QuadCircuit<Field> Q(f_);
          const CompilerBackend<Field> cbk(&Q);
          const LC lc(&cbk, f_);
          body(lc, Q);
          return Q.mkcircuit(nc);
        });
  }

  std::unique_ptr<Circuit<Field>> make_sponge(size_t nc) const {
    return compile("sponge", nc, [](const LC& lc, QuadCircuit<Field>& Q) {
      typename SpongeStep<LC>::Public u;
      typename SpongeStep<LC>::Private w;
      Sponge<Field>::inputs(lc, Q, u, w);
      Q.begin_full_field();
      SpongeStep<LC>(lc).assert_step(u, w);
    });
  }

  std::unique_ptr<Circuit<Field>> make_mux(size_t nc) const {
    return compile("mux", nc, [](const LC& lc, QuadCircuit<Field>& Q) {
      Q.private_input();
      typename MerkleMuxCircuit<LC>::Private w;
      w.input(lc);
      Q.begin_full_field();
      MerkleMuxCircuit<LC>(lc).assert_swap(w);
    });
  }

  const bool merkle_;
  const size_t n_attrs_, k_used_, depth_;
  const Field f_{ml_dsa::Fq(), 7};
  const MlDsaRs<Field> rs_{ml_dsa::Fq()};
  std::unique_ptr<Circuit<Field>> sponge_, mux_;
  std::unique_ptr<ZkMultiLayout<Field>> lay_;
  SecureRandomEngine rng_;
  std::vector<std::array<uint8_t, kAttrLen>> attrs_;
  std::vector<std::vector<HashBytes>> tree_levels_;
  HashBytes root_{};
  std::unique_ptr<ZkMultiProof<Field>> proof_;
};

TEST(PqAttrCommitment, ProvesAndVerifies) {
  set_log_level(ERROR);
  for (bool merkle : {false, true}) {
    PqAttrCommitment h(merkle, 8, 2);
    ASSERT_TRUE(h.Prove()) << (merkle ? "merkle" : "flat");
    EXPECT_TRUE(h.Verify(h.root())) << (merkle ? "merkle" : "flat");
    HashBytes bad = h.root();
    bad[0] ^= 1;
    EXPECT_FALSE(h.Verify(bad)) << (merkle ? "merkle" : "flat");
    const ZkSoundness s = h.Soundness();
    EXPECT_GE(s.total, kCategory5 ? 256.0 : 192.0);
  }
}

int64_t SteadyNsSince(const std::chrono::steady_clock::time_point& t0) {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::steady_clock::now() - t0)
      .count();
}

static void BM_AttrSigCombined_Flat(benchmark::State& state) {
  set_log_level(ERROR);
  const size_t n = static_cast<size_t>(state.range(0));
  const size_t k = static_cast<size_t>(state.range(1));
  PqAttrCommitment h(/*merkle=*/false, n, k);
  for (auto _ : state) {
    const auto t0 = std::chrono::steady_clock::now();
    const bool proved = h.Prove();
    const int64_t prove_ns = SteadyNsSince(t0);
    check(proved, "flat commitment proof failed");
    const auto t1 = std::chrono::steady_clock::now();
    const bool verified = h.Verify(h.root());
    const int64_t verify_ns = SteadyNsSince(t1);
    check(verified, "flat commitment proof did not verify");
    state.counters["prove_ns"] = static_cast<double>(prove_ns);
    state.counters["verify_ns"] = static_cast<double>(verify_ns);
    state.counters["proof_bytes"] = static_cast<double>(h.ProofBytes());
  }
}

static void BM_AttrSigCombined_Merkle(benchmark::State& state) {
  set_log_level(ERROR);
  const size_t n = static_cast<size_t>(state.range(0));
  const size_t k = static_cast<size_t>(state.range(1));
  PqAttrCommitment h(/*merkle=*/true, n, k);
  for (auto _ : state) {
    const auto t0 = std::chrono::steady_clock::now();
    const bool proved = h.Prove();
    const int64_t prove_ns = SteadyNsSince(t0);
    check(proved, "merkle commitment proof failed");
    const auto t1 = std::chrono::steady_clock::now();
    const bool verified = h.Verify(h.root());
    const int64_t verify_ns = SteadyNsSince(t1);
    check(verified, "merkle commitment proof did not verify");
    state.counters["prove_ns"] = static_cast<double>(prove_ns);
    state.counters["verify_ns"] = static_cast<double>(verify_ns);
    state.counters["proof_bytes"] = static_cast<double>(h.ProofBytes());
  }
}

static const bool kRegistered = []() {
  constexpr int vals_n[] = {8, 16, 32, 64};
  constexpr int vals_k[] = {1, 2, 4, 8, 16};
  for (int n : vals_n) {
    for (int k : vals_k) {
      if (k > n) continue;
      benchmark::RegisterBenchmark("BM_AttrSigCombined_Flat",
                                   &BM_AttrSigCombined_Flat)
          ->Args({n, k})
          ->Unit(benchmark::kMillisecond);
      benchmark::RegisterBenchmark("BM_AttrSigCombined_Merkle",
                                   &BM_AttrSigCombined_Merkle)
          ->Args({n, k})
          ->Unit(benchmark::kMillisecond);
    }
  }
  return true;
}();

}  // namespace
}  // namespace pq_cred
}  // namespace proofs
