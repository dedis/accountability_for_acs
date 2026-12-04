// Soundness tests of the ZK proofs over circuit copies (not upstream;
// zk_common/zk_prover/zk_verifier). A malicious prover (MaliciousZkProver, a
// copy of ZkProver with hooks) proves false statements: it skips its own
// checks and changes proof elements before Fiat-Shamir, so the transcript
// stays consistent and only the verifier's constraints can reject.

#include <cstddef>
#include <cstdint>
#include <memory>
#include <utility>
#include <vector>

#include "algebra/convolution.h"
#include "algebra/fp.h"
#include "algebra/reed_solomon.h"
#include "arrays/dense.h"
#include "arrays/packed_layer.h"
#include "circuits/compiler/compiler.h"
#include "circuits/logic/compiler_backend.h"
#include "circuits/logic/logic.h"
#include "circuits/tests/pq/slh_dsa/malicious_zk_prover.h"
#include "gf2k/gf2_128.h"
#include "gf2k/lch14_reed_solomon.h"
#include "ligero/ligero_param.h"
#include "ligero/ligero_prover.h"
#include "ligero/ligero_transcript.h"
#include "proto/circuit_io.h"
#include "proto/circuit_reader.h"
#include "proto/circuit_writer.h"
#include "random/secure_random_engine.h"
#include "random/transcript.h"
#include "sumcheck/circuit.h"
#include "sumcheck/circuit_id.h"
#include "util/log.h"
#include "util/readbuffer.h"
#include "zk/zk_common.h"
#include "zk/zk_multi.h"
#include "zk/zk_proof.h"
#include "zk/zk_prover.h"
#include "zk/zk_verifier.h"
#include "gtest/gtest.h"

namespace proofs {
namespace {

constexpr size_t kRate = 4;
constexpr size_t kQueries = 32;  // small: tests only check accept/reject

struct GF2Setup {
  using Field = GF2_128<>;
  using RSFactory = LCH14ReedSolomonFactory<Field>;
  Field F;
  RSFactory rsf;
  const char* name = "GF2_128";
  GF2Setup() : F(), rsf(F) {}
};

struct FpSetup {
  using Field = Fp<1>;
  using Conv = FFTConvolutionFactory<Field>;
  using RSFactory = ReedSolomonFactory<Field, Conv>;
  Field F;
  Conv conv;
  RSFactory rsf;
  const char* name = "Fp64";
  FpSetup()
      : F("18446744069414584321"),
        conv(F, F.of_scalar(1753635133440165772ull), 1ull << 32),
        rsf(conv, F) {}
};

// Inputs: 0 = one, 1 = a (public); private: 2 = x, 3 = y, 4 = z.
// Asserts y = a*x + x and z = (y*y) * (x*a).
constexpr size_t kNpub = 2, kNin = 6;

template <class Field>
std::unique_ptr<Circuit<Field>> make_circuit(const Field& F, size_t nc) {
  QuadCircuit<Field> Q(F);
  size_t a = Q.input_wire();
  Q.private_input();
  size_t x = Q.input_wire();
  size_t y = Q.input_wire();
  size_t z = Q.input_wire();
  size_t u = Q.input_wire();
  Q.assert0(Q.sub(y, Q.add(Q.mul(a, x), Q.linear(x))));
  Q.assert0(Q.sub(z, Q.mul(Q.mul(y, y), Q.mul(x, a))));
  size_t y2 = Q.mul(y, y), y4 = Q.mul(y2, y2), y8 = Q.mul(y4, y4);
  Q.assert0(Q.sub(u, Q.mul(Q.mul(y8, y8), Q.add(a, x))));
  auto c = Q.mkcircuit(nc);
  check(c->ninputs == kNin && c->npub_in == kNpub, "layout");
  return c;
}

template <class Field>
struct Inst {
  using Elt = typename Field::Elt;
  std::vector<Elt> a, x, y, z, u;
};

template <class Field>
Inst<Field> make_inst(const Field& F, size_t nc) {
  Inst<Field> in;
  SecureRandomEngine rng;
  for (size_t c = 0; c < nc; ++c) {
    auto a = rng.elt(F), x = rng.elt(F);
    auto y = F.addf(F.mulf(a, x), x);
    auto z = F.mulf(F.mulf(y, y), F.mulf(x, a));
    in.a.push_back(a);
    in.x.push_back(x);
    in.y.push_back(y);
    in.z.push_back(z);
    auto y2 = F.mulf(y, y), y4 = F.mulf(y2, y2), y8 = F.mulf(y4, y4);
    in.u.push_back(F.mulf(F.mulf(y8, y8), F.addf(a, x)));
  }
  return in;
}

template <class Field>
std::unique_ptr<Dense<Field>> fill(const Field& F, const Inst<Field>& in,
                                   bool public_only) {
  const size_t nc = in.a.size();
  auto w = std::make_unique<Dense<Field>>(nc, public_only ? kNpub : kNin);
  for (size_t c = 0; c < nc; ++c) {
    typename Field::Elt v[kNin] = {F.one(), in.a[c], in.x[c], in.y[c],
                                   in.z[c], in.u[c]};
    for (size_t i = 0; i < w->n1_; ++i) w->v_[nc * i + c] = v[i];
  }
  return w;
}

template <class S>
using Extra = typename ZkCommon<typename S::Field>::ExtraConstraints;

template <class S>
struct Run {
  std::unique_ptr<Circuit<typename S::Field>> circuit;
  std::unique_ptr<ZkProof<typename S::Field>> proof;
};

// Proves with the malicious prover; W_COMMIT is committed, W_SUM drives sumcheck.
template <class S>
Run<S> malicious_prove(const S& s, size_t nc, const Dense<typename S::Field>& wc,
                  const Dense<typename S::Field>& ws,
                  const Extra<S>* extra = nullptr, bool* ok = nullptr) {
  Run<S> r;
  r.circuit = make_circuit(s.F, nc);
  r.proof = std::make_unique<ZkProof<typename S::Field>>(*r.circuit, kRate,
                                                         kQueries);
  MaliciousZkProver<typename S::Field, typename S::RSFactory> prover(*r.circuit,
                                                                s.F, s.rsf);
  SecureRandomEngine rng;
  Transcript tp((uint8_t*)"soundness", 9);
  prover.commit(*r.proof, wc, tp, rng);
  bool b = prover.prove(*r.proof, ws, tp, extra);
  if (ok) *ok = b;
  return r;
}

template <class S>
bool verify(const S& s, const Run<S>& r, const Dense<typename S::Field>& pub,
            const Extra<S>* extra = nullptr) {
  // Serialize and re-read, as a real verifier.
  std::vector<uint8_t> buf;
  r.proof->write(buf, s.F);
  ZkProof<typename S::Field> zp(*r.circuit, kRate, kQueries);
  ReadBuffer rb(buf);
  if (!zp.read(rb, s.F)) return false;
  ZkVerifier<typename S::Field, typename S::RSFactory> v(*r.circuit, s.rsf,
                                                         kRate, kQueries, s.F);
  Transcript tv((uint8_t*)"soundness", 9);
  v.recv_commitment(zp, tv);
  return v.verify(zp, pub, tv, extra);
}

template <class S>
void reset_hooks() {
  set_log_level(ERROR);
  using L = MaliciousProverLayers<typename S::Field>;
  L::skip_asserts = false;
  L::override_nc = 0;
  L::tamper_c = nullptr;
  L::tamper_h = nullptr;
  L::tamper_wc = nullptr;
}

const size_t kCopies[] = {1, 2, 3, 5, 8, 13, 31, 64};

template <class S>
void honest(const S& s) {
  reset_hooks<S>();
  for (size_t nc : kCopies) {
    auto in = make_inst(s.F, nc);
    auto w = fill(s.F, in, false);
    auto pub = fill(s.F, in, true);
    auto r = malicious_prove(s, nc, *w, *w);
    EXPECT_TRUE(verify(s, r, *pub)) << s.name << " nc=" << nc;
  }
}
TEST(ZkSoundness, HonestGF2) {
  const GF2Setup s;
  honest(s);
}
TEST(ZkSoundness, HonestFp) {
  const FpSetup s;
  honest(s);
}

// One copy violates an assertion; the prover skips its own checks.
template <class S>
void false_copy(const S& s) {
  reset_hooks<S>();
  MaliciousProverLayers<typename S::Field>::skip_asserts = true;
  for (size_t nc : kCopies) {
    for (size_t bad : {size_t(0), nc / 2, nc - 1}) {
      for (int which : {0, 1, 2}) {
        auto in = make_inst(s.F, nc);
        if (which == 0) {
          s.F.add(in.y[bad], s.F.one());  // breaks assertion 1 (and 2)
        } else if (which == 1) {
          s.F.add(in.z[bad], s.F.one());  // breaks assertion 2 only
        } else {
          s.F.add(in.u[bad], s.F.one());  // breaks the deep assertion only
        }
        auto w = fill(s.F, in, false);
        auto pub = fill(s.F, in, true);
        bool ok = false;
        auto r = malicious_prove(s, nc, *w, *w, nullptr, &ok);
        ASSERT_TRUE(ok);
        EXPECT_FALSE(verify(s, r, *pub))
            << s.name << " nc=" << nc << " bad=" << bad << " which=" << which;
      }
    }
  }
  reset_hooks<S>();
}
TEST(ZkSoundness, FalseCopyGF2) {
  const GF2Setup s;
  false_copy(s);
}
TEST(ZkSoundness, FalseCopyFp) {
  const FpSetup s;
  false_copy(s);
}

// Tamper each sent proof element before it enters the transcript; the
// Ligero proof is then made over the constraints of the tampered proof. An
// element whose pad is not constrained would be accepted.
template <class S>
void tamper_all(const S& s) {
  using Field = typename S::Field;
  using L = MaliciousProverLayers<Field>;
  for (size_t nc : {size_t(3), size_t(8)}) {
    auto in = make_inst(s.F, nc);
    auto w = fill(s.F, in, false);
    auto pub = fill(s.F, in, true);
    auto circuit = make_circuit(s.F, nc);
    size_t cases = 0;
    for (size_t ly = 0; ly < circuit->nl; ++ly) {
      for (size_t round = 0; round < circuit->logc; ++round) {
        for (size_t k = 0; k < 4; ++k) {
          reset_hooks<S>();
          L::tamper_c = [&](size_t l, size_t rd, typename L::HookC& p) {
            if (l == ly && rd == round) s.F.add(p.t_[k], s.F.one());
          };
          auto r = malicious_prove(s, nc, *w, *w);
          // t_[1] is not part of the proof (implied), so it must not matter.
          EXPECT_EQ(verify(s, r, *pub), k == 1)
              << s.name << " cp nc=" << nc << " ly=" << ly << " round="
              << round << " k=" << k;
          ++cases;
        }
      }
      for (size_t round = 0; round < circuit->l[ly].logw; ++round) {
        for (size_t hand = 0; hand < 2; ++hand) {
          for (size_t k = 0; k < 3; ++k) {
            reset_hooks<S>();
            L::tamper_h = [&](size_t l, size_t h, size_t rd,
                              typename L::HookW& p) {
              if (l == ly && h == hand && rd == round) {
                s.F.add(p.t_[k], s.F.one());
              }
            };
            auto r = malicious_prove(s, nc, *w, *w);
            EXPECT_EQ(verify(s, r, *pub), k == 1)
                << s.name << " hp nc=" << nc << " ly=" << ly << " round="
                << round << " hand=" << hand << " k=" << k;
            ++cases;
          }
        }
      }
      for (size_t k = 0; k < 2; ++k) {
        reset_hooks<S>();
        L::tamper_wc = [&](size_t l, typename Field::Elt* tt) {
          if (l == ly) s.F.add(tt[k], s.F.one());
        };
        auto r = malicious_prove(s, nc, *w, *w);
        EXPECT_FALSE(verify(s, r, *pub))
            << s.name << " wc nc=" << nc << " ly=" << ly << " k=" << k;
        ++cases;
      }
    }
    printf("%s nc=%zu nl=%zu logc=%zu: %zu tamper cases\n", s.name, nc,
           circuit->nl, circuit->logc, cases);
  }
  reset_hooks<S>();
}
TEST(ZkSoundness, TamperAllGF2) {
  const GF2Setup s;
  tamper_all(s);
}
TEST(ZkSoundness, TamperAllFp) {
  const FpSetup s;
  tamper_all(s);
}

// Every committed column (witness and pad) has a nonzero coefficient in
// some linear constraint, or is a quadratic-constraint operand.
template <class S>
void coverage(const S& s) {
  using Field = typename S::Field;
  reset_hooks<S>();
  for (size_t nc : kCopies) {
    auto in = make_inst(s.F, nc);
    auto w = fill(s.F, in, false);
    auto pub = fill(s.F, in, true);
    auto r = malicious_prove(s, nc, *w, *w);
    const size_t nw = ZkCommon<Field>::num_witness(*r.circuit);
    const size_t np = ZkCommon<Field>::pad_size(*r.circuit);
    std::vector<LigeroLinearConstraint<Field>> a;
    std::vector<typename Field::Elt> b;
    LigeroProductRow<Field> row;
    Transcript tv((uint8_t*)"soundness", 9);
    LigeroVerifier<Field, typename S::RSFactory>::receive_commitment(
        r.proof->com, tv);
    ZkCommon<Field>::initialize_sumcheck_fiat_shamir(tv, *r.circuit, *pub,
                                                     s.F);
    size_t cn = ZkCommon<Field>::verifier_constraints(
        *r.circuit, *pub, r.proof->proof, nullptr, a, b, row, tv, nw, s.F);
    EXPECT_EQ(cn, r.circuit->nl + 1);
    EXPECT_EQ(b.size(), cn);
    std::vector<int> used(nw + np, 0);
    for (const auto& t : a) {
      ASSERT_LT(t.w, nw + np);
      ASSERT_LT(t.c, cn);
      if (t.k != s.F.zero()) used[t.w] = 1;
    }
    ASSERT_LT(row.c, cn);
    ASSERT_LE(row.first + row.u.size() * row.v.size(), nw + np);
    for (size_t i = 0; i < row.u.size(); ++i) {
      for (size_t j = 0; j < row.v.size(); ++j) {
        if (row.u[i] != s.F.zero() && row.v[j] != s.F.zero()) {
          used[row.first + i * row.v.size() + j] = 1;
        }
      }
    }
    std::vector<LigeroQuadraticConstraint> lqc(r.circuit->nl);
    ZkCommon<Field>::setup_lqc(*r.circuit, lqc, nw);
    size_t unused = 0;
    for (size_t i = 0; i < nw + np; ++i) {
      if (!used[i]) {
        bool in_q = false;
        for (auto& q : lqc) in_q |= (q.z == i);
        if (!in_q) {
          ++unused;
          ADD_FAILURE() << s.name << " nc=" << nc << " column " << i
                        << " unconstrained (nw=" << nw << ")";
        }
      }
    }
    EXPECT_EQ(unused, 0u);
  }
}
TEST(ZkSoundness, CoverageGF2) {
  const GF2Setup s;
  coverage(s);
}
TEST(ZkSoundness, CoverageFp) {
  const FpSetup s;
  coverage(s);
}

// Public inputs: copies permuted, or in a copy-major layout, must fail.
template <class S>
void pub_layout(const S& s) {
  reset_hooks<S>();
  for (size_t nc : {size_t(2), size_t(3), size_t(5)}) {
    auto in = make_inst(s.F, nc);
    auto w = fill(s.F, in, false);
    auto r = malicious_prove(s, nc, *w, *w);
    Inst<typename S::Field> sw = in;
    std::swap(sw.a[0], sw.a[1]);
    EXPECT_FALSE(verify(s, r, *fill(s.F, sw, true))) << s.name << nc;
    auto pub = fill(s.F, in, true);
    Dense<typename S::Field> t(nc, kNpub);
    for (size_t c = 0; c < nc; ++c) {
      for (size_t i = 0; i < kNpub; ++i) t.v_[kNpub * c + i] = pub->v_[nc * i + c];
    }
    EXPECT_FALSE(verify(s, r, t)) << s.name << nc;
  }
}
TEST(ZkSoundness, PubLayoutGF2) {
  const GF2Setup s;
  pub_layout(s);
}
TEST(ZkSoundness, PubLayoutFp) {
  const FpSetup s;
  pub_layout(s);
}

// Commit with copies 0 and 1 of the private inputs swapped; sumcheck on the
// true witness. Also: commit valid but run sumcheck on a witness with a
// failing copy 2 (asserts skipped).
template <class S>
void commit_mismatch(const S& s) {
  reset_hooks<S>();
  const size_t nc = 5;
  auto in = make_inst(s.F, nc);
  auto w = fill(s.F, in, false);
  auto pub = fill(s.F, in, true);
  Inst<typename S::Field> sw = in;
  std::swap(sw.x[0], sw.x[1]);
  std::swap(sw.y[0], sw.y[1]);
  std::swap(sw.z[0], sw.z[1]);
  std::swap(sw.u[0], sw.u[1]);
  auto ws = fill(s.F, sw, false);
  auto r = malicious_prove(s, nc, *ws, *w);
  EXPECT_FALSE(verify(s, r, *pub)) << s.name;

  MaliciousProverLayers<typename S::Field>::skip_asserts = true;
  Inst<typename S::Field> bad = in;
  s.F.add(bad.z[2], s.F.one());
  auto wb = fill(s.F, bad, false);
  auto r2 = malicious_prove(s, nc, *w, *wb);
  EXPECT_FALSE(verify(s, r2, *pub)) << s.name;
  reset_hooks<S>();
}
TEST(ZkSoundness, CommitMismatchGF2) {
  const GF2Setup s;
  commit_mismatch(s);
}
TEST(ZkSoundness, CommitMismatchFp) {
  const FpSetup s;
  commit_mismatch(s);
}

// The extra constraints are bound into the transcript (extra_hash): a prover
// that may pick b cannot change it after seeing the Ligero challenge alphal.
// Honest witness, extra rows x[0] = b0, x[1] = b1; b' != b with
// alphal . (b' - b) = 0 for the transcript of b is rejected, because b'
// gives another transcript.
template <class S>
void extra_rhs_bound(const S& s) {
  using Field = typename S::Field;
  using Elt = typename Field::Elt;
  using Llc = LigeroLinearConstraint<Field>;
  reset_hooks<S>();
  const size_t nc = 3;
  auto in = make_inst(s.F, nc);
  auto w = fill(s.F, in, false);
  auto pub = fill(s.F, in, true);
  auto circuit = make_circuit(s.F, nc);
  Extra<S> e;
  e.a.push_back(LigeroUnitTerm{uint32_t(0), uint32_t(ZkCommon<Field>::witness_index(*circuit, 2, 0)), false});
  e.a.push_back(LigeroUnitTerm{uint32_t(1), uint32_t(ZkCommon<Field>::witness_index(*circuit, 2, 1)), false});
  e.b = {in.x[0], in.x[1]};
  auto r = malicious_prove(s, nc, *w, *w, &e);
  ASSERT_TRUE(verify(s, r, *pub, &e));

  // Replay the verifier transcript to learn alphal.
  const size_t nw = ZkCommon<Field>::num_witness(*r.circuit);
  LigeroParam<Field> param(nw + ZkCommon<Field>::pad_size(*r.circuit),
                           r.circuit->nl, kRate, kQueries);
  Transcript tv((uint8_t*)"soundness", 9);
  LigeroVerifier<Field, typename S::RSFactory>::receive_commitment(
      r.proof->com, tv);
  ZkCommon<Field>::initialize_sumcheck_fiat_shamir(tv, *r.circuit, *pub, s.F);
  std::vector<Llc> a;
  std::vector<Elt> b;
  LigeroProductRow<Field> row;
  size_t cn = ZkCommon<Field>::verifier_constraints(
      *r.circuit, *pub, r.proof->proof, nullptr, a, b, row, tv, nw, s.F);
  const size_t nl = cn + 2;
  const LigeroHash hash = ZkCommon<Field>::extra_hash(e, s.F);
  tv.write(hash.bytes, hash.kLength);
  std::vector<Elt> uldt(param.nwqrow), alphal(nl);
  LigeroTranscript<Field>::gen_uldt(&uldt[0], param, tv, s.F);
  LigeroTranscript<Field>::gen_alphal(nl, &alphal[0], tv, s.F);
  // b0' = b0 + d0, b1' = b1 - d0 * alphal0 / alphal1.
  Elt d0 = s.F.one();
  Extra<S> forged = e;
  s.F.add(forged.b[0], d0);
  s.F.sub(forged.b[1],
          s.F.mulf(d0, s.F.mulf(alphal[cn], s.F.invertf(alphal[cn + 1]))));
  EXPECT_NE(forged.b[0], in.x[0]);
  EXPECT_FALSE(verify(s, r, *pub, &forged));
}
TEST(ZkSoundness, ExtraRhsBoundGF2) {
  const GF2Setup s;
  extra_rhs_bound(s);
}
TEST(ZkSoundness, ExtraRhsBoundFp) {
  const FpSetup s;
  extra_rhs_bound(s);
}

// nc not a power of two: the prover evaluates and runs sumcheck over all
// 2^logc copies, with chosen values in the padding copies nc..2^logc-1
// (EQ zeroed there, as the verifier's truncated EQ). The commitment holds
// the nc real copies.
template <class S>
void padding_copies(const S& s) {
  using Field = typename S::Field;
  using L = MaliciousProverLayers<Field>;
  for (size_t nc : {size_t(3), size_t(5), size_t(13)}) {
    size_t n2 = 1;
    while (n2 < nc) n2 *= 2;
    for (int mode : {0, 1, 2, 3}) {
      reset_hooks<S>();
      L::override_nc = n2;
      L::skip_asserts = true;
      auto full = make_inst(s.F, n2);  // valid instances for all n2 copies
      if (mode == 2 || mode == 3) s.F.add(full.u[nc - 1], s.F.one());
      auto wfull = fill(s.F, full, false);
      if (mode == 0 || mode == 2) {
        // zero padding copies (mode 0: honest-equivalent)
        for (size_t i = 0; i < kNin; ++i) {
          for (size_t c = nc; c < n2; ++c) wfull->v_[n2 * i + c] = s.F.zero();
        }
      } else if (mode == 3) {
        // padding copy nc carries the negated error of copy nc-1
        for (size_t c = nc; c < n2; ++c) wfull->v_[n2 * 5 + c] = s.F.zero();
        s.F.sub(wfull->v_[n2 * 5 + nc], s.F.one());
      }
      Inst<Field> real = full;
      real.a.resize(nc);
      real.x.resize(nc);
      real.y.resize(nc);
      real.z.resize(nc);
      real.u.resize(nc);
      auto wreal = fill(s.F, real, false);
      auto pub = fill(s.F, real, true);
      bool ok = false;
      auto r = malicious_prove(s, nc, *wreal, *wfull, nullptr, &ok);
      ASSERT_TRUE(ok);
      bool v = verify(s, r, *pub);
      // mode 0 is an honest proof; mode 1 is a true statement with junk
      // padding; modes 2, 3 are false statements.
      if (mode == 0) {
        EXPECT_TRUE(v) << s.name << " nc=" << nc << " mode=" << mode;
      } else {
        EXPECT_FALSE(v) << s.name << " nc=" << nc << " mode=" << mode;
      }
    }
  }
  reset_hooks<S>();
}
// ZkProver (packed inputs read in place, evaluation by output wire, packed
// first copy round) gives, for the same randomness, the proof of
// MaliciousZkProver without attacks, which keeps upstream's structure (Dense
// inputs, eval_circuit, prove), byte for byte.
template <class S>
void same_proof_as_dense(const S& s) {
  reset_hooks<S>();
  using Field = typename S::Field;
  for (size_t nc : {1, 3, 64, 65}) {
    auto in = make_inst(s.F, nc);
    auto w = fill(s.F, in, false);
    auto circuit = make_circuit(s.F, nc);
    std::vector<uint8_t> bytes[2];
    for (int k = 0; k < 2; ++k) {
      ZkProof<Field> proof(*circuit, kRate, kQueries);
      Transcript rng(reinterpret_cast<const uint8_t*>("rng"), 3);
      Transcript tp(reinterpret_cast<const uint8_t*>("soundness"), 9);
      if (k == 0) {
        ZkProver<Field, typename S::RSFactory> prover(
            *circuit, s.F, s.rsf, /*low_memory=*/true);
        const PackedLayer<Field> packed(*w, s.F);
        prover.commit(proof, packed, tp, rng);
        ASSERT_TRUE(prover.prove(proof, packed, tp));
      } else {
        MaliciousZkProver<Field, typename S::RSFactory> prover(*circuit, s.F,
                                                               s.rsf);
        prover.commit(proof, *w, tp, rng);
        ASSERT_TRUE(prover.prove(proof, *w, tp, nullptr));
      }
      proof.write(bytes[k], s.F);
    }
    EXPECT_EQ(bytes[0], bytes[1]) << "nc = " << nc;
  }
}
TEST(ZkSoundness, SameProofAsDenseGF2) {
  const GF2Setup s;
  same_proof_as_dense(s);
}
TEST(ZkSoundness, SameProofAsDenseFp) {
  const FpSetup s;
  same_proof_as_dense(s);
}

TEST(ZkSoundness, PaddingCopiesGF2) {
  const GF2Setup s;
  padding_copies(s);
}
TEST(ZkSoundness, PaddingCopiesFp) {
  const FpSetup s;
  padding_copies(s);
}

// Circuit with gf16_packed_witness (vpublic_input<16>, no per-bit booleanity
// gates): public 16-bit word A, private 16-bit words X and Y, asserts
// Y == (X & A) ^ rotl1(X).
std::unique_ptr<Circuit<GF2Setup::Field>> make_packed_circuit(
    const GF2Setup::Field& F, size_t nc) {
  using LC = Logic<GF2Setup::Field, CompilerBackend<GF2Setup::Field>>;
  QuadCircuit<GF2Setup::Field> Q(F);
  const CompilerBackend<GF2Setup::Field> cbk(&Q);
  const LC lc(&cbk, F);
  auto a = lc.template vpublic_input<16>();
  Q.private_input();
  auto x = lc.template vpublic_input<16>();
  auto y = lc.template vpublic_input<16>();
  Q.begin_full_field();
  typename LC::v16 got;
  for (size_t b = 0; b < 16; ++b) {
    got[b] = lc.lxor(lc.land(x[b], a[b]), x[(b + 15) % 16]);
  }
  lc.assert_eq(lc.as_scalar(y), lc.as_scalar(got));
  auto c = Q.mkcircuit(nc);
  c->gf16_packed_witness = true;
  c->npriv_words = 2;
  circuit_id(c->id, *c, F);
  return c;
}

uint16_t packed_step(uint16_t x, uint16_t a) {
  return static_cast<uint16_t>((x & a) ^ static_cast<uint16_t>((x << 1) | (x >> 15)));
}

PackedLayer<GF2Setup::Field> fill_packed_layer(const GF2Setup::Field& F,
                                               size_t nc, bool public_only,
                                               uint16_t seed = 0x1357) {
  const size_t n1 = public_only ? 17 : 49;
  PackedLayer<GF2Setup::Field> layer(nc, n1, F);
  for (size_t c = 0; c < nc; ++c) {
    const uint16_t a = static_cast<uint16_t>(seed + 257 * c);
    const uint16_t x = static_cast<uint16_t>(0xA55A ^ (37 * c));
    const uint16_t y = packed_step(x, a);
    layer.set_bit(0, c, true);
    for (size_t b = 0; b < 16; ++b) layer.set_bit(1 + b, c, (a >> b) & 1u);
    if (!public_only) {
      for (size_t b = 0; b < 16; ++b) layer.set_bit(17 + b, c, (x >> b) & 1u);
      for (size_t b = 0; b < 16; ++b) layer.set_bit(33 + b, c, (y >> b) & 1u);
    }
  }
  return layer;
}

// Single-circuit ZkProver/ZkVerifier with gf16_packed_witness: verifies
// aligned subfield rows (no buffer overflow in setup_lqc), honest acceptance,
// rejection of tampered s_hat[0..15], and rejection of non-subfield witnesses
// even when nw % w != 0.
TEST(ZkSoundness, PackedWitnessSingleCircuit) {
  set_log_level(ERROR);
  const GF2Setup s;
  using Field = GF2Setup::Field;
  using RS = GF2Setup::RSFactory;
  for (size_t nc : {size_t(3), size_t(13)}) {
    auto c = make_packed_circuit(s.F, nc);
    auto w = fill_packed_layer(s.F, nc, /*public_only=*/false);
    auto pub = fill_packed_layer(s.F, nc, /*public_only=*/true);

    ZkProof<Field> proof(*c, kRate, kQueries);
    // All private witnesses must fall strictly inside subfield-checked rows.
    const size_t nw = ZkCommon<Field>::num_witness(*c);
    EXPECT_GE(proof.param.nsub * proof.param.w, nw);
    EXPECT_NE(nw % proof.param.w, 0u);

    ZkProver<Field, RS> prover(*c, s.F, s.rsf, /*low_memory=*/true);
    SecureRandomEngine rng;
    Transcript tp(reinterpret_cast<const uint8_t*>("packed"), 6);
    prover.commit(proof, w, tp, rng);
    ASSERT_TRUE(prover.prove(proof, w, tp));

    std::vector<uint8_t> bytes;
    proof.write(bytes, s.F);
    ZkProof<Field> parsed(*c, kRate, kQueries);
    ReadBuffer rb(bytes);
    ASSERT_TRUE(parsed.read(rb, s.F));

    ZkVerifier<Field, RS> verifier(*c, s.rsf, kRate, kQueries, s.F);
    Transcript tv(reinterpret_cast<const uint8_t*>("packed"), 6);
    verifier.recv_commitment(parsed, tv);
    EXPECT_TRUE(verifier.verify(parsed, pub, tv)) << "nc=" << nc;

    // Tamper each s_hat[j] and confirm rejection.
    for (size_t j = 0; j < 16; ++j) {
      ZkProof<Field> bad(*c, kRate, kQueries);
      ReadBuffer rb2(bytes);
      ASSERT_TRUE(bad.read(rb2, s.F));
      s.F.add(bad.proof.s_hat[j], s.F.one());
      Transcript tv2(reinterpret_cast<const uint8_t*>("packed"), 6);
      verifier.recv_commitment(bad, tv2);
      EXPECT_FALSE(verifier.verify(bad, pub, tv2)) << "nc=" << nc << " j=" << j;
    }

    // Tamper a single opened element in the last subfield row (containing the
    // tail of the packed witness) to a non-subfield element: subfield_check
    // must reject immediately.
    ZkProof<Field> non_sub(*c, kRate, kQueries);
    ReadBuffer rb3(bytes);
    ASSERT_TRUE(non_sub.read(rb3, s.F));
    const size_t last_sub_row = non_sub.param.iw + non_sub.param.nsub - 1;
    s.F.add(non_sub.com_proof.req_at(last_sub_row, 0), s.F.x());
    ASSERT_FALSE(s.F.in_subfield(non_sub.com_proof.req_at(last_sub_row, 0)));
    Transcript tv3(reinterpret_cast<const uint8_t*>("packed"), 6);
    verifier.recv_commitment(non_sub, tv3);
    EXPECT_FALSE(verifier.verify(non_sub, pub, tv3)) << "nc=" << nc;
  }
}

// Multi-circuit ZkMultiProver/ZkMultiVerifier with mixed unpacked +
// gf16_packed_witness parts: verifies full subfield coverage of the tail
// witness row, honest acceptance, broken cross-part link rejection, and
// Crypto-parameterized circuit_id.
TEST(ZkSoundness, MultiCircuitPackedAndSubfieldAlignment) {
  set_log_level(ERROR);
  const GF2Setup s;
  using Field = GF2Setup::Field;
  using RS = GF2Setup::RSFactory;
  using Common = ZkCommon<Field>;

  const size_t nc0 = 5, nc1 = 7;
  auto c0 = make_packed_circuit(s.F, nc0);
  auto c1 = make_packed_circuit(s.F, nc1);
  ZkMultiLayout<Field> lay({c0.get(), c1.get()}, {1, 1});
  const auto param = lay.ligero_param(kRate, kQueries);
  EXPECT_GE(param.nsub * param.w, lay.num_witness());
  EXPECT_NE(lay.num_witness() % param.w, 0u);

  auto w0 = fill_packed_layer(s.F, nc0, /*public_only=*/false, 0x1111);
  auto w1 = fill_packed_layer(s.F, nc1, /*public_only=*/false, 0x2222);
  auto p0 = fill_packed_layer(s.F, nc0, /*public_only=*/true, 0x1111);
  auto p1 = fill_packed_layer(s.F, nc1, /*public_only=*/true, 0x2222);

  // Link word 0 of copy 0 of part 0 to its known value via ExtraConstraints.
  Common::ExtraConstraints extra;
  const uint32_t widx = static_cast<uint32_t>(lay.index_packed(0, 0, 0));
  extra.a.push_back(LigeroUnitTerm{0, widx, false});
  extra.b.push_back(s.F.of_scalar(0xA55A));

  // Verify with both default Shake256Crypto and non-default Sha256Crypto
  // (exercises Crypto-parameterized circuit_id in initialize_sumcheck_fiat_shamir).
  auto run_suite = [&](auto tag) {
    using Crypto = decltype(tag);
    ZkMultiProof<Field, Crypto> proof(lay, kRate, kQueries);
    ZkMultiProver<Field, RS, Crypto> prover(lay, s.F, s.rsf);
    SecureRandomEngine rng;
    TranscriptT<Crypto> tp(reinterpret_cast<const uint8_t*>("multi"), 5);
    prover.commit(proof, {&w0, &w1}, tp, rng);
    ASSERT_TRUE(prover.prove(proof, {&w0, &w1}, tp, extra));

    std::vector<uint8_t> bytes;
    proof.write(bytes, s.F);
    ZkMultiProof<Field, Crypto> parsed(lay, kRate, kQueries);
    ReadBuffer rb(bytes);
    ASSERT_TRUE(parsed.read(rb, s.F));

    ZkMultiVerifier<Field, RS, Crypto> verifier(lay, s.rsf, kRate, kQueries,
                                                s.F);
    TranscriptT<Crypto> tv(reinterpret_cast<const uint8_t*>("multi"), 5);
    verifier.recv_commitment(parsed, tv);
    EXPECT_TRUE(verifier.verify(parsed, {&p0, &p1}, tv, extra));

    // Wrong extra constraint RHS must fail.
    Common::ExtraConstraints bad_extra = extra;
    s.F.add(bad_extra.b[0], s.F.one());
    TranscriptT<Crypto> tv2(reinterpret_cast<const uint8_t*>("multi"), 5);
    verifier.recv_commitment(parsed, tv2);
    EXPECT_FALSE(verifier.verify(parsed, {&p0, &p1}, tv2, bad_extra));

    // Non-subfield element in the last subfield row (containing part 1 tail)
    // must be rejected.
    ZkMultiProof<Field, Crypto> bad_sub(lay, kRate, kQueries);
    ReadBuffer rb2(bytes);
    ASSERT_TRUE(bad_sub.read(rb2, s.F));
    const size_t tail_row = bad_sub.param.iw + bad_sub.param.nsub - 1;
    s.F.add(bad_sub.com_proof.req_at(tail_row, 0), s.F.x());
    TranscriptT<Crypto> tv3(reinterpret_cast<const uint8_t*>("multi"), 5);
    verifier.recv_commitment(bad_sub, tv3);
    EXPECT_FALSE(verifier.verify(bad_sub, {&p0, &p1}, tv3, extra));
  };
  run_suite(DefaultCrypto{});
  run_suite(Sha256Crypto{});
}

// CircuitReader rejects malformed version-2 circuits (wrong npriv_words,
// duplicate KeccakPost wires, trailing bytes) and SHAKE256T resets state on
// DigestData.
TEST(ZkSoundness, CircuitReaderValidationAndShakeReset) {
  const GF2Setup s;
  using Field = GF2Setup::Field;
  auto c = make_packed_circuit(s.F, 3);
  std::vector<uint8_t> bytes;
  CircuitWriter<Field>(s.F, GF2_128_ID).to_bytes(*c, bytes);

  // Valid round-trip.
  {
    ReadBuffer rb(bytes);
    EXPECT_NE(CircuitReader<Field>(s.F, GF2_128_ID).from_bytes(rb, true),
              nullptr);
  }
  // Trailing byte rejected.
  {
    std::vector<uint8_t> bad = bytes;
    bad.push_back(0);
    ReadBuffer rb(bad);
    EXPECT_EQ(CircuitReader<Field>(s.F, GF2_128_ID).from_bytes(rb, true),
              nullptr);
  }
  // Wrong npriv_words rejected even with enforce_circuit_id = false.
  {
    // Header: 1 byte version + 8 * kBytesPerSizeT + numconst * Field::kBytes +
    // 1 byte gf16_packed_witness + kBytesPerSizeT npriv_words.
    std::vector<uint8_t> bad = bytes;
    // Flip npriv_words from 2 to 3 by scanning past constants (read numconst).
    const size_t numconst_off = 1 + 7 * CircuitIO::kBytesPerSizeT;
    size_t numconst = 0;
    for (size_t i = 0; i < CircuitIO::kBytesPerSizeT; ++i) {
      numconst |= size_t(bad[numconst_off + i]) << (8 * i);
    }
    const size_t npriv_off =
        1 + 8 * CircuitIO::kBytesPerSizeT + numconst * Field::kBytes + 1;
    ASSERT_LT(npriv_off, bad.size());
    bad[npriv_off] ^= 1;
    ReadBuffer rb(bad);
    EXPECT_EQ(CircuitReader<Field>(s.F, GF2_128_ID).from_bytes(rb, false),
              nullptr);
  }

  // SHAKE256T reuse after DigestData produces the same digest as a fresh state.
  const uint8_t msg[] = {'t', 'e', 's', 't'};
  uint8_t d1[48], d2[48], d3[48];
  SHAKE256T<48> h;
  h.Update(msg, sizeof(msg));
  h.DigestData(d1);
  h.Update(msg, sizeof(msg));
  h.DigestData(d2);
  SHAKE256T<48> fresh;
  fresh.Update(msg, sizeof(msg));
  fresh.DigestData(d3);
  EXPECT_EQ(std::memcmp(d1, d3, sizeof(d1)), 0);
  EXPECT_EQ(std::memcmp(d2, d3, sizeof(d2)), 0);
}

}  // namespace
}  // namespace proofs
