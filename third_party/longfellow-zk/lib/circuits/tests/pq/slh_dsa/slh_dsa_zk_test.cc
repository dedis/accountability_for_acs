// SLH-DSA ZK proofs and benchmarks (not upstream); see slh_dsa_zk.h. Built
// twice: slh_dsa_zk_test (48-byte digests) has the category 3 sets 192s and
// 192f, slh_dsa_zk_5_test (64-byte digests) the category 5 sets 256s and
// 256f.

#include <chrono>
#include <cstdio>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include "circuits/tests/pq/slh_dsa/slh_dsa.h"
#include "circuits/tests/pq/slh_dsa/slh_dsa_examples.h"
#include "circuits/tests/pq/slh_dsa/slh_dsa_zk.h"
#include "sumcheck/prover_layers.h"
#include "util/log.h"
#include "zk/zk_soundness.h"
#include "util/panic.h"
#include "benchmark/benchmark.h"
#include "gtest/gtest.h"

namespace proofs {
namespace slh_dsa {
namespace {

template <class P, class Z = DefaultZk<P>, class Crypto = typename Z::Crypto>
void ProveAndVerify(const Example& ex) {
  set_log_level(ERROR);
  using Zk = SlhDsaZk<P, Z, Crypto>;
  auto zk = Zk::Make(ex.pk, ex.ctx, ex.msg.size());
  ASSERT_NE(zk, nullptr);
  // Before Prove(), Verify() must return false without crashing.
  EXPECT_FALSE(zk->Verify());
  EXPECT_EQ(zk->ProofBytes(), 0u);
  ASSERT_TRUE(zk->Prove(ex.msg, ex.sig));
  EXPECT_GT(zk->ProofBytes(), 0u);
  EXPECT_TRUE(zk->Verify());
  EXPECT_FALSE(zk->Verify(/*tamper=*/true));
  std::vector<uint8_t> sig = ex.sig;
  sig[sig.size() / 2] ^= 1;
  EXPECT_FALSE(zk->Prove(ex.msg, sig));
  // Failed Prove() clears any previous proof so Verify() cannot accept stale
  // state.
  EXPECT_FALSE(zk->Verify());

  // Wrong lengths are rejected without aborting.
  EXPECT_FALSE(zk->Prove(std::vector<uint8_t>(ex.msg.size() + 1), ex.sig));
  sig = ex.sig;
  sig.pop_back();
  EXPECT_FALSE(zk->Prove(ex.msg, sig));
  std::vector<uint8_t> pk = ex.pk;
  pk.pop_back();
  EXPECT_EQ(Zk::Make(pk, ex.ctx, ex.msg.size()), nullptr);
  EXPECT_EQ(Zk::Make(ex.pk, std::vector<uint8_t>(256), 0), nullptr);
  EXPECT_EQ(Zk::Make(ex.pk, ex.ctx, Zk::kMaxMessageBytes + 1), nullptr);
}

#if PROOFS_SHAKE256_DIGEST_BYTES == 64
TEST(SlhDsaZk, Shake256s) { ProveAndVerify<SlhDsaShake256s>(Example256s()); }
#else
TEST(SlhDsaZk, Shake192s) { ProveAndVerify<SlhDsaShake192s>(Example192s()); }
TEST(SlhDsaZk, Shake192sSha256Hash) {
  ProveAndVerify<SlhDsaShake192s, ZkCategory3, Sha256Crypto>(Example192s());
}
#endif

// Size of one copy of the step circuits (general and one-block).
template <class P>
void CheckStepCircuitSize() {
  const size_t n = P::n;
  auto c = SlhDsaZk<P>::make_circuit(1);
  auto c1 = SlhDsaZk<P>::make_circuit1(1);
  ASSERT_NE(c, nullptr);
  ASSERT_NE(c1, nullptr);
  EXPECT_LT(c1->ninputs, c->ninputs);
  EXPECT_EQ(c->nl, c1->nl);
  size_t wires = 0;
  for (size_t ly = 0; ly < c->nl; ++ly) {
    printf("n=%zu layer %2zu: nw=%7zu nterms=%8zu\n", n, ly,
           size_t(c->l[ly].nw), c->l[ly].nterms());
    wires += c->l[ly].nw;
  }
  printf("n=%zu: nl=%zu ninputs=%zu npub=%zu wires=%zu nterms=%zu "
         "(one-block ninputs=%zu)\n",
         n, c->nl, c->ninputs, c->npub_in, wires, c->nterms(), c1->ninputs);
  auto cw = SlhDsaZk<P>::make_wots_circuit(1);
  auto cm = SlhDsaZk<P>::make_merkle_circuit(1);
  ASSERT_NE(cw, nullptr);
  ASSERT_NE(cm, nullptr);
  size_t wwires = 0;
  for (size_t ly = 0; ly < cw->nl; ++ly) {
    printf("wots n=%zu layer %2zu: nw=%7zu nterms=%8zu\n", n, ly,
           size_t(cw->l[ly].nw), cw->l[ly].nterms());
    wwires += cw->l[ly].nw;
  }
  printf("wots n=%zu: nl=%zu ninputs=%zu npub=%zu wires=%zu nterms=%zu "
         "(merkle nl=%zu ninputs=%zu nterms=%zu)\n",
         n, cw->nl, cw->ninputs, cw->npub_in, wwires, cw->nterms(), cm->nl,
         cm->ninputs, cm->nterms());
}

TEST(SlhDsaZk, StepCircuitSize) {
#if PROOFS_SHAKE256_DIGEST_BYTES == 64
  CheckStepCircuitSize<SlhDsaShake256s>();
#else
  CheckStepCircuitSize<SlhDsaShake192s>();
#endif
}

// Soundness bits of a configuration on the statement of an example, which
// must reach WANT (the NIST category: AES-192 or AES-256 key search).
template <class P, class Z>
void ExpectSoundness(const char* name, const Example& ex, double want) {
  using Zk = SlhDsaZk<P, Z>;
  auto zk = Zk::Make(ex.pk, ex.ctx, ex.msg.size());
  ASSERT_NE(zk, nullptr);
  const auto& lay = zk->layout();
  std::vector<const Circuit<typename Zk::Field>*> circuits;
  circuits.reserve(lay.parts());
  for (size_t p = 0; p < lay.parts(); ++p) circuits.push_back(&lay.circuit(p));
  const LigeroParam<typename Zk::Field> param =
      lay.template ligero_param<typename Zk::CryptoSuite>(Zk::kLigeroRate,
                                                          Zk::kLigeroQueries);
  const ZkSoundness s =
      zk_soundness(circuits, param, double(Zk::Field::kBits));
  printf("%s %zu-bit field, %zu queries, %zu parts: sumcheck %.1f proximity "
         "%.1f field %.1f linear %.1f total %.1f\n",
         name, size_t(Zk::Field::kBits), Zk::kLigeroQueries, lay.parts(),
         s.sumcheck, s.proximity, s.field, s.linear, s.total);
  EXPECT_GE(s.total, want);
}

TEST(SlhDsaZk, Soundness) {
#if PROOFS_SHAKE256_DIGEST_BYTES == 64
  ExpectSoundness<SlhDsaShake256s, ZkCategory5>("256s", Example256s(), 256);
  ExpectSoundness<SlhDsaShake256f, ZkCategory5>("256f", Example256f(), 256);
#else
  ExpectSoundness<SlhDsaShake192s, ZkCategory3>("192s", Example192s(), 192);
  ExpectSoundness<SlhDsaShake192f, ZkCategory3>("192f", Example192f(), 192);
#endif
}

#if PROOFS_SHAKE256_DIGEST_BYTES != 64

// ProverLayers::eval_layer (packed input and output, by output wire)
// selects bit factors and skips multiplications by a coefficient of one. It
// must give the values and the assertion results of the original formula
// V[g,c] += v * W[l,c] * W[r,c].
using Field = ZkCategory3::Field;

struct EvalProver : ProverLayers<Field> {
  using ProverLayers<Field>::ProverLayers;
  using ProverLayers<Field>::eval_layer;
  using ProverLayers<Field>::PackedLayer;
  using ProverLayers<Field>::ecorner;

  // eval_layer of W into V (NV wires).
  bool eval(const Quad<Field>& quad, corner_t nv, const Dense<Field>& W,
            Dense<Field>* V, const Field& F) {
    std::vector<ecorner> terms(quad.size());
    std::vector<size_t> start(nv + 1);
    std::vector<Field::Elt> row(W.n0_);
    PackedLayer out(W.n0_, nv, F);
    if (!eval_layer(&quad, nv, PackedLayer(W, F), &out, terms, start, row,
                    F)) {
      return false;
    }
    out.unpack(*V);
    return true;
  }
};

// The upstream eval_quad, term by term and copy by copy.
bool reference_eval(const Quad<Field>& quad, Dense<Field>* V,
                    const Dense<Field>& W, const Field& F) {
  const corner_t n0 = V->n0_;
  V->clear(F);
  for (const auto& ec : quad) {
    for (corner_t c = 0; c < n0; ++c) {
      Field::Elt x = F.mulf(W.v_[n0 * ec.h[1] + c], W.v_[n0 * ec.h[0] + c]);
      if (ec.v == F.zero()) {
        if (x != F.zero()) return false;
      } else {
        F.add(V->v_[n0 * ec.g + c], F.mulf(ec.v, x));
      }
    }
  }
  return true;
}

TEST(SlhDsaZk, EvalShortcutsMatchReference) {
  using P = SlhDsaShake192s;
  const Field F;
  const Example ex = Example192s();
  const Plan<P> plan(ex.pk, ex.ctx, ex.msg, ex.sig);
  ASSERT_TRUE(plan.native_ok);

  // One copy of each kind: the message hash, a FORS leaf, a Merkle step, an
  // inactive and an active WOTS+ step, a checksum step, a later block.
  std::vector<size_t> pick = {0, 1};
  auto first = [&](auto pred) {
    for (size_t c = 0; c < plan.copies.size(); ++c) {
      if (pred(plan.copies[c])) return c;
    }
    check(false, "no matching copy");
    return size_t(0);
  };
  pick.push_back(first([](const Copy& cp) { return cp.swap_en; }));
  pick.push_back(first([](const Copy& cp) { return cp.is_wots && cp.j < cp.digit; }));
  pick.push_back(first([](const Copy& cp) { return cp.is_wots && cp.j >= cp.digit; }));
  pick.push_back(first([](const Copy& cp) { return cp.is_acc; }));
  pick.push_back(first([](const Copy& cp) { return cp.cont; }));
  const size_t nc = pick.size();

  using Zk = SlhDsaZk<P, ZkCategory3>;
  auto circuit = Zk::make_circuit(nc);
  auto w = std::make_unique<Dense<Field>>(nc, circuit->ninputs);
  for (size_t c = 0; c < nc; ++c) {
    Zk::fill_public(plan.copies[pick[c]], *w, c, F);
    Zk::fill_private(plan.copies[pick[c]], *w, c, F);
  }

  EvalProver p(F);
  size_t general = 0;
  for (size_t ly = circuit->nl; ly-- > 0;) {
    const Quad<Field>& quad = *circuit->l[ly].quad;
    for (const auto& ec : quad) {
      general += ec.v != F.zero() && ec.v != F.one();
    }
    const corner_t nw = ly > 0 ? circuit->l[ly - 1].nw : circuit->nv;
    auto got = std::make_unique<Dense<Field>>(nc, nw);
    Dense<Field> want(nc, nw);
    ASSERT_TRUE(p.eval(quad, nw, *w, got.get(), F)) << "layer " << ly;
    ASSERT_TRUE(reference_eval(quad, &want, *w, F)) << "layer " << ly;
    ASSERT_EQ(got->v_, want.v_) << "layer " << ly;

    // Wire 0 not one in the last copy: wire 0 is kept in full, so its terms
    // take the other paths, with the same assertion result, and the same
    // values if no assertion fails.
    Dense<Field> other(nc, w->n1_);
    other.v_ = w->v_;
    other.v_[nc - 1] = F.of_scalar(3);
    Dense<Field> got2(nc, nw), want2(nc, nw);
    const bool ok2 = p.eval(quad, nw, other, &got2, F);
    EXPECT_EQ(ok2, reference_eval(quad, &want2, other, F)) << "layer " << ly;
    if (ok2) EXPECT_EQ(got2.v_, want2.v_) << "layer " << ly;

    w = std::move(got);
  }
  // The circuit has terms with other coefficients, so the general path ran.
  EXPECT_GT(general, 0u);
}

// All assertions of C hold on IN and its outputs are zero (reference_eval
// layer by layer).
bool Holds(const Circuit<Field>& c, const Dense<Field>& in, const Field& F) {
  auto w = std::make_unique<Dense<Field>>(in.n0_, in.n1_);
  w->v_ = in.v_;
  for (size_t ly = c.nl; ly-- > 0;) {
    const corner_t nw = ly > 0 ? c.l[ly - 1].nw : c.nv;
    auto v = std::make_unique<Dense<Field>>(in.n0_, nw);
    if (!reference_eval(*c.l[ly].quad, v.get(), *w, F)) return false;
    w = std::move(v);
  }
  for (const auto& x : w->v_) {
    if (x != F.zero()) return false;
  }
  return true;
}

// A plan with ONE_BLOCK (not upstream) has the copies and results of the
// general plan, almost all of them one-block copies. The one-block step
// circuit holds on one-block copies of each kind and fails with a changed R
// bit or private block bit; the general circuit holds on the other copies.
TEST(SlhDsaZk, OneBlockStep) {
  using P = SlhDsaShake192s;
  using Zk = SlhDsaZk<P, ZkCategory3>;
  const Field F;
  const Example ex = Example192s();
  const Plan<P> general(ex.pk, ex.ctx, ex.msg, ex.sig);
  const Plan<P> plan(Val::konst(ex.pk.data(), P::n),
                     Val::konst(ex.pk.data() + P::n, P::n), ex.ctx,
                     Val::free(ex.msg.data(), ex.msg.size()), ex.sig,
                     /*one_block=*/true);
  ASSERT_TRUE(plan.native_ok);
  ASSERT_EQ(plan.copies.size(), general.copies.size());
  std::vector<size_t> ones, others;
  for (size_t c = 0; c < plan.copies.size(); ++c) {
    const Copy& cp = plan.copies[c];
    EXPECT_EQ(std::memcmp(cp.r, general.copies[c].r, P::n), 0);
    (cp.one ? ones : others).push_back(c);
  }
  EXPECT_GT(ones.size(), 98 * plan.copies.size() / 100);

  // Up to 4 one-block copies of each kind: a FORS leaf, a Merkle step, an
  // inactive and an active WOTS+ step, a checksum step.
  std::vector<size_t> pick;
  auto take = [&](auto pred) {
    size_t n = 0;
    for (size_t c : ones) {
      if (n < 4 && pred(plan.copies[c])) {
        pick.push_back(c);
        ++n;
      }
    }
  };
  take([](const Copy& cp) { return !cp.swap_en && !cp.is_wots; });
  take([](const Copy& cp) { return cp.swap_en; });
  take([](const Copy& cp) { return cp.is_wots && cp.j < cp.digit; });
  take([](const Copy& cp) { return cp.is_wots && cp.j >= cp.digit; });
  take([](const Copy& cp) { return cp.is_acc; });
  ASSERT_EQ(pick.size(), 20u);
  const size_t nc = pick.size();
  const auto c1 = Zk::make_circuit1(nc);
  Dense<Field> w(nc, c1->ninputs);
  for (size_t c = 0; c < nc; ++c) {
    Zk::fill_public1(plan.copies[pick[c]], w, c, F);
    Zk::fill_private1(plan.copies[pick[c]], w, c, F);
  }
  EXPECT_TRUE(Holds(*c1, w, F));
  using L1 = Layout1<P::n>;
  auto flip = [&](size_t c, size_t off) {
    Dense<Field> bad(nc, c1->ninputs);
    bad.v_ = w.v_;
    auto& x = bad.v_[nc * (L1::npub + off) + c];
    x = x == F.zero() ? F.one() : F.zero();
    return Holds(*c1, bad, F);
  };
  for (size_t c = 0; c < nc; ++c) {
    EXPECT_FALSE(flip(c, L1::r + 8 * (c % P::n) + c % 8)) << "R, copy " << c;
    // A private bit of the message window.
    const Copy& cp = plan.copies[pick[c]];
    size_t i = L1::window;
    while (i < L1::W && cp.mask[i] == 0) ++i;
    ASSERT_LT(i, L1::W);
    size_t b = 0;
    while (((cp.mask[i] >> b) & 1) == 0) ++b;
    EXPECT_FALSE(flip(c, L1::block + 8 * i + b)) << "block, copy " << c;
  }

  const auto c0 = Zk::make_circuit(others.size());
  Dense<Field> g(others.size(), c0->ninputs);
  for (size_t c = 0; c < others.size(); ++c) {
    Zk::fill_public(plan.copies[others[c]], g, c, F);
    Zk::fill_private(plan.copies[others[c]], g, c, F);
  }
  EXPECT_TRUE(Holds(*c0, g, F));
}
#endif

int64_t NsSince(std::chrono::steady_clock::time_point t0) {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::steady_clock::now() - t0)
      .count();
}

template <class P>
void BM_Combined(benchmark::State& state, Example (*example)()) {
  set_log_level(ERROR);
  const Example ex = example();
  const auto zk = SlhDsaZk<P>::Make(ex.pk, ex.ctx, ex.msg.size());
  check(zk != nullptr, "SLH-DSA statement");
  for (auto _ : state) {
    const auto t0 = std::chrono::steady_clock::now();
    check(zk->Prove(ex.msg, ex.sig), "SLH-DSA proof failed");
    const int64_t prove_ns = NsSince(t0);
    const std::vector<uint8_t> bytes = zk->SerializeProof();
    const auto t1 = std::chrono::steady_clock::now();
    check(zk->VerifyBytes(bytes), "SLH-DSA proof did not verify");
    const int64_t verify_ns = NsSince(t1);
    state.counters["prove_ns"] = static_cast<double>(prove_ns);
    state.counters["verify_ns"] = static_cast<double>(verify_ns);
    state.counters["proof_bytes"] = static_cast<double>(bytes.size());
    state.counters["copies"] = static_cast<double>(zk->copies());
  }
}
#if PROOFS_SHAKE256_DIGEST_BYTES == 64
BENCHMARK_CAPTURE(BM_Combined<SlhDsaShake256s>, SLHDSA_SHAKE_256s, Example256s);
BENCHMARK_CAPTURE(BM_Combined<SlhDsaShake256f>, SLHDSA_SHAKE_256f, Example256f);
#else
BENCHMARK_CAPTURE(BM_Combined<SlhDsaShake192s>, SLHDSA_SHAKE_192s, Example192s);
BENCHMARK_CAPTURE(BM_Combined<SlhDsaShake192f>, SLHDSA_SHAKE_192f, Example192f);
#endif

}  // namespace
}  // namespace slh_dsa
}  // namespace proofs
