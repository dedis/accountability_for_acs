// ZK proof of SLH-DSA verification over copies of the hash-step circuit
// (not upstream).
//
// !!!!! DO NOT USE IN PRODUCTION !!!!!  Experimental research code.
//
// Statement: a valid SLH-DSA signature on a private message of public
// length, under a public key and a public context. The proof field, Ligero
// queries and default hash/PRF suite follow the NIST category of the
// parameter set (ZkCategory3, ZkCategory5 below); callers may also supply a
// custom Crypto policy (e.g. Sha256Crypto or Shake256Crypto<48/64>).

#ifndef PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_SLH_DSA_SLH_DSA_ZK_H_
#define PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_SLH_DSA_SLH_DSA_ZK_H_

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include "algebra/reed_solomon_componentwise.h"
#include "arrays/dense.h"
#include "arrays/packed_layer.h"
#include "circuits/compiler/compiler.h"
#include "circuits/logic/compiler_backend.h"
#include "circuits/logic/logic.h"
#include "circuits/tests/pq/circuit_cache.h"
#include "circuits/tests/pq/slh_dsa/slh_dsa.h"
#include "circuits/tests/pq/slh_dsa/slh_dsa_circuit.h"
#include "gf2k/gf2_128.h"
#include "gf2k/gf2_128_ext.h"
#include "gf2k/lch14_reed_solomon.h"
#include "ligero/ligero_param.h"
#include "random/secure_random_engine.h"
#include "random/transcript.h"
#include "sumcheck/circuit.h"
#include "util/crypto.h"
#include "util/panic.h"
#include "util/readbuffer.h"
#include "zk/zk_common.h"
#include "zk/zk_multi.h"
#include "zk/zk_proof.h"

namespace proofs {
namespace slh_dsa {

// Proof field, Ligero queries (rate 4) and SHAKE256 digest size of a NIST
// category. slh_dsa_zk_test checks the soundness bits (zk/zk_soundness.h).
//   ZkCategory3: GF(2^256), 281 queries, 48-byte SHAKE256: at least 192 bits.
//   ZkCategory5: GF(2^384), 374 queries, 64-byte SHAKE256: at least 256 bits.
struct ZkCategory3 {
  using Field = GF2_128Ext<2>;
  using Crypto = Shake256Crypto<48>;
  static constexpr size_t kQueries = 281;
  static constexpr size_t kDigestBytes = 48;
};
struct ZkCategory5 {
  using Field = GF2_128Ext<3>;
  using Crypto = Shake256Crypto<64>;
  static constexpr size_t kQueries = 374;
  static constexpr size_t kDigestBytes = 64;
};
template <class P>
using DefaultZk = std::conditional_t<P::n == 24, ZkCategory3, ZkCategory5>;

// The Reed-Solomon code of a proof field: LCH14 over GF(2^128), coordinate
// by coordinate.
template <class Field>
struct ZkRs {
  using Base = LCH14ReedSolomonFactory<GF2_128<>>;
  using Factory = ComponentwiseReedSolomonFactory<Field, Base>;
  explicit ZkRs(const Field& f) : base(f.base_field()), factory(base) {}
  const Base base;
  const Factory factory;
};

template <class P, class Z = DefaultZk<P>, class Crypto = typename Z::Crypto>
class SlhDsaZk {
 public:
  using Field = typename Z::Field;
  using CryptoSuite = Crypto;

 private:
  using LogicCircuit = Logic<Field, CompilerBackend<Field>>;
  using RSFactory = typename ZkRs<Field>::Factory;
  using Common = ZkCommon<Field>;
  using L = Layout<P::n>;
  using L1 = Layout1<P::n>;
  using TranscriptType = TranscriptT<Crypto>;
  using ProofType = ZkMultiProof<Field, Crypto>;
  using ProverType = ZkMultiProver<Field, RSFactory, Crypto>;
  using VerifierType = ZkMultiVerifier<Field, RSFactory, Crypto>;

  static constexpr size_t kStepChunk = 4096;
  static constexpr uint8_t kDomainTag[] = {'s', 'l', 'h', '-', 'd', 's', 'a'};

 public:
  static constexpr size_t kLigeroRate = 4;
  static constexpr size_t kLigeroQueries = Z::kQueries;

  // Longest message; each 136 bytes add one copy. Not a FIPS 205 limit: it
  // bounds the memory and time of the statement.
  static constexpr size_t kMaxMessageBytes = size_t(1) << 16;

  // The verifier's view: public key, context and message length. Builds the
  // copies and links from a zero signature, compiles/loads the step circuits
  // (general + one-block, chunked to kStepChunk copies per part), and keeps
  // only the packed public inputs and extra constraints. Returns nullptr if
  // PK or CTX has a wrong length or MSG_LEN > kMaxMessageBytes.
  static std::unique_ptr<SlhDsaZk> Make(std::vector<uint8_t> pk,
                                        std::vector<uint8_t> ctx,
                                        size_t msg_len) {
    if (!Plan<P>::valid_statement(pk, ctx) || msg_len > kMaxMessageBytes) {
      return nullptr;
    }
    return std::unique_ptr<SlhDsaZk>(
        new SlhDsaZk(std::move(pk), std::move(ctx), msg_len));
  }

 private:
  struct Partition {
    std::vector<uint32_t> kind[2];
    std::vector<uint32_t> local;
  };

  static Partition partition(const Plan<P>& plan) {
    Partition pt;
    pt.local.resize(plan.copies.size());
    for (size_t c = 0; c < plan.copies.size(); ++c) {
      const bool one = plan.copies[c].one;
      pt.local[c] = static_cast<uint32_t>(pt.kind[one].size());
      pt.kind[one].push_back(static_cast<uint32_t>(c));
    }
    return pt;
  }

  SlhDsaZk(std::vector<uint8_t> pk, std::vector<uint8_t> ctx, size_t msg_len)
      : pk_(std::move(pk)), ctx_(std::move(ctx)), msg_len_(msg_len), rs_(f_) {
    const Plan<P> plan(pk_, ctx_, std::vector<uint8_t>(msg_len_, 0),
                       std::vector<uint8_t>(P::sig_bytes, 0),
                       /*one_block=*/true);
    const Partition pt = partition(plan);
    nstep_[0] = pt.kind[0].size();
    nstep_[1] = pt.kind[1].size();
    for (size_t one = 0; one < 2; ++one) {
      if (nstep_[one] >= kStepChunk) {
        step_full_[one] = stored_circuit(kStepChunk, one != 0);
      }
      if (nstep_[one] % kStepChunk != 0) {
        step_last_[one] = stored_circuit(nstep_[one] % kStepChunk, one != 0);
      }
    }
    std::vector<const Circuit<Field>*> parts;
    parts.reserve(step_parts());
    for (size_t k = 0; k < step_parts(); ++k) parts.push_back(&step(k));
    // Binary-field layers are bit-packed: stride = 1 avoids re-evaluating
    // layers without significant memory cost.
    lay_ = std::make_unique<ZkMultiLayout<Field>>(
        parts, std::vector<size_t>(parts.size(), 1));
    extra_ = constraints(plan, pt, *lay_);
    extra_hash_ = Common::template extra_hash<Crypto>(extra_, f_);
    pub_layers_ = fill_layers(plan, pt, /*public_only=*/true);
  }

 public:
  size_t copies() const { return nstep_[0] + nstep_[1]; }
  const ZkMultiLayout<Field>& layout() const { return *lay_; }

  // Returns false if MSG or SIG has a wrong length or the signature does not
  // verify natively. Clears any previous proof first so Verify() never sees
  // stale state after a failed Prove().
  bool Prove(const std::vector<uint8_t>& msg, const std::vector<uint8_t>& sig) {
    zkpr_.reset();
    if (msg.size() != msg_len_) return false;
    std::vector<std::unique_ptr<PackedLayer<Field>>> layers;
    {
      const Plan<P> plan(pk_, ctx_, msg, sig, /*one_block=*/true);
      if (!plan.native_ok) return false;
      const Partition pt = partition(plan);
      check(pt.kind[0].size() == nstep_[0] && pt.kind[1].size() == nstep_[1],
            "plan copy split depends on the witness");
      const auto plan_extra = constraints(plan, pt, *lay_);
      const auto plan_hash = Common::template extra_hash<Crypto>(plan_extra, f_);
      check(std::memcmp(plan_hash.bytes, extra_hash_.bytes,
                        sizeof(plan_hash.bytes)) == 0,
            "plan links depend on the witness");
      layers = fill_layers(plan, pt, /*public_only=*/false);
      check(public_matches(layers), "plan public inputs depend on the witness");
    }
    const auto w = pointers(layers);
    auto proof = std::make_unique<ProofType>(*lay_, kLigeroRate, kLigeroQueries);
    ProverType prover(*lay_, f_, rs_.factory);
    TranscriptType tp(kDomainTag, sizeof(kDomainTag));
    prover.commit(*proof, w, tp, rng_);
    if (!prover.prove(*proof, w, tp, extra_)) return false;
    zkpr_ = std::move(proof);
    return true;
  }

  // Serializes the last generated proof (empty if none exists).
  std::vector<uint8_t> SerializeProof() const {
    std::vector<uint8_t> bytes;
    if (zkpr_ != nullptr) zkpr_->write(bytes, f_);
    return bytes;
  }

  // Verifies serialized proof BYTES. With TAMPER, the first PUB bit of copy 0
  // of part 0 is flipped, and verification must fail.
  bool VerifyBytes(const std::vector<uint8_t>& bytes,
                   bool tamper = false) const {
    if (bytes.empty()) return false;
    ProofType proof(*lay_, kLigeroRate, kLigeroQueries);
    ReadBuffer rb(bytes);
    if (!proof.read(rb, f_)) return false;

    std::unique_ptr<PackedLayer<Field>> tampered_part0;
    auto pub = pointers(pub_layers_);
    if (tamper) {
      tampered_part0 = make_tampered_part0();
      pub[0] = tampered_part0.get();
    }
    VerifierType verifier(*lay_, rs_.factory, kLigeroRate, kLigeroQueries, f_);
    TranscriptType tv(kDomainTag, sizeof(kDomainTag));
    verifier.recv_commitment(proof, tv);
    return verifier.verify(proof, pub, tv, extra_);
  }

  // Serializes, parses, and verifies the last proof. Returns false if no
  // proof has been produced.
  bool Verify(bool tamper = false) const {
    if (zkpr_ == nullptr) return false;
    return VerifyBytes(SerializeProof(), tamper);
  }

  size_t ProofBytes() const { return SerializeProof().size(); }

  // Sets input I of copy C, in the layout of the prover's inputs (Dense or
  // PackedLayer).
  static void set(Dense<Field>& w, size_t i, size_t c, bool bit,
                  const Field& f) {
    w.v_[w.n0_ * i + c] = bit ? f.one() : f.zero();
  }
  static void set(PackedLayer<Field>& w, size_t i, size_t c, bool bit,
                  const Field&) {
    w.set_bit(i, c, bit);
  }
  template <class In>
  static void set_bits(In& w, size_t& i, size_t c, uint64_t x, size_t nbits,
                       const Field& f) {
    for (size_t b = 0; b < nbits; ++b) set(w, i++, c, (x >> b) & 1, f);
  }

  // Unified public/private input fillers for Layout<P::n, kOneBlock>.
  template <bool kOneBlock, class In>
  static void fill_public_t(const Copy& cp, In& w, size_t c, const Field& f) {
    using Lay = Layout<P::n, kOneBlock>;
    if constexpr (kOneBlock) {
      check(cp.one && !cp.cont, "a one-block copy");
    } else {
      check(!cp.one, "a copy of the general layout");
    }
    size_t i = 0;
    set(w, i++, c, true, f);  // the constant one
    for (size_t k = 0; k < kRate; ++k) set_bits(w, i, c, cp.pub[k], 8, f);
    for (size_t k = 0; k < Lay::kBlockBytes; ++k) {
      set_bits(w, i, c, cp.mask[k], 8, f);
    }
    if constexpr (!kOneBlock) set(w, i++, c, cp.cont, f);
    set(w, i++, c, cp.swap_en, f);
    set(w, i++, c, cp.is_wots, f);
    set_bits(w, i, c, cp.j, 4, f);
    set(w, i++, c, cp.is_acc, f);
    check(i == Lay::npub, "public input count");
  }

  template <bool kOneBlock, class In>
  static void fill_private_t(const Copy& cp, In& w, size_t c, const Field& f) {
    using Lay = Layout<P::n, kOneBlock>;
    size_t i = Lay::npub;
    if constexpr (!kOneBlock) {
      for (size_t j = 0; j < kCapLanes; ++j) set_bits(w, i, c, cp.cap[j], 64, f);
    }
    for (size_t k = 0; k < Lay::kBlockBytes; ++k) {
      set_bits(w, i, c, cp.block[k], 8, f);
    }
    set(w, i++, c, cp.swap, f);
    set_bits(w, i, c, cp.digit, 4, f);
    set_bits(w, i, c, cp.acc_in, kAccBits, f);
    set_bits(w, i, c, cp.acc_out, kAccBits, f);
    for (size_t k = 0; k < P::n; ++k) set_bits(w, i, c, cp.r[k], 8, f);
    if constexpr (!kOneBlock) {
      // The one Keccak-f slice (round 23; Plan checks the slicing).
      for (size_t x = 0; x < 5; ++x) {
        for (size_t y = 0; y < 5; ++y) set_bits(w, i, c, cp.sout[x][y], 64, f);
      }
    }
    check(i == Lay::npub + Lay::npriv, "private input count");
  }

  template <class In>
  static void fill_public(const Copy& cp, In& w, size_t c, const Field& f) {
    fill_public_t<false>(cp, w, c, f);
  }
  template <class In>
  static void fill_private(const Copy& cp, In& w, size_t c, const Field& f) {
    fill_private_t<false>(cp, w, c, f);
  }
  template <class In>
  static void fill_public1(const Copy& cp, In& w, size_t c, const Field& f) {
    fill_public_t<true>(cp, w, c, f);
  }
  template <class In>
  static void fill_private1(const Copy& cp, In& w, size_t c, const Field& f) {
    fill_private_t<true>(cp, w, c, f);
  }

  // make_circuit() or, with ONE, make_circuit1(), stored once with
  // PQ_CIRCUIT_CACHE (circuits/tests/pq/circuit_cache.h; not upstream).
  // Step circuits depend only on P::n, ONE, and NC, so 192s/192f and
  // 256s/256f share cached chunk circuits on disk.
  static std::unique_ptr<Circuit<Field>> stored_circuit(size_t nc, bool one) {
    const Field f;
    const std::string key = std::string(one ? "slh_step1" : "slh_step") + "_n" +
                            std::to_string(P::n) + "_nc" + std::to_string(nc);
    return cached_circuit(f, key, [nc, one] {
      return one ? make_circuit_t<true>(nc) : make_circuit_t<false>(nc);
    });
  }

  template <bool kOneBlock>
  static std::unique_ptr<Circuit<Field>> make_circuit_t(size_t nc) {
    using StepT = StepCircuit<LogicCircuit, P::n, kOneBlock>;
    using Lay = Layout<P::n, kOneBlock>;
    const Field f;
    QuadCircuit<Field> Q(f);
    const CompilerBackend<Field> cbk(&Q);
    const LogicCircuit lc(&cbk, f);
    const StepT step(lc);
    typename StepT::Public u;
    u.input(lc);
    Q.private_input();
    typename StepT::Private w;
    w.input(lc);
    // Every input is a bit: the witness is in the subfield GF(2^16), so its
    // Ligero rows take subfield randomness and their opened elements are
    // sent in 2 bytes.
    Q.begin_full_field();
    step.assert_step(u, w);
    auto c = Q.mkcircuit(nc);
    check(c->npub_in == Lay::npub && c->ninputs == Lay::npub + Lay::npriv,
          "step input layout");
    return c;
  }

  static std::unique_ptr<Circuit<Field>> make_circuit1(size_t nc) {
    return make_circuit_t<true>(nc);
  }

  static std::unique_ptr<Circuit<Field>> make_circuit(size_t nc) {
    return make_circuit_t<false>(nc);
  }

 private:
  size_t parts_of(bool one) const {
    return (nstep_[one] + kStepChunk - 1) / kStepChunk;
  }
  size_t step_parts() const { return parts_of(false) + parts_of(true); }
  size_t first_part(bool one) const { return one ? parts_of(false) : 0; }

  const Circuit<Field>& step(size_t k) const {
    const bool one = k >= parts_of(false);
    const size_t j = one ? k - parts_of(false) : k;
    return (j + 1) * kStepChunk <= nstep_[one] ? *step_full_[one]
                                               : *step_last_[one];
  }

  // Fills one PackedLayer part wire-major (sequential 64-bit word writes per
  // wire) to avoid copy-major cache-line thrashing.
  template <bool kOneBlock>
  void fill_part(const std::vector<Copy>& copies, const uint32_t* ids,
                 size_t nc, PackedLayer<Field>& w, bool public_only) const {
    using Lay = Layout<P::n, kOneBlock>;
    const size_t words = w.words();
    std::vector<uint64_t> buf(words);
    auto write_wire = [&](size_t wire, auto bit_fn) {
      std::fill(buf.begin(), buf.end(), 0);
      for (size_t c = 0; c < nc; ++c) {
        buf[c / 64] |= uint64_t(bool(bit_fn(copies[ids[c]]))) << (c % 64);
      }
      w.set_bits(wire, buf.data());
    };
    size_t i = 0;
    write_wire(i++, [](const Copy&) { return true; });
    for (size_t k = 0; k < kRate; ++k) {
      for (size_t b = 0; b < 8; ++b) {
        write_wire(i++, [k, b](const Copy& cp) { return (cp.pub[k] >> b) & 1; });
      }
    }
    for (size_t k = 0; k < Lay::kBlockBytes; ++k) {
      for (size_t b = 0; b < 8; ++b) {
        write_wire(i++, [k, b](const Copy& cp) { return (cp.mask[k] >> b) & 1; });
      }
    }
    if constexpr (!kOneBlock) {
      write_wire(i++, [](const Copy& cp) { return cp.cont; });
    }
    write_wire(i++, [](const Copy& cp) { return cp.swap_en; });
    write_wire(i++, [](const Copy& cp) { return cp.is_wots; });
    for (size_t b = 0; b < 4; ++b) {
      write_wire(i++, [b](const Copy& cp) { return (cp.j >> b) & 1; });
    }
    write_wire(i++, [](const Copy& cp) { return cp.is_acc; });
    check(i == Lay::npub, "public input count");
    if (public_only) return;

    if constexpr (!kOneBlock) {
      for (size_t j = 0; j < kCapLanes; ++j) {
        for (size_t b = 0; b < 64; ++b) {
          write_wire(i++, [j, b](const Copy& cp) { return (cp.cap[j] >> b) & 1; });
        }
      }
    }
    for (size_t k = 0; k < Lay::kBlockBytes; ++k) {
      for (size_t b = 0; b < 8; ++b) {
        write_wire(i++, [k, b](const Copy& cp) { return (cp.block[k] >> b) & 1; });
      }
    }
    write_wire(i++, [](const Copy& cp) { return cp.swap; });
    for (size_t b = 0; b < 4; ++b) {
      write_wire(i++, [b](const Copy& cp) { return (cp.digit >> b) & 1; });
    }
    for (size_t b = 0; b < kAccBits; ++b) {
      write_wire(i++, [b](const Copy& cp) { return (cp.acc_in >> b) & 1; });
    }
    for (size_t b = 0; b < kAccBits; ++b) {
      write_wire(i++, [b](const Copy& cp) { return (cp.acc_out >> b) & 1; });
    }
    for (size_t k = 0; k < P::n; ++k) {
      for (size_t b = 0; b < 8; ++b) {
        write_wire(i++, [k, b](const Copy& cp) { return (cp.r[k] >> b) & 1; });
      }
    }
    if constexpr (!kOneBlock) {
      for (size_t x = 0; x < 5; ++x) {
        for (size_t y = 0; y < 5; ++y) {
          for (size_t b = 0; b < 64; ++b) {
            write_wire(i++, [x, y, b](const Copy& cp) {
              return (cp.sout[x][y] >> b) & 1;
            });
          }
        }
      }
    }
    check(i == Lay::npub + Lay::npriv, "private input count");
  }

  std::vector<std::unique_ptr<PackedLayer<Field>>> fill_layers(
      const Plan<P>& plan, const Partition& pt, bool public_only) const {
    std::vector<std::unique_ptr<PackedLayer<Field>>> layers;
    layers.reserve(step_parts());
    for (size_t k = 0; k < step_parts(); ++k) {
      const Circuit<Field>& c = step(k);
      const bool one = k >= parts_of(false);
      const size_t first = (one ? k - parts_of(false) : k) * kStepChunk;
      auto layer = std::make_unique<PackedLayer<Field>>(
          c.nc, public_only ? c.npub_in : c.ninputs, f_);
      if (one) {
        fill_part<true>(plan.copies, &pt.kind[1][first], c.nc, *layer,
                        public_only);
      } else {
        fill_part<false>(plan.copies, &pt.kind[0][first], c.nc, *layer,
                         public_only);
      }
      layers.push_back(std::move(layer));
    }
    return layers;
  }

  bool public_matches(
      const std::vector<std::unique_ptr<PackedLayer<Field>>>& w_layers) const {
    if (w_layers.size() != pub_layers_.size()) return false;
    for (size_t p = 0; p < pub_layers_.size(); ++p) {
      const auto& a = *pub_layers_[p];
      const auto& b = *w_layers[p];
      if (a.n0() != b.n0() || a.words() != b.words()) return false;
      for (size_t i = 0; i < a.n1(); ++i) {
        const uint64_t* ba = a.bits(i);
        const uint64_t* bb = b.bits(i);
        if (ba == nullptr || bb == nullptr ||
            std::memcmp(ba, bb, a.words() * sizeof(uint64_t)) != 0) {
          return false;
        }
      }
    }
    return true;
  }

  // Copies part 0's public layer and flips bit 0 of PUB[0] of copy 0.
  std::unique_ptr<PackedLayer<Field>> make_tampered_part0() const {
    const auto& src = *pub_layers_[0];
    auto dst = std::make_unique<PackedLayer<Field>>(src.n0(), src.n1(), f_);
    std::vector<uint64_t> buf(src.words());
    for (size_t i = 0; i < src.n1(); ++i) {
      const uint64_t* b = src.bits(i);
      check(b != nullptr, "public layer must be bit-packed");
      std::copy(b, b + src.words(), buf.begin());
      if (i == 1) buf[0] ^= 1;  // wire 1 is pub[0] bit 0
      dst->set_bits(i, buf.data());
    }
    return dst;
  }

  static std::vector<const PackedLayer<Field>*> pointers(
      const std::vector<std::unique_ptr<PackedLayer<Field>>>& v) {
    std::vector<const PackedLayer<Field>*> r;
    r.reserve(v.size());
    for (const auto& x : v) r.push_back(x.get());
    return r;
  }

  // The links of PLAN as linear constraints on the committed witness across
  // the multi-part layout.
  typename Common::ExtraConstraints constraints(
      const Plan<P>& plan, const Partition& pt,
      const ZkMultiLayout<Field>& lay) const {
    typename Common::ExtraConstraints e;
    auto index = [&](const Wire& w) -> uint32_t {
      const bool one = plan.copies[w.copy].one;
      const size_t k = pt.local[w.copy];
      const size_t part = first_part(one) + k / kStepChunk;
      const size_t copy = k % kStepChunk;
      const size_t npub = one ? L1::npub : L::npub;
      const size_t idx = lay.index(part, npub + w.off, copy);
      check(idx <= UINT32_MAX, "witness index overflow");
      return static_cast<uint32_t>(idx);
    };
    const size_t nrows = plan.eq.size() + plan.fixed.size() + plan.sum.size() +
                         plan.sum_fixed.size();
    check(nrows <= UINT32_MAX, "constraint row overflow");
    e.a.reserve(2 * plan.eq.size() + plan.fixed.size() + 3 * plan.sum.size() +
                2 * plan.sum_fixed.size());
    e.b.reserve(nrows);
    uint32_t row = 0;
    for (const auto& [x, y] : plan.eq) {
      e.a.push_back(LigeroUnitTerm{row, index(x), false});
      e.a.push_back(LigeroUnitTerm{row, index(y), true});
      e.b.push_back(f_.zero());
      ++row;
    }
    for (const auto& [x, value] : plan.fixed) {
      e.a.push_back(LigeroUnitTerm{row, index(x), false});
      e.b.push_back(value ? f_.one() : f_.zero());
      ++row;
    }
    for (const auto& [x, y, z] : plan.sum) {
      e.a.push_back(LigeroUnitTerm{row, index(x), false});
      e.a.push_back(LigeroUnitTerm{row, index(y), true});
      e.a.push_back(LigeroUnitTerm{row, index(z), true});
      e.b.push_back(f_.zero());
      ++row;
    }
    for (const auto& [xy, value] : plan.sum_fixed) {
      e.a.push_back(LigeroUnitTerm{row, index(xy.first), false});
      e.a.push_back(LigeroUnitTerm{row, index(xy.second), true});
      e.b.push_back(value ? f_.one() : f_.zero());
      ++row;
    }
    return e;
  }

  const Field f_;
  const std::vector<uint8_t> pk_, ctx_;
  const size_t msg_len_;
  const ZkRs<Field> rs_;
  size_t nstep_[2] = {0, 0};  // general and one-block copy counts
  std::unique_ptr<Circuit<Field>> step_full_[2], step_last_[2];
  std::unique_ptr<ZkMultiLayout<Field>> lay_;
  typename Common::ExtraConstraints extra_;
  LigeroHashT<Crypto> extra_hash_{};
  std::vector<std::unique_ptr<PackedLayer<Field>>> pub_layers_;
  SecureRandomEngine rng_;
  std::unique_ptr<ProofType> zkpr_;
};

}  // namespace slh_dsa
}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_SLH_DSA_SLH_DSA_ZK_H_
