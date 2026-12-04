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
#include <map>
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

// Proof field, Ligero queries (rate 4, BCIKS20 Johnson bound) and SHAKE256
// digest size of a NIST category. slh_dsa_zk_test checks zk/zk_soundness.h.
//   ZkCategory3: GF(2^256), 204 queries, 48-byte SHAKE256: at least 192 bits.
//   ZkCategory5: GF(2^384), 259 queries, 64-byte SHAKE256: at least 256 bits.
struct ZkCategory3 {
  using Field = GF2_128Ext<2>;
  using Crypto = Shake256Crypto<48>;
  static constexpr size_t kQueries = 204;
  static constexpr size_t kDigestBytes = 48;
};
struct ZkCategory5 {
  using Field = GF2_128Ext<3>;
  using Crypto = Shake256Crypto<64>;
  static constexpr size_t kQueries = 259;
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
  using Elt = typename Field::Elt;
  using CryptoSuite = Crypto;

 private:
  using LogicCircuit = Logic<Field, CompilerBackend<Field>>;
  using RSFactory = typename ZkRs<Field>::Factory;
  using Common = ZkCommon<Field>;
  using L = Layout<P::n>;
  using L1 = Layout1<P::n>;
  using LW = LayoutWots<P::n>;
  using LM = LayoutMerkle<P::n>;
  using TranscriptType = TranscriptT<Crypto>;
  using ProofType = ZkMultiProof<Field, Crypto>;
  using ProverType = ZkMultiProver<Field, RSFactory, Crypto>;
  using VerifierType = ZkMultiVerifier<Field, RSFactory, Crypto>;

  enum Kind : size_t { kGeneral = 0, kWots = 1, kMerkle = 2, kNumKinds = 3 };
  static constexpr size_t kStepChunk = 8192;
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
    std::vector<uint32_t> kind[kNumKinds];
    std::vector<uint8_t> copy_kind;
    std::vector<uint32_t> local;
  };

  static bool is_wots_copy(const Copy& cp, bool sout_used) {
    if (sout_used || cp.cont || !cp.is_wots || cp.swap_en) return false;
    if (cp.j >= 15) return false;
    // PK.seed (0..n-1) must be public.
    for (size_t i = 0; i < P::n; ++i) {
      if (cp.mask[i] != 0) return false;
    }
    // ADRS fixed bytes: 0..7 (except 3=layer), 16..21, 24..31 (except 27=chain, 31=j).
    for (size_t i = 0; i < 8; ++i) {
      if (cp.mask[P::n + i] != 0) return false;
      if (i != 3 && cp.pub[P::n + i] != 0) return false;
    }
    for (size_t i = 16; i < 22; ++i) {
      if (cp.mask[P::n + i] != 0 || cp.pub[P::n + i] != 0) return false;
    }
    for (size_t i = 24; i < 32; ++i) {
      if (cp.mask[P::n + i] != 0) return false;
      if (i != 27 && i != 31 && cp.pub[P::n + i] != 0) return false;
    }
    if (cp.pub[P::n + 31] != cp.j) return false;
    // Message M (window..window+n-1) is private; padding starts at 2*n+32.
    for (size_t i = 0; i < P::n; ++i) {
      if (cp.mask[L::window + i] != 0xff || cp.pub[L::window + i] != 0) {
        return false;
      }
    }
    const size_t pad_pos = 2 * P::n + kAdrsBytes;
    for (size_t i = pad_pos; i < kRate; ++i) {
      if (cp.mask[i] != 0) return false;
      const uint8_t expect = (i == pad_pos ? 0x1F : 0) | (i == kRate - 1 ? 0x80 : 0);
      if (cp.pub[i] != expect) return false;
    }
    return true;
  }

  static bool is_merkle_copy(const Copy& cp, bool sout_used) {
    if (sout_used || cp.cont || cp.is_wots || !cp.swap_en || cp.is_acc) {
      return false;
    }
    for (size_t i = 0; i < P::n; ++i) {
      if (cp.mask[i] != 0) return false;
    }
    for (size_t i = 0; i < 8; ++i) {
      if (cp.mask[P::n + i] != 0) return false;
      if (i != 3 && cp.pub[P::n + i] != 0) return false;
    }
    for (size_t i = 16; i < 22; ++i) {
      if (cp.mask[P::n + i] != 0) return false;
      if (i != 19 && cp.pub[P::n + i] != 0) return false;
    }
    if (cp.pub[P::n + 19] != kTree && cp.pub[P::n + 19] != kForsTree) {
      return false;
    }
    for (size_t i = 24; i < 28; ++i) {
      if (cp.mask[P::n + i] != 0) return false;
      if (i != 27 && cp.pub[P::n + i] != 0) return false;
    }
    for (size_t i = 0; i < 2 * P::n; ++i) {
      if (cp.mask[L::window + i] != 0xff || cp.pub[L::window + i] != 0) {
        return false;
      }
    }
    const size_t pad_pos = 3 * P::n + kAdrsBytes;
    for (size_t i = pad_pos; i < kRate; ++i) {
      if (cp.mask[i] != 0) return false;
      const uint8_t expect = (i == pad_pos ? 0x1F : 0) | (i == kRate - 1 ? 0x80 : 0);
      if (cp.pub[i] != expect) return false;
    }
    return true;
  }

  static Partition partition(const Plan<P>& plan) {
    const size_t nc = plan.copies.size();
    std::vector<uint8_t> sout_used(nc, 0);
    auto mark = [&](const Wire& w) {
      if (w.off >= L::sout) sout_used[w.copy] = 1;
    };
    for (const auto& [a, b] : plan.eq) { mark(a); mark(b); }
    for (const auto& [a, _] : plan.fixed) mark(a);
    for (const auto& t : plan.sum) { mark(t[0]); mark(t[1]); mark(t[2]); }
    for (const auto& [ab, _] : plan.sum_fixed) { mark(ab.first); mark(ab.second); }

    Partition pt;
    pt.copy_kind.resize(nc);
    pt.local.resize(nc);
    for (size_t c = 0; c < nc; ++c) {
      const Copy& cp = plan.copies[c];
      Kind k = kGeneral;
      if (is_wots_copy(cp, sout_used[c] != 0)) {
        k = kWots;
      } else if (is_merkle_copy(cp, sout_used[c] != 0)) {
        k = kMerkle;
      }
      pt.copy_kind[c] = static_cast<uint8_t>(k);
      pt.local[c] = static_cast<uint32_t>(pt.kind[k].size());
      pt.kind[k].push_back(static_cast<uint32_t>(c));
    }
    return pt;
  }

  SlhDsaZk(std::vector<uint8_t> pk, std::vector<uint8_t> ctx, size_t msg_len)
      : pk_(std::move(pk)), ctx_(std::move(ctx)), msg_len_(msg_len), rs_(f_) {
    const Plan<P> plan(pk_, ctx_, std::vector<uint8_t>(msg_len_, 0),
                       std::vector<uint8_t>(P::sig_bytes, 0),
                       /*one_block=*/false);
    const Partition pt = partition(plan);
    for (size_t k = 0; k < kNumKinds; ++k) {
      nstep_[k] = pt.kind[k].size();
      if (nstep_[k] >= kStepChunk) {
        step_full_[k] = stored_kind_circuit(static_cast<Kind>(k), kStepChunk);
      }
      if (nstep_[k] % kStepChunk != 0) {
        step_last_[k] =
            stored_kind_circuit(static_cast<Kind>(k), nstep_[k] % kStepChunk);
      }
    }
    std::vector<const Circuit<Field>*> parts;
    std::vector<size_t> strides;
    parts.reserve(step_parts());
    strides.reserve(step_parts());
    for (size_t p = 0; p < step_parts(); ++p) {
      const Kind kind = part_kind(p);
      parts.push_back(&step(p));
      // Checkpoint large packed WOTS chunks (15 Frobenius base-field layers)
      // to keep peak RAM low; keep small General/Merkle parts at stride 1.
      strides.push_back(kind == kWots ? 6 : 1);
    }
    lay_ = std::make_unique<ZkMultiLayout<Field>>(parts, strides);
    extra_ = constraints(plan, pt, *lay_);
    extra_hash_ = Common::template extra_hash<Crypto>(extra_, f_);
    pub_layers_ = fill_layers(plan, pt, /*public_only=*/true);
  }

 public:
  size_t copies() const {
    return nstep_[kGeneral] + nstep_[kWots] + nstep_[kMerkle];
  }
  const ZkMultiLayout<Field>& layout() const { return *lay_; }

  // Returns false if MSG or SIG has a wrong length or the signature does not
  // verify natively. Clears any previous proof first so Verify() never sees
  // stale state after a failed Prove().
  bool Prove(const std::vector<uint8_t>& msg, const std::vector<uint8_t>& sig) {
    zkpr_.reset();
    if (msg.size() != msg_len_) return false;
    std::vector<std::unique_ptr<PackedLayer<Field>>> layers;
    {
      const Plan<P> plan(pk_, ctx_, msg, sig, /*one_block=*/false);
      if (!plan.native_ok) return false;
      const Partition pt = partition(plan);
      for (size_t k = 0; k < kNumKinds; ++k) {
        check(pt.kind[k].size() == nstep_[k],
              "plan copy split depends on the witness");
      }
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
  static std::unique_ptr<Circuit<Field>> stored_circuit(size_t nc, bool one) {
    const Field f;
    const std::string key = std::string(one ? "slh_step1_v2" : "slh_step_v2") +
                            "_n" + std::to_string(P::n) + "_nc" +
                            std::to_string(nc);
    return cached_circuit(f, key, [nc, one] {
      return one ? make_circuit_t<true>(nc) : make_circuit_t<false>(nc);
    });
  }

  template <class CircuitT, class LayT>
  static std::unique_ptr<Circuit<Field>> make_specialized_circuit(size_t nc) {
    const Field f;
    QuadCircuit<Field> Q(f);
    const CompilerBackend<Field> cbk(&Q);
    const LogicCircuit lc(&cbk, f);
    const CircuitT step(lc);
    typename CircuitT::Public u;
    u.input(lc);
    Q.private_input();
    typename CircuitT::Private w;
    w.input(lc);
    // All private inputs lie in GF(2^16) (verified in-circuit by Frobenius
    // unpacking or output bit packing).
    Q.begin_full_field();
    step.assert_step(u, w);
    auto c = Q.mkcircuit(nc);
    check(c->npub_in == LayT::npub && c->ninputs == LayT::npub + LayT::npriv,
          "specialized step input layout");
    return c;
  }

  static std::unique_ptr<Circuit<Field>> make_wots_circuit(size_t nc) {
    return make_specialized_circuit<WotsStepCircuit<LogicCircuit, P::n>, LW>(nc);
  }

  static std::unique_ptr<Circuit<Field>> make_merkle_circuit(size_t nc) {
    return make_specialized_circuit<MerkleStepCircuit<LogicCircuit, P::n>, LM>(
        nc);
  }

  static std::unique_ptr<Circuit<Field>> stored_kind_circuit(Kind kind,
                                                             size_t nc) {
    if (kind == kGeneral) return stored_circuit(nc, /*one=*/false);
    const Field f;
    const char* tag = (kind == kWots) ? "slh_wots_v2" : "slh_merkle_v2";
    const std::string key =
        std::string(tag) + "_n" + std::to_string(P::n) + "_nc" + std::to_string(nc);
    return cached_circuit(f, key, [kind, nc] {
      return kind == kWots ? make_wots_circuit(nc) : make_merkle_circuit(nc);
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
  size_t parts_of(Kind k) const {
    return (nstep_[k] + kStepChunk - 1) / kStepChunk;
  }
  size_t step_parts() const {
    return parts_of(kGeneral) + parts_of(kWots) + parts_of(kMerkle);
  }
  size_t first_part(Kind k) const {
    size_t p = 0;
    for (size_t i = 0; i < size_t(k); ++i) p += parts_of(static_cast<Kind>(i));
    return p;
  }
  Kind part_kind(size_t p) const {
    for (size_t k = 0; k < kNumKinds; ++k) {
      const size_t n = parts_of(static_cast<Kind>(k));
      if (p < n) return static_cast<Kind>(k);
      p -= n;
    }
    check(false, "part_kind out of range");
    return kGeneral;
  }
  const Circuit<Field>& step(size_t p) const {
    const Kind k = part_kind(p);
    const size_t j = p - first_part(k);
    return (j + 1) * kStepChunk <= nstep_[k] ? *step_full_[k] : *step_last_[k];
  }

  static uint16_t effective_word(const Copy& cp, size_t byte_off) {
    const uint8_t b0 = cp.pub[byte_off] ^ (cp.mask[byte_off] & cp.block[byte_off]);
    const uint8_t b1 =
        cp.pub[byte_off + 1] ^ (cp.mask[byte_off + 1] & cp.block[byte_off + 1]);
    return static_cast<uint16_t>(b0 | (uint16_t(b1) << 8));
  }

  void fill_part_wots(const std::vector<Copy>& copies, const uint32_t* ids,
                      size_t nc, PackedLayer<Field>& w,
                      bool public_only) const {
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
    for (size_t k = 0; k < P::n; ++k) {
      for (size_t b = 0; b < 8; ++b) {
        write_wire(i++, [k, b](const Copy& cp) { return (cp.pub[k] >> b) & 1; });
      }
    }
    for (size_t b = 0; b < 8; ++b) {
      write_wire(i++,
                 [b](const Copy& cp) { return (cp.pub[P::n + 3] >> b) & 1; });
    }
    for (size_t b = 0; b < 8; ++b) {
      write_wire(i++,
                 [b](const Copy& cp) { return (cp.pub[P::n + 27] >> b) & 1; });
    }
    for (size_t b = 0; b < 4; ++b) {
      write_wire(i++, [b](const Copy& cp) { return (cp.j >> b) & 1; });
    }
    write_wire(i++, [](const Copy& cp) { return cp.is_acc; });
    check(i == LW::npub, "wots public input count");
    if (public_only) return;

    const auto& B = f_.base_field();
    std::vector<typename Field::BaseField::Elt> sbuf(nc);
    auto write_word = [&](size_t wire, auto u16_fn) {
      for (size_t c = 0; c < nc; ++c) {
        sbuf[c] = B.of_scalar(u16_fn(copies[ids[c]]));
      }
      w.set_base(wire, sbuf.data());
    };
    for (size_t t = 0; t < 4; ++t) {
      write_word(i++, [t](const Copy& cp) {
        return effective_word(cp, P::n + 8 + 2 * t);
      });
    }
    write_word(i++, [](const Copy& cp) { return effective_word(cp, P::n + 22); });
    for (size_t t = 0; t < LW::kNWords; ++t) {
      write_word(i++, [t](const Copy& cp) {
        return static_cast<uint16_t>(cp.block[L::window + 2 * t] |
                                     (uint16_t(cp.block[L::window + 2 * t + 1])
                                      << 8));
      });
    }
    write_word(i++, [](const Copy& cp) { return uint16_t(cp.digit); });
    write_word(i++, [](const Copy& cp) { return uint16_t(cp.acc_in); });
    write_word(i++, [](const Copy& cp) { return uint16_t(cp.acc_out); });
    for (size_t t = 0; t < LW::kNWords; ++t) {
      write_word(i++, [t](const Copy& cp) {
        return static_cast<uint16_t>(cp.r[2 * t] |
                                     (uint16_t(cp.r[2 * t + 1]) << 8));
      });
    }
    check(i == LW::npub + LW::npriv, "wots private input count");
  }

  void fill_part_merkle(const std::vector<Copy>& copies, const uint32_t* ids,
                        size_t nc, PackedLayer<Field>& w,
                        bool public_only) const {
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
    for (size_t k = 0; k < P::n; ++k) {
      for (size_t b = 0; b < 8; ++b) {
        write_wire(i++, [k, b](const Copy& cp) { return (cp.pub[k] >> b) & 1; });
      }
    }
    for (size_t b = 0; b < 8; ++b) {
      write_wire(i++,
                 [b](const Copy& cp) { return (cp.pub[P::n + 3] >> b) & 1; });
    }
    write_wire(i++,
               [](const Copy& cp) { return cp.pub[P::n + 19] == kForsTree; });
    for (size_t b = 0; b < 8; ++b) {
      write_wire(i++,
                 [b](const Copy& cp) { return (cp.pub[P::n + 27] >> b) & 1; });
    }
    check(i == LM::npub, "merkle public input count");
    if (public_only) return;

    const auto& B = f_.base_field();
    std::vector<typename Field::BaseField::Elt> sbuf(nc);
    auto write_word = [&](size_t wire, auto u16_fn) {
      for (size_t c = 0; c < nc; ++c) {
        sbuf[c] = B.of_scalar(u16_fn(copies[ids[c]]));
      }
      w.set_base(wire, sbuf.data());
    };
    for (size_t t = 0; t < 4; ++t) {
      write_word(i++, [t](const Copy& cp) {
        return effective_word(cp, P::n + 8 + 2 * t);
      });
    }
    write_word(i++, [](const Copy& cp) { return effective_word(cp, P::n + 22); });
    for (size_t t = 0; t < 2; ++t) {
      write_word(i++, [t](const Copy& cp) {
        return effective_word(cp, P::n + 28 + 2 * t);
      });
    }
    for (size_t t = 0; t < LM::kNWords; ++t) {
      write_word(i++, [t](const Copy& cp) {
        return static_cast<uint16_t>(cp.block[L::window + 2 * t] |
                                     (uint16_t(cp.block[L::window + 2 * t + 1])
                                      << 8));
      });
    }
    for (size_t t = 0; t < LM::kNWords; ++t) {
      write_word(i++, [t](const Copy& cp) {
        const size_t off = L::window + P::n + 2 * t;
        return static_cast<uint16_t>(cp.block[off] |
                                     (uint16_t(cp.block[off + 1]) << 8));
      });
    }
    write_wire(i++, [](const Copy& cp) { return cp.swap; });
    for (size_t t = 0; t < LM::kNWords; ++t) {
      write_word(i++, [t](const Copy& cp) {
        return static_cast<uint16_t>(cp.r[2 * t] |
                                     (uint16_t(cp.r[2 * t + 1]) << 8));
      });
    }
    check(i == LM::npub + LM::npriv, "merkle private input count");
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
    for (size_t p = 0; p < step_parts(); ++p) {
      const Circuit<Field>& c = step(p);
      const Kind k = part_kind(p);
      const size_t first = (p - first_part(k)) * kStepChunk;
      auto layer = std::make_unique<PackedLayer<Field>>(
          c.nc, public_only ? c.npub_in : c.ninputs, f_);
      if (k == kGeneral) {
        fill_part<false>(plan.copies, &pt.kind[k][first], c.nc, *layer,
                         public_only);
      } else if (k == kWots) {
        fill_part_wots(plan.copies, &pt.kind[k][first], c.nc, *layer,
                       public_only);
      } else {
        fill_part_merkle(plan.copies, &pt.kind[k][first], c.nc, *layer,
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

  // The links of PLAN as linear constraints (unit + GF(2^16)-weighted) on the
  // committed witness across the multi-part specialized layout.
  typename Common::ExtraConstraints constraints(
      const Plan<P>& plan, const Partition& pt,
      const ZkMultiLayout<Field>& lay) const {
    struct Mapped {
      bool packed;
      uint32_t idx;
      uint8_t bit;
      uint8_t nbits;
    };
    auto map_wire = [&](const Wire& w) -> Mapped {
      const Kind k = static_cast<Kind>(pt.copy_kind[w.copy]);
      const size_t loc = pt.local[w.copy];
      const size_t part = first_part(k) + loc / kStepChunk;
      const size_t copy = loc % kStepChunk;
      auto idx_of = [&](size_t npub, size_t priv) -> uint32_t {
        const size_t id = lay.index(part, npub + priv, copy);
        check(id <= UINT32_MAX, "witness index overflow");
        return static_cast<uint32_t>(id);
      };
      if (k == kGeneral) {
        return Mapped{false, idx_of(L::npub, w.off), 0, 1};
      }
      const size_t off = w.off;
      if (k == kWots) {
        if (off >= L::block && off < L::swap) {
          const size_t byte = (off - L::block) / 8;
          const uint8_t b = static_cast<uint8_t>((off - L::block) % 8);
          if (byte >= P::n + 8 && byte < P::n + 16) {
            const size_t d = byte - (P::n + 8);
            return Mapped{true, idx_of(LW::npub, LW::tree + d / 2),
                          static_cast<uint8_t>(8 * (d % 2) + b), 16};
          }
          if (byte >= P::n + 22 && byte < P::n + 24) {
            const size_t d = byte - (P::n + 22);
            return Mapped{true, idx_of(LW::npub, LW::leaf),
                          static_cast<uint8_t>(8 * d + b), 16};
          }
          check(byte >= L::window && byte < L::window + P::n,
                "wots block wire out of range");
          const size_t d = byte - L::window;
          return Mapped{true, idx_of(LW::npub, LW::m + d / 2),
                        static_cast<uint8_t>(8 * (d % 2) + b), 16};
        }
        if (off >= L::digit && off < L::acc_in) {
          return Mapped{true, idx_of(LW::npub, LW::digit),
                        static_cast<uint8_t>(off - L::digit), 4};
        }
        if (off >= L::acc_in && off < L::acc_out) {
          return Mapped{true, idx_of(LW::npub, LW::acc_in),
                        static_cast<uint8_t>(off - L::acc_in), kAccBits};
        }
        if (off >= L::acc_out && off < L::r) {
          return Mapped{true, idx_of(LW::npub, LW::acc_out),
                        static_cast<uint8_t>(off - L::acc_out), kAccBits};
        }
        check(off >= L::r && off < L::r + 8 * P::n, "wots wire out of range");
        const size_t d = off - L::r;
        return Mapped{true, idx_of(LW::npub, LW::r + d / 16),
                      static_cast<uint8_t>(d % 16), 16};
      }
      // kMerkle
      if (off >= L::block && off < L::swap) {
        const size_t byte = (off - L::block) / 8;
        const uint8_t b = static_cast<uint8_t>((off - L::block) % 8);
        if (byte >= P::n + 8 && byte < P::n + 16) {
          const size_t d = byte - (P::n + 8);
          return Mapped{true, idx_of(LM::npub, LM::tree + d / 2),
                        static_cast<uint8_t>(8 * (d % 2) + b), 16};
        }
        if (byte >= P::n + 22 && byte < P::n + 24) {
          const size_t d = byte - (P::n + 22);
          return Mapped{true, idx_of(LM::npub, LM::leaf),
                        static_cast<uint8_t>(8 * d + b), 16};
        }
        if (byte >= P::n + 28 && byte < P::n + 32) {
          const size_t d = byte - (P::n + 28);
          return Mapped{true, idx_of(LM::npub, LM::tidx + d / 2),
                        static_cast<uint8_t>(8 * (d % 2) + b), 16};
        }
        if (byte >= L::window && byte < L::window + P::n) {
          const size_t d = byte - L::window;
          return Mapped{true, idx_of(LM::npub, LM::m0 + d / 2),
                        static_cast<uint8_t>(8 * (d % 2) + b), 16};
        }
        check(byte >= L::window + P::n && byte < L::window + 2 * P::n,
              "merkle block wire out of range");
        const size_t d = byte - (L::window + P::n);
        return Mapped{true, idx_of(LM::npub, LM::m1 + d / 2),
                      static_cast<uint8_t>(8 * (d % 2) + b), 16};
      }
      if (off == L::swap) {
        return Mapped{false, idx_of(LM::npub, LM::swap), 0, 1};
      }
      check(off >= L::r && off < L::r + 8 * P::n, "merkle wire out of range");
      const size_t d = off - L::r;
      return Mapped{true, idx_of(LM::npub, LM::r + d / 16),
                    static_cast<uint8_t>(d % 16), 16};
    };

    typename Common::ExtraConstraints e;
    uint32_t row = 0;
    auto add_unit_eq = [&](uint32_t a, uint32_t b) {
      e.a.push_back(LigeroUnitTerm{row, a, false});
      e.a.push_back(LigeroUnitTerm{row, b, true});
      e.b.push_back(f_.zero());
      ++row;
    };
    auto add_unit_const = [&](uint32_t a, const Elt& val) {
      e.a.push_back(LigeroUnitTerm{row, a, false});
      e.b.push_back(val);
      ++row;
    };

    // Unpacked RHS description for each bit of a packed word.
    static constexpr uint32_t kNone = ~uint32_t(0);
    struct BitRhs {
      uint32_t u0 = kNone;
      uint32_t u1 = kNone;
      uint8_t c = 0;
      bool set = false;
      bool operator<(const BitRhs& o) const {
        if (u0 != o.u0) return u0 < o.u0;
        if (u1 != o.u1) return u1 < o.u1;
        return c < o.c;
      }
    };
    struct WordRhs {
      uint8_t nbits = 0;
      std::array<BitRhs, 16> bits{};
    };
    std::map<uint32_t, WordRhs> word_rhs;
    auto set_bit_rhs = [&](uint32_t widx, uint8_t bit, uint8_t nbits,
                           uint32_t u0, uint32_t u1, uint8_t c) {
      auto& wr = word_rhs[widx];
      if (wr.nbits == 0) wr.nbits = nbits;
      check(wr.nbits == nbits && bit < nbits, "word_rhs bit mismatch");
      check(!wr.bits[bit].set, "duplicate bit rhs on packed word");
      if (u0 > u1) std::swap(u0, u1);
      wr.bits[bit] = BitRhs{u0, u1, c, true};
    };

    // Seed public-constant (mask == 0) bits of ADRS tree/leaf/tidx on packed
    // copies so every bit of those words has an explicit RHS.
    auto seed_adrs_const = [&](size_t c, size_t byte_off, uint32_t widx) {
      const Copy& cp = plan.copies[c];
      for (size_t k = 0; k < 2; ++k) {
        const uint8_t m = cp.mask[byte_off + k];
        const uint8_t p = cp.pub[byte_off + k];
        for (size_t b = 0; b < 8; ++b) {
          if (((m >> b) & 1) == 0) {
            set_bit_rhs(widx, static_cast<uint8_t>(8 * k + b), 16, kNone, kNone,
                        static_cast<uint8_t>((p >> b) & 1));
          }
        }
      }
    };
    for (size_t c = 0; c < plan.copies.size(); ++c) {
      const Kind k = static_cast<Kind>(pt.copy_kind[c]);
      if (k == kGeneral) continue;
      const size_t loc = pt.local[c];
      const size_t part = first_part(k) + loc / kStepChunk;
      const size_t copy = loc % kStepChunk;
      const size_t npub = (k == kWots) ? LW::npub : LM::npub;
      const size_t tree_off = (k == kWots) ? LW::tree : LM::tree;
      const size_t leaf_off = (k == kWots) ? LW::leaf : LM::leaf;
      for (size_t t = 0; t < 4; ++t) {
        seed_adrs_const(c, P::n + 8 + 2 * t,
                        static_cast<uint32_t>(lay.index(part, npub + tree_off + t, copy)));
      }
      seed_adrs_const(c, P::n + 22,
                      static_cast<uint32_t>(lay.index(part, npub + leaf_off, copy)));
      if (k == kMerkle) {
        for (size_t t = 0; t < 2; ++t) {
          seed_adrs_const(c, P::n + 28 + 2 * t,
                          static_cast<uint32_t>(lay.index(part, npub + LM::tidx + t, copy)));
        }
      }
    }

    // Group packed-to-packed same-size equalities and nibble-unpacking equalities.
    struct WordEqInfo {
      uint16_t mask = 0;
      uint8_t nbits = 0;
    };
    std::map<std::pair<uint32_t, uint32_t>, WordEqInfo> word_eq;
    struct NibbleLink {
      uint8_t src_nbits = 0;
      // nib_mask[nib][digit_idx] = 4-bit mask of matched bits
      std::map<uint32_t, uint8_t> digits[4];
    };
    std::map<uint32_t, NibbleLink> nibble_links;

    for (const auto& [wx, wy] : plan.eq) {
      const Mapped x = map_wire(wx), y = map_wire(wy);
      if (!x.packed && !y.packed) {
        add_unit_eq(x.idx, y.idx);
      } else if (x.packed && !y.packed) {
        set_bit_rhs(x.idx, x.bit, x.nbits, y.idx, kNone, 0);
      } else if (!x.packed && y.packed) {
        set_bit_rhs(y.idx, y.bit, y.nbits, x.idx, kNone, 0);
      } else if (x.nbits == y.nbits) {
        check(x.bit == y.bit, "misaligned equal-width packed eq");
        auto key = x.idx < y.idx ? std::make_pair(x.idx, y.idx)
                                 : std::make_pair(y.idx, x.idx);
        auto& info = word_eq[key];
        info.nbits = x.nbits;
        info.mask |= static_cast<uint16_t>(1u << x.bit);
      } else {
        // Nibble extraction: 4-bit digit linked to 12- or 16-bit source word.
        const Mapped d = x.nbits == 4 ? x : y;
        const Mapped src = x.nbits == 4 ? y : x;
        check(d.nbits == 4 && (src.nbits == 12 || src.nbits == 16),
              "unexpected cross-width packed eq");
        const size_t nib = src.bit / 4;
        check(src.bit % 4 == d.bit, "unaligned nibble eq");
        auto& nl = nibble_links[src.idx];
        nl.src_nbits = src.nbits;
        nl.digits[nib][d.idx] |= static_cast<uint8_t>(1u << d.bit);
      }
    }

    for (const auto& [wx, value] : plan.fixed) {
      const Mapped x = map_wire(wx);
      if (!x.packed) {
        add_unit_const(x.idx, value ? f_.one() : f_.zero());
      } else {
        set_bit_rhs(x.idx, x.bit, x.nbits, kNone, kNone,
                    static_cast<uint8_t>(value));
      }
    }

    for (const auto& [wx, wy, wz] : plan.sum) {
      const Mapped x = map_wire(wx), y = map_wire(wy), z = map_wire(wz);
      if (!x.packed && !y.packed && !z.packed) {
        e.a.push_back(LigeroUnitTerm{row, x.idx, false});
        e.a.push_back(LigeroUnitTerm{row, y.idx, true});
        e.a.push_back(LigeroUnitTerm{row, z.idx, true});
        e.b.push_back(f_.zero());
        ++row;
      } else {
        // Multi-block T_l / T_k absorption: block_bit(U) == prev_sout(U) ^ r_bit(P).
        check(!x.packed && !y.packed && z.packed,
              "unexpected packed sum layout");
        set_bit_rhs(z.idx, z.bit, z.nbits, x.idx, y.idx, 0);
      }
    }

    for (const auto& [xy, value] : plan.sum_fixed) {
      const Mapped x = map_wire(xy.first), y = map_wire(xy.second);
      check(!x.packed && !y.packed, "unexpected packed sum_fixed");
      e.a.push_back(LigeroUnitTerm{row, x.idx, false});
      e.a.push_back(LigeroUnitTerm{row, y.idx, true});
      e.b.push_back(value ? f_.one() : f_.zero());
      ++row;
    }

    // Emit 1-to-1 packed word equalities.
    for (const auto& [key, info] : word_eq) {
      const uint16_t full = static_cast<uint16_t>((1u << info.nbits) - 1u);
      check(info.mask == full, "incomplete packed word equality");
      add_unit_eq(key.first, key.second);
    }

    // Emit nibble-unpacking constraints: src == sum_{nib} g^{4*nib} * d_rep[nib].
    for (const auto& [src_idx, nl] : nibble_links) {
      const size_t nnib = nl.src_nbits / 4;
      e.a.push_back(LigeroUnitTerm{row, src_idx, false});
      for (size_t nib = 0; nib < nnib; ++nib) {
        check(!nl.digits[nib].empty(), "missing nibble link");
        uint32_t rep = kNone;
        for (const auto& [d_idx, mask] : nl.digits[nib]) {
          check(mask == 0x0Fu, "incomplete 4-bit nibble link");
          if (rep == kNone) {
            rep = d_idx;
            e.lin.push_back(LigeroLinearConstraint<Field>{
                row, d_idx, f_.beta(4 * nib)});
          }
        }
      }
      e.b.push_back(f_.zero());
      ++row;
      for (size_t nib = 0; nib < nnib; ++nib) {
        uint32_t rep = kNone;
        for (const auto& [d_idx, _] : nl.digits[nib]) {
          if (rep == kNone) {
            rep = d_idx;
          } else {
            add_unit_eq(d_idx, rep);
          }
        }
      }
    }

    // Emit deduplicated packed-to-unpacked/constant linear constraints.
    using SigKey = std::pair<uint8_t, std::array<BitRhs, 16>>;
    std::map<SigKey, uint32_t> dedup;
    for (const auto& [widx, wr] : word_rhs) {
      uint16_t const_bits = 0;
      bool any_var = false;
      for (uint8_t b = 0; b < wr.nbits; ++b) {
        check(wr.bits[b].set, "incomplete packed word RHS");
        if (wr.bits[b].c) const_bits |= static_cast<uint16_t>(1u << b);
        if (wr.bits[b].u0 != kNone || wr.bits[b].u1 != kNone) {
          any_var = true;
        }
      }
      if (!any_var) {
        add_unit_const(widx, f_.of_scalar(const_bits));
        continue;
      }
      const SigKey key{wr.nbits, wr.bits};
      auto it = dedup.find(key);
      if (it != dedup.end()) {
        add_unit_eq(widx, it->second);
        continue;
      }
      dedup.emplace(key, widx);
      std::map<uint32_t, Elt> coeff;
      for (uint8_t b = 0; b < wr.nbits; ++b) {
        const Elt gb = f_.beta(b);
        if (wr.bits[b].u0 != kNone) {
          auto& k0 = coeff[wr.bits[b].u0];
          f_.add(k0, gb);
        }
        if (wr.bits[b].u1 != kNone) {
          auto& k1 = coeff[wr.bits[b].u1];
          f_.add(k1, gb);
        }
      }
      e.a.push_back(LigeroUnitTerm{row, widx, false});
      for (const auto& [uidx, k] : coeff) {
        if (k != f_.zero()) {
          e.lin.push_back(LigeroLinearConstraint<Field>{row, uidx, k});
        }
      }
      e.b.push_back(f_.of_scalar(const_bits));
      ++row;
    }
    return e;
  }

  const Field f_;
  const std::vector<uint8_t> pk_, ctx_;
  const size_t msg_len_;
  const ZkRs<Field> rs_;
  size_t nstep_[kNumKinds] = {};  // general, wots, merkle copy counts
  std::unique_ptr<Circuit<Field>> step_full_[kNumKinds], step_last_[kNumKinds];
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
