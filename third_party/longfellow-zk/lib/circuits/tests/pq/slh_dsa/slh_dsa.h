// SLH-DSA (FIPS 205, SHAKE parameter sets) verification as a list of
// Keccak-f calls, for a proof over copies of one hash-step circuit (not
// upstream; see slh_dsa_circuit.h and zk/zk_common.h).
//
// !!!!! DO NOT USE IN PRODUCTION !!!!!  Experimental research code.
//
// Every Keccak-f call of slh_verify (FIPS 205, Algorithm 20, pure variant)
// is one copy of the circuit in slh_dsa_circuit.h. A copy absorbs one
// 136-byte block and proves the permutation. For the second and later
// blocks of a call, the copy's private block holds the previous output XOR
// the data (rate part), and its capacity input the previous capacity. Plan
// walks the verification algorithm and records, for each copy:
//
//  - its public inputs: the constant bits of the block (PUB) and which bits
//    are private (MASK), and the flags of the copy;
//  - its private inputs (the witness), computed natively;
//  - link constraints: private bit = private bit of another copy, or
//    private bit = constant, or (later blocks) private bit = previous output
//    bit XOR (data bit or constant). They carry hash outputs, digest bits,
//    indices and chained states between copies; XOR is addition in
//    characteristic 2, so all are linear constraints on the committed witness.
//
// The copies, public inputs and links depend only on the parameter set,
// the public key, the context and the message length, never on the
// signature or the message: the verifier builds the same Plan from a zero
// signature and a zero message.

#ifndef PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_SLH_DSA_SLH_DSA_H_
#define PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_SLH_DSA_SLH_DSA_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "circuits/tests/sha3/sha3_slicing.h"
#include "circuits/tests/sha3/sha3_witness.h"
#include "util/panic.h"

namespace proofs {
namespace slh_dsa {

// FIPS 205, Table 2. lg_w = 4 for all parameter sets.
template <size_t kN, size_t kH, size_t kD, size_t kA, size_t kK, size_t kM>
struct Params {
  static constexpr size_t n = kN;
  static constexpr size_t h = kH;
  static constexpr size_t d = kD;
  static constexpr size_t hp = kH / kD;  // h'
  static constexpr size_t a = kA;
  static constexpr size_t k = kK;
  static constexpr size_t m = kM;
  static constexpr size_t w = 16;
  static constexpr size_t len1 = 2 * kN;
  static constexpr size_t len2 = 3;
  static constexpr size_t len = len1 + len2;
  static constexpr size_t pk_bytes = 2 * kN;
  static constexpr size_t sig_bytes = (1 + kK * (1 + kA) + kH + kD * len) * kN;
  static_assert(kH % kD == 0, "h must be a multiple of d");
  static_assert(kH - kH / kD <= 64, "idx_tree must fit in 64 bits");
  static_assert(kN <= 32, "n must fit in Copy::r");
  static_assert(kM <= 136, "digest must fit in one SHAKE256 rate block");
  static_assert(len1 * (w - 1) < (size_t(1) << 12),
                "checksum must fit in kAccBits");
};

using SlhDsaShake192s = Params<24, 63, 7, 14, 17, 39>;
using SlhDsaShake192f = Params<24, 66, 22, 8, 33, 42>;
using SlhDsaShake256s = Params<32, 64, 8, 14, 22, 47>;
using SlhDsaShake256f = Params<32, 68, 17, 9, 35, 49>;

constexpr size_t kRate = 136;      // SHAKE256 rate in bytes
constexpr size_t kStateBits = 1600;
constexpr size_t kRateLanes = kRate / 8;     // lanes 0..16 absorb the block
constexpr size_t kCapLanes = 25 - kRateLanes;  // lanes 17..24: the capacity
constexpr size_t kAdrsBytes = 32;
constexpr size_t kAccBits = 12;    // WOTS+ checksum accumulator
constexpr size_t kSlices = 1;      // sha3_slice_at() round 23

// Inputs of one copy (kOneBlock == false: general layout; kOneBlock == true:
// one-block copy Layout1 whose output is read only through R, with zero
// capacity, no committed output state, and private bytes only in [0, W)).
template <size_t kN, bool kOneBlock = false>
struct Layout {
  // Byte offset of the two n-byte windows that SWAP exchanges; the message
  // of F and H starts there (PK.seed || ADRS || M).
  static constexpr size_t window = kN + kAdrsBytes;
  static constexpr size_t W = window + 2 * kN;
  static_assert(W <= kRate, "windows must fit in one block");

  static constexpr size_t kBlockBytes = kOneBlock ? W : kRate;
  static constexpr size_t npub =
      1 + 8 * kRate + 8 * kBlockBytes + (kOneBlock ? 7 : 8);

  static constexpr size_t cap = 0;  // lanes 17..24 of previous output (!one)
  static constexpr size_t block = kOneBlock ? 0 : cap + 64 * kCapLanes;
  static constexpr size_t swap = block + 8 * kBlockBytes;
  static constexpr size_t digit = swap + 1;
  static constexpr size_t acc_in = digit + 4;
  static constexpr size_t acc_out = acc_in + kAccBits;
  static constexpr size_t r = acc_out + kAccBits;
  static constexpr size_t bw = r + 8 * kN;
  // The permutation output: the last slice of the block witness (!kOneBlock).
  static constexpr size_t sout = bw + (kSlices - 1) * kStateBits;
  static constexpr size_t npriv = kOneBlock ? bw : bw + kSlices * kStateBits;

  // Private offset of bit B of output byte I (!kOneBlock).
  static constexpr size_t sout_bit(size_t i, size_t b) {
    static_assert(!kOneBlock, "one-block copy has no output state");
    return sout + ((i / 8) % 5 * 5 + (i / 8) / 5) * 64 + 8 * (i % 8) + b;
  }
};

template <size_t kN>
using Layout1 = Layout<kN, true>;

// A private input of one copy.
struct Wire {
  uint32_t copy;
  uint32_t off;

  bool operator==(const Wire& o) const { return copy == o.copy && off == o.off; }
};

// One bit of a value, with its native value. An external bit (EXT: an
// index chosen by the caller) is a private input outside the copies of the
// plan; the plan records its links to it in ext_eq and ext_sum.
struct Bit {
  enum Kind : uint8_t { kConst, kWire, kFree, kExt };
  Kind kind = kConst;
  bool value = false;
  Wire w{0, 0};
  uint32_t ext = 0;

  static Bit konst(bool v) { return Bit{kConst, v, Wire{0, 0}, 0}; }
  static Bit free(bool v) { return Bit{kFree, v, Wire{0, 0}, 0}; }
  static Bit wire(bool v, Wire w) { return Bit{kWire, v, w, 0}; }
  static Bit external(bool v, uint32_t e) {
    return Bit{kExt, v, Wire{0, 0}, e};
  }
};

// A byte string; bit b of byte i is BITS[8i + b].
struct Val {
  std::vector<Bit> bits;

  size_t size() const {
    check(bits.size() % 8 == 0, "Val bit count must be a multiple of 8");
    return bits.size() / 8;
  }
  void append(const Val& v) {
    bits.insert(bits.end(), v.bits.begin(), v.bits.end());
  }
  static Val konst(const uint8_t* p, size_t len) {
    return from_bytes(p, len, Bit::kConst);
  }
  static Val free(const uint8_t* p, size_t len) {
    return from_bytes(p, len, Bit::kFree);
  }

 private:
  static Val from_bytes(const uint8_t* p, size_t len, Bit::Kind kind) {
    Val v;
    v.bits.reserve(8 * len);
    for (size_t i = 0; i < len; ++i) {
      for (size_t b = 0; b < 8; ++b) {
        v.bits.push_back(Bit{kind, bool((p[i] >> b) & 1), Wire{0, 0}, 0});
      }
    }
    return v;
  }
};

// One Keccak-f call.
struct Copy {
  bool one = false;  // a one-block copy (Layout1), else Layout
  // Public inputs.
  uint8_t pub[kRate]{};
  uint8_t mask[kRate]{};
  bool cont = false, swap_en = false, is_wots = false, is_acc = false;
  uint8_t j = 0;
  // Private inputs.
  uint64_t cap[kCapLanes]{};
  uint8_t block[kRate]{};
  bool swap = false;
  uint8_t digit = 0;
  uint16_t acc_in = 0, acc_out = 0;
  uint8_t r[32]{};
  // The Keccak-f witness: the state after round 23 (the only slice), lane
  // (x, y) at [x][y]. Not upstream: the other rounds are not stored.
  uint64_t sout[5][5]{};
};

// Options of one hash call.
struct CallOpts {
  bool swap_en = false;
  Bit swap = Bit::konst(false);
  bool is_wots = false;
  uint8_t j = 0;
  std::array<Bit, 4> digit{Bit::konst(0), Bit::konst(0), Bit::konst(0),
                           Bit::konst(0)};
  bool is_acc = false;
  std::array<Bit, kAccBits> acc_in{};
};

// FIPS 205 address types.
enum AdrsType : uint32_t {
  kWotsHash = 0,
  kWotsPk = 1,
  kTree = 2,
  kForsTree = 3,
  kForsRoots = 4,
};

template <class P>
class Plan {
  using L = Layout<P::n>;
  using L1 = Layout1<P::n>;

  // The private offsets of the fields of a copy, by its layout.
  struct Offsets {
    size_t block, swap, digit, acc_in, acc_out, r;
  };
  static constexpr Offsets kGeneral{L::block,  L::swap,    L::digit,
                                    L::acc_in, L::acc_out, L::r};
  static constexpr Offsets kOne{L1::block,  L1::swap,    L1::digit,
                                L1::acc_in, L1::acc_out, L1::r};
  static const Offsets& at(const Copy& cp) { return cp.one ? kOne : kGeneral; }

 public:
  std::vector<Copy> copies;
  std::vector<std::pair<Wire, Wire>> eq;     // a == b
  std::vector<std::pair<Wire, bool>> fixed;  // a == constant
  std::vector<std::array<Wire, 3>> sum;      // a == b xor c
  std::vector<std::pair<std::pair<Wire, Wire>, bool>> sum_fixed;  // a == b xor constant
  std::vector<std::pair<Wire, uint32_t>> ext_eq;  // a == external
  std::vector<std::pair<std::pair<Wire, Wire>, uint32_t>> ext_sum;  // a == b xor external
  bool native_ok = false;  // the native verification accepted

  // PK: 2n bytes. MSG: the message, private; only its length is public.
  // SIG: sig_bytes bytes, private. The verifier passes zeros for both.
  Plan(const std::vector<uint8_t>& pk, const std::vector<uint8_t>& ctx,
       const std::vector<uint8_t>& msg, const std::vector<uint8_t>& sig,
       bool one_block = false) {
    check_slicing();
    // FIPS 205 Alg. 24: a wrong length does not verify (no copies).
    if (!valid_statement(pk, ctx) || sig.size() != P::sig_bytes) return;
    one_block_ = one_block;
    verify(Val::konst(pk.data(), P::n), Val::konst(pk.data() + P::n, P::n), ctx,
           Val::free(msg.data(), msg.size()), sig);
  }

  // The key (PK.seed, PK.root) and the message as bits, which may be
  // external (not upstream): a private key, or a message computed
  // elsewhere in a larger proof. With ONE_BLOCK, the calls of one block read
  // only through R are one-block copies (Layout1).
  Plan(const Val& seed, const Val& root, const std::vector<uint8_t>& ctx,
       const Val& msg, const std::vector<uint8_t>& sig,
       bool one_block = false) {
    check_slicing();
    check(seed.size() == P::n && root.size() == P::n, "key length");
    if (ctx.size() > 255 || sig.size() != P::sig_bytes) return;
    one_block_ = one_block;
    verify(seed, root, ctx, msg, sig);
  }

  // True if PK and CTX have valid lengths (FIPS 205 Alg. 24).
  static bool valid_statement(const std::vector<uint8_t>& pk,
                              const std::vector<uint8_t>& ctx) {
    return pk.size() == P::pk_bytes && ctx.size() <= 255;
  }

  // Native value of a private input.
  bool value(const Wire& w) const {
    const Copy& cp = copies.at(w.copy);
    const size_t off = w.off;
    const Offsets& o = at(cp);
    if (!cp.one && off < L::block) return (cp.cap[off / 64] >> (off % 64)) & 1;
    if (off < o.swap) {
      return (cp.block[(off - o.block) / 8] >> ((off - o.block) % 8)) & 1;
    }
    if (off == o.swap) return cp.swap;
    if (off < o.acc_in) return (cp.digit >> (off - o.digit)) & 1;
    if (off < o.acc_out) return (cp.acc_in >> (off - o.acc_in)) & 1;
    if (off < o.r) return (cp.acc_out >> (off - o.acc_out)) & 1;
    if (off < o.r + 8 * P::n) {
      return (cp.r[(off - o.r) / 8] >> ((off - o.r) % 8)) & 1;
    }
    check(!cp.one && off < L::npriv, "private input offset");
    return bit_of(cp, off);
  }

 private:
  Val seed_, root_;
  bool one_block_ = false;

  static void check_slicing() {
    size_t slices = 0;
    for (size_t round = 0; round < 24; ++round) slices += sha3_slice_at(round);
    check(slices == kSlices, "unexpected SHA3 slicing");
  }

  // Wire references to the first NBYTES output bytes of copy C.
  Val output(size_t c, size_t nbytes) const {
    check(!copies[c].one, "a one-block copy has no output state");
    Val v;
    v.bits.reserve(8 * nbytes);
    for (size_t i = 0; i < nbytes; ++i) {
      for (size_t b = 0; b < 8; ++b) {
        const size_t off = L::sout_bit(i, b);
        v.bits.push_back(Bit::wire(bit_of(copies[c], off), wire(c, off)));
      }
    }
    return v;
  }

  // Wire references to the n-byte result R of copy C.
  Val result(size_t c) const {
    Val v;
    v.bits.reserve(8 * P::n);
    for (size_t i = 0; i < 8 * P::n; ++i) {
      v.bits.push_back(Bit::wire((copies[c].r[i / 8] >> (i % 8)) & 1,
                                 wire(c, at(copies[c]).r + i)));
    }
    return v;
  }

  static Wire wire(size_t c, size_t off) {
    check(c <= UINT32_MAX && off <= UINT32_MAX, "wire index overflow");
    return Wire{static_cast<uint32_t>(c), static_cast<uint32_t>(off)};
  }

  static bool bit_of(const Copy& cp, size_t off) {
    check(off >= L::sout && off < L::npriv, "only output bits are read back");
    const size_t i = off - L::sout;
    const size_t lane = i / 64;
    return (cp.sout[lane / 5][lane % 5] >> (i % 64)) & 1;
  }

  // Constrains private input OFF of copy C to BIT.
  void link(size_t c, size_t off, const Bit& bit) {
    if (bit.kind == Bit::kWire) {
      eq.push_back({wire(c, off), bit.w});
    } else if (bit.kind == Bit::kConst) {
      fixed.push_back({wire(c, off), bit.value});
    } else if (bit.kind == Bit::kExt) {
      ext_eq.push_back({wire(c, off), bit.ext});
    }
  }

  // Absorbs INPUT (SHAKE256-padded here) into one copy per block and
  // returns the index of the last copy. The windows of the first block are
  // swapped when OPTS.swap is set. With RESULT_ONLY (the output is read
  // through R alone), a call of one block of a ONE_BLOCK plan is a
  // one-block copy.
  size_t call(const Val& input, const CallOpts& opts, bool result_only) {
    const size_t len = input.size();
    const size_t nblocks = len / kRate + 1;
    check(nblocks == 1 || (!opts.swap_en && !opts.is_wots && !opts.is_acc),
          "multi-block calls have no options");
    size_t last = 0;
    for (size_t blk = 0; blk < nblocks; ++blk) {
      last = copies.size();
      copies.push_back(Copy{});
      Copy& cp = copies.back();
      cp.one = one_block_ && result_only && nblocks == 1;
      const Offsets& o = at(cp);
      cp.cont = blk > 0;
      cp.swap_en = opts.swap_en;
      cp.is_wots = opts.is_wots;
      cp.is_acc = opts.is_acc;
      cp.j = opts.j;
      for (size_t i = 0; i < kRate; ++i) {
        const size_t pos = blk * kRate + i;
        for (size_t b = 0; b < 8; ++b) {
          Bit bit = Bit::konst(false);
          if (pos < len) {
            bit = input.bits[8 * pos + b];
          } else {
            // pad10*1 with the SHAKE domain bits: 0x1F, then 0x80 at the end.
            const uint8_t pad = (pos == len ? 0x1F : 0) |
                                (i == kRate - 1 ? 0x80 : 0);
            bit = Bit::konst((pad >> b) & 1);
          }
          const Wire w = wire(last, o.block + 8 * i + b);
          if (cp.cont) {
            // Previous output XOR data, all private.
            const Wire prev = wire(last - 1, L::sout_bit(i, b));
            const bool prev_value = bit_of(copies[last - 1], prev.off);
            cp.mask[i] |= uint8_t(1) << b;
            cp.block[i] |= uint8_t(prev_value ^ bit.value) << b;
            if (bit.kind == Bit::kConst) {
              sum_fixed.push_back({{w, prev}, bit.value});
            } else if (bit.kind == Bit::kWire) {
              sum.push_back({w, prev, bit.w});
            } else if (bit.kind == Bit::kExt) {
              ext_sum.push_back({{w, prev}, bit.ext});
            }
          } else if (bit.kind == Bit::kConst) {
            cp.pub[i] |= uint8_t(bit.value) << b;
          } else {
            check(!cp.one || i < L1::W, "one-block copy: private byte");
            cp.mask[i] |= uint8_t(1) << b;
            cp.block[i] |= uint8_t(bit.value) << b;
            link(last, o.block + 8 * i + b, bit);
          }
        }
      }

      cp.swap = opts.swap.value;
      if (opts.swap_en) link(last, o.swap, opts.swap);
      if (opts.is_wots) {
        for (size_t b = 0; b < 4; ++b) {
          cp.digit |= uint8_t(opts.digit[b].value) << b;
          link(last, o.digit + b, opts.digit[b]);
        }
      }
      if (opts.is_acc) {
        for (size_t b = 0; b < kAccBits; ++b) {
          cp.acc_in |= uint16_t(opts.acc_in[b].value) << b;
          link(last, o.acc_in + b, opts.acc_in[b]);
        }
        cp.acc_out = cp.acc_in + (15 - cp.digit);
      }

      // State before the permutation, as the circuit computes it: the
      // capacity of the previous output, and the block in the rate lanes.
      uint64_t A[5][5] = {};
      if (cp.cont) {
        const Copy& prev = copies[last - 1];
        for (size_t j = 0; j < kCapLanes; ++j) {
          const size_t lane = kRateLanes + j;
          const size_t x = lane % 5, y = lane / 5;
          cp.cap[j] = prev.sout[x][y];
          A[x][y] = cp.cap[j];
          for (size_t b = 0; b < 64; ++b) {
            eq.push_back({wire(last, L::cap + 64 * j + b),
                          wire(last - 1, L::sout + (x * 5 + y) * 64 + b)});
          }
        }
      }
      uint8_t data[kRate];
      std::memcpy(data, cp.block, kRate);
      if (cp.swap_en && cp.swap) {
        for (size_t i = 0; i < P::n; ++i) {
          data[L::window + i] = cp.block[L::window + P::n + i];
          data[L::window + P::n + i] = cp.block[L::window + i];
        }
      }
      for (size_t i = 0; i < kRate; ++i) {
        const uint8_t byte = cp.pub[i] ^ (cp.mask[i] & data[i]);
        const size_t lane = i / 8;
        A[lane % 5][lane / 5] ^= uint64_t(byte) << (8 * (i % 8));
      }
      Sha3Witness::BlockWitness bw;
      Sha3Witness::compute_witness_block(A, bw);
      if (!cp.one) {
        std::memcpy(cp.sout, bw.a_intermediate[23], sizeof(cp.sout));
      }

      const bool active = !cp.is_wots || cp.j >= cp.digit;
      for (size_t i = 0; i < P::n; ++i) {
        const size_t lane = i / 8;
        const uint8_t out =
            static_cast<uint8_t>(A[lane % 5][lane / 5] >> (8 * (i % 8)));
        cp.r[i] = active ? out : cp.block[L::window + i];
      }
    }
    return last;
  }

  // ADRS with constant words, before the variable fields are set.
  static Val adrs(uint32_t layer, uint32_t type, uint32_t w1, uint32_t w2,
                  uint32_t w3) {
    uint8_t a[kAdrsBytes] = {};
    put32(a, 0, layer);
    put32(a, 16, type);
    put32(a, 20, w1);
    put32(a, 24, w2);
    put32(a, 28, w3);
    return Val::konst(a, kAdrsBytes);
  }

  static void put32(uint8_t* a, size_t off, uint32_t x) {
    for (size_t i = 0; i < 4; ++i) a[off + i] = uint8_t(x >> (24 - 8 * i));
  }

  // Writes the integer with bits BITS (LSB first) big-endian into the
  // NBYTES bytes of V at OFF; higher bits are zero.
  static void put_be(Val& v, size_t off, size_t nbytes,
                     const std::vector<Bit>& bits) {
    check(off + nbytes <= v.size() && bits.size() <= 8 * nbytes,
          "put_be out of range");
    for (size_t t = 0; t < 8 * nbytes; ++t) {
      v.bits[8 * (off + nbytes - 1 - t / 8) + t % 8] =
          t < bits.size() ? bits[t] : Bit::konst(false);
    }
  }

  // Bits [lo, hi) of BITS, then zeros, LSB first.
  static std::vector<Bit> range(const std::vector<Bit>& bits, size_t lo,
                                size_t hi) {
    std::vector<Bit> r;
    r.reserve(hi - lo);
    for (size_t t = lo; t < hi; ++t) {
      r.push_back(t < bits.size() ? bits[t] : Bit::konst(false));
    }
    return r;
  }

  static Val cat(std::initializer_list<const Val*> parts) {
    Val v;
    size_t total = 0;
    for (const Val* p : parts) total += p->bits.size();
    v.bits.reserve(total);
    for (const Val* p : parts) v.append(*p);
    return v;
  }

  // F or H: PK.seed || ADRS || M.
  size_t hash(const Val& adrs, const Val& m, const CallOpts& opts) {
    return call(cat({&seed_, &adrs, &m}), opts, /*result_only=*/true);
  }

  // Algorithm 20 (slh_verify_internal) on M' = 0x00 || |ctx| || ctx || M.
  void verify(const Val& seed, const Val& root,
              const std::vector<uint8_t>& ctx, const Val& msg_v,
              const std::vector<uint8_t>& sig) {
    constexpr size_t n = P::n, a = P::a, k = P::k, hp = P::hp;
    seed_ = seed;
    root_ = root;
    size_t at = 0;  // signature cursor
    auto take = [&](size_t len) {
      Val v = Val::free(sig.data() + at, len);
      at += len;
      return v;
    };

    // digest = H_msg(R, PK.seed, PK.root, M')
    const Val R = take(n);
    std::vector<uint8_t> head = {0, static_cast<uint8_t>(ctx.size())};
    head.insert(head.end(), ctx.begin(), ctx.end());
    const Val head_v = Val::konst(head.data(), head.size());
    const size_t hmsg =
        call(cat({&R, &seed_, &root_, &head_v, &msg_v}), {}, false);
    const Val digest = output(hmsg, P::m);

    // Split the digest (Algorithm 20, steps 7-10).
    constexpr size_t ka_bytes = (k * a + 7) / 8;
    constexpr size_t tree_bits = P::h - hp;
    constexpr size_t tree_bytes = (tree_bits + 7) / 8;
    constexpr size_t leaf_bytes = (hp + 7) / 8;
    static_assert(ka_bytes + tree_bytes + leaf_bytes == P::m, "digest size");
    auto be_bits = [&](size_t off, size_t nbytes, size_t nbits) {
      std::vector<Bit> bits;
      for (size_t t = 0; t < nbits; ++t) {
        bits.push_back(digest.bits[8 * (off + nbytes - 1 - t / 8) + t % 8]);
      }
      return bits;
    };
    const std::vector<Bit> idx_tree = be_bits(ka_bytes, tree_bytes, tree_bits);
    const std::vector<Bit> idx_leaf =
        be_bits(ka_bytes + tree_bytes, leaf_bytes, hp);

    // FORS (Algorithm 17, fors_pkFromSig).
    Val roots;
    for (size_t i = 0; i < k; ++i) {
      // indices[i]: bits i*a .. i*a + a - 1 of md, most significant first.
      std::vector<Bit> md_i(a);
      for (size_t v = 0; v < a; ++v) {
        const size_t p = i * a + (a - 1 - v);
        md_i[v] = digest.bits[8 * (p / 8) + (7 - p % 8)];
      }
      // Tree index (i * 2^a + indices[i]) >> z.
      auto tree_index = [&](size_t z) {
        std::vector<Bit> bits;
        for (size_t t = 0; t < 32; ++t) {
          const size_t s = t + z;
          bits.push_back(s < a ? md_i[s] : Bit::konst((i >> (s - a)) & 1));
        }
        return bits;
      };
      Val ad = adrs(0, kForsTree, 0, 0, 0);
      put_be(ad, 4, 12, idx_tree);
      put_be(ad, 20, 4, idx_leaf);
      put_be(ad, 28, 4, tree_index(0));
      const Val sk = take(n);
      Val node = result(hash(ad, sk, {}));
      for (size_t z = 0; z < a; ++z) {
        Val adz = adrs(0, kForsTree, 0, uint32_t(z + 1), 0);
        put_be(adz, 4, 12, idx_tree);
        put_be(adz, 20, 4, idx_leaf);
        put_be(adz, 28, 4, tree_index(z + 1));
        const Val auth = take(n);
        CallOpts o;
        o.swap_en = true;
        o.swap = md_i[z];
        node = result(hash(adz, cat({&node, &auth}), o));
      }
      roots.append(node);
    }
    Val ad_roots = adrs(0, kForsRoots, 0, 0, 0);
    put_be(ad_roots, 4, 12, idx_tree);
    put_be(ad_roots, 20, 4, idx_leaf);
    Val node = result(hash(ad_roots, roots, {}));

    // Hypertree (Algorithm 13, ht_verify).
    for (size_t l = 0; l < P::d; ++l) {
      const std::vector<Bit> tree = range(idx_tree, l * hp, tree_bits);
      const std::vector<Bit> leaf =
          l == 0 ? idx_leaf : range(idx_tree, (l - 1) * hp, l * hp);
      node = xmss(uint32_t(l), tree, leaf, node, take);
    }
    check(at == sig.size(), "signature not consumed");

    // node == PK.root
    native_ok = true;
    for (size_t t = 0; t < 8 * n; ++t) {
      const Bit& r = root_.bits[t];
      check(r.kind == Bit::kConst || r.kind == Bit::kExt, "PK.root bits");
      if (r.kind == Bit::kExt) {
        ext_eq.push_back({node.bits[t].w, r.ext});
      } else {
        fixed.push_back({node.bits[t].w, r.value});
      }
      native_ok &= node.bits[t].value == r.value;
    }
  }

  // Algorithm 11 (xmss_pkFromSig) with Algorithm 8 (wots_pkFromSig).
  template <class Take>
  Val xmss(uint32_t layer, const std::vector<Bit>& tree,
           const std::vector<Bit>& leaf, const Val& msg, Take& take) {
    constexpr size_t n = P::n, hp = P::hp;
    auto wots_base = adrs(layer, kWotsHash, 0, 0, 0);
    put_be(wots_base, 4, 12, tree);
    put_be(wots_base, 20, 4, leaf);
    auto set_be32 = [](Val& ad, size_t off, uint32_t x) {
      for (size_t i = 0; i < 4; ++i) {
        const uint8_t byte = static_cast<uint8_t>(x >> (24 - 8 * i));
        for (size_t b = 0; b < 8; ++b) {
          ad.bits[8 * (off + i) + b] = Bit::konst((byte >> b) & 1);
        }
      }
    };
    auto wots_adrs = [&](uint32_t type, uint32_t chain, uint32_t hash_addr) {
      Val ad = wots_base;
      set_be32(ad, 16, type);
      set_be32(ad, 24, chain);
      set_be32(ad, 28, hash_addr);
      return ad;
    };

    // base_2b(msg, 4, len1): high nibble first.
    std::vector<std::array<Bit, 4>> digits(P::len);
    for (size_t i = 0; i < P::len1; ++i) {
      for (size_t q = 0; q < 4; ++q) {
        digits[i][q] = msg.bits[8 * (i / 2) + q + (i % 2 == 0 ? 4 : 0)];
      }
    }

    Val pks;
    std::array<Bit, kAccBits> acc{};
    for (auto& b : acc) b = Bit::konst(false);
    for (size_t i = 0; i < P::len; ++i) {
      if (i == P::len1) {
        // csum << 4, as 2 bytes, in 3 nibbles: the nibbles of csum.
        for (size_t t = 0; t < P::len2; ++t) {
          for (size_t q = 0; q < 4; ++q) {
            digits[i + t][q] = acc[4 * (P::len2 - 1 - t) + q];
          }
        }
      }
      Val x = take(n);
      for (uint8_t j = 0; j + 1 < P::w; ++j) {
        CallOpts o;
        o.is_wots = true;
        o.j = j;
        o.digit = digits[i];
        o.is_acc = j == 0 && i < P::len1;
        o.acc_in = acc;
        const size_t c = hash(wots_adrs(kWotsHash, uint32_t(i), j), x, o);
        x = result(c);
        if (o.is_acc) {
          for (size_t b = 0; b < kAccBits; ++b) {
            acc[b] = Bit::wire((copies[c].acc_out >> b) & 1,
                               wire(c, at(copies[c]).acc_out + b));
          }
        }
      }
      pks.append(x);
    }
    Val node = result(hash(wots_adrs(kWotsPk, 0, 0), pks, {}));

    for (size_t z = 0; z < hp; ++z) {
      Val ad = adrs(layer, kTree, 0, uint32_t(z + 1), 0);
      put_be(ad, 4, 12, tree);
      put_be(ad, 28, 4, range(leaf, z + 1, hp));
      const Val auth = take(n);
      CallOpts o;
      o.swap_en = true;
      o.swap = leaf[z];
      node = result(hash(ad, cat({&node, &auth}), o));
    }
    return node;
  }
};

}  // namespace slh_dsa
}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_SLH_DSA_SLH_DSA_H_
