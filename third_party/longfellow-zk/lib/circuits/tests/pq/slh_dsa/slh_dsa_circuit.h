// The hash-step circuit of the SLH-DSA proof (not upstream): every copy
// proves one Keccak-f call of SLH-DSA verification (see slh_dsa.h).
//
// !!!!! DO NOT USE IN PRODUCTION !!!!!  Experimental research code.
//
// For one copy, with the inputs of slh_dsa::Layout:
//
//   data   = BLOCK, with the two n-byte windows exchanged if SWAP_EN and SWAP
//   in     = PUB xor (MASK and data)
//   state  = in in the rate lanes, CONT ? CAP : 0 in the capacity lanes,
//            then Keccak-f, checked against the block witness; the output
//            is the last witness slice. For a later block of a call, the
//            links make BLOCK the previous output XOR the data.
//   active = not IS_WOTS, or J >= DIGIT
//   R      = active ? output[0, n) : BLOCK[window, window + n)
//   if IS_ACC: ACC_OUT = ACC_IN + (15 - DIGIT)
//
// R is the result of F or H; a WOTS+ chain step with J < DIGIT passes its
// input through, so that a chain of 15 copies computes chain(sig, DIGIT,
// 15 - DIGIT). The ACC chain computes the WOTS+ checksum.
//
// With kOneBlock == true (OneBlockStepCircuit, Layout1), CONT = 0 and
// MASK = 0 past the first W bytes: no capacity and no output-state witness.

#ifndef PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_SLH_DSA_SLH_DSA_CIRCUIT_H_
#define PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_SLH_DSA_SLH_DSA_CIRCUIT_H_

#include <array>
#include <cstddef>

#include "circuits/tests/pq/slh_dsa/slh_dsa.h"
#include "circuits/tests/sha3/sha3_circuit.h"

namespace proofs {
namespace slh_dsa {

template <class LogicCircuit, size_t kN, bool kOneBlock = false>
class StepCircuit {
  using BitW = typename LogicCircuit::BitW;
  using v8 = typename LogicCircuit::v8;
  using v64 = typename LogicCircuit::v64;
  using v4 = typename LogicCircuit::template bitvec<4>;
  using vacc = typename LogicCircuit::template bitvec<kAccBits>;
  using L = Layout<kN, kOneBlock>;
  static constexpr size_t kMaskBytes = kOneBlock ? L::W : kRate;

 public:
  explicit StepCircuit(const LogicCircuit& lc) : lc_(lc) {}

  // Public inputs, after the constant one (input 0).
  struct Public {
    std::array<v8, kRate> pub;
    std::array<v8, kMaskBytes> mask;
    BitW cont;  // used only when !kOneBlock
    BitW swap_en, is_wots;
    v4 j;
    BitW is_acc;

    void input(const LogicCircuit& lc) {
      for (auto& x : pub) x = lc.template vpublic_input<8>();
      for (auto& x : mask) x = lc.template vpublic_input<8>();
      if constexpr (!kOneBlock) cont = lc.public_input();
      swap_en = lc.public_input();
      is_wots = lc.public_input();
      j = lc.template vpublic_input<4>();
      is_acc = lc.public_input();
    }
  };

  // Private inputs, in the order of Layout<kN, kOneBlock>.
  struct Private {
    std::array<v64, kOneBlock ? 0 : kCapLanes> cap;
    std::array<v8, kMaskBytes> block;
    BitW swap;
    v4 digit;
    vacc acc_in, acc_out;
    std::array<v8, kN> r;
    typename Sha3Circuit<LogicCircuit>::BlockWitness bw;  // used only when !kOneBlock

    void input(const LogicCircuit& lc) {
      if constexpr (!kOneBlock) {
        for (auto& x : cap) x = lc.template vinput<64>();
      }
      for (auto& x : block) x = lc.template vinput<8>();
      swap = lc.input();
      digit = lc.template vinput<4>();
      acc_in = lc.template vinput<kAccBits>();
      acc_out = lc.template vinput<kAccBits>();
      for (auto& x : r) x = lc.template vinput<8>();
      if constexpr (!kOneBlock) bw.input(lc);
    }
  };

  void assert_step(const Public& u, const Private& w) const {
    const auto& block = w.block;
    const auto& digit = w.digit;
    const auto& r = w.r;

    // Absorb.
    const BitW sw = lc_.land(u.swap_en, w.swap);
    v64 A[5][5];
    for (size_t x = 0; x < 5; ++x) {
      for (size_t y = 0; y < 5; ++y) {
        const size_t lane = x + 5 * y;
        if constexpr (!kOneBlock) {
          A[x][y] = lane < kRateLanes
                        ? lc_.template vbit<64>(0)
                        : lc_.vand(u.cont, w.cap[lane - kRateLanes]);
        } else {
          A[x][y] = lc_.template vbit<64>(0);
        }
      }
    }
    auto input_byte = [&](size_t i) -> v8 {
      if constexpr (kOneBlock) {
        if (i >= L::W) return v8(u.pub[i]);
      }
      v8 data(block[i]);
      if (i >= L::window && i < L::window + 2 * kN) {
        const size_t other = i < L::window + kN ? i + kN : i - kN;
        lc_.vmux(sw, data, block[other], block[i]);
      }
      return lc_.vxor(u.pub[i], lc_.vand(u.mask[i], data));
    };
    for (size_t i = 0; i < kRate; ++i) {
      const v8 in = input_byte(i);
      const size_t lane = i / 8;
      for (size_t b = 0; b < 8; ++b) {
        A[lane % 5][lane / 5][8 * (i % 8) + b] = in[b];
      }
    }

    Sha3Circuit<LogicCircuit> sha3(lc_);
    if constexpr (!kOneBlock) {
      sha3.keccak_f_1600(A, w.bw);
    } else {
      sha3.keccak_f_1600(A);
    }

    // Result.
    const BitW active = lc_.lor(lc_.lnot(u.is_wots), lc_.vleq(digit, u.j));
    for (size_t i = 0; i < kN; ++i) {
      const size_t lane = i / 8;
      for (size_t b = 0; b < 8; ++b) {
        const BitW out = A[lane % 5][lane / 5][8 * (i % 8) + b];
        lc_.assert_eq(r[i][b], lc_.mux(active, out, block[L::window + i][b]));
      }
    }

    // Checksum accumulator: 15 - DIGIT is the complement of DIGIT.
    vacc step;
    for (size_t b = 0; b < kAccBits; ++b) {
      step[b] = b < 4 ? lc_.lnot(digit[b]) : lc_.bit(0);
    }
    const vacc sum = lc_.vadd(w.acc_in, step);
    for (size_t b = 0; b < kAccBits; ++b) {
      lc_.assert0(lc_.land(u.is_acc, lc_.lxor(w.acc_out[b], sum[b])));
    }
  }

 private:
  const LogicCircuit& lc_;
};

template <class LogicCircuit, size_t kN>
using OneBlockStepCircuit = StepCircuit<LogicCircuit, kN, true>;

// Frobenius bit-unpacking and linear bit-packing for GF(2^16) subfield inputs.
// For any u in F, asserting u^{2^{16}} == u proves u lies in GF(2^16), so
// u = sum_{k=0}^{15} b_k * beta(k) with unique bits b_k in {0, 1}. Inverting
// the 16x16 Moore matrix M[j][k] = beta(k)^{2^j} recovers every bit b_k as a
// linear combination of the 16 Frobenius powers u^{2^j}.
template <class LogicCircuit>
class Gf16Packer {
  using Field = typename LogicCircuit::Field;
  using Elt = typename Field::Elt;
  using EltW = typename LogicCircuit::EltW;
  using BitW = typename LogicCircuit::BitW;
  using v8 = typename LogicCircuit::v8;

  static_assert(Field::kCharacteristicTwo && Field::kSubFieldBits == 16,
                "Gf16Packer requires a characteristic-2 field with GF(2^16) subfield");

 public:
  explicit Gf16Packer(const LogicCircuit& lc) : lc_(lc) {
    const Field& F = lc_.f_;
    // Build M[j][k] = beta(k)^{2^j} and invert over F.
    std::array<std::array<Elt, 16>, 16> M{};
    for (size_t k = 0; k < 16; ++k) M[0][k] = F.beta(k);
    for (size_t j = 1; j < 16; ++j) {
      for (size_t k = 0; k < 16; ++k) {
        M[j][k] = F.mulf(M[j - 1][k], M[j - 1][k]);
      }
    }
    auto A = M;
    for (size_t r = 0; r < 16; ++r) {
      for (size_t c = 0; c < 16; ++c) {
        inv_moore_[r][c] = (r == c) ? F.one() : F.zero();
      }
    }
    for (size_t col = 0; col < 16; ++col) {
      size_t piv = col;
      while (piv < 16 && A[piv][col] == F.zero()) ++piv;
      check(piv < 16, "Moore matrix must be invertible");
      std::swap(A[col], A[piv]);
      std::swap(inv_moore_[col], inv_moore_[piv]);
      const Elt inv_p = F.invertf(A[col][col]);
      for (size_t c = 0; c < 16; ++c) {
        F.mul(A[col][c], inv_p);
        F.mul(inv_moore_[col][c], inv_p);
      }
      for (size_t r = 0; r < 16; ++r) {
        if (r == col || A[r][col] == F.zero()) continue;
        const Elt factor = A[r][col];
        for (size_t c = 0; c < 16; ++c) {
          F.sub(A[r][c], F.mulf(factor, A[col][c]));
          F.sub(inv_moore_[r][c], F.mulf(factor, inv_moore_[col][c]));
        }
      }
    }
    // Verify inv_moore_ * M == I.
    for (size_t r = 0; r < 16; ++r) {
      for (size_t c = 0; c < 16; ++c) {
        Elt s = F.zero();
        for (size_t j = 0; j < 16; ++j) {
          F.add(s, F.mulf(inv_moore_[r][j], M[j][c]));
        }
        check(s == (r == c ? F.one() : F.zero()), "inv_moore check failed");
      }
    }
  }

  // Unpacks u in GF(2^16) into its lower NBITS bits (asserting u^{2^{16}} == u
  // and bits [NBITS, 16) == 0). All returned bits are materialized as 0/1
  // wires at depth 16 so downstream XORs (e.g. Keccak theta) do not expand.
  std::array<BitW, 16> unpack(const EltW& u, size_t nbits = 16) const {
    const Field& F = lc_.f_;
    std::array<EltW, 16> cur;
    cur[0] = u;
    for (size_t s = 1; s < 16; ++s) {
      cur[s] = lc_.mul(cur[s - 1], cur[s - 1]);
      for (size_t j = 0; j < s; ++j) cur[j] = lc_.linear(cur[j]);
    }
    // Assert u^{2^{16}} == u (proves u lies in GF(2^16) and every bit in {0, 1}).
    const EltW u16 = lc_.mul(cur[15], cur[15]);
    lc_.assert_eq(u16, lc_.linear(cur[0]));

    std::array<BitW, 16> bits;
    for (size_t k = 0; k < 16; ++k) {
      EltW sum = lc_.konst(0);
      for (size_t j = 0; j < 16; ++j) {
        if (inv_moore_[k][j] != F.zero()) {
          sum = lc_.add(sum, lc_.linear(inv_moore_[k][j], cur[j]));
        }
      }
      if (k < nbits) {
        bits[k] = BitW(lc_.linear(sum), F);
      } else {
        lc_.assert0(sum);
        bits[k] = lc_.bit(0);
      }
    }
    return bits;
  }

  void unpack_bytes(const EltW& u, v8& lo, v8& hi) const {
    const auto b = unpack(u, 16);
    for (size_t i = 0; i < 8; ++i) {
      lo[i] = b[i];
      hi[i] = b[8 + i];
    }
  }

  // Asserts target == sum_{k=0}^{nbits-1} beta(k) * bits[k]. Because every
  // bits[k] is a circuit bit in {0, 1}, this proves target in GF(2^16) with
  // those exact bits and zero Frobenius squarings.
  void assert_packed_eq(const EltW& target, const BitW* bits,
                        size_t nbits = 16) const {
    const Field& F = lc_.f_;
    EltW packed = lc_.konst(0);
    for (size_t k = 0; k < nbits; ++k) {
      packed = lc_.axpy(packed, F.beta(k), lc_.eval(bits[k]));
    }
    lc_.assert_eq(target, packed);
  }

 private:
  const LogicCircuit& lc_;
  std::array<std::array<Elt, 16>, 16> inv_moore_{};
};

// Packed input layouts for the specialized WOTS F and Merkle H step circuits.
template <size_t kN>
struct LayoutWots {
  static_assert(kN % 2 == 0, "kN must be even for 16-bit packing");
  static constexpr size_t kNWords = kN / 2;
  static constexpr size_t npub = 1 + 8 * kN + 8 + 8 + 4 + 1;

  static constexpr size_t tree = 0;              // 4 GF(2^16) words: ADRS[8..15]
  static constexpr size_t leaf = tree + 4;       // 1 GF(2^16) word:  ADRS[22..23]
  static constexpr size_t m = leaf + 1;          // kNWords:          message M
  static constexpr size_t digit = m + kNWords;   // 1 GF(2^16) word:  4-bit digit
  static constexpr size_t acc_in = digit + 1;    // 1 GF(2^16) word:  12-bit acc_in
  static constexpr size_t acc_out = acc_in + 1;  // 1 GF(2^16) word:  12-bit acc_out
  static constexpr size_t r = acc_out + 1;       // kNWords:          output R
  static constexpr size_t npriv = r + kNWords;
};

template <size_t kN>
struct LayoutMerkle {
  static_assert(kN % 2 == 0, "kN must be even for 16-bit packing");
  static constexpr size_t kNWords = kN / 2;
  static constexpr size_t npub = 1 + 8 * kN + 8 + 1 + 8;

  static constexpr size_t tree = 0;             // 4 GF(2^16) words: ADRS[8..15]
  static constexpr size_t leaf = tree + 4;      // 1 GF(2^16) word:  ADRS[22..23]
  static constexpr size_t tidx = leaf + 1;      // 2 GF(2^16) words: ADRS[28..31]
  static constexpr size_t m0 = tidx + 2;        // kNWords:          left input
  static constexpr size_t m1 = m0 + kNWords;    // kNWords:          right input
  static constexpr size_t swap = m1 + kNWords;  // 1 plain bit:      swap flag
  static constexpr size_t r = swap + 1;         // kNWords:          output R
  static constexpr size_t npriv = r + kNWords;
};

// Specialized 16-bit-packed circuit for WOTS+ chain steps F(PK.seed || ADRS || M).
template <class LogicCircuit, size_t kN>
class WotsStepCircuit {
  using BitW = typename LogicCircuit::BitW;
  using EltW = typename LogicCircuit::EltW;
  using v8 = typename LogicCircuit::v8;
  using v64 = typename LogicCircuit::v64;
  using v4 = typename LogicCircuit::template bitvec<4>;
  using vacc = typename LogicCircuit::template bitvec<kAccBits>;
  static constexpr size_t kNWords = kN / 2;

 public:
  explicit WotsStepCircuit(const LogicCircuit& lc) : lc_(lc) {}

  struct Public {
    std::array<v8, kN> pk_seed;
    v8 layer;
    v8 chain;
    v4 j;
    BitW is_acc;

    void input(const LogicCircuit& lc) {
      for (auto& x : pk_seed) x = lc.template vpublic_input<8>();
      layer = lc.template vpublic_input<8>();
      chain = lc.template vpublic_input<8>();
      j = lc.template vpublic_input<4>();
      is_acc = lc.public_input();
    }
  };

  struct Private {
    std::array<EltW, 4> tree;
    EltW leaf;
    std::array<EltW, kNWords> m;
    EltW digit;
    EltW acc_in;
    EltW acc_out;
    std::array<EltW, kNWords> r;

    void input(const LogicCircuit& lc) {
      for (auto& x : tree) x = lc.eltw_input();
      leaf = lc.eltw_input();
      for (auto& x : m) x = lc.eltw_input();
      digit = lc.eltw_input();
      acc_in = lc.eltw_input();
      acc_out = lc.eltw_input();
      for (auto& x : r) x = lc.eltw_input();
    }
  };

  void assert_step(const Public& u, const Private& w) const {
    const Gf16Packer<LogicCircuit> packer(lc_);

    std::array<v8, kRate> blk;
    for (auto& x : blk) x = lc_.template vbit<8>(0);

    // PK.seed (bytes 0..kN-1)
    for (size_t i = 0; i < kN; ++i) blk[i] = u.pk_seed[i];

    // ADRS (bytes kN..kN+31): type=kWotsHash(0), rest zero except layer/tree/leaf/chain/j.
    blk[kN + 3] = u.layer;
    for (size_t t = 0; t < 4; ++t) {
      packer.unpack_bytes(w.tree[t], blk[kN + 8 + 2 * t], blk[kN + 9 + 2 * t]);
    }
    packer.unpack_bytes(w.leaf, blk[kN + 22], blk[kN + 23]);
    blk[kN + 27] = u.chain;
    for (size_t b = 0; b < 4; ++b) blk[kN + 31][b] = u.j[b];

    // Message M (bytes kN+32..2*kN+31)
    std::array<v8, kN> msg_bytes;
    for (size_t t = 0; t < kNWords; ++t) {
      packer.unpack_bytes(w.m[t], msg_bytes[2 * t], msg_bytes[2 * t + 1]);
      blk[kN + kAdrsBytes + 2 * t] = msg_bytes[2 * t];
      blk[kN + kAdrsBytes + 2 * t + 1] = msg_bytes[2 * t + 1];
    }

    // SHAKE256 padding: 0x1F at byte 2*kN+32, 0x80 at byte 135.
    blk[2 * kN + kAdrsBytes] = lc_.template vbit<8>(0x1F);
    blk[kRate - 1] = lc_.template vbit<8>(0x80);

    // Unpack 4-bit digit and 12-bit acc_in.
    const auto d_bits = packer.unpack(w.digit, 4);
    v4 digit;
    for (size_t b = 0; b < 4; ++b) digit[b] = d_bits[b];
    const auto acc_in_bits = packer.unpack(w.acc_in, kAccBits);
    vacc acc_in;
    for (size_t b = 0; b < kAccBits; ++b) acc_in[b] = acc_in_bits[b];

    // Load Keccak state and run 24-round permutation.
    v64 A[5][5];
    for (size_t x = 0; x < 5; ++x) {
      for (size_t y = 0; y < 5; ++y) A[x][y] = lc_.template vbit<64>(0);
    }
    for (size_t i = 0; i < kRate; ++i) {
      const size_t lane = i / 8;
      for (size_t b = 0; b < 8; ++b) {
        A[lane % 5][lane / 5][8 * (i % 8) + b] = blk[i][b];
      }
    }
    Sha3Circuit<LogicCircuit> sha3(lc_);
    sha3.keccak_f_1600(A);

    // Result R = (j >= digit) ? out[0..kN) : M, packed directly into w.r.
    const BitW active = lc_.vleq(digit, u.j);
    for (size_t t = 0; t < kNWords; ++t) {
      BitW rbits[16];
      for (size_t k = 0; k < 2; ++k) {
        const size_t i = 2 * t + k;
        const size_t lane = i / 8;
        for (size_t b = 0; b < 8; ++b) {
          const BitW out = A[lane % 5][lane / 5][8 * (i % 8) + b];
          rbits[8 * k + b] = lc_.mux(active, out, msg_bytes[i][b]);
        }
      }
      packer.assert_packed_eq(w.r[t], rbits, 16);
    }

    // Checksum accumulator: if is_acc then acc_out == acc_in + (15 - digit) else 0.
    vacc step;
    for (size_t b = 0; b < kAccBits; ++b) {
      step[b] = b < 4 ? lc_.lnot(digit[b]) : lc_.bit(0);
    }
    const vacc sum = lc_.vadd(acc_in, step);
    BitW acc_out_bits[kAccBits];
    for (size_t b = 0; b < kAccBits; ++b) {
      acc_out_bits[b] = lc_.land(u.is_acc, sum[b]);
    }
    packer.assert_packed_eq(w.acc_out, acc_out_bits, kAccBits);
  }

 private:
  const LogicCircuit& lc_;
};

// Specialized 16-bit-packed circuit for Merkle internal nodes
// H(PK.seed || ADRS || swap(M0, M1)).
template <class LogicCircuit, size_t kN>
class MerkleStepCircuit {
  using BitW = typename LogicCircuit::BitW;
  using EltW = typename LogicCircuit::EltW;
  using v8 = typename LogicCircuit::v8;
  using v64 = typename LogicCircuit::v64;
  static constexpr size_t kNWords = kN / 2;

 public:
  explicit MerkleStepCircuit(const LogicCircuit& lc) : lc_(lc) {}

  struct Public {
    std::array<v8, kN> pk_seed;
    v8 layer;
    BitW is_fors;  // ADRS type = is_fors ? kForsTree(3) : kTree(2)
    v8 height;     // ADRS byte 27 = z + 1

    void input(const LogicCircuit& lc) {
      for (auto& x : pk_seed) x = lc.template vpublic_input<8>();
      layer = lc.template vpublic_input<8>();
      is_fors = lc.public_input();
      height = lc.template vpublic_input<8>();
    }
  };

  struct Private {
    std::array<EltW, 4> tree;
    EltW leaf;
    std::array<EltW, 2> tidx;
    std::array<EltW, kNWords> m0;
    std::array<EltW, kNWords> m1;
    BitW swap;
    std::array<EltW, kNWords> r;

    void input(const LogicCircuit& lc) {
      for (auto& x : tree) x = lc.eltw_input();
      leaf = lc.eltw_input();
      for (auto& x : tidx) x = lc.eltw_input();
      for (auto& x : m0) x = lc.eltw_input();
      for (auto& x : m1) x = lc.eltw_input();
      swap = lc.input();
      for (auto& x : r) x = lc.eltw_input();
    }
  };

  void assert_step(const Public& u, const Private& w) const {
    const Gf16Packer<LogicCircuit> packer(lc_);

    std::array<v8, kRate> blk;
    for (auto& x : blk) x = lc_.template vbit<8>(0);

    // PK.seed (bytes 0..kN-1)
    for (size_t i = 0; i < kN; ++i) blk[i] = u.pk_seed[i];

    // ADRS (bytes kN..kN+31)
    blk[kN + 3] = u.layer;
    for (size_t t = 0; t < 4; ++t) {
      packer.unpack_bytes(w.tree[t], blk[kN + 8 + 2 * t], blk[kN + 9 + 2 * t]);
    }
    blk[kN + 19][0] = u.is_fors;
    blk[kN + 19][1] = lc_.bit(1);
    packer.unpack_bytes(w.leaf, blk[kN + 22], blk[kN + 23]);
    blk[kN + 27] = u.height;
    for (size_t t = 0; t < 2; ++t) {
      packer.unpack_bytes(w.tidx[t], blk[kN + 28 + 2 * t],
                          blk[kN + 29 + 2 * t]);
    }

    // Two n-byte children M0, M1 exchanged when swap == 1.
    std::array<v8, kN> b0, b1;
    for (size_t t = 0; t < kNWords; ++t) {
      packer.unpack_bytes(w.m0[t], b0[2 * t], b0[2 * t + 1]);
      packer.unpack_bytes(w.m1[t], b1[2 * t], b1[2 * t + 1]);
    }
    for (size_t i = 0; i < kN; ++i) {
      lc_.vmux(w.swap, blk[kN + kAdrsBytes + i], b1[i], b0[i]);
      lc_.vmux(w.swap, blk[2 * kN + kAdrsBytes + i], b0[i], b1[i]);
    }

    // SHAKE256 padding: 0x1F at byte 3*kN+32, 0x80 at byte 135.
    blk[3 * kN + kAdrsBytes] = lc_.template vbit<8>(0x1F);
    blk[kRate - 1] = lc_.template vbit<8>(0x80);

    // Load Keccak state and run 24-round permutation.
    v64 A[5][5];
    for (size_t x = 0; x < 5; ++x) {
      for (size_t y = 0; y < 5; ++y) A[x][y] = lc_.template vbit<64>(0);
    }
    for (size_t i = 0; i < kRate; ++i) {
      const size_t lane = i / 8;
      for (size_t b = 0; b < 8; ++b) {
        A[lane % 5][lane / 5][8 * (i % 8) + b] = blk[i][b];
      }
    }
    Sha3Circuit<LogicCircuit> sha3(lc_);
    sha3.keccak_f_1600(A);

    // Output R = out[0..kN), packed directly into w.r.
    for (size_t t = 0; t < kNWords; ++t) {
      BitW rbits[16];
      for (size_t k = 0; k < 2; ++k) {
        const size_t i = 2 * t + k;
        const size_t lane = i / 8;
        for (size_t b = 0; b < 8; ++b) {
          rbits[8 * k + b] = A[lane % 5][lane / 5][8 * (i % 8) + b];
        }
      }
      packer.assert_packed_eq(w.r[t], rbits, 16);
    }
  }

 private:
  const LogicCircuit& lc_;
};

}  // namespace slh_dsa
}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_SLH_DSA_SLH_DSA_CIRCUIT_H_
