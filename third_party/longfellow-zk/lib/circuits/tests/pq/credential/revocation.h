// Packed status-list SHAKE256 Merkle revocation circuits, over any field
// (not upstream).
//
// !!!!! DO NOT USE IN PRODUCTION !!!!!  Experimental research code.
//
// Works with both prime fields (Fq^12 for ML-DSA) and binary fields
// (GF(2^256) / GF(2^384) for SLH-DSA) because all constraints are boolean.
//
// Status list model:
//   - kRevocBitsPerLeaf = 253 bits per leaf, matching the classical benchmark
//     (circuits/tests/ec/prove_verify_revocation_shared.h).
//   - Leaf node: kHashDigestSize bytes (48 at category 3, 64 at category 5);
//     bit b in [0, 253) is bit (b % 8) of byte (b / 8).
//   - Internal node: SHAKE256(left || right, kHashDigestSize).
//   - Credential attribute kSlotRevoc (14) carries the 24-bit revocation index
//     big-endian in its last 3 bytes (upper 29 bytes zero).

#ifndef PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_CREDENTIAL_REVOCATION_H_
#define PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_CREDENTIAL_REVOCATION_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "arrays/packed_layer.h"
#include "circuits/tests/pq/credential/sponge.h"
#include "circuits/tests/pq/credential/statement.h"
#include "circuits/tests/sha3/sha3_reference.h"
#include "util/crypto.h"
#include "util/panic.h"

namespace proofs {
namespace pq_cred {

constexpr size_t kSlotRevoc = 14;
constexpr size_t kRevocBitsPerLeaf = 253;
constexpr size_t kRevocIdxBits = 24;
constexpr size_t kRevocLeafIdxBits = 17;
constexpr size_t kRevocBitOffBits = 8;

inline size_t packed_revoc_depth(size_t revoc_log2) {
  check(revoc_log2 >= 8 && revoc_log2 <= kRevocIdxBits, "revoc_log2 range");
  const uint64_t pop = uint64_t(1) << revoc_log2;
  const uint64_t leaves = (pop + kRevocBitsPerLeaf - 1) / kRevocBitsPerLeaf;
  size_t depth = 0;
  uint64_t p2 = 1;
  while (p2 < leaves) {
    p2 <<= 1;
    ++depth;
  }
  check(depth <= kRevocLeafIdxBits, "packed revocation depth");
  return depth;
}

// Uniform all-zero packed status tree of depth packed_revoc_depth(revoc_log2).
struct PackedStatusTree {
  size_t depth = 0;
  std::vector<std::array<uint8_t, kHashDigestSize>> level_hash;

  static PackedStatusTree make(size_t revoc_log2) {
    PackedStatusTree t;
    t.depth = packed_revoc_depth(revoc_log2);
    t.level_hash.resize(t.depth + 1);
    t.level_hash[0].fill(0);
    for (size_t d = 0; d < t.depth; ++d) {
      std::array<uint8_t, 2 * kHashDigestSize> pair{};
      std::copy(t.level_hash[d].begin(), t.level_hash[d].end(), pair.begin());
      std::copy(t.level_hash[d].begin(), t.level_hash[d].end(),
                pair.begin() + kHashDigestSize);
      Sha3Reference::shake256Hash(pair.data(), pair.size(),
                                  t.level_hash[d + 1].data(), kHashDigestSize);
    }
    return t;
  }

  const std::array<uint8_t, kHashDigestSize>& root() const {
    return level_hash[depth];
  }
};

// Witness for a non-revocation proof at one revocation index.
struct RevocWitness {
  uint32_t revoc_idx = 0;
  uint32_t leaf_idx = 0;
  uint8_t bit_off = 0;
  std::array<uint8_t, kHashDigestSize> leaf{};
  std::vector<std::array<uint8_t, kHashDigestSize>> siblings;

  static RevocWitness from_tree(const PackedStatusTree& tree,
                                uint32_t revoc_idx) {
    RevocWitness w;
    w.revoc_idx = revoc_idx;
    w.leaf_idx = revoc_idx / kRevocBitsPerLeaf;
    w.bit_off = static_cast<uint8_t>(revoc_idx % kRevocBitsPerLeaf);
    w.leaf.fill(0);
    w.siblings.assign(tree.level_hash.begin(),
                      tree.level_hash.begin() + tree.depth);
    return w;
  }
};

// Private input offsets for RevocLeafCircuit (all bits, LSB first).
struct RevocLeafLayout {
  static constexpr size_t kRevocIdxOff = 0;
  static constexpr size_t kLeafIdxOff = kRevocIdxOff + kRevocIdxBits;
  static constexpr size_t kBitOffOff = kLeafIdxOff + kRevocLeafIdxBits;
  static constexpr size_t kLeafBitsOff = kBitOffOff + kRevocBitOffBits;
  static constexpr size_t kNPriv = kLeafBitsOff + kRevocBitsPerLeaf;
  static constexpr size_t kNPub = 1;
};

// Checks:
//   1. bit_off < 253;
//   2. revoc_idx == 253 * leaf_idx + bit_off (via exact 25-bit unsigned
//      identity revoc_idx + 3 * leaf_idx == 256 * leaf_idx + bit_off);
//   3. leaf_bits[bit_off] == 0.
template <class LogicCircuit>
class RevocLeafCircuit {
  using BitW = typename LogicCircuit::BitW;
  using v8 = typename LogicCircuit::template bitvec<kRevocBitOffBits>;
  using v17 = typename LogicCircuit::template bitvec<kRevocLeafIdxBits>;
  using v24 = typename LogicCircuit::template bitvec<kRevocIdxBits>;
  using v25 = typename LogicCircuit::template bitvec<25>;
  using vLeaf = typename LogicCircuit::template bitvec<kRevocBitsPerLeaf>;

 public:
  static constexpr size_t kRevocIdxOff = RevocLeafLayout::kRevocIdxOff;
  static constexpr size_t kLeafIdxOff = RevocLeafLayout::kLeafIdxOff;
  static constexpr size_t kBitOffOff = RevocLeafLayout::kBitOffOff;
  static constexpr size_t kLeafBitsOff = RevocLeafLayout::kLeafBitsOff;
  static constexpr size_t kNPriv = RevocLeafLayout::kNPriv;
  static constexpr size_t kNPub = RevocLeafLayout::kNPub;

  struct Private {
    v24 revoc_idx;
    v17 leaf_idx;
    v8 bit_off;
    vLeaf leaf_bits;
    void input(const LogicCircuit& lc) {
      revoc_idx = lc.template vinput<kRevocIdxBits>();
      leaf_idx = lc.template vinput<kRevocLeafIdxBits>();
      bit_off = lc.template vinput<kRevocBitOffBits>();
      leaf_bits = lc.template vinput<kRevocBitsPerLeaf>();
    }
  };

  explicit RevocLeafCircuit(const LogicCircuit& lc) : lc_(lc) {}

  void assert_valid(const Private& w) const {
    lc_.assert1(lc_.vlt(w.bit_off, kRevocBitsPerLeaf));

    const v25 zext_revoc = lc_.vappend(w.revoc_idx, lc_.template vbit<1>(0));
    const v25 zext_leaf = lc_.vappend(w.leaf_idx, lc_.template vbit<8>(0));
    const v25 shl1_leaf = lc_.vappend(
        lc_.template vbit<1>(0),
        lc_.vappend(w.leaf_idx, lc_.template vbit<7>(0)));
    const v25 lhs = lc_.vadd(lc_.vadd(zext_revoc, shl1_leaf), zext_leaf);
    const v25 rhs = lc_.vappend(w.bit_off, w.leaf_idx);
    lc_.vassert_eq(lhs, rhs);

    // 256-way mux tree indexed by bit_off (LSB first).
    std::array<BitW, 256> tree;
    for (size_t i = 0; i < kRevocBitsPerLeaf; ++i) tree[i] = w.leaf_bits[i];
    for (size_t i = kRevocBitsPerLeaf; i < 256; ++i) tree[i] = lc_.bit(0);
    for (size_t level = 0; level < kRevocBitOffBits; ++level) {
      const size_t half = size_t(1) << (kRevocBitOffBits - 1 - level);
      for (size_t i = 0; i < half; ++i) {
        tree[i] = lc_.mux(w.bit_off[level], tree[2 * i + 1], tree[2 * i]);
      }
    }
    lc_.assert0(tree[0]);
  }

 private:
  const LogicCircuit& lc_;
};

// Private input offsets for MerkleMuxCircuit.
struct MerkleMuxLayout {
  static constexpr size_t kDigestBits = 8 * kHashDigestSize;
  static constexpr size_t kDirOff = 0;
  static constexpr size_t kCurOff = kDirOff + 1;
  static constexpr size_t kSibOff = kCurOff + kDigestBits;
  static constexpr size_t kLeftOff = kSibOff + kDigestBits;
  static constexpr size_t kRightOff = kLeftOff + kDigestBits;
  static constexpr size_t kNPriv = kRightOff + kDigestBits;
  static constexpr size_t kNPub = 1;
};

// One Merkle-path conditional swap:
//   left  = dir ? sib : cur
//   right = dir ? cur : sib
// Reusable for any SHAKE256 binary Merkle tree (revocation or attributes).
template <class LogicCircuit>
class MerkleMuxCircuit {
  using BitW = typename LogicCircuit::BitW;

 public:
  static constexpr size_t kDigestBits = MerkleMuxLayout::kDigestBits;
  static constexpr size_t kDirOff = MerkleMuxLayout::kDirOff;
  static constexpr size_t kCurOff = MerkleMuxLayout::kCurOff;
  static constexpr size_t kSibOff = MerkleMuxLayout::kSibOff;
  static constexpr size_t kLeftOff = MerkleMuxLayout::kLeftOff;
  static constexpr size_t kRightOff = MerkleMuxLayout::kRightOff;
  static constexpr size_t kNPriv = MerkleMuxLayout::kNPriv;
  static constexpr size_t kNPub = MerkleMuxLayout::kNPub;

  struct Private {
    BitW dir;
    std::array<BitW, kDigestBits> cur, sib, left, right;
    void input(const LogicCircuit& lc) {
      dir = lc.input();
      for (auto& x : cur) x = lc.input();
      for (auto& x : sib) x = lc.input();
      for (auto& x : left) x = lc.input();
      for (auto& x : right) x = lc.input();
    }
  };

  explicit MerkleMuxCircuit(const LogicCircuit& lc) : lc_(lc) {}

  void assert_swap(const Private& w) const {
    for (size_t i = 0; i < kDigestBits; ++i) {
      lc_.assert_eq(w.left[i], lc_.mux(w.dir, w.sib[i], w.cur[i]));
      lc_.assert_eq(w.right[i], lc_.mux(w.dir, w.cur[i], w.sib[i]));
    }
  }

 private:
  const LogicCircuit& lc_;
};

// Native values for one copy of MerkleMuxCircuit, captured during statement
// building so fill_merkle_mux writes the exact same values.
struct MerkleMuxCopy {
  bool dir = false;
  std::array<uint8_t, kHashDigestSize> cur{}, sib{}, left{}, right{};
};

// Links the RevocLeafCircuit and MerkleMuxCircuit copies into SP and LINKS,
// and records the native MerkleMuxCopy values in COPIES.
template <class Field>
void build_revocation(
    Sponge<Field>& sp, Links<Field>& links, const Field& f,
    uint32_t leaf_part, uint32_t mux_part, size_t revoc_depth,
    const Bytes& revoc_idx_bits,
    const std::array<uint8_t, kHashDigestSize>& revoc_root,
    const RevocWitness* wit, std::vector<MerkleMuxCopy>& mux_copies) {
  check(revoc_depth > 0 && revoc_depth <= kRevocLeafIdxBits, "revoc_depth");
  check(revoc_idx_bits.size() == kRevocIdxBits, "revoc_idx bits");
  RevocWitness zero;
  if (wit == nullptr) {
    zero.siblings.assign(revoc_depth, std::array<uint8_t, kHashDigestSize>{});
    wit = &zero;
  }
  check(wit->siblings.size() == revoc_depth, "revoc siblings length");

  using LeafC = RevocLeafLayout;
  using MuxC = MerkleMuxLayout;

  // Bind attribute-14 revocation index bits to RevocLeafCircuit.
  for (size_t b = 0; b < kRevocIdxBits; ++b) {
    links.bit(Ref{leaf_part, 0, uint32_t(LeafC::kRevocIdxOff + b)},
              revoc_idx_bits[b]);
  }
  // Upper bits of leaf_idx above revoc_depth must be zero.
  for (size_t b = revoc_depth; b < kRevocLeafIdxBits; ++b) {
    links.fixed(Ref{leaf_part, 0, uint32_t(LeafC::kLeafIdxOff + b)}, f.zero());
  }

  // Leaf node: first 253 bits linked to RevocLeafCircuit::leaf_bits; upper
  // bits free.
  Bytes cur;
  cur.reserve(MuxC::kDigestBits);
  for (size_t i = 0; i < MuxC::kDigestBits; ++i) {
    const bool v = (wit->leaf[i / 8] >> (i % 8)) & 1;
    if (i < kRevocBitsPerLeaf) {
      cur.push_back(Bit::ref(v, Ref{leaf_part, 0,
                                    uint32_t(LeafC::kLeafBitsOff + i)}));
    } else {
      cur.push_back(Bit::free(v));
    }
  }

  mux_copies.clear();
  mux_copies.reserve(revoc_depth);
  for (size_t d = 0; d < revoc_depth; ++d) {
    const uint32_t copy = static_cast<uint32_t>(d);
    const bool dir = (wit->leaf_idx >> d) & 1;
    // Direction bit must equal bit d of leaf_idx in RevocLeafCircuit.
    links.eq(Ref{mux_part, copy, uint32_t(MuxC::kDirOff)},
             Ref{leaf_part, 0, uint32_t(LeafC::kLeafIdxOff + d)});

    MerkleMuxCopy mc;
    mc.dir = dir;
    for (size_t i = 0; i < kHashDigestSize; ++i) mc.cur[i] = byte_of(cur, i);
    mc.sib = wit->siblings[d];
    mc.left = dir ? mc.sib : mc.cur;
    mc.right = dir ? mc.cur : mc.sib;
    mux_copies.push_back(mc);

    for (size_t i = 0; i < MuxC::kDigestBits; ++i) {
      links.bit(Ref{mux_part, copy, uint32_t(MuxC::kCurOff + i)}, cur[i]);
    }
    Bytes left, right;
    left.reserve(MuxC::kDigestBits);
    right.reserve(MuxC::kDigestBits);
    for (size_t i = 0; i < MuxC::kDigestBits; ++i) {
      left.push_back(Bit::ref((mc.left[i / 8] >> (i % 8)) & 1,
                              Ref{mux_part, copy,
                                  uint32_t(MuxC::kLeftOff + i)}));
      right.push_back(Bit::ref((mc.right[i / 8] >> (i % 8)) & 1,
                               Ref{mux_part, copy,
                                   uint32_t(MuxC::kRightOff + i)}));
    }
    cur = sp.shake(kShake256Rate, cat({&left, &right}), kHashDigestSize);
  }

  // Bind final root to public revoc_root.
  for (size_t i = 0; i < MuxC::kDigestBits; ++i) {
    links.fixed(cur[i].r,
                (revoc_root[i / 8] >> (i % 8)) & 1 ? f.one() : f.zero());
  }
}

template <class Field>
void fill_revoc_leaf(PackedLayer<Field>& w, const RevocWitness& wit,
                     bool public_only) {
  size_t i = 0;
  w.set_bit(i++, 0, true);
  if (public_only) return;
  for (size_t b = 0; b < kRevocIdxBits; ++b) {
    w.set_bit(i++, 0, (wit.revoc_idx >> b) & 1);
  }
  for (size_t b = 0; b < kRevocLeafIdxBits; ++b) {
    w.set_bit(i++, 0, (wit.leaf_idx >> b) & 1);
  }
  for (size_t b = 0; b < kRevocBitOffBits; ++b) {
    w.set_bit(i++, 0, (wit.bit_off >> b) & 1);
  }
  for (size_t b = 0; b < kRevocBitsPerLeaf; ++b) {
    w.set_bit(i++, 0, (wit.leaf[b / 8] >> (b % 8)) & 1);
  }
}

template <class Field>
void fill_merkle_mux(PackedLayer<Field>& w,
                     const std::vector<MerkleMuxCopy>& copies,
                     bool public_only) {
  for (size_t c = 0; c < copies.size(); ++c) {
    size_t i = 0;
    w.set_bit(i++, c, true);
    if (public_only) continue;
    const MerkleMuxCopy& mc = copies[c];
    w.set_bit(i++, c, mc.dir);
    auto put = [&](const std::array<uint8_t, kHashDigestSize>& arr) {
      for (size_t b = 0; b < 8 * kHashDigestSize; ++b) {
        w.set_bit(i++, c, (arr[b / 8] >> (b % 8)) & 1);
      }
    };
    put(mc.cur);
    put(mc.sib);
    put(mc.left);
    put(mc.right);
  }
}

}  // namespace pq_cred
}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_CIRCUITS_TESTS_PQ_CREDENTIAL_REVOCATION_H_
