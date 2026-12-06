// Copyright 2026 Google LLC.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#ifndef PRIVACY_PROOFS_ZK_LIB_LIGERO_LIGERO_PROVER_H_
#define PRIVACY_PROOFS_ZK_LIB_LIGERO_LIGERO_PROVER_H_

#include <stddef.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <type_traits>
#include <utility>
#include <vector>

#include "algebra/base_coordinates.h"
#include "algebra/blas.h"
#include "algebra/reed_solomon_componentwise.h"
#include "gf2k/lch14_gf16.h"
#include "ligero/ligero_param.h"
#include "ligero/ligero_transcript.h"
#include "merkle/merkle_commitment.h"
#include "random/random.h"
#include "random/transcript.h"
#include "util/crypto.h"
#include "util/panic.h"

namespace proofs {
// Not upstream: the prover keeps each witness row's input (its R random
// elements and W witnesses, the witnesses packed as bits when they are all 0
// or 1). With LOW_MEMORY, it does not keep the encoded witness rows: it
// encodes a row again when it needs it (at commit time, to hash the columns
// row by row; for the dot proof; and for the opened columns), which trades
// two more encodings of every row for the memory of the tableau. Otherwise
// it keeps them, as upstream. The blinding and quadratic rows are kept
// encoded. The randomness is drawn in the upstream order, so the proof is
// the same.
template <class Field, class InterpolatorFactory, class Crypto = DefaultCrypto>
class LigeroProver {
  using Elt = typename Field::Elt;
  using HashType = typename Crypto::Hash;
  using DigestType = DigestT<Crypto>;
  using NonceType = MerkleNonceT<Crypto>;

 public:
  explicit LigeroProver(const LigeroParam<Field> &p, bool low_memory = false)
      : p_(p),
        low_memory_(low_memory),
        mc_(p.block_enc - p.dblock),
        special_((p.iw + p.nrow - p.iq) * p.block_enc),
        wenc_(low_memory ? 0 : p.nwrow * p.block_enc),
        wrand_(p.nwrow * p.r),
        words_((p.w + 63) / 64),
        full_index_(p.nwrow, kBits),
        wbits_(p.nwrow * words_, 0) {}

  // The SUBFIELD_BOUNDARY parameter is kind of a hack.
  //
  // Most, but not all, witnesses in W[] are known statically to be in
  // the subfield of Field, for example because they are bits or
  // bit-plucked values in the subfield.  For zero-knowledge, for
  // these witnesses, it suffices to choose blinding randomness in the
  // subfield, which yields a shorter proof since most column openings
  // are fully in the subfield.  The problem is now to distinguish
  // subfield witnesses from field witnesses.
  //
  // In the fullness of time we should have a compiler with typing
  // information (field vs subfield) of all input wires.  For now
  // we implement the following hack: W[i] is in the subfield for
  // i < SUBFIELD_BOUNDARY, and in the full field otherwise.
  // If you don't know better, set SUBFIELD_BOUNDARY = 0 which
  // trivially works for any input.
  //
  // Not upstream: W is any type whose W[j] gives witness j (an array, or a
  // view such as ZkProver's packed inputs); it is read only during commit.
  template <class Witness>
  void commit(LigeroCommitment<Field, Crypto> &commitment,
              TranscriptT<Crypto> &ts, const Witness &W,
              const size_t subfield_boundary,
              const LigeroQuadraticConstraint lqc[/*nq*/],
              const InterpolatorFactory &interpolator, RandomEngine &rng,
              const Field &F) {
    // The rows hashed by subfield bytes must lie in the subfield.
    check(p_.nsub * p_.w <= subfield_boundary,
          "subfield rows above the subfield boundary");
    check(subfield_boundary <= p_.nw, "subfield_boundary <= p_.nw");

    layout(W, subfield_boundary, lqc, interpolator, rng, F);
    const auto interp = interpolator.make(p_.block, p_.block_enc);
    std::unique_ptr<LCH14GF16> rs16;
    if constexpr (kUseGF16) {
      if (nsub_rows_ > 0) {
        rs16 = std::make_unique<LCH14GF16>(
            p_.block, p_.block_enc, static_cast<uint16_t>(F.subfield_poly()));
      }
    }
    std::vector<uint16_t> row16;
    if (rs16 != nullptr) row16.resize(p_.block_enc);

    if (!low_memory_) {
      // EXTEND([RANDOM[R], WITNESS[W]], BLOCK) of every witness row.
      for (size_t i = 0; i < p_.nwrow; ++i) {
        Elt *row = &wenc_[i * p_.block_enc];
        if constexpr (kUseGF16) {
          if (i < nsub_rows_) {
            witness_input_gf16(i, row16.data(), F);
            rs16->interpolate(row16.data());
            for (size_t j = 0; j < p_.block_enc; ++j) {
              row[j] = F.of_scalar(row16[j]);
            }
            continue;
          }
        }
        witness_input(i, row, F);
        interp->interpolate(row);
      }
    }

    // Merkle commitment. Leaf j hashes the nonce and column j of the
    // extension (rows in order, as LigeroCommon::column_hash); one hash per
    // column, fed row by row. Subfield rows are staged row-major (sequential
    // writes, zero power-of-2 stride conflicts) for up to kStage rows (rate-
    // aligned 68 rows = 136 B for 2-byte subfields), then transposed in
    // L1-resident tiles of kTile columns and absorbed 2 columns at a time when
    // HashType supports 2-way batching.
    const size_t ncol = p_.block_enc - p_.dblock;
    const std::vector<NonceType> &nonce = mc_.draw_nonces(rng);
    std::vector<HashType> column(ncol);
    for (size_t j = 0; j < ncol; ++j) {
      column[j].Update(nonce[j].bytes, NonceType::kLength);
    }
    constexpr size_t kSub = Field::kSubFieldBytes;
    constexpr size_t kStage =
        (kSub <= 136 && 136 % kSub == 0) ? (136 / kSub) : ((256 + kSub - 1) / kSub);
    constexpr size_t kTile = 64;
    const size_t row_bytes = ncol * kSub;
    std::vector<uint8_t> stage(p_.nsub == 0 ? 0 : kStage * row_bytes);
    size_t staged = 0;
    auto flush = [&]() {
      if (staged == 0) return;
      const size_t nbytes = staged * kSub;
      uint8_t tile[kTile][kStage * kSub];
      for (size_t j0 = 0; j0 < ncol; j0 += kTile) {
        const size_t cnt = std::min(kTile, ncol - j0);
        for (size_t r = 0; r < staged; ++r) {
          const uint8_t *src = &stage[r * row_bytes + j0 * kSub];
          for (size_t t = 0; t < cnt; ++t) {
            std::memcpy(&tile[t][r * kSub], &src[t * kSub], kSub);
          }
        }
        size_t t = 0;
        if constexpr (HasHashBatch2<HashType>::value) {
          for (; t + 1 < cnt; t += 2) {
            HashType::Update2(column[j0 + t], tile[t], column[j0 + t + 1],
                              tile[t + 1], nbytes);
          }
        }
        for (; t < cnt; ++t) {
          column[j0 + t].Update(tile[t], nbytes);
        }
      }
      staged = 0;
    };
    std::vector<Elt> buf(p_.block_enc);
    for (size_t i = 0; i < p_.nrow; ++i) {
      if constexpr (kUseGF16) {
        if (is_witness_row(i) && (i - p_.iw) < nsub_rows_ &&
            (low_memory_ || p_.subfield_row(i))) {
          const size_t wi = i - p_.iw;
          if (p_.subfield_row(i)) {
            witness_input_gf16(wi, row16.data(), F);
            rs16->interpolate(row16.data());
            uint8_t *dst = &stage[staged * row_bytes];
            for (size_t j = 0; j < ncol; ++j) {
              const uint16_t v = row16[p_.dblock + j];
              dst[2 * j] = static_cast<uint8_t>(v & 0xffu);
              dst[2 * j + 1] = static_cast<uint8_t>(v >> 8);
            }
            if (++staged == kStage) flush();
            continue;
          }
          // Non-subfield-hashed leaf (p_.nsub == 0) in low_memory_ mode:
          // still encode via native GF(2^16) FFT, then map to full field bytes.
          flush();
          witness_input_gf16(wi, row16.data(), F);
          rs16->interpolate(row16.data());
          for (size_t j = 0; j < ncol; ++j) {
            uint8_t bytes[Field::kBytes];
            F.to_bytes_field(bytes, F.of_scalar(row16[p_.dblock + j]));
            column[j].Update(bytes, sizeof(bytes));
          }
          continue;
        }
      }
      const Elt *row = row_at(i, &buf[0], *interp);
      if (p_.subfield_row(i)) {
        uint8_t *dst = &stage[staged * row_bytes];
        for (size_t j = 0; j < ncol; ++j) {
          F.to_bytes_subfield(&dst[j * kSub], row[p_.dblock + j]);
        }
        if (++staged == kStage) flush();
        continue;
      }
      flush();
      for (size_t j = 0; j < ncol; ++j) {
        uint8_t bytes[Field::kBytes];
        F.to_bytes_field(bytes, row[p_.dblock + j]);
        column[j].Update(bytes, sizeof(bytes));
      }
    }
    flush();
    std::vector<DigestType> leaves(ncol);
    size_t j = 0;
    if constexpr (HasHashBatch2<HashType>::value) {
      for (; j + 1 < ncol; j += 2) {
        HashType::DigestData2(column[j], leaves[j].data, column[j + 1],
                              leaves[j + 1].data);
      }
    }
    for (; j < ncol; ++j) column[j].DigestData(leaves[j].data);
    commitment.root = mc_.commit_leaves(leaves);

    // P -> V
    LigeroTranscript<Field>::write_commitment(commitment, ts);
  }

  // HASH_OF_LLTERM is a hash of LLTERM provided by the caller.  We
  // could compute the hash locally, but usually LLTERM has a special
  // structure that makes the computation faster on the caller's side.
  void prove(LigeroProof<Field, Crypto> &proof, TranscriptT<Crypto> &ts,
             size_t nl, size_t nllterm,
             const LigeroLinearConstraint<Field> llterm[/*nllterm*/],
             const LigeroHashT<Crypto> &hash_of_llterm,
             const LigeroQuadraticConstraint lqc[/*nq*/],
             const InterpolatorFactory &interpolator, const Field &F,
             const LigeroProductRow<Field> *row = nullptr, size_t nrowp = 1) {
    const LigeroTermSpan<Field> span{llterm, nllterm, 0};
    prove(proof, ts, nl, &span, 1, LigeroUnitSpan<Field>{}, hash_of_llterm,
          lqc, interpolator, F, row, nrowp);
  }

  // Not upstream: the linear terms as SPANS (several lists, each with a row
  // offset) and UNITS (terms with coefficient +-1), and the linear-test
  // vector one row at a time (LigeroRows).
  void prove(LigeroProof<Field, Crypto> &proof, TranscriptT<Crypto> &ts,
             size_t nl, const LigeroTermSpan<Field> spans[], size_t nspans,
             const LigeroUnitSpan<Field> &units,
             const LigeroHashT<Crypto> &hash_of_llterm,
             const LigeroQuadraticConstraint lqc[/*nq*/],
             const InterpolatorFactory &interpolator, const Field &F,
             const LigeroProductRow<Field> *row, size_t nrowp) {
    {
      // P -> V
      // theorem statement
      ts.write(hash_of_llterm.bytes, hash_of_llterm.kLength);
    }

    {
      std::vector<Elt> u_ldt(p_.nwqrow);

      // V -> P
      LigeroTranscript<Field>::gen_uldt(u_ldt.data(), p_, ts, F);
      low_degree_proof(proof.y_ldt.data(), u_ldt.data(), F);
    }

    {
      std::vector<Elt> alphal(nl);
      std::vector<std::array<Elt, 3>> alphaq(p_.nq);

      // V -> P
      LigeroTranscript<Field>::gen_alphal(nl, alphal.data(), ts, F);
      LigeroTranscript<Field>::gen_alphaq(alphaq.data(), p_, ts, F);

      const LigeroRows<Field> rows(p_, nl, spans, nspans, units, alphal.data(),
                                   lqc, alphaq.data(), F, row, nrowp);
      dot_proof(proof.y_dot.data(), rows, interpolator, F);
    }

    {
      std::vector<Elt> u_quad(p_.nqtriples);

      // V -> P
      LigeroTranscript<Field>::gen_uquad(u_quad.data(), p_, ts, F);
      quadratic_proof(proof.y_quad_0.data(), proof.y_quad_2.data(),
                      u_quad.data(), F);
    }

    {
      // P -> V
      ts.write(proof.y_ldt.data(), 1, p_.block, F);
      ts.write(proof.y_dot.data(), 1, p_.dblock, F);
      ts.write(proof.y_quad_0.data(), 1, p_.r, F);
      ts.write(proof.y_quad_2.data(), 1, p_.dblock - p_.block, F);
    }

    {
      std::vector<size_t> idx(p_.nreq);
      // V -> P
      LigeroTranscript<Field>::gen_idx(idx.data(), p_, ts, F);

      compute_req(proof, idx.data(), interpolator);

      mc_.open(proof.merkle, idx.data(), p_.nreq);
    }
  }

 private:
  template <class H, class = void>
  struct HasHashBatch2 : std::false_type {};
  template <class H>
  struct HasHashBatch2<H, std::void_t<decltype(H::kHasBatch2)>>
      : std::bool_constant<H::kHasBatch2> {};

  template <class Fld, class = void>
  struct HasSubfieldPoly : std::false_type {};
  template <class Fld>
  struct HasSubfieldPoly<
      Fld, std::void_t<decltype(std::declval<const Fld &>().subfield_poly()),
                       decltype(std::declval<const Fld &>().to_scalar_subfield(
                           std::declval<const typename Fld::Elt &>()))>>
      : std::bool_constant<Fld::kCharacteristicTwo &&
                           Fld::kSubFieldBits == 16> {};

  using Interpolator =
      typename std::remove_reference<decltype(*std::declval<
          const InterpolatorFactory &>().make(0, 0))>::type;

  static constexpr bool kUseGF16 =
      HasSubfieldPoly<Field>::value && IsLCH14Interpolator<Interpolator>::value;

  void witness_input_gf16(size_t i, uint16_t out[/*block*/],
                          const Field &F) const {
    std::copy(&wrand_sub_[i * p_.r], &wrand_sub_[i * p_.r] + p_.r, out);
    if (full_index_[i] == kBits) {
      const uint64_t *b = &wbits_[i * words_];
      for (size_t j = 0; j < p_.w; ++j) {
        out[p_.r + j] = static_cast<uint16_t>((b[j / 64] >> (j % 64)) & 1u);
      }
    } else {
      const Elt *x = &wfull_[full_index_[i] * p_.w];
      for (size_t j = 0; j < p_.w; ++j) {
        out[p_.r + j] = static_cast<uint16_t>(F.to_scalar_subfield(x[j]));
      }
    }
  }

  bool is_witness_row(size_t i) const { return i >= p_.iw && i < p_.iq; }

  // An encoded blinding or quadratic row (i not a witness row).
  Elt *special_row(size_t i) {
    const size_t k = i < p_.iw ? i : p_.iw + (i - p_.iq);
    return &special_[k * p_.block_enc];
  }

  Elt &tableau_at(size_t i, size_t j) { return special_row(i)[j]; }

  // The input [RANDOM[R], WITNESS[W]] of witness row I into OUT[0, BLOCK).
  void witness_input(size_t i, Elt out[/*block*/], const Field &F) const {
    std::copy(&wrand_[i * p_.r], &wrand_[i * p_.r] + p_.r, out);
    if (full_index_[i] == kBits) {
      const uint64_t *b = &wbits_[i * words_];
      const Elt value[2] = {F.zero(), F.one()};
      for (size_t j = 0; j < p_.w; ++j) {
        out[p_.r + j] = value[(b[j / 64] >> (j % 64)) & 1];
      }
    } else {
      const Elt *x = &wfull_[full_index_[i] * p_.w];
      std::copy(x, x + p_.w, out + p_.r);
    }
  }

  // Row I of the tableau: kept for the blinding and quadratic rows, and for
  // a witness row without LOW_MEMORY; else encoded into BUF with INTERP
  // (from BLOCK to its size).
  const Elt *row_at(size_t i, Elt *buf, const Interpolator &interp) {
    if (!is_witness_row(i)) return special_row(i);
    if (!low_memory_) return &wenc_[(i - p_.iw) * p_.block_enc];
    witness_input(i - p_.iw, buf, *field_);
    interp.interpolate(buf);
    return buf;
  }

  void random_row(Elt *row, size_t n, RandomEngine &rng, const Field &F) {
    if constexpr (Field::kCharacteristicTwo) {
      if (n == 0) return;
      std::vector<uint8_t> buf(n * Field::kBytes);
      rng.bytes(buf.data(), buf.size());
      for (size_t j = 0; j < n; ++j) {
        auto maybe = F.of_bytes_field(&buf[j * Field::kBytes]);
        check(maybe.has_value(), "of_bytes_field failed");
        row[j] = maybe.value();
      }
      return;
    }
    for (size_t j = 0; j < n; ++j) {
      row[j] = rng.elt(F);
    }
  }

  void random_subfield_row(Elt *row, size_t n, RandomEngine &rng,
                           const Field &F) {
    if constexpr (Field::kCharacteristicTwo) {
      if (n == 0) return;
      std::vector<uint8_t> buf(n * Field::kSubFieldBytes);
      rng.bytes(buf.data(), buf.size());
      for (size_t j = 0; j < n; ++j) {
        auto maybe = F.of_bytes_subfield(&buf[j * Field::kSubFieldBytes]);
        check(maybe.has_value(), "of_bytes_subfield failed");
        row[j] = maybe.value();
      }
      return;
    }
    for (size_t j = 0; j < n; ++j) {
      row[j] = rng.subfield_elt(F);
    }
  }

  // generate the ILDT and IDOT blinding rows
  void layout_blinding_rows(const InterpolatorFactory &interpolator,
                            RandomEngine &rng, const Field &F) {
    {
      // blinds of size [BLOCK]
      const auto interp = interpolator.make(p_.block, p_.block_enc);

      // low-degree blinding row
      random_row(special_row(p_.ildt), p_.block, rng, F);
      interp->interpolate(special_row(p_.ildt));
    }

    {
      // blinds of size [DBLOCK]
      const auto interp = interpolator.make(p_.dblock, p_.block_enc);

      // dot-product blinding row constrained to SUM(W) = 0. First
      // randomize the dblock:
      random_row(special_row(p_.idot), p_.dblock, rng, F);

      // Then constrain to sum(W) = 0
      Elt sum = Blas<Field>::dot1(p_.w, &tableau_at(p_.idot, p_.r), 1, F);
      F.sub(tableau_at(p_.idot, p_.r), sum);

      interp->interpolate(special_row(p_.idot));

      // quadratic-test blinding row constrained to W = 0.  First
      // randomize the entire dblock:
      random_row(special_row(p_.iquad), p_.dblock, rng, F);

      // Then constrain to W = 0
      Blas<Field>::clear(p_.w, &tableau_at(p_.iquad, p_.r), 1, F);

      interp->interpolate(special_row(p_.iquad));
    }
  }

  // The input of each witness row: random elements, and the witnesses,
  // packed as bits when they are all 0 or 1. The bits of row I are at word
  // I * words_; a row kept in full leaves them zero. The full rows are
  // counted first, so that wfull_ is allocated once. Packing does not
  // branch on the bit values. Every commit starts from a clear state.
  template <class Witness>
  void layout_witness_rows(const Witness &W, size_t subfield_boundary,
                           RandomEngine &rng, const Field &F) {
    std::fill(wbits_.begin(), wbits_.end(), 0);
    std::fill(full_index_.begin(), full_index_.end(), kBits);
    size_t nfull = 0;
    for (size_t i = 0; i < p_.nwrow; ++i) {
      // The WITNESS columns are zero after the witnesses that exist.
      const size_t base = i * p_.w;
      const size_t max_col = std::min(p_.w, p_.nw - base);
      uint64_t *b = &wbits_[i * words_];
      bool is_bits = true;
      for (size_t j = 0; j < max_col; ++j) {
        const Elt x = W[base + j];
        const bool is_one = x == F.one();
        const bool is_bit = is_one | (x == F.zero());
        if (!is_bit && base + j < subfield_boundary) {
          check(F.in_subfield(x), "element not in subfield");
        }
        b[j / 64] |= uint64_t(is_one) << (j % 64);
        is_bits &= is_bit;
      }
      if (!is_bits) {
        std::fill(b, b + words_, 0);
        full_index_[i] = nfull++;
      }
    }
    wfull_.resize(nfull * p_.w);

    const size_t nsub_rows = std::min(p_.nwrow, subfield_boundary / p_.w);
    nsub_rows_ = nsub_rows;
    if constexpr (kUseGF16) {
      wrand_sub_.resize(nsub_rows * p_.r);
      if (nsub_rows > 0 && p_.r > 0) {
        const size_t n = nsub_rows * p_.r;
        std::vector<uint8_t> buf(n * 2);
        rng.bytes(buf.data(), buf.size());
        for (size_t j = 0; j < n; ++j) {
          const uint16_t u = static_cast<uint16_t>(
              buf[2 * j] | (uint16_t(buf[2 * j + 1]) << 8));
          wrand_sub_[j] = u;
          wrand_[j] = F.of_scalar(u);
        }
      }
      if (p_.nwrow > nsub_rows && p_.r > 0) {
        random_row(&wrand_[nsub_rows * p_.r], (p_.nwrow - nsub_rows) * p_.r,
                   rng, F);
      }
    } else if constexpr (Field::kCharacteristicTwo) {
      // Batch all subfield witness blinding draws into one rng.bytes() call.
      if (nsub_rows > 0 && p_.r > 0) {
        random_subfield_row(wrand_.data(), nsub_rows * p_.r, rng, F);
      }
      if (p_.nwrow > nsub_rows && p_.r > 0) {
        random_row(&wrand_[nsub_rows * p_.r], (p_.nwrow - nsub_rows) * p_.r,
                   rng, F);
      }
    } else {
      for (size_t i = 0; i < p_.nwrow; ++i) {
        if (i < nsub_rows) {
          random_subfield_row(&wrand_[i * p_.r], p_.r, rng, F);
        } else {
          random_row(&wrand_[i * p_.r], p_.r, rng, F);
        }
      }
    }

    for (size_t i = 0; i < p_.nwrow; ++i) {
      if (full_index_[i] != kBits) {
        Elt *out = &wfull_[full_index_[i] * p_.w];
        Blas<Field>::clear(p_.w, out, 1, F);
        size_t max_col = std::min(p_.w, p_.nw - i * p_.w);
        for (size_t j = 0; j < max_col; ++j) out[j] = W[i * p_.w + j];
      }
    }
  }

  template <class Witness>
  void layout_quadratic_rows(const Witness &W,
                             const LigeroQuadraticConstraint lqc[/*nq*/],
                             const InterpolatorFactory &interpolator,
                             RandomEngine &rng, const Field &F) {
    const auto interp = interpolator.make(p_.block, p_.block_enc);

    // copy the multiplicand witnesses into the quadratic rows
    size_t iqx = p_.iq;
    size_t iqy = iqx + p_.nqtriples;
    size_t iqz = iqy + p_.nqtriples;

    for (size_t i = 0; i < p_.nqtriples; ++i) {
      random_row(special_row(iqx + i), p_.r, rng, F);
      random_row(special_row(iqy + i), p_.r, rng, F);
      random_row(special_row(iqz + i), p_.r, rng, F);

      // clear everything first, then overwrite the witnesses that
      // actually exist
      Blas<Field>::clear(p_.w, &tableau_at(iqx + i, p_.r), 1, F);
      Blas<Field>::clear(p_.w, &tableau_at(iqy + i, p_.r), 1, F);
      Blas<Field>::clear(p_.w, &tableau_at(iqz + i, p_.r), 1, F);

      for (size_t j = 0; j < p_.w && j + i * p_.w < p_.nq; ++j) {
        const auto *l = &lqc[j + i * p_.w];
        check(l->x < p_.nw, "l->x < p_.nw");
        check(l->y < p_.nw, "l->y < p_.nw");
        check(l->z < p_.nw, "l->z < p_.nw");
        check(W[l->z] == F.mulf(W[l->x], W[l->y]),
              "invalid quadratic constraints");
        tableau_at(iqx + i, j + p_.r) = W[l->x];
        tableau_at(iqy + i, j + p_.r) = W[l->y];
        tableau_at(iqz + i, j + p_.r) = W[l->z];
      }
      interp->interpolate(special_row(iqx + i));
      interp->interpolate(special_row(iqy + i));
      interp->interpolate(special_row(iqz + i));
    }
  }

  template <class Witness>
  void layout(const Witness &W, size_t subfield_boundary,
              const LigeroQuadraticConstraint lqc[/*nq*/],
              const InterpolatorFactory &interpolator, RandomEngine &rng,
              const Field &F) {
    field_ = &F;
    layout_blinding_rows(interpolator, rng, F);
    layout_witness_rows(W, subfield_boundary, rng, F);
    layout_quadratic_rows(W, lqc, interpolator, rng, F);
  }

  void low_degree_proof(Elt y[/*block*/], const Elt u_ldt[/*nwqrow*/],
                        const Field &F) {
    // ILDT blinding row with coefficient 1
    Blas<Field>::copy(p_.block, y, 1, special_row(p_.ildt), 1);

    // all witness and quadratic rows with coefficient u_ldt[]; the first
    // BLOCK elements of a witness row are its input.
    const Elt zero = F.zero();
    std::vector<typename BaseAccType<Field>::type> r_acc;
    if constexpr (HasBaseAcc<Field>::value) {
      r_acc.assign(p_.r, F.base_acc());
    }
    for (size_t i = 0; i < p_.nwqrow; ++i) {
      if (is_witness_row(i + p_.iw)) {
        const Elt &u = u_ldt[i];
        const Elt *wr = &wrand_[i * p_.r];
        if constexpr (HasBaseAcc<Field>::value) {
          if (i < nsub_rows_) {
            for (size_t j = 0; j < p_.r; ++j) {
              F.mac_base(r_acc[j], u, wr[j].e[0]);
            }
          } else {
            Blas<Field>::axpy(p_.r, y, 1, u, wr, 1, F);
          }
        } else {
          Blas<Field>::axpy(p_.r, y, 1, u, wr, 1, F);
        }
        if (full_index_[i] == kBits) {
          const uint64_t *b = &wbits_[i * words_];
          const Elt add[2] = {zero, u};
          for (size_t j = 0; j < p_.w; ++j) {
            F.add(y[p_.r + j], add[(b[j / 64] >> (j % 64)) & 1]);
          }
        } else {
          const Elt *x = &wfull_[full_index_[i] * p_.w];
          Blas<Field>::axpy(p_.w, y + p_.r, 1, u, x, 1, F);
        }
      } else {
        Blas<Field>::axpy(p_.block, y, 1, u_ldt[i], special_row(i + p_.iw), 1,
                          F);
      }
    }
    if constexpr (HasBaseAcc<Field>::value) {
      for (size_t j = 0; j < p_.r; ++j) {
        F.add(y[j], F.reduce_base(r_acc[j]));
      }
    }
  }

  void dot_proof(Elt y[/*dblock*/], const LigeroRows<Field> &rows,
                 const InterpolatorFactory &interpolator, const Field &F) {
    const auto interpA = interpolator.make(p_.block, p_.dblock);

    // IDOT blinding row with coefficient 1
    Blas<Field>::copy(p_.dblock, y, 1, special_row(p_.idot), 1);

    const Elt zero = F.zero();
    std::vector<Elt> Aext(p_.dblock);
    std::vector<Elt> buf(p_.dblock);
    const size_t tail = p_.dblock - p_.block;
    std::vector<typename BaseAccType<Field>::type> tail_acc;
    if constexpr (HasBaseAcc<Field>::value) {
      tail_acc.assign(tail, F.base_acc());
    }
    std::unique_ptr<LCH14GF16> rs16;
    std::vector<uint16_t> row16;
    if constexpr (kUseGF16) {
      if (low_memory_ && nsub_rows_ > 0) {
        rs16 = std::make_unique<LCH14GF16>(
            p_.block, p_.dblock, static_cast<uint16_t>(F.subfield_poly()));
        row16.resize(p_.dblock);
      }
    }
    for (size_t i = 0; i < p_.nwqrow; ++i) {
      LigeroCommon<Field>::layout_row(&Aext[0], p_, i, rows, F);
      interpA->interpolate(&Aext[0]);

      // Accumulate y += A \otimes W, with the witness row encoded to DBLOCK.
      // Aext[0..r) is always zero (layout_row clears it), so start at p_.r.
      if constexpr (kUseGF16) {
        if (low_memory_ && is_witness_row(i + p_.iw) && i < nsub_rows_) {
          witness_input_gf16(i, row16.data(), F);
          rs16->interpolate(row16.data());
          if (full_index_[i] == kBits) {
            const uint64_t *b = &wbits_[i * words_];
            for (size_t j = 0; j < p_.w; ++j) {
              const Elt pick[2] = {zero, Aext[p_.r + j]};
              F.add(y[p_.r + j], pick[(b[j / 64] >> (j % 64)) & 1]);
            }
          } else {
            const Elt *wf = &wfull_[full_index_[i] * p_.w];
            Blas<Field>::vaxpy(p_.w, &y[p_.r], 1, &Aext[p_.r], 1, wf, 1, F);
          }
          if constexpr (HasBaseAcc<Field>::value) {
            const auto &B = F.base_field();
            for (size_t j = 0; j < tail; ++j) {
              F.mac_base(tail_acc[j], Aext[p_.block + j],
                         B.of_scalar(row16[p_.block + j]));
            }
          } else {
            for (size_t j = 0; j < tail; ++j) {
              F.add(y[p_.block + j],
                    F.mulf(Aext[p_.block + j], F.of_scalar(row16[p_.block + j])));
            }
          }
          continue;
        }
      }
      const Elt *row = row_at(i + p_.iw, &buf[0], *interpA);
      if (is_witness_row(i + p_.iw)) {
        if (full_index_[i] == kBits) {
          const uint64_t *b = &wbits_[i * words_];
          for (size_t j = 0; j < p_.w; ++j) {
            const Elt pick[2] = {zero, Aext[p_.r + j]};
            F.add(y[p_.r + j], pick[(b[j / 64] >> (j % 64)) & 1]);
          }
        } else {
          Blas<Field>::vaxpy(p_.w, &y[p_.r], 1, &Aext[p_.r], 1, &row[p_.r], 1,
                             F);
        }
        if constexpr (HasBaseAcc<Field>::value) {
          if (i < nsub_rows_) {
            for (size_t j = 0; j < tail; ++j) {
              F.mac_base(tail_acc[j], Aext[p_.block + j],
                         row[p_.block + j].e[0]);
            }
          } else {
            Blas<Field>::vaxpy(tail, &y[p_.block], 1, &Aext[p_.block], 1,
                               &row[p_.block], 1, F);
          }
        } else {
          Blas<Field>::vaxpy(tail, &y[p_.block], 1, &Aext[p_.block], 1,
                             &row[p_.block], 1, F);
        }
      } else {
        Blas<Field>::vaxpy(p_.dblock - p_.r, &y[p_.r], 1, &Aext[p_.r], 1,
                           &row[p_.r], 1, F);
      }
    }
    if constexpr (HasBaseAcc<Field>::value) {
      for (size_t j = 0; j < tail; ++j) {
        F.add(y[p_.block + j], F.reduce_base(tail_acc[j]));
      }
    }
  }

  void quadratic_proof(Elt y0[/*r*/], Elt y2[/*dblock - block*/],
                       const Elt u_quad[/*nqtriples*/], const Field &F) {
    std::vector<Elt> y(p_.dblock);
    std::vector<Elt> tmp(p_.dblock);

    // IQUAD blinding row with coefficient 1
    Blas<Field>::copy(p_.dblock, &y[0], 1, special_row(p_.iquad), 1);

    size_t iqx = p_.iq;
    size_t iqy = iqx + p_.nqtriples;
    size_t iqz = iqy + p_.nqtriples;

    for (size_t i = 0; i < p_.nqtriples; ++i) {
      // y += u_quad[i] * (z[i] - x[i] * y[i])

      // tmp = z[i]
      Blas<Field>::copy(p_.dblock, &tmp[0], 1, special_row(iqz + i), 1);

      // tmp -= x[i] \otimes y[i]
      Blas<Field>::vymax(p_.dblock, &tmp[0], 1, special_row(iqx + i), 1,
                         special_row(iqy + i), 1, F);

      // y += u_quad[i] * tmp
      Blas<Field>::axpy(p_.dblock, &y[0], 1, u_quad[i], &tmp[0], 1, F);
    }

    // sanity check: the W part of Y is zero
    bool ok = Blas<Field>::equal0(p_.w, &y[p_.r], 1, F);
    check(ok, "W part is nonzero");

    // extract the first and last parts
    Blas<Field>::copy(p_.r, y0, 1, &y[0], 1);
    Blas<Field>::copy(p_.dblock - p_.block, y2, 1, &y[p_.block], 1);
  }

  void compute_req(LigeroProof<Field, Crypto> &proof,
                   const size_t idx[/*nreq*/],
                   const InterpolatorFactory &interpolator) {
    const auto interp = interpolator.make(p_.block, p_.block_enc);
    std::vector<size_t> pos(p_.nreq);
    for (size_t j = 0; j < p_.nreq; ++j) pos[j] = p_.dblock + idx[j];
    std::unique_ptr<LCH14GF16> rs16;
    std::vector<uint16_t> in16, out16;
    if constexpr (kUseGF16) {
      if (low_memory_ && nsub_rows_ > 0) {
        rs16 = std::make_unique<LCH14GF16>(
            p_.block, p_.block_enc,
            static_cast<uint16_t>(field_->subfield_poly()));
        in16.resize(p_.block);
        out16.resize(p_.nreq);
      }
    }
    std::vector<Elt> buf(p_.block_enc);
    for (size_t i = 0; i < p_.nrow; ++i) {
      if constexpr (kUseGF16) {
        if (low_memory_ && is_witness_row(i) && (i - p_.iw) < nsub_rows_) {
          witness_input_gf16(i - p_.iw, in16.data(), *field_);
          rs16->interpolate_at(in16.data(), p_.nreq, pos.data(), out16.data());
          Elt *dst = &proof.req_at(i, 0);
          for (size_t j = 0; j < p_.nreq; ++j) {
            dst[j] = field_->of_scalar(out16[j]);
          }
          continue;
        }
      }
      const Elt *row = row_at(i, &buf[0], *interp);
      Blas<Field>::gather(p_.nreq, &proof.req_at(i, 0), row + p_.dblock, idx);
    }
  }

  template <class Fld, bool = HasBaseAcc<Fld>::value>
  struct BaseAccType {
    using type = char;
  };
  template <class Fld>
  struct BaseAccType<Fld, true> {
    using type = typename Fld::BaseAcc;
  };

  static constexpr size_t kBits = ~size_t(0);

  const LigeroParam<Field> p_; /* safer to make copy */
  const bool low_memory_;
  MerkleCommitmentT<Crypto> mc_;
  const Field *field_ = nullptr;  // set by layout(); outlives the prover
  size_t nsub_rows_ = 0;          // witness rows with all inputs in subfield
  // The encoded blinding rows, then the encoded quadratic rows.
  std::vector<Elt> special_ /*[iw + nrow - iq, block_enc]*/;
  // The encoded witness rows; empty with LOW_MEMORY.
  std::vector<Elt> wenc_ /*[nwrow, block_enc]*/;
  std::vector<Elt> wrand_ /*[nwrow, r]*/;
  std::vector<uint16_t> wrand_sub_ /*[nsub_rows_, r]*/;
  size_t words_; /* 64-bit words per row */
  std::vector<size_t> full_index_; /*[nwrow] kBits, or the full row index */
  std::vector<uint64_t> wbits_ /*[nwrow, words_]*/;
  std::vector<Elt> wfull_ /*[full rows, w]*/;
};
}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_LIGERO_LIGERO_PROVER_H_
