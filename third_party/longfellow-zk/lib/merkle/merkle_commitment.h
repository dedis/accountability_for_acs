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

#ifndef PRIVACY_PROOFS_ZK_LIB_MERKLE_MERKLE_COMMITMENT_H_
#define PRIVACY_PROOFS_ZK_LIB_MERKLE_MERKLE_COMMITMENT_H_

#include <stddef.h>
#include <stdint.h>

#include <cstring>
#include <functional>
#include <vector>

#include "merkle/merkle_tree.h"
#include "random/random.h"
#include "util/crypto.h"
#include "util/panic.h"

namespace proofs {

template <class Crypto = DefaultCrypto>
struct MerkleNonceT {
  static constexpr size_t kLength = Crypto::kDigestSize;
  uint8_t bytes[kLength];
};

using MerkleNonce = MerkleNonceT<DefaultCrypto>;

template <class Crypto = DefaultCrypto>
struct MerkleProofT {
  explicit MerkleProofT(size_t nreq) : nonce(nreq), path() {}

  std::vector<MerkleNonceT<Crypto>> nonce;  // [nreq]
  std::vector<DigestT<Crypto>> path;        // variable size, but < nreq * mt_pathlen
};

using MerkleProof = MerkleProofT<DefaultCrypto>;

inline size_t merkle_commitment_len(size_t n) { return merkle_tree_len(n); }

// prover-side
template <class Crypto = DefaultCrypto>
class MerkleCommitmentT {
 public:
  using HashType = typename Crypto::Hash;
  using DigestType = DigestT<Crypto>;
  using NonceType = MerkleNonceT<Crypto>;
  using ProofType = MerkleProofT<Crypto>;

  explicit MerkleCommitmentT(size_t n) : n_(n), mt_(n), nonce_(n) {}

  DigestType commit(const std::function<void(size_t, HashType &)> &updhash,
                    RandomEngine &rng) {
    draw_nonces(rng);
    for (size_t i = 0; i < n_; ++i) {
      HashType sha;
      sha.Update(nonce_[i].bytes, NonceType::kLength);
      updhash(i, sha);

      DigestType dig;
      sha.DigestData(dig.data);
      mt_.set_leaf(i, dig);
    }

    return mt_.build_tree();
  }

  // For a caller that hashes the leaves itself (not upstream): draw the
  // nonces as commit() does, hash leaf i as H(nonce[i] || ...), then
  // commit_leaves().
  const std::vector<NonceType> &draw_nonces(RandomEngine &rng) {
    static_assert(sizeof(NonceType) == NonceType::kLength,
                  "MerkleNonceT must have no padding");
    if (n_ > 0) {
      rng.bytes(nonce_[0].bytes, n_ * NonceType::kLength);
    }
    return nonce_;
  }

  DigestType commit_leaves(const std::vector<DigestType> &leaves) {
    check(leaves.size() == n_, "one leaf per column");
    for (size_t i = 0; i < n_; ++i) mt_.set_leaf(i, leaves[i]);
    return mt_.build_tree();
  }

  void open(ProofType &proof, const size_t pos[/*np*/], size_t np) {
    // fill in the nonces of the opening
    for (size_t i = 0; i < np; ++i) {
      proof.nonce[i] = nonce_[pos[i]];
    }

    (void)mt_.generate_compressed_proof(proof.path, pos, np);
  }

 private:
  size_t n_;
  MerkleTreeT<Crypto> mt_;
  std::vector<NonceType> nonce_;
};

using MerkleCommitment = MerkleCommitmentT<DefaultCrypto>;

// Declare a class for symmetry, but this class is never instantiated
template <class Crypto = DefaultCrypto>
class MerkleCommitmentVerifierT {
 public:
  using HashType = typename Crypto::Hash;
  using DigestType = DigestT<Crypto>;
  using NonceType = MerkleNonceT<Crypto>;
  using ProofType = MerkleProofT<Crypto>;

  static bool verify(size_t n, const DigestType &root, const ProofType &proof,
                     const size_t pos[/*nreq*/], size_t nreq,
                     const std::function<void(size_t, HashType &)> &updhash) {
    // Assemble the expected leaf values
    std::vector<DigestType> leaves(nreq);
    for (size_t r = 0; r < nreq; ++r) {
      HashType sha;
      sha.Update(proof.nonce[r].bytes, NonceType::kLength);
      updhash(r, sha);
      sha.DigestData(leaves[r].data);
    }

    MerkleTreeVerifierT<Crypto> mtv(n, root);
    return mtv.verify_compressed_proof(proof.path.data(), proof.path.size(),
                                       leaves.data(), pos, nreq);
  }
};

using MerkleCommitmentVerifier = MerkleCommitmentVerifierT<DefaultCrypto>;

}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_MERKLE_MERKLE_COMMITMENT_H_
