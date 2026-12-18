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

#ifndef PRIVACY_PROOFS_ZK_LIB_RANDOM_SECURE_RANDOM_ENGINE_H_
#define PRIVACY_PROOFS_ZK_LIB_RANDOM_SECURE_RANDOM_ENGINE_H_

#include <stdlib.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "openssl/crypto.h"
#include "random/random.h"
#include "util/crypto.h"

namespace proofs {

// SecureRandomEngine is a RandomEngine that uses OpenSSL, buffering 4 KB per
// CSPRNG call to avoid per-element DRBG lock/rekey overhead (not upstream).
class SecureRandomEngine : public RandomEngine {
 public:
  SecureRandomEngine() = default;
  ~SecureRandomEngine() override { OPENSSL_cleanse(buf_, sizeof(buf_)); }
  SecureRandomEngine(const SecureRandomEngine&) = delete;
  SecureRandomEngine& operator=(const SecureRandomEngine&) = delete;

  void bytes(uint8_t* out, size_t n) override {
    while (n > 0) {
      if (pos_ == kBufSize) {
        if (n >= kBufSize) {
          rand_bytes(out, n);
          return;
        }
        rand_bytes(buf_, kBufSize);
        pos_ = 0;
      }
      const size_t avail = kBufSize - pos_;
      const size_t take = n < avail ? n : avail;
      std::memcpy(out, buf_ + pos_, take);
      pos_ += take;
      out += take;
      n -= take;
    }
  }

 private:
  static constexpr size_t kBufSize = 4096;
  uint8_t buf_[kBufSize];
  size_t pos_ = kBufSize;
};

}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_RANDOM_SECURE_RANDOM_ENGINE_H_
