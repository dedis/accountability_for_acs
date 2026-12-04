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

#ifndef PRIVACY_PROOFS_ZK_LIB_GF2K_LCH14_REED_SOLOMON_H_
#define PRIVACY_PROOFS_ZK_LIB_GF2K_LCH14_REED_SOLOMON_H_

#include <stdio.h>

#include <algorithm>
#include <memory>
#include <vector>

#include "gf2k/lch14.h"

namespace proofs {

template <class Field>
class LCH14ReedSolomon {
  using Elt = typename Field::Elt;

  // only works in binary fields
  static_assert(Field::kCharacteristicTwo);

 public:
  static constexpr bool kIsLCH14 = true;

  // We interpolate N points, assumed to be the evaluations at
  // F.of_scalar(i), 0 <= i < N, of a polynomial of degree <N, to M
  // points 0 <= i < M.  (Thus, the M points include the N points
  // we started with.)
  LCH14ReedSolomon(size_t n, size_t m, const Field& F)
      : f_(F), n_(n), m_(m), fft_(F) {
    l_ = 0;
    fftn_ = 1;
    while (fftn_ < n_) {
      fftn_ <<= 1;
      ++l_;
    }
    ncosets_ = m_ == 0 ? 0 : (m_ + fftn_ - 1) / fftn_;
    plan_stride_ = fftn_ - 1;
    if (ncosets_ > 1 && plan_stride_ > 0) {
      coset_tw_.resize((ncosets_ - 1) * plan_stride_);
      for (size_t coset = 1; coset < ncosets_; ++coset) {
        Elt* plan = &coset_tw_[(coset - 1) * plan_stride_];
        for (size_t i = 0; i < l_; ++i) {
          const size_t off = (size_t(1) << (l_ - 1 - i)) - 1;
          fft_.twiddles(i, l_, coset << l_, plan + off);
        }
      }
    }
    c_.resize(fftn_);
    work_.resize(fftn_);
    tw_.resize(fft_.ntwiddles(l_));
  }

  // Y[i] is expected to be defined for 0 <= i < N, and this
  // routine fills it for 0 <= i < M. Not thread safe: reuses scratch buffers.
  void interpolate(Elt y[/*m*/]) const {
    if (m_ <= n_) return;
    const Elt zero = f_.zero();

    for (size_t i = 0; i < n_; ++i) c_[i] = y[i];
    for (size_t i = n_; i < fftn_; ++i) c_[i] = zero;
    fft_.BidirectionalFFT_with_tw(l_, /*k=*/n_, c_.data(), tw_.data());

    for (size_t i = n_; i < std::min(m_, fftn_); ++i) y[i] = c_[i];
    if (m_ <= fftn_) return;
    for (size_t i = n_; i < fftn_; ++i) c_[i] = zero;

    for (size_t coset = 1; coset < ncosets_; ++coset) {
      const size_t b = coset << l_;
      const Elt* plan =
          plan_stride_ > 0 ? &coset_tw_[(coset - 1) * plan_stride_] : nullptr;
      if (b + fftn_ <= m_) {
        for (size_t i = 0; i < n_; ++i) y[i + b] = c_[i];
        for (size_t i = n_; i < fftn_; ++i) y[i + b] = zero;
        fft_.FFT_plan(l_, plan, n_, &y[b]);
      } else {
        for (size_t i = 0; i < n_; ++i) work_[i] = c_[i];
        for (size_t i = n_; i < fftn_; ++i) work_[i] = zero;
        fft_.FFT_plan(l_, plan, n_, work_.data());
        for (size_t i = 0; i + b < m_; ++i) y[i + b] = work_[i];
      }
    }
  }

  // Evaluates the interpolation of y[0..n_-1] at positions pos[0..npos-1] only,
  // using a pruned LCH14 FFT per active coset.
  void interpolate_at(const Elt y[/*n*/], size_t npos, const size_t pos[],
                      Elt out[/*npos*/], const Field&) const {
    if (npos == 0) return;
    const Elt zero = f_.zero();
    for (size_t i = 0; i < n_; ++i) c_[i] = y[i];
    for (size_t i = n_; i < fftn_; ++i) c_[i] = zero;
    fft_.BidirectionalFFT_with_tw(l_, /*k=*/n_, c_.data(), tw_.data());

    bool need_other = false;
    for (size_t t = 0; t < npos; ++t) {
      const size_t k = pos[t];
      check(k < m_, "interpolate_at: position out of range");
      if (k < n_) {
        out[t] = y[k];
      } else if (k < fftn_) {
        out[t] = c_[k];
      } else {
        need_other = true;
      }
    }
    if (!need_other) return;
    for (size_t i = n_; i < fftn_; ++i) c_[i] = zero;

    const size_t mask = fftn_ - 1;
    offs_.clear();
    for (size_t coset = 1; coset < ncosets_; ++coset) {
      offs_.clear();
      for (size_t t = 0; t < npos; ++t) {
        if ((pos[t] >> l_) == coset) offs_.push_back(pos[t] & mask);
      }
      if (offs_.empty()) continue;
      std::sort(offs_.begin(), offs_.end());
      offs_.erase(std::unique(offs_.begin(), offs_.end()), offs_.end());

      for (size_t i = 0; i < n_; ++i) work_[i] = c_[i];
      for (size_t i = n_; i < fftn_; ++i) work_[i] = zero;
      const Elt* plan =
          plan_stride_ > 0 ? &coset_tw_[(coset - 1) * plan_stride_] : nullptr;
      fft_.FFT_pruned(l_, plan, n_, work_.data(), offs_);
      for (size_t t = 0; t < npos; ++t) {
        if ((pos[t] >> l_) == coset) out[t] = work_[pos[t] & mask];
      }
    }
  }

  size_t fftn() const { return fftn_; }

  // Lockstep D-coordinate interpolation for extension fields (ExtElt::e[0..D-1]),
  // using caller-supplied scratch buffers c_buf[fftn_] and work_buf[fftn_].
  template <class ExtElt, size_t D>
  void interpolate_ext(ExtElt y[/*m*/], ExtElt c_buf[],
                       ExtElt work_buf[]) const {
    if (m_ <= n_) return;
    const ExtElt zero{};
    for (size_t i = 0; i < n_; ++i) c_buf[i] = y[i];
    for (size_t i = n_; i < fftn_; ++i) c_buf[i] = zero;
    fft_.template BidirectionalFFT_ext<ExtElt, D>(l_, n_, c_buf, tw_.data());

    for (size_t i = n_; i < std::min(m_, fftn_); ++i) y[i] = c_buf[i];
    if (m_ <= fftn_) return;
    for (size_t i = n_; i < fftn_; ++i) c_buf[i] = zero;

    for (size_t coset = 1; coset < ncosets_; ++coset) {
      const size_t b = coset << l_;
      const Elt* plan =
          plan_stride_ > 0 ? &coset_tw_[(coset - 1) * plan_stride_] : nullptr;
      if (b + fftn_ <= m_) {
        for (size_t i = 0; i < n_; ++i) y[i + b] = c_buf[i];
        for (size_t i = n_; i < fftn_; ++i) y[i + b] = zero;
        fft_.template FFT_plan_ext<ExtElt, D>(l_, plan, n_, &y[b]);
      } else {
        for (size_t i = 0; i < n_; ++i) work_buf[i] = c_buf[i];
        for (size_t i = n_; i < fftn_; ++i) work_buf[i] = zero;
        fft_.template FFT_plan_ext<ExtElt, D>(l_, plan, n_, work_buf);
        for (size_t i = 0; i + b < m_; ++i) y[i + b] = work_buf[i];
      }
    }
  }

  template <class ExtElt, size_t D>
  void interpolate_ext_at(const ExtElt y[/*n*/], size_t npos,
                          const size_t pos[], ExtElt out[/*npos*/],
                          ExtElt c_buf[], ExtElt work_buf[]) const {
    if (npos == 0) return;
    const ExtElt zero{};
    for (size_t i = 0; i < n_; ++i) c_buf[i] = y[i];
    for (size_t i = n_; i < fftn_; ++i) c_buf[i] = zero;
    fft_.template BidirectionalFFT_ext<ExtElt, D>(l_, n_, c_buf, tw_.data());

    bool need_other = false;
    for (size_t t = 0; t < npos; ++t) {
      const size_t k = pos[t];
      check(k < m_, "interpolate_at: position out of range");
      if (k < n_) {
        out[t] = y[k];
      } else if (k < fftn_) {
        out[t] = c_buf[k];
      } else {
        need_other = true;
      }
    }
    if (!need_other) return;
    for (size_t i = n_; i < fftn_; ++i) c_buf[i] = zero;

    const size_t mask = fftn_ - 1;
    for (size_t coset = 1; coset < ncosets_; ++coset) {
      offs_.clear();
      for (size_t t = 0; t < npos; ++t) {
        if ((pos[t] >> l_) == coset) offs_.push_back(pos[t] & mask);
      }
      if (offs_.empty()) continue;
      std::sort(offs_.begin(), offs_.end());
      offs_.erase(std::unique(offs_.begin(), offs_.end()), offs_.end());

      for (size_t i = 0; i < n_; ++i) work_buf[i] = c_buf[i];
      for (size_t i = n_; i < fftn_; ++i) work_buf[i] = zero;
      const Elt* plan =
          plan_stride_ > 0 ? &coset_tw_[(coset - 1) * plan_stride_] : nullptr;
      fft_.template FFT_pruned_ext<ExtElt, D>(l_, plan, n_, work_buf, offs_);
      for (size_t t = 0; t < npos; ++t) {
        if ((pos[t] >> l_) == coset) out[t] = work_buf[pos[t] & mask];
      }
    }
  }

 private:
  const Field& f_;
  size_t n_;
  size_t m_;
  size_t l_ = 0;
  size_t fftn_ = 1;
  size_t ncosets_ = 0;
  size_t plan_stride_ = 0;
  LCH14<Field> fft_;
  std::vector<Elt> coset_tw_;
  mutable std::vector<Elt> c_;
  mutable std::vector<Elt> work_;
  mutable std::vector<Elt> tw_;
  mutable std::vector<size_t> offs_;
};

template <class Field>
class LCH14ReedSolomonFactory {
 public:
  explicit LCH14ReedSolomonFactory(const Field& f) : f_(f) {}

  std::unique_ptr<LCH14ReedSolomon<Field>> make(size_t n, size_t m) const {
    return std::make_unique<LCH14ReedSolomon<Field>>(n, m, f_);
  }

 private:
  const Field& f_;
};

}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_GF2K_LCH14_REED_SOLOMON_H_
