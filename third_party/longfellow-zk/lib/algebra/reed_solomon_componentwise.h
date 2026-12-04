// Reed-Solomon encoding over an extension field whose evaluation points lie
// in the base field (not upstream): each of the kDegree base coordinates of
// the message is encoded with the base-field code. This generalizes
// ReedSolomonExtension6 to any extension with the interface of Fp24Ext or
// GF2_128Ext (kDegree, BaseField, Elt::e).

#ifndef PRIVACY_PROOFS_ZK_LIB_ALGEBRA_REED_SOLOMON_COMPONENTWISE_H_
#define PRIVACY_PROOFS_ZK_LIB_ALGEBRA_REED_SOLOMON_COMPONENTWISE_H_

#include <stddef.h>

#include <memory>
#include <type_traits>
#include <utility>
#include <vector>

#include "util/panic.h"

namespace proofs {

template <class T, class = void>
struct IsLCH14Interpolator : std::false_type {};
template <class T>
struct IsLCH14Interpolator<T, std::void_t<decltype(T::kIsLCH14)>>
    : std::bool_constant<T::kIsLCH14> {};

template <class ExtField, class BaseRSFactory>
class ComponentwiseReedSolomon {
  using Elt = typename ExtField::Elt;
  using BaseElt = typename ExtField::BaseField::Elt;
  using BaseRS = typename decltype(std::declval<const BaseRSFactory&>().make(
      1, 1))::element_type;

 public:
  static constexpr bool kIsLCH14 = IsLCH14Interpolator<BaseRS>::value;

  // N points go in, M points come out (including the N points).
  ComponentwiseReedSolomon(size_t n, size_t m, const BaseRSFactory& base)
      : n_(n), m_(m), rs_(base.make(n, m)), t_(m) {
    if constexpr (kIsLCH14) {
      c_ext_.resize(rs_->fftn());
      work_ext_.resize(rs_->fftn());
    }
  }

  // Given Y[0, N), fills Y[N, M). Not thread safe: uses one buffer. The code
  // is linear: a coordinate that is zero in Y[0, N) (the coordinates 1 to
  // kDegree - 1 of a message in the base field) is zero in Y[N, M), without
  // encoding. When all coordinates are active on an LCH14 base code, encodes
  // all kDegree coordinates in lockstep sharing base-field twiddles.
  void interpolate(Elt y[/*m*/]) const {
    const BaseElt zero{};  // Fp24 and GF2_128 elements start at zero
    if constexpr (kIsLCH14) {
      bool any_hi = false;
      for (size_t i = 0; i < n_ && !any_hi; ++i) {
        for (size_t d = 1; d < ExtField::kDegree; ++d) {
          if (y[i].e[d] != zero) {
            any_hi = true;
            break;
          }
        }
      }
      if (any_hi) {
        rs_->template interpolate_ext<Elt, ExtField::kDegree>(
            y, c_ext_.data(), work_ext_.data());
        return;
      }
      // Subfield/base-only message: only coordinate 0 is nonzero.
      bool is_zero = true;
      for (size_t i = 0; i < n_; ++i) {
        t_[i] = y[i].e[0];
        is_zero &= t_[i] == zero;
      }
      if (is_zero) {
        for (size_t i = n_; i < m_; ++i) y[i] = Elt{};
      } else {
        rs_->interpolate(&t_[0]);
        for (size_t i = n_; i < m_; ++i) {
          y[i].e[0] = t_[i];
          for (size_t d = 1; d < ExtField::kDegree; ++d) y[i].e[d] = zero;
        }
      }
      return;
    }
    for (size_t d = 0; d < ExtField::kDegree; ++d) {
      bool is_zero = true;
      for (size_t i = 0; i < n_; ++i) {
        t_[i] = y[i].e[d];
        is_zero &= t_[i] == zero;
      }
      if (is_zero) {
        for (size_t i = n_; i < m_; ++i) y[i].e[d] = zero;
        continue;
      }
      rs_->interpolate(&t_[0]);
      for (size_t i = n_; i < m_; ++i) y[i].e[d] = t_[i];
    }
  }

  // interpolate() at the outputs POS[t] (n <= POS[t] < m) only, into OUT[t]
  // (not upstream), when the base code is that of ReedSolomon (binom(),
  // leading(), inverse()): OUT[t] = leading(k) sum_j binom(j) Y[j]
  // inverse(k - j) for k = POS[t], about NPOS N products by base elements
  // summed before their reduction (ExtField::Acc), instead of an encoding of
  // every coordinate (ExtField::mac_backward). The same values.
  template <class B = BaseRS,
            class = decltype(std::declval<const B&>().binom(0)),
            class E = ExtField, class = decltype(std::declval<const E&>().acc())>
  void interpolate_at(const Elt y[/*n*/], size_t npos, const size_t pos[],
                      Elt out[/*npos*/], const ExtField& F) const {
    std::vector<Elt> x(n_);
    for (size_t j = 0; j < n_; ++j) x[j] = F.mulf(y[j], rs_->binom(j));
    for (size_t t = 0; t < npos; ++t) {
      const size_t k = pos[t];
      check(k >= n_ && k < m_, "interpolate_at: position out of range");
      auto acc = F.acc();
      F.mac_backward(acc, &x[0], &rs_->inverse(k), n_);
      out[t] = F.mulf(F.reduce(acc), rs_->leading(k));
    }
  }

  // Pruned LCH14 interpolate_at() when the base code is LCH14ReedSolomon.
  template <class B = BaseRS,
            std::enable_if_t<IsLCH14Interpolator<B>::value, int> = 0>
  void interpolate_at(const Elt y[/*n*/], size_t npos, const size_t pos[],
                      Elt out[/*npos*/], const ExtField& F) const {
    const BaseElt zero{};
    bool any_hi = false;
    for (size_t i = 0; i < n_ && !any_hi; ++i) {
      for (size_t d = 1; d < ExtField::kDegree; ++d) {
        if (y[i].e[d] != zero) {
          any_hi = true;
          break;
        }
      }
    }
    if (any_hi) {
      rs_->template interpolate_ext_at<Elt, ExtField::kDegree>(
          y, npos, pos, out, c_ext_.data(), work_ext_.data());
      return;
    }
    bool is_zero = true;
    for (size_t i = 0; i < n_; ++i) {
      t_[i] = y[i].e[0];
      is_zero &= t_[i] == zero;
    }
    if (is_zero) {
      for (size_t t = 0; t < npos; ++t) out[t] = Elt{};
      return;
    }
    t_out_.resize(npos);
    rs_->interpolate_at(t_.data(), npos, pos, t_out_.data(), F.base_field());
    for (size_t t = 0; t < npos; ++t) {
      out[t].e[0] = t_out_[t];
      for (size_t d = 1; d < ExtField::kDegree; ++d) out[t].e[d] = zero;
    }
  }

 private:
  const size_t n_, m_;
  const decltype(std::declval<const BaseRSFactory&>().make(1, 1)) rs_;
  mutable std::vector<BaseElt> t_;
  mutable std::vector<BaseElt> t_out_;
  mutable std::vector<Elt> c_ext_;
  mutable std::vector<Elt> work_ext_;
};

template <class ExtField, class BaseRSFactory>
class ComponentwiseReedSolomonFactory {
 public:
  explicit ComponentwiseReedSolomonFactory(const BaseRSFactory& base)
      : base_(base) {}

  std::unique_ptr<ComponentwiseReedSolomon<ExtField, BaseRSFactory>> make(
      size_t n, size_t m) const {
    return std::make_unique<ComponentwiseReedSolomon<ExtField, BaseRSFactory>>(
        n, m, base_);
  }

 private:
  const BaseRSFactory& base_;
};

}  // namespace proofs

#endif  // PRIVACY_PROOFS_ZK_LIB_ALGEBRA_REED_SOLOMON_COMPONENTWISE_H_
