/*
 * ML-KEM Polynomial Adapter
 *
 * (C) 2021-2024 Jack Lloyd
 * (C) 2021-2022 Manuel Glaser and Michael Boric, Rohde & Schwarz Cybersecurity
 * (C) 2021-2022 René Meusel and Hannes Rantzsch, neXenio GmbH
 * (C) 2024 René Meusel, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_ML_KEM_POLYNOMIAL_H_
#define BOTAN_ML_KEM_POLYNOMIAL_H_

#include <botan/internal/ml_kem_constants.h>
#include <botan/internal/pqcrystals.h>

#if defined(BOTAN_HAS_ML_KEM_NTT_AVX2)
   #include <botan/internal/cpuid.h>
   #include <botan/internal/ml_kem_avx2.h>
#endif

#if defined(BOTAN_HAS_ML_KEM_NTT_NEON)
   #include <botan/internal/cpuid.h>
   #include <botan/internal/ml_kem_neon.h>
#endif

#include <type_traits>

namespace Botan {

class ML_KEM_Symmetric_Primitives_Base;

class MlKemPolyTraits final : public CRYSTALS::Trait_Base<MlKemConstants, MlKemPolyTraits> {
   private:
      friend class CRYSTALS::Trait_Base<MlKemConstants, MlKemPolyTraits>;

      constexpr static T montgomery_reduce_coefficient(T2 a) {
         const T u = static_cast<T>(static_cast<T>(a) * Q_inverse);
         auto t = static_cast<T2>(u) * Q;
         t = a - t;
         t >>= sizeof(T) * 8;
         return static_cast<T>(t);
      }

      constexpr static T barrett_reduce_coefficient(T a) {
         const T t = static_cast<T>(((BARRETT_V * a) >> 26) * Q);
         return static_cast<T>(a - t);
      }

   public:
      /// Constants shared with the SIMD kernels
      static constexpr const std::array<T, N / 2>& zeta_table() { return zetas; }

      static constexpr T q_inverse() { return Q_inverse; }

      static constexpr T inverse_ntt_scale() { return F_WITH_MONTY_SQUARED; }

      /** \name Range contracts, see CRYSTALS::Trait_Base */
      /** @{ */

      static constexpr CRYSTALS::CoeffRange ntt_range(const CRYSTALS::CoeffRange& a) {
         // Each of the 7 layers adds a product which is in (-q, q), and 8*q is less than 2^15
         a.require_within(CRYSTALS::CoeffRange::symmetric(Q - 1), "ML-KEM NTT input");
         return {0, Q};
      }

      static constexpr CRYSTALS::CoeffRange inverse_ntt_range(const CRYSTALS::CoeffRange& a) {
         a.require_within(CRYSTALS::CoeffRange::symmetric(Q), "ML-KEM inverse NTT input");
         // Either canonical, or the product of a sum of up to 4*q and a constant
         return fqmul_range({0, 4 * Q}, {0, Q}).merge({0, Q - 1});
      }

      static constexpr CRYSTALS::CoeffRange poly_pointwise_montgomery_range(const CRYSTALS::CoeffRange& a,
                                                                            const CRYSTALS::CoeffRange& b) {
         a.require_within(CRYSTALS::CoeffRange::symmetric(Q), "ML-KEM multiplication input");
         b.require_within(CRYSTALS::CoeffRange::symmetric(Q), "ML-KEM multiplication input");
         // The sum of two products which are each in (-q, q)
         return CRYSTALS::CoeffRange::symmetric(2 * (Q - 1));
      }

      static constexpr CRYSTALS::CoeffRange barrett_reduce_range(const CRYSTALS::CoeffRange& a) {
         // Negative multiples of q are reduced to q instead of 0
         return {0, (a.min() > -Q) ? Q - 1 : Q};
      }

      /** @} */

      /**
       * NIST FIPS 203, Algorithm 9 (NTT)
       *
       * Produces the result of the NTT transformation without any montgomery
       * factors in the coefficients. Zetas are pre-computed and stored in the
       * zetas array. The zeta values contain the montgomery factor 2^16 mod q.
       */
      constexpr static void ntt(std::span<T, N> p) {
#if defined(BOTAN_HAS_ML_KEM_NTT_AVX2)
         if(!std::is_constant_evaluated() && CPUID::has(CPUID::Feature::AVX2)) {
            return ML_KEM_AVX2::ntt(p);
         }
#endif
#if defined(BOTAN_HAS_ML_KEM_NTT_NEON)
         if(!std::is_constant_evaluated() && CPUID::has(CPUID::Feature::NEON)) {
            return ML_KEM_NEON::ntt(p);
         }
#endif

         for(size_t len = N / 2, i = 0; len >= 2; len /= 2) {
            for(size_t start = 0, j = 0; start < N; start = j + len) {
               const auto zeta = zetas[++i];
               for(j = start; j < start + len; ++j) {
                  const auto t = fqmul(zeta, p[j + len]);
                  p[j + len] = static_cast<T>(p[j] - t);
                  p[j] = static_cast<T>(p[j] + t);
               }
            }
         }

         barrett_reduce(p);
      }

      /**
       * NIST FIPS 203, Algorithm 10 (NTT^-1)
       *
       * The output is effectively multiplied by the montgomery parameter 2^16
       * mod q so that the input factors 2^(-16) mod q are eliminated. Note
       * that factors 2^(-16) mod q are introduced by multiplication and
       * reduction of values not in montgomery domain.
       *
       * Produces the result of the inverse NTT transformation with a montgomery
       * factor of (2^16 mod q) added (!). See above.
       */
      static constexpr void inverse_ntt(std::span<T, N> p) {
#if defined(BOTAN_HAS_ML_KEM_NTT_AVX2)
         if(!std::is_constant_evaluated() && CPUID::has(CPUID::Feature::AVX2)) {
            return ML_KEM_AVX2::inverse_ntt(p);
         }
#endif
#if defined(BOTAN_HAS_ML_KEM_NTT_NEON)
         if(!std::is_constant_evaluated() && CPUID::has(CPUID::Feature::NEON)) {
            return ML_KEM_NEON::inverse_ntt(p);
         }
#endif

         for(size_t len = 2, i = 127; len <= N / 2; len *= 2) {
            for(size_t start = 0, j = 0; start < N; start = j + len) {
               const auto zeta = zetas[i--];
               for(j = start; j < start + len; ++j) {
                  const auto t = p[j];
                  p[j] = barrett_reduce_coefficient(static_cast<T>(t + p[j + len]));
                  p[j + len] = fqmul(zeta, static_cast<T>(p[j + len] - t));
               }
            }
         }

         for(auto& c : p) {
            c = fqmul(c, F_WITH_MONTY_SQUARED);
         }
      }

      /**
       * NIST FIPS 203, Algorithms 11 (MultiplyNTTs) and 12 (BaseCaseMultiply)
       *
       * The result contains factors of 2^(-16) mod q (i.e. the inverse montgomery factor).
       * This factor is eliminated by the inverse NTT transformation, see above.
       */
      static constexpr void poly_pointwise_montgomery(std::span<T, N> result,
                                                      std::span<const T, N> lhs,
                                                      std::span<const T, N> rhs) {
#if defined(BOTAN_HAS_ML_KEM_NTT_AVX2)
         if(!std::is_constant_evaluated() && CPUID::has(CPUID::Feature::AVX2)) {
            return ML_KEM_AVX2::poly_pointwise_montgomery(result, lhs, rhs);
         }
#endif
#if defined(BOTAN_HAS_ML_KEM_NTT_NEON)
         if(!std::is_constant_evaluated() && CPUID::has(CPUID::Feature::NEON)) {
            return ML_KEM_NEON::poly_pointwise_montgomery(result, lhs, rhs);
         }
#endif

         /**
          * NIST FIPS 203, Algorithm 12 (BaseCaseMultiply)
          */
         const auto basemul = [](const auto a, const auto b, const T zeta) -> std::tuple<T, T> {
            return {static_cast<T>(fqmul(a[0], b[0]) + fqmul(fqmul(a[1], b[1]), zeta)),
                    static_cast<T>(fqmul(a[0], b[1]) + fqmul(a[1], b[0]))};
         };

         const auto Tq_elem_count = [](auto p) { return p.size() / 2; };

         const auto Tq_elem = [](auto p, size_t i) {
            if constexpr(std::is_const_v<typename decltype(p)::element_type>) {
               return std::array<T, 2>{p[2 * i], p[2 * i + 1]};
            } else {
               return std::tuple<T&, T&>{p[2 * i], p[2 * i + 1]};
            }
         };

         for(size_t i = 0; i < Tq_elem_count(result) / 2; ++i) {
            const T zeta = zetas[64 + i];
            const T nzeta = static_cast<T>(-zeta);
            Tq_elem(result, 2 * i) = basemul(Tq_elem(lhs, 2 * i), Tq_elem(rhs, 2 * i), zeta);
            Tq_elem(result, 2 * i + 1) = basemul(Tq_elem(lhs, 2 * i + 1), Tq_elem(rhs, 2 * i + 1), nzeta);
         }
      }
};

}  // namespace Botan

#endif
