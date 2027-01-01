/*
 * ML-DSA Polynomial Adapter
 *
 * (C) 2022-2023 Jack Lloyd
 * (C) 2022      Manuel Glaser - Rohde & Schwarz Cybersecurity
 * (C) 2022-2023 Michael Boric, René Meusel - Rohde & Schwarz Cybersecurity
 * (C) 2024 René Meusel, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_ML_DSA_POLYNOMIAL_H_
#define BOTAN_ML_DSA_POLYNOMIAL_H_

#include <botan/internal/ml_dsa_constants.h>
#include <botan/internal/pqcrystals.h>

namespace Botan {

class MlDsaPolyTraits final : public CRYSTALS::Trait_Base<MlDsaConstants, MlDsaPolyTraits> {
   private:
      friend class CRYSTALS::Trait_Base<MlDsaConstants, MlDsaPolyTraits>;

      static constexpr T montgomery_reduce_coefficient(T2 a) {
         const T2 t = static_cast<T>(static_cast<T2>(static_cast<T>(a)) * Q_inverse);
         return static_cast<T>((a - static_cast<T2>(t) * Q) >> (sizeof(T) * 8));
      }

      static constexpr T barrett_reduce_coefficient(T a) {
         // 2**22 is roughly Q/2 and 2**23 is roughly Q
         const T t = (a + (1 << 22)) >> 23;
         a = a - t * Q;
         return a;
      }

   public:
      /** \name Range contracts, see CRYSTALS::Trait_Base */
      /** @{ */

      static constexpr CRYSTALS::CoeffRange ntt_range(const CRYSTALS::CoeffRange& a) {
         a.require_within(CRYSTALS::CoeffRange::symmetric(Q - 1), "ML-DSA NTT input");
         // Each of the 8 layers adds a product which is in (-q, q)
         return CRYSTALS::CoeffRange::symmetric(9 * int64_t(Q - 1));
      }

      static constexpr CRYSTALS::CoeffRange inverse_ntt_range(const CRYSTALS::CoeffRange& a) {
         // Each of the 8 layers can double the coefficients, and 256*q is just below 2^31
         a.require_within(CRYSTALS::CoeffRange::symmetric(Q - 1), "ML-DSA inverse NTT input");
         return CRYSTALS::CoeffRange::symmetric(Q - 1);
      }

      static constexpr CRYSTALS::CoeffRange poly_pointwise_montgomery_range(const CRYSTALS::CoeffRange& a,
                                                                            const CRYSTALS::CoeffRange& b) {
         return fqmul_range(a, b);
      }

      static constexpr CRYSTALS::CoeffRange barrett_reduce_range(const CRYSTALS::CoeffRange& a) {
         constexpr int64_t half = 1 << 22;
         a.require_within({std::numeric_limits<T>::min(), std::numeric_limits<T>::max() - half},
                          "ML-DSA Barrett reduction input");
         // For a = t*2^23 + r with r in [-2^22, 2^22) the result is a - t*q = r + t*(2^23 - q)
         constexpr int64_t c = 2 * half - Q;
         return {-half + ((a.min() + half) >> 23) * c, half - 1 + ((a.max() + half) >> 23) * c};
      }

      /** @} */

      /**
       * NIST FIPS 204, Algorithm 41 (NTT)
       *
       * Note: ntt(), inverse_ntt() and operator* have side effects on the
       *       montgomery factor of the involved coefficients!
       *       It is assumed that EXACTLY ONE vector or matrix multiplication
       *       is performed between transforming in and out of NTT domain.
       *
       * Produces the result of the NTT transformation without any montgomery
       * factors in the coefficients.
       */
      static constexpr void ntt(std::span<T, N> coeffs) {
         size_t j = 0;
         size_t k = 0;

         for(size_t len = N / 2; len > 0; len >>= 1) {
            for(size_t start = 0; start < N; start = j + len) {
               const T zeta = zetas[++k];
               for(j = start; j < start + len; ++j) {
                  // Zetas contain the montgomery parameter 2^32 mod q
                  const T t = fqmul(zeta, coeffs[j + len]);
                  coeffs[j + len] = coeffs[j] - t;
                  coeffs[j] = coeffs[j] + t;
               }
            }
         }
      }

      /**
       * NIST FIPS 204, Algorithm 42 (NTT^-1).
       *
       * The output is effectively multiplied by the montgomery parameter 2^32
       * mod q so that the input factors 2^(-32) mod q are eliminated. Note
       * that factors 2^(-32) mod q are introduced by multiplication and
       * reduction of values not in montgomery domain.
       *
       * Produces the result of the inverse NTT transformation with a montgomery
       * factor of (2^32 mod q) added (!). See above.
       */
      static constexpr void inverse_ntt(std::span<T, N> coeffs) {
         size_t j = 0;
         size_t k = N;
         for(size_t len = 1; len < N; len <<= 1) {
            for(size_t start = 0; start < N; start = j + len) {
               const T zeta = -zetas[--k];
               for(j = start; j < start + len; ++j) {
                  const T t = coeffs[j];
                  coeffs[j] = t + coeffs[j + len];
                  coeffs[j + len] = t - coeffs[j + len];
                  // Zetas contain the montgomery parameter 2^32 mod q
                  coeffs[j + len] = fqmul(zeta, coeffs[j + len]);
               }
            }
         }

         for(auto& coeff : coeffs) {
            coeff = fqmul(coeff, F_WITH_MONTY_SQUARED);
         }
      }

      /**
       * Multiplication of two polynomials @p lhs and @p rhs in NTT domain.
       *
       * Produces the result of the multiplication in NTT domain, with a factor
       * of (2^-32 mod q) in each element due to montgomery reduction.
       */
      static constexpr void poly_pointwise_montgomery(std::span<T, N> result,
                                                      std::span<const T, N> lhs,
                                                      std::span<const T, N> rhs) {
         for(size_t i = 0; i < N; ++i) {
            result[i] = fqmul(lhs[i], rhs[i]);
         }
      }
};

}  // namespace Botan

#endif
