/*
 * ML-DSA polynomial arithmetic using AArch64 NEON
 * (C) 2026 Neal Kettler, Akrigen
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_ML_DSA_NEON_H_
#define BOTAN_ML_DSA_NEON_H_

#include <botan/internal/ml_dsa_constants.h>
#include <span>

namespace Botan::ML_DSA_NEON {

/**
 * AArch64 NEON versions of the MlDsaPolyTraits operations of the same name.
 *
 * The polynomials use the standard FIPS 204 coefficient order in memory, so
 * the results are interchangeable with the scalar implementations: ntt and
 * poly_pointwise_montgomery return signed representatives in (-q, q), and
 * inverse_ntt returns canonical representatives in [0, q) (within (-q, q))
 * scaled by R = 2^32 mod q.
 */
BOTAN_TEST_API void ntt(std::span<int32_t, 256> coeffs);

BOTAN_TEST_API void inverse_ntt(std::span<int32_t, 256> coeffs);

BOTAN_TEST_API void poly_pointwise_montgomery(std::span<int32_t, 256> result,
                                              std::span<const int32_t, 256> lhs,
                                              std::span<const int32_t, 256> rhs);

}  // namespace Botan::ML_DSA_NEON

#endif
