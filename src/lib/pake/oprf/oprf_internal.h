/*
* Oblivious Pseudorandom Functions (RFC 9497), internal helpers
* (C) 2026 CB Farrell
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_PAKE_OPRF_INTERNAL_H_
#define BOTAN_PAKE_OPRF_INTERNAL_H_

#include <botan/oprf.h>

namespace Botan::OPRF {

/**
* A ciphersuite together with a mode: the context string and the domain separation
* tags derived from it (RFC 9497 section 3.1)
*/
class Context final {
   public:
      Context(const Ciphersuite& suite, Mode mode);

      const Ciphersuite& suite() const { return m_suite; }

      Mode mode() const { return m_mode; }

      /// "OPRFV1-" || I2OSP(mode, 1) || "-" || identifier
      const std::vector<uint8_t>& context_string() const { return m_context; }

      /// HashToGroup; throws Invalid_Argument if the result is the identity
      EC_AffinePoint hash_to_group(std::span<const uint8_t> input) const;

      /// HashToScalar
      EC_Scalar hash_to_scalar(std::span<const uint8_t> input) const;

      /// DeriveKeyPair's scalar: HashToScalar with the "DeriveKeyPair" tag over deriveInput || counter
      EC_Scalar derive_scalar(std::span<const uint8_t> derive_input, uint8_t counter) const;

      /// Hash(input)
      std::vector<uint8_t> hash(std::span<const uint8_t> input) const;

      /// The "Seed-" || contextString tag of the proof
      const std::vector<uint8_t>& seed_dst() const { return m_seed_dst; }

   private:
      Ciphersuite m_suite;
      Mode m_mode;
      std::vector<uint8_t> m_context;
      std::vector<uint8_t> m_group_dst;
      std::vector<uint8_t> m_scalar_dst;
      std::vector<uint8_t> m_derive_dst;
      std::vector<uint8_t> m_seed_dst;
};

/// DeserializeElement (RFC 9497 section 2.1): a compressed point that is not the identity
EC_AffinePoint deserialize_element(const Ciphersuite& suite, std::span<const uint8_t> bytes);

/// DeserializeScalar (RFC 9497 section 2.1): a scalar in [0, order - 1]
EC_Scalar deserialize_scalar(const Ciphersuite& suite, std::span<const uint8_t> bytes);

/// Append I2OSP(len(bytes), 2) || bytes
void append_length_prefixed(std::vector<uint8_t>& out, std::span<const uint8_t> bytes);

/// Finalize's hash input (RFC 9497 section 3.3): the input, the optional info, the unblinded element and "Finalize"
secure_vector<uint8_t> finalize_hash(const Context& ctx,
                                     std::span<const uint8_t> input,
                                     std::optional<std::span<const uint8_t>> info,
                                     std::span<const uint8_t> unblinded_element);

/**
* GenerateProof (RFC 9497 section 2.2.1) over (A, B, C, D) with the secret k such that
* B = k * A and D[i] = k * C[i]; r is the proof's random scalar, drawn by the caller.
* The RNG is used only to blind the scalar multiplications.
*/
std::vector<uint8_t> generate_proof(const Context& ctx,
                                    const EC_Scalar& k,
                                    const EC_AffinePoint& a,
                                    const EC_AffinePoint& b,
                                    std::span<const EC_AffinePoint> c,
                                    std::span<const EC_AffinePoint> d,
                                    const EC_Scalar& r,
                                    RandomNumberGenerator& rng);

/// VerifyProof (RFC 9497 section 2.2.2)
bool verify_proof(const Context& ctx,
                  const EC_AffinePoint& a,
                  const EC_AffinePoint& b,
                  std::span<const EC_AffinePoint> c,
                  std::span<const EC_AffinePoint> d,
                  std::span<const uint8_t> proof,
                  RandomNumberGenerator& rng);

}  // namespace Botan::OPRF

#endif
