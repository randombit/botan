/*
* OPAQUE-3DH (RFC 9807), internal helpers
* (C) 2026 CB Farrell
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_PAKE_OPAQUE_INTERNAL_H_
#define BOTAN_PAKE_OPAQUE_INTERNAL_H_

#include <botan/opaque.h>
#include <botan/internal/oprf_internal.h>

namespace Botan::OPAQUE {

/**
* The functions of RFC 9807 sections 2, 4 and 6.4 for one configuration: the KDF, the MAC,
* the hash, the OPRF context in mode OPRF, and the key derivations built on them
*/
class Suite final {
   public:
      explicit Suite(const Configuration& config);

      const Configuration& config() const { return m_config; }

      const OPRF::Context& oprf() const { return m_oprf; }

      const EC_Group& group() const { return m_config.oprf().group(); }

      /// Extract(salt, ikm)
      secure_vector<uint8_t> extract(std::span<const uint8_t> salt, std::span<const uint8_t> ikm) const;

      /// Expand(prk, info, length)
      secure_vector<uint8_t> expand(std::span<const uint8_t> prk, std::span<const uint8_t> info, size_t length) const;

      /// Expand-Label and Derive-Secret (RFC 9807 section 6.4.2.1)
      secure_vector<uint8_t> expand_label(std::span<const uint8_t> secret,
                                          std::string_view label,
                                          std::span<const uint8_t> context,
                                          size_t length) const;
      secure_vector<uint8_t> derive_secret(std::span<const uint8_t> secret,
                                           std::string_view label,
                                           std::span<const uint8_t> transcript_hash) const;

      /// MAC(key, message)
      secure_vector<uint8_t> mac(std::span<const uint8_t> key, std::span<const uint8_t> message) const;

      /// Hash(input)
      std::vector<uint8_t> hash(std::span<const uint8_t> input) const;

      /// DeriveDiffieHellmanKeyPair(seed) (RFC 9807 section 6.4.1): the private scalar and the compressed public key
      std::pair<EC_Scalar, std::vector<uint8_t>> derive_dh_keypair(std::span<const uint8_t> seed, RandomNumberGenerator& rng) const;

      /// DiffieHellman(k, B) (RFC 9807 section 6.4.1.2): the compressed shared point
      std::vector<uint8_t> dh(const EC_Scalar& k, std::span<const uint8_t> public_key, RandomNumberGenerator& rng) const;

      /// The per-client OPRF key (RFC 9807 section 5.2.2): DeriveKeyPair(Expand(oprf_seed, credential_identifier || "OprfKey", Nok), "OPAQUE-DeriveKeyPair")
      EC_Scalar oprf_key(std::span<const uint8_t> oprf_seed, std::span<const uint8_t> credential_identifier) const;

      /// The OPRF output for a password, a blind and the serialized evaluated element
      secure_vector<uint8_t> oprf_output(std::span<const uint8_t> password,
                                         const EC_Scalar& blind,
                                         std::span<const uint8_t> evaluated_element,
                                         RandomNumberGenerator& rng) const;

      /// randomized_password = Extract("", oprf_output || Stretch(oprf_output))
      secure_vector<uint8_t> randomized_password(std::span<const uint8_t> oprf_output) const;

      /// CleartextCredentials serialized (RFC 9807 section 4), identities defaulting to the public keys
      std::vector<uint8_t> cleartext_credentials(std::span<const uint8_t> server_public_key,
                                                 std::span<const uint8_t> client_public_key,
                                                 std::span<const uint8_t> server_identity,
                                                 std::span<const uint8_t> client_identity) const;

      /// The preamble (RFC 9807 section 6.4.2.1)
      std::vector<uint8_t> preamble(std::span<const uint8_t> context,
                                    std::span<const uint8_t> client_identity,
                                    std::span<const uint8_t> ke1,
                                    std::span<const uint8_t> server_identity,
                                    std::span<const uint8_t> credential_response,
                                    std::span<const uint8_t> server_nonce,
                                    std::span<const uint8_t> server_public_keyshare) const;

      struct Keys {
            secure_vector<uint8_t> km2;
            secure_vector<uint8_t> km3;
            secure_vector<uint8_t> session_key;
      };

      /// DeriveKeys (RFC 9807 section 6.4.2.2)
      Keys derive_keys(std::span<const uint8_t> ikm, std::span<const uint8_t> preamble) const;

   private:
      Configuration m_config;
      OPRF::Context m_oprf;
};

/// A nonzero random scalar, the first thing the caller draws from the RNG
EC_Scalar draw_scalar(const EC_Group& group, RandomNumberGenerator& rng);

/// A constant time comparison of two byte strings of the same length
bool same_bytes(std::span<const uint8_t> a, std::span<const uint8_t> b);

}  // namespace Botan::OPAQUE

#endif
