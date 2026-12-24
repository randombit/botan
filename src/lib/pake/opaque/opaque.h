/*
* OPAQUE-3DH augmented password authenticated key exchange (RFC 9807)
* (C) 2026 CB Farrell
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_PAKE_OPAQUE_H_
#define BOTAN_PAKE_OPAQUE_H_

#include <botan/ec_scalar.h>
#include <botan/oprf.h>
#include <botan/secmem.h>
#include <botan/types.h>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace Botan {

class RandomNumberGenerator;

}

namespace Botan::OPAQUE {

/**
* The key stretching function applied to the OPRF output (RFC 9807 section 2 and 7).
* The identity function is what the RFC's test vectors use; Argon2id is the RFC's
* recommendation for deployments.
*/
class BOTAN_PUBLIC_API(3, 15) KSF final {
   public:
      /// No stretching: Stretch(x) = x
      static KSF identity();

      /// Argon2id with a zero salt of 16 bytes; memory in KiB, iterations, parallelism
      static KSF argon2id(size_t memory_kib, size_t iterations, size_t parallelism);

      /// scrypt with a zero salt of 16 bytes
      static KSF scrypt(size_t n, size_t r, size_t p);

      /// Stretch the OPRF output to output_len bytes
      secure_vector<uint8_t> stretch(std::span<const uint8_t> input, size_t output_len) const;

      const std::string& name() const { return m_name; }

   private:
      KSF(std::string name, size_t p1, size_t p2, size_t p3);

      std::string m_name;
      size_t m_p1;
      size_t m_p2;
      size_t m_p3;
};

/**
* An OPAQUE configuration (RFC 9807 section 7): the OPRF ciphersuite, the hash behind
* HKDF and HMAC, the AKE group, and the KSF
*/
class BOTAN_PUBLIC_API(3, 15) Configuration final {
   public:
      /// OPRF P256-SHA256, HKDF-SHA256, HMAC-SHA256, SHA-256, group P-256, KSF identity until with_ksf
      static Configuration rfc9807_p256_sha256();

      /// The same configuration with another key stretching function
      Configuration with_ksf(const KSF& ksf) const;

      const OPRF::Ciphersuite& oprf() const { return m_oprf; }

      const KSF& ksf() const { return m_ksf; }

      const std::string& hash_function() const { return m_oprf.hash_function(); }

      /// Nh, the hash output size
      size_t hash_size() const { return m_oprf.hash_size(); }

      /// Npk, a serialized AKE public key
      size_t public_key_size() const { return m_oprf.element_size(); }

      /// Nsk, an AKE private key
      size_t private_key_size() const { return m_oprf.scalar_size(); }

      /// Nm, a MAC
      size_t mac_size() const { return m_oprf.hash_size(); }

      /// Nx, the KDF Extract output
      size_t extract_size() const { return m_oprf.hash_size(); }

      /// Nn, a nonce
      size_t nonce_size() const { return 32; }

      /// Nseed, a seed
      size_t seed_size() const { return 32; }

      /// Noe, a serialized OPRF element
      size_t element_size() const { return m_oprf.element_size(); }

      /// Nok, an OPRF private key
      size_t oprf_key_size() const { return m_oprf.scalar_size(); }

      /// Ne = Nn + Nm, an envelope
      size_t envelope_size() const { return nonce_size() + mac_size(); }

   private:
      Configuration(OPRF::Ciphersuite oprf, KSF ksf);

      OPRF::Ciphersuite m_oprf;
      KSF m_ksf;
};

/**
* The server's long term material: its AKE key pair and the OPRF seed
*/
class BOTAN_PUBLIC_API(3, 15) ServerSetup final {
   public:
      static ServerSetup generate(const Configuration& config, RandomNumberGenerator& rng);

      /// From an AKE private key of Nsk bytes and an OPRF seed of Nh bytes
      static ServerSetup from_parts(const Configuration& config,
                                    std::span<const uint8_t> server_private_key,
                                    std::span<const uint8_t> oprf_seed,
                                    RandomNumberGenerator& rng);

      /// server_private_key || server_public_key || oprf_seed
      static ServerSetup deserialize(const Configuration& config, std::span<const uint8_t> bytes);

      secure_vector<uint8_t> serialize() const;

      std::vector<uint8_t> server_public_key() const { return m_public_key; }

      const Configuration& configuration() const { return m_config; }

      const EC_Scalar& private_scalar() const { return m_private_key; }

      const secure_vector<uint8_t>& oprf_seed() const { return m_oprf_seed; }

   private:
      ServerSetup(Configuration config, EC_Scalar private_key, std::vector<uint8_t> public_key, secure_vector<uint8_t> oprf_seed);

      Configuration m_config;
      EC_Scalar m_private_key;
      std::vector<uint8_t> m_public_key;
      secure_vector<uint8_t> m_oprf_seed;
};

/**
* A registration record (RFC 9807 section 5.1): client_public_key || masking_key || envelope
*/
class BOTAN_PUBLIC_API(3, 15) RegistrationRecord final {
   public:
      static RegistrationRecord deserialize(const Configuration& config, std::span<const uint8_t> bytes);

      /// A fake record for unknown clients (RFC 9807 section 6.3.2.2): a random public key, a random masking key, a zero envelope
      static RegistrationRecord fake(const Configuration& config, RandomNumberGenerator& rng);

      std::vector<uint8_t> serialize() const;

      const std::vector<uint8_t>& client_public_key() const { return m_client_public_key; }

      const secure_vector<uint8_t>& masking_key() const { return m_masking_key; }

      const std::vector<uint8_t>& envelope() const { return m_envelope; }

   private:
      friend class RegistrationClient;
      RegistrationRecord(std::vector<uint8_t> client_public_key, secure_vector<uint8_t> masking_key, std::vector<uint8_t> envelope);

      std::vector<uint8_t> m_client_public_key;
      secure_vector<uint8_t> m_masking_key;
      std::vector<uint8_t> m_envelope;
};

/**
* The client side of registration (RFC 9807 section 5)
*/
class BOTAN_PUBLIC_API(3, 15) RegistrationClient final {
   public:
      explicit RegistrationClient(const Configuration& config);

      /// CreateRegistrationRequest: the blind is the first value drawn from the RNG
      std::vector<uint8_t> create_request(std::span<const uint8_t> password, RandomNumberGenerator& rng);

      struct Result {
            RegistrationRecord record;
            secure_vector<uint8_t> export_key;
      };

      /**
      * FinalizeRegistrationRequest: the envelope nonce is the first value drawn from the RNG.
      * Identities left empty default to the public keys.
      */
      Result finalize(std::span<const uint8_t> response,
                      std::span<const uint8_t> server_identity,
                      std::span<const uint8_t> client_identity,
                      RandomNumberGenerator& rng);

   private:
      Configuration m_config;
      secure_vector<uint8_t> m_password;
      std::optional<EC_Scalar> m_blind;
};

/**
* The server side of registration (RFC 9807 section 5)
*/
class BOTAN_PUBLIC_API(3, 15) RegistrationServer final {
   public:
      RegistrationServer(const Configuration& config, const ServerSetup& setup);

      /// CreateRegistrationResponse
      std::vector<uint8_t> create_response(std::span<const uint8_t> request,
                                           std::span<const uint8_t> credential_identifier,
                                           RandomNumberGenerator& rng) const;

   private:
      Configuration m_config;
      ServerSetup m_setup;
};

/**
* The client side of the online AKE (RFC 9807 section 6)
*/
class BOTAN_PUBLIC_API(3, 15) ClientContext final {
   public:
      explicit ClientContext(const Configuration& config, std::span<const uint8_t> context = {});

      /// GenerateKE1: draws, in order, the blind, the client nonce and the client keyshare seed, then computes
      std::vector<uint8_t> generate_ke1(std::span<const uint8_t> password, RandomNumberGenerator& rng);

      struct Finished {
            std::vector<uint8_t> ke3;
            secure_vector<uint8_t> session_key;
            secure_vector<uint8_t> export_key;
      };

      /**
      * GenerateKE3: recovers the credentials and completes the key exchange. Throws
      * Invalid_Authentication_Tag if the envelope does not open (the wrong password) or the
      * server's MAC is wrong. Identities left empty default to the public keys.
      */
      Finished generate_ke3(std::span<const uint8_t> ke2,
                            std::span<const uint8_t> client_identity,
                            std::span<const uint8_t> server_identity,
                            RandomNumberGenerator& rng);

   private:
      Configuration m_config;
      std::vector<uint8_t> m_context;
      secure_vector<uint8_t> m_password;
      std::optional<EC_Scalar> m_blind;
      std::optional<EC_Scalar> m_client_secret;
      std::vector<uint8_t> m_ke1;
};

/**
* The server side of the online AKE (RFC 9807 section 6)
*/
class BOTAN_PUBLIC_API(3, 15) ServerContext final {
   public:
      ServerContext(const Configuration& config, const ServerSetup& setup, std::span<const uint8_t> context = {});

      /**
      * GenerateKE2: draws, in order, the masking nonce, the server nonce and the server keyshare
      * seed, then computes. For an unknown client pass a fake record. Identities left empty
      * default to the public keys.
      */
      std::vector<uint8_t> generate_ke2(std::span<const uint8_t> ke1,
                                        const RegistrationRecord& record,
                                        std::span<const uint8_t> credential_identifier,
                                        std::span<const uint8_t> client_identity,
                                        std::span<const uint8_t> server_identity,
                                        RandomNumberGenerator& rng);

      /// ServerFinish: the session key if and only if the client's MAC is right; throws Invalid_Authentication_Tag otherwise
      secure_vector<uint8_t> server_finish(std::span<const uint8_t> ke3);

   private:
      Configuration m_config;
      ServerSetup m_setup;
      std::vector<uint8_t> m_context;
      std::optional<secure_vector<uint8_t>> m_expected_client_mac;
      secure_vector<uint8_t> m_session_key;
};

}  // namespace Botan::OPAQUE

#endif
