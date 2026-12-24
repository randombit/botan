/*
* Oblivious Pseudorandom Functions (RFC 9497)
* (C) 2026 CB Farrell
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_PAKE_OPRF_H_
#define BOTAN_PAKE_OPRF_H_

#include <botan/ec_apoint.h>
#include <botan/ec_group.h>
#include <botan/ec_scalar.h>
#include <botan/secmem.h>
#include <botan/types.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace Botan {

class RandomNumberGenerator;

}

namespace Botan::OPRF {

/**
* The three protocol modes of RFC 9497 section 3.1. The value is the mode byte
* used in the context string.
*/
enum class Mode : uint8_t {
   OPRF = 0x00,
   VOPRF = 0x01,
   POPRF = 0x02,
};

/**
* An OPRF ciphersuite (RFC 9497 section 4): a prime order group and a hash
* function, with the identifier used in the context string.
*/
class BOTAN_PUBLIC_API(3, 15) Ciphersuite final {
   public:
      /// P-256 with SHA-256, identifier "P256-SHA256"
      static Ciphersuite rfc9497_p256_sha256();

      /// P-384 with SHA-384, identifier "P384-SHA384"
      static Ciphersuite rfc9497_p384_sha384();

      /// P-521 with SHA-512, identifier "P521-SHA512"
      static Ciphersuite rfc9497_p521_sha512();

      const EC_Group& group() const { return m_group; }

      const std::string& hash_function() const { return m_hash; }

      const std::string& identifier() const { return m_identifier; }

      /// Size in bytes of a serialized group element (compressed SEC1 encoding)
      size_t element_size() const;

      /// Size in bytes of a serialized scalar
      size_t scalar_size() const;

      /// Output size in bytes of the hash function, and so of the OPRF output
      size_t hash_size() const;

   private:
      Ciphersuite(EC_Group group, std::string_view hash, std::string_view identifier);

      EC_Group m_group;
      std::string m_hash;
      std::string m_identifier;
};

/**
* A server public key, used by VOPRF and POPRF clients to verify proofs
*/
class BOTAN_PUBLIC_API(3, 15) PublicKey final {
   public:
      /// Decode a serialized element; throws Decoding_Error if it is not a valid non-identity point
      static PublicKey deserialize(const Ciphersuite& suite, std::span<const uint8_t> bytes);

      std::vector<uint8_t> serialize() const;

      const EC_AffinePoint& point() const { return m_point; }

      const Ciphersuite& ciphersuite() const { return m_suite; }

   private:
      friend class PrivateKey;
      PublicKey(Ciphersuite suite, EC_AffinePoint point);

      Ciphersuite m_suite;
      EC_AffinePoint m_point;
};

/**
* A server private key for a ciphersuite and mode
*/
class BOTAN_PUBLIC_API(3, 15) PrivateKey final {
   public:
      /// GenerateKeyPair (RFC 9497 section 3.2)
      static PrivateKey generate(const Ciphersuite& suite, Mode mode, RandomNumberGenerator& rng);

      /**
      * DeriveKeyPair (RFC 9497 section 3.2): derive the key deterministically from a seed and
      * an info string. Throws Invalid_Argument if no nonzero scalar is found in 256 tries.
      */
      static PrivateKey derive(const Ciphersuite& suite, Mode mode, std::span<const uint8_t> seed, std::span<const uint8_t> info);

      /// Decode a serialized scalar; throws Decoding_Error if it is not in [0, order - 1]
      static PrivateKey deserialize(const Ciphersuite& suite, Mode mode, std::span<const uint8_t> bytes);

      secure_vector<uint8_t> serialize() const;

      /// The public key, skS * G
      PublicKey public_key(RandomNumberGenerator& rng) const;

      Mode mode() const { return m_mode; }

      const Ciphersuite& ciphersuite() const { return m_suite; }

      const EC_Scalar& scalar() const { return m_k; }

   private:
      PrivateKey(Ciphersuite suite, Mode mode, EC_Scalar k);

      Ciphersuite m_suite;
      Mode m_mode;
      EC_Scalar m_k;
};

/**
* The client's state for one blinded input: the blinded element to send and the
* blind to keep for Finalize
*/
struct BOTAN_PUBLIC_API(3, 15) Blinded {
      std::vector<uint8_t> blinded_element;
      EC_Scalar blind;
};

/**
* The client side of the protocol
*/
class BOTAN_PUBLIC_API(3, 15) Client final {
   public:
      /// A client for mode OPRF, which needs no server key
      Client(const Ciphersuite& suite, Mode mode);

      /// A client for mode VOPRF or POPRF, which verifies the server's proofs under this key
      Client(const Ciphersuite& suite, Mode mode, const PublicKey& server_key);

      /**
      * Blind (RFC 9497 section 3.3.1, 3.3.2): the blind is the first value drawn from the RNG.
      * Throws Invalid_Argument if the input hashes to the identity.
      */
      Blinded blind(std::span<const uint8_t> input, RandomNumberGenerator& rng) const;

      /// POPRF Blind (RFC 9497 section 3.3.3), with the public info
      Blinded blind(std::span<const uint8_t> input, std::span<const uint8_t> info, RandomNumberGenerator& rng) const;

      /// OPRF Finalize (RFC 9497 section 3.3.1)
      secure_vector<uint8_t> finalize(std::span<const uint8_t> input,
                                      const Blinded& blinded,
                                      std::span<const uint8_t> evaluated_element,
                                      RandomNumberGenerator& rng) const;

      /**
      * VOPRF Finalize (RFC 9497 section 3.3.2) for a batch of inputs evaluated under one proof.
      * Throws Invalid_Argument if the proof does not verify.
      */
      std::vector<secure_vector<uint8_t>> finalize_batch(std::span<const std::vector<uint8_t>> inputs,
                                                         std::span<const Blinded> blinded,
                                                         std::span<const std::vector<uint8_t>> evaluated_elements,
                                                         std::span<const uint8_t> proof,
                                                         RandomNumberGenerator& rng) const;

      /// POPRF Finalize (RFC 9497 section 3.3.3), with the public info
      std::vector<secure_vector<uint8_t>> finalize_batch(std::span<const std::vector<uint8_t>> inputs,
                                                         std::span<const uint8_t> info,
                                                         std::span<const Blinded> blinded,
                                                         std::span<const std::vector<uint8_t>> evaluated_elements,
                                                         std::span<const uint8_t> proof,
                                                         RandomNumberGenerator& rng) const;

      Mode mode() const { return m_mode; }

      const Ciphersuite& ciphersuite() const { return m_suite; }

   private:
      Ciphersuite m_suite;
      Mode m_mode;
      std::optional<PublicKey> m_server_key;
};

/**
* The server side of the protocol
*/
class BOTAN_PUBLIC_API(3, 15) Server final {
   public:
      explicit Server(PrivateKey key);

      /// OPRF BlindEvaluate (RFC 9497 section 3.3.1)
      std::vector<uint8_t> blind_evaluate(std::span<const uint8_t> blinded_element, RandomNumberGenerator& rng) const;

      struct Evaluation {
            std::vector<std::vector<uint8_t>> evaluated_elements;
            std::vector<uint8_t> proof;
      };

      /**
      * VOPRF BlindEvaluate (RFC 9497 section 3.3.2) for a batch of blinded elements, with one proof.
      * The proof's random scalar is the first value drawn from the RNG.
      */
      Evaluation blind_evaluate(std::span<const std::vector<uint8_t>> blinded_elements, RandomNumberGenerator& rng) const;

      /**
      * POPRF BlindEvaluate (RFC 9497 section 3.3.3), with the public info.
      * Throws Invalid_Argument if the tweaked key is zero.
      */
      Evaluation blind_evaluate(std::span<const std::vector<uint8_t>> blinded_elements,
                                std::span<const uint8_t> info,
                                RandomNumberGenerator& rng) const;

      /// Evaluate (RFC 9497 section 3.3.1, 3.3.2): the output for an input, computed by the server directly
      secure_vector<uint8_t> evaluate(std::span<const uint8_t> input, RandomNumberGenerator& rng) const;

      /// POPRF Evaluate (RFC 9497 section 3.3.3), with the public info
      secure_vector<uint8_t> evaluate(std::span<const uint8_t> input, std::span<const uint8_t> info, RandomNumberGenerator& rng) const;

      Mode mode() const { return m_key.mode(); }

      const Ciphersuite& ciphersuite() const { return m_key.ciphersuite(); }

   private:
      PrivateKey m_key;
};

}  // namespace Botan::OPRF

#endif
