/*
* TLS Cryptographic Operations
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_TLS_CRYPTO_OPERATIONS_H_
#define BOTAN_TLS_CRYPTO_OPERATIONS_H_

#include <botan/ec_point_format.h>
#include <botan/pubkey.h>
#include <botan/secmem.h>
#include <botan/tls_algos.h>
#include <memory>
#include <span>
#include <vector>

namespace Botan {

class AEAD_Mode;
class BlockCipher;
class DL_Group;
class HashFunction;
class KDF;
class MessageAuthenticationCode;
class Private_Key;
class Public_Key;
class RandomNumberGenerator;

enum class Cipher_Dir : uint8_t;
enum class Signature_Format : uint8_t;

namespace TLS {

class Callbacks;
class Policy;
class Ciphersuite;
class Protocol_Version;

/**
 * Cryptographic operations used by TLS.
 *
 * Applications may derive from this class and override individual operations.
 * The default implementations use Botan's cryptographic algorithms. Factories
 * return a new object or throw; they never return nullptr.
 *
 * An instance can be shared between channels. In that case, application-defined
 * implementations must support concurrent calls. Returned objects belong to
 * the caller and are not shared between channels.
 *
 * @warning This class is intended for derivation by applications but is *NOT*
 * covered by SemVer.
 */
class BOTAN_PUBLIC_API(3, 15) CryptoOperations {
   public:
      virtual ~CryptoOperations() = default;

      CryptoOperations() = default;
      CryptoOperations(const CryptoOperations& other) = default;
      CryptoOperations(CryptoOperations&& other) = default;
      CryptoOperations& operator=(const CryptoOperations& other) = default;
      CryptoOperations& operator=(CryptoOperations&& other) = default;

      /**
       * The purpose a hash function requested via create_hash() is used for
       */
      enum class Hash_Usage : uint8_t {
         /** Hashing of hello random values, see Policy::hash_hello_random() */
         HelloRandom,
         /** Hashing of the ClientHello for the DTLS 1.2 cookie exchange */
         DtlsCookie,
         /** The TLS 1.2 handshake hash (Finished and CertificateVerify) */
         HandshakeHash,
         /** The TLS 1.3 transcript hash; the object must support copy_state() and new_object() */
         TranscriptHash,
         /** The TLS 1.3 key schedule */
         KeySchedule,
         /** RFC 9258 PSK import */
         PskImport,
      };

      /**
       * The purpose a MAC requested via create_mac() is used for
       */
      enum class MAC_Usage : uint8_t {
         /** TLS 1.2 record protection with CBC and NULL ciphersuites */
         RecordProtection,
         /** DTLS 1.2 HelloVerifyRequest cookies */
         DtlsCookie,
         /** TLS 1.3 PSK binders */
         PskBinder,
         /** TLS 1.3 Finished messages */
         FinishedMessage,
         /** Encryption of serialized sessions (session tickets and databases) */
         SessionProtection,
      };

      /**
       * The purpose a KDF requested via create_kdf() is used for
       */
      enum class KDF_Usage : uint8_t {
         /** The TLS 1.2 PRF (as "TLS-12-PRF(<hash>)") and the TLS 1.3 HKDF */
         KeySchedule,
         /** RFC 9258 PSK import */
         PskImport,
      };

      /**
       * The purpose a block cipher requested via create_block_cipher() is used for
       */
      enum class Block_Cipher_Usage : uint8_t {
         /** TLS 1.2 record protection with CBC ciphersuites */
         RecordProtection,
      };

      /**
       * The purpose an AEAD requested via create_aead() is used for
       */
      enum class AEAD_Usage : uint8_t {
         /** TLS 1.2 and TLS 1.3 record protection */
         RecordProtection,
         /** Encryption of serialized sessions (session tickets and databases) */
         SessionProtection,
      };

      /**
       * Create a hash function. The @p usage identifies what TLS will use the
       * object for, so that an implementation can customize some uses and defer
       * to the base class for the others.
       */
      virtual std::unique_ptr<HashFunction> create_hash(std::string_view algorithm, Hash_Usage usage) const;

      /** Create a MAC, see create_hash() regarding @p usage */
      virtual std::unique_ptr<MessageAuthenticationCode> create_mac(std::string_view algorithm, MAC_Usage usage) const;

      /**
       * Create a KDF, see create_hash() regarding @p usage
       *
       * Overriding the KeySchedule KDFs allows delegating key derivation to a
       * hardware-protected environment, for example when a pre-shared key must
       * remain inaccessible to the non-secure world.
       */
      virtual std::unique_ptr<KDF> create_kdf(std::string_view algorithm, KDF_Usage usage) const;

      /** Create a block cipher, see create_hash() regarding @p usage
       *
       * TODO(Botan4) this is only used for CBC; remove this function when TLS-CBC is dropped
       */
      virtual std::unique_ptr<BlockCipher> create_block_cipher(std::string_view algorithm,
                                                               Block_Cipher_Usage usage) const;

      /** Create an AEAD mode, see create_hash() regarding @p usage */
      virtual std::unique_ptr<AEAD_Mode> create_aead(std::string_view algorithm,
                                                     Cipher_Dir direction,
                                                     AEAD_Usage usage) const;

      /** Create TLS 1.2 record protection, including CBC/HMAC and NULL/HMAC */
      virtual std::unique_ptr<AEAD_Mode> create_tls12_record_cipher(const Ciphersuite& suite,
                                                                    Protocol_Version version,
                                                                    Cipher_Dir direction,
                                                                    bool uses_encrypt_then_mac) const;

      /**
       * Load the DER encoded SubjectPublicKeyInfo of a certificate or a raw
       * public key. The default implementation rejects any other encoding,
       * including PEM.
       */
      virtual std::unique_ptr<Public_Key> load_public_key(std::span<const uint8_t> subject_public_key_info) const;

      /**
       * TLS 1.2 RSA key transport, client side: encrypt the 48 byte
       * @p pre_master_secret to the server's RSA @p key with PKCS #1 v1.5
       */
      virtual std::vector<uint8_t> tls12_rsa_encrypt_pre_master_secret(const Public_Key& key,
                                                                       std::span<const uint8_t> pre_master_secret,
                                                                       RandomNumberGenerator& rng);

      /**
       * TLS 1.2 RSA key transport, server side: decrypt the client's PKCS #1
       * v1.5 encrypted pre-master secret with the server's RSA @p key
       *
       * If the ciphertext does not decrypt to a correctly padded 48 byte
       * message, return 48 random bytes instead. To avoid a Bleichenbacher
       * oracle, an implementation must not reveal which case occurred, neither
       * by throwing nor through its timing. The caller replaces the first two
       * bytes with the client's version.
       */
      virtual secure_vector<uint8_t> tls12_rsa_decrypt_pre_master_secret(
         const Private_Key& key, std::span<const uint8_t> encrypted_pre_master_secret, RandomNumberGenerator& rng);

      /**
       * Sign a message
       *
       * Default implementation uses PK_Signer::sign_message().
       * Override to provide a different approach, e.g. using an external device.
       *
       * @param key the private key of the signer
       * @param rng a random number generator
       * @param padding the encoding method to be applied to the message
       * @param format the signature format
       * @param msg the input data for the signature
       *
       * @return the signature
       */
      virtual std::vector<uint8_t> sign_message(const Private_Key& key,
                                                RandomNumberGenerator& rng,
                                                std::string_view padding,
                                                Signature_Format format,
                                                std::span<const uint8_t> msg);

      /**
       * Verify a message signature
       *
       * Default implementation uses PK_Verifier::verify_message().
       * Override to provide a different approach, e.g. using an external device.
       *
       * @param key the public key of the signer
       * @param padding the encoding method to be applied to the message
       * @param format the signature format
       * @param msg the input data for the signature
       * @param sig the signature to be checked
       *
       * @return true if the signature is valid, false otherwise
       */
      virtual bool verify_message(const Public_Key& key,
                                  std::string_view padding,
                                  Signature_Format format,
                                  std::span<const uint8_t> msg,
                                  std::span<const uint8_t> sig);

      /**
       * Deserialize a public key received from the peer
       *
       * Default implementation simply parses the public key using Botan's
       * public keys. Override to provide a different approach, e.g. using an
       * external device.
       *
       * If deserialization fails, the default implementation throws a
       * Botan::Decoding_Error exception that will be translated into a
       * TLS_Exception with an Alert::IllegalParameter.
       *
       * @param group the group identifier of the public key
       * @param key_bits the serialized public key
       *
       * @return the deserialized and ready-to-use public key
       */
      virtual std::unique_ptr<Public_Key> deserialize_peer_public_key(TLS::Group_Params group,
                                                                      std::span<const uint8_t> key_bits);

      /**
       * Deserialize a Diffie-Hellman public key received from a TLS 1.2
       * server that sent explicit group parameters
       *
       * See deserialize_peer_public_key() regarding error handling.
       *
       * TODO(Botan4) remove this along with support for finite field DH
       *
       * @param group the discrete logarithm group of the public key
       * @param key_bits the serialized public key
       *
       * @return the deserialized and ready-to-use public key
       */
      virtual std::unique_ptr<Public_Key> tls12_deserialize_peer_dh_public_key(const DL_Group& group,
                                                                               std::span<const uint8_t> key_bits);

      /**
       * Generate an ephemeral key pair for the TLS handshake
       *
       * For a key agreement group (such as ECDH, X25519 or FFDHE) the key is
       * later passed to ephemeral_key_agreement() or kem_decapsulate(), whose
       * default implementations require a PK_Key_Agreement_Key. For a KEM
       * group, which is usable in TLS 1.3 only, it is later passed to
       * kem_decapsulate().
       *
       * Applications may use this to add custom groups, curves, KEM algorithms
       * or entirely different key exchange schemes to the TLS handshake. For
       * instance, this could provide an entry point to implement a hybrid key
       * exchange with both a traditional algorithm like ECDH and a
       * quantum-secure KEM. Typical use cases of the library don't need to do
       * that and serious security risks are associated with customizing TLS's
       * key exchange mechanism.
       *
       * @throws TLS_Exception(Alert::DecodeError) if the @p group is not known.
       *
       * @param group the group identifier to generate an ephemeral keypair for
       * @param rng   a random number generator
       *
       * @returns a keypair whose public key will be provided to the peer
       */
      virtual std::unique_ptr<Private_Key> generate_ephemeral_key(TLS::Group_Params group, RandomNumberGenerator& rng);

      /**
       * Generate an ephemeral Diffie-Hellman key pair for the explicit group
       * parameters sent by a TLS 1.2 server
       *
       * TODO(Botan4) remove this along with support for finite field DH
       *
       * @param group the discrete logarithm group to generate a keypair for
       * @param rng a random number generator
       *
       * @return a private key usable for key agreement; the default
       *         implementation of tls12_ephemeral_dh_key_agreement() requires
       *         a PK_Key_Agreement_Key
       */
      virtual std::unique_ptr<Private_Key> tls12_generate_ephemeral_dh_key(const DL_Group& group,
                                                                           RandomNumberGenerator& rng);

      /**
       * Performs a key encapsulation operation (used for TLS 1.3 servers)
       *
       * Applications may use this to add custom KEM algorithms or entirely
       * different key exchange schemes to the TLS 1.3 handshake. For instance,
       * this could provide an entry point to implement a hybrid key exchange
       * with both a traditional algorithm like ECDH and a quantum-secure KEM.
       * Typical use cases of the library don't need to do that and serious
       * security risks are associated with customizing TLS's key encapsulation
       * mechanism.
       *
       * Note that the KEM interface is usable for TLS 1.3 handshakes, only.
       *
       * The default implementation implements this key encapsulation as a
       * combination of generate_ephemeral_key() followed by
       * ephemeral_key_agreement() with the provided @p encoded_public_key.
       * The just-generated ephemeral private key is destroyed immediately.
       *
       * @param group the group identifier of the KEM/KEX algorithm
       * @param encoded_public_key the public key used for encapsulation/KEX
       * @param rng a random number generator
       * @param policy a TLS policy object
       *
       * @returns the shared secret both in plaintext and encapsulated with
       *          @p encoded_public_key.
       *
       * TODO(Botan4) change the return type to a std::pair, which
       * would allow removing the include of pubkey.h in this header
       */
      virtual KEM_Encapsulation kem_encapsulate(TLS::Group_Params group,
                                                std::span<const uint8_t> encoded_public_key,
                                                RandomNumberGenerator& rng,
                                                const Policy& policy);

      /**
       * Performs a key decapsulation operation (used for TLS 1.3 clients).
       *
       * Applications may use this to add custom KEM algorithms or entirely
       * different key exchange schemes to the TLS 1.3 handshake. For instance,
       * this could provide an entry point to implement a hybrid key exchange
       * with both a traditional algorithm like ECDH and a quantum-secure KEM.
       * Typical use cases of the library don't need to do that and serious
       * security risks are associated with customizing TLS's key encapsulation
       * mechanism.
       *
       * Note that the KEM interface is usable for TLS 1.3 handshakes, only.
       *
       * The default implementation simply delegates this to the
       * ephemeral_key_agreement() operation to obtain the shared secret.
       *
       * @param group the group identifier of the KEM/KEX algorithm
       * @param private_key the private key used for decapsulation/KEX
       * @param encapsulated_bytes the content to decapsulate (or the public key share)
       * @param rng a random number generator
       * @param policy a TLS policy object
       *
       * @returns the plaintext shared secret from @p encapsulated_bytes after
       *          decapsulation with @p private_key.
       *
       */
      virtual secure_vector<uint8_t> kem_decapsulate(TLS::Group_Params group,
                                                     const Private_Key& private_key,
                                                     std::span<const uint8_t> encapsulated_bytes,
                                                     RandomNumberGenerator& rng,
                                                     const Policy& policy);

      /**
       * Generate an ECDH key pair for the TLS 1.2 handshake.
       *
       * Note that this operation is called exclusively by TLS 1.2 to handle the
       * ECDH public key serialization format explicitly. TLS 1.3 fixes this
       * format to 'uncompressed' and does not allow negotiating anything else.
       * X25519 and X448 feature a defined and fixed public key encoding and are
       * therefore not explicitly handled by this operation either.
       *
       * Users may override this if they want to provide a custom keypair type
       * to offload TLS 1.2's ECDH handling to custom hardware, for instance. It
       * is worth noting that support for compressed points in Botan is
       * deprecated and this operation will disappear when it is removed in a
       * future release.
       *
       * Typical use cases of the library don't need to do that and serious
       * security risks are associated with customizing TLS's key exchange
       * mechanism.
       *
       * @throws TLS_Exception(Alert::DecodeError) if the @p group is not known.
       *
       * @param group ECDH group identifier to generate an ephemeral keypair for
       * @param rng a random number generator
       * @param tls12_ecc_pubkey_encoding_format the key's serialization format
       *
       * TODO(Botan4) remove this when support for compressed points is removed
       *
       * @return an ECDH private key of an algorithm usable for key agreement
       */
      virtual std::unique_ptr<Private_Key> tls12_generate_ephemeral_ecdh_key(
         TLS::Group_Params group, RandomNumberGenerator& rng, EC_Point_Format tls12_ecc_pubkey_encoding_format);

      /**
       * Agree on a shared secret with the peer's ephemeral public key for
       * the TLS handshake.
       *
       * Applications may use this to add custom groups, curves or entirely
       * different ephemeral key agreement mechanisms to the TLS handshake.
       * Note that this operation must be used in conjunction with
       * CryptoOperations::generate_ephemeral_key.
       *
       * Typical use cases of the library don't need to do that and serious
       * security risks are associated with customizing TLS's key exchange
       * mechanism.
       *
       * @param group         the TLS group identifier to be used
       * @param private_key   the private key (generated ahead in generate_ephemeral_key);
       *                      the default implementation requires a PK_Key_Agreement_Key
       * @param public_value  the public key exchange information received by the peer
       * @param rng           a random number generator
       * @param policy        a TLS policy object
       *
       * @return the shared secret derived from public_value and private_key
       *
       */
      virtual secure_vector<uint8_t> ephemeral_key_agreement(TLS::Group_Params group,
                                                             const Private_Key& private_key,
                                                             std::span<const uint8_t> public_value,
                                                             RandomNumberGenerator& rng,
                                                             const Policy& policy);

      /**
       * Agree on a shared secret with a TLS 1.2 server's ephemeral
       * Diffie-Hellman public key, for the explicit group parameters sent by
       * the server
       *
       * See ephemeral_key_agreement() for the other parameters.
       *
       * TODO(Botan4) remove this along with support for finite field DH
       *
       * @param group the discrete logarithm group sent by the server
       */
      virtual secure_vector<uint8_t> tls12_ephemeral_dh_key_agreement(const DL_Group& group,
                                                                      const Private_Key& private_key,
                                                                      std::span<const uint8_t> public_value,
                                                                      RandomNumberGenerator& rng,
                                                                      const Policy& policy);
};

/**
 * Compatibility adapter for applications overriding cryptographic Callbacks.
 *
 * Existing channel constructors use this adapter automatically. New
 * applications should derive directly from CryptoOperations.
 */
class BOTAN_PUBLIC_API(3, 15) DefaultCryptoOperations : public CryptoOperations {
   public:
      /**
       * @param callbacks the callbacks the cryptographic operations are forwarded to
       */
      explicit DefaultCryptoOperations(std::shared_ptr<Callbacks> callbacks);

      std::vector<uint8_t> sign_message(const Private_Key& key,
                                        RandomNumberGenerator& rng,
                                        std::string_view padding,
                                        Signature_Format format,
                                        std::span<const uint8_t> msg) override;

      bool verify_message(const Public_Key& key,
                          std::string_view padding,
                          Signature_Format format,
                          std::span<const uint8_t> msg,
                          std::span<const uint8_t> sig) override;

      std::unique_ptr<Public_Key> deserialize_peer_public_key(TLS::Group_Params group,
                                                              std::span<const uint8_t> key_bits) override;

      std::unique_ptr<Public_Key> tls12_deserialize_peer_dh_public_key(const DL_Group& group,
                                                                       std::span<const uint8_t> key_bits) override;

      std::unique_ptr<Private_Key> generate_ephemeral_key(TLS::Group_Params group, RandomNumberGenerator& rng) override;

      std::unique_ptr<Private_Key> tls12_generate_ephemeral_dh_key(const DL_Group& group,
                                                                   RandomNumberGenerator& rng) override;

      KEM_Encapsulation kem_encapsulate(TLS::Group_Params group,
                                        std::span<const uint8_t> encoded_public_key,
                                        RandomNumberGenerator& rng,
                                        const Policy& policy) override;

      secure_vector<uint8_t> kem_decapsulate(TLS::Group_Params group,
                                             const Private_Key& private_key,
                                             std::span<const uint8_t> encapsulated_bytes,
                                             RandomNumberGenerator& rng,
                                             const Policy& policy) override;

      std::unique_ptr<Private_Key> tls12_generate_ephemeral_ecdh_key(
         TLS::Group_Params group,
         RandomNumberGenerator& rng,
         EC_Point_Format tls12_ecc_pubkey_encoding_format) override;

      secure_vector<uint8_t> ephemeral_key_agreement(TLS::Group_Params group,
                                                     const Private_Key& private_key,
                                                     std::span<const uint8_t> public_value,
                                                     RandomNumberGenerator& rng,
                                                     const Policy& policy) override;

      secure_vector<uint8_t> tls12_ephemeral_dh_key_agreement(const DL_Group& group,
                                                              const Private_Key& private_key,
                                                              std::span<const uint8_t> public_value,
                                                              RandomNumberGenerator& rng,
                                                              const Policy& policy) override;

      std::unique_ptr<KDF> create_kdf(std::string_view algorithm, KDF_Usage usage) const override;

   private:
      friend class Botan::TLS::Callbacks;

      /**
       * Non-owning adapter for the default implementations of the callbacks
       * themselves; it must not outlive @p callbacks
       */
      explicit DefaultCryptoOperations(Callbacks& callbacks);

      std::shared_ptr<Callbacks> m_callbacks;
};

}  // namespace TLS

}  // namespace Botan

#endif
