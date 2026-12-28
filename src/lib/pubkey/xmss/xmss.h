/*
 * XMSS Keys
 * (C) 2016,2017 Matthias Gierlings
 * (C) 2019 René Korthaus, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#ifndef BOTAN_XMSS_H_
#define BOTAN_XMSS_H_

#include <botan/pk_keys.h>
#include <botan/xmss_parameters.h>
#include <memory>
#include <span>

namespace Botan {

class RandomNumberGenerator;
class XMSS_Address;
class XMSS_Hash;
class XMSS_PublicKey_Internal;
class XMSS_PrivateKey_Internal;
class XMSS_Verification_Operation;
class XMSS_WOTS_PrivateKey;

/**
 * An XMSS: Extended Hash-Based Signature public key.
 *
 * [1] XMSS: Extended Hash-Based Signatures,
 *     Request for Comments: 8391
 *     Release: May 2018.
 *     https://datatracker.ietf.org/doc/rfc8391/
 **/
class BOTAN_PUBLIC_API(2, 0) XMSS_PublicKey : public virtual Public_Key {
   public:
      /**
       * Creates an XMSS public key with a random public seed and an all-zero
       * root. No private key corresponds to this public key, so it cannot be
       * used to verify signatures. To generate a new key use XMSS_PrivateKey.
       *
       * @param xmss_oid Identifier for the selected XMSS signature method.
       * @param rng A random number generator used to create the public seed.
       **/
      BOTAN_DEPRECATED("Use XMSS_PrivateKey to generate a new key")
      XMSS_PublicKey(XMSS_Parameters::xmss_algorithm_t xmss_oid, RandomNumberGenerator& rng);

      /**
       * Loads a public key from an X.509 SubjectPublicKeyInfo.
       *
       * The OID of @p alg_id selects the encoding of @p key_bits: the raw
       * public key for the RFC 9802 OID, or the raw public key wrapped in an
       * OCTET STRING for the OID of draft-vangeest-x509-hash-sigs-03, which
       * Botan versions before 3.15 emitted. An AlgorithmIdentifier without an
       * OID accepts either encoding.
       *
       * @param alg_id the X.509 AlgorithmIdentifier
       * @param key_bits the public key bits
       */
      XMSS_PublicKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits);

      /**
       * Loads a public key.
       *
       * @param key_bits the raw public key as returned by raw_public_key_bits(),
       *        or the raw public key wrapped in an OCTET STRING, as returned by
       *        public_key_bits() of Botan versions before 3.15
       */
      BOTAN_DEPRECATED("Use the constructor taking an AlgorithmIdentifier")
      BOTAN_FUTURE_EXPLICIT XMSS_PublicKey(std::span<const uint8_t> key_bits);

      /**
       * Creates a new XMSS public key for a chosen XMSS signature method as
       * well as pre-computed root node and public_seed values.
       *
       * @param xmss_oid Identifier for the selected XMSS signature method.
       * @param root Root node value.
       * @param public_seed Public seed value.
       **/
      XMSS_PublicKey(XMSS_Parameters::xmss_algorithm_t xmss_oid,
                     secure_vector<uint8_t> root,
                     secure_vector<uint8_t> public_seed);

      std::string algo_name() const override { return "XMSS"; }

      AlgorithmIdentifier algorithm_identifier() const override {
         return AlgorithmIdentifier(object_identifier(), AlgorithmIdentifier::USE_EMPTY_PARAM);
      }

      bool check_key(RandomNumberGenerator& rng, bool strong) const override;

      size_t estimated_strength() const override;

      size_t key_length() const override;

      /**
       * Generates a byte sequence representing the XMSS
       * public key, as defined in [1] (p. 23, "XMSS Public Key")
       *
       * @return 4-byte OID, followed by n-byte root node, followed by
       *         public seed.
       **/
      std::vector<uint8_t> raw_public_key_bits() const override;

      /**
       * Returns the public key as placed in a SubjectPublicKeyInfo, which per
       * RFC 9802 is the raw public key of raw_public_key_bits() without any
       * further encoding. Botan versions before 3.15 wrapped it in an OCTET
       * STRING, as specified by draft-vangeest-x509-hash-sigs-03.
       *
       * @return encoded public key bits
       **/
      std::vector<uint8_t> public_key_bits() const override;

      BOTAN_DEPRECATED("Use raw_public_key_bits()") std::vector<uint8_t> raw_public_key() const;

      std::unique_ptr<Private_Key> generate_another(RandomNumberGenerator& rng) const final;

      bool supports_operation(PublicKeyOperation op) const override { return (op == PublicKeyOperation::Signature); }

      std::unique_ptr<PK_Ops::Verification> _create_verification_op(
         const PK_Signature_Options_Reader& options) const override;

      std::unique_ptr<PK_Ops::Verification> create_x509_verification_op(const AlgorithmIdentifier& alg_id,
                                                                        std::string_view provider) const override;

   protected:
      friend class XMSS_Verification_Operation;

      /**
       * Which key the serialization in key_bits holds. A private key
       * encoding carries the public key followed by the private key body.
       */
      enum class Key_Encoding : uint8_t { PublicKey, PrivateKey };

      XMSS_PublicKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits, Key_Encoding encoding);

      const secure_vector<uint8_t>& public_seed() const;

      const secure_vector<uint8_t>& root() const;

      const XMSS_Parameters& xmss_parameters() const;

   private:
      std::shared_ptr<const XMSS_PublicKey_Internal> m_public_key;
};

template <typename>
class Atomic;

class XMSS_Index_Registry;

/**
 * Determines how WOTS+ private keys are derived from the XMSS private key
 */
enum class WOTS_Derivation_Method : uint8_t {
   /// This roughly followed the suggestions in RFC 8391 but is vulnerable
   /// to a multi-target attack. For new private keys, we recommend using
   /// the derivation as suggested in NIST SP.800-208.
   /// Private keys generated with Botan 2.x will need to stay with this mode,
   /// otherwise they won't be able to generate valid signatures any longer.
   Botan2x = 1,

   /// Derivation as specified in NIST SP.800-208 to avoid a multi-target attack
   /// on the WOTS+ key derivation suggested in RFC 8391. New private keys
   /// should use this mode.
   NIST_SP800_208 = 2,
};

/**
 * An XMSS: Extended Hash-Based Signature private key.
 *
 * @warning Each signature consumes a WOTS+ key. If you persist the private
 * key, durably save its updated state before releasing the signature.
 * Reusing a leaf can allow forgeries. See Private_Key::stateful_operation().
 *
 * The format of an XMSS private key is not standardized. We use the following
 * format (big endian), identified by the OID XMSS-Private-Key
 * (1.3.6.1.4.1.25258.1.20):
 *
 * PrivateKey = u32str(OID) || root || SEED || u32str(idx) || SK_PRF || S_XMSS ||
 *              u8(WOTS+ derivation method) ||
 *              u32str(N) || Section[0] || ... || Section[N-1]
 *
 * Section = u32str(tag) || u32str(length) || body
 *
 * Sections with unknown tags are ignored. Tag 1 holds the nodes at height
 * max(0, h - 10) of the tree from left to right, so that they need not be
 * recomputed.
 *
 * Keys in the legacy format, which ends with the WOTS+ derivation method (or
 * before it, for keys created by Botan 2), identified by the OID
 * XMSS-draft-vangeest (0.4.0.127.0.15.1.1.13.0) and wrapped in an OCTET
 * STRING, are also accepted. Raw key bytes, which carry no
 * OID, are taken to be in the legacy format if they are wrapped in an OCTET
 * STRING or nothing follows the WOTS+ derivation method.
 *
 * [1] XMSS: Extended Hash-Based Signatures,
 *     Request for Comments: 8391
 *     Release: May 2018.
 *     https://datatracker.ietf.org/doc/rfc8391/
 **/

BOTAN_DIAGNOSTIC_PUSH
BOTAN_DIAGNOSTIC_IGNORE_INHERITED_VIA_DOMINANCE

class BOTAN_PUBLIC_API(2, 0) XMSS_PrivateKey final : public virtual XMSS_PublicKey,
                                                     public virtual Private_Key {
   public:
      /**
      * Creates a new XMSS private key for the chosen XMSS signature method.
      * New seeds for public/private key and pseudo random function input are
      * generated using the provided RNG. The appropriate WOTS signature method
      * will be automatically set based on the chosen XMSS signature method.
      *
      * @param xmss_algo_id Identifier for the selected XMSS signature method.
      * @param rng A random number generator to use for key generation.
      * @param wots_derivation_method The method used to derive WOTS+ private keys
      **/
      XMSS_PrivateKey(XMSS_Parameters::xmss_algorithm_t xmss_algo_id,
                      RandomNumberGenerator& rng,
                      WOTS_Derivation_Method wots_derivation_method = WOTS_Derivation_Method::NIST_SP800_208);

      /**
       * Loads a private key from a PKCS #8 PrivateKeyInfo.
       *
       * The OID of @p alg_id selects the format of @p key_bits, as described
       * above. An AlgorithmIdentifier without an OID accepts raw key bytes in
       * either format.
       *
       * @param alg_id the PKCS #8 AlgorithmIdentifier
       * @param key_bits the private key bits
       **/
      XMSS_PrivateKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits);

      /**
       * Creates an XMSS_PrivateKey from a byte sequence produced by
       * raw_private_key().
       *
       * @param raw_key An XMSS private key serialized using raw_private_key().
       **/
      BOTAN_DEPRECATED("Use the constructor taking an AlgorithmIdentifier")
      BOTAN_FUTURE_EXPLICIT XMSS_PrivateKey(std::span<const uint8_t> raw_key);

      /**
       * Creates a new XMSS private key for the chosen XMSS signature method
       * using precomputed seeds for public/private keys and pseudo random
       * function input. The appropriate WOTS signature method will be
       * automatically set, based on the chosen XMSS signature method.
       *
       * @param xmss_algo_id Identifier for the selected XMSS signature method.
       * @param idx_leaf Index of the next unused leaf.
       * @param wots_priv_seed A seed to generate a Winternitz-One-Time-
       *                      Signature private key from.
       * @param prf a secret n-byte key sourced from a secure source
       *        of uniformly random data.
       * @param root Root node of the binary hash tree.
       * @param public_seed The public seed.
       * @param wots_derivation_method The method used to derive WOTS+ private keys
       **/
      XMSS_PrivateKey(XMSS_Parameters::xmss_algorithm_t xmss_algo_id,
                      size_t idx_leaf,
                      secure_vector<uint8_t> wots_priv_seed,
                      secure_vector<uint8_t> prf,
                      secure_vector<uint8_t> root,
                      secure_vector<uint8_t> public_seed,
                      WOTS_Derivation_Method wots_derivation_method = WOTS_Derivation_Method::NIST_SP800_208);

      bool stateful_operation() const override { return true; }

      bool check_key(RandomNumberGenerator& rng, bool strong) const override;

      std::unique_ptr<Public_Key> public_key() const override;

      /**
       * @return Index of the next unused leaf, or the number of leaves if
       *         the key is exhausted.
       **/
      BOTAN_DEPRECATED("Use remaining_operations()") size_t unused_leaf_index() const;

      /**
       * Retrieves the number of remaining signatures for this private key.
       */
      BOTAN_DEPRECATED("Use remaining_operations()") size_t remaining_signatures() const;

      std::optional<uint64_t> remaining_operations() const override;

      std::unique_ptr<PK_Ops::Signature> _create_signature_op(
         RandomNumberGenerator& rng, const PK_Signature_Options_Reader& options) const override;

      secure_vector<uint8_t> private_key_bits() const override;

      AlgorithmIdentifier pkcs8_algorithm_identifier() const override;

      /**
       * Generates a non standardized byte sequence representing the XMSS
       * private key, in the format described above.
       **/
      secure_vector<uint8_t> raw_private_key() const;

      WOTS_Derivation_Method wots_derivation_method() const;

      /**
       * Mark the private seed and the PRF key as secret for constant-time
       * checking (see CT::poison). This has no effect unless the library was
       * built with valgrind support and is running under valgrind.
       *
       * @warning this is an implementation detail which is not for
       * public use and not covered by SemVer.
       */
      void _const_time_poison() const;

      /**
       * Mark the private seed and the PRF key as no longer secret
       *
       * @warning this is an implementation detail which is not for
       * public use and not covered by SemVer.
       */
      void _const_time_unpoison() const;

   private:
      friend class XMSS_Signature_Operation;

      explicit XMSS_PrivateKey(std::shared_ptr<XMSS_PrivateKey_Internal> sk);

      /**
       * Reserve the next unused leaf
       *
       * @param auth_path Output buffer for the leaf's authentication path
       * @param hash The hash function to use
       * @return The index of the leaf
       */
      size_t reserve_leaf(std::span<uint8_t> auth_path, XMSS_Hash& hash) const;

      /**
       * Discard the tree nodes kept for signing, so that they are recomputed
       * from the seed
       */
      void discard_cached_tree() const;

      const secure_vector<uint8_t>& prf_value() const;

      XMSS_WOTS_PrivateKey wots_private_key_for(const XMSS_Address& adrs, XMSS_Hash& hash) const;

      std::shared_ptr<const XMSS_PrivateKey_Internal> m_private;
};

BOTAN_DIAGNOSTIC_POP

}  // namespace Botan

#endif
