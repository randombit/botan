/*
 * XMSS^MT Keys
 * (C) 2026 Johannes Roth - MTG AG
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#ifndef BOTAN_XMSSMT_H_
#define BOTAN_XMSSMT_H_

#include <botan/exceptn.h>
#include <botan/pk_keys.h>
#include <botan/xmssmt_parameters.h>
#include <memory>
#include <span>
#include <vector>

namespace Botan {

class RandomNumberGenerator;
class XMSS_Address;
class XMSS_Hash;
class XMSS_WOTS_PrivateKey;
class XMSSMT_PublicKey_Internal;
class XMSSMT_PrivateKey_Internal;
class XMSSMT_Verification_Operation;

/**
 * An XMSS^MT: Extended Hash-Based Signature public key.
 *
 * [1] XMSS: Extended Hash-Based Signatures,
 *     Request for Comments: 8391
 *     Release: May 2018.
 *     https://datatracker.ietf.org/doc/rfc8391/
 **/
class BOTAN_PUBLIC_API(3, 15) XMSSMT_PublicKey : public virtual Public_Key {
   public:
      /**
       * Loads a public key from an X.509 SubjectPublicKeyInfo.
       *
       * Public key must be encoded as in RFC 9802.
       *
       * @param alg_id the X.509 AlgorithmIdentifier
       * @param key_bits public key bits
       */
      XMSSMT_PublicKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits);

      /**
       * Creates a new XMSS^MT public key for a chosen XMSS^MT signature method as
       * well as pre-computed root node and public_seed values.
       *
       * @param xmssmt_oid Identifier for the selected XMSS^MT signature method.
       * @param root Root node value.
       * @param public_seed Public seed value.
       **/
      XMSSMT_PublicKey(XMSSMT_Parameters::xmssmt_algorithm_t xmssmt_oid,
                       secure_vector<uint8_t> root,
                       secure_vector<uint8_t> public_seed);

      std::string algo_name() const override { return "XMSSMT"; }

      AlgorithmIdentifier algorithm_identifier() const override {
         return AlgorithmIdentifier(object_identifier(), AlgorithmIdentifier::USE_EMPTY_PARAM);
      }

      bool check_key(RandomNumberGenerator& rng, bool strong) const override;

      size_t estimated_strength() const override;

      size_t key_length() const override;

      /**
       * Generates a byte sequence representing the XMSS^MT
       * public key, as defined in [1] (Section 4.2.2, "XMSS^MT Public Key")
       *
       * @return 4-byte OID, followed by n-byte root node, followed by
       *         public seed.
       **/
      std::vector<uint8_t> raw_public_key_bits() const override;

      /**
       * Returns the encoded public key as defined in RFC 9802.
       *
       * @return encoded public key bits
       **/
      std::vector<uint8_t> public_key_bits() const override;

      std::unique_ptr<Private_Key> generate_another(RandomNumberGenerator& rng) const final;

      bool supports_operation(PublicKeyOperation op) const override { return (op == PublicKeyOperation::Signature); }

      std::unique_ptr<PK_Ops::Verification> _create_verification_op(
         const PK_Signature_Options_Reader& options) const override;

      std::unique_ptr<PK_Ops::Verification> create_x509_verification_op(const AlgorithmIdentifier& alg_id,
                                                                        std::string_view provider) const override;

   protected:
      friend class XMSSMT_Verification_Operation;

      const secure_vector<uint8_t>& public_seed() const;

      const secure_vector<uint8_t>& root() const;

      const XMSSMT_Parameters& xmssmt_parameters() const;

   private:
      std::shared_ptr<const XMSSMT_PublicKey_Internal> m_public_key;
};

/**
 * An XMSS^MT: Extended Hash-Based Signature private key.
 *
 * @warning Each signature consumes a WOTS+ key in the bottom layer. If you
 * persist the private key, durably save its updated state before releasing
 * the signature. Reusing a leaf can allow forgeries. See
 * Private_Key::stateful_operation().
 *
 * The format of an XMSS^MT private key is not standardized. We use the
 * following format (big endian), identified by the OID XMSSMT-Private-Key
 * (1.3.6.1.4.1.25258.1.21):
 *
 * PrivateKey = u32str(OID) || root || SEED || u64str(idx) || SK_PRF || S_XMSS ||
 *              u32str(N) || Section[0] || ... || Section[N-1]
 *
 * Section = u32str(tag) || u32str(length) || body
 *
 * Sections with unknown tags are ignored. Tag 1 holds one of the trees used by
 * the next signature, so that it need not be recomputed. There is at most one
 * such section per layer, starting with the top layer (d - 1), and going down
 * without gaps:
 *
 * Tree = u32str(layer) || u64str(position within the layer) ||
 *        nodes at height max(0, h/d - 10) from left to right ||
 *        WOTS+ signature and authentication path of the root of this tree, by
 *        the tree above (not present for the top layer)
 *
 * [1] XMSS: Extended Hash-Based Signatures,
 *     Request for Comments: 8391
 *     Release: May 2018.
 *     https://datatracker.ietf.org/doc/rfc8391/
 **/

BOTAN_DIAGNOSTIC_PUSH
BOTAN_DIAGNOSTIC_IGNORE_INHERITED_VIA_DOMINANCE

class BOTAN_PUBLIC_API(3, 15) XMSSMT_PrivateKey final : public virtual XMSSMT_PublicKey,
                                                        public virtual Private_Key {
   public:
      /**
      * Creates a new XMSS^MT private key for the chosen XMSS^MT signature method.
      * New seeds for public/private key and pseudo random function input are
      * generated using the provided RNG. The appropriate WOTS signature method
      * will be automatically set based on the chosen XMSS^MT signature method.
      *
      * @param xmssmt_algo_id Identifier for the selected XMSS^MT signature method.
      * @param rng A random number generator to use for key generation.
      **/
      XMSSMT_PrivateKey(XMSSMT_Parameters::xmssmt_algorithm_t xmssmt_algo_id, RandomNumberGenerator& rng);

      /**
       * Loads the private key from the algorithm identifier and key bits
       * of a PKCS #8 PrivateKeyInfo.
       *
       * Use the latest encoding of the key. Never change the parameter set
       * or reuse the seeds with a different parameter set. Botan tracks the
       * signing index separately for each parameter set.
       *
       * @param alg_id the PKCS #8 AlgorithmIdentifier. One without an OID is
       *        also accepted.
       * @param key_bits An XMSS^MT private key serialized using raw_private_key_bits().
       **/
      XMSSMT_PrivateKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits);

      bool stateful_operation() const override { return true; }

      bool check_key(RandomNumberGenerator& rng, bool strong) const override;

      std::unique_ptr<Public_Key> public_key() const override;

      std::optional<uint64_t> remaining_operations() const override;

      std::unique_ptr<PK_Ops::Signature> _create_signature_op(
         RandomNumberGenerator& rng, const PK_Signature_Options_Reader& options) const override;

      secure_vector<uint8_t> private_key_bits() const override;

      /**
       * Returns the private key in the Botan-specific format described above.
       * For XMSS^MT this is identical to private_key_bits().
       **/
      secure_vector<uint8_t> raw_private_key_bits() const override;

      AlgorithmIdentifier pkcs8_algorithm_identifier() const override;

   private:
      friend class XMSSMT_Signature_Operation;

      explicit XMSSMT_PrivateKey(std::shared_ptr<XMSSMT_PrivateKey_Internal> sk);

      /**
       * Reserve the next unused leaf
       *
       * @param[out] auth_path_and_sigs The authentication path of the bottom
       *             layer followed by the reduced signatures of the upper layers,
       *             in order from the bottom up.
       * @param hash The hash function to use
       * @return The index of the leaf
       */
      uint64_t reserve_leaf(std::span<uint8_t> auth_path_and_sigs, XMSS_Hash& hash) const;

      /**
       * Discard the trees kept for signing, so that they are recomputed from
       * the seed
       */
      void discard_cached_trees() const;

      const secure_vector<uint8_t>& prf_value() const;

      XMSS_WOTS_PrivateKey wots_private_key_for(const XMSS_Address& adrs, XMSS_Hash& hash) const;

      std::shared_ptr<const XMSSMT_PrivateKey_Internal> m_private;
};

BOTAN_DIAGNOSTIC_POP

}  // namespace Botan

#endif
