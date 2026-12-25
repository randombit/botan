/*
 * Hierarchical Signature System (HSS) / Leighton-Micali Signature (LMS)
 * hash-based signature algorithm (RFC 8554).
 *
 * (C) 2023 Jack Lloyd
 *     2023 Philippe Lieser, Fabian Albert - Rohde & Schwarz Cybersecurity GmbH
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#ifndef BOTAN_HSS_LMS_H_
#define BOTAN_HSS_LMS_H_

#include <botan/pk_keys.h>

#include <memory>
#include <vector>

namespace Botan {

class HSS_LMS_PublicKeyInternal;
class HSS_LMS_PrivateKeyInternal;

/**
 * @brief An HSS/LMS public key.
 *
 * Implementation of the Hierarchical Signature System (HSS) of
 * Leighton-Micali Hash-Based Signatures (LMS) defined in RFC 8554
 * (https://www.rfc-editor.org/rfc/rfc8554.html).
 *
 * To derive seeds for single LMS trees in the HSS-multitree, the method (SECRET_METHOD 2)
 * of the reference implementation (https://github.com/cisco/hash-sigs) is used.
 */
class BOTAN_PUBLIC_API(3, 5) HSS_LMS_PublicKey : public virtual Public_Key {
   public:
      /**
       * @brief Load a public key from an X.509 SubjectPublicKeyInfo.
       */
      HSS_LMS_PublicKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits);

      /**
       * @brief Load an existing public key using its bytes.
       */
      BOTAN_DEPRECATED("Use the constructor taking an AlgorithmIdentifier")
      BOTAN_FUTURE_EXPLICIT HSS_LMS_PublicKey(std::span<const uint8_t> pub_key_bytes);

      ~HSS_LMS_PublicKey() override;
      HSS_LMS_PublicKey(const HSS_LMS_PublicKey& other) = default;
      HSS_LMS_PublicKey(HSS_LMS_PublicKey&& other) = default;
      HSS_LMS_PublicKey& operator=(const HSS_LMS_PublicKey& other) = delete;
      HSS_LMS_PublicKey& operator=(HSS_LMS_PublicKey&& other) = delete;

      size_t key_length() const override;

      std::string algo_name() const override;

      size_t estimated_strength() const override;
      AlgorithmIdentifier algorithm_identifier() const override;
      OID object_identifier() const override;
      bool check_key(RandomNumberGenerator& rng, bool strong) const override;
      std::vector<uint8_t> raw_public_key_bits() const override;
      std::vector<uint8_t> public_key_bits() const override;

      std::unique_ptr<PK_Ops::Verification> _create_verification_op(
         const PK_Signature_Options_Reader& options) const override;

      std::unique_ptr<PK_Ops::Verification> create_x509_verification_op(const AlgorithmIdentifier& signature_algorithm,
                                                                        std::string_view provider) const override;

      bool supports_operation(PublicKeyOperation op) const override;

      /**
       * @throws Not_Implemented for LMS public keys.
       */
      std::unique_ptr<Private_Key> generate_another(RandomNumberGenerator& rng) const override;

   protected:
      HSS_LMS_PublicKey() = default;

      std::shared_ptr<const HSS_LMS_PublicKeyInternal> m_public;  // NOLINT(*non-private-member-variable*)
};

BOTAN_DIAGNOSTIC_PUSH
BOTAN_DIAGNOSTIC_IGNORE_INHERITED_VIA_DOMINANCE

/**
 * @brief An HSS/LMS private key.
 *
 * @warning Each signature consumes an LM-OTS key in the bottom layer. If you
 * persist the private key, durably save its updated state before releasing
 * the signature. Reusing a leaf can allow forgeries. See
 * Private_Key::stateful_operation().
 *
 * The number and heights of the LMS trees determine how many signatures a
 * key can produce. See RFC 8554 Section 6.4 for parameter selection.
 *
 * The format of the HSS/LMS private key is not defined in RFC 8554. We use the
 * following format (big endian), identified by the OID HSS-LMS-Private-Key
 * (1.3.6.1.4.1.25258.1.19):
 *
 * PrivateKey = u32str(L) || u64str(idx) ||
 *              u32str(LMS algorithm id (root layer)) || u32str(LMOTS algorithm id (root layer)) ||
 *              ... ||
 *              u32str(LMS algorithm id (bottom layer)) || u32str(LMOTS algorithm id (bottom layer)) ||
 *              HSS_SEED || HSS_Identifier || T[1] ||
 *              u32str(N) || Section[0] || ... || Section[N-1]
 *
 *  L: Number of LMS layers
 *  idx: Next unused signing index, or the maximum signature count
 *       if the key is exhausted
 *  HSS_SEED: Seed to derive LMS Seeds (see RFC 8554 Appendix A) like in SECRET_METHOD 2 of
 *            https://github.com/cisco/hash-sigs. As long as the hash functions output length.
 *  HSS_Identifier: 16 bytes long.
 *  T[1]: Root of the top LMS tree.
 *
 * Section = u32str(tag) || u32str(length) || body
 *
 * Sections with unknown tags are ignored. Tag 1 holds the public data of an
 * LMS tree used by the next signature, so that it need not be recomputed:
 *
 * body = u32str(level) || u64str(tree number) || nodes || [ sig[level-1] || pub[level] ]
 *
 *  nodes: The nodes at height max(0, h - 10) of the tree, from left to right.
 *  sig[level-1] || pub[level]: Only for levels below the top; the signature
 *            by the parent tree over the tree's public key, followed by that
 *            public key, as they appear in an HSS signature.
 *
 * Keys in the legacy format, identified by the OID HSS-LMS-Private-Key-legacy
 * (1.3.6.1.4.1.25258.1.13), which only consists of the fields from L to
 * HSS_Identifier, are also accepted. Raw key bytes, which carry no OID, are
 * taken to be in the legacy format if nothing follows HSS_Identifier.
 *
 * Since the legacy format does not include T[1], loading such a key requires
 * computing the top LMS tree. Legacy keys for which HSS_LMS_PrivateKey::tree_hash_count
 * exceeds 10^10 are rejected; this includes any with a tree of height 25. They can be
 * converted to the current format using src/scripts/convert_hss_lms_key.py
 *
 * The HSS/LMS instance to use for creating new keys is defined using an algorithm parameter sting,
 * i.e. to define which hash function (hash), LMS tree height (h)
 * and OTS Winternitz coefficient widths (w) to use. The syntax is the following:
 *
 * HSS-LMS(<hash>,HW(<h>,<w>),HW(<h>,<w>),...)
 *
 * e.g. 'HSS-LMS(SHA-256,HW(5,1),HW(5,1))' to use SHA-256 in a two-layer HSS instance
 * with a LMS tree height 5 and w=1. The following parameters are allowed (which are
 * specified in RFC 8554 and draft-fluhrer-lms-more-parm-sets-11):
 *
 * hash: 'SHA-256', 'Truncated(SHA-256,192)', 'SHAKE-256(256)', SHAKE-256(192)
 * h: '5', '10', '15', '20', '25'
 * w: '1', '2', '4', '8'
 *
 * Note: The selected hash function is also used for seed derivation.
 */
class BOTAN_PUBLIC_API(3, 5) HSS_LMS_PrivateKey final : public virtual HSS_LMS_PublicKey,
                                                        public virtual Private_Key {
   public:
      /**
       * @brief Load a private key from a PKCS #8 PrivateKeyInfo.
       */
      HSS_LMS_PrivateKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits);

      /**
       * @brief Load an existing LMS private key using its bytes
       */
      BOTAN_DEPRECATED("Use the constructor taking an AlgorithmIdentifier")
      BOTAN_FUTURE_EXPLICIT HSS_LMS_PrivateKey(std::span<const uint8_t> private_key_bytes);

      /**
       * @brief Construct a new hss lms privatekey object.
       *
       * @param rng random number generator
       * @param algo_params string is format 'HSS-LMS(<hash>,HW(<h>,<w>),HW(<h>,<w>),...)'
       */
      HSS_LMS_PrivateKey(RandomNumberGenerator& rng, std::string_view algo_params);

      ~HSS_LMS_PrivateKey() override;
      HSS_LMS_PrivateKey(const HSS_LMS_PrivateKey& other) = delete;
      HSS_LMS_PrivateKey(HSS_LMS_PrivateKey&& other) = default;
      HSS_LMS_PrivateKey& operator=(const HSS_LMS_PrivateKey& other) = delete;
      HSS_LMS_PrivateKey& operator=(HSS_LMS_PrivateKey&& other) = delete;

      secure_vector<uint8_t> private_key_bits() const override;
      secure_vector<uint8_t> raw_private_key_bits() const override;
      std::unique_ptr<Public_Key> public_key() const override;

      AlgorithmIdentifier pkcs8_algorithm_identifier() const override;

      /**
       * A strong check computes the whole top LMS tree, to verify that the
       * public key matches the secret seed.
       */
      bool check_key(RandomNumberGenerator& rng, bool strong) const override;

      bool stateful_operation() const override { return true; }

      /**
       * Retrieves the number of remaining signatures for this private key.
       */
      std::optional<uint64_t> remaining_operations() const override;

      /**
       * The number of hash computations needed to build one LMS tree at every
       * level of this key, which depends only on its parameters.
       *
       * This is the approximate cost of the first signature with a key which does
       * not have any trees cached, and an upper bound for a strong check_key. An
       * application accepting private keys from untrusted sources can use it to
       * reject keys which are too expensive to use. Note that a key in the legacy
       * format already requires computing the top tree when it is loaded.
       */
      uint64_t tree_hash_count() const;

      std::unique_ptr<Private_Key> generate_another(RandomNumberGenerator& rng) const override;

      std::unique_ptr<PK_Ops::Signature> _create_signature_op(
         RandomNumberGenerator& rng, const PK_Signature_Options_Reader& options) const override;

   private:
      explicit HSS_LMS_PrivateKey(std::shared_ptr<HSS_LMS_PrivateKeyInternal> sk);

      std::shared_ptr<const HSS_LMS_PrivateKeyInternal> m_private;
};

BOTAN_DIAGNOSTIC_POP

}  // namespace Botan

#endif
