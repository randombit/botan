/*
 * SLH-DSA - Stateless Hash-Based Digital Signature Standard - FIPS 205
 * Based on the creative commons (CC0 1.0) SPHINCS+ reference implementation by the
 * designers (https://github.com/sphincs/sphincsplus/)
 *
 * (C) 2023,2024 Jack Lloyd
 *     2023 Fabian Albert, René Meusel, Amos Treiber - Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#ifndef BOTAN_SLH_DSA_H_
#define BOTAN_SLH_DSA_H_

#include <botan/asn1_obj.h>
#include <botan/pk_keys.h>

#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace Botan {

enum class SLH_DSA_Hash_Type : uint8_t {
   Shake256,
   Sha256,
   // TODO(Botan4) remove this when SPHINCS+ is dropped
   Haraka BOTAN_DEPRECATED("Haraka is not and will not be supported"),  ///< Haraka is currently not supported
};

enum class SLH_DSA_Parameter_Set : uint8_t {
   // TODO(Botan4) remove the Sphincs* values when SPHINCS+ is dropped

   // SPHINCS+ as specified in round 3.1 of the NIST competition
   Sphincs128Small BOTAN_DEPRECATED("SPHINCS+ is deprecated - use SLH-DSA"),
   Sphincs128Fast BOTAN_DEPRECATED("SPHINCS+ is deprecated - use SLH-DSA"),
   Sphincs192Small BOTAN_DEPRECATED("SPHINCS+ is deprecated - use SLH-DSA"),
   Sphincs192Fast BOTAN_DEPRECATED("SPHINCS+ is deprecated - use SLH-DSA"),
   Sphincs256Small BOTAN_DEPRECATED("SPHINCS+ is deprecated - use SLH-DSA"),
   Sphincs256Fast BOTAN_DEPRECATED("SPHINCS+ is deprecated - use SLH-DSA"),

   // SLH-DSA as specified in FIPS 205
   SLHDSA128Small,
   SLHDSA128Fast,
   SLHDSA192Small,
   SLHDSA192Fast,
   SLHDSA256Small,
   SLHDSA256Fast,
};

/**
 * Container for all SLH-DSA parameters defined by a specific instance (see
 * FIPS 205, Table 2). Also contains getters for various
 * parameters that are derived from the given parameters.
 */
class BOTAN_PUBLIC_API(3, 1) SLH_DSA_Parameters final {
   public:
      static SLH_DSA_Parameters create(SLH_DSA_Parameter_Set set, SLH_DSA_Hash_Type hash);
      static SLH_DSA_Parameters create(std::string_view name);
      static SLH_DSA_Parameters create(const OID& oid);

      /**
       * @returns true iff the given parameter set and hash combination is available
       * in this build. Note that parameter sets can only be used if this function
       * evaluates to true.
       */
      bool is_available() const;

      /**
       * @returns the OID of the algorithm specified by those parameters
       */
      OID object_identifier() const;

      /**
       * @returns the algorithm specifier for the selected parameter set
       */
      AlgorithmIdentifier algorithm_identifier() const;

      /**
       * @returns the hash type used by those parameters
       */
      SLH_DSA_Hash_Type hash_type() const { return m_hash_type; }

      /**
       * @returns the generic algorithm parameterization set to be used by those parameters
       */
      SLH_DSA_Parameter_Set parameter_set() const { return m_set; }

      /**
       * @returns true for SLH-DSA parameter sets. False for SPHINCS+ Round 3.1 parameter sets.
       */
      // TODO(Botan4) deprecate this, as it is always true, when SPHINCS+ is dropped
      bool is_slh_dsa() const;

      /**
       * @returns a string representation of this parameter set
       */
      std::string to_string() const;

      /**
       * @returns the algorithm specifier of the hash function to be used
       */
      std::string hash_name() const;

      /**
       * @returns SLH-DSA security parameter in bytes
       */
      size_t n() const { return m_n; }

      /**
       * @returns Height of the SLH-DSA hypertree
       */
      uint32_t h() const { return m_h; }

      /**
       * @returns Number of XMSS layers in the SLH-DSA hypertree
       */
      uint32_t d() const { return m_d; }

      /**
       * This is the desired height of the FORS trees, aka `log(t)` with t being
       * the number of leaves in each FORS tree.
       *
       * @returns Height of the FORS trees
       */
      uint32_t a() const { return m_a; }

      /**
       * @returns Number of FORS trees to use
       */
      uint32_t k() const { return m_k; }

      /**
       * @returns the Winternitz parameter for WOTS+ signatures
       */
      uint32_t w() const { return m_w; }

      /**
       * @returns the bit security given by Table 3 (NIST R3.1 submission, page 39) for the
       *          selected parameter set
       */
      uint32_t bitsec() const { return m_bitsec; }

      /**
       * @returns the tree height of an XMSS tree
       */
      uint32_t xmss_tree_height() const { return m_xmss_tree_height; }

      /**
       * @returns the byte length of a single xmss signature
       */
      uint32_t xmss_signature_bytes() const { return m_xmss_sig_bytes; }

      /**
       * @returns the byte length of a the xmss hypertree signature
       */
      uint32_t ht_signature_bytes() const { return m_ht_sig_bytes; }

      /**
       * @returns the base 2 logarithm of the Winternitz parameter for WOTS+ signatures
       */
      uint32_t log_w() const { return m_lg_w; }

      /**
       * @returns the len1 parameter for WOTS+ signatures
       */
      uint32_t wots_len_1() const { return m_wots_len1; }

      /**
       * @returns the len2 parameter for WOTS+ signatures
       */
      uint32_t wots_len_2() const { return m_wots_len2; }

      /**
       * @returns the len parameter for WOTS+ signatures
       */
      uint32_t wots_len() const { return m_wots_len; }

      /**
       * @returns the byte length of a WOTS+ signature
       */
      uint32_t wots_bytes() const { return m_wots_bytes; }

      /**
       * @returns the number of bytes a WOTS+ signature consists of
       */
      uint32_t wots_checksum_bytes() const { return m_wots_checksum_bytes; }

      /**
       * @returns the byte length of a FORS signature
       */
      uint32_t fors_signature_bytes() const { return m_fors_sig_bytes; }

      /**
       * @returns the byte length of the FORS input message
       */
      uint32_t fors_message_bytes() const { return m_fors_message_bytes; }

      /**
       * @returns the byte length of an SLH-DSA signature
       */
      uint32_t signature_bytes() const { return m_sig_bytes; }

      /**
       * @returns the byte length of an SLH-DSA signature
       */
      BOTAN_DEPRECATED("Use signature_bytes") uint32_t sphincs_signature_bytes() const { return signature_bytes(); }

      /**
       * @returns the byte length of an encoded public key for this parameter set
       */
      uint32_t public_key_bytes() const { return m_n * 2; }

      /**
       * @returns the byte length of an encoded private key for this parameter set
       */
      uint32_t private_key_bytes() const { return m_n * 2 + public_key_bytes(); }

      /**
       * @returns the byte length of the tree index output of H_msg
       */
      uint32_t tree_digest_bytes() const { return m_tree_digest_bytes; }

      /**
       * @returns the byte length of the leaf index output of H_msg
       */
      uint32_t leaf_digest_bytes() const { return m_leaf_digest_bytes; }

      /**
       * @returns the byte length of the output of H_msg. Corresponds to
       *          'm' of FIPS 205, Table 2.
       */
      uint32_t h_msg_digest_bytes() const { return m_h_msg_digest_bytes; }

   private:
      SLH_DSA_Parameters(SLH_DSA_Parameter_Set set,
                         SLH_DSA_Hash_Type hash_type,
                         uint32_t n,
                         uint32_t h,
                         uint32_t d,
                         uint32_t a,
                         uint32_t k,
                         uint32_t w,
                         uint32_t bitsec);

   private:
      SLH_DSA_Parameter_Set m_set;
      SLH_DSA_Hash_Type m_hash_type;
      uint32_t m_n;
      uint32_t m_h;
      uint32_t m_d;
      uint32_t m_a;
      uint32_t m_k;
      uint32_t m_w;
      uint32_t m_bitsec;
      uint32_t m_lg_w;
      uint32_t m_wots_len1;
      uint32_t m_wots_len2;
      uint32_t m_wots_len;
      uint32_t m_wots_bytes;
      uint32_t m_wots_checksum_bytes;
      uint32_t m_fors_message_bytes;
      uint32_t m_fors_sig_bytes;
      uint32_t m_sig_bytes;
      uint32_t m_xmss_tree_height;
      uint32_t m_xmss_sig_bytes;
      uint32_t m_ht_sig_bytes;

      uint32_t m_tree_digest_bytes;
      uint32_t m_leaf_digest_bytes;
      uint32_t m_h_msg_digest_bytes;
};

class SLH_DSA_PublicKeyInternal;
class SLH_DSA_PrivateKeyInternal;

/**
 * @brief An SLH-DSA (or SPHINCS+ Round 3.1) public key.
 *
 * For more information see the documentation of SLH_DSA_PrivateKey.
 */
class BOTAN_PUBLIC_API(3, 1) SLH_DSA_PublicKey : public virtual Public_Key {
   public:
      SLH_DSA_PublicKey(std::span<const uint8_t> pub_key, SLH_DSA_Parameter_Set type, SLH_DSA_Hash_Type hash);
      SLH_DSA_PublicKey(std::span<const uint8_t> pub_key, SLH_DSA_Parameters params);
      SLH_DSA_PublicKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits);

      ~SLH_DSA_PublicKey() override;

      SLH_DSA_PublicKey(const SLH_DSA_PublicKey& other) = default;
      SLH_DSA_PublicKey(SLH_DSA_PublicKey&& other) = default;
      SLH_DSA_PublicKey& operator=(const SLH_DSA_PublicKey& other) = default;
      SLH_DSA_PublicKey& operator=(SLH_DSA_PublicKey&& other) = default;

      size_t key_length() const override;

      std::string algo_name() const override;

      size_t estimated_strength() const override;
      AlgorithmIdentifier algorithm_identifier() const override;
      OID object_identifier() const override;
      bool check_key(RandomNumberGenerator& rng, bool strong) const override;
      std::vector<uint8_t> raw_public_key_bits() const override;
      std::vector<uint8_t> public_key_bits() const override;

      std::unique_ptr<Private_Key> generate_another(RandomNumberGenerator& rng) const final;

      std::unique_ptr<PK_Ops::Verification> _create_verification_op(
         const PK_Signature_Options_Reader& options) const override;

      std::unique_ptr<PK_Ops::Verification> create_x509_verification_op(const AlgorithmIdentifier& signature_algorithm,
                                                                        std::string_view provider) const override;

      bool supports_operation(PublicKeyOperation op) const override;

   protected:
      SLH_DSA_PublicKey() = default;

      std::shared_ptr<const SLH_DSA_PublicKeyInternal> m_public;  // NOLINT(*non-private-member-variable*)
};

BOTAN_DIAGNOSTIC_PUSH
BOTAN_DIAGNOSTIC_IGNORE_INHERITED_VIA_DOMINANCE

/**
 * @brief An SLH-DSA private key.
 *
 * This class represents an SLH-DSA private key (or a SPHINCS+ Round 3.1 private key).
 * Supported are all parameter sets defined in FIPS 205, Section 11. Parameter
 * sets are specified using the SLH_DSA_Parameter_Set and
 * SLH_DSA_Hash_Type enums, for example SLH-DSA-SHA2-128s is defined as
 * SLH_DSA_Parameter_Set::SLHDSA128Small and SLH_DSA_Hash_Type::Sha256.
 *
 * For legacy usage of SPHINCS+ Round 3 (deprecated), the parameter sets
 * Sphincs128Small, ..., Sphincs256Fast are used.
 *
 * TODO(Botan4) update this documentation when SPHINCS+ is dropped
 *
 * Note that the parameter sets denoted as 'small' optimize for signature size
 * at the expense of signing speed, whereas 'fast' trades larger signatures for
 * faster signing speeds.
 *
 * This implementation is based on the SPHINCS+
 * https://github.com/sphincs/sphincsplus/commit/06f42f47491085ac879a72b486ca8edb10891963
 * which implements SPHINCS+ Specification Round 3.1 (https://sphincs.org/data/sphincs+-r3.1-specification.pdf).
 * The used tweaked hashes are implemented according to the variant 'simple' ('robust' is not supported).
 */
class BOTAN_PUBLIC_API(3, 1) SLH_DSA_PrivateKey final : public virtual SLH_DSA_PublicKey,
                                                        public virtual Private_Key {
   public:
      SLH_DSA_PrivateKey(std::span<const uint8_t> private_key, SLH_DSA_Parameter_Set type, SLH_DSA_Hash_Type hash);
      SLH_DSA_PrivateKey(std::span<const uint8_t> private_key, SLH_DSA_Parameters params);
      SLH_DSA_PrivateKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits);
      SLH_DSA_PrivateKey(RandomNumberGenerator& rng, SLH_DSA_Parameter_Set type, SLH_DSA_Hash_Type hash);
      SLH_DSA_PrivateKey(RandomNumberGenerator& rng, SLH_DSA_Parameters params);

      ~SLH_DSA_PrivateKey() override;

      SLH_DSA_PrivateKey(const SLH_DSA_PrivateKey& other) = default;
      SLH_DSA_PrivateKey(SLH_DSA_PrivateKey&& other) = default;
      SLH_DSA_PrivateKey& operator=(const SLH_DSA_PrivateKey& other) = delete;
      SLH_DSA_PrivateKey& operator=(SLH_DSA_PrivateKey&& other) = delete;

      secure_vector<uint8_t> private_key_bits() const override;
      secure_vector<uint8_t> raw_private_key_bits() const override;
      std::unique_ptr<Public_Key> public_key() const override;

      bool check_key(RandomNumberGenerator& rng, bool strong) const override;

      std::unique_ptr<PK_Ops::Signature> _create_signature_op(
         RandomNumberGenerator& rng, const PK_Signature_Options_Reader& options) const override;

   private:
      std::shared_ptr<const SLH_DSA_PrivateKeyInternal> m_private;
};

BOTAN_DIAGNOSTIC_POP

}  // namespace Botan

#endif
