/*
 * Module Lattice Key Encapsulation Mechanism (ML-KEM)
 * Based on the public domain reference implementation by the
 * designers (https://github.com/pq-crystals/kyber)
 *
 * Further changes
 * (C) 2021-2024 Jack Lloyd
 * (C) 2021-2022 Manuel Glaser and Michael Boric, Rohde & Schwarz Cybersecurity
 * (C) 2021-2022 René Meusel and Hannes Rantzsch, neXenio GmbH
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_ML_KEM_H_
#define BOTAN_ML_KEM_H_

#include <botan/module_lattice_keys.h>
#include <botan/pk_keys.h>
#include <span>

namespace Botan {

class BOTAN_PUBLIC_API(3, 0) ML_KEM_Mode final {
   public:
      enum Mode : uint8_t /* NOLINT(*-use-enum-class) */ {
         // TODO(Botan4) remove all Kyber* values when Kyber R3 is dropped

         // Kyber512 as proposed in round 3 of the NIST competition
         Kyber512_R3 BOTAN_DEPRECATED("Kyber R3 is deprecated - use ML-KEM") = 0,
         // Kyber768 as proposed in round 3 of the NIST competition
         Kyber768_R3 BOTAN_DEPRECATED("Kyber R3 is deprecated - use ML-KEM") = 1,
         // Kyber1024 as proposed in round 3 of the NIST competition
         Kyber1024_R3 BOTAN_DEPRECATED("Kyber R3 is deprecated - use ML-KEM") = 2,

         Kyber512 BOTAN_DEPRECATED("Kyber R3 is deprecated - use ML-KEM") = 0,
         Kyber768 BOTAN_DEPRECATED("Kyber R3 is deprecated - use ML-KEM") = 1,
         Kyber1024 BOTAN_DEPRECATED("Kyber R3 is deprecated - use ML-KEM") = 2,

         ML_KEM_512 = 3,
         ML_KEM_768 = 4,
         ML_KEM_1024 = 5,

         Kyber512_90s BOTAN_DEPRECATED("Kyber 90s mode is deprecated") = 6,
         Kyber768_90s BOTAN_DEPRECATED("Kyber 90s mode is deprecated") = 7,
         Kyber1024_90s BOTAN_DEPRECATED("Kyber 90s mode is deprecated") = 8,
      };

      // NOLINTNEXTLINE(*-explicit-conversions,*-explicit-constructor)
      ML_KEM_Mode(Mode mode);

      explicit ML_KEM_Mode(const OID& oid);
      explicit ML_KEM_Mode(std::string_view str);

      OID object_identifier() const;
      std::string to_string() const;

      Mode mode() const { return m_mode; }

      // TODO(Botan4) remove is_90s and is_modern when Kyber R3 is dropped
      BOTAN_DEPRECATED("Kyber 90s mode is deprecated") bool is_90s() const;

      BOTAN_DEPRECATED("Kyber 90s mode is deprecated") bool is_modern() const;

      // TODO(Botan4) deprecate this, as it is always true, when Kyber R3 is dropped
      bool is_ml_kem() const;

      // TODO(Botan4) remove this when Kyber R3 is dropped
      BOTAN_DEPRECATED("Kyber R3 is deprecated - use ML-KEM") bool is_kyber_round3() const;

      bool is_available() const;

      bool operator==(const ML_KEM_Mode& other) const { return m_mode == other.m_mode; }

      bool operator!=(const ML_KEM_Mode& other) const { return !(*this == other); }

   private:
      Mode m_mode;
};

class ML_KEM_PublicKeyInternal;
class ML_KEM_PrivateKeyInternal;

class BOTAN_PUBLIC_API(3, 0) ML_KEM_PublicKey : public virtual Public_Key {
   public:
      ML_KEM_PublicKey(std::span<const uint8_t> pub_key, ML_KEM_Mode mode);

      ML_KEM_PublicKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits);

      ML_KEM_PublicKey(const ML_KEM_PublicKey& other);
      ML_KEM_PublicKey& operator=(const ML_KEM_PublicKey& other) = default;
      ML_KEM_PublicKey(ML_KEM_PublicKey&& other) = default;
      ML_KEM_PublicKey& operator=(ML_KEM_PublicKey&& other) = default;

      ~ML_KEM_PublicKey() override = default;

      std::string algo_name() const override;

      AlgorithmIdentifier algorithm_identifier() const override;

      OID object_identifier() const override;

      size_t key_length() const override;

      size_t estimated_strength() const override;

      std::vector<uint8_t> raw_public_key_bits() const override;

      std::vector<uint8_t> public_key_bits() const override;

      bool check_key(RandomNumberGenerator& rng, bool strong) const override;

      std::unique_ptr<Private_Key> generate_another(RandomNumberGenerator& rng) const final;

      bool supports_operation(PublicKeyOperation op) const override {
         return (op == PublicKeyOperation::KeyEncapsulation);
      }

      std::unique_ptr<PK_Ops::KEM_Encryption> _create_kem_encryption_op(
         const PK_KEM_Options_Reader& options) const override;

      ML_KEM_Mode mode() const;

   protected:
      ML_KEM_PublicKey() = default;

      std::shared_ptr<const ML_KEM_PublicKeyInternal> m_public;  // NOLINT(*non-private-member-variable*)
};

BOTAN_DIAGNOSTIC_PUSH
BOTAN_DIAGNOSTIC_IGNORE_INHERITED_VIA_DOMINANCE

class BOTAN_PUBLIC_API(3, 0) ML_KEM_PrivateKey final : public virtual ML_KEM_PublicKey,
                                                       public virtual Module_Lattice_PrivateKey,
                                                       public virtual Private_Key {
   public:
      /**
       * Create a new private key.
       *
       * New ML-KEM keys are encoded in the format MlPrivateKeyFormat::Seed,
       * new Kyber round 3 keys in MlPrivateKeyFormat::Expanded.
       */
      ML_KEM_PrivateKey(RandomNumberGenerator& rng, ML_KEM_Mode mode);

      /**
       * Import a private key using its key bytes.
       *
       * ML-KEM keys are accepted in all three CHOICE alternatives of RFC 9935
       * (seed, expanded key, or both) and, for backwards compatibility, as the
       * raw 64-byte seed d || z or the raw expanded key of FIPS 203. Kyber
       * round 3 keys are accepted as the raw expanded key only. The detected
       * format is retained, see private_key_format().
       */
      ML_KEM_PrivateKey(std::span<const uint8_t> sk, ML_KEM_Mode mode);

      /**
       * Import a private key using its key bytes. See the constructor above
       * for the accepted encodings.
       */
      ML_KEM_PrivateKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits);

      std::unique_ptr<Public_Key> public_key() const override;

      bool check_key(RandomNumberGenerator& rng, bool strong) const override;

      std::unique_ptr<PK_Ops::KEM_Decryption> _create_kem_decryption_op(
         RandomNumberGenerator& rng, const PK_KEM_Options_Reader& options) const override;

      /**
       * The format this key was loaded from, or the default format of a newly
       * generated key (MlPrivateKeyFormat::Seed for ML-KEM). It is the format
       * used for private_key_bits(), private_key_info() and
       * raw_private_key_bits().
       *
       * Note that keys that contain the seed can be serialized in any format
       * using the formatted_*() methods, whereas keys loaded from an expanded
       * key can NOT be serialized as seed.
       */
      MlPrivateKeyFormat private_key_format() const override;

      /**
       * The raw key material in the given @p format: the 64-byte seed d || z
       * or the expanded key of FIPS 203, without ASN.1 wrapping.
       *
       * @throws Encoding_Error for MlPrivateKeyFormat::Both (no raw encoding
       *         exists), for MlPrivateKeyFormat::Seed if the key was loaded
       *         from an expanded key (and thus holds no seed), and for
       *         anything but MlPrivateKeyFormat::Expanded on Kyber round 3 keys.
       */
      secure_vector<uint8_t> formatted_raw_private_key_bits(MlPrivateKeyFormat format) const override;

      /**
       * The ML-KEM-PrivateKey CHOICE encoding of RFC 9935 in the given
       * @p format, i.e. the content of the PKCS#8 privateKey field. Kyber
       * round 3 keys are encoded as the raw expanded key
       * (MlPrivateKeyFormat::Expanded only).
       *
       * @throws Encoding_Error if the key cannot be encoded in @p format
       *         (see formatted_raw_private_key_bits())
       */
      secure_vector<uint8_t> formatted_private_key_bits(MlPrivateKeyFormat format) const override;

      BOTAN_DEPRECATED("Use formatted_raw_private_key_bits")
      secure_vector<uint8_t> private_key_bits_with_format(MlPrivateKeyFormat format) const {
         return formatted_raw_private_key_bits(format);
      }

   private:
      std::shared_ptr<const ML_KEM_PrivateKeyInternal> m_private;
      MlPrivateKeyFormat m_private_key_format;
};

BOTAN_DIAGNOSTIC_POP

}  // namespace Botan

#endif
