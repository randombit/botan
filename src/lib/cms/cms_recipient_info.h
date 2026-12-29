/*
* CMS RecipientInfo
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_CMS_RECIPIENT_INFO_H_
#define BOTAN_CMS_RECIPIENT_INFO_H_

#include <botan/asn1_obj.h>
#include <botan/cms.h>
#include <botan/secmem.h>
#include <botan/internal/cms_types.h>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace Botan {

class DER_Encoder;

}  // namespace Botan

namespace Botan::CMS {

/**
* One alternative of the RFC 5652 RecipientInfo CHOICE
*/
class RecipientInfo {
   public:
      RecipientInfo() = default;
      virtual ~RecipientInfo() = default;

      RecipientInfo(const RecipientInfo& other) = delete;
      RecipientInfo(RecipientInfo&& other) = delete;
      RecipientInfo& operator=(const RecipientInfo& other) = delete;
      RecipientInfo& operator=(RecipientInfo&& other) = delete;

      /**
      * Decode a RecipientInfo. An alternative which is not supported
      * (kari, kekri, pwri, or an ori of unknown type) is checked for a
      * valid version and results in an object matching no certificate.
      */
      static std::unique_ptr<RecipientInfo> decode(const BER_Object& obj);

      virtual void encode_into(DER_Encoder& to) const = 0;

      /**
      * The lowest EnvelopedData version (RFC 5652 6.1) that can carry
      * this RecipientInfo
      */
      virtual size_t enveloped_data_version() const = 0;

      /**
      * Return true if @p cert identifies the recipient
      */
      virtual bool matches(const X509_Certificate& cert) const = 0;

      /**
      * Recover the content encryption key, which is expected to be
      * @p cek_len bytes long. Throws Decryption_Error if the key
      * encryption algorithm is not accepted by @p options.
      */
      virtual secure_vector<uint8_t> unwrap_cek(const Private_Key& key,
                                                size_t cek_len,
                                                const Decryption_Options& options,
                                                RandomNumberGenerator& rng) const = 0;
};

/**
* RFC 5652 KeyTransRecipientInfo, using RSA
*/
class KeyTransRecipientInfo final : public RecipientInfo {
   public:
      /**
      * Throws Invalid_Argument unless @p cert has an RSA key which may
      * be used for encryption, and @p padding is "OAEP(SHA-256)" or
      * "PKCS1v15"
      */
      static void check_recipient(const X509_Certificate& cert, std::string_view padding);

      /**
      * Encrypt @p cek to the holder of @p cert
      */
      KeyTransRecipientInfo(const X509_Certificate& cert,
                            std::string_view padding,
                            std::span<const uint8_t> cek,
                            RandomNumberGenerator& rng);

      /**
      * Decode a KeyTransRecipientInfo SEQUENCE
      */
      explicit KeyTransRecipientInfo(const BER_Object& obj);

      void encode_into(DER_Encoder& to) const override;

      size_t enveloped_data_version() const override { return version(); }

      bool matches(const X509_Certificate& cert) const override { return m_rid.matches(cert); }

      secure_vector<uint8_t> unwrap_cek(const Private_Key& key,
                                        size_t cek_len,
                                        const Decryption_Options& options,
                                        RandomNumberGenerator& rng) const override;

   private:
      size_t version() const;

      SignerIdentifier m_rid;
      AlgorithmIdentifier m_key_enc_alg;
      std::vector<uint8_t> m_encrypted_key;
};

/**
* RFC 9629 KEMRecipientInfo, which is carried in an OtherRecipientInfo
*/
class KEMRecipientInfo final : public RecipientInfo {
   public:
      /**
      * Throws Invalid_Argument unless @p cert can be used as a KEM recipient
      */
      static void check_recipient(const X509_Certificate& cert);

      /**
      * Encrypt @p cek to the holder of @p cert. The KDF is HKDF-SHA-256
      * and the key wrap is AES-256 key wrap.
      */
      KEMRecipientInfo(const X509_Certificate& cert, std::span<const uint8_t> cek, RandomNumberGenerator& rng);

      /**
      * Decode a KEMRecipientInfo SEQUENCE, the oriValue of an
      * OtherRecipientInfo of type id-ori-kem
      */
      explicit KEMRecipientInfo(const BER_Object& obj);

      void encode_into(DER_Encoder& to) const override;

      size_t enveloped_data_version() const override { return 3; }

      bool matches(const X509_Certificate& cert) const override { return m_rid.matches(cert); }

      secure_vector<uint8_t> unwrap_cek(const Private_Key& key,
                                        size_t cek_len,
                                        const Decryption_Options& options,
                                        RandomNumberGenerator& rng) const override;

   private:
      SignerIdentifier m_rid;
      AlgorithmIdentifier m_kem_alg;
      std::vector<uint8_t> m_kemct;
      AlgorithmIdentifier m_kdf_alg;
      size_t m_kek_len = 0;
      std::optional<std::vector<uint8_t>> m_ukm;
      AlgorithmIdentifier m_wrap_alg;
      std::vector<uint8_t> m_encrypted_key;
};

}  // namespace Botan::CMS

#endif
