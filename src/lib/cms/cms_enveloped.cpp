/*
* CMS EnvelopedData and AuthEnvelopedData
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/cms.h>

#include <botan/aead.h>
#include <botan/assert.h>
#include <botan/ber_dec.h>
#include <botan/cipher_mode.h>
#include <botan/der_enc.h>
#include <botan/kdf.h>
#include <botan/rng.h>
#include <botan/x509cert.h>
#include <botan/internal/cms_helpers.h>
#include <botan/internal/cms_recipient_info.h>
#include <botan/internal/concat_util.h>
#include <botan/internal/fmt.h>
#include <botan/internal/mem_utils.h>

#include <algorithm>
#include <functional>
#include <tuple>

namespace Botan::CMS {

namespace {

// AES-GCM is carried in AuthEnvelopedData, AES-CBC in EnvelopedData

bool content_algo_is_gcm(std::string_view algo) {
   return algo == "AES-128/GCM" || algo == "AES-192/GCM" || algo == "AES-256/GCM";
}

bool content_algo_is_cbc(std::string_view algo) {
   return algo == "AES-128/CBC" || algo == "AES-192/CBC" || algo == "AES-256/CBC";
}

/*
* RFC 5084 3.2:
*    GCMParameters ::= SEQUENCE {
*      aes-nonce        OCTET STRING, -- recommended size is 12 octets
*      aes-ICVlen       AES-GCM-ICVlen DEFAULT 12 }
*/
std::vector<uint8_t> gcm_parameters(std::span<const uint8_t> nonce, size_t icv_len) {
   std::vector<uint8_t> params;
   DER_Encoder enc(params);
   enc.start_sequence().encode(nonce, ASN1_Type::OctetString);
   if(icv_len != 12) {
      enc.encode(icv_len);
   }
   enc.end_cons();
   return params;
}

std::pair<std::vector<uint8_t>, size_t> decode_gcm_parameters(std::span<const uint8_t> params) {
   std::vector<uint8_t> nonce;
   size_t icv_len = 12;

   BER_Decoder dec(params, BER_Decoder::Limits::DER());
   dec.start_sequence()
      .decode(nonce, ASN1_Type::OctetString)
      .decode_default(icv_len, ASN1_Type::Integer, ASN1_Class::Universal, size_t(12))
      .end_cons();
   dec.verify_end();

   if(nonce.empty() || nonce.size() > 64) {
      throw Decoding_Error("CMS GCMParameters nonce has invalid length");
   }
   if(icv_len < 12 || icv_len > 16) {
      throw Decoding_Error("CMS GCMParameters ICV length out of range");
   }
   return {std::move(nonce), icv_len};
}

struct EncryptedContentInfo {
      OID content_type;
      // The algorithm the content is encrypted with
      AlgorithmIdentifier cipher_alg;
      // The HKDF info, if the content key is derived from the CEK (RFC 9709)
      std::optional<std::vector<uint8_t>> cek_hkdf_info;
      std::vector<uint8_t> ciphertext;
      bool has_content = false;
};

void encode_encrypted_content_info(DER_Encoder& enc,
                                   const OID& content_type,
                                   const AlgorithmIdentifier& cipher_alg,
                                   std::span<const uint8_t> ciphertext) {
   enc.start_sequence()
      .encode(content_type)
      .encode(cipher_alg)
      .encode(ciphertext, ASN1_Type::OctetString, ASN1_Type(0), ASN1_Class::ContextSpecific)
      .end_cons();
}

EncryptedContentInfo decode_encrypted_content_info(BER_Decoder& dec) {
   EncryptedContentInfo eci;
   BER_Decoder seq = dec.start_sequence();
   seq.decode(eci.content_type).decode(eci.cipher_alg);

   if(eci.cipher_alg.oid() == OID::from_string("CMS.CEK-HKDF-SHA256")) {
      /*
      * RFC 9709 3: "The id-alg-cek-hkdf-sha256 parameters field has an
      * ASN.1 type of AlgorithmIdentifier."
      */
      eci.cek_hkdf_info = eci.cipher_alg.parameters();
      BER_Decoder(*eci.cek_hkdf_info, BER_Decoder::Limits::DER()).decode(eci.cipher_alg).verify_end();
   }

   if(seq.more_items()) {
      seq.decode(eci.ciphertext, ASN1_Type::OctetString, ASN1_Type(0), ASN1_Class::ContextSpecific);
      eci.has_content = true;
   }
   seq.end_cons();
   return eci;
}

struct OriginatorInfoVersionRequirements {
      bool has_v2_attribute_certificate = false;
      bool has_other_certificate_or_crl = false;
};

OriginatorInfoVersionRequirements inspect_originator_info(const BER_Object& obj) {
   std::vector<uint8_t> sequence;
   DER_Encoder(sequence).add_object(ASN1_Type::Sequence, ASN1_Class::Universal | ASN1_Class::Constructed, obj.data());
   BER_Decoder outer(sequence, BER_Decoder::Limits::BER());
   BER_Decoder info = outer.start_sequence();

   OriginatorInfoVersionRequirements requirements;
   bool certs_seen = false;
   bool crls_seen = false;
   while(info.more_items()) {
      const BER_Object field = info.get_next_object();
      if(field.is_a(ASN1_Type(0), ASN1_Class::ContextSpecific | ASN1_Class::Constructed)) {
         if(certs_seen || crls_seen) {
            throw Decoding_Error("CMS OriginatorInfo contains duplicate or out-of-order certificates fields");
         }
         certs_seen = true;

         std::vector<uint8_t> cert_set;
         DER_Encoder(cert_set).add_object(
            ASN1_Type::Set, ASN1_Class::Universal | ASN1_Class::Constructed, field.data());
         BER_Decoder cert_choices(cert_set, BER_Decoder::Limits::BER());
         while(cert_choices.more_items()) {
            const BER_Object choice = cert_choices.get_next_object();
            requirements.has_v2_attribute_certificate |=
               choice.is_a(ASN1_Type(2), ASN1_Class::ContextSpecific | ASN1_Class::Constructed);
            requirements.has_other_certificate_or_crl |=
               choice.is_a(ASN1_Type(3), ASN1_Class::ContextSpecific | ASN1_Class::Constructed);
         }
         cert_choices.verify_end();
      } else if(field.is_a(ASN1_Type(1), ASN1_Class::ContextSpecific | ASN1_Class::Constructed)) {
         if(crls_seen) {
            throw Decoding_Error("CMS OriginatorInfo contains duplicate crls fields");
         }
         crls_seen = true;

         std::vector<uint8_t> crl_set;
         DER_Encoder(crl_set).add_object(ASN1_Type::Set, ASN1_Class::Universal | ASN1_Class::Constructed, field.data());
         BER_Decoder crl_choices(crl_set, BER_Decoder::Limits::BER());
         while(crl_choices.more_items()) {
            const BER_Object choice = crl_choices.get_next_object();
            requirements.has_other_certificate_or_crl |=
               choice.is_a(ASN1_Type(1), ASN1_Class::ContextSpecific | ASN1_Class::Constructed);
         }
         crl_choices.verify_end();
      } else {
         throw Decoding_Error("CMS OriginatorInfo has an unexpected field");
      }
   }

   info.end_cons();
   outer.verify_end();
   return requirements;
}

/*
* Recover the plaintext given the CEK. For AEAD modes @p mac holds the
* tag from the AuthEnvelopedData mac field and @p aad the AAD encoding
* (the re-tagged authAttrs, or empty).
*/
secure_vector<uint8_t> decrypt_content(const EncryptedContentInfo& eci,
                                       std::span<const uint8_t> cek,
                                       std::span<const uint8_t> mac,
                                       std::span<const uint8_t> aad,
                                       bool expect_aead) {
   if(!eci.has_content) {
      throw Decoding_Error("CMS encryptedContent is absent, cannot decrypt");
   }

   const std::string cipher_name = eci.cipher_alg.oid().human_name_or_empty();
   const bool supported = expect_aead ? content_algo_is_gcm(cipher_name) : content_algo_is_cbc(cipher_name);
   if(!supported) {
      throw Decoding_Error(fmt("Unsupported CMS content encryption algorithm {}", eci.cipher_alg.oid()));
   }

   secure_vector<uint8_t> derived_key;
   if(eci.cek_hkdf_info) {
      derived_key = cek_hkdf_sha256(cek, *eci.cek_hkdf_info);
      cek = derived_key;
   }

   std::vector<uint8_t> nonce;
   secure_vector<uint8_t> buf;

   std::unique_ptr<Cipher_Mode> cipher;

   if(expect_aead) {
      size_t icv_len = 0;
      std::tie(nonce, icv_len) = decode_gcm_parameters(eci.cipher_alg.parameters());
      if(mac.size() != icv_len) {
         throw Decoding_Error("CMS AuthEnvelopedData mac length does not match aes-ICVlen");
      }

      cipher = [&] {
         auto aead = AEAD_Mode::create_or_throw(fmt("{}({})", cipher_name, icv_len), Cipher_Dir::Decryption);
         aead->set_key(cek);
         aead->set_associated_data(aad);
         return aead;
      }();

      buf = concat<secure_vector<uint8_t>>(eci.ciphertext, mac);
   } else {
      cipher = Cipher_Mode::create_or_throw(cipher_name, Cipher_Dir::Decryption);

      BER_Decoder param_dec(eci.cipher_alg.parameters(), BER_Decoder::Limits::DER());
      param_dec.decode(nonce, ASN1_Type::OctetString).verify_end();
      if(nonce.size() != cipher->default_nonce_length()) {
         throw Decoding_Error("CMS content encryption AlgorithmIdentifier has invalid IV length");
      }
      cipher->set_key(cek);

      buf.assign(eci.ciphertext.begin(), eci.ciphertext.end());
   }

   try {
      cipher->start(nonce);
      cipher->finish(buf);
   } catch(Invalid_Authentication_Tag&) {
      throw Decryption_Error("content authentication failure");
   } catch(Decoding_Error&) {
      throw Decryption_Error("content decryption failed");
   }

   return buf;
}

// The lowest EnvelopedData version that can carry all of the recipients
size_t recipients_enveloped_data_version(const std::vector<std::unique_ptr<RecipientInfo>>& recipient_infos) {
   size_t version = 0;
   for(const auto& ri : recipient_infos) {
      version = std::max(version, ri->enveloped_data_version());
   }
   return version;
}

struct EnvelopedMessage {
      std::vector<std::unique_ptr<RecipientInfo>> recipient_infos;
      EncryptedContentInfo eci;
      std::vector<uint8_t> mac;
      std::vector<uint8_t> aad;
      bool is_authenticated = false;
};

EnvelopedMessage parse_enveloped_data(BER_Object content, bool authenticated) {
   EnvelopedMessage msg;
   msg.is_authenticated = authenticated;

   if(!content.is_a(ASN1_Type::Sequence, ASN1_Class::Constructed)) {
      throw Decoding_Error("CMS EnvelopedData is not a SEQUENCE");
   }

   BER_Decoder dec(std::move(content), BER_Decoder::Limits::BER());

   size_t version = 0;
   dec.decode(version);
   OriginatorInfoVersionRequirements originator_info;
   bool has_originator_info = false;
   if(authenticated) {
      /*
      * RFC 5083 2.1: "version is the syntax version number. It MUST
      * be set to 0."
      */
      if(version != 0) {
         throw Decoding_Error("CMS AuthEnvelopedData has invalid version");
      }
   } else {
      if(version != 0 && version != 2 && version != 3 && version != 4) {
         throw Decoding_Error("CMS EnvelopedData has invalid version");
      }
   }

   // OriginatorInfo carries optional certificates and CRLs; only choice
   // tags are inspected to determine the enclosing version.
   if(dec.peek_next_object().is_a(ASN1_Type(0), ASN1_Class::ContextSpecific | ASN1_Class::Constructed)) {
      originator_info = inspect_originator_info(dec.get_next_object());
      has_originator_info = true;
   }

   BER_Decoder ris = dec.start_set();
   while(ris.more_items()) {
      msg.recipient_infos.push_back(RecipientInfo::decode(ris.get_next_object()));
   }
   ris.end_cons();
   if(msg.recipient_infos.empty()) {
      throw Decoding_Error("CMS message has no RecipientInfos");
   }

   const size_t recipients_version = recipients_enveloped_data_version(msg.recipient_infos);
   bool has_unprotected_attrs = false;

   msg.eci = decode_encrypted_content_info(dec);
   if(msg.eci.content_type != OID::from_string("PKCS7.Data")) {
      throw Decoding_Error(fmt("CMS EncryptedContentInfo content type {} is not supported", msg.eci.content_type));
   }

   if(authenticated) {
      /*
      * RFC 5083 2.2: "For the purposes of constructing the AAD, the
      * IMPLICIT [1] tag in the authAttrs field is not used for the DER
      * encoding: rather a universal SET OF tag is used."
      */
      if(dec.peek_next_object().is_a(ASN1_Type(1), ASN1_Class::ContextSpecific | ASN1_Class::Constructed)) {
         msg.aad = attrs_as_set_encoding(dec.get_next_object());
      }
      dec.decode(msg.mac, ASN1_Type::OctetString);
      // unauthAttrs [2] are not authenticated; skip them
      if(dec.peek_next_object().is_a(ASN1_Type(2), ASN1_Class::ContextSpecific | ASN1_Class::Constructed)) {
         dec.get_next_object();
      }
   } else {
      // unprotectedAttrs [1] are not protected; skip them
      if(dec.peek_next_object().is_a(ASN1_Type(1), ASN1_Class::ContextSpecific | ASN1_Class::Constructed)) {
         dec.get_next_object();
         has_unprotected_attrs = true;
      }
   }

   dec.verify_end();

   if(!authenticated) {
      /*
      * RFC 5652 6.1:
      *    "IF (originatorInfo is present) AND
      *       ((any certificates with a type of other are present) OR
      *       (any crls with a type of other are present))
      *    THEN version is 4
      *    ELSE
      *       IF ((originatorInfo is present) AND
      *          (any version 2 attribute certificates are present)) OR
      *          (any RecipientInfo structures include pwri) OR
      *          (any RecipientInfo structures include ori)
      *       THEN version is 3
      *       ELSE
      *          IF (originatorInfo is absent) AND
      *             (unprotectedAttrs is absent) AND
      *             (all RecipientInfo structures are version 0)
      *          THEN version is 0
      *          ELSE version is 2"
      */
      size_t expected_version = 0;
      if(originator_info.has_other_certificate_or_crl) {
         expected_version = 4;
      } else if(originator_info.has_v2_attribute_certificate || recipients_version == 3) {
         expected_version = 3;
      } else if(has_originator_info || has_unprotected_attrs || recipients_version == 2) {
         expected_version = 2;
      }
      if(version != expected_version) {
         throw Decoding_Error("CMS EnvelopedData has invalid version");
      }
   }

   return msg;
}

}  // namespace

secure_vector<uint8_t> cek_hkdf_sha256(std::span<const uint8_t> cek, std::span<const uint8_t> algorithm_identifier) {
   /*
   * RFC 9709 2:
   *
   *    salt = "The Cryptographic Message Syntax"
   *    PRK = HKDF-Extract(salt, IKM)
   *
   *    OKM = HKDF-Expand(PRK, info, OKM_SIZE)
   */
   const std::string_view salt = "The Cryptographic Message Syntax";
   auto hkdf = KDF::create_or_throw("HKDF(SHA-256)");
   return hkdf->derive_key(cek.size(), cek, as_span_of_bytes(salt), algorithm_identifier);
}

Decryption_Options Decryption_Options::with_accepted_unauthenticated_content(bool accepted) const {
   auto options = *this;
   options.m_accept_unauthenticated_content = accepted;
   return options;
}

Decryption_Options Decryption_Options::with_accepted_pkcs1v15_key_transport(bool accepted) const {
   auto options = *this;
   options.m_accept_pkcs1v15_key_transport = accepted;
   return options;
}

struct Enveloped_Data_Builder::Recipient {
      // Encrypts the CEK to this recipient. Set by the add_*_recipient
      // functions and called by build(), since the CEK is generated there.
      std::function<std::unique_ptr<RecipientInfo>(std::span<const uint8_t> cek, RandomNumberGenerator& rng)>
         make_recipient_info;
};

Enveloped_Data_Builder::Enveloped_Data_Builder() : m_content_enc_algo("AES-256/GCM") {}

Enveloped_Data_Builder::~Enveloped_Data_Builder() = default;
Enveloped_Data_Builder::Enveloped_Data_Builder(Enveloped_Data_Builder&&) noexcept = default;
Enveloped_Data_Builder& Enveloped_Data_Builder::operator=(Enveloped_Data_Builder&&) noexcept = default;

Enveloped_Data_Builder& Enveloped_Data_Builder::add_rsa_recipient(const X509_Certificate& cert,
                                                                  std::string_view padding) {
   KeyTransRecipientInfo::check_recipient(cert, padding);
   m_recipients.push_back(
      Recipient{[cert, oaep_or_pkcs1 = std::string(padding)](std::span<const uint8_t> cek, RandomNumberGenerator& rng) {
         return std::make_unique<KeyTransRecipientInfo>(cert, oaep_or_pkcs1, cek, rng);
      }});
   return *this;
}

Enveloped_Data_Builder& Enveloped_Data_Builder::add_kem_recipient(const X509_Certificate& cert) {
   KEMRecipientInfo::check_recipient(cert);
   m_recipients.push_back(Recipient{[cert](std::span<const uint8_t> cek, RandomNumberGenerator& rng) {
      return std::make_unique<KEMRecipientInfo>(cert, cek, rng);
   }});
   return *this;
}

Enveloped_Data_Builder& Enveloped_Data_Builder::set_content_encryption(std::string_view algo) {
   if(!content_algo_is_gcm(algo) && !content_algo_is_cbc(algo)) {
      throw Invalid_Argument(fmt("Unsupported CMS content encryption algorithm '{}'", algo));
   }
   m_content_enc_algo = algo;
   return *this;
}

Enveloped_Data_Builder& Enveloped_Data_Builder::set_content_key_derivation(bool enabled) {
   m_derive_content_key = enabled;
   return *this;
}

std::vector<uint8_t> Enveloped_Data_Builder::build(std::span<const uint8_t> content, RandomNumberGenerator& rng) const {
   if(m_recipients.empty()) {
      throw Invalid_State("CMS Enveloped_Data_Builder has no recipients");
   }

   const bool aead = content_algo_is_gcm(m_content_enc_algo);

   auto cipher = Cipher_Mode::create_or_throw(m_content_enc_algo, Cipher_Dir::Encryption);
   const auto cek = rng.random_vec<secure_vector<uint8_t>>(cipher->key_spec().maximum_keylength());
   const auto nonce = rng.random_vec<std::vector<uint8_t>>(cipher->default_nonce_length());

   std::vector<uint8_t> cipher_params;
   if(aead) {
      cipher_params = gcm_parameters(nonce, cipher->tag_size());
   } else {
      DER_Encoder(cipher_params).encode(nonce, ASN1_Type::OctetString);
   }
   AlgorithmIdentifier cipher_alg(OID::from_string(m_content_enc_algo), cipher_params);

   if(m_derive_content_key) {
      /*
      * RFC 9709 5.1: "Include the id-alg-cek-hkdf-sha256 algorithm
      * identifier in the contentEncryptionAlgorithm.algorithm field of
      * the EncryptedContentInfo structure, and set the
      * contentEncryptionAlgorithm.parameters field to the
      * AlgorithmIdentifier for the content-encryption algorithm that
      * will be used to encrypt the content, including both the
      * algorithm and optional parameters."
      */
      const auto cipher_alg_der = cipher_alg.BER_encode();
      cipher->set_key(cek_hkdf_sha256(cek, cipher_alg_der));
      cipher_alg = AlgorithmIdentifier(OID::from_string("CMS.CEK-HKDF-SHA256"), cipher_alg_der);
   } else {
      cipher->set_key(cek);
   }
   cipher->start(nonce);
   secure_vector<uint8_t> ct_and_tag(content.begin(), content.end());
   cipher->finish(ct_and_tag);

   // In AuthEnvelopedData the tag is carried in the mac field, not
   // appended to encryptedContent
   std::span<const uint8_t> ctext = ct_and_tag;
   std::span<const uint8_t> mac;
   if(aead) {
      const size_t tag_size = cipher->tag_size();
      BOTAN_ASSERT_NOMSG(ctext.size() >= tag_size);
      mac = ctext.last(tag_size);
      ctext = ctext.first(ctext.size() - tag_size);
   }

   std::vector<std::unique_ptr<RecipientInfo>> recipient_infos;
   recipient_infos.reserve(m_recipients.size());
   for(const auto& recipient : m_recipients) {
      recipient_infos.push_back(recipient.make_recipient_info(cek, rng));
   }

   /*
   * RFC 5652 6.1: "IF ... (any RecipientInfo structures include pwri) OR
   * (any RecipientInfo structures include ori) THEN version is 3 ...
   * IF (originatorInfo is absent) AND (unprotectedAttrs is absent) AND
   * (all RecipientInfo structures are version 0) THEN version is 0"
   */
   const size_t version = aead ? 0 : recipients_enveloped_data_version(recipient_infos);

   std::vector<uint8_t> body;
   DER_Encoder enc(body);
   enc.start_sequence().encode(version);
   enc.start_set();
   for(const auto& ri : recipient_infos) {
      ri->encode_into(enc);
   }
   enc.end_cons();
   encode_encrypted_content_info(enc, OID::from_string("PKCS7.Data"), cipher_alg, ctext);
   if(aead) {
      enc.encode(mac, ASN1_Type::OctetString);
   }
   enc.end_cons();

   const OID content_type = aead ? OID::from_string("CMS.AuthEnvelopedData") : OID::from_string("PKCS7.EnvelopedData");
   return make_content_info(content_type, body);
}

secure_vector<uint8_t> decrypt(std::span<const uint8_t> content_info,
                               const Private_Key& key,
                               const X509_Certificate& cert,
                               RandomNumberGenerator& rng,
                               const Decryption_Options& options) {
   const EnvelopedMessage msg = [&] {
      auto [content_type, content] = open_content_info(content_info);

      const bool authenticated = (content_type == OID::from_string("CMS.AuthEnvelopedData"));
      if(!authenticated && content_type != OID::from_string("PKCS7.EnvelopedData")) {
         throw Decoding_Error(fmt("CMS content type {} is not an enveloped message", content_type));
      }

      return parse_enveloped_data(std::move(content), authenticated);
   }();

   if(!msg.is_authenticated && !options.accept_unauthenticated_content()) {
      throw Decryption_Error(
         "EnvelopedData content is not authenticated, and is only accepted if enabled using "
         "Decryption_Options::with_accepted_unauthenticated_content");
   }

   const size_t cek_len = [&]() {
      const std::string name = msg.eci.cipher_alg.oid().human_name_or_empty();
      if(auto cipher = Cipher_Mode::create(name, Cipher_Dir::Decryption)) {
         return cipher->key_spec().maximum_keylength();
      }
      throw Decoding_Error(fmt("Unsupported CMS content encryption algorithm {}", msg.eci.cipher_alg.oid()));
   }();

   // RecipientInfos of a kind that is not supported match nothing, and so are skipped
   for(const auto& ri : msg.recipient_infos) {
      if(ri->matches(cert)) {
         const auto cek = ri->unwrap_cek(key, cek_len, options, rng);
         return decrypt_content(msg.eci, cek, msg.mac, msg.aad, msg.is_authenticated);
      }
   }

   throw Invalid_Argument("No CMS RecipientInfo matches the given certificate");
}

}  // namespace Botan::CMS
