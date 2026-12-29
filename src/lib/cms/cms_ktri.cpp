/*
* CMS KeyTransRecipientInfo
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/cms_recipient_info.h>

#include <botan/ber_dec.h>
#include <botan/der_enc.h>
#include <botan/pubkey.h>
#include <botan/x509cert.h>
#include <botan/internal/fmt.h>

namespace Botan::CMS {

namespace {

constexpr const char* KTRI_OAEP_PADDING = "OAEP(SHA-256)";
constexpr const char* KTRI_PKCS1_PADDING = "PKCS1v15";

/*
* RFC 8017 A.2.1:
*    RSAES-OAEP-params ::= SEQUENCE {
*        hashAlgorithm      [0] HashAlgorithm     DEFAULT sha1,
*        maskGenAlgorithm   [1] MaskGenAlgorithm  DEFAULT mgf1SHA1,
*        pSourceAlgorithm   [2] PSourceAlgorithm  DEFAULT pSpecifiedEmpty
*    }
*/
std::vector<uint8_t> oaep_sha256_parameters() {
   const AlgorithmIdentifier hash_id("SHA-256", AlgorithmIdentifier::USE_NULL_PARAM);
   const AlgorithmIdentifier mgf1_id(OID::from_string("MGF1"), hash_id.BER_encode());

   std::vector<uint8_t> params;
   DER_Encoder(params)
      .start_sequence()
      .start_explicit_context_specific(0)
      .encode(hash_id)
      .end_cons()
      .start_explicit_context_specific(1)
      .encode(mgf1_id)
      .end_cons()
      .end_cons();
   return params;
}

std::string allowed_oaep_hash(const AlgorithmIdentifier& hash_id) {
   if(!hash_id.parameters_are_null_or_empty()) {
      throw Decoding_Error("CMS OAEP hash AlgorithmIdentifier has unexpected parameters");
   }
   const std::string name = hash_id.oid().human_name_or_empty();
   if(name == "SHA-1" || name == "SHA-224" || name == "SHA-256" || name == "SHA-384" || name == "SHA-512") {
      return name;
   }
   throw Decoding_Error(fmt("CMS OAEP with unsupported hash {}", hash_id.oid()));
}

std::string oaep_padding_from_params(std::span<const uint8_t> params) {
   std::optional<AlgorithmIdentifier> hash_alg;
   std::optional<AlgorithmIdentifier> mgf_alg;
   std::optional<AlgorithmIdentifier> psource_alg;

   BER_Decoder dec(params, BER_Decoder::Limits::DER());
   dec.start_sequence()
      .decode_optional(hash_alg, ASN1_Type(0), ASN1_Class::ExplicitContextSpecific)
      .decode_optional(mgf_alg, ASN1_Type(1), ASN1_Class::ExplicitContextSpecific)
      .decode_optional(psource_alg, ASN1_Type(2), ASN1_Class::ExplicitContextSpecific)
      .end_cons();
   dec.verify_end();

   if(psource_alg) {
      throw Decoding_Error("CMS OAEP with pSourceAlgorithm is not supported");
   }

   const std::string hash = hash_alg ? allowed_oaep_hash(*hash_alg) : "SHA-1";

   std::string mgf_hash = "SHA-1";
   if(mgf_alg) {
      if(mgf_alg->oid() != OID::from_string("MGF1")) {
         throw Decoding_Error(fmt("CMS OAEP with unsupported mask generation function {}", mgf_alg->oid()));
      }
      AlgorithmIdentifier mgf_hash_id;
      BER_Decoder mgf_params(mgf_alg->parameters(), BER_Decoder::Limits::DER());
      mgf_params.decode(mgf_hash_id).verify_end();
      mgf_hash = allowed_oaep_hash(mgf_hash_id);
   }

   return fmt("OAEP({},MGF1({}))", hash, mgf_hash);
}

}  // namespace

void KeyTransRecipientInfo::check_recipient(const X509_Certificate& cert, std::string_view padding) {
   if(padding != KTRI_OAEP_PADDING && padding != KTRI_PKCS1_PADDING) {
      throw Invalid_Argument(fmt("Unsupported CMS key transport padding '{}'", padding));
   }
   auto pubkey = cert.subject_public_key();
   if(pubkey->algo_name() != "RSA") {
      throw Invalid_Argument("CMS key transport requires an RSA certificate");
   }

   /*
   * RFC 5652 6.2.1: "a recipient X.509 version 3 certificate that
   * contains a key usage extension MUST assert the keyEncipherment bit"
   */
   const Key_Constraints key_usage = cert.constraints();
   if(!key_usage.empty() && !key_usage.includes(Key_Constraints::KeyEncipherment)) {
      throw Invalid_Argument("CMS key transport certificate keyUsage must include keyEncipherment");
   }
}

KeyTransRecipientInfo::KeyTransRecipientInfo(const X509_Certificate& cert,
                                             std::string_view padding,
                                             std::span<const uint8_t> cek,
                                             RandomNumberGenerator& rng) :
      m_rid(cert) {
   check_recipient(cert, padding);

   if(padding == KTRI_PKCS1_PADDING) {
      m_key_enc_alg = AlgorithmIdentifier("RSA", AlgorithmIdentifier::USE_NULL_PARAM);
   } else {
      m_key_enc_alg = AlgorithmIdentifier("RSA/OAEP", oaep_sha256_parameters());
   }

   const auto pubkey = cert.subject_public_key();
   const PK_Encryptor_EME encryptor(*pubkey, rng, padding);
   m_encrypted_key = encryptor.encrypt(cek, rng);
}

KeyTransRecipientInfo::KeyTransRecipientInfo(const BER_Object& obj) {
   size_t version = 0;

   BER_Decoder dec(obj, BER_Decoder::Limits::BER());
   dec.decode(version).decode(m_rid).decode(m_key_enc_alg).decode(m_encrypted_key, ASN1_Type::OctetString);
   dec.verify_end();

   if(version != this->version()) {
      throw Decoding_Error("CMS KeyTransRecipientInfo has invalid version");
   }
}

size_t KeyTransRecipientInfo::version() const {
   /*
   * RFC 5652 6.2.1: "If the RecipientIdentifier is the CHOICE
   * issuerAndSerialNumber, then the version MUST be 0. If the
   * RecipientIdentifier is subjectKeyIdentifier, then the version
   * MUST be 2."
   */
   return m_rid.is_issuer_and_serial() ? 0 : 2;
}

void KeyTransRecipientInfo::encode_into(DER_Encoder& to) const {
   to.start_sequence()
      .encode(version())
      .encode(m_rid)
      .encode(m_key_enc_alg)
      .encode(m_encrypted_key, ASN1_Type::OctetString)
      .end_cons();
}

secure_vector<uint8_t> KeyTransRecipientInfo::unwrap_cek(const Private_Key& key,
                                                         size_t cek_len,
                                                         const Decryption_Options& options,
                                                         RandomNumberGenerator& rng) const {
   const std::string padding = [&]() -> std::string {
      if(m_key_enc_alg.oid() == OID::from_string("RSA")) {
         if(!m_key_enc_alg.parameters_are_null_or_empty()) {
            throw Decoding_Error("CMS RSA keyEncryptionAlgorithm has unexpected parameters");
         }
         if(!options.accept_pkcs1v15_key_transport()) {
            throw Decryption_Error(
               "RSA PKCS #1 v1.5 key transport is only accepted if enabled using "
               "Decryption_Options::with_accepted_pkcs1v15_key_transport");
         }
         return KTRI_PKCS1_PADDING;
      } else if(m_key_enc_alg.oid() == OID::from_string("RSA/OAEP")) {
         return oaep_padding_from_params(m_key_enc_alg.parameters());
      } else {
         throw Decryption_Error(fmt("unsupported key encryption algorithm {}", m_key_enc_alg.oid()));
      }
   }();

   const PK_Decryptor_EME decryptor(key, rng, padding);
   // An invalid encryptedKey yields a random CEK here; the subsequent
   // content decryption then fails, without a padding oracle
   return decryptor.decrypt_or_random(m_encrypted_key, cek_len, rng);
}

}  // namespace Botan::CMS
