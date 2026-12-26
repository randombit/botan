/*
* CMS KEMRecipientInfo (RFC 9629)
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/cms_recipient_info.h>

#include <botan/ber_dec.h>
#include <botan/block_cipher.h>
#include <botan/der_enc.h>
#include <botan/kdf.h>
#include <botan/nist_keywrap.h>
#include <botan/pubkey.h>
#include <botan/x509cert.h>
#include <botan/internal/fmt.h>

namespace Botan::CMS {

namespace {

/*
* RFC 9629 7: "To be appropriate for use with this specification, the
* KEM algorithm MUST explicitly be designed to be secure when the
* public key is used many times."
*
* So this is a list of such KEMs, which excludes eFrodoKEM. RSA-KEM
* would need the conventions of RFC 9690.
*/
bool is_supported_kem(std::string_view oid_name) {
   return oid_name.starts_with("ML-KEM-") || oid_name.starts_with("FrodoKEM-") ||
          oid_name.starts_with("ClassicMcEliece_");
}

std::string block_cipher_for_wrap(const OID& wrap_oid) {
   const std::string name = wrap_oid.human_name_or_empty();
   if(name == "KeyWrap.AES-128") {
      return "AES-128";
   } else if(name == "KeyWrap.AES-192") {
      return "AES-192";
   } else if(name == "KeyWrap.AES-256") {
      return "AES-256";
   }
   throw Decoding_Error(fmt("CMS KEMRecipientInfo with unsupported key wrap algorithm {}", wrap_oid));
}

std::string kdf_for_oid(const OID& kdf_oid) {
   const std::string name = kdf_oid.human_name_or_empty();
   if(name == "HKDF(SHA-256)" || name == "HKDF(SHA-384)" || name == "HKDF(SHA-512)") {
      return name;
   }
   throw Decoding_Error(fmt("CMS KEMRecipientInfo with unsupported KDF {}", kdf_oid));
}

/*
* RFC 9629 5:
*    CMSORIforKEMOtherInfo ::= SEQUENCE {
*      wrap KeyEncryptionAlgorithmIdentifier,
*      kekLength INTEGER (1..65535),
*      ukm [0] EXPLICIT UserKeyingMaterial OPTIONAL }
*/
std::vector<uint8_t> kem_other_info(const AlgorithmIdentifier& wrap_alg,
                                    size_t kek_len,
                                    const std::optional<std::vector<uint8_t>>& ukm) {
   std::vector<uint8_t> out;
   DER_Encoder enc(out);
   enc.start_sequence().encode(wrap_alg).encode(kek_len);
   if(ukm) {
      enc.start_explicit_context_specific(0).encode(*ukm, ASN1_Type::OctetString).end_cons();
   }
   enc.end_cons();
   return out;
}

secure_vector<uint8_t> derive_kek(std::string_view kdf_name,
                                  std::span<const uint8_t> shared_secret,
                                  size_t kek_len,
                                  const AlgorithmIdentifier& wrap_alg,
                                  const std::optional<std::vector<uint8_t>>& ukm) {
   auto kdf = KDF::create_or_throw(kdf_name);
   const auto info = kem_other_info(wrap_alg, kek_len, ukm);
   // RFC 9936 2.2.1: "the salt parameter is unused; that is, it is the
   // zero-length string"
   return kdf->derive_key(kek_len, shared_secret, {}, info);
}

}  // namespace

void KEMRecipientInfo::check_recipient(const X509_Certificate& cert) {
   auto pubkey = cert.subject_public_key();
   const std::string kem_name = pubkey->object_identifier().human_name_or_empty();
   if(!is_supported_kem(kem_name)) {
      throw Invalid_Argument("CMS KEM recipient requires an ML-KEM, FrodoKEM or Classic McEliece certificate");
   }

   const Key_Constraints key_usage = cert.constraints();
   if(key_usage.empty()) {
      return;
   }

   /*
   * RFC 9629 3: "a recipient X.509 version 3 certificate that contains
   * a key usage extension MUST assert the keyEncipherment bit"
   */
   if(!key_usage.includes(Key_Constraints::KeyEncipherment)) {
      throw Invalid_Argument("CMS KEM certificate keyUsage must include keyEncipherment");
   }

   /*
   * RFC 9935 5: "If the keyUsage extension is present in certificates,
   * then keyEncipherement MUST be the only key usage set for
   * certificates that indicate id-alg-ml-kem-* in SubjectPublicKeyInfo"
   */
   if(kem_name.starts_with("ML-KEM-") && key_usage != Key_Constraints::KeyEncipherment) {
      throw Invalid_Argument("CMS ML-KEM certificate keyUsage must be keyEncipherment only");
   }
}

KEMRecipientInfo::KEMRecipientInfo(const X509_Certificate& cert,
                                   std::span<const uint8_t> cek,
                                   RandomNumberGenerator& rng) :
      m_rid(cert),
      m_kdf_alg(OID::from_string("HKDF(SHA-256)"), AlgorithmIdentifier::USE_EMPTY_PARAM),
      m_kek_len(32),
      m_wrap_alg(OID::from_string("KeyWrap.AES-256"), AlgorithmIdentifier::USE_EMPTY_PARAM) {
   check_recipient(cert);

   auto pubkey = cert.subject_public_key();
   m_kem_alg = pubkey->algorithm_identifier();

   PK_KEM_Encryptor kem(*pubkey, "Raw");
   const auto encap = kem.encrypt(rng);
   m_kemct = encap.encapsulated_shared_key();

   const auto kek = derive_kek("HKDF(SHA-256)", encap.shared_key(), m_kek_len, m_wrap_alg, m_ukm);

   auto aes = BlockCipher::create_or_throw("AES-256");
   aes->set_key(kek);
   m_encrypted_key = nist_key_wrap(cek, *aes);
}

KEMRecipientInfo::KEMRecipientInfo(const BER_Object& obj) {
   obj.assert_is_a(ASN1_Type::Sequence, ASN1_Class::Constructed, "CMS KEMRecipientInfo");

   size_t version = 0;

   BER_Decoder kemri(obj, BER_Decoder::Limits::BER());
   kemri.decode(version)
      .decode(m_rid)
      .decode(m_kem_alg)
      .decode(m_kemct, ASN1_Type::OctetString)
      .decode(m_kdf_alg)
      .decode(m_kek_len);
   if(kemri.peek_next_object().is_a(ASN1_Type(0), ASN1_Class::ExplicitContextSpecific)) {
      BER_Decoder ukm_dec = kemri.start_explicit_context_specific(0);
      ukm_dec.decode(m_ukm.emplace(), ASN1_Type::OctetString);
      ukm_dec.end_cons();
   }
   kemri.decode(m_wrap_alg).decode(m_encrypted_key, ASN1_Type::OctetString);
   kemri.verify_end();

   // RFC 9629 3: "version is the syntax version number. The version MUST be 0."
   if(version != 0) {
      throw Decoding_Error("CMS KEMRecipientInfo has invalid version");
   }
}

void KEMRecipientInfo::encode_into(DER_Encoder& to) const {
   to.start_context_specific(4)  // ori, holding OtherRecipientInfo
      .encode(OID::from_string("CMS.KEMRecipientInfo"))
      .start_sequence()  // KEMRecipientInfo
      .encode(size_t(0))
      .encode(m_rid)
      .encode(m_kem_alg)
      .encode(m_kemct, ASN1_Type::OctetString)
      .encode(m_kdf_alg)
      .encode(m_kek_len);
   if(m_ukm) {
      to.start_explicit_context_specific(0).encode(*m_ukm, ASN1_Type::OctetString).end_cons();
   }
   to.encode(m_wrap_alg).encode(m_encrypted_key, ASN1_Type::OctetString).end_cons().end_cons();
}

secure_vector<uint8_t> KEMRecipientInfo::unwrap_cek(const Private_Key& key,
                                                    size_t /*cek_len*/,
                                                    const Decryption_Options& /*options*/,
                                                    RandomNumberGenerator& rng) const {
   const std::string kem_name = m_kem_alg.oid().human_name_or_empty();
   if(!is_supported_kem(kem_name) || !m_kem_alg.parameters_are_empty()) {
      throw Decoding_Error(fmt("CMS KEMRecipientInfo with unsupported KEM {}", m_kem_alg.oid()));
   }
   if(m_kem_alg.oid() != key.object_identifier()) {
      throw Decryption_Error("KEMRecipientInfo KEM algorithm does not match the given key");
   }

   // RFC 8619 2: "the parameters component of that type SHALL be absent"
   const std::string kdf_name = kdf_for_oid(m_kdf_alg.oid());
   if(!m_kdf_alg.parameters_are_empty()) {
      throw Decoding_Error("CMS KEMRecipientInfo KDF has unexpected parameters");
   }

   const std::string wrap_cipher = block_cipher_for_wrap(m_wrap_alg.oid());
   if(!m_wrap_alg.parameters_are_empty()) {
      throw Decoding_Error("CMS KEMRecipientInfo key wrap has unexpected parameters");
   }

   auto aes = BlockCipher::create_or_throw(wrap_cipher);

   /*
   * RFC 9629 3: "Implementations MUST confirm that the value provided
   * is consistent with the key-encryption algorithm identified in the
   * wrap field"
   */
   if(m_kek_len != aes->key_spec().maximum_keylength()) {
      throw Decoding_Error("CMS KEMRecipientInfo kekLength does not match the key wrap algorithm");
   }

   PK_KEM_Decryptor kem(key, rng, "Raw");
   if(m_kemct.size() != kem.encapsulated_key_length()) {
      throw Decryption_Error("KEMRecipientInfo ciphertext has invalid length");
   }
   const auto shared_secret = kem.decrypt(m_kemct);

   const auto kek = derive_kek(kdf_name, shared_secret, m_kek_len, m_wrap_alg, m_ukm);
   aes->set_key(kek);

   try {
      return nist_key_unwrap(m_encrypted_key, *aes);
   } catch(Invalid_Authentication_Tag&) {
      throw Decryption_Error("KEMRecipientInfo CEK unwrap failed");
   } catch(Invalid_Argument&) {
      throw Decryption_Error("KEMRecipientInfo encryptedKey is malformed");
   }
}

}  // namespace Botan::CMS
