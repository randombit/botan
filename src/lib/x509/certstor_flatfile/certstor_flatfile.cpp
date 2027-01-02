/*
* Certificate Store
* (C) 1999-2019 Jack Lloyd
* (C) 2019      Patrick Schmidt
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/certstor_flatfile.h>

#include <botan/asn1_obj.h>
#include <botan/assert.h>
#include <botan/ber_dec.h>
#include <botan/mem_ops.h>
#include <botan/pem.h>
#include <botan/pkix_types.h>
#include <botan/internal/filesystem.h>
#include <algorithm>
#include <span>

namespace Botan {

namespace {

/*
* OpenSSL's TRUSTED CERTIFICATE is a certificate followed by its trust
* settings, which OpenSSL (crypto/x509/x_x509a.c) defines as
*
*    SEQUENCE {
*       trust   SEQUENCE OF OBJECT IDENTIFIER OPTIONAL,
*       reject  [0] IMPLICIT SEQUENCE OF OBJECT IDENTIFIER OPTIONAL,
*       alias   UTF8String OPTIONAL,
*       keyid   OCTET STRING OPTIONAL,
*       other   [1] IMPLICIT SEQUENCE OF AlgorithmIdentifier OPTIONAL }
*
* The settings are decoded to check their structure, then ignored.
*/
X509_Certificate decode_trusted_certificate(std::span<const uint8_t> der) {
   BER_Decoder dec(der, BER_Decoder::Limits::DER());

   X509_Certificate cert;
   dec.decode(cert);

   if(dec.more_items()) {
      std::vector<OID> trust;
      std::vector<OID> reject;
      ASN1_String alias;
      std::vector<uint8_t> keyid;
      std::vector<AlgorithmIdentifier> other;

      BER_Decoder aux = dec.start_sequence();
      aux.decode_optional_list(trust, ASN1_Type::Sequence, ASN1_Class::Constructed);
      aux.decode_optional_list(reject, ASN1_Type(0), ASN1_Class::ExplicitContextSpecific);
      if(aux.peek_next_object().is_a(ASN1_Type::Utf8String, ASN1_Class::Universal)) {
         aux.decode(alias);
      }
      aux.decode_optional_string(keyid, ASN1_Type::OctetString, ASN1_Type::OctetString, ASN1_Class::Universal);
      aux.decode_optional_list(other, ASN1_Type(1), ASN1_Class::ExplicitContextSpecific);
      aux.end_cons();
   }

   dec.verify_end();
   return cert;
}

std::vector<X509_Certificate> decode_all_certificates(std::string_view pem) {
   std::vector<X509_Certificate> certs;

   /*
   We accept TRUSTED CERTIFICATE only because some Linux distros ship their trust
   roots in this format. We assume the trust root file contains only trusted roots.
   */
   const std::vector<std::string> labels = {"CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"};

   // A malformed entry is skipped, so that it does not make the whole store unusable
   PEM_Code::decode_bundle(pem, labels, true, [&](std::string_view label, std::span<const uint8_t> der) {
      try {
         if(label == "TRUSTED CERTIFICATE") {
            certs.push_back(decode_trusted_certificate(der));
         } else {
            certs.push_back(X509_Certificate::parse_der(der));
         }
      } catch(const Decoding_Error&) {
      } catch(const Invalid_Argument&) {}
   });

   return certs;
}

}  // namespace

Flatfile_Certificate_Store::Flatfile_Certificate_Store(std::string_view file, bool ignore_non_ca) {
   if(file.empty()) {
      throw Invalid_Argument("Flatfile_Certificate_Store::Flatfile_Certificate_Store invalid file path");
   }

   const auto contents = read_file_contents(file);
   const std::string_view pem(cast_uint8_ptr_to_char(contents.data()), contents.size());

   for(const X509_Certificate& cert : decode_all_certificates(pem)) {
      /*
      * Various weird or misconfigured system roots include intermediate certificates,
      * or even stranger certificates which are not valid for cert issuance at all.
      * Previously this code would error on such cases as an obvious misconfiguration,
      * but we cannot fix the trust store. So instead just ignore any such certificate.
      */
      if(cert.is_self_signed() && cert.is_CA_cert()) {
         const auto tag = cert.tag();

         // dedup
         if(!m_cert_tags.contains(tag)) {
            m_cert_tags.insert(tag);
            m_all_subjects.push_back(cert.subject_dn());
            m_dn_to_cert[cert.subject_dn()].push_back(cert);
            m_pubkey_sha1_to_cert.emplace(cert.subject_public_key_bitstring_sha1(), cert);
            m_subject_dn_sha256_to_cert.emplace(cert.raw_subject_dn_sha256(), cert);
            m_issuer_dn_to_cert[cert.issuer_dn()].push_back(cert);
         }
      } else if(!ignore_non_ca) {
         throw Invalid_Argument("Flatfile_Certificate_Store received non CA cert " + cert.subject_dn().to_string());
      }
   }

   if(m_all_subjects.empty()) {
      throw Invalid_Argument("Flatfile_Certificate_Store::Flatfile_Certificate_Store cert file is empty");
   }
}

std::vector<X509_DN> Flatfile_Certificate_Store::all_subjects() const {
   return m_all_subjects;
}

bool Flatfile_Certificate_Store::contains(const X509_Certificate& cert) const {
   return m_cert_tags.contains(cert.tag());
}

std::vector<X509_Certificate> Flatfile_Certificate_Store::find_all_certs(const X509_DN& subject_dn,
                                                                         const std::vector<uint8_t>& key_id) const {
   const auto certs_for_dn = m_dn_to_cert.find(subject_dn);
   if(certs_for_dn == m_dn_to_cert.end()) {
      return {};
   }

   const auto& certs = certs_for_dn->second;

   std::vector<X509_Certificate> found_certs;
   for(const auto& cert : certs) {
      if(!key_id.empty()) {
         const std::vector<uint8_t>& skid = cert.subject_key_id();
         if(!skid.empty() && skid != key_id) {
            continue;
         }
      }
      found_certs.push_back(cert);
   }

   return found_certs;
}

std::optional<X509_Certificate> Flatfile_Certificate_Store::find_cert_by_pubkey_sha1(
   const std::vector<uint8_t>& key_hash) const {
   if(key_hash.size() != 20) {
      throw Invalid_Argument("Flatfile_Certificate_Store::find_cert_by_pubkey_sha1 invalid hash");
   }

   const auto found_cert = m_pubkey_sha1_to_cert.find(key_hash);

   if(found_cert != m_pubkey_sha1_to_cert.end()) {
      return found_cert->second;
   }

   return std::nullopt;
}

std::optional<X509_Certificate> Flatfile_Certificate_Store::find_cert_by_raw_subject_dn_sha256(
   const std::vector<uint8_t>& subject_hash) const {
   if(subject_hash.size() != 32) {
      throw Invalid_Argument("Flatfile_Certificate_Store::find_cert_by_raw_subject_dn_sha256 invalid hash");
   }

   const auto found_cert = m_subject_dn_sha256_to_cert.find(subject_hash);

   if(found_cert != m_subject_dn_sha256_to_cert.end()) {
      return found_cert->second;
   }

   return std::nullopt;
}

std::optional<X509_Certificate> Flatfile_Certificate_Store::find_cert_by_issuer_dn_and_serial_number(
   const X509_DN& issuer_dn, std::span<const uint8_t> serial_number) const {
   const auto certs_for_issuer = m_issuer_dn_to_cert.find(issuer_dn);
   if(certs_for_issuer == m_issuer_dn_to_cert.end()) {
      return std::nullopt;
   }

   const auto& certs = certs_for_issuer->second;

   for(const auto& cert : certs) {
      if(std::ranges::equal(cert.serial_number(), serial_number)) {
         return cert;
      }
   }

   return std::nullopt;
}

std::optional<X509_CRL> Flatfile_Certificate_Store::find_crl_for(const X509_Certificate& subject) const {
   BOTAN_UNUSED(subject);
   return {};
}

}  // namespace Botan
