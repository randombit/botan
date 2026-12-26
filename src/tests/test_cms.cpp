/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_CMS)
   #include <botan/ber_dec.h>
   #include <botan/certstor.h>
   #include <botan/cms.h>
   #include <botan/data_src.h>
   #include <botan/der_enc.h>
   #include <botan/hex.h>
   #include <botan/pk_algs.h>
   #include <botan/pkcs8.h>
   #include <botan/pubkey.h>
   #include <botan/rng.h>
   #include <botan/x509_ca.h>
   #include <botan/x509_ext.h>
   #include <botan/x509cert.h>
   #include <botan/x509path.h>
   #include <botan/internal/cms_helpers.h>
   #include <botan/internal/cms_types.h>
   #include <botan/internal/fmt.h>
   #include <algorithm>
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_CMS)

Botan::X509_Certificate load_test_cert(const std::string& path) {
   Botan::DataSource_Memory src(Test::read_binary_data_file(path));
   return Botan::X509_Certificate(src);
}

Botan::X509_Certificate load_cms_cert(const std::string& name) {
   return load_test_cert("cms/" + name);
}

std::vector<Test::Result> test_cms_oids() {
   return {
      CHECK("CMS OID registrations resolve both directions",
            [](Test::Result& result) {
               const std::vector<std::pair<std::string, std::string>> oids = {
                  {"PKCS7.Data", "1.2.840.113549.1.7.1"},
                  {"PKCS7.SignedData", "1.2.840.113549.1.7.2"},
                  {"PKCS7.EnvelopedData", "1.2.840.113549.1.7.3"},
                  {"CMS.AuthEnvelopedData", "1.2.840.113549.1.9.16.1.23"},
                  {"CMS.KEMRecipientInfo", "1.2.840.113549.1.9.16.13.3"},
                  {"CMS.CEK-HKDF-SHA256", "1.2.840.113549.1.9.16.3.31"},
                  {"PKCS9.ContentType", "1.2.840.113549.1.9.3"},
                  {"PKCS9.MessageDigest", "1.2.840.113549.1.9.4"},
                  {"PKCS9.SigningTime", "1.2.840.113549.1.9.5"},
                  {"PKCS9.CMSAlgorithmProtection", "1.2.840.113549.1.9.52"},
                  {"HKDF(SHA-256)", "1.2.840.113549.1.9.16.3.28"},
                  {"HKDF(SHA-384)", "1.2.840.113549.1.9.16.3.29"},
                  {"HKDF(SHA-512)", "1.2.840.113549.1.9.16.3.30"},
               };

               for(const auto& [name, oid_str] : oids) {
                  const auto oid = Botan::OID::from_name(name);
                  if(result.test_is_true(name + " resolves", oid.has_value())) {
                     result.test_str_eq(name + " string form", oid->to_string(), oid_str);
                  }
                  result.test_str_eq(oid_str + " name", Botan::OID(oid_str).registered_name().value_or(""), name);
               }
            }),
   };
}

std::vector<Test::Result> test_cms_types() {
   return {
      CHECK("IssuerAndSerialNumber round trip",
            [](Test::Result& result) {
               const auto cert = load_cms_cert("rsa_cert.pem");
               const auto other = load_cms_cert("ecdsa_cert.pem");

               const Botan::CMS::IssuerAndSerialNumber iasn(cert);
               result.test_is_true("matches its cert", iasn.matches(cert));
               result.test_is_false("does not match other cert", iasn.matches(other));
               result.test_is_true("serial number", iasn.serial() == cert.serial());
               result.test_is_true("issuer dn", iasn.issuer() == cert.issuer_dn());

               const auto der = iasn.BER_encode();

               Botan::CMS::IssuerAndSerialNumber decoded;
               Botan::BER_Decoder(der, Botan::BER_Decoder::Limits::DER()).decode(decoded).verify_end();
               result.test_is_true("decoded matches cert", decoded.matches(cert));
               result.test_bin_eq("re-encoding is identical", decoded.BER_encode(), der);
            }),

      CHECK("IssuerAndSerialNumber with a negative serial",
            [](Test::Result& result) {
               // Both certs share an issuer; the serials are -255 and 255
               const auto neg = load_test_cert("x509/serial_numbers/neg255.pem");
               const auto pos = load_test_cert("x509/serial_numbers/pos255.pem");

               const Botan::CMS::IssuerAndSerialNumber iasn(neg);
               result.test_is_true("matches the negative serial cert", iasn.matches(neg));
               result.test_is_false("does not match the positive counterpart", iasn.matches(pos));

               const auto der = iasn.BER_encode();

               Botan::CMS::IssuerAndSerialNumber decoded;
               Botan::BER_Decoder(der, Botan::BER_Decoder::Limits::DER()).decode(decoded).verify_end();
               result.test_is_true("decoded serial is negative", decoded.serial().is_negative());
               result.test_is_true("decoded matches the negative serial cert", decoded.matches(neg));
               result.test_is_false("decoded does not match the positive counterpart", decoded.matches(pos));
               result.test_bin_eq("re-encoding is identical", decoded.BER_encode(), der);
            }),

      CHECK("SignerIdentifier issuerAndSerialNumber alternative",
            [](Test::Result& result) {
               const auto cert = load_cms_cert("rsa_cert.pem");
               const auto other = load_cms_cert("ecdsa_cert.pem");

               const Botan::CMS::SignerIdentifier sid(cert);
               result.test_is_true("uses issuerAndSerialNumber", sid.is_issuer_and_serial());
               result.test_is_true("matches its cert", sid.matches(cert));
               result.test_is_false("does not match other cert", sid.matches(other));

               const auto der = sid.BER_encode();
               Botan::CMS::SignerIdentifier decoded;
               Botan::BER_Decoder(der, Botan::BER_Decoder::Limits::DER()).decode(decoded).verify_end();
               result.test_is_true("decoded matches cert", decoded.matches(cert));
               result.test_bin_eq("re-encoding is identical", decoded.BER_encode(), der);
            }),

      CHECK("SignerIdentifier subjectKeyIdentifier alternative",
            [](Test::Result& result) {
               const auto cert = load_cms_cert("rsa_cert.pem");
               const auto other = load_cms_cert("ecdsa_cert.pem");
               result.require("cert has a subject key id", !cert.subject_key_id().empty());

               std::vector<uint8_t> der;
               Botan::DER_Encoder(der).add_object(
                  Botan::ASN1_Type(0), Botan::ASN1_Class::ContextSpecific, cert.subject_key_id());

               Botan::CMS::SignerIdentifier sid;
               Botan::BER_Decoder(der, Botan::BER_Decoder::Limits::DER()).decode(sid).verify_end();
               result.test_is_false("uses subjectKeyIdentifier", sid.is_issuer_and_serial());
               result.test_bin_eq("skid value", sid.subject_key_id(), cert.subject_key_id());
               result.test_is_true("matches its cert", sid.matches(cert));
               result.test_is_false("does not match other cert", sid.matches(other));
               result.test_bin_eq("re-encoding is identical", sid.BER_encode(), der);
            }),

      CHECK("SignerIdentifier rejects other tags",
            [](Test::Result& result) {
               std::vector<uint8_t> der;
               Botan::DER_Encoder(der).encode(size_t(1));

               Botan::CMS::SignerIdentifier sid;
               result.test_throws<Botan::Decoding_Error>("bad tag rejected", [&]() {
                  Botan::BER_Decoder(der, Botan::BER_Decoder::Limits::DER()).decode(sid);
               });
            }),

      CHECK("CMS signed and authenticated attributes require DER",
            [](Test::Result& result) {
               std::vector<uint8_t> content_type_value;
               Botan::DER_Encoder(content_type_value).encode(Botan::OID::from_string("PKCS7.Data"));
               std::vector<uint8_t> digest_value;
               Botan::DER_Encoder(digest_value).encode(std::vector<uint8_t>{1}, Botan::ASN1_Type::OctetString);

               std::vector<uint8_t> content_type_attr;
               Botan::DER_Encoder(content_type_attr)
                  .encode(Botan::Attribute(Botan::OID::from_string("PKCS9.ContentType"), content_type_value));
               std::vector<uint8_t> digest_attr;
               Botan::DER_Encoder(digest_attr)
                  .encode(Botan::Attribute(Botan::OID::from_string("PKCS9.MessageDigest"), digest_value));

               std::vector<uint8_t> unsorted_attributes;
               unsorted_attributes.insert(
                  unsorted_attributes.end(), content_type_attr.begin(), content_type_attr.end());
               unsorted_attributes.insert(unsorted_attributes.end(), digest_attr.begin(), digest_attr.end());
               std::vector<uint8_t> auth_attrs;
               Botan::DER_Encoder(auth_attrs)
                  .add_object(Botan::ASN1_Type(1),
                              Botan::ASN1_Class::ContextSpecific | Botan::ASN1_Class::Constructed,
                              unsorted_attributes);
               const Botan::BER_Object attrs =
                  Botan::BER_Decoder(auth_attrs, Botan::BER_Decoder::Limits::BER()).get_next_object();

               result.test_throws<Botan::Decoding_Error>("non-DER attribute ordering rejected",
                                                         [&]() { Botan::CMS::attrs_as_set_encoding(attrs); });
            }),

      CHECK("ContentInfo helper round trip",
            [](Test::Result& result) {
               const auto data_oid = Botan::OID::from_string("PKCS7.Data");

               std::vector<uint8_t> inner;
               Botan::DER_Encoder(inner).encode(std::vector<uint8_t>{1, 2, 3}, Botan::ASN1_Type::OctetString);

               const auto ci = Botan::CMS::make_content_info(data_oid, inner);
               const auto [type, content] = Botan::CMS::open_content_info(ci);
               result.test_is_true("content type", type == data_oid);
               result.test_is_true("inner object is an octet string",
                                   content.is_a(Botan::ASN1_Type::OctetString, Botan::ASN1_Class::Universal));

               auto with_trailing = ci;
               with_trailing.push_back(0x00);
               result.test_throws<Botan::Decoding_Error>("trailing data rejected",
                                                         [&]() { Botan::CMS::open_content_info(with_trailing); });
            }),

      CHECK("CEK-HKDF-SHA256 test vectors",
            [](Test::Result& result) {
               // RFC 9709 Appendix B
               const auto cek = Botan::hex_decode("c702e7d0a9e064b09ba55245fb733cf3");

               const auto aes128_gcm = Botan::hex_decode("301b0609608648016503040106300e040c5c79058ba2f43447639d29e2");
               result.test_bin_eq(
                  "AES-128/GCM", Botan::CMS::cek_hkdf_sha256(cek, aes128_gcm), "2124ffb29fac4e0fbbc7d5d87492bff3");

               const auto aes128_cbc =
                  Botan::hex_decode("301d06096086480165030401020410651f722ffd512c52fe072e507d72b377");
               result.test_bin_eq(
                  "AES-128/CBC", Botan::CMS::cek_hkdf_sha256(cek, aes128_cbc), "9cd102c52f1e19ece8729b35bfeceb50");
            }),
   };
}

std::vector<Test::Result> test_cms_parse_openssl_shells() {
   return {
      CHECK("EnvelopedData shell from openssl",
            [](Test::Result& result) {
               const auto blob = Test::read_binary_data_file("cms/env_ktri_aes256cbc_pkcs15.der");
               const auto rsa_cert = load_cms_cert("rsa_cert.pem");

               auto [type, content] = Botan::CMS::open_content_info(blob);
               result.test_str_eq("content type", type.to_formatted_string(), "PKCS7.EnvelopedData");
               result.require("content is a sequence",
                              content.is_a(Botan::ASN1_Type::Sequence, Botan::ASN1_Class::Constructed));

               Botan::BER_Decoder env(std::move(content), Botan::BER_Decoder::Limits::DER());
               size_t version = 0;
               env.decode(version);
               result.test_sz_eq("EnvelopedData version", version, 0);

               Botan::BER_Decoder ris = env.start_set();
               Botan::BER_Decoder ri = ris.start_sequence();
               size_t ri_version = 0;
               ri.decode(ri_version);
               result.test_sz_eq("ktri version", ri_version, 0);

               Botan::CMS::SignerIdentifier rid;
               ri.decode(rid);
               result.test_is_true("rid matches recipient cert", rid.matches(rsa_cert));
               ri.discard_remaining();
            }),

      CHECK("SignedData shell from openssl",
            [](Test::Result& result) {
               const auto blob = Test::read_binary_data_file("cms/signed_rsa_attached.der");
               const auto rsa_cert = load_cms_cert("rsa_cert.pem");

               auto [type, content] = Botan::CMS::open_content_info(blob);
               result.test_str_eq("content type", type.to_formatted_string(), "PKCS7.SignedData");

               Botan::BER_Decoder sd(std::move(content), Botan::BER_Decoder::Limits::DER());
               size_t version = 0;
               sd.decode(version);
               result.test_sz_eq("SignedData version", version, 1);

               std::vector<Botan::AlgorithmIdentifier> digest_algos;
               sd.decode_list(digest_algos, Botan::ASN1_Type::Set, Botan::ASN1_Class::Universal);
               result.test_sz_eq("one digest algorithm", digest_algos.size(), 1);
               result.test_str_eq("digest algorithm", digest_algos[0].oid().registered_name().value_or(""), "SHA-256");

               Botan::BER_Decoder eci = sd.start_sequence();
               Botan::OID econtent_type;
               eci.decode(econtent_type);
               result.test_str_eq("eContentType", econtent_type.to_formatted_string(), "PKCS7.Data");
               eci.discard_remaining();
               eci.end_cons();

               // certificates [0] IMPLICIT
               const Botan::BER_Object certs = sd.get_next_object();
               result.test_is_true(
                  "certificates present",
                  certs.is_a(Botan::ASN1_Type(0), Botan::ASN1_Class::ContextSpecific | Botan::ASN1_Class::Constructed));

               Botan::BER_Decoder sis = sd.start_set();
               Botan::BER_Decoder si = sis.start_sequence();
               size_t si_version = 0;
               si.decode(si_version);
               result.test_sz_eq("SignerInfo version", si_version, 1);

               Botan::CMS::SignerIdentifier sid;
               si.decode(sid);
               result.test_is_true("sid matches signer cert", sid.matches(rsa_cert));
               si.discard_remaining();
            }),
   };
}

std::unique_ptr<Botan::Private_Key> load_cms_key(const std::string& name) {
   Botan::DataSource_Memory src(Test::read_binary_data_file("cms/" + name));
   return Botan::PKCS8::load_key(src);
}

std::vector<uint8_t> cms_fixture_message() {
   return Test::read_binary_data_file("cms/message.bin");
}

Botan::Certificate_Store_In_Memory cms_test_roots() {
   return Botan::Certificate_Store_In_Memory(load_cms_cert("ca_cert.pem"));
}

// Accepts everything that decrypt is able to process
Botan::CMS::Decryption_Options legacy_decryption_options() {
   return Botan::CMS::Decryption_Options()
      .with_accepted_unauthenticated_content()
      .with_accepted_pkcs1v15_key_transport();
}

// Flip one bit inside the value of the first TLV whose header announces
// a primitive of the given tag and length
std::vector<uint8_t> tamper_first_tlv(const std::vector<uint8_t>& der, uint8_t tag, size_t value_len) {
   std::vector<uint8_t> header{tag};
   if(value_len < 128) {
      header.push_back(static_cast<uint8_t>(value_len));
   } else if(value_len < 256) {
      header.push_back(0x81);
      header.push_back(static_cast<uint8_t>(value_len));
   } else {
      header.push_back(0x82);
      header.push_back(static_cast<uint8_t>(value_len >> 8));
      header.push_back(static_cast<uint8_t>(value_len & 0xFF));
   }

   const auto found = std::search(der.begin(), der.end(), header.begin(), header.end());
   if(found == der.end()) {
      throw Test_Error("tamper_first_tlv could not locate the requested TLV");
   }

   std::vector<uint8_t> tampered = der;
   tampered[static_cast<size_t>(found - der.begin()) + header.size()] ^= 0x01;
   return tampered;
}

std::vector<Test::Result> test_cms_enveloped_openssl_decrypt() {
   std::vector<Test::Result> results;

   const auto expected = cms_fixture_message();

   struct Fixture {
         std::string file;
         std::string cert;
         std::string key;
         bool authenticated;
         bool pkcs1v15;
   };

   const std::vector<Fixture> fixtures = {
      {"env_ktri_aes128cbc_pkcs15.der", "rsa_cert.pem", "rsa_key.pem", false, true},
      {"env_ktri_aes256cbc_pkcs15.der", "rsa_cert.pem", "rsa_key.pem", false, true},
      {"env_ktri_aes256cbc_oaep_sha1.der", "rsa_cert.pem", "rsa_key.pem", false, false},
      {"env_ktri_aes256cbc_oaep_sha256.der", "rsa_cert.pem", "rsa_key.pem", false, false},
      {"env_kari_ktri_aes256cbc.der", "rsa_cert.pem", "rsa_key.pem", false, true},
      {"aenv_ktri_aes128gcm.der", "rsa_cert.pem", "rsa_key.pem", true, true},
      {"aenv_ktri_aes256gcm.der", "rsa_cert.pem", "rsa_key.pem", true, true},
      {"aenv_ktri_aes256gcm_oaep_sha256.der", "rsa_cert.pem", "rsa_key.pem", true, false},
      {"aenv_kemri_mlkem768_aes256gcm.der", "mlkem_cert.pem", "mlkem_key.pem", true, false},
      {"env_kemri_mlkem768_aes256cbc.der", "mlkem_cert.pem", "mlkem_key.pem", false, false},
      // Streaming BER: indefinite lengths and constructed OCTET STRING content
      {"env_ktri_aes256cbc_streamed.der", "rsa_cert.pem", "rsa_key.pem", false, true},
      {"aenv_ktri_aes256gcm_streamed.der", "rsa_cert.pem", "rsa_key.pem", true, true},
   };

   results.reserve(fixtures.size());
   for(const auto& fixture : fixtures) {
      results.push_back(CHECK(fixture.file.c_str(), [&](Test::Result& result) {
         auto rng = Test::new_rng(fixture.file);
         const auto blob = Test::read_binary_data_file("cms/" + fixture.file);
         const auto cert = load_cms_cert(fixture.cert);
         const auto key = load_cms_key(fixture.key);

         // Accept only what this message needs
         const auto options = Botan::CMS::Decryption_Options()
                                 .with_accepted_unauthenticated_content(!fixture.authenticated)
                                 .with_accepted_pkcs1v15_key_transport(fixture.pkcs1v15);

         const auto ptext = Botan::CMS::decrypt(blob, *key, cert, *rng, options);
         result.test_bin_eq("decrypted openssl fixture", ptext, expected);

         if(!fixture.authenticated) {
            result.test_throws<Botan::CMS::Decryption_Error>("unauthenticated content must be enabled", [&]() {
               Botan::CMS::decrypt(blob, *key, cert, *rng, options.with_accepted_unauthenticated_content(false));
            });
         }

         if(fixture.pkcs1v15) {
            result.test_throws<Botan::CMS::Decryption_Error>("PKCS #1 v1.5 key transport must be enabled", [&]() {
               Botan::CMS::decrypt(blob, *key, cert, *rng, options.with_accepted_pkcs1v15_key_transport(false));
            });
         }
      }));
   }

   return results;
}

   #if defined(BOTAN_HAS_FRODOKEM_SHAKE) || defined(BOTAN_HAS_CLASSICMCELIECE)

// openssl cannot issue certificates for these KEMs, so the test CA does it here
Botan::X509_Certificate make_kem_cert(const Botan::Public_Key& key,
                                      Botan::Key_Constraints usage,
                                      Botan::RandomNumberGenerator& rng) {
   const auto ca_cert = load_cms_cert("ca_cert.pem");
   const auto ca_key = load_cms_key("ca_key.pem");

   Botan::Extensions extensions;
   extensions.add(std::make_unique<Botan::Cert_Extension::Key_Usage>(usage), true);

   Botan::X509_DN subject;
   subject.add_attribute("X520.CommonName", "CMS Test " + key.algo_name());

   Botan::PK_Signer signer(*ca_key, rng, "SHA-256");
   const auto now = std::chrono::system_clock::now();

   return Botan::X509_CA::make_cert(signer,
                                    rng,
                                    signer.algorithm_identifier(),
                                    key.subject_public_key(),
                                    Botan::X509_Time(now - std::chrono::hours(1)),
                                    Botan::X509_Time(now + std::chrono::hours(1)),
                                    ca_cert.subject_dn(),
                                    subject,
                                    extensions);
}

   #endif

std::vector<Test::Result> test_cms_enveloped_roundtrip() {
   std::vector<Test::Result> results;

   const std::vector<uint8_t> message = {'r', 'o', 'u', 'n', 'd', ' ', 't', 'r', 'i', 'p', '!'};

   const std::vector<std::string> paddings = {"OAEP(SHA-256)", "PKCS1v15"};
   const std::vector<std::string> cbc_algos = {"AES-128/CBC", "AES-192/CBC", "AES-256/CBC"};

   for(const auto& padding : paddings) {
      for(const auto& algo : cbc_algos) {
         const std::string name = Botan::fmt("EnvelopedData round trip {} {}", padding, algo);
         results.push_back(CHECK(name.c_str(), [&](Test::Result& result) {
            auto rng = Test::new_rng(name);
            const auto cert = load_cms_cert("rsa_cert.pem");
            const auto key = load_cms_key("rsa_key.pem");

            Botan::CMS::Enveloped_Data_Builder builder;
            builder.add_rsa_recipient(cert, padding).set_content_encryption(algo);
            const auto ci = builder.build(message, *rng);

            const auto options = Botan::CMS::Decryption_Options()
                                    .with_accepted_unauthenticated_content()
                                    .with_accepted_pkcs1v15_key_transport(padding == "PKCS1v15");

            const auto ptext = Botan::CMS::decrypt(ci, *key, cert, *rng, options);
            result.test_bin_eq("round trip", ptext, message);

            result.test_throws<Botan::CMS::Decryption_Error>("not accepted by default",
                                                             [&]() { Botan::CMS::decrypt(ci, *key, cert, *rng); });
         }));
      }
   }

   for(const std::string algo : {"AES-128/GCM", "AES-192/GCM", "AES-256/GCM"}) {
      const std::string name = "AuthEnvelopedData round trip " + algo;
      results.push_back(CHECK(name.c_str(), [&](Test::Result& result) {
         auto rng = Test::new_rng(name);
         const auto cert = load_cms_cert("rsa_cert.pem");
         const auto key = load_cms_key("rsa_key.pem");

         Botan::CMS::Enveloped_Data_Builder builder;
         builder.add_rsa_recipient(cert).set_content_encryption(algo);
         const auto ci = builder.build(message, *rng);

         const auto [type, content] = Botan::CMS::open_content_info(ci);
         result.test_str_eq("content type", type.to_formatted_string(), "CMS.AuthEnvelopedData");

         const auto ptext = Botan::CMS::decrypt(ci, *key, cert, *rng);
         result.test_bin_eq("round trip", ptext, message);
      }));
   }

   results.push_back(CHECK("KEM recipient round trips", [&](Test::Result& result) {
      auto rng = Test::new_rng("cms kemri round trip");
      const auto cert = load_cms_cert("mlkem_cert.pem");
      const auto key = load_cms_key("mlkem_key.pem");

      for(const std::string algo : {"AES-256/GCM", "AES-256/CBC"}) {
         Botan::CMS::Enveloped_Data_Builder builder;
         builder.add_kem_recipient(cert).set_content_encryption(algo);
         const auto ci = builder.build(message, *rng);

         const auto options =
            Botan::CMS::Decryption_Options().with_accepted_unauthenticated_content(algo == "AES-256/CBC");

         const auto ptext = Botan::CMS::decrypt(ci, *key, cert, *rng, options);
         result.test_bin_eq("round trip " + algo, ptext, message);
      }
   }));

   results.push_back(CHECK("Content key derivation round trips", [&](Test::Result& result) {
      auto rng = Test::new_rng("cms content key derivation");
      const auto rsa_cert = load_cms_cert("rsa_cert.pem");
      const auto rsa_key = load_cms_key("rsa_key.pem");
      const auto kem_cert = load_cms_cert("mlkem_cert.pem");
      const auto kem_key = load_cms_key("mlkem_key.pem");

      // id-alg-cek-hkdf-sha256
      const std::vector<uint8_t> cek_hkdf_oid = {
         0x06, 0x0B, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x03, 0x1F};
      const auto uses_cek_hkdf = [&](const std::vector<uint8_t>& ci) {
         return std::search(ci.begin(), ci.end(), cek_hkdf_oid.begin(), cek_hkdf_oid.end()) != ci.end();
      };

      for(const std::string algo : {"AES-128/GCM", "AES-256/GCM", "AES-256/CBC"}) {
         Botan::CMS::Enveloped_Data_Builder builder;
         builder.add_rsa_recipient(rsa_cert).add_kem_recipient(kem_cert).set_content_encryption(algo);
         result.test_is_false("not used by default " + algo, uses_cek_hkdf(builder.build(message, *rng)));

         builder.set_content_key_derivation(true);
         const auto ci = builder.build(message, *rng);
         result.test_is_true("used if enabled " + algo, uses_cek_hkdf(ci));

         const auto options =
            Botan::CMS::Decryption_Options().with_accepted_unauthenticated_content(algo == "AES-256/CBC");

         result.test_bin_eq(
            "rsa recipient " + algo, Botan::CMS::decrypt(ci, *rsa_key, rsa_cert, *rng, options), message);
         result.test_bin_eq(
            "kem recipient " + algo, Botan::CMS::decrypt(ci, *kem_key, kem_cert, *rng, options), message);
      }
   }));

   results.push_back(CHECK("Content key derivation covers the IV", [&](Test::Result& result) {
      auto rng = Test::new_rng("cms content key derivation iv");
      const auto cert = load_cms_cert("rsa_cert.pem");
      const auto key = load_cms_key("rsa_key.pem");
      const auto options = Botan::CMS::Decryption_Options().with_accepted_unauthenticated_content();

      const std::vector<uint8_t> blocks(64, 0x5A);
      // The AES-256/CBC AlgorithmIdentifier up to the first byte of the IV
      const std::vector<uint8_t> cbc_alg = {
         0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A, 0x04, 0x10};

      for(const bool derive : {false, true}) {
         Botan::CMS::Enveloped_Data_Builder builder;
         builder.add_rsa_recipient(cert).set_content_encryption("AES-256/CBC").set_content_key_derivation(derive);
         auto ci = builder.build(blocks, *rng);

         const auto found = std::search(ci.begin(), ci.end(), cbc_alg.begin(), cbc_alg.end());
         result.require("IV found", found != ci.end());
         *(found + cbc_alg.size()) ^= 0x01;

         if(derive) {
            // The key depends on the IV, so nothing of the content survives
            try {
               const auto ptext = Botan::CMS::decrypt(ci, *key, cert, *rng, options);
               result.test_is_true(
                  "later blocks changed",
                  ptext.size() < 32 || !std::equal(blocks.begin() + 16, blocks.begin() + 32, ptext.begin() + 16));
            } catch(Botan::CMS::Decryption_Error&) {
               result.test_success("decryption failed");
            }
         } else {
            auto expected = blocks;
            expected[0] ^= 0x01;
            result.test_bin_eq(
               "only the first block changes", Botan::CMS::decrypt(ci, *key, cert, *rng, options), expected);
         }
      }
   }));

   #if defined(BOTAN_HAS_FRODOKEM_SHAKE) || defined(BOTAN_HAS_CLASSICMCELIECE)
   struct Kem {
         std::string algo;
         std::string params;
   };

   const std::vector<Kem> other_kems = {
      #if defined(BOTAN_HAS_FRODOKEM_SHAKE)
      {"FrodoKEM", "FrodoKEM-640-SHAKE"},
      #endif
      #if defined(BOTAN_HAS_CLASSICMCELIECE)
      {"ClassicMcEliece", "348864f"},
      #endif
   };

   for(const auto& kem : other_kems) {
      const std::string name = Botan::fmt("KEM recipient round trip {} {}", kem.algo, kem.params);
      results.push_back(CHECK(name.c_str(), [&](Test::Result& result) {
         auto rng = Test::new_rng(name);
         const auto key = Botan::create_private_key(kem.algo, *rng, kem.params);
         const auto cert = make_kem_cert(*key, Botan::Key_Constraints::KeyEncipherment, *rng);

         Botan::CMS::Enveloped_Data_Builder builder;
         builder.add_kem_recipient(cert);
         const auto ci = builder.build(message, *rng);

         result.test_bin_eq("round trip", Botan::CMS::decrypt(ci, *key, cert, *rng), message);

         const auto mlkem_key = load_cms_key("mlkem_key.pem");
         result.test_throws<Botan::CMS::Decryption_Error>("key for another KEM",
                                                          [&]() { Botan::CMS::decrypt(ci, *mlkem_key, cert, *rng); });
      }));
   }
   #endif

   #if defined(BOTAN_HAS_FRODOKEM_SHAKE)
   results.push_back(CHECK("KEM recipient certificate requirements", [&](Test::Result& result) {
      auto rng = Test::new_rng("cms kem recipient requirements");
      Botan::CMS::Enveloped_Data_Builder builder;

      // eFrodoKEM is only for ephemeral keys
      const auto ephemeral_key = Botan::create_private_key("FrodoKEM", *rng, "eFrodoKEM-640-SHAKE");
      const auto ephemeral_cert = make_kem_cert(*ephemeral_key, Botan::Key_Constraints::KeyEncipherment, *rng);
      result.test_throws<Botan::Invalid_Argument>("eFrodoKEM rejected",
                                                  [&]() { builder.add_kem_recipient(ephemeral_cert); });

      const auto key = Botan::create_private_key("FrodoKEM", *rng, "FrodoKEM-640-SHAKE");
      const auto sig_cert = make_kem_cert(*key, Botan::Key_Constraints::DigitalSignature, *rng);
      result.test_throws<Botan::Invalid_Argument>("keyUsage without keyEncipherment rejected",
                                                  [&]() { builder.add_kem_recipient(sig_cert); });
   }));
   #endif

   results.push_back(CHECK("Multiple recipients", [&](Test::Result& result) {
      auto rng = Test::new_rng("cms multi recipient");
      const auto rsa_cert = load_cms_cert("rsa_cert.pem");
      const auto rsa_key = load_cms_key("rsa_key.pem");
      const auto kem_cert = load_cms_cert("mlkem_cert.pem");
      const auto kem_key = load_cms_key("mlkem_key.pem");

      Botan::CMS::Enveloped_Data_Builder builder;
      builder.add_rsa_recipient(rsa_cert).add_kem_recipient(kem_cert);
      const auto ci = builder.build(message, *rng);

      result.test_bin_eq("rsa recipient", Botan::CMS::decrypt(ci, *rsa_key, rsa_cert, *rng), message);
      result.test_bin_eq("kem recipient", Botan::CMS::decrypt(ci, *kem_key, kem_cert, *rng), message);
   }));

   results.push_back(CHECK("Builder input validation", [&](Test::Result& result) {
      const auto ecdsa_cert = load_cms_cert("ecdsa_cert.pem");

      Botan::CMS::Enveloped_Data_Builder builder;
      result.test_throws<Botan::Invalid_Argument>("unsupported cipher",
                                                  [&]() { builder.set_content_encryption("Serpent/CBC"); });
      result.test_throws<Botan::Invalid_Argument>(
         "unsupported padding", [&]() { builder.add_rsa_recipient(load_cms_cert("rsa_cert.pem"), "PSS"); });
      result.test_throws<Botan::Invalid_Argument>("non-RSA key transport cert",
                                                  [&]() { builder.add_rsa_recipient(ecdsa_cert); });
      result.test_throws<Botan::Invalid_Argument>(
         "RSA cert without keyEncipherment",
         "CMS key transport certificate keyUsage must include keyEncipherment",
         [&]() { builder.add_rsa_recipient(load_cms_cert("rsa_sigonly_cert.pem")); });
      result.test_throws<Botan::Invalid_Argument>("non-KEM cert as KEM recipient",
                                                  [&]() { builder.add_kem_recipient(ecdsa_cert); });
      result.test_throws<Botan::Invalid_Argument>("RSA cert as KEM recipient",
                                                  [&]() { builder.add_kem_recipient(load_cms_cert("rsa_cert.pem")); });

      auto rng = Test::new_rng("cms builder validation");
      result.test_throws<Botan::Invalid_State>("no recipients", [&]() {
         const Botan::CMS::Enveloped_Data_Builder empty;
         empty.build(std::vector<uint8_t>{1, 2, 3}, *rng);
      });
   }));

   return results;
}

std::vector<Test::Result> test_cms_enveloped_negative() {
   return {
      CHECK("EnvelopedData version must match its recipients",
            [](Test::Result& result) {
               auto rng = Test::new_rng("cms invalid enveloped version");
               const auto cert = load_cms_cert("rsa_cert.pem");
               const auto key = load_cms_key("rsa_key.pem");
               Botan::CMS::Enveloped_Data_Builder builder;
               builder.add_rsa_recipient(cert).set_content_encryption("AES-256/CBC");
               auto blob = builder.build(std::vector<uint8_t>{1, 2, 3}, *rng);

               const std::vector<uint8_t> version_zero = {0x02, 0x01, 0x00};
               const auto found = std::search(blob.begin(), blob.end(), version_zero.begin(), version_zero.end());
               result.require("top-level version found", found != blob.end());
               blob[static_cast<size_t>(found - blob.begin()) + 2] = 2;
               result.test_throws<Botan::Decoding_Error>("inconsistent version rejected", [&]() {
                  Botan::CMS::decrypt(blob, *key, cert, *rng, legacy_decryption_options());
               });
            }),

      CHECK("EncryptedContentInfo accepts only id-data",
            [](Test::Result& result) {
               auto rng = Test::new_rng("cms wrong encrypted content type");
               const auto cert = load_cms_cert("rsa_cert.pem");
               const auto key = load_cms_key("rsa_key.pem");
               Botan::CMS::Enveloped_Data_Builder builder;
               builder.add_rsa_recipient(cert).set_content_encryption("AES-256/CBC");
               auto blob = builder.build(std::vector<uint8_t>{1, 2, 3}, *rng);

               const std::vector<uint8_t> data_oid = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01};
               const auto found = std::search(blob.begin(), blob.end(), data_oid.begin(), data_oid.end());
               result.require("EncryptedContentInfo type found", found != blob.end());
               *(found + data_oid.size() - 1) = 0x02;
               result.test_throws<Botan::Decoding_Error>("non-id-data rejected", [&]() {
                  Botan::CMS::decrypt(blob, *key, cert, *rng, legacy_decryption_options());
               });
            }),

      CHECK("No matching recipient",
            [](Test::Result& result) {
               auto rng = Test::new_rng("cms no recipient");
               const auto blob = Test::read_binary_data_file("cms/env_ktri_aes256cbc_pkcs15.der");
               const auto cert = load_cms_cert("ecdsa_cert.pem");
               const auto key = load_cms_key("ecdsa_key.pem");

               result.test_throws<Botan::Invalid_Argument>("no match throws", [&]() {
                  Botan::CMS::decrypt(blob, *key, cert, *rng, legacy_decryption_options());
               });
            }),

      CHECK("Unsupported kari recipient is skipped",
            [](Test::Result& result) {
               auto rng = Test::new_rng("cms kari skip");
               const auto blob = Test::read_binary_data_file("cms/env_kari_ktri_aes256cbc.der");
               const auto cert = load_cms_cert("ecdh_cert.pem");
               const auto key = load_cms_key("ecdh_key.pem");

               // The kari entry does identify this cert, but kari is
               // unsupported and skipped, so no recipient matches
               result.test_throws<Botan::Invalid_Argument>(
                  "kari skipped", [&]() { Botan::CMS::decrypt(blob, *key, cert, *rng, legacy_decryption_options()); });
            }),

      CHECK("Tampered encryptedKey",
            [](Test::Result& result) {
               auto rng = Test::new_rng("cms tampered key");
               const auto cert = load_cms_cert("rsa_cert.pem");
               const auto key = load_cms_key("rsa_key.pem");

               // The RSA-2048 encryptedKey is the only 256 byte OCTET STRING
               const auto tamper_key = [](const std::string& file) {
                  return tamper_first_tlv(Test::read_binary_data_file("cms/" + file), 0x04, 256);
               };

               const std::vector<std::string> authenticated = {
                  "aenv_ktri_aes256gcm.der",
                  "aenv_ktri_aes256gcm_oaep_sha256.der",
               };
               for(const auto& file : authenticated) {
                  const auto tampered = tamper_key(file);
                  result.test_throws<Botan::CMS::Decryption_Error>("tampered encryptedKey " + file, [&]() {
                     Botan::CMS::decrypt(tampered, *key, cert, *rng, legacy_decryption_options());
                  });
               }

               // An invalid encryptedKey is replaced by a random CEK. Without
               // authentication the CBC padding check sometimes accepts that.
               const auto tampered = tamper_key("env_ktri_aes256cbc_pkcs15.der");
               try {
                  const auto ptext = Botan::CMS::decrypt(tampered, *key, cert, *rng, legacy_decryption_options());
                  result.test_bin_ne("content not recovered", ptext, cms_fixture_message());
               } catch(Botan::CMS::Decryption_Error&) {
                  result.test_success("tampered encryptedKey rejected");
               }
            }),

      CHECK("Tampered CBC ciphertext",
            [](Test::Result& result) {
               auto rng = Test::new_rng("cms tampered ctext");
               auto blob = Test::read_binary_data_file("cms/env_ktri_aes256cbc_pkcs15.der");
               const auto cert = load_cms_cert("rsa_cert.pem");
               const auto key = load_cms_key("rsa_key.pem");

               // The encryptedContent is the final element of EnvelopedData
               blob.back() ^= 0x01;
               result.test_throws<Botan::CMS::Decryption_Error>("tampered ciphertext", [&]() {
                  Botan::CMS::decrypt(blob, *key, cert, *rng, legacy_decryption_options());
               });
            }),

      CHECK("Tampered GCM mac",
            [](Test::Result& result) {
               auto rng = Test::new_rng("cms tampered mac");
               auto blob = Test::read_binary_data_file("cms/aenv_ktri_aes256gcm_oaep_sha256.der");
               const auto cert = load_cms_cert("rsa_cert.pem");
               const auto key = load_cms_key("rsa_key.pem");

               // The mac is the final element of AuthEnvelopedData
               blob.back() ^= 0x01;
               result.test_throws<Botan::CMS::Decryption_Error>("tampered mac",
                                                                [&]() { Botan::CMS::decrypt(blob, *key, cert, *rng); });
            }),

      CHECK("Tampered KEM ciphertext",
            [](Test::Result& result) {
               auto rng = Test::new_rng("cms tampered kemct");
               const auto blob = Test::read_binary_data_file("cms/aenv_kemri_mlkem768_aes256gcm.der");
               const auto cert = load_cms_cert("mlkem_cert.pem");
               const auto key = load_cms_key("mlkem_key.pem");

               // The ML-KEM-768 kemct is the only 1088 byte OCTET STRING
               const auto tampered = tamper_first_tlv(blob, 0x04, 1088);
               result.test_throws<Botan::CMS::Decryption_Error>(
                  "tampered kemct", [&]() { Botan::CMS::decrypt(tampered, *key, cert, *rng); });
            }),

      CHECK("Truncated input",
            [](Test::Result& result) {
               auto rng = Test::new_rng("cms truncated");
               auto blob = Test::read_binary_data_file("cms/env_ktri_aes256cbc_pkcs15.der");
               const auto cert = load_cms_cert("rsa_cert.pem");
               const auto key = load_cms_key("rsa_key.pem");

               blob.resize(blob.size() - 1);
               result.test_throws<Botan::Decoding_Error>("truncated input", [&]() {
                  Botan::CMS::decrypt(blob, *key, cert, *rng, legacy_decryption_options());
               });
            }),

      CHECK("SignedData input rejected",
            [](Test::Result& result) {
               auto rng = Test::new_rng("cms wrong type");
               const auto blob = Test::read_binary_data_file("cms/signed_rsa_attached.der");
               const auto cert = load_cms_cert("rsa_cert.pem");
               const auto key = load_cms_key("rsa_key.pem");

               result.test_throws<Botan::Decoding_Error>("wrong content type",
                                                         [&]() { Botan::CMS::decrypt(blob, *key, cert, *rng); });
            }),
   };
}

std::vector<Test::Result> test_cms_signed_openssl_verify() {
   std::vector<Test::Result> results;

   const auto expected = cms_fixture_message();

   struct Fixture {
         std::string file;
         std::string cert;
   };

   const std::vector<Fixture> attached = {
      {"signed_rsa_attached.der", "rsa_cert.pem"},
      {"signed_rsa_attached_noattr.der", "rsa_cert.pem"},
      {"signed_ecdsa_attached.der", "ecdsa_cert.pem"},
      // As signed_ecdsa_attached.der, with NULL digest parameters added via der2ascii/ascii2der
      {"signed_ecdsa_nullparam_attached.der", "ecdsa_cert.pem"},
      {"signed_ecdsa_attached_noattr.der", "ecdsa_cert.pem"},
      {"signed_ed25519_attached.der", "ed25519_cert.pem"},
      {"signed_mldsa_attached.der", "mldsa_cert.pem"},
      {"signed_rsa_chain_attached.der", "rsa_cert.pem"},
      // Streaming BER: indefinite lengths and constructed OCTET STRING content
      {"signed_rsa_attached_streamed.der", "rsa_cert.pem"},
   };

   const std::vector<Fixture> detached = {
      {"signed_rsa_detached.der", "rsa_cert.pem"},
      {"signed_ecdsa_detached.der", "ecdsa_cert.pem"},
      {"signed_ed25519_detached.der", "ed25519_cert.pem"},
      {"signed_mldsa_detached.der", "mldsa_cert.pem"},
   };

   results.reserve(attached.size() + detached.size());

   const auto ca_cert = load_cms_cert("ca_cert.pem");
   const auto roots = cms_test_roots();

   const auto check_signer = [&](Test::Result& result,
                                 const Botan::CMS::Signed_Data_Verification& verified,
                                 const Botan::X509_Certificate& signer_cert,
                                 bool validated) {
      result.test_sz_eq("one signer", verified.signers().size(), 1);
      const auto& signer = verified.signers().at(0);
      result.test_is_true("signer cert", signer.certificate() == signer_cert);
      result.test_is_true("validation as expected", signer.certificate_validated() == validated);
      if(validated) {
         result.test_is_true("trust root", signer.path_validation().trust_root() == ca_cert);
      } else {
         result.test_throws<Botan::Invalid_State>("no path validation result", [&]() { signer.path_validation(); });
      }
   };

   for(const auto& fixture : attached) {
      results.push_back(CHECK(fixture.file.c_str(), [&](Test::Result& result) {
         const auto blob = Test::read_binary_data_file("cms/" + fixture.file);
         const auto signer_cert = load_cms_cert(fixture.cert);

         const auto verified = Botan::CMS::verify(blob, roots);
         result.test_bin_eq("content", verified.content(), expected);
         check_signer(result, verified, signer_cert, true);

         const auto unvalidated = Botan::CMS::verify_signatures_only(blob);
         result.test_bin_eq("content", unvalidated.content(), expected);
         check_signer(result, unvalidated, signer_cert, false);
      }));
   }

   for(const auto& fixture : detached) {
      results.push_back(CHECK(fixture.file.c_str(), [&](Test::Result& result) {
         const auto blob = Test::read_binary_data_file("cms/" + fixture.file);
         const auto signer_cert = load_cms_cert(fixture.cert);

         const auto verified = Botan::CMS::verify_detached(blob, expected, roots);
         result.test_is_false("no content returned", verified.has_content());
         check_signer(result, verified, signer_cert, true);

         const auto unvalidated = Botan::CMS::verify_detached_signatures_only(blob, expected);
         result.test_is_false("no content returned", unvalidated.has_content());
         check_signer(result, unvalidated, signer_cert, false);
      }));
   }

   results.push_back(CHECK("Signer certificate validation", [&](Test::Result& result) {
      const auto blob = Test::read_binary_data_file("cms/signed_rsa_chain_attached.der");

      // An empty store means no path can be built
      const Botan::Certificate_Store_In_Memory empty;
      result.test_throws<Botan::CMS::Verification_Error>("no trusted root", [&]() { Botan::CMS::verify(blob, empty); });
      result.test_sz_eq("signature alone verifies", Botan::CMS::verify_signatures_only(blob).signers().size(), 1);

      // Just outside and just inside the validity period of the test certificates
      const auto issued = load_cms_cert("rsa_cert.pem").not_before().to_std_timepoint();
      const auto too_early = Botan::CMS::Verification_Options().with_validation_time(issued - std::chrono::hours(24));
      result.test_throws<Botan::CMS::Verification_Error>("signer certificate is not yet valid",
                                                         [&]() { Botan::CMS::verify(blob, roots, too_early); });

      const auto while_valid = Botan::CMS::Verification_Options().with_validation_time(issued + std::chrono::hours(24));
      result.test_sz_eq("valid at an explicit time", Botan::CMS::verify(blob, roots, while_valid).signers().size(), 1);

      const auto no_rsa = Botan::CMS::Verification_Options().with_path_validation_policy(
         std::make_shared<Botan::Path_Validation_Options>(
            Botan::Path_Validation_Options().with_forbidden_key_algorithm("RSA")));
      result.test_throws<Botan::CMS::Verification_Error>("policy rejects the signer key",
                                                         [&]() { Botan::CMS::verify(blob, roots, no_rsa); });

      const auto ecdsa_blob = Test::read_binary_data_file("cms/signed_ecdsa_attached.der");
      result.test_sz_eq(
         "policy accepts another key", Botan::CMS::verify(ecdsa_blob, roots, no_rsa).signers().size(), 1);
   }));

   return results;
}

std::vector<Test::Result> test_cms_signed_negative() {
   const auto roots = cms_test_roots();

   return {
      CHECK("Tampered content",
            [&](Test::Result& result) {
               auto blob = Test::read_binary_data_file("cms/signed_rsa_attached.der");
               const auto message = cms_fixture_message();

               // Locate the eContent by searching for the message bytes
               const auto found = std::search(blob.begin(), blob.end(), message.begin(), message.end());
               result.require("content found in message", found != blob.end());
               *found ^= 0x01;

               result.test_throws<Botan::CMS::Verification_Error>("tampered content",
                                                                  [&]() { Botan::CMS::verify(blob, roots); });
            }),

      CHECK("Tampered content without signedAttrs",
            [&](Test::Result& result) {
               auto blob = Test::read_binary_data_file("cms/signed_rsa_attached_noattr.der");
               const auto message = cms_fixture_message();

               const auto found = std::search(blob.begin(), blob.end(), message.begin(), message.end());
               result.require("content found in message", found != blob.end());
               *found ^= 0x01;

               result.test_throws<Botan::CMS::Verification_Error>("tampered content",
                                                                  [&]() { Botan::CMS::verify(blob, roots); });
            }),

      CHECK("Tampered signature",
            [&](Test::Result& result) {
               auto blob = Test::read_binary_data_file("cms/signed_rsa_attached.der");

               // The signature is the final element of the final SignerInfo
               blob.back() ^= 0x01;
               result.test_throws<Botan::CMS::Verification_Error>("tampered signature",
                                                                  [&]() { Botan::CMS::verify(blob, roots); });
            }),

      CHECK("Detached content mismatch",
            [&](Test::Result& result) {
               const auto blob = Test::read_binary_data_file("cms/signed_rsa_detached.der");
               const std::vector<uint8_t> wrong = {'w', 'r', 'o', 'n', 'g'};

               result.test_throws<Botan::CMS::Verification_Error>(
                  "wrong detached content", [&]() { Botan::CMS::verify_detached(blob, wrong, roots); });
            }),

      CHECK("Digest algorithm outside the allowlist",
            [&](Test::Result& result) {
               const auto blob = Test::read_binary_data_file("cms/signed_rsa_sha1_attached.der");

               result.test_throws<Botan::Decoding_Error>("sha1 rejected", [&]() { Botan::CMS::verify(blob, roots); });
            }),

      CHECK(
         "Digest algorithm must match the signature algorithm",
         [&](Test::Result& result) {
            // The signature algorithm is ecdsa-with-SHA256, so changing the
            // SignerInfo digestAlgorithm to SHA-384 makes them inconsistent
            auto blob = Test::read_binary_data_file("cms/signed_ecdsa_attached.der");
            const std::vector<uint8_t> sha256_oid = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
            std::vector<size_t> offsets;
            for(auto search_position = blob.begin(); search_position != blob.end();) {
               const auto found = std::search(search_position, blob.end(), sha256_oid.begin(), sha256_oid.end());
               if(found == blob.end()) {
                  break;
               }
               offsets.push_back(static_cast<size_t>(found - blob.begin()));
               search_position = found + sha256_oid.size();
            }
            // The first match is in digestAlgorithms, the second is the SignerInfo digestAlgorithm
            result.require("digest algorithm identifiers found", offsets.size() >= 2);
            blob[offsets[1] + sha256_oid.size() - 1] = 0x02;

            result.test_throws<Botan::Decoding_Error>(
               "mismatched hash rejected",
               "CMS SignerInfo digest algorithm is incompatible with signature algorithm",
               [&]() { Botan::CMS::verify(blob, roots); });
         }),

      CHECK("SignedData version must match SignerInfo versions",
            [&](Test::Result& result) {
               auto blob = Test::read_binary_data_file("cms/signed_rsa_attached.der");
               const std::vector<uint8_t> version_one = {0x02, 0x01, 0x01};
               const auto found = std::search(blob.begin(), blob.end(), version_one.begin(), version_one.end());
               result.require("top-level version found", found != blob.end());
               blob[static_cast<size_t>(found - blob.begin()) + 2] = 3;

               result.test_throws<Botan::Decoding_Error>("inconsistent version rejected",
                                                         [&]() { Botan::CMS::verify(blob, roots); });
            }),

      CHECK("Attached/detached argument mismatch",
            [&](Test::Result& result) {
               const auto attached = Test::read_binary_data_file("cms/signed_rsa_attached.der");
               const auto detached = Test::read_binary_data_file("cms/signed_rsa_detached.der");
               const auto message = cms_fixture_message();

               result.test_throws<Botan::Invalid_Argument>(
                  "attached with detached content", [&]() { Botan::CMS::verify_detached(attached, message, roots); });
               result.test_throws<Botan::Invalid_Argument>("detached without content",
                                                           [&]() { Botan::CMS::verify(detached, roots); });

               result.test_throws<Botan::Invalid_Argument>("attached with detached content, signatures only", [&]() {
                  Botan::CMS::verify_detached_signatures_only(attached, message);
               });
               result.test_throws<Botan::Invalid_Argument>("detached without content, signatures only",
                                                           [&]() { Botan::CMS::verify_signatures_only(detached); });
            }),

      CHECK("Signer certificate without a signing key usage",
            [&](Test::Result& result) {
               // Signed by openssl using a certificate which only has keyAgreement
               const auto blob = Test::read_binary_data_file("cms/signed_ecdh_attached.der");
               const std::string expected =
                  "CMS verification failed: signer certificate keyUsage does not permit signing";

               result.test_throws<Botan::CMS::Verification_Error>(
                  "rejected", expected, [&]() { Botan::CMS::verify(blob, roots); });
               result.test_throws<Botan::CMS::Verification_Error>(
                  "rejected without validation", expected, [&]() { Botan::CMS::verify_signatures_only(blob); });
            }),

      CHECK("EnvelopedData input rejected",
            [&](Test::Result& result) {
               const auto blob = Test::read_binary_data_file("cms/env_ktri_aes256cbc_pkcs15.der");

               result.test_throws<Botan::Decoding_Error>("wrong content type",
                                                         [&]() { Botan::CMS::verify(blob, roots); });
            }),
   };
}

std::vector<Test::Result> test_cms_signed_roundtrip() {
   std::vector<Test::Result> results;

   const std::vector<uint8_t> message = {'s', 'i', 'g', 'n', ' ', 'm', 'e'};
   const auto roots = cms_test_roots();

   struct Signer {
         std::string name;
         std::string hash_fn;
         std::string digest;
   };

   const std::vector<Signer> signers = {
      {"rsa", "", "SHA-256"},
      {"rsa", "SHA-384", "SHA-384"},
      {"ecdsa", "", "SHA-256"},
      {"ecdsa", "SHA-384", "SHA-384"},
      {"ed25519", "", "SHA-512"},
      {"ed25519", "SHA-512", "SHA-512"},
      {"mldsa", "", "SHA-512"},
      {"mldsa", "SHA-384", "SHA-384"},
   };

   for(const auto& signer : signers) {
      const std::string test_name =
         Botan::fmt("SignedData round trip {} {}", signer.name, signer.hash_fn.empty() ? "default" : signer.hash_fn);
      results.push_back(CHECK(test_name.c_str(), [&](Test::Result& result) {
         auto rng = Test::new_rng(test_name);
         const auto cert = load_cms_cert(signer.name + "_cert.pem");
         const auto key = load_cms_key(signer.name + "_key.pem");

         for(const bool detached : {false, true}) {
            Botan::CMS::Signed_Data_Builder builder;
            builder.add_signer(cert, *key, signer.hash_fn).detached(detached);
            const auto ci = builder.sign(message, *rng);

            const auto verified =
               detached ? Botan::CMS::verify_detached(ci, message, roots) : Botan::CMS::verify(ci, roots);
            result.test_sz_eq("one signer", verified.signers().size(), 1);
            const auto& verified_signer = verified.signers().at(0);
            result.test_is_true("signer cert", verified_signer.certificate() == cert);
            result.test_is_true("signer cert validated", verified_signer.certificate_validated());
            result.test_str_eq(
               "digest algorithm", verified_signer.digest_algorithm().oid().human_name_or_empty(), signer.digest);
            result.test_is_true(
               "signature algorithm",
               verified_signer.signature_algorithm().oid().human_name_or_empty().starts_with(key->algo_name()));
            if(!detached) {
               result.test_bin_eq("content", verified.content(), message);
            }
         }
      }));
   }

   results.push_back(CHECK("Two signers with sorted SETs", [&](Test::Result& result) {
      auto rng = Test::new_rng("cms two signers");
      const auto rsa_cert = load_cms_cert("rsa_cert.pem");
      const auto rsa_key = load_cms_key("rsa_key.pem");
      const auto ecdsa_cert = load_cms_cert("ecdsa_cert.pem");
      const auto ecdsa_key = load_cms_key("ecdsa_key.pem");

      Botan::CMS::Signed_Data_Builder builder;
      builder.add_signer(rsa_cert, *rsa_key).add_signer(ecdsa_cert, *ecdsa_key, "SHA-384");
      const auto ci = builder.sign(message, *rng);

      // Decoding in DER mode enforces that the signerInfos SET, the
      // digestAlgorithms SET and each signedAttrs SET are sorted
      const auto verified = Botan::CMS::verify(ci, roots);
      result.test_sz_eq("two signers", verified.signers().size(), 2);
      for(const auto& signer : verified.signers()) {
         result.test_is_true("signer cert validated", signer.certificate_validated());
      }
   }));

   results.push_back(CHECK("Certificates of a Botan-signed message", [&](Test::Result& result) {
      auto rng = Test::new_rng("cms sign path validate");
      const auto cert = load_cms_cert("ecdsa_cert.pem");
      const auto key = load_cms_key("ecdsa_key.pem");
      const auto ca = load_cms_cert("ca_cert.pem");

      Botan::CMS::Signed_Data_Builder builder;
      builder.add_signer(cert, *key).include_certificate(ca);
      const auto ci = builder.sign(message, *rng);

      const auto verified = Botan::CMS::verify(ci, roots);
      result.test_sz_eq("signer and CA certificates", verified.certificates().size(), 2);
      result.test_is_true("path validation succeeded",
                          verified.signers().at(0).path_validation().successful_validation());
   }));

   results.push_back(CHECK("Builder without signers", [&](Test::Result& result) {
      auto rng = Test::new_rng("cms no signers");
      Botan::CMS::Signed_Data_Builder builder;
      result.test_throws<Botan::Invalid_State>("no signers", [&]() { builder.sign(message, *rng); });
   }));

   results.push_back(CHECK("Empty attached content is distinguished from detached", [&](Test::Result& result) {
      auto rng = Test::new_rng("cms empty content");
      const auto cert = load_cms_cert("rsa_cert.pem");
      const auto key = load_cms_key("rsa_key.pem");
      const std::vector<uint8_t> empty;

      Botan::CMS::Signed_Data_Builder builder;
      builder.add_signer(cert, *key);
      const auto attached = Botan::CMS::verify(builder.sign(empty, *rng), roots);
      result.test_is_true("attached message has content", attached.has_content());
      result.test_sz_eq("attached content is empty", attached.content().size(), 0);

      builder.detached(true);
      const auto detached = Botan::CMS::verify_detached(builder.sign(empty, *rng), empty, roots);
      result.test_is_false("detached message has no content", detached.has_content());
      result.test_throws<Botan::Invalid_State>("content() requires has_content()", [&]() { detached.content(); });
   }));

   results.push_back(CHECK("Builder rejects unusable digests", [&](Test::Result& result) {
      auto rng = Test::new_rng("cms unusable signature digest");

      const std::vector<std::pair<std::string, std::string>> unusable = {
         {"rsa", "SHA-1"},
         {"rsa", "bogus"},
         {"ecdsa", "bogus"},
         // RFC 8419 requires SHA-512
         {"ed25519", "SHA-256"},
         {"ed25519", "bogus"},
         // Too weak for ML-DSA-65
         {"mldsa", "SHA-256"},
         {"mldsa", "bogus"},
      };

      for(const auto& [name, hash_fn] : unusable) {
         const auto cert = load_cms_cert(name + "_cert.pem");
         const auto key = load_cms_key(name + "_key.pem");
         Botan::CMS::Signed_Data_Builder builder;
         builder.add_signer(cert, *key, hash_fn);
         result.test_throws<Botan::Invalid_Argument>(Botan::fmt("{} with {} rejected", name, hash_fn),
                                                     [&]() { builder.sign(message, *rng); });
      }
   }));

   results.push_back(CHECK("Builder checks the signer certificate", [&](Test::Result& result) {
      Botan::CMS::Signed_Data_Builder builder;

      const auto ecdh_key = load_cms_key("ecdh_key.pem");
      result.test_throws<Botan::Invalid_Argument>(
         "keyAgreement certificate", "CMS signer certificate keyUsage does not permit signing", [&]() {
            builder.add_signer(load_cms_cert("ecdh_cert.pem"), *ecdh_key);
         });

      const auto ecdsa_key = load_cms_key("ecdsa_key.pem");
      result.test_throws<Botan::Invalid_Argument>(
         "key of another algorithm", "CMS signer key does not match the certificate", [&]() {
            builder.add_signer(load_cms_cert("rsa_cert.pem"), *ecdsa_key);
         });

      // The CA key is also ECDSA P-256
      const auto ca_key = load_cms_key("ca_key.pem");
      result.test_throws<Botan::Invalid_Argument>(
         "another key of the same algorithm", "CMS signer key does not match the certificate", [&]() {
            builder.add_signer(load_cms_cert("ecdsa_cert.pem"), *ca_key);
         });
   }));

   return results;
}

BOTAN_REGISTER_TEST_FN("cms", "cms_oids", test_cms_oids);
BOTAN_REGISTER_TEST_FN("cms", "cms_types", test_cms_types);
BOTAN_REGISTER_TEST_FN("cms", "cms_parse_shells", test_cms_parse_openssl_shells);
BOTAN_REGISTER_TEST_FN("cms", "cms_enveloped_openssl", test_cms_enveloped_openssl_decrypt);
BOTAN_REGISTER_TEST_FN("cms", "cms_enveloped_roundtrip", test_cms_enveloped_roundtrip);
BOTAN_REGISTER_TEST_FN("cms", "cms_enveloped_negative", test_cms_enveloped_negative);
BOTAN_REGISTER_TEST_FN("cms", "cms_signed_openssl", test_cms_signed_openssl_verify);
BOTAN_REGISTER_TEST_FN("cms", "cms_signed_negative", test_cms_signed_negative);
BOTAN_REGISTER_TEST_FN("cms", "cms_signed_roundtrip", test_cms_signed_roundtrip);

#endif

}  // namespace

}  // namespace Botan_Tests
