/*
* (C) 2009,2019 Jack Lloyd
* (C) 2016 René Korthaus, Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_X509_CERTIFICATES)
   #include <botan/ber_dec.h>
   #include <botan/certstor.h>
   #include <botan/der_enc.h>
   #include <botan/hash.h>
   #include <botan/hex.h>
   #include <botan/pem.h>
   #include <botan/pk_algs.h>
   #include <botan/pkcs10.h>
   #include <botan/pkcs8.h>
   #include <botan/pubkey.h>
   #include <botan/rng.h>
   #include <botan/telephone_number.h>
   #include <botan/x509_ca.h>
   #include <botan/x509_ext.h>
   #include <botan/x509_key.h>
   #include <botan/x509path.h>
   #include <botan/x509self.h>
   #include <botan/internal/calendar.h>
   #include <botan/internal/x509_cert_cache.h>
   #include <algorithm>
   #include <cstdio>
   #include <fstream>

   #if defined(BOTAN_HAS_ECC_GROUP)
      #include <botan/ec_group.h>
   #endif
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_X509_CERTIFICATES)

Botan::X509_Time from_date(const int y, const int m, const int d) {
   const size_t this_year = Botan::calendar_point(std::chrono::system_clock::now()).year();

   const Botan::calendar_point t(static_cast<uint32_t>(this_year + y), m, d, 0, 0, 0);
   return Botan::X509_Time(t.to_std_timepoint());
}

Botan::TelephoneNumber tn(std::string_view number) {
   return Botan::TelephoneNumber::from_string(number).value();
}

Botan::TelephoneNumberRange tn_range(std::string_view start, uint64_t count) {
   return Botan::TelephoneNumberRange::from(tn(start), count).value();
}

/* Return some option sets */
Botan::X509_Cert_Options ca_opts(const std::string& sig_padding = "") {
   Botan::X509_Cert_Options opts("Test CA/US/Botan Project/Testing");

   opts.uri = "https://botan.randombit.net";
   opts.dns = "botan.randombit.net";
   opts.email = "testing@randombit.net";
   opts.set_padding_scheme(sig_padding);

   opts.CA_key(1);

   return opts;
}

Botan::X509_Cert_Options req_opts1(const std::string& algo, const std::string& sig_padding = "") {
   Botan::X509_Cert_Options opts("Test User 1/US/Botan Project/Testing");

   opts.uri = "https://botan.randombit.net";
   opts.dns = "botan.randombit.net";
   opts.email = "testing@randombit.net";
   opts.set_padding_scheme(sig_padding);

   opts.not_before("160101200000Z");
   opts.not_after("300101200000Z");

   opts.challenge = "zoom";

   if(algo == "RSA") {
      opts.constraints = Botan::Key_Constraints::KeyEncipherment;
   } else if(algo == "DSA" || algo == "ECDSA" || algo == "ECGDSA" || algo == "ECKCDSA") {
      opts.constraints = Botan::Key_Constraints::DigitalSignature;
   }

   return opts;
}

Botan::X509_Cert_Options req_opts2(const std::string& sig_padding = "") {
   Botan::X509_Cert_Options opts("Test User 2/US/Botan Project/Testing");

   opts.uri = "https://botan.randombit.net";
   opts.dns = "botan.randombit.net";
   opts.email = "testing@randombit.net";
   opts.set_padding_scheme(sig_padding);

   opts.add_ex_constraint("PKIX.EmailProtection");

   return opts;
}

Botan::X509_Cert_Options req_opts3(const std::string& sig_padding = "") {
   Botan::X509_Cert_Options opts("Test User 2/US/Botan Project/Testing");

   opts.uri = "https://botan.randombit.net";
   opts.dns = "botan.randombit.net";
   opts.email = "testing@randombit.net";
   opts.set_padding_scheme(sig_padding);

   opts.more_org_units.push_back("IT");
   opts.more_org_units.push_back("Security");
   opts.more_dns.push_back("www.botan.randombit.net");

   return opts;
}

// Accepts the key of a test CA, however short
Botan::Path_Validation_Options options_accepting_ca_key(const Botan::Public_Key& ca_key) {
   return Botan::Path_Validation_Options().with_accepted_key_algorithm(ca_key.algo_name(), ca_key.key_length());
}

std::unique_ptr<Botan::Private_Key> make_a_private_key(const std::string& algo, Botan::RandomNumberGenerator& rng) {
   const std::string params = [&] {
      // Here we override defaults as needed
      if(algo == "RSA") {
         return "1024";
      }
      if(algo == "GOST-34.10") {
   #if defined(BOTAN_HAS_ECC_GROUP)
         if(Botan::EC_Group::supports_named_group("gost_256A")) {
            return "gost_256A";
         }
   #endif
         return "secp256r1";
      }
      if(algo == "ECKCDSA" || algo == "ECGDSA") {
         return "brainpool256r1";
      }
      if(algo == "HSS-LMS") {
         return "SHA-256,HW(5,4),HW(5,4)";
      }
      if(algo == "SLH-DSA") {
         return "SLH-DSA-SHA2-128f";
      }
      return "";  // default "" means choose acceptable algo-specific params
   }();

   try {
      return Botan::create_private_key(algo, rng, params);
   } catch(Botan::Not_Implemented&) {
      return {};
   }
}

Test::Result test_cert_status_strings() {
   Test::Result result("Certificate_Status_Code to_string");

   std::set<std::string> seen;

   result.test_str_eq("Same string",
                      Botan::to_string(Botan::Certificate_Status_Code::OK),
                      Botan::to_string(Botan::Certificate_Status_Code::VERIFIED));

   const Botan::Certificate_Status_Code codes[]{
      Botan::Certificate_Status_Code::OCSP_RESPONSE_GOOD,
      Botan::Certificate_Status_Code::OCSP_SIGNATURE_OK,
      Botan::Certificate_Status_Code::VALID_CRL_CHECKED,
      Botan::Certificate_Status_Code::OCSP_NO_HTTP,

      Botan::Certificate_Status_Code::CERT_SERIAL_NEGATIVE,
      Botan::Certificate_Status_Code::DN_TOO_LONG,

      Botan::Certificate_Status_Code::SIGNATURE_METHOD_TOO_WEAK,
      Botan::Certificate_Status_Code::NO_MATCHING_CRLDP,
      Botan::Certificate_Status_Code::UNTRUSTED_HASH,
      Botan::Certificate_Status_Code::NO_REVOCATION_DATA,
      Botan::Certificate_Status_Code::CERT_NOT_YET_VALID,
      Botan::Certificate_Status_Code::CERT_HAS_EXPIRED,
      Botan::Certificate_Status_Code::OCSP_NOT_YET_VALID,
      Botan::Certificate_Status_Code::OCSP_HAS_EXPIRED,
      Botan::Certificate_Status_Code::CRL_NOT_YET_VALID,
      Botan::Certificate_Status_Code::CRL_HAS_EXPIRED,
      Botan::Certificate_Status_Code::CERT_ISSUER_NOT_FOUND,
      Botan::Certificate_Status_Code::CANNOT_ESTABLISH_TRUST,
      Botan::Certificate_Status_Code::CERT_CHAIN_LOOP,
      Botan::Certificate_Status_Code::CHAIN_LACKS_TRUST_ROOT,
      Botan::Certificate_Status_Code::CHAIN_NAME_MISMATCH,
      Botan::Certificate_Status_Code::POLICY_ERROR,
      Botan::Certificate_Status_Code::DUPLICATE_CERT_POLICY,
      Botan::Certificate_Status_Code::INVALID_USAGE,
      Botan::Certificate_Status_Code::CERT_CHAIN_TOO_LONG,
      Botan::Certificate_Status_Code::CA_CERT_NOT_FOR_CERT_ISSUER,
      Botan::Certificate_Status_Code::NAME_CONSTRAINT_ERROR,
      Botan::Certificate_Status_Code::IPADDR_BLOCKS_ERROR,
      Botan::Certificate_Status_Code::AS_BLOCKS_ERROR,
      Botan::Certificate_Status_Code::TN_AUTH_LIST_ERROR,
      Botan::Certificate_Status_Code::CA_CERT_NOT_FOR_CRL_ISSUER,
      Botan::Certificate_Status_Code::OCSP_CERT_NOT_LISTED,
      Botan::Certificate_Status_Code::OCSP_BAD_STATUS,
      Botan::Certificate_Status_Code::CERT_NAME_NOMATCH,
      Botan::Certificate_Status_Code::UNKNOWN_CRITICAL_EXTENSION,
      Botan::Certificate_Status_Code::DUPLICATE_CERT_EXTENSION,
      Botan::Certificate_Status_Code::EXT_IN_V1_V2_CERT,
      Botan::Certificate_Status_Code::OCSP_SIGNATURE_ERROR,
      Botan::Certificate_Status_Code::OCSP_ISSUER_NOT_FOUND,
      Botan::Certificate_Status_Code::OCSP_RESPONSE_MISSING_KEYUSAGE,
      Botan::Certificate_Status_Code::OCSP_RESPONSE_INVALID,
      Botan::Certificate_Status_Code::CERT_IS_REVOKED,
      Botan::Certificate_Status_Code::CRL_BAD_SIGNATURE,
      Botan::Certificate_Status_Code::SIGNATURE_ERROR,
      Botan::Certificate_Status_Code::CERT_PUBKEY_INVALID,
      Botan::Certificate_Status_Code::SIGNATURE_ALGO_UNKNOWN,
      Botan::Certificate_Status_Code::SIGNATURE_ALGO_BAD_PARAMS,
   };

   for(const auto code : codes) {
      const std::string s = Botan::to_string(code);
      result.test_sz_gt("String is long enough to be informative", s.size(), 12);
      result.test_sz_eq("No duplicates", seen.count(s), 0);
      seen.insert(s);
   }

   return result;
}

Test::Result test_x509_extension() {
   Test::Result result("X509 Extensions API");

   Botan::Extensions extn;

   const auto oid_bc = Botan::OID::from_string("X509v3.BasicConstraints");
   const auto oid_skid = Botan::OID::from_string("X509v3.SubjectKeyIdentifier");

   extn.add(std::make_unique<Botan::Cert_Extension::Basic_Constraints>(true), true);

   result.test_is_true("Basic constraints is set", extn.extension_set(oid_bc));
   result.test_is_true("Basic constraints is critical", extn.critical_extension_set(oid_bc));
   result.test_is_true("SKID is not set", !extn.extension_set(oid_skid));
   result.test_is_true("SKID is not critical", !extn.critical_extension_set(oid_skid));

   result.test_bin_eq("Extension::get_extension_bits", extn.get_extension_bits(oid_bc), "30060101FF020100");

   result.test_throws("Extension::get_extension_bits throws if not set", [&]() { extn.get_extension_bits(oid_skid); });

   result.test_throws("Extension::add throws on second add",
                      [&]() { extn.add(std::make_unique<Botan::Cert_Extension::Basic_Constraints>(false), false); });

   result.test_bin_eq("Extension::get_extension_bits", extn.get_extension_bits(oid_bc), "30060101FF020100");

   result.test_is_true("Returns false since extension already existed",
                       !extn.add_new(std::make_unique<Botan::Cert_Extension::Basic_Constraints>(false), false));

   result.test_is_true("Basic constraints is still critical", extn.critical_extension_set(oid_bc));

   extn.replace(std::make_unique<Botan::Cert_Extension::Basic_Constraints>(false), false);
   result.test_is_true("Replaced basic constraints is not critical", !extn.critical_extension_set(oid_bc));
   result.test_bin_eq("Extension::get_extension_bits", extn.get_extension_bits(oid_bc), "3000");

   result.test_is_true("Delete returns false if extn not set", !extn.remove(oid_skid));
   result.test_is_true("Delete returns true if extn was set", extn.remove(oid_bc));
   result.test_is_true("Basic constraints is not set", !extn.extension_set(oid_bc));
   result.test_is_true("Basic constraints is not critical", !extn.critical_extension_set(oid_bc));

   std::vector<uint8_t> crl_number_bits;
   Botan::DER_Encoder(crl_number_bits).encode(size_t(42));

   std::vector<uint8_t> crl_number_extn_der;
   Botan::DER_Encoder(crl_number_extn_der)
      .start_sequence()
      .start_sequence()
      .encode(Botan::Cert_Extension::CRL_Number::static_oid())
      .encode(crl_number_bits, Botan::ASN1_Type::OctetString)
      .end_cons()
      .end_cons();

   Botan::Extensions decoded_extns;
   Botan::BER_Decoder dec(crl_number_extn_der);
   decoded_extns.decode_from(dec);

   const auto* crl_number = decoded_extns.get_extension_object_as<Botan::Cert_Extension::CRL_Number>();
   if(result.test_is_true("CRL number recognized without explicit context", crl_number != nullptr)) {
      result.test_bn_eq("Decoded CRL number", crl_number->crl_number(), Botan::BigInt(42));
      result.test_sz_eq("Decoded CRL number legacy accessor", crl_number->get_crl_number(), 42);
   }

   const Botan::BigInt large_crl_number("0xE3F59B2C66C2789E9AC53C545C80CF1F8B9E4BEA");
   const auto large_number_crl = Botan::X509_CRL::parse_pem(Test::read_data_file("x509/misc/crl_number_160bit.pem"));
   if(result.test_opt_not_null("X509_CRL large CRL number is present", large_number_crl.crl_number_bigint())) {
      result.test_bn_eq("X509_CRL large CRL number", large_number_crl.crl_number_bigint().value(), large_crl_number);
   }

   const auto* large_crl_number_extn =
      large_number_crl.extensions().get_extension_object_as<Botan::Cert_Extension::CRL_Number>();
   if(result.test_is_true("Large CRL number extension is present", large_crl_number_extn != nullptr)) {
      result.test_bn_eq("Large CRL number extension", large_crl_number_extn->crl_number(), large_crl_number);

      result.test_throws<Botan::Encoding_Error>("Large CRL number extension legacy accessor throws",
                                                [&]() { large_crl_number_extn->get_crl_number(); });
   }

   result.test_throws<Botan::Encoding_Error>("X509_CRL legacy CRL number accessor throws",
                                             [&]() { large_number_crl.crl_number(); });

   return result;
}

Test::Result test_x509_extension_decode_duplicate() {
   Test::Result result("X509 Extensions reject duplicate OID");

   const auto oid_bc = Botan::OID::from_string("X509v3.BasicConstraints");
   const std::vector<uint8_t> bc_bits = {0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00};

   std::vector<uint8_t> der;
   Botan::DER_Encoder enc(der);
   enc.start_sequence();
   for(size_t i = 0; i != 2; ++i) {
      enc.start_sequence().encode(oid_bc).encode(bc_bits, Botan::ASN1_Type::OctetString).end_cons();
   }
   enc.end_cons();

   Botan::Extensions extns;
   Botan::BER_Decoder dec(der);
   result.test_throws<Botan::Decoding_Error>("Duplicate extension OID is rejected at decode time",
                                             [&]() { extns.decode_from(dec); });

   return result;
}

Test::Result test_x509_certificate_policies_decode() {
   Test::Result result("X509 CertificatePolicies decoding");

   const auto decode = [](std::string_view extn_value_hex) {
      std::vector<uint8_t> der;
      Botan::DER_Encoder(der)
         .start_sequence()
         .start_sequence()
         .encode(Botan::Cert_Extension::Certificate_Policies::static_oid())
         .encode(Botan::hex_decode(extn_value_hex), Botan::ASN1_Type::OctetString)
         .end_cons()
         .end_cons();

      Botan::Extensions extns;
      Botan::BER_Decoder dec(der);
      extns.decode_from(dec);
      return extns;
   };

   const std::vector<std::pair<std::string, std::string>> valid = {
      {"No qualifiers", "300830060604551D2000"},
      {"CPS qualifier", "302A30280604551D20003020301E06082B060105050702011612687474703A2F2F6370732E6578616D706C65"},
      {"User notice, CPS and unknown qualifiers",
       "304930470604551D2000303F301406082B0601050507020230080C066E6F74696365301E06082B06010505070201161268747470"
       "3A2F2F6370732E6578616D706C65300706032A03040500"},
   };

   const std::vector<std::pair<std::string, std::string>> invalid = {
      {"Trailing data after qualifiers",
       "302C302A0604551D20003020301E06082B060105050702011612687474703A2F2F6370732E6578616D706C650500"},
      {"Qualifiers is not a SEQUENCE", "300A30080604551D20000500"},
      {"Empty qualifiers", "300A30080604551D20003000"},
      {"Qualifier without a value", "301630140604551D2000300C300A06082B06010505070201"},
      {"Qualifier with two values", "301C301A0604551D20003012301006082B06010505070201160161160162"},
      {"Qualifier is not a SEQUENCE", "301430120604551D2000300A06082B06010505070201"},
   };

   for(const auto& [what, hex] : valid) {
      const auto extns = decode(hex);
      const auto* policies = extns.get_extension_object_as<Botan::Cert_Extension::Certificate_Policies>();
      if(result.test_not_null(what, policies)) {
         result.test_sz_eq(what, policies->get_policy_oids().size(), 1);
      }
   }

   for(const auto& [what, hex] : invalid) {
      const auto extns = decode(hex);
      result.test_is_true(what,
                          extns.get_extension_object_as<Botan::Cert_Extension::Certificate_Policies>() == nullptr);
   }

   return result;
}

Test::Result test_x509_dates() {
   Test::Result result("X509 Time");

   Botan::X509_Time time;
   result.test_is_true("unset time not set", !time.time_is_set());
   time = Botan::X509_Time("080201182200Z", Botan::ASN1_Type::UtcTime);
   result.test_is_true("time set after construction", time.time_is_set());
   result.test_str_eq("time readable_string", time.readable_string(), "2008/02/01 18:22:00 UTC");

   time = Botan::X509_Time("200305100350Z", Botan::ASN1_Type::UtcTime);
   result.test_str_eq("UTC_TIME readable_string", time.readable_string(), "2020/03/05 10:03:50 UTC");

   time = Botan::X509_Time("200305100350Z");
   result.test_str_eq(
      "UTC_OR_GENERALIZED_TIME from UTC_TIME readable_string", time.readable_string(), "2020/03/05 10:03:50 UTC");

   time = Botan::X509_Time("20200305100350Z");
   result.test_str_eq("UTC_OR_GENERALIZED_TIME from GENERALIZED_TIME readable_string",
                      time.readable_string(),
                      "2020/03/05 10:03:50 UTC");

   time = Botan::X509_Time("20200305100350Z", Botan::ASN1_Type::GeneralizedTime);
   result.test_str_eq("GENERALIZED_TIME readable_string", time.readable_string(), "2020/03/05 10:03:50 UTC");

   // Dates that are valid per X.500 but rejected as unsupported
   const std::string valid_but_unsup[]{
      "0802010000-0000",
      "0802011724+0000",
      "0406142334-0500",
      "9906142334+0500",
      "0006142334-0530",
      "0006142334+0530",

      "080201000000-0000",
      "080201172412+0000",
      "040614233433-0500",
      "990614233444+0500",
      "000614233455-0530",
      "000614233455+0530",
   };

   // valid length 13
   const std::string valid_utc[]{
      "080201000000Z",
      "080201172412Z",
      "040614233433Z",
      "990614233444Z",
      "000614233455Z",
   };

   const std::string invalid_utc[]{
      "",
      " ",
      "2008`02-01",
      "9999-02-01",
      "2000-02-01 17",
      "999921",

      // No seconds
      "0802010000Z",
      "0802011724Z",
      "0406142334Z",
      "9906142334Z",
      "0006142334Z",

      // valid length 13 -> range check
      "080201000061Z",  // seconds too big (61)
      "080201000060Z",  // seconds too big (60, leap seconds not covered by the standard)
      "0802010000-1Z",  // seconds too small (-1)
      "080201006000Z",  // minutes too big (60)
      "080201240000Z",  // hours too big (24:00)

      // valid length 13 -> invalid numbers
      "08020123112 Z",
      "08020123112!Z",
      "08020123112,Z",
      "08020123112\nZ",
      "080201232 33Z",
      "080201232!33Z",
      "080201232,33Z",
      "080201232\n33Z",
      "0802012 3344Z",
      "0802012!3344Z",
      "0802012,3344Z",
      "08022\n334455Z",
      "08022 334455Z",
      "08022!334455Z",
      "08022,334455Z",
      "08022\n334455Z",
      "082 33445511Z",
      "082!33445511Z",
      "082,33445511Z",
      "082\n33445511Z",
      "2 2211221122Z",
      "2!2211221122Z",
      "2,2211221122Z",
      "2\n2211221122Z",

      // wrong time zone
      "080201000000",
      "080201000000z",

      // Fractional seconds
      "170217180154.001Z",

      // Timezone offset
      "170217180154+0100",

      // Extra digits
      "17021718015400Z",

      // Non-digits
      "17021718015aZ",

      // Trailing garbage
      "170217180154Zlongtrailinggarbage",

      // Swapped type
      "20170217180154Z",
   };

   // valid length 15
   const std::string valid_generalized_time[]{
      "20000305100350Z",
   };

   const std::string invalid_generalized[]{
      // No trailing Z
      "20000305100350",

      // No seconds
      "200003051003Z",

      // Fractional seconds
      "20000305100350.001Z",

      // Timezone offset
      "20170217180154+0100",

      // Extra digits
      "2017021718015400Z",

      // Non-digits
      "2017021718015aZ",

      // Trailing garbage
      "20170217180154Zlongtrailinggarbage",

      // Swapped type
      "170217180154Z",
   };

   for(const auto& v : valid_but_unsup) {
      result.test_throws("valid but unsupported", [v]() { const Botan::X509_Time t(v, Botan::ASN1_Type::UtcTime); });
   }

   for(const auto& v : valid_utc) {
      const Botan::X509_Time t(v, Botan::ASN1_Type::UtcTime);
   }

   for(const auto& v : valid_generalized_time) {
      const Botan::X509_Time t(v, Botan::ASN1_Type::GeneralizedTime);
   }

   for(const auto& v : invalid_utc) {
      result.test_throws("invalid", [v]() { const Botan::X509_Time t(v, Botan::ASN1_Type::UtcTime); });
   }

   for(const auto& v : invalid_generalized) {
      result.test_throws("invalid", [v]() { const Botan::X509_Time t(v, Botan::ASN1_Type::GeneralizedTime); });
   }

   return result;
}

Test::Result test_x509_encode_authority_info_access_extension() {
   Test::Result result("X509 with encoded PKIX.AuthorityInformationAccess extension");

   #if defined(BOTAN_HAS_RSA) && defined(BOTAN_HAS_EMSA_PKCS1)
   auto rng = Test::new_rng(__func__);

   const std::string sig_algo{"RSA"};
   const std::string hash_fn{"SHA-256"};
   const std::string padding_method{"PKCS1v15(SHA-256)"};

   // CA Issuer information
   const std::vector<Botan::URI> ca_issuers = {
      Botan::URI::from_string("http://www.d-trust.net/cgi-bin/Bdrive_Test_CA_1-2_2017.crt").value(),
      Botan::URI::from_string(
         "ldap://directory.d-trust.net/CN=Bdrive%20Test%20CA%201-2%202017,O=Bundesdruckerei%20GmbH,C=DE?cACertificate?base?")
         .value()};

   // OCSP
   const std::string_view ocsp_uri{"http://staging.ocsp.d-trust.net"};
   const auto ocsp_uri_parsed = Botan::URI::from_string(ocsp_uri).value();

   // create a CA
   const auto ca_key = make_a_private_key(sig_algo, *rng);
   result.require("CA key", ca_key != nullptr);
   const auto ca_cert = Botan::X509::create_self_signed_cert(ca_opts(), *ca_key, hash_fn, *rng);
   const Botan::X509_CA ca(ca_cert, *ca_key, hash_fn, padding_method, *rng);

   // create a certificate with only caIssuer information
   const auto key = make_a_private_key(sig_algo, *rng);

   Botan::X509_Cert_Options opts1 = req_opts1(sig_algo);
   opts1.extensions.add(
      std::make_unique<Botan::Cert_Extension::Authority_Information_Access>(std::vector<Botan::URI>{}, ca_issuers));

   Botan::PKCS10_Request req = Botan::X509::create_cert_req(opts1, *key, hash_fn, *rng);

   Botan::X509_Certificate cert = ca.sign_request(req, *rng, from_date(-1, 01, 01), from_date(2, 01, 01));

   if(!result.test_sz_eq("number of ca_issuers URIs", cert.ca_issuer_uris().size(), 2)) {
      return result;
   }

   for(const auto& ca_issuer : cert.ca_issuer_uris()) {
      result.test_is_true("CA issuer URI present in certificate",
                          std::ranges::find(ca_issuers, ca_issuer) != ca_issuers.end());
   }

   result.test_is_true("no OCSP url available", cert.ocsp_responder_uris().empty());

   // create a certificate with only OCSP URI information
   Botan::X509_Cert_Options opts2 = req_opts1(sig_algo);
   opts2.extensions.add(
      std::make_unique<Botan::Cert_Extension::Authority_Information_Access>(std::vector<Botan::URI>{ocsp_uri_parsed}));

   req = Botan::X509::create_cert_req(opts2, *key, hash_fn, *rng);

   cert = ca.sign_request(req, *rng, from_date(-1, 01, 01), from_date(2, 01, 01));

   result.test_is_true("OCSP URI available", !cert.ocsp_responder_uris().empty());
   result.test_is_true("no CA Issuer URI available", cert.ca_issuer_uris().empty());
   result.test_str_eq("OCSP responder URI matches", cert.ocsp_responder_uris().at(0).original_input(), ocsp_uri);

   // create a certificate with OCSP URI and CA Issuer information
   Botan::X509_Cert_Options opts3 = req_opts1(sig_algo);
   opts3.extensions.add(std::make_unique<Botan::Cert_Extension::Authority_Information_Access>(
      std::vector<Botan::URI>{ocsp_uri_parsed}, ca_issuers));

   req = Botan::X509::create_cert_req(opts3, *key, hash_fn, *rng);

   cert = ca.sign_request(req, *rng, from_date(-1, 01, 01), from_date(2, 01, 01));

   result.test_is_true("OCSP URI available", !cert.ocsp_responder_uris().empty());
   result.test_is_true("CA Issuer URI available", !cert.ca_issuer_uris().empty());

   // create a certificate with multiple OCSP URIs
   Botan::X509_Cert_Options opts_multi_ocsp = req_opts1(sig_algo);
   const std::vector<std::string> ocsp_uris = {"http://ocsp.example.com", "http://backup-ocsp.example.com"};
   opts_multi_ocsp.extensions.add(std::make_unique<Botan::Cert_Extension::Authority_Information_Access>(ocsp_uris));

   req = Botan::X509::create_cert_req(opts_multi_ocsp, *key, hash_fn, *rng);

   cert = ca.sign_request(req, *rng, from_date(-1, 01, 01), from_date(2, 01, 01));

   const auto* aia_ext =
      cert.v3_extensions().get_extension_object_as<Botan::Cert_Extension::Authority_Information_Access>();
   result.test_is_true("AIA extension present", aia_ext != nullptr);

   const auto ocsp_responders = aia_ext->ocsp_responders();
   result.test_sz_eq("number of OCSP responder URIs", ocsp_responders.size(), 2);
   result.test_str_eq("First OCSP responder URI matches", ocsp_responders[0], "http://ocsp.example.com");
   result.test_str_eq("Second OCSP responder URI matches", ocsp_responders[1], "http://backup-ocsp.example.com");

   const auto& cert_ocsp_responders = cert.ocsp_responder_uris();
   result.test_sz_eq("Certificate: number of OCSP responder URIs", cert_ocsp_responders.size(), 2);
   result.test_str_eq("Certificate: First OCSP responder URI matches",
                      cert_ocsp_responders[0].original_input(),
                      "http://ocsp.example.com");
   result.test_str_eq("Certificate: Second OCSP responder URI matches",
                      cert_ocsp_responders[1].original_input(),
                      "http://backup-ocsp.example.com");
   #endif

   return result;
}

Test::Result test_x509_serial_number_type() {
   Test::Result result("X509_Serial_Number");

   const auto der_of = [](const Botan::X509_Serial_Number& sn) {
      std::vector<uint8_t> der;
      Botan::DER_Encoder enc(der);
      enc.encode(sn);
      return der;
   };

   const auto from_bigint = [](int64_t v) {
      const auto mag = Botan::BigInt::from_u64(static_cast<uint64_t>(v < 0 ? -v : v));
      return Botan::X509_Serial_Number(v < 0 ? -mag : mag);
   };

   // Default construction is zero
   const Botan::X509_Serial_Number zero;
   result.test_is_true("default is zero", zero.is_zero());
   result.test_is_false("zero is not negative", zero.is_negative());
   result.test_is_false("zero does not conform", zero.conforms_to_rfc5280());
   result.test_str_eq("zero to_string", zero.to_string(), "00");
   result.test_is_true("zero magnitude is empty", zero.magnitude().empty());

   // Golden DER encodings
   result.test_bin_eq("encode 0", der_of(zero), "020100");
   result.test_bin_eq("encode 127", der_of(from_bigint(127)), "02017F");
   result.test_bin_eq("encode 128", der_of(from_bigint(128)), "02020080");
   result.test_bin_eq("encode 255", der_of(from_bigint(255)), "020200FF");
   result.test_bin_eq("encode -1", der_of(from_bigint(-1)), "0201FF");
   result.test_bin_eq("encode -129", der_of(from_bigint(-129)), "0202FF7F");
   result.test_bin_eq("encode -255", der_of(from_bigint(-255)), "0202FF01");

   // Construction paths agree
   const std::vector<uint8_t> ff{0xFF};
   const std::vector<uint8_t> zero_ff{0x00, 0xFF};
   result.test_is_true("from_bytes strips leading zeros",
                       Botan::X509_Serial_Number::from_bytes(zero_ff) == from_bigint(255));
   result.test_is_true("from_bytes is unsigned", Botan::X509_Serial_Number::from_bytes(ff) == from_bigint(255));
   result.test_is_true("from_der_contents normalizes",
                       Botan::X509_Serial_Number::from_der_contents(zero_ff) == from_bigint(255));
   const std::vector<uint8_t> redundant_neg{0xFF, 0xFF, 0x80};
   result.test_is_true("from_der_contents normalizes negative",
                       Botan::X509_Serial_Number::from_der_contents(redundant_neg) == from_bigint(-128));
   result.test_is_true("from_bytes of empty is zero", Botan::X509_Serial_Number::from_bytes({}).is_zero());

   // BigInt round trip
   result.test_is_true("to_bigint round trip", from_bigint(-129).to_bigint() == -Botan::BigInt::from_u64(129));
   result.test_str_eq("to_string negative", from_bigint(-255).to_string(), "-FF");
   result.test_str_eq("to_string positive", from_bigint(255).to_string(), "FF");

   // Decoding rejects an empty INTEGER encoding
   {
      const auto empty_int = Botan::hex_decode("0200");
      Botan::BER_Decoder dec(empty_int);
      Botan::X509_Serial_Number sn;
      result.test_throws("empty INTEGER rejected", [&] { sn.decode_from(dec); });
   }

   // Numeric ordering
   const std::vector<int64_t> ordered{-256, -129, -2, -1, 0, 1, 127, 128, 255, 256};
   for(size_t i = 1; i != ordered.size(); ++i) {
      result.test_is_true("ordering " + std::to_string(ordered[i - 1]) + " < " + std::to_string(ordered[i]),
                          from_bigint(ordered[i - 1]) < from_bigint(ordered[i]));
   }

   // Conformance predicate
   result.test_is_true("1 conforms", from_bigint(1).conforms_to_rfc5280());
   result.test_is_false("-1 does not conform", from_bigint(-1).conforms_to_rfc5280());
   const std::vector<uint8_t> twenty(20, 0x7F);
   result.test_is_true("20 octets conforms", Botan::X509_Serial_Number::from_bytes(twenty).conforms_to_rfc5280());
   const std::vector<uint8_t> twentyone(21, 0x7F);
   result.test_is_false("21 octets does not conform",
                        Botan::X509_Serial_Number::from_bytes(twentyone).conforms_to_rfc5280());

   // Random serials suit certificate issuance
   auto rng = Test::new_rng(__func__);
   std::set<Botan::X509_Serial_Number> seen;
   for(size_t i = 0; i != 20; ++i) {
      const auto sn = Botan::X509_Serial_Number::random(*rng);
      result.test_is_true("random serial conforms", sn.conforms_to_rfc5280());
      result.test_is_true("random serial has expected size", sn.octet_length() <= 17);
      seen.insert(sn);
   }
   result.test_sz_eq("random serials are distinct", seen.size(), 20);

   return result;
}

Test::Result test_x509_cert_options_string() {
   Test::Result result("X509_Cert_Options string parsing");

   const Botan::X509_Cert_Options all("CN/US/Org/Unit");
   result.test_str_eq("common name", all.common_name, "CN");
   result.test_str_eq("country", all.country, "US");
   result.test_str_eq("organization", all.organization, "Org");
   result.test_str_eq("org unit", all.org_unit, "Unit");

   const Botan::X509_Cert_Options gap("CN//Org");
   result.test_str_eq("common name with gap", gap.common_name, "CN");
   result.test_str_eq("empty country is unset", gap.country, "");
   result.test_str_eq("organization keeps its position", gap.organization, "Org");
   result.test_str_eq("missing org unit is unset", gap.org_unit, "");

   result.test_throws("five fields are rejected", []() { const Botan::X509_Cert_Options opts("a/b/c/d/e"); });

   return result;
}

   #if defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)

Test::Result test_crl_dn_name() {
   Test::Result result("CRL DN name");

      // See GH #1252

      #if defined(BOTAN_HAS_RSA) && defined(BOTAN_HAS_EMSA_PKCS1)
   auto rng = Test::new_rng(__func__);

   const Botan::OID dc_oid("0.9.2342.19200300.100.1.25");

   const auto cert = Botan::X509_Certificate::parse_file(Test::data_file("x509/misc/opcuactt_ca.der"));

   Botan::DataSource_Stream key_input(Test::data_file("x509/misc/opcuactt_ca.pem"));
   const auto key = Botan::PKCS8::load_key(key_input);
   const Botan::X509_CA ca(cert, *key, "SHA-256", *rng);

   const Botan::X509_CRL crl = ca.new_crl(*rng);

   result.test_is_true("matches issuer cert", crl.issuer_dn() == cert.subject_dn());

   result.test_is_true("contains DC component", crl.issuer_dn().get_attributes().count(dc_oid) == 1);
      #endif

   return result;
}

Test::Result test_rdn_multielement_set_name() {
   Test::Result result("DN with multiple elements in RDN");

   // GH #2611

   const auto cert = Botan::X509_Certificate::parse_file(Test::data_file("x509/misc/rdn_set.crt"));

   result.test_is_true("issuer DN contains expected name components", cert.issuer_dn().get_attributes().size() == 4);
   result.test_is_true("subject DN contains expected name components", cert.subject_dn().get_attributes().size() == 4);

   return result;
}

Test::Result test_rsa_oaep() {
   Test::Result result("RSA OAEP decoding");

      #if defined(BOTAN_HAS_RSA)
   const auto cert = Botan::X509_Certificate::parse_file(Test::data_file("x509/misc/rsa_oaep.pem"));

   const auto public_key = cert.subject_public_key();
   result.test_not_null("Decoding RSA-OAEP worked", public_key.get());
   const auto& pk_info = cert.subject_public_key_algo();

   result.test_str_eq("RSA-OAEP OID", pk_info.oid().to_string(), Botan::OID::from_string("RSA/OAEP").to_string());
      #endif

   return result;
}

Test::Result test_x509_spki_with_signature_oid() {
   Test::Result result("X509 SPKI with a signature algorithm OID");

      #if defined(BOTAN_HAS_RSA)
   // An openssl RSA SPKI with rsaEncryption replaced by sha256WithRSAEncryption
   const auto spki = Test::read_binary_data_file("x509/misc/rsa_spki_sigalg_oid.der");

   result.test_throws<Botan::Decoding_Error>("signature OID is not a key algorithm",
                                             [&]() { Botan::Public_Key::parse_der(spki); });
      #endif

   return result;
}

Test::Result test_x509_objects_containing_pem() {
   Test::Result result("X509 objects containing PEM");

      #if defined(BOTAN_HAS_RSA) && defined(BOTAN_HAS_ED25519)
   auto rng = Test::new_rng(__func__);

   const auto key = make_a_private_key("Ed25519", *rng);
   Botan::PK_Signer signer(*key, *rng, "Pure");

   const auto make_cert = [&](std::string_view cn, const std::vector<uint8_t>& spki) {
      Botan::X509_DN dn;
      dn.add_attribute("X520.CommonName", cn);
      return Botan::X509_CA::make_cert(signer,
                                       *rng,
                                       signer.algorithm_identifier(),
                                       spki,
                                       from_date(-1, 01, 01),
                                       from_date(2, 01, 01),
                                       dn,
                                       dn,
                                       Botan::Extensions());
   };

   // An RSA public key whose modulus begins with the given PEM text
   const auto rsa_key_containing = [](std::string_view pem) {
      std::vector<uint8_t> modulus = {0xC5};
      modulus.insert(modulus.end(), pem.begin(), pem.end());
      modulus.resize(modulus.size() + 16, 0x5A);
      modulus.back() = 0x01;

      std::vector<uint8_t> rsa_key;
      Botan::DER_Encoder(rsa_key)
         .start_sequence()
         .encode(Botan::BigInt::from_bytes(modulus))
         .encode(static_cast<size_t>(65537))
         .end_cons();

      std::vector<uint8_t> spki;
      Botan::DER_Encoder(spki)
         .start_sequence()
         .encode(Botan::AlgorithmIdentifier(Botan::OID::from_string("RSA"), Botan::AlgorithmIdentifier::USE_NULL_PARAM))
         .encode(rsa_key, Botan::ASN1_Type::BitString)
         .end_cons();
      return spki;
   };

   const auto spki = rsa_key_containing(Botan::PEM_Code::encode(key->subject_public_key(), "PUBLIC KEY"));
   result.test_str_eq("parse_der gives the RSA key", Botan::Public_Key::parse_der(spki)->algo_name(), "RSA");

   const auto cert_key = make_cert("Outer", spki).subject_public_key();
   result.test_str_eq("certificate key is the RSA key", cert_key->algo_name(), "RSA");
   result.test_bin_eq("certificate key encoding", cert_key->subject_public_key(), spki);

   const auto inner = make_cert("Inner", key->subject_public_key());
   const auto outer = make_cert("Outer", rsa_key_containing(inner.PEM_encode()));
   result.test_str_eq(
      "certificate is the outer one", outer.subject_dn().get_first_attribute("X520.CommonName"), "Outer");
   result.test_str_eq(
      "parse_der gives the outer certificate",
      Botan::X509_Certificate::parse_der(outer.BER_encode()).subject_dn().get_first_attribute("X520.CommonName"),
      "Outer");
      #endif

   return result;
}

// Tests only deprecated functions, so can be removed along with them
Test::Result test_x509_deprecated_loaders_der_containing_pem() {
   Test::Result result("Deprecated loaders given DER containing PEM");

      #if defined(BOTAN_HAS_RSA) && defined(BOTAN_HAS_ED25519)
   const std::string dir = "x509/misc/embedded_pem/";

   const auto cert = Test::read_binary_data_file(dir + "cert.der");
   result.test_bin_eq("X509_Certificate", Botan::X509_Certificate(cert).BER_encode(), cert);
   result.test_bin_eq(
      "X509_Certificate from a file", Botan::X509_Certificate(Test::data_file(dir + "cert.der")).BER_encode(), cert);

   const auto pub = Test::read_binary_data_file(dir + "pub.der");
   result.test_bin_eq("X509::load_key", Botan::X509::load_key(pub)->subject_public_key(), pub);
      #endif

   return result;
}

Test::Result test_x509_parse_pem_bundle() {
   Test::Result result("X509_Certificate::parse_pem_bundle");

      #if defined(BOTAN_HAS_ED25519)
   auto rng = Test::new_rng(__func__);

   const auto key = make_a_private_key("Ed25519", *rng);
   const auto first = Botan::X509::create_self_signed_cert(ca_opts(), *key, "SHA-512", *rng);
   auto opts = ca_opts();
   opts.common_name = "Second";
   const auto second = Botan::X509::create_self_signed_cert(opts, *key, "SHA-512", *rng);

   const std::string bundle = "# first\n" + first.PEM_encode() + "\n# second\n" + second.PEM_encode();
   const auto certs = Botan::X509_Certificate::parse_pem_bundle(bundle);
   if(result.test_sz_eq("two certificates", certs.size(), 2)) {
      result.test_bin_eq("first", certs[0].BER_encode(), first.BER_encode());
      result.test_bin_eq("second", certs[1].BER_encode(), second.BER_encode());
   }

   const auto key_pem = Botan::PEM_Code::encode(key->private_key_info(), "PRIVATE KEY");
   const auto legacy = Botan::PEM_Code::encode(first.BER_encode(), "X509 CERTIFICATE");
   const auto mixed = Botan::X509_Certificate::parse_pem_bundle(key_pem + legacy + key_pem + second.PEM_encode());
   if(result.test_sz_eq("other objects are ignored", mixed.size(), 2)) {
      result.test_bin_eq("legacy label", mixed[0].BER_encode(), first.BER_encode());
      result.test_bin_eq("after another object", mixed[1].BER_encode(), second.BER_encode());
   }

   const auto rejects = [&](std::string_view what, const std::string& input) {
      result.test_throws<Botan::Decoding_Error>(what, [&]() { Botan::X509_Certificate::parse_pem_bundle(input); });
   };

   const auto der = first.BER_encode();
   const auto first_pem = first.PEM_encode();
   rejects("empty input", "");
   rejects("only text", "no certificates here\n");
   rejects("only other objects", key_pem);
   rejects("only a TRUSTED CERTIFICATE", Botan::PEM_Code::encode(der, "TRUSTED CERTIFICATE"));
   rejects("DER", std::string(der.begin(), der.end()));
   rejects("truncated at the end", bundle + first_pem.substr(0, first_pem.size() / 2));
   rejects("truncated before another", first_pem.substr(0, first_pem.size() / 2) + "\n" + bundle);
   rejects("malformed base64", bundle + "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n");
   rejects("malformed certificate", bundle + Botan::PEM_Code::encode(std::vector<uint8_t>{0x30, 0x00}, "CERTIFICATE"));
      #endif

   return result;
}

template <typename T>
void check_parse_der_pem(Test::Result& result, const T& obj, std::string_view alternate_label) {
   const auto der = obj.BER_encode();
   const auto pem = obj.PEM_encode();

   result.test_bin_eq("parse_der round trips", T::parse_der(der).BER_encode(), der);
   result.test_bin_eq("parse_pem round trips", T::parse_pem(pem).BER_encode(), der);

   auto trailing = der;
   trailing.push_back(0x00);
   result.test_throws<Botan::Decoding_Error>("parse_der rejects trailing data", [&]() { T::parse_der(trailing); });

   const std::vector<uint8_t> pem_bytes(pem.begin(), pem.end());
   result.test_throws<Botan::Decoding_Error>("parse_der rejects PEM", [&]() { T::parse_der(pem_bytes); });

   const std::string der_chars(der.begin(), der.end());
   result.test_throws<Botan::Decoding_Error>("parse_pem rejects DER", [&]() { T::parse_pem(der_chars); });

   const auto alternate = Botan::PEM_Code::encode(der, alternate_label);
   const auto other = Botan::PEM_Code::encode(der, "OTHER");
   result.test_bin_eq("parse_pem accepts alternate label", T::parse_pem(alternate).BER_encode(), der);
   result.test_bin_eq("parse_pem ignores other objects", T::parse_pem(other + pem + other).BER_encode(), der);
   result.test_throws<Botan::Decoding_Error>("parse_pem rejects only other objects", [&]() { T::parse_pem(other); });
   result.test_throws<Botan::Decoding_Error>("parse_pem rejects two objects", [&]() { T::parse_pem(pem + alternate); });
   result.test_throws<Botan::Decoding_Error>("parse_pem rejects empty input", [&]() { T::parse_pem(""); });

   const auto from_file = [](std::string_view contents,
                             Botan::Encoding_Format format = Botan::Encoding_Format::DerOrPem) {
      const std::string path = Test::temp_file_name("botan_parse_file");
      if(path.empty()) {
         throw Test_Error("Failed to create a temporary file");
      }
      std::ofstream(path, std::ios::binary).write(contents.data(), static_cast<std::streamsize>(contents.size()));
      try {
         auto parsed = T::parse_file(path, format);
         static_cast<void>(std::remove(path.c_str()));
         return parsed;
      } catch(...) {
         static_cast<void>(std::remove(path.c_str()));
         throw;
      }
   };

   result.test_bin_eq("parse_file reads DER", from_file(der_chars).BER_encode(), der);
   result.test_bin_eq("parse_file reads PEM", from_file(pem).BER_encode(), der);
   result.test_bin_eq("parse_file accepts alternate label", from_file(alternate).BER_encode(), der);
   result.test_throws<Botan::Decoding_Error>("parse_file rejects two objects", [&]() { from_file(pem + pem); });

   using Botan::Encoding_Format;
   result.test_bin_eq("parse_file Der reads DER", from_file(der_chars, Encoding_Format::Der).BER_encode(), der);
   result.test_bin_eq("parse_file Pem reads PEM", from_file(pem, Encoding_Format::Pem).BER_encode(), der);
   result.test_throws<Botan::Decoding_Error>("parse_file Der rejects PEM",
                                             [&]() { from_file(pem, Encoding_Format::Der); });
   result.test_throws<Botan::Decoding_Error>("parse_file Pem rejects DER",
                                             [&]() { from_file(der_chars, Encoding_Format::Pem); });

   // Text starting with '0' looks like a DER SEQUENCE
   const std::string zero_prefix = "0: a comment\n" + pem;
   result.test_throws<Botan::Decoding_Error>("parse_file DerOrPem reads text starting with 0 as DER",
                                             [&]() { from_file(zero_prefix, Encoding_Format::DerOrPem); });
   result.test_bin_eq(
      "parse_file Pem reads text starting with 0", from_file(zero_prefix, Encoding_Format::Pem).BER_encode(), der);
}

// Tests only deprecated constructors, so can be removed along with them
template <typename T>
void check_deprecated_buffer_constructor(Test::Result& result, const T& obj) {
   const auto der = obj.BER_encode();
   const auto pem = obj.PEM_encode();
   const std::vector<uint8_t> pem_bytes(pem.begin(), pem.end());

   result.test_bin_eq("deprecated constructor reads DER", T(der).BER_encode(), der);
   result.test_throws<Botan::Decoding_Error>("deprecated constructor rejects PEM",
                                             [&]() { static_cast<void>(T(pem_bytes)); });
}

Test::Result test_x509_parse_der_pem() {
   Test::Result result("X509 parse_der and parse_pem");

      #if defined(BOTAN_HAS_ED25519)
   auto rng = Test::new_rng(__func__);

   const auto key = make_a_private_key("Ed25519", *rng);
   const auto cert = Botan::X509::create_self_signed_cert(ca_opts(), *key, "SHA-512", *rng);
   const Botan::X509_CA ca(cert, *key, "SHA-512", *rng);
   const auto crl = ca.new_crl(*rng);
   const auto req = Botan::X509::create_cert_req(ca_opts(), *key, "SHA-512", *rng);

   check_parse_der_pem(result, cert, "X509 CERTIFICATE");
   check_parse_der_pem(result, crl, "CRL");
   check_parse_der_pem(result, req, "NEW CERTIFICATE REQUEST");

   check_deprecated_buffer_constructor(result, cert);
   check_deprecated_buffer_constructor(result, crl);
   check_deprecated_buffer_constructor(result, req);

   const auto der = cert.BER_encode();
   const auto pem = cert.PEM_encode();
   const std::vector<uint8_t> pem_bytes(pem.begin(), pem.end());
   result.test_bin_eq("deprecated pointer and length constructor reads DER",
                      Botan::X509_Certificate(der.data(), der.size()).BER_encode(),
                      der);
   result.test_throws<Botan::Decoding_Error>("deprecated pointer and length constructor rejects PEM",
                                             [&]() { Botan::X509_Certificate(pem_bytes.data(), pem_bytes.size()); });
      #endif

   return result;
}

Test::Result test_x509_parse_file() {
   Test::Result result("X509 and key parse_file");

      #if defined(BOTAN_HAS_ED25519)
   const std::string dir = "x509/misc/parse_file/";
   const auto file = [&](const std::string& name) { return Test::data_file(dir + name); };

   const auto der = Test::read_binary_data_file(dir + "cert.der");
   const auto pub = Test::read_binary_data_file(dir + "pub.der");

   for(const std::string name : {"cert.der",
                                 "cert.pem",
                                 "cert_text.pem",
                                 "cert_76.pem",
                                 "cert_x509_label.pem",
                                 "binary_prefix.pem",
                                 "key_and_cert.pem"}) {
      result.test_bin_eq("reads " + name, Botan::X509_Certificate::parse_file(file(name)).BER_encode(), der);
   }
   // The deprecated constructor; remove these along with it
   result.test_bin_eq("deprecated constructor", Botan::X509_Certificate(file("cert_text.pem")).BER_encode(), der);
   result.test_bin_eq("deprecated constructor reads the first of a chain",
                      Botan::X509_Certificate(file("chain.pem")).BER_encode(),
                      der);

   for(const std::string name : {"chain.pem", "pub.pem"}) {
      result.test_throws<Botan::Decoding_Error>("rejects " + name,
                                                [&]() { Botan::X509_Certificate::parse_file(file(name)); });
   }
   result.test_throws<Botan::Stream_IO_Error>("missing file",
                                              [&]() { Botan::X509_Certificate::parse_file(file("missing.pem")); });

   result.test_bin_eq("certificate key", Botan::X509_Certificate::parse_der(der).subject_public_key_info(), pub);
   for(const std::string name : {"pub.der", "pub.pem"}) {
      result.test_bin_eq(
         "Public_Key reads " + name, Botan::Public_Key::parse_file(file(name))->subject_public_key(), pub);
   }
   // The deprecated X509::load_key; remove this along with it
   result.test_bin_eq("X509::load_key", Botan::X509::load_key(file("pub.pem"))->subject_public_key(), pub);
   result.test_throws<Botan::Decoding_Error>("Public_Key rejects a certificate",
                                             [&]() { Botan::Public_Key::parse_file(file("cert.pem")); });

   using Botan::Encoding_Format;
   const auto read_as = [&](const std::string& name, Encoding_Format format) {
      return Botan::Public_Key::parse_file(file(name), format)->subject_public_key();
   };
   result.test_bin_eq("Der reads DER", read_as("pub.der", Encoding_Format::Der), pub);
   result.test_bin_eq("Pem reads PEM", read_as("pub.pem", Encoding_Format::Pem), pub);
   result.test_throws<Botan::Decoding_Error>("Der rejects PEM", [&]() { read_as("pub.pem", Encoding_Format::Der); });
   result.test_throws<Botan::Decoding_Error>("Pem rejects DER", [&]() { read_as("pub.der", Encoding_Format::Pem); });
   // Text starting with '0' looks like a DER SEQUENCE
   result.test_throws<Botan::Decoding_Error>("DerOrPem reads text starting with 0 as DER",
                                             [&]() { read_as("pub_zero_prefix.pem", Encoding_Format::DerOrPem); });
   result.test_bin_eq("Pem reads text starting with 0", read_as("pub_zero_prefix.pem", Encoding_Format::Pem), pub);

   // Variations seen in real inputs, which other libraries also accept
   const auto replace_all = [](std::string s, std::string_view from, std::string_view to) {
      for(size_t pos = s.find(from); pos != std::string::npos; pos = s.find(from, pos + to.size())) {
         s.replace(pos, from.size(), to);
      }
      return s;
   };

   const auto variants = [&](const std::string& pem) {
      return std::vector<std::pair<std::string, std::string>>{
         {"text before", "A comment\n" + pem},
         {"text like a boundary before", "-----BEGINNING OF REPORT-----\n" + pem},
         {"blank lines around", "\n" + pem + "\n\n"},
         {"text after", pem + "Some text\n"},
         {"CRLF", replace_all(pem, "\n", "\r\n")},
         {"trailing spaces", replace_all(pem, "\n", " \n")},
         {"indented", "  " + replace_all(pem, "\n", "\n  ")},
      };
   };

   const std::string pub_pem = Test::read_data_file(dir + "pub.pem");
   const std::string cert_pem = Test::read_data_file(dir + "cert.pem");

   for(const auto& [what, input] : variants(pub_pem)) {
      result.test_bin_eq(
         "Public_Key::parse_pem accepts " + what, Botan::Public_Key::parse_pem(input)->subject_public_key(), pub);
   }
   for(const auto& [what, input] : variants(cert_pem)) {
      result.test_bin_eq(
         "X509_Certificate::parse_pem accepts " + what, Botan::X509_Certificate::parse_pem(input).BER_encode(), der);
      const auto certs = Botan::X509_Certificate::parse_pem_bundle(input);
      if(result.test_sz_eq("parse_pem_bundle accepts " + what, certs.size(), 1)) {
         result.test_bin_eq("parse_pem_bundle certificate", certs[0].BER_encode(), der);
      }
   }

   result.test_bin_eq("Public_Key::parse_pem ignores other objects",
                      Botan::Public_Key::parse_pem(cert_pem + pub_pem + cert_pem)->subject_public_key(),
                      pub);
   result.test_throws<Botan::Decoding_Error>("Public_Key::parse_pem rejects two keys",
                                             [&]() { Botan::Public_Key::parse_pem(pub_pem + pub_pem); });
   result.test_throws<Botan::Decoding_Error>("Public_Key::parse_pem rejects a certificate",
                                             [&]() { Botan::Public_Key::parse_pem(cert_pem); });
      #endif

   return result;
}

Test::Result test_x509_decode_list() {
   Test::Result result("X509_Certificate list decode");

   const auto input = Test::read_binary_data_file("x509/misc/cert_seq.der");

   Botan::BER_Decoder dec(input);
   std::vector<Botan::X509_Certificate> certs;
   dec.decode_list(certs);

   result.test_sz_eq("Expected number of certs in list", certs.size(), 2);

   result.test_str_eq("Expected cert 1 CN", certs[0].subject_dn().get_first_attribute("CN"), "CA1-PP.01.02");
   result.test_str_eq("Expected cert 2 CN", certs[1].subject_dn().get_first_attribute("CN"), "User1-PP.01.02");

   return result;
}

Test::Result test_x509_serial_decoding() {
   Test::Result result("X509 certificate serial number decoding");

   const std::string base = "x509/serial_numbers/";

   const auto pos = Botan::X509_Certificate::parse_file(Test::data_file(base + "pos255.pem"));
   result.test_is_false("pos255 not negative", pos.serial().is_negative());
   result.test_is_true("pos255 conforms", pos.serial().conforms_to_rfc5280());
   result.test_str_eq("pos255 to_string", pos.serial().to_string(), "FF");
   result.test_bin_eq("pos255 magnitude matches legacy accessor", pos.serial_number(), pos.serial().magnitude());

   const auto neg = Botan::X509_Certificate::parse_file(Test::data_file(base + "neg255.pem"));
   result.test_is_true("neg255 negative", neg.serial().is_negative());
   result.test_is_true("neg255 value", neg.serial().to_bigint() == -Botan::BigInt::from_u64(255));
   result.test_bin_eq("neg255 DER contents", neg.serial().der_contents(), "FF01");
   result.test_bin_eq("neg255 magnitude collides with pos255", neg.serial_number(), pos.serial_number());
   result.test_is_true("neg255 and pos255 serials differ", neg.serial() != pos.serial());
   result.test_str_eq("neg255 to_string", neg.serial().to_string(), "-FF");
   result.test_is_false("neg255 does not conform", neg.serial().conforms_to_rfc5280());

   const auto zero = Botan::X509_Certificate::parse_file(Test::data_file(base + "zero.pem"));
   result.test_is_true("zero serial is zero", zero.serial().is_zero());
   result.test_is_true("zero legacy accessor is empty", zero.serial_number().empty());
   result.test_is_false("zero does not conform", zero.serial().conforms_to_rfc5280());

   const auto twenty = Botan::X509_Certificate::parse_file(Test::data_file(base + "twenty_octets.pem"));
   result.test_sz_eq("twenty octet serial length", twenty.serial().octet_length(), 20);
   result.test_is_true("twenty octet serial conforms", twenty.serial().conforms_to_rfc5280());

   const auto twentyone = Botan::X509_Certificate::parse_file(Test::data_file(base + "twentyone_octets.pem"));
   result.test_sz_eq("twentyone octet serial length", twentyone.serial().octet_length(), 21);
   result.test_is_false("twentyone octet serial does not conform", twentyone.serial().conforms_to_rfc5280());

   return result;
}

      #if defined(BOTAN_HAS_ECDSA) && defined(BOTAN_HAS_SHA2_32)
Test::Result test_x509_serial_revocation_matching() {
   Test::Result result("X509 CRL serial matching respects sign");

   auto rng = Test::new_rng(__func__);
   const std::string base = "x509/serial_numbers/";

   const auto ca_cert = Botan::X509_Certificate::parse_file(Test::data_file(base + "ca.pem"));
   Botan::DataSource_Stream key_in(Test::data_file(base + "ca_key.pem"));
   const auto ca_key = Botan::PKCS8::load_key(key_in);

   const auto pos = Botan::X509_Certificate::parse_file(Test::data_file(base + "pos255.pem"));
   const auto neg = Botan::X509_Certificate::parse_file(Test::data_file(base + "neg255.pem"));

   const Botan::X509_CA ca(ca_cert, *ca_key, "SHA-256", "", *rng);

   // Revoke the +255 cert: the -255 cert shares its magnitude but must not match
   const auto crl_pos = ca.update_crl(ca.new_crl(*rng), {Botan::CRL_Entry(pos, Botan::CRL_Code::KeyCompromise)}, *rng);
   result.test_is_true("pos255 is revoked", crl_pos.is_revoked(pos));
   result.test_is_false("neg255 with the same magnitude is not revoked", crl_pos.is_revoked(neg));

   // Revoke the -255 cert: the entry's sign survives encoding of the CRL
   const auto crl_neg = ca.update_crl(ca.new_crl(*rng), {Botan::CRL_Entry(neg, Botan::CRL_Code::KeyCompromise)}, *rng);
   const auto crl_neg_rt = Botan::X509_CRL::parse_der(crl_neg.BER_encode());
   result.test_sz_eq("one revoked entry", crl_neg_rt.get_revoked().size(), 1);
   result.test_is_true("entry serial still negative after round trip",
                       crl_neg_rt.get_revoked().at(0).serial().is_negative());
   result.test_is_true("neg255 is revoked", crl_neg_rt.is_revoked(neg));
   result.test_is_false("pos255 with the same magnitude is not revoked", crl_neg_rt.is_revoked(pos));

   return result;
}

Test::Result test_x509_crl_unexpected_tag() {
   Test::Result result("X509 CRL with unexpected tag");

   const std::string base = "x509/crl_unexpected_tag/";

   // All of these CRLs have a valid signature and list user.pem as revoked

   const Botan::X509_Certificate ca_cert(Test::data_file(base + "ca.pem"));
   const Botan::X509_Certificate user_cert(Test::data_file(base + "user.pem"));
   const std::vector<std::optional<Botan::X509_CRL>> crls = {Botan::X509_CRL(Test::data_file(base + "crl_valid.pem"))};
   const auto validation_time = Botan::calendar_point(2027, 1, 1, 0, 0, 0).to_std_timepoint();

   const auto status = Botan::PKIX::check_crl({user_cert, ca_cert}, crls, validation_time);
   result.test_is_true("CRL with expected tags revokes the certificate",
                       !status.empty() && status[0].contains(Botan::Certificate_Status_Code::CERT_IS_REVOKED));

   // revokedCertificates is a SET, and is the last field since crlExtensions is omitted
   result.test_throws<Botan::Decoding_Error>(
      "revokedCertificates encoded as a SET is rejected",
      "X509 CRL decoding failed with BER: Unknown tag in X.509 CRL: 49",
      [&]() { const Botan::X509_CRL crl(Test::data_file(base + "crl_revoked_certs_as_set.pem")); });

   // crlExtensions is tagged as [1] instead of [0]
   result.test_throws<Botan::Decoding_Error>(
      "crlExtensions with the wrong tag is rejected",
      "X509 CRL decoding failed with BER: Unknown tag in X.509 CRL: 161",
      [&]() { const Botan::X509_CRL crl(Test::data_file(base + "crl_extensions_wrong_tag.pem")); });

   // A NULL follows an otherwise valid crlExtensions
   result.test_throws<Botan::Decoding_Error>(
      "Trailing data after crlExtensions is rejected",
      "X509 CRL decoding failed with Unknown tag following extensions in CRL",
      [&]() { const Botan::X509_CRL crl(Test::data_file(base + "crl_trailing_null.pem")); });

   return result;
}
      #endif

Test::Result test_x509_utf8() {
   Test::Result result("X509 with UTF-8 encoded fields");

   try {
      const auto utf8_cert = Botan::X509_Certificate::parse_file(Test::data_file("x509/misc/contains_utf8string.pem"));

      // UTF-8 encoded fields of test certificate (contains cyrillic letters)
      const std::string organization =
         "\xD0\x9C\xD0\xBE\xD1\x8F\x20\xD0\xBA\xD0\xBE\xD0"
         "\xBC\xD0\xBF\xD0\xB0\xD0\xBD\xD0\xB8\xD1\x8F";
      const std::string organization_unit =
         "\xD0\x9C\xD0\xBE\xD1\x91\x20\xD0\xBF\xD0\xBE\xD0\xB4\xD1\x80\xD0\xB0"
         "\xD0\xB7\xD0\xB4\xD0\xB5\xD0\xBB\xD0\xB5\xD0\xBD\xD0\xB8\xD0\xB5";
      const std::string common_name =
         "\xD0\x9E\xD0\xBF\xD0\xB8\xD1\x81\xD0\xB0\xD0\xBD\xD0\xB8"
         "\xD0\xB5\x20\xD1\x81\xD0\xB0\xD0\xB9\xD1\x82\xD0\xB0";
      const std::string location = "\xD0\x9C\xD0\xBE\xD1\x81\xD0\xBA\xD0\xB2\xD0\xB0";

      const Botan::X509_DN& issuer_dn = utf8_cert.issuer_dn();

      result.test_str_eq("O", issuer_dn.get_first_attribute("O"), organization);
      result.test_str_eq("OU", issuer_dn.get_first_attribute("OU"), organization_unit);
      result.test_str_eq("CN", issuer_dn.get_first_attribute("CN"), common_name);
      result.test_str_eq("L", issuer_dn.get_first_attribute("L"), location);
   } catch(const Botan::Decoding_Error& ex) {
      result.test_failure(ex.what());
   }

   return result;
}

Test::Result test_x509_subject_key_id_derivation() {
   Test::Result result("X509 subject key id derivation");

   /*
   * Externally generated certificates whose subject key identifier was
   * derived using RFC 5280 4.2.1.2 method (1), covering RSA and ECDSA keys
   */
   for(const auto* file : {"name_constraints/root.pem", "misc/aruba.pem", "misc/contains_any_extended_key_usage.pem"}) {
      const auto cert = Botan::X509_Certificate::parse_file(Test::data_file(std::string("x509/") + file));
      const Botan::Cert_Extension::Subject_Key_ID skid(*cert.subject_public_key());
      result.test_bin_eq(std::string(file) + " subject key id", skid.get_key_id(), cert.subject_key_id());
   }

   return result;
}

Test::Result test_x509_any_key_extended_usage() {
   using Botan::Key_Constraints;
   using Botan::Usage_Type;

   Test::Result result("X509 with X509v3.AnyExtendedKeyUsage");
   try {
      const auto any_eku_cert =
         Botan::X509_Certificate::parse_file(Test::data_file("x509/misc/contains_any_extended_key_usage.pem"));

      result.test_is_true("is CA cert", any_eku_cert.is_CA_cert());
      result.test_is_true("DigitalSignature is allowed", any_eku_cert.allowed_usage(Key_Constraints::DigitalSignature));
      result.test_is_true("CrlSign is allowed", any_eku_cert.allowed_usage(Key_Constraints::CrlSign));
      result.test_is_false("OCSP responder is not allowed", any_eku_cert.allowed_usage(Usage_Type::OCSP_RESPONDER));
   } catch(const Botan::Decoding_Error& ex) {
      result.test_failure(ex.what());
   }
   return result;
}

Test::Result test_x509_bmpstring() {
   Test::Result result("X509 with UCS-2 (BMPString) encoded fields");

   try {
      const auto ucs2_cert = Botan::X509_Certificate::parse_file(Test::data_file("x509/misc/contains_bmpstring.pem"));

      // UTF-8 encoded fields of test certificate (contains cyrillic and greek letters)
      const std::string organization = "\x6E\x65\xCF\x87\xCF\xB5\x6E\x69\xCF\x89";
      const std::string common_name =
         "\xC3\xA8\x6E\xC7\x9D\xD0\xAF\x20\xD0\x9C\xC7\x9D\xD0\xB9\xD0\xB7\xD1\x8D\xD0\xBB";

      // UTF-8 encoded fields of test certificate (contains only ASCII characters)
      const std::string location = "Berlin";

      const Botan::X509_DN& issuer_dn = ucs2_cert.issuer_dn();

      result.test_str_eq("O", issuer_dn.get_first_attribute("O"), organization);
      result.test_str_eq("CN", issuer_dn.get_first_attribute("CN"), common_name);
      result.test_str_eq("L", issuer_dn.get_first_attribute("L"), location);
   } catch(const Botan::Decoding_Error& ex) {
      result.test_failure(ex.what());
   }

   return result;
}

Test::Result test_x509_teletex() {
   Test::Result result("X509 with TeletexString encoded fields");

   try {
      const auto teletex_cert = Botan::X509_Certificate::parse_file(Test::data_file("x509/misc/teletex_dn.der"));

      const Botan::X509_DN& issuer_dn = teletex_cert.issuer_dn();

      const std::string common_name = "neam Gesellschaft f\xc3\xbcr Kommunikationsl\xc3\xb6sungen mbH";

      result.test_str_eq("O", issuer_dn.get_first_attribute("O"), "neam CA");
      result.test_str_eq("CN", issuer_dn.get_first_attribute("CN"), common_name);
   } catch(const Botan::Decoding_Error& ex) {
      result.test_failure(ex.what());
   }

   return result;
}

Test::Result test_x509_authority_info_access_extension() {
   Test::Result result("X509 with PKIX.AuthorityInformationAccess extension");

   // contains no AIA extension
   const auto no_aia_cert = Botan::X509_Certificate::parse_file(Test::data_file("x509/misc/contains_utf8string.pem"));

   result.test_sz_eq("number of ca_issuers URLs", no_aia_cert.ca_issuer_uris().size(), 0);
   result.test_is_true("no OCSP responder", no_aia_cert.ocsp_responder_uris().empty());

   // contains AIA extension with 1 CA issuer URL and 1 OCSP responder
   const auto aia_cert =
      Botan::X509_Certificate::parse_file(Test::data_file("x509/misc/contains_authority_info_access.pem"));

   const auto& ca_issuers = aia_cert.ca_issuer_uris();

   result.test_sz_eq("number of ca_issuers URLs", ca_issuers.size(), 1);
   if(result.tests_failed() > 0) {
      return result;
   }

   result.test_str_eq("CA issuer URL matches", ca_issuers[0].original_input(), "http://gp.symcb.com/gp.crt");
   result.test_sz_eq("one OCSP responder URI", aia_cert.ocsp_responder_uris().size(), 1);
   result.test_str_eq(
      "OCSP responder URL matches", aia_cert.ocsp_responder_uris().at(0).original_input(), "http://gp.symcd.com");

   // contains AIA extension with 2 CA issuer URL and 1 OCSP responder
   const auto aia_cert_2ca = Botan::X509_Certificate::parse_file(
      Test::data_file("x509/misc/contains_authority_info_access_with_two_ca_issuers.pem"));

   const auto& ca_issuers2 = aia_cert_2ca.ca_issuer_uris();

   result.test_sz_eq("number of ca_issuers URLs", ca_issuers2.size(), 2);
   if(result.tests_failed() > 0) {
      return result;
   }

   result.test_str_eq("CA issuer URL matches",
                      ca_issuers2[0].original_input(),
                      "http://www.d-trust.net/cgi-bin/Bdrive_Test_CA_1-2_2017.crt");
   result.test_str_eq(
      "CA issuer URL matches",
      ca_issuers2[1].original_input(),
      "ldap://directory.d-trust.net/CN=Bdrive%20Test%20CA%201-2%202017,O=Bundesdruckerei%20GmbH,C=DE?cACertificate?base?");
   result.test_sz_eq("one OCSP responder URI", aia_cert_2ca.ocsp_responder_uris().size(), 1);
   result.test_str_eq("OCSP responder URL matches",
                      aia_cert_2ca.ocsp_responder_uris().at(0).original_input(),
                      "http://staging.ocsp.d-trust.net");

   // contains AIA extension with multiple OCSP responders
   const auto aia_cert_multi_ocsp =
      Botan::X509_Certificate::parse_file(Test::data_file("x509/misc/contains_multiple_ocsp_responders.pem"));

   const auto& ocsp_responders_multi = aia_cert_multi_ocsp.ocsp_responder_uris();
   result.test_sz_eq("number of OCSP responders", ocsp_responders_multi.size(), 3);
   result.test_str_eq(
      "First OCSP responder URL matches", ocsp_responders_multi[0].original_input(), "http://ocsp1.example.com");
   result.test_str_eq(
      "Second OCSP responder URL matches", ocsp_responders_multi[1].original_input(), "http://ocsp2.example.com");
   result.test_str_eq(
      "Third OCSP responder URL matches", ocsp_responders_multi[2].original_input(), "http://ocsp3.example.com");
   result.test_is_true("no CA Issuer URI available", aia_cert_multi_ocsp.ca_issuer_uris().empty());

   return result;
}

Test::Result test_x509_ldap_empty_authority_uris() {
   Test::Result result("X509 LDAP URIs with empty authority");

   const auto check_uri = [&](std::string_view label, const Botan::URI& uri, std::string_view expected) {
      result.test_str_eq(std::string(label) + " original URI", uri.original_input(), expected);
      result.test_str_eq(std::string(label) + " scheme", uri.scheme(), "ldap");
      const auto raw_authority = uri.raw_authority();
      result.test_is_true(std::string(label) + " raw authority present", raw_authority.has_value());
      if(raw_authority.has_value()) {
         result.test_str_eq(std::string(label) + " raw authority is empty", *raw_authority, "");
      }
      result.test_is_false(std::string(label) + " has no parsed authority", uri.authority().has_value());
      result.test_is_false(std::string(label) + " has no host", uri.host().has_value());
   };

   const auto check_contains_uri =
      [&](std::string_view label, const std::vector<Botan::URI>& uris, std::string_view expected) {
         for(const auto& uri : uris) {
            if(uri.original_input() == expected) {
               check_uri(label, uri, expected);
               return;
            }
         }
         result.test_failure(std::string(label) + " URI not found");
      };

   const auto aruba_cert = Botan::X509_Certificate::parse_file(Test::data_file("x509/misc/aruba.pem"));
   const std::string aruba_aia =
      "ldap:///CN=Security1-WIN-05PRGNGEKAO-CA,CN=AIA,CN=Public%20Key%20Services,CN=Services,CN=Configuration,"
      "DC=Security1,DC=aruba,DC=com?cACertificate?base?objectClass=certificationAuthority";
   const std::string aruba_cdp =
      "ldap:///CN=Security1-WIN-05PRGNGEKAO-CA,CN=WIN-05PRGNGEKAO,CN=CDP,CN=Public%20Key%20Services,CN=Services,"
      "CN=Configuration,DC=Security1,DC=aruba,DC=com?certificateRevocationList?base?objectClass=cRLDistributionPoint";

   check_contains_uri("Aruba AIA", aruba_cert.ca_issuer_uris(), aruba_aia);
   check_contains_uri("Aruba CDP", aruba_cert.crl_distribution_point_uris(), aruba_cdp);

   const auto bde_cert = Botan::X509_Certificate::parse_file(Test::data_file("x509/misc/bde_v2.pem"));
   const std::string bde_cdp =
      "ldap:///CN=BANCO%20DE%20ESPA%D1A-AC%20RAIZ%20V2,CN=PKIBDE,CN=CDP,CN=Public%20Key%20Services,CN=Services,"
      "CN=Configuration,DC=BDE,DC=ES?authorityRevocationList?base?objectclass=cRLDistributionPoint";

   check_contains_uri("BDE CDP", bde_cert.crl_distribution_point_uris(), bde_cdp);

   return result;
}

Test::Result test_crl_issuing_distribution_point_extension() {
   Test::Result result("X509 CRL IssuingDistributionPoint extension");

   // BSI CRL_12 has an IDP with a URI general name
   const auto crl = Botan::X509_CRL::parse_file(Test::data_file("x509/bsi/CRL_12/crls/CRL_12_crl.pem.crl"));

   result.test_str_eq(
      "CRL IDP URI decoded correctly", crl.crl_issuing_distribution_point(), "http://localhost/subca/crldp/crl.crl");

   return result;
}

Test::Result test_parse_rsa_pss_cert() {
   Test::Result result("X509 RSA-PSS certificate");

   // See https://github.com/randombit/botan/issues/3019 for background

   try {
      const auto rsa_pss = Botan::X509_Certificate::parse_file(Test::data_file("x509/misc/rsa_pss.pem"));
      result.test_success("Was able to parse RSA-PSS certificate signed with ECDSA");
   } catch(Botan::Exception& e) {
      result.test_failure("Parsing failed", e.what());
   }

   return result;
}

Test::Result test_verify_gost2012_cert() {
   Test::Result result("X509 GOST-2012 certificates");

      #if defined(BOTAN_HAS_GOST_34_10_2012) && defined(BOTAN_HAS_STREEBOG)
   try {
      if(Botan::EC_Group::supports_named_group("gost_256A")) {
         const auto root_cert = Botan::X509_Certificate::parse_file(Test::data_file("x509/gost/gost_root.pem"));
         const auto root_int = Botan::X509_Certificate::parse_file(Test::data_file("x509/gost/gost_int.pem"));

         Botan::Certificate_Store_In_Memory trusted;
         trusted.add_certificate(root_cert);

         const auto restrictions = Botan::Path_Validation_Options()
                                      .with_trusted_hash("Streebog-256")
                                      .with_accepted_key_algorithm("GOST-34.10-2012-256", 256);
         const auto validation_time = Botan::calendar_point(2024, 1, 1, 0, 0, 0).to_std_timepoint();
         const Botan::Path_Validation_Result validation_result = Botan::x509_path_validate(
            root_int, restrictions, trusted, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

         result.test_is_true("GOST certificate validates", validation_result.successful_validation());
      }
   } catch(const Botan::Decoding_Error& e) {
      result.test_failure(e.what());
   }
      #endif

   return result;
}

   /*
 * @brief checks the configurability of the RSA-PSS signature scheme
 *
 * For the other algorithms than RSA, only one padding is supported right now.
 */
      #if defined(BOTAN_HAS_EMSA_PKCS1) && defined(BOTAN_HAS_EMSA_PSSR) && defined(BOTAN_HAS_RSA)
Test::Result test_padding_config() {
   Test::Result test_result("X509 Padding Config");

   auto rng = Test::new_rng(__func__);

   Botan::DataSource_Stream key_stream(Test::data_file("x509/misc/rsa_key.pem"));
   auto sk = Botan::PKCS8::load_key(key_stream);

   // Create X509 CA certificate; PKCS1v15 is used for signing by default
   Botan::X509_Cert_Options opt("TEST CA");
   opt.CA_key();

   const Botan::X509_Certificate ca_cert_def = Botan::X509::create_self_signed_cert(opt, (*sk), "SHA-512", *rng);
   test_result.test_opt_str_eq("CA certificate signature algorithm (default)",
                               ca_cert_def.signature_algorithm().oid().registered_name(),
                               "RSA/PKCS1v15(SHA-512)");

   // Create X509 CA certificate; RSA-PSS is explicitly set
   opt.set_padding_scheme("PSSR");
   const Botan::X509_Certificate ca_cert_exp = Botan::X509::create_self_signed_cert(opt, (*sk), "SHA-512", *rng);
   test_result.test_opt_str_eq("CA certificate signature algorithm (explicit)",
                               ca_cert_exp.signature_algorithm().oid().registered_name(),
                               "RSA/PSS");

         #if defined(BOTAN_HAS_EMSA_X931)
   // Try to set a padding scheme that is not supported for signing with the given key type
   opt.set_padding_scheme("X9.31");
   try {
      const Botan::X509_Certificate ca_cert_wrong = Botan::X509::create_self_signed_cert(opt, (*sk), "SHA-512", *rng);
      test_result.test_failure("Could build CA cert with invalid encoding scheme X9.31 for key type " +
                               sk->algo_name());
   } catch(const Botan::Invalid_Argument& e) {
      test_result.test_str_eq("Build CA certificate with invalid encoding scheme X9.31 for key type " + sk->algo_name(),
                              e.what(),
                              "Signatures using RSA/X9.31(SHA-512) are not supported");
   }
         #endif

   test_result.test_opt_str_eq("CA certificate signature algorithm (explicit)",
                               ca_cert_exp.signature_algorithm().oid().registered_name(),
                               "RSA/PSS");

   const Botan::X509_Time not_before = from_date(-1, 1, 1);
   const Botan::X509_Time not_after = from_date(2, 1, 2);

   // Prepare a signing request for the end certificate
   Botan::X509_Cert_Options req_opt("endpoint");
   req_opt.set_padding_scheme("PSS(SHA-512,MGF1,64)");
   const Botan::PKCS10_Request end_req = Botan::X509::create_cert_req(req_opt, (*sk), "SHA-512", *rng);
   test_result.test_opt_str_eq(
      "Certificate request signature algorithm", end_req.signature_algorithm().oid().registered_name(), "RSA/PSS");

   // Create X509 CA object: will fail as the chosen hash functions differ
   try {
      const Botan::X509_CA ca_fail(ca_cert_exp, (*sk), "SHA-512", "PSS(SHA-256)", *rng);
      test_result.test_failure("Configured conflicting hash functions for CA");
   } catch(const Botan::Invalid_Argument& e) {
      test_result.test_str_eq(
         "Configured conflicting hash functions for CA",
         e.what(),
         "Specified hash function SHA-512 is incompatible with RSA chose hash function SHA-256 with user specified padding PSS(SHA-256)");
   }

   // Create X509 CA object: its signer will use the padding scheme from the CA certificate, i.e. PKCS1v15
   const Botan::X509_CA ca_def(ca_cert_def, (*sk), "SHA-512", *rng);
   const Botan::X509_Certificate end_cert_pkcs1 = ca_def.sign_request(end_req, *rng, not_before, not_after);
   test_result.test_opt_str_eq("End certificate signature algorithm",
                               end_cert_pkcs1.signature_algorithm().oid().registered_name(),
                               "RSA/PKCS1v15(SHA-512)");

   // Create X509 CA object: its signer will use the explicitly configured padding scheme, which is different from the CA certificate's scheme
   const Botan::X509_CA ca_diff(ca_cert_def, (*sk), "SHA-512", "PSS", *rng);
   const Botan::X509_Certificate end_cert_diff_pss = ca_diff.sign_request(end_req, *rng, not_before, not_after);
   test_result.test_opt_str_eq("End certificate signature algorithm",
                               end_cert_diff_pss.signature_algorithm().oid().registered_name(),
                               "RSA/PSS");

   // Create X509 CA object: its signer will use the explicitly configured padding scheme, which is identical to the CA certificate's scheme
   const Botan::X509_CA ca_exp(ca_cert_exp, (*sk), "SHA-512", "PSS(SHA-512,MGF1,64)", *rng);
   const Botan::X509_Certificate end_cert_pss = ca_exp.sign_request(end_req, *rng, not_before, not_after);
   test_result.test_opt_str_eq(
      "End certificate signature algorithm", end_cert_pss.signature_algorithm().oid().registered_name(), "RSA/PSS");

   // Check CRL signature algorithm
   const Botan::X509_CRL crl = ca_exp.new_crl(*rng);
   test_result.test_opt_str_eq("CRL signature algorithm", crl.signature_algorithm().oid().registered_name(), "RSA/PSS");

   // sanity check for verification, the heavy lifting is done in the other unit tests
   const Botan::Certificate_Store_In_Memory trusted(ca_exp.ca_certificate());
   const Botan::Path_Validation_Options restrictions;
   const Botan::Path_Validation_Result validation_result =
      Botan::x509_path_validate(end_cert_pss, restrictions, trusted);
   test_result.test_is_true("PSS signed certificate validates", validation_result.successful_validation());

   return test_result;
}
      #endif

   #endif

Test::Result test_pkcs10_ext(const Botan::Private_Key& key,
                             const std::string& sig_padding,
                             const std::string& hash_fn,
                             Botan::RandomNumberGenerator& rng) {
   Test::Result result("PKCS10 extensions");

   Botan::X509_Cert_Options opts;

   opts.dns = "main.example.org";
   opts.more_dns.push_back("more1.example.org");
   opts.more_dns.push_back("more2.example.org");

   opts.padding_scheme = sig_padding;

   Botan::AlternativeName alt_name;
   alt_name.add_attribute("DNS", "bonus.example.org");

   Botan::X509_DN alt_dn;
   alt_dn.add_attribute("X520.CommonName", "alt_cn");
   alt_dn.add_attribute("X520.Organization", "testing");
   alt_name.add_dn(alt_dn);

   opts.extensions.add(std::make_unique<Botan::Cert_Extension::Subject_Alternative_Name>(alt_name));

   const auto req = Botan::X509::create_cert_req(opts, key, hash_fn, rng);

   const auto alt_dns_names = req.subject_alt_name().get_attribute("DNS");

   result.test_sz_eq("Expected number of DNS names", alt_dns_names.size(), 4);

   if(alt_dns_names.size() == 4) {
      result.test_str_eq("Expected DNS name 1", alt_dns_names.at(0), "bonus.example.org");
      result.test_str_eq("Expected DNS name 2", alt_dns_names.at(1), "main.example.org");
      result.test_str_eq("Expected DNS name 3", alt_dns_names.at(2), "more1.example.org");
      result.test_str_eq("Expected DNS name 3", alt_dns_names.at(3), "more2.example.org");
   }

   result.test_sz_eq("Expected number of alt DNs", req.subject_alt_name().directory_names().size(), 1);
   result.test_is_true("Alt DN is correct", *req.subject_alt_name().directory_names().begin() == alt_dn);

   return result;
}

Test::Result test_x509_cert(const Botan::Private_Key& ca_key,
                            const std::string& sig_algo,
                            const std::string& sig_padding,
                            const std::string& hash_fn,
                            Botan::RandomNumberGenerator& rng) {
   Test::Result result("X509 Unit");

   /* Create the self-signed cert */
   const auto ca_cert = Botan::X509::create_self_signed_cert(ca_opts(sig_padding), ca_key, hash_fn, rng);

   {
      result.test_is_true("ca key usage cert", ca_cert.constraints().includes(Botan::Key_Constraints::KeyCertSign));
      result.test_is_true("ca key usage crl", ca_cert.constraints().includes(Botan::Key_Constraints::CrlSign));

      // The subject key id is derived using SHA-1 regardless of the signature hash
      result.test_bin_eq("ca cert subject key id is SHA-1 of subjectPublicKey",
                         ca_cert.subject_key_id(),
                         ca_cert.subject_public_key_bitstring_sha1());
   }

   /* Create user #1's key and cert request */
   const auto user1_key = make_a_private_key(sig_algo, rng);

   const Botan::PKCS10_Request user1_req =
      Botan::X509::create_cert_req(req_opts1(sig_algo, sig_padding), *user1_key, hash_fn, rng);

   result.test_str_eq("PKCS10 challenge password parsed", user1_req.challenge_password(), "zoom");

   /* Create user #2's key and cert request */
   const auto user2_key = make_a_private_key(sig_algo, rng);

   const Botan::PKCS10_Request user2_req =
      Botan::X509::create_cert_req(req_opts2(sig_padding), *user2_key, hash_fn, rng);

   // /* Create user #3's key and cert request */
   const auto user3_key = make_a_private_key(sig_algo, rng);

   const Botan::PKCS10_Request user3_req =
      Botan::X509::create_cert_req(req_opts3(sig_padding), *user3_key, hash_fn, rng);

   /* Create the CA object */
   const Botan::X509_CA ca(ca_cert, ca_key, hash_fn, sig_padding, rng);

   const BigInt user1_serial(99);

   /* Sign the requests to create the certs */
   const Botan::X509_Certificate user1_cert =
      ca.sign_request(user1_req, rng, user1_serial, from_date(-1, 01, 01), from_date(2, 01, 01));

   result.test_sz_eq("User1 serial size matches expected", user1_cert.serial_number().size(), 1);
   result.test_sz_eq("User1 serial matches expected", user1_cert.serial_number().at(0), size_t(99));

   result.test_bin_eq("user1 subject key id is SHA-1 of subjectPublicKey",
                      user1_cert.subject_key_id(),
                      user1_cert.subject_public_key_bitstring_sha1());

   const Botan::X509_Certificate user2_cert =
      ca.sign_request(user2_req, rng, from_date(-1, 01, 01), from_date(2, 01, 01));
   result.test_is_true("extended key usage is set", user2_cert.has_ex_constraint("PKIX.EmailProtection"));

   const Botan::X509_Certificate user3_cert =
      ca.sign_request(user3_req, rng, from_date(-1, 01, 01), from_date(2, 01, 01));

   // user#1 creates a self-signed cert on the side
   const auto user1_ss_cert =
      Botan::X509::create_self_signed_cert(req_opts1(sig_algo, sig_padding), *user1_key, hash_fn, rng);

   {
      const auto constraints = req_opts1(sig_algo).constraints;
      result.test_is_true("user1 key usage", user1_cert.constraints().includes(constraints));
   }

   /* Copy, assign and compare */
   Botan::X509_Certificate user1_cert_copy(user1_cert);
   result.test_is_true("certificate copy", user1_cert == user1_cert_copy);

   user1_cert_copy = user2_cert;
   result.test_is_true("certificate assignment", user2_cert == user1_cert_copy);

   const Botan::X509_Certificate user1_cert_differ =
      ca.sign_request(user1_req, rng, from_date(-1, 01, 01), from_date(2, 01, 01));

   result.test_is_false("certificate differs", user1_cert == user1_cert_differ);

   /* Get cert data */
   result.test_sz_eq("x509 version", user1_cert.x509_version(), size_t(3));

   const Botan::X509_DN& user1_issuer_dn = user1_cert.issuer_dn();
   result.test_str_eq("issuer info CN", user1_issuer_dn.get_first_attribute("CN"), ca_opts().common_name);
   result.test_str_eq("issuer info Country", user1_issuer_dn.get_first_attribute("C"), ca_opts().country);
   result.test_str_eq("issuer info Orga", user1_issuer_dn.get_first_attribute("O"), ca_opts().organization);
   result.test_str_eq("issuer info OrgaUnit", user1_issuer_dn.get_first_attribute("OU"), ca_opts().org_unit);

   const Botan::X509_DN& user3_subject_dn = user3_cert.subject_dn();
   result.test_sz_eq("subject OrgaUnit count",
                     user3_subject_dn.get_attribute("OU").size(),
                     req_opts3(sig_algo).more_org_units.size() + 1);
   result.test_str_eq(
      "subject OrgaUnit #2", user3_subject_dn.get_attribute("OU").at(1), req_opts3(sig_algo).more_org_units.at(0));

   const Botan::AlternativeName& user1_altname = user1_cert.subject_alt_name();
   result.test_str_eq("subject alt email", user1_altname.get_first_attribute("RFC822"), "testing@randombit.net");
   result.test_str_eq("subject alt dns", user1_altname.get_first_attribute("DNS"), "botan.randombit.net");
   result.test_str_eq("subject alt uri", user1_altname.get_first_attribute("URI"), "https://botan.randombit.net");

   const Botan::AlternativeName& user3_altname = user3_cert.subject_alt_name();
   result.test_sz_eq(
      "subject alt dns count", user3_altname.get_attribute("DNS").size(), req_opts3(sig_algo).more_dns.size() + 1);
   result.test_str_eq(
      "subject alt dns #2", user3_altname.get_attribute("DNS").at(1), req_opts3(sig_algo).more_dns.at(0));

   const Botan::X509_CRL crl1 = ca.new_crl(rng);

   /* Verify the certs */
   const auto restrictions = options_accepting_ca_key(ca_key);
   Botan::Certificate_Store_In_Memory store;

   // First try with an empty store
   const Botan::Path_Validation_Result result_no_issuer = Botan::x509_path_validate(user1_cert, restrictions, store);
   result.test_str_eq(
      "user 1 issuer not found",
      result_no_issuer.result_string(),
      Botan::Path_Validation_Result::status_string(Botan::Certificate_Status_Code::CERT_ISSUER_NOT_FOUND));

   store.add_certificate(ca.ca_certificate());

   Botan::Path_Validation_Result result_u1 = Botan::x509_path_validate(user1_cert, restrictions, store);
   if(!result.test_is_true("user 1 validates", result_u1.successful_validation())) {
      result.test_note("user 1 validation result", result_u1.result_string());
   }

   Botan::Path_Validation_Result result_u2 = Botan::x509_path_validate(user2_cert, restrictions, store);
   if(!result.test_is_true("user 2 validates", result_u2.successful_validation())) {
      result.test_note("user 2 validation result", result_u2.result_string());
   }

   const Botan::Path_Validation_Result result_self_signed =
      Botan::x509_path_validate(user1_ss_cert, restrictions, store);
   result.test_str_eq(
      "user 1 issuer not found",
      result_no_issuer.result_string(),
      Botan::Path_Validation_Result::status_string(Botan::Certificate_Status_Code::CERT_ISSUER_NOT_FOUND));
   store.add_crl(crl1);

   std::vector<Botan::CRL_Entry> revoked;
   revoked.push_back(Botan::CRL_Entry(user1_cert, Botan::CRL_Code::CessationOfOperation));
   revoked.push_back(Botan::CRL_Entry(user2_cert));

   const Botan::X509_CRL crl2 = ca.update_crl(crl1, revoked, rng);

   store.add_crl(crl2);

   const std::string revoked_str =
      Botan::Path_Validation_Result::status_string(Botan::Certificate_Status_Code::CERT_IS_REVOKED);

   result_u1 = Botan::x509_path_validate(user1_cert, restrictions, store);
   result.test_str_eq("user 1 revoked", result_u1.result_string(), revoked_str);

   result_u2 = Botan::x509_path_validate(user2_cert, restrictions, store);
   result.test_str_eq("user 1 revoked", result_u2.result_string(), revoked_str);

   return result;
}

Test::Result test_crl_entry_negative_serial() {
   Test::Result result("CRL entry serial number preserves sign");

   const auto build_crl_entry = [](const std::vector<uint8_t>& serial_bytes) {
      std::vector<uint8_t> der;
      Botan::DER_Encoder enc(der);
      enc.start_sequence()
         .add_object(Botan::ASN1_Type::Integer, Botan::ASN1_Class::Universal, serial_bytes.data(), serial_bytes.size())
         .encode(Botan::X509_Time(std::chrono::system_clock::now()))
         .end_cons();

      Botan::CRL_Entry entry;
      Botan::BER_Decoder dec(der);
      entry.decode_from(dec);
      return entry;
   };

   // -129 in two's complement
   auto entry = build_crl_entry({0xFF, 0x7F});
   result.test_bin_eq("negative serial -129 magnitude", entry.serial_number(), Botan::BigInt(129).serialize());
   result.test_is_true("negative serial detected", entry.serial().is_negative());
   result.test_is_true("negative serial value", entry.serial().to_bigint() == -Botan::BigInt::from_u64(129));

   // The sign survives re-encoding
   {
      std::vector<uint8_t> der;
      Botan::DER_Encoder enc(der);
      entry.encode_into(enc);
      Botan::CRL_Entry rt;
      Botan::BER_Decoder dec(der);
      rt.decode_from(dec);
      result.test_is_true("re-encoded entry serial is unchanged", rt.serial() == entry.serial());
   }

   // -1 in two's complement
   entry = build_crl_entry({0xFF});
   result.test_bin_eq("negative serial -1 magnitude", entry.serial_number(), Botan::BigInt(1).serialize());
   result.test_is_true("-1 is negative", entry.serial().is_negative());

   // 128 (positive, high bit set so DER requires the leading zero)
   entry = build_crl_entry({0x00, 0x80});
   result.test_bin_eq("positive serial 128", entry.serial_number(), Botan::BigInt(128).serialize());
   result.test_is_false("128 is not negative", entry.serial().is_negative());

   return result;
}

Test::Result test_usage(const Botan::Private_Key& ca_key,
                        const std::string& sig_algo,
                        const std::string& hash_fn,
                        Botan::RandomNumberGenerator& rng) {
   using Botan::Key_Constraints;
   using Botan::Usage_Type;

   Test::Result result("X509 Usage");

   /* Create the self-signed cert */
   const Botan::X509_Certificate ca_cert = Botan::X509::create_self_signed_cert(ca_opts(), ca_key, hash_fn, rng);

   /* Create the CA object */
   const Botan::X509_CA ca(ca_cert, ca_key, hash_fn, rng);

   const auto user1_key = make_a_private_key(sig_algo, rng);

   Botan::X509_Cert_Options opts("Test User 1/US/Botan Project/Testing");
   opts.constraints = Key_Constraints::DigitalSignature;

   const Botan::PKCS10_Request user1_req = Botan::X509::create_cert_req(opts, *user1_key, hash_fn, rng);

   const Botan::X509_Certificate user1_cert =
      ca.sign_request(user1_req, rng, from_date(-1, 01, 01), from_date(2, 01, 01));

   // cert only allows digitalSignature, but we check for both digitalSignature and cRLSign
   result.test_is_false(
      "key usage cRLSign not allowed",
      user1_cert.allowed_usage(Key_Constraints(Key_Constraints::DigitalSignature | Key_Constraints::CrlSign)));
   result.test_is_false("encryption is not allowed", user1_cert.allowed_usage(Usage_Type::ENCRYPTION));

   // cert only allows digitalSignature, so checking for only that should be ok
   result.test_is_true("key usage digitalSignature allowed",
                       user1_cert.allowed_usage(Key_Constraints::DigitalSignature));

   opts.constraints = Key_Constraints(Key_Constraints::DigitalSignature | Key_Constraints::CrlSign);

   const Botan::PKCS10_Request mult_usage_req = Botan::X509::create_cert_req(opts, *user1_key, hash_fn, rng);

   const Botan::X509_Certificate mult_usage_cert =
      ca.sign_request(mult_usage_req, rng, from_date(-1, 01, 01), from_date(2, 01, 01));

   // cert allows multiple usages, so each one of them as well as both together should be allowed
   result.test_is_true("key usage multiple digitalSignature allowed",
                       mult_usage_cert.allowed_usage(Key_Constraints::DigitalSignature));
   result.test_is_true("key usage multiple cRLSign allowed", mult_usage_cert.allowed_usage(Key_Constraints::CrlSign));
   result.test_is_true(
      "key usage multiple digitalSignature and cRLSign allowed",
      mult_usage_cert.allowed_usage(Key_Constraints(Key_Constraints::DigitalSignature | Key_Constraints::CrlSign)));
   result.test_is_false("encryption is not allowed", mult_usage_cert.allowed_usage(Usage_Type::ENCRYPTION));

   opts.constraints = Key_Constraints();

   const Botan::PKCS10_Request no_usage_req = Botan::X509::create_cert_req(opts, *user1_key, hash_fn, rng);

   const Botan::X509_Certificate no_usage_cert =
      ca.sign_request(no_usage_req, rng, from_date(-1, 01, 01), from_date(2, 01, 01));

   // cert allows every usage
   result.test_is_true("key usage digitalSignature allowed",
                       no_usage_cert.allowed_usage(Key_Constraints::DigitalSignature));
   result.test_is_true("key usage cRLSign allowed", no_usage_cert.allowed_usage(Key_Constraints::CrlSign));
   result.test_is_true("key usage encryption allowed", no_usage_cert.allowed_usage(Usage_Type::ENCRYPTION));

   if(sig_algo == "RSA") {
      // cert allows data encryption
      opts.constraints = Key_Constraints(Key_Constraints::KeyEncipherment | Key_Constraints::DataEncipherment);

      const Botan::PKCS10_Request enc_req = Botan::X509::create_cert_req(opts, *user1_key, hash_fn, rng);

      const Botan::X509_Certificate enc_cert =
         ca.sign_request(enc_req, rng, from_date(-1, 01, 01), from_date(2, 01, 01));

      result.test_is_true("cert allows encryption", enc_cert.allowed_usage(Usage_Type::ENCRYPTION));
      result.test_is_true("cert does not allow TLS client auth", !enc_cert.allowed_usage(Usage_Type::TLS_CLIENT_AUTH));
   }

   return result;
}

Test::Result test_self_issued(const Botan::Private_Key& ca_key,
                              const std::string& sig_algo,
                              const std::string& sig_padding,
                              const std::string& hash_fn,
                              Botan::RandomNumberGenerator& rng) {
   using Botan::Key_Constraints;

   Test::Result result("X509 Self Issued");

   // create the self-signed cert
   const Botan::X509_Certificate ca_cert =
      Botan::X509::create_self_signed_cert(ca_opts(sig_padding), ca_key, hash_fn, rng);

   /* Create the CA object */
   const Botan::X509_CA ca(ca_cert, ca_key, hash_fn, sig_padding, rng);

   const auto user_key = make_a_private_key(sig_algo, rng);

   // create a self-issued certificate, that is, a certificate with subject dn == issuer dn,
   // but signed by a CA, not signed by it's own private key
   Botan::X509_Cert_Options opts = ca_opts();
   opts.constraints = Key_Constraints::DigitalSignature;
   opts.set_padding_scheme(sig_padding);

   const Botan::PKCS10_Request self_issued_req = Botan::X509::create_cert_req(opts, *user_key, hash_fn, rng);

   const Botan::X509_Certificate self_issued_cert =
      ca.sign_request(self_issued_req, rng, from_date(-1, 01, 01), from_date(2, 01, 01));

   // check that this chain can can be verified successfully
   const Botan::Certificate_Store_In_Memory trusted(ca.ca_certificate());

   const auto restrictions = options_accepting_ca_key(ca_key);

   const Botan::Path_Validation_Result validation_result =
      Botan::x509_path_validate(self_issued_cert, restrictions, trusted);

   result.test_is_true("chain with self-issued cert validates", validation_result.successful_validation());

   return result;
}

Test::Result test_x509_uninit() {
   Test::Result result("X509 object uninitialized access");

   Botan::X509_Certificate cert;
   result.test_throws("uninitialized cert access causes exception", "X509_Certificate uninitialized", [&cert]() {
      cert.x509_version();
   });

   Botan::X509_CRL crl;
   result.test_throws(
      "uninitialized crl access causes exception", "X509_CRL uninitialized", [&crl]() { crl.crl_number_bigint(); });

   // X509_CRL constructed via the issuer-DN constructor leaves the inherited
   // X509_Object signed-data null. The accessors must reject rather than UB.
   const Botan::X509_DN issuer({{"X520.CommonName", "Test"}});
   const Botan::X509_Time t(std::chrono::system_clock::now());
   const Botan::X509_CRL synth_crl(issuer, t, t, std::vector<Botan::CRL_Entry>{});

   result.test_throws("synth crl signature() throws", "X509_Object uninitialized", [&]() { synth_crl.signature(); });
   result.test_throws(
      "synth crl signed_body() throws", "X509_Object uninitialized", [&]() { synth_crl.signed_body(); });
   result.test_throws("synth crl signature_algorithm() throws", "X509_Object uninitialized", [&]() {
      synth_crl.signature_algorithm();
   });
   result.test_throws("synth crl tbs_data() throws", "X509_Object uninitialized", [&]() { synth_crl.tbs_data(); });
   result.test_throws("synth crl BER_encode() throws", "X509_Object uninitialized", [&]() { synth_crl.BER_encode(); });

   return result;
}

Test::Result test_valid_constraints(const Botan::Private_Key& key, const std::string& pk_algo) {
   using Botan::Key_Constraints;

   Test::Result result("X509 Valid Constraints " + pk_algo);

   result.test_is_true("empty constraints always acceptable", Key_Constraints().compatible_with(key));

   // Now check some typical usage scenarios for the given key type
   // Taken from RFC 5280, sec. 4.2.1.3
   // ALL constraints are not typical at all, but we use them for a negative test
   const auto all = Key_Constraints(
      Key_Constraints::DigitalSignature | Key_Constraints::NonRepudiation | Key_Constraints::KeyEncipherment |
      Key_Constraints::DataEncipherment | Key_Constraints::KeyAgreement | Key_Constraints::KeyCertSign |
      Key_Constraints::CrlSign | Key_Constraints::EncipherOnly | Key_Constraints::DecipherOnly);

   const auto ca = Key_Constraints(Key_Constraints::KeyCertSign);
   const auto sign_data = Key_Constraints(Key_Constraints::DigitalSignature);
   const auto non_repudiation = Key_Constraints(Key_Constraints::NonRepudiation | Key_Constraints::DigitalSignature);
   const auto key_encipherment = Key_Constraints(Key_Constraints::KeyEncipherment);
   const auto data_encipherment = Key_Constraints(Key_Constraints::DataEncipherment);
   const auto key_agreement = Key_Constraints(Key_Constraints::KeyAgreement);
   const auto key_agreement_encipher_only =
      Key_Constraints(Key_Constraints::KeyAgreement | Key_Constraints::EncipherOnly);
   const auto key_agreement_decipher_only =
      Key_Constraints(Key_Constraints::KeyAgreement | Key_Constraints::DecipherOnly);
   const auto crl_sign = Key_Constraints(Key_Constraints::CrlSign);
   const auto sign_everything =
      Key_Constraints(Key_Constraints::DigitalSignature | Key_Constraints::KeyCertSign | Key_Constraints::CrlSign);

   if(pk_algo == "DH" || pk_algo == "ECDH") {
      // DH and ECDH only for key agreement
      result.test_is_false("all constraints not permitted", all.compatible_with(key));
      result.test_is_false("cert sign not permitted", ca.compatible_with(key));
      result.test_is_false("signature not permitted", sign_data.compatible_with(key));
      result.test_is_false("non repudiation not permitted", non_repudiation.compatible_with(key));
      result.test_is_false("key encipherment not permitted", key_encipherment.compatible_with(key));
      result.test_is_false("data encipherment not permitted", data_encipherment.compatible_with(key));
      result.test_is_true("usage acceptable", key_agreement.compatible_with(key));
      result.test_is_true("usage acceptable", key_agreement_encipher_only.compatible_with(key));
      result.test_is_true("usage acceptable", key_agreement_decipher_only.compatible_with(key));
      result.test_is_false("crl sign not permitted", crl_sign.compatible_with(key));
      result.test_is_false("sign", sign_everything.compatible_with(key));
   } else if(pk_algo == "Kyber" || pk_algo == "FrodoKEM" || pk_algo == "ML-KEM" || pk_algo == "ClassicMcEliece") {
      // TODO(Botan4) remove "Kyber" when Kyber R3 is dropped
      // KEMs can encrypt and agree
      result.test_is_false("all constraints not permitted", all.compatible_with(key));
      result.test_is_false("cert sign not permitted", ca.compatible_with(key));
      result.test_is_false("signature not permitted", sign_data.compatible_with(key));
      result.test_is_false("non repudiation not permitted", non_repudiation.compatible_with(key));
      result.test_is_false("crl sign not permitted", crl_sign.compatible_with(key));
      result.test_is_false("sign", sign_everything.compatible_with(key));
      result.test_is_false("key agreement not permitted", key_agreement.compatible_with(key));
      result.test_is_false("usage acceptable", data_encipherment.compatible_with(key));
      result.test_is_true("usage acceptable", key_encipherment.compatible_with(key));
   } else if(pk_algo == "RSA") {
      // RSA can do everything except key agreement
      result.test_is_false("all constraints not permitted", all.compatible_with(key));

      result.test_is_true("usage acceptable", ca.compatible_with(key));
      result.test_is_true("usage acceptable", sign_data.compatible_with(key));
      result.test_is_true("usage acceptable", non_repudiation.compatible_with(key));
      result.test_is_true("usage acceptable", key_encipherment.compatible_with(key));
      result.test_is_true("usage acceptable", data_encipherment.compatible_with(key));
      result.test_is_false("key agreement not permitted", key_agreement.compatible_with(key));
      result.test_is_false("key agreement", key_agreement_encipher_only.compatible_with(key));
      result.test_is_false("key agreement", key_agreement_decipher_only.compatible_with(key));
      result.test_is_true("usage acceptable", crl_sign.compatible_with(key));
      result.test_is_true("usage acceptable", sign_everything.compatible_with(key));
   } else if(pk_algo == "ElGamal") {
      // only ElGamal encryption is currently implemented
      result.test_is_false("all constraints not permitted", all.compatible_with(key));
      result.test_is_false("cert sign not permitted", ca.compatible_with(key));
      result.test_is_true("data encipherment permitted", data_encipherment.compatible_with(key));
      result.test_is_true("key encipherment permitted", key_encipherment.compatible_with(key));
      result.test_is_false("key agreement not permitted", key_agreement.compatible_with(key));
      result.test_is_false("key agreement", key_agreement_encipher_only.compatible_with(key));
      result.test_is_false("key agreement", key_agreement_decipher_only.compatible_with(key));
      result.test_is_false("crl sign not permitted", crl_sign.compatible_with(key));
      result.test_is_false("sign", sign_everything.compatible_with(key));
   } else if(pk_algo == "DSA" || pk_algo == "ECDSA" || pk_algo == "ECGDSA" || pk_algo == "ECKCDSA" ||
             pk_algo == "GOST-34.10" || pk_algo == "Dilithium" || pk_algo == "ML-DSA" || pk_algo == "SLH-DSA" ||
             pk_algo == "HSS-LMS") {
      // TODO(Botan4) remove "Dilithium" when Dilithium R3 is dropped
      // these are signature algorithms only
      result.test_is_false("all constraints not permitted", all.compatible_with(key));

      result.test_is_true("ca allowed", ca.compatible_with(key));
      result.test_is_true("sign allowed", sign_data.compatible_with(key));
      result.test_is_true("non-repudiation allowed", non_repudiation.compatible_with(key));
      result.test_is_false("key encipherment not permitted", key_encipherment.compatible_with(key));
      result.test_is_false("data encipherment not permitted", data_encipherment.compatible_with(key));
      result.test_is_false("key agreement not permitted", key_agreement.compatible_with(key));
      result.test_is_false("key agreement", key_agreement_encipher_only.compatible_with(key));
      result.test_is_false("key agreement", key_agreement_decipher_only.compatible_with(key));
      result.test_is_true("crl sign allowed", crl_sign.compatible_with(key));
      result.test_is_true("sign allowed", sign_everything.compatible_with(key));
   }

   return result;
}

/**
 * @brief X.509v3 extension that encodes a given string
 */
class String_Extension final : public Botan::Certificate_Extension {
   public:
      String_Extension() = default;

      explicit String_Extension(const std::string& val) : m_contents(val) {}

      std::string value() const { return m_contents; }

      std::unique_ptr<Certificate_Extension> copy() const override {
         return std::make_unique<String_Extension>(m_contents);
      }

      Botan::OID oid_of() const override { return Botan::OID("1.2.3.4.5.6.7.8.9.1"); }

      bool should_encode() const override { return true; }

      std::string oid_name() const override { return "String Extension"; }

      bool is_appropriate_context(Botan::Extension_Context /*context*/) const override { return true; }

      std::vector<uint8_t> encode_inner() const override {
         std::vector<uint8_t> bits;
         Botan::DER_Encoder(bits).encode(Botan::ASN1_String(m_contents, Botan::ASN1_Type::Utf8String));
         return bits;
      }

      void decode_inner(const std::vector<uint8_t>& in) override {
         Botan::ASN1_String str;
         Botan::BER_Decoder(in).decode(str).verify_end();
         if(str.tagging() != Botan::ASN1_Type::Utf8String) {
            throw Botan::Decoding_Error("String_Extension expected a UTF8 string");
         }
         m_contents = str.value();
      }

   private:
      std::string m_contents;
};

Test::Result test_x509_wrong_context_certificate_extensions() {
   Test::Result result("X509 wrong-context certificate extensions");

   #if defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)
   const std::string base = "x509/wrong_context_ext/";

   const auto test_rejected = [&](const std::string& filename, std::string_view what) {
      result.test_throws<Botan::Decoding_Error>(
         what, [&]() { const auto cert = Botan::X509_Certificate::parse_file(Test::data_file(base + filename)); });
   };

   test_rejected("cert_with_crl_number.pem", "CRL number rejected in certificate");
   test_rejected("cert_with_reason_code.pem", "CRL reason rejected in certificate");
   test_rejected("cert_with_idp.pem", "CRL issuing distribution point rejected in certificate");
   #endif

   return result;
}

Test::Result test_x509_wrong_context_crl_extensions() {
   Test::Result result("X509 wrong-context CRL extensions");

   #if defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)
   const std::string base_dir = "x509/wrong_context_ext";

   auto load_crl_from_pem = [&](std::string_view filename) -> Botan::X509_CRL {
      return Botan::X509_CRL::parse_file(Test::data_file(base_dir, filename));
   };

   result.test_throws<Botan::Decoding_Error>("SubjectAltName rejected in CRL",
                                             [&]() { load_crl_from_pem("crl_with_san.pem"); });
   result.test_throws<Botan::Decoding_Error>("SubjectAltName rejected in CRL entry",
                                             [&]() { load_crl_from_pem("crl_entry_with_san.pem"); });

   const auto ca_cert = Botan::X509_Certificate::parse_file(Test::data_file(base_dir + "/ca.pem"));
   const auto user_cert = Botan::X509_Certificate::parse_file(Test::data_file(base_dir + "/user.pem"));
   const std::vector<Botan::X509_Certificate> cert_path = {user_cert, ca_cert};
   const auto validation_time = Botan::calendar_point(2027, 1, 1, 0, 0, 0).to_std_timepoint();

   const auto check_crl_unusable = [&](const std::string& filename, std::string_view what) {
      const auto crl = load_crl_from_pem(filename);
      result.test_is_true("CRL records the unknown critical extension", crl.has_unknown_critical_extension());

      const std::vector<std::optional<Botan::X509_CRL>> crls = {crl};
      const auto crl_status =
         Botan::PKIX::check_crl(cert_path, crls, validation_time, Botan::Path_Validation_Options());

      const bool contains_expected_code =
         !crl_status.empty() &&
         crl_status[0].contains(Botan::Certificate_Status_Code::CRL_HAS_UNKNOWN_CRITICAL_EXTENSION);
      result.test_is_true(what, contains_expected_code);
   };

   check_crl_unusable("crl_with_unknown_critical.pem", "critical unknown CRL extension rejects CRL");
   check_crl_unusable("crl_entry_with_unknown_critical.pem", "critical unknown CRL entry extension rejects CRL");
   #endif

   return result;
}

Test::Result test_custom_dn_attr(const Botan::Private_Key& ca_key,
                                 const std::string& sig_algo,
                                 const std::string& sig_padding,
                                 const std::string& hash_fn,
                                 Botan::RandomNumberGenerator& rng) {
   Test::Result result("X509 Custom DN");

   /* Create the self-signed cert */
   const Botan::X509_Certificate ca_cert =
      Botan::X509::create_self_signed_cert(ca_opts(sig_padding), ca_key, hash_fn, rng);

   /* Create the CA object */
   const Botan::X509_CA ca(ca_cert, ca_key, hash_fn, sig_padding, rng);

   const auto user_key = make_a_private_key(sig_algo, rng);

   Botan::X509_DN subject_dn;

   const Botan::OID attr1(Botan::OID("1.3.6.1.4.1.25258.9.1.1"));
   const Botan::OID attr2(Botan::OID("1.3.6.1.4.1.25258.9.1.2"));
   const Botan::ASN1_String val1("Custom Attr 1", Botan::ASN1_Type::PrintableString);
   const Botan::ASN1_String val2("12345", Botan::ASN1_Type::Utf8String);

   subject_dn.add_attribute(attr1, val1);
   subject_dn.add_attribute(attr2, val2);

   const Botan::Extensions extensions;

   const Botan::PKCS10_Request req =
      Botan::PKCS10_Request::create(*user_key, subject_dn, extensions, hash_fn, rng, sig_padding);

   const Botan::X509_DN& req_dn = req.subject_dn();

   result.test_sz_eq("Expected number of DN entries", req_dn.count(), 2);

   const Botan::ASN1_String req_val1 = req_dn.get_first_attribute(attr1);
   const Botan::ASN1_String req_val2 = req_dn.get_first_attribute(attr2);
   result.test_is_true("Attr1 matches encoded", req_val1 == val1);
   result.test_is_true("Attr2 matches encoded", req_val2 == val2);
   result.test_is_true("Attr1 tag matches encoded", req_val1.tagging() == val1.tagging());
   result.test_is_true("Attr2 tag matches encoded", req_val2.tagging() == val2.tagging());

   const Botan::X509_Time not_before("100301123001Z", Botan::ASN1_Type::UtcTime);
   const Botan::X509_Time not_after("300301123001Z", Botan::ASN1_Type::UtcTime);

   const auto cert = ca.sign_request(req, rng, not_before, not_after);

   const Botan::X509_DN& cert_dn = cert.subject_dn();

   result.test_sz_eq("Expected number of DN entries", cert_dn.count(), 2);

   const Botan::ASN1_String cert_val1 = cert_dn.get_first_attribute(attr1);
   const Botan::ASN1_String cert_val2 = cert_dn.get_first_attribute(attr2);
   result.test_is_true("Attr1 matches encoded", cert_val1 == val1);
   result.test_is_true("Attr2 matches encoded", cert_val2 == val2);
   result.test_is_true("Attr1 tag matches encoded", cert_val1.tagging() == val1.tagging());
   result.test_is_true("Attr2 tag matches encoded", cert_val2.tagging() == val2.tagging());

   return result;
}

Test::Result test_x509_extensions(const Botan::Private_Key& ca_key,
                                  const std::string& sig_algo,
                                  const std::string& sig_padding,
                                  const std::string& hash_fn,
                                  Botan::RandomNumberGenerator& rng) {
   using Botan::Key_Constraints;

   Test::Result result("X509 Extensions");

   /* Create the self-signed cert */
   const Botan::X509_Certificate ca_cert =
      Botan::X509::create_self_signed_cert(ca_opts(sig_padding), ca_key, hash_fn, rng);

   /* Create the CA object */
   const Botan::X509_CA ca(ca_cert, ca_key, hash_fn, sig_padding, rng);

   /* Prepare CDP extension */
   std::vector<std::string> cdp_urls = {
      "http://example.com/crl1.pem",
      "ldap://ldap.example.com/cn=crl1,dc=example,dc=com?certificateRevocationList;binary"};

   std::vector<Botan::Cert_Extension::CRL_Distribution_Points::Distribution_Point> dps;

   for(const auto& uri : cdp_urls) {
      Botan::AlternativeName cdp_alt_name;
      cdp_alt_name.add_uri(uri);
      const Botan::Cert_Extension::CRL_Distribution_Points::Distribution_Point dp(cdp_alt_name);

      dps.emplace_back(dp);
   }

   const auto user_key = make_a_private_key(sig_algo, rng);

   Botan::X509_Cert_Options opts("Test User 1/US/Botan Project/Testing");
   opts.constraints = Key_Constraints::DigitalSignature;

   // include a custom extension in the request
   Botan::Extensions req_extensions;
   const Botan::OID oid("1.2.3.4.5.6.7.8.9.1");
   const Botan::OID ku_oid = Botan::OID::from_string("X509v3.KeyUsage");
   req_extensions.add(std::make_unique<String_Extension>("AAAAAAAAAAAAAABCDEF"), false);
   req_extensions.add(std::make_unique<Botan::Cert_Extension::CRL_Distribution_Points>(dps));
   opts.extensions = req_extensions;
   opts.set_padding_scheme(sig_padding);

   /* Create a self-signed certificate */
   const Botan::X509_Certificate self_signed_cert = Botan::X509::create_self_signed_cert(opts, *user_key, hash_fn, rng);

   result.test_is_true("Extensions::extension_set true for Key_Usage",
                       self_signed_cert.v3_extensions().extension_set(ku_oid));

   // check if known Key_Usage extension is present in self-signed cert
   auto key_usage_ext = self_signed_cert.v3_extensions().get(ku_oid);
   if(result.test_is_true("Key_Usage extension present in self-signed certificate", key_usage_ext != nullptr)) {
      result.test_is_true(
         "Key_Usage extension value matches in self-signed certificate",
         dynamic_cast<Botan::Cert_Extension::Key_Usage&>(*key_usage_ext).get_constraints() == opts.constraints);
   }

   // check if custom extension is present in self-signed cert
   auto string_ext = self_signed_cert.v3_extensions().get_raw<String_Extension>(oid);
   if(result.test_is_true("Custom extension present in self-signed certificate", string_ext != nullptr)) {
      result.test_str_eq(
         "Custom extension value matches in self-signed certificate", string_ext->value(), "AAAAAAAAAAAAAABCDEF");
   }

   // check if CDPs are present in the self-signed cert
   const auto* cert_cdps =
      self_signed_cert.v3_extensions().get_extension_object_as<Botan::Cert_Extension::CRL_Distribution_Points>();

   if(result.test_is_true("CRL Distribution Points extension present in self-signed certificate",
                          !cert_cdps->crl_distribution_urls().empty())) {
      for(const auto& cdp : cert_cdps->distribution_points()) {
         const auto& dpn = cdp.distribution_point_name();
         result.test_is_true(
            "CDP URI present in self-signed certificate",
            dpn.has_value() && dpn->full_name().has_value() &&
               std::ranges::find(cdp_urls, dpn->full_name()->get_first_attribute("URI")) != cdp_urls.end());
      }

      // The accessor returns one entry per URI
      const auto& urls = cert_cdps->crl_distribution_urls();
      result.test_sz_eq("crl_distribution_urls has one entry per URI (self-signed)", urls.size(), cdp_urls.size());
      for(const auto& url : urls) {
         result.test_is_true("crl_distribution_urls entry is a bare URI (self-signed)",
                             std::ranges::find(cdp_urls, url) != cdp_urls.end());
      }

      // Ensure X509_Certificate's cached accessor returns the same bare URIs
      const auto& cert_dp = self_signed_cert.crl_distribution_point_uris();
      result.test_sz_eq(
         "X509_Certificate::crl_distribution_points size (self-signed)", cert_dp.size(), cdp_urls.size());
      for(const auto& url : cert_dp) {
         result.test_is_true("X509_Certificate::crl_distribution_points entry is a bare URI (self-signed)",
                             std::ranges::find(cdp_urls, url.original_input()) != cdp_urls.end());
      }
   }

   const Botan::PKCS10_Request user_req = Botan::X509::create_cert_req(opts, *user_key, hash_fn, rng);

   /* Create a CA-signed certificate */
   const Botan::X509_Certificate ca_signed_cert =
      ca.sign_request(user_req, rng, from_date(-1, 01, 01), from_date(2, 01, 01));

   // check if known Key_Usage extension is present in CA-signed cert
   result.test_is_true("Extensions::extension_set true for Key_Usage",
                       ca_signed_cert.v3_extensions().extension_set(ku_oid));

   key_usage_ext = ca_signed_cert.v3_extensions().get(ku_oid);
   if(result.test_is_true("Key_Usage extension present in CA-signed certificate", key_usage_ext != nullptr)) {
      const auto constraints = dynamic_cast<Botan::Cert_Extension::Key_Usage&>(*key_usage_ext).get_constraints();
      result.test_is_true("Key_Usage extension value matches in user certificate",
                          constraints == Botan::Key_Constraints::DigitalSignature);
   }

   // check if custom extension is present in CA-signed cert
   result.test_is_true("Extensions::extension_set true for String_Extension",
                       ca_signed_cert.v3_extensions().extension_set(oid));
   string_ext = ca_signed_cert.v3_extensions().get_raw<String_Extension>(oid);
   if(result.test_is_true("Custom extension present in CA-signed certificate", string_ext != nullptr)) {
      result.test_str_eq(
         "Custom extension value matches in CA-signed certificate", string_ext->value(), "AAAAAAAAAAAAAABCDEF");
   }

   // check if CDPs are present in the CA-signed cert
   cert_cdps = ca_signed_cert.v3_extensions().get_extension_object_as<Botan::Cert_Extension::CRL_Distribution_Points>();

   if(result.test_is_true("CRL Distribution Points extension present in CA-signed certificate",
                          !cert_cdps->crl_distribution_urls().empty())) {
      for(const auto& cdp : cert_cdps->distribution_points()) {
         const auto& dpn = cdp.distribution_point_name();
         result.test_is_true(
            "CDP URI present in CA-signed certificate",
            dpn.has_value() && dpn->full_name().has_value() &&
               std::ranges::find(cdp_urls, dpn->full_name()->get_first_attribute("URI")) != cdp_urls.end());
      }

      const auto& urls = cert_cdps->crl_distribution_urls();
      result.test_sz_eq("crl_distribution_urls has one entry per URI (CA-signed)", urls.size(), cdp_urls.size());
      for(const auto& url : urls) {
         result.test_is_true("crl_distribution_urls entry is a bare URI (CA-signed)",
                             std::ranges::find(cdp_urls, url) != cdp_urls.end());
      }

      const auto& cert_dp = ca_signed_cert.crl_distribution_point_uris();
      result.test_sz_eq("X509_Certificate::crl_distribution_points size (CA-signed)", cert_dp.size(), cdp_urls.size());
      for(const auto& url : cert_dp) {
         result.test_is_true("X509_Certificate::crl_distribution_points entry is a bare URI (CA-signed)",
                             std::ranges::find(cdp_urls, url.original_input()) != cdp_urls.end());
      }
   }

   return result;
}

Test::Result test_hashes(const Botan::Private_Key& key, const std::string& hash_fn, Botan::RandomNumberGenerator& rng) {
   Test::Result result("X509 Hashes");

   struct TestData {
         const std::string issuer, subject, issuer_hash, subject_hash;
   } const cases[]{{"",
                    "",
                    "E4F60D0AA6D7F3D3B6A6494B1C861B99F649C6F9EC51ABAF201B20F297327C95",
                    "E4F60D0AA6D7F3D3B6A6494B1C861B99F649C6F9EC51ABAF201B20F297327C95"},
                   {"a",
                    "b",
                    "BC2E013472F39AC579964880E422737C82BA812CB8BC2FD17E013060D71E6E19",
                    "5E31CFAA3FAFB1A5BA296A0D2BAB9CA44D7936E9BF0BBC54637D0C53DBC4A432"},
                   {"A",
                    "B",
                    "4B3206201C4BC9B6CD6C36532A97687DF9238155D99ADB60C66BF2B2220643D8",
                    "FFF635A52A16618B4A0E9CD26B5E5A2FA573D343C051E6DE8B0811B1ACC89B86"},
                   {
                      "Test Issuer/US/Botan Project/Testing",
                      "Test Subject/US/Botan Project/Testing",
                      "ACB4F373004A56A983A23EB8F60FA4706312B5DB90FD978574FE7ACC84E093A5",
                      "87039231C2205B74B6F1F3830A66272C0B41F71894B03AC3150221766D95267B",
                   },
                   {
                      "Test Subject/US/Botan Project/Testing",
                      "Test Issuer/US/Botan Project/Testing",
                      "87039231C2205B74B6F1F3830A66272C0B41F71894B03AC3150221766D95267B",
                      "ACB4F373004A56A983A23EB8F60FA4706312B5DB90FD978574FE7ACC84E093A5",
                   }};

   for(const auto& a : cases) {
      Botan::X509_Cert_Options opts{a.issuer};
      opts.CA_key();

      const Botan::X509_Certificate issuer_cert = Botan::X509::create_self_signed_cert(opts, key, hash_fn, rng);

      result.test_str_eq(a.issuer, Botan::hex_encode(issuer_cert.raw_issuer_dn_sha256()), a.issuer_hash);
      result.test_str_eq(a.issuer, Botan::hex_encode(issuer_cert.raw_subject_dn_sha256()), a.issuer_hash);

      const Botan::X509_CA ca(issuer_cert, key, hash_fn, rng);
      const Botan::PKCS10_Request req =
         Botan::X509::create_cert_req(Botan::X509_Cert_Options(a.subject), key, hash_fn, rng);
      const Botan::X509_Certificate subject_cert =
         ca.sign_request(req, rng, from_date(-1, 01, 01), from_date(2, 01, 01));

      result.test_str_eq(a.subject, Botan::hex_encode(subject_cert.raw_issuer_dn_sha256()), a.issuer_hash);
      result.test_str_eq(a.subject, Botan::hex_encode(subject_cert.raw_subject_dn_sha256()), a.subject_hash);
   }
   return result;
}

   #if defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)

Test::Result test_x509_tn_auth_list_extension_decode() {
   Test::Result result("X509 TNAuthList decode");
   result.start_timer();

   using Botan::Cert_Extension::TNAuthList;
   using Entry = TNAuthList::Entry;
   const std::string base = "x509/tnauthlist/";

   {
      const auto cert = Botan::X509_Certificate::parse_file(Test::data_file(base + "mixed.pem"));
      const auto* tn_auth_list = cert.v3_extensions().get_extension_object_as<TNAuthList>();
      if(result.test_is_true("mixed.pem TNAuthList decoded", tn_auth_list != nullptr)) {
         const auto& entries = tn_auth_list->entries();
         if(result.test_sz_eq("mixed.pem entry count", entries.size(), 4)) {
            result.test_is_true("entry 0 type", entries[0].type() == Entry::ServiceProviderCode);
            result.test_str_eq("entry 0 spc", entries[0].service_provider_code(), "1001");
            result.test_is_true("entry 1 type", entries[1].type() == Entry::TelephoneNumberRange);
            result.test_str_eq("entry 1 start", entries[1].range().start().to_string(), "2125551000");
            result.test_is_true("entry 1 count", entries[1].range().count() == 1000);
            result.test_is_true("entry 2 type", entries[2].type() == Entry::TelephoneNumberRange);
            result.test_str_eq("entry 2 start", entries[2].range().start().to_string(), "2125552000");
            result.test_is_true("entry 2 count", entries[2].range().count() == 2);
            result.test_is_true("entry 3 type", entries[3].type() == Entry::TelephoneNumber);
            result.test_str_eq("entry 3 tn", entries[3].number().to_string(), "2125559999");

            result.test_throws("range accessor on spc entry", [&entries] { entries[0].range(); });
            result.test_throws("tn accessor on range entry", [&entries] { entries[1].number().to_string(); });
            result.test_throws("spc accessor on tn entry", [&entries] { entries[3].service_provider_code(); });

            // The 3.5 string accessors keep working for existing applications
            BOTAN_DIAGNOSTIC_PUSH
            BOTAN_DIAGNOSTIC_IGNORE_DEPRECATED_DECLARATIONS
            size_t legacy_ranges = 0;
            for(const auto& entry : entries) {
               if(entry.type() == Entry::TelephoneNumberRange) {
                  for(const auto& legacy : entry.telephone_number_range()) {
                     legacy_ranges++;
                     result.test_str_eq("legacy range start", legacy.start.value(), entry.range().start().to_string());
                     result.test_is_true("legacy range count", legacy.count == entry.range().count());
                  }
               } else if(entry.type() == Entry::TelephoneNumber) {
                  result.test_str_eq("legacy telephone_number", entry.telephone_number(), entry.number().to_string());
               }
            }
            result.test_sz_eq("legacy range accessor yields one range per entry", legacy_ranges, 2);
            // A reference into the returned container must outlive the call
            const auto& legacy_front = entries[1].telephone_number_range().front();
            result.test_is_true("legacy front reference stays valid", legacy_front.count == entries[1].range().count());
            BOTAN_DIAGNOSTIC_POP
         }

         // Botan's encoding of the same entries must match what openssl embedded
         Botan::Extensions rebuilt;
         rebuilt.add(std::make_unique<TNAuthList>(std::vector<Entry>{
            Entry::from_service_provider_code("1001"),
            Entry::from_telephone_number_range(tn_range("2125551000", 1000)),
            Entry::from_telephone_number_range(tn_range("2125552000", 2)),
            Entry::from_telephone_number(tn("2125559999")),
         }));
         const auto raw_from_cert = cert.v3_extensions().extensions_raw();
         const auto found = raw_from_cert.find(TNAuthList::static_oid());
         if(result.test_is_true("mixed.pem raw extension present", found != raw_from_cert.end())) {
            result.test_bin_eq("encoding matches openssl",
                               rebuilt.extensions_raw().at(TNAuthList::static_oid()).first,
                               found->second.first);
         }

         const std::string expected_text =
            "TN Authorization List:\n"
            "   SPC: 1001\n"
            "   Range: 2125551000 count 1000\n"
            "   Range: 2125552000 count 2\n"
            "   TN: 2125559999\n";
         result.test_is_true("to_string lists the entries", cert.to_string().find(expected_text) != std::string::npos);
      }
   }

   struct Single_Entry_Cert {
         const char* file;
         Entry::Type type;
         const char* value;
         uint64_t count;
   };

   const std::vector<Single_Entry_Cert> singles = {
      {"spc_only.pem", Entry::ServiceProviderCode, "709J", 0},
      {"rfc9118_example.pem", Entry::ServiceProviderCode, "1234", 0},
      {"large_count.pem", Entry::TelephoneNumberRange, "2000000000", 8000000000},
      {"max_len_tn.pem", Entry::TelephoneNumber, "123456789012345", 0},
      {"tn_star_hash.pem", Entry::TelephoneNumber, "*67#", 0},
      {"range_to_all_nines.pem", Entry::TelephoneNumberRange, "9990000", 10000},
      {"range_exact_fit.pem", Entry::TelephoneNumberRange, "10", 90},
      {"range_extension_addition.pem", Entry::TelephoneNumberRange, "111", 128},
      // A second (start, count) pair inside one [1] is indistinguishable from extension additions
      {"flattened_ranges.pem", Entry::TelephoneNumberRange, "111", 128},
   };

   for(const auto& single : singles) {
      const std::string file(single.file);
      const auto cert = Botan::X509_Certificate::parse_file(Test::data_file(base + file));
      const auto* tn_auth_list = cert.v3_extensions().get_extension_object_as<TNAuthList>();
      if(!result.test_is_true(file + " TNAuthList decoded", tn_auth_list != nullptr)) {
         continue;
      }
      if(!result.test_sz_eq(file + " entry count", tn_auth_list->entries().size(), 1)) {
         continue;
      }
      const auto& entry = tn_auth_list->entries()[0];
      if(!result.test_is_true(file + " entry type", entry.type() == single.type)) {
         continue;
      }
      if(single.type == Entry::ServiceProviderCode) {
         result.test_str_eq(file + " spc", entry.service_provider_code(), single.value);
      } else if(single.type == Entry::TelephoneNumberRange) {
         result.test_str_eq(file + " start", entry.range().start().to_string(), single.value);
         result.test_is_true(file + " count", entry.range().count() == single.count);
      } else {
         result.test_str_eq(file + " tn", entry.number().to_string(), single.value);
      }
   }

   const std::vector<std::string> invalid = {
      "count_one",
      "count_negative",
      "count_huge",
      "range_start_hash",
      "range_overflow",
      "tn_too_long",
      "tn_empty",
      "tn_bad_char",
      "tn_utf8string",
      "spc_utf8string",
      "empty_list",
      "implicit_tag",
      "unknown_choice",
      "bare_ia5string",
   };

   for(const auto& name : invalid) {
      // The extension is non-critical so the certificate itself still loads
      const auto cert = Botan::X509_Certificate::parse_file(Test::data_file(base + name + ".pem"));
      result.test_is_true(name + " not decoded as TNAuthList",
                          cert.v3_extensions().get_extension_object_as<TNAuthList>() == nullptr);
      const auto* raw = cert.v3_extensions().get_extension_object(TNAuthList::static_oid());
      const auto* unknown = dynamic_cast<const Botan::Cert_Extension::Unknown_Extension*>(raw);
      result.test_is_true(name + " retained as failed unknown extension",
                          unknown != nullptr && unknown->failed_to_decode());
   }

   {
      const auto req = Botan::PKCS10_Request::parse_file(Test::data_file(base + "csr.pem"));
      const auto* tn_auth_list = req.extensions().get_extension_object_as<TNAuthList>();
      if(result.test_is_true("csr.pem TNAuthList decoded", tn_auth_list != nullptr) &&
         result.test_sz_eq("csr.pem entry count", tn_auth_list->entries().size(), 2)) {
         result.test_str_eq("csr.pem spc", tn_auth_list->entries()[0].service_provider_code(), "1001");
         result.test_str_eq("csr.pem tn", tn_auth_list->entries()[1].number().to_string(), "2125550100");
      }
   }

   result.end_timer();
   return result;
}

      #if defined(BOTAN_HAS_ECDSA) && defined(BOTAN_HAS_SHA2_32)
Test::Result test_x509_tn_auth_list_path_validation() {
   Test::Result result("X509 TNAuthList path validation");
   result.start_timer();

   using Botan::Cert_Extension::TNAuthList;
   const std::string base = "x509/tnauthlist/chain/";
   const auto load = [&](const std::string& name) {
      return Botan::X509_Certificate::parse_file(Test::data_file(base + name + ".pem"));
   };

   Botan::Certificate_Store_In_Memory store;
   store.add_certificate(load("root"));

   const Botan::X509_Certificate ca_ranges = load("ca_ranges");
   const Botan::X509_Certificate ca_spc = load("ca_spc");
   const Botan::X509_Certificate ca_malformed = load("ca_malformed");
   const Botan::X509_Certificate ca_unconstrained = load("ca_unconstrained");

   struct Chain_Case {
         const char* leaf;
         std::vector<Botan::X509_Certificate> intermediates;
         std::optional<Botan::Certificate_Status_Code> expected_error;
         size_t error_pos;
   };

   const auto tn_error = Botan::Certificate_Status_Code::TN_AUTH_LIST_ERROR;
   const auto encoding_error = Botan::Certificate_Status_Code::EXTENSION_ENCODING_ERROR;
   const std::vector<Chain_Case> cases = {
      {"in_range", {ca_ranges}, std::nullopt, 0},
      {"sub_range", {ca_ranges}, std::nullopt, 0},
      {"exact_single", {ca_ranges}, std::nullopt, 0},
      {"wildcard_match", {ca_ranges}, std::nullopt, 0},
      {"no_list", {ca_ranges}, std::nullopt, 0},
      {"out_of_range", {ca_ranges}, tn_error, 0},
      {"range_spills", {ca_ranges}, tn_error, 0},
      {"wrong_width", {ca_ranges}, tn_error, 0},
      {"wildcard_other", {ca_ranges}, tn_error, 0},
      {"spc_under_ranges", {ca_ranges}, tn_error, 0},
      // ca_unconstrained carries no list, so the leaf is checked against ca_ranges
      {"escape_in_range", {ca_unconstrained, ca_ranges}, std::nullopt, 0},
      {"escape", {ca_unconstrained, ca_ranges}, tn_error, 0},
      {"spc_same", {ca_spc}, std::nullopt, 0},
      {"numbers_under_spc", {ca_spc}, std::nullopt, 0},
      {"spc_other", {ca_spc}, tn_error, 0},
      // The CA's own undecodable list fails the path whatever the leaf carries
      {"under_malformed", {ca_malformed}, encoding_error, 1},
      {"under_malformed_no_list", {ca_malformed}, encoding_error, 1},
   };

   const auto restrictions = Botan::Path_Validation_Options().with_accepted_key_algorithm("ECDSA", 256);

   for(const auto& chain_case : cases) {
      const std::string name(chain_case.leaf);
      std::vector<Botan::X509_Certificate> chain = {load(name)};
      chain.insert(chain.end(), chain_case.intermediates.begin(), chain_case.intermediates.end());

      const auto path_result =
         Botan::x509_path_validate(chain, restrictions, store, "", Botan::Usage_Type::UNSPECIFIED);

      if(!chain_case.expected_error) {
         result.test_is_true(name + " validates (" + path_result.result_string() + ")",
                             path_result.successful_validation());
      } else {
         result.test_is_true(name + " rejected (" + path_result.result_string() + ")",
                             path_result.result() == *chain_case.expected_error);
         // A TN error lands on the leaf that exceeds its authority, not on the CA
         const auto& statuses = path_result.all_statuses();
         result.test_is_true(name + " error position",
                             statuses.size() > chain_case.error_pos &&
                                statuses[chain_case.error_pos].contains(*chain_case.expected_error));
      }
   }

   // encompasses() is also usable directly, eg by an authentication service checking its delegate
   const Botan::X509_Certificate in_range = load("in_range");
   const auto* ca_list = ca_ranges.v3_extensions().get_extension_object_as<TNAuthList>();
   const auto* leaf_list = in_range.v3_extensions().get_extension_object_as<TNAuthList>();
   if(result.test_is_true("lists decoded", ca_list != nullptr && leaf_list != nullptr)) {
      result.test_is_true("ca_ranges encompasses in_range", ca_list->encompasses(*leaf_list));
      result.test_is_false("in_range does not encompass ca_ranges", leaf_list->encompasses(*ca_list));
      result.test_is_true("a list encompasses itself", ca_list->encompasses(*ca_list));
   }

   result.end_timer();
   return result;
}
      #endif

   #endif

Test::Result test_x509_tn_auth_list_extension_encode() {
   Test::Result result("X509 TNAuthList encode");
   result.start_timer();

   using Botan::Cert_Extension::TNAuthList;
   using Entry = TNAuthList::Entry;

   result.test_throws("empty spc rejected", [] { Entry::from_service_provider_code(""); });
   result.test_throws("non-IA5 spc rejected", [] { Entry::from_service_provider_code("\xC3\xA9"); });
   result.test_throws("range count 1 rejected", [] { Entry::from_telephone_number_range(tn_range("111", 1)); });
   result.test_no_throw("range count 2 accepted", [] { Entry::from_telephone_number_range(tn_range("111", 2)); });
   result.test_throws("empty list rejected", [] { const TNAuthList unused(std::vector<Entry>{}); });

   const std::vector<Entry> entries = {
      Entry::from_service_provider_code("1001"),
      Entry::from_telephone_number_range(tn_range("2125551000", 1000)),
      Entry::from_telephone_number_range(tn_range("2125552000", 2)),
      Entry::from_telephone_number(tn("2125559999")),
   };

   // Expected bytes produced by the independent encoder in src/tests/data/x509/tnauthlist/generate.py
   const auto expected = Botan::hex_decode(
      "303DA006160431303031A1123010160A32313235353531303030020203E8"
      "A111300F160A32313235353532303030020102A20C160A32313235353539393939");

   Botan::Extensions exts;
   exts.add(std::make_unique<TNAuthList>(entries));
   result.test_bin_eq("encoding", exts.extensions_raw().at(TNAuthList::static_oid()).first, expected);

   std::vector<uint8_t> der;
   Botan::DER_Encoder(der).start_sequence().encode(exts).end_cons();

   Botan::Extensions decoded;
   Botan::BER_Decoder ber(der);
   decoded.decode_from(ber, Botan::Extension_Context::Certificate);
   const auto* tn_auth_list = decoded.get_extension_object_as<TNAuthList>();
   if(result.test_is_true("round trip decoded", tn_auth_list != nullptr) &&
      result.test_sz_eq("round trip entry count", tn_auth_list->entries().size(), entries.size())) {
      const auto& rt = tn_auth_list->entries();
      result.test_str_eq("round trip spc", rt[0].service_provider_code(), "1001");
      result.test_str_eq("round trip range start", rt[1].range().start().to_string(), "2125551000");
      result.test_is_true("round trip range count", rt[1].range().count() == 1000);
      result.test_str_eq("round trip tn", rt[3].number().to_string(), "2125559999");
   }

   // The TNAuthList from the RFC 9118 example certificate, as a bare list
   const auto rfc9118 = TNAuthList::from_der(Botan::hex_decode("3008A006160431323334"));
   if(result.test_sz_eq("from_der entry count", rfc9118.entries().size(), 1)) {
      result.test_str_eq("from_der spc", rfc9118.entries()[0].service_provider_code(), "1234");
   }
   result.test_throws("from_der rejects empty list", [] { TNAuthList::from_der(Botan::hex_decode("3000")); });

   result.end_timer();
   return result;
}

Test::Result test_x509_tn_auth_list_encompasses() {
   Test::Result result("X509 TNAuthList encompasses");
   result.start_timer();

   using Botan::Cert_Extension::TNAuthList;
   using Entry = TNAuthList::Entry;

   const auto list = [](std::vector<Entry> entries) { return TNAuthList(std::move(entries)); };
   const auto range_entry = [](std::string_view start, uint64_t count) {
      return Entry::from_telephone_number_range(tn_range(start, count));
   };
   const auto number_entry = [](std::string_view number) { return Entry::from_telephone_number(tn(number)); };

   // RFC 9060 Section 4.1 permits SPC parents to delegate individual numbers,
   // including those containing '*' or '#'. We trust the issuer's assignment
   // checks because the numbers behind an SPC are not known locally.
   const TNAuthList spc = list({Entry::from_service_provider_code("1001")});
   const TNAuthList special_number = list({number_entry("*67#")});
   result.test_is_true("SPC encompasses a number containing '*' and '#'", spc.encompasses(special_number));
   result.test_is_true("verbatim special number matches", special_number.encompasses(special_number));
   result.test_is_false("without an SPC the special number must match verbatim",
                        list({number_entry("*68#")}).encompasses(special_number));

   const TNAuthList adjacent = list({range_entry("100", 10), range_entry("110", 10)});
   result.test_is_true("adjacent blocks merge", adjacent.encompasses(list({range_entry("105", 10)})));
   result.test_is_true("adjacent blocks cover the full span", adjacent.encompasses(list({range_entry("100", 20)})));
   result.test_is_false("past the merged span", adjacent.encompasses(list({range_entry("100", 21)})));

   const TNAuthList gap = list({range_entry("100", 10), range_entry("111", 10)});
   result.test_is_false("range across a gap", gap.encompasses(list({range_entry("105", 10)})));
   result.test_is_false("number in the gap", gap.encompasses(list({number_entry("110")})));

   const TNAuthList overlapping =
      list({range_entry("100", 10), range_entry("105", 10), number_entry("115"), number_entry("116")});
   result.test_is_true("overlapping blocks and singles merge", overlapping.encompasses(list({range_entry("100", 17)})));
   result.test_is_false("one past the merged span", overlapping.encompasses(list({number_entry("117")})));

   const TNAuthList lengths = list({range_entry("100", 10), range_entry("1000", 10)});
   result.test_is_true("four digit number in the four digit block", lengths.encompasses(list({number_entry("1005")})));
   result.test_is_false("four digit number not in the three digit block",
                        lengths.encompasses(list({number_entry("0105")})));
   result.test_is_false("before the first block", lengths.encompasses(list({number_entry("099")})));
   result.test_is_false("after the last block", lengths.encompasses(list({number_entry("1010")})));

   // Long lists of individual numbers, as a service provider might issue
   std::vector<Entry> many;
   for(size_t i = 0; i != 8192; ++i) {
      many.push_back(number_entry(std::to_string(1000000 + i)));
   }
   const TNAuthList big = list(many);
   result.test_is_true("long list encompasses itself", big.encompasses(big));
   result.test_is_true("long list covers the merged block", big.encompasses(list({range_entry("1000000", 8192)})));
   result.test_is_false("long list rejects the next block", big.encompasses(list({range_entry("1000000", 8193)})));
   many.push_back(number_entry("2000000"));
   result.test_is_false("long list rejects an extra number", big.encompasses(list(many)));

   result.end_timer();
   return result;
}

std::vector<std::string> get_sig_paddings(const std::string& sig_algo, const std::string& hash) {
   if(sig_algo == "RSA") {
      return {
   #if defined(BOTAN_HAS_EMSA_PKCS1)
         "PKCS1v15(" + hash + ")",
   #endif
   #if defined(BOTAN_HAS_PSS)
            "PSS(" + hash + ")",
   #endif
      };
   } else if(sig_algo == "DSA" || sig_algo == "ECDSA" || sig_algo == "ECGDSA" || sig_algo == "ECKCDSA" ||
             sig_algo == "GOST-34.10") {
      return {hash};
   } else if(sig_algo == "Ed25519" || sig_algo == "Ed448") {
      return {"Pure"};
   } else if(sig_algo == "Dilithium" || sig_algo == "ML-DSA") {
      // TODO(Botan4) remove "Dilithium" when Dilithium R3 is dropped
      return {"Randomized"};
   } else if(sig_algo == "HSS-LMS") {
      return {""};
   } else {
      return {};
   }
}

   #if defined(BOTAN_HAS_HSS_LMS) || defined(BOTAN_HAS_XMSS_RFC8391)

/*
* The hash-based signature schemes use hash functions which are otherwise not
* used for certificates; check that they are accepted by default.
*/
Test::Result test_hash_based_sig_default_trusted_hashes(Botan::RandomNumberGenerator& rng) {
   Test::Result result("X509 hash-based signatures with default trusted hashes");

   struct Param_Set {
         std::string algo;
         std::string params;
         std::string hash;
   };

   const std::vector<Param_Set> param_sets = {
      #if defined(BOTAN_HAS_HSS_LMS)
      {"HSS-LMS", "SHAKE-256(256),HW(5,8)", "SHAKE-256(256)"},
      {"HSS-LMS", "SHAKE-256(192),HW(5,8)", "SHAKE-256(192)"},
      {"HSS-LMS", "Truncated(SHA-256,192),HW(5,8)", "Truncated(SHA-256,192)"},
      #endif
      #if defined(BOTAN_HAS_XMSS_RFC8391)
      {"XMSS", "XMSS-SHAKE_10_256", "SHAKE-128(256)"},
      #endif
   };

   const Botan::Path_Validation_Options restrictions;

   for(const auto& param_set : param_sets) {
      if(Botan::HashFunction::create(param_set.hash) == nullptr) {
         continue;
      }

      const auto ca_key = Botan::create_private_key(param_set.algo, rng, param_set.params);
      const auto ca_cert = Botan::X509::create_self_signed_cert(ca_opts(), *ca_key, "", rng);
      const Botan::X509_CA ca(ca_cert, *ca_key, "", rng);

      const auto leaf_key = Botan::create_private_key(param_set.algo, rng, param_set.params);
      const auto req = Botan::X509::create_cert_req(req_opts1(param_set.algo), *leaf_key, "", rng);
      const auto leaf_cert = ca.sign_request(req, rng, from_date(-1, 01, 01), from_date(2, 01, 01));

      const Botan::Certificate_Store_In_Memory store(ca_cert);
      const auto validation = Botan::x509_path_validate(leaf_cert, restrictions, store);
      result.test_is_true(param_set.params + " certificate validates (" + validation.result_string() + ")",
                          validation.successful_validation());
   }

   return result;
}

   #endif

class X509_Cert_Unit_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

         auto& rng = this->rng();

         // TODO(Botan4) remove "Dilithium" when Dilithium R3 is dropped
         const std::string sig_algos[]{"RSA",
                                       "DSA",
                                       "ECDSA",
                                       "ECGDSA",
                                       "ECKCDSA",
                                       "GOST-34.10",
                                       "Ed25519",
                                       "Ed448",
                                       "Dilithium",
                                       "ML-DSA",
                                       "SLH-DSA",
                                       "HSS-LMS"};

         for(const std::string& algo : sig_algos) {
   #if !defined(BOTAN_HAS_EMSA_PKCS1)
            if(algo == "RSA")
               continue;
   #endif

            std::string hash = "SHA-256";

            if(algo == "Ed25519") {
               hash = "SHA-512";
            }
            if(algo == "Ed448") {
               hash = "SHAKE-256(912)";
            }
            // TODO(Botan4) remove "Dilithium" when Dilithium R3 is dropped
            if(algo == "Dilithium" || algo == "ML-DSA") {
               hash = "SHAKE-256(512)";
            }

            const auto key = make_a_private_key(algo, rng);

            if(key == nullptr) {
               continue;
            }

            results.push_back(test_hashes(*key, hash, rng));
            results.push_back(test_valid_constraints(*key, algo));

            Test::Result usage_result("X509 Usage");
            try {
               usage_result.merge(test_usage(*key, algo, hash, rng));
            } catch(std::exception& e) {
               usage_result.test_failure("test_usage " + algo, e.what());
            }
            results.push_back(usage_result);

            for(const auto& padding_scheme : get_sig_paddings(algo, hash)) {
               Test::Result cert_result("X509 Unit");

               try {
                  cert_result.merge(test_x509_cert(*key, algo, padding_scheme, hash, rng));
               } catch(std::exception& e) {
                  cert_result.test_failure("test_x509_cert " + algo, e.what());
               }
               results.push_back(cert_result);

               Test::Result pkcs10_result("PKCS10 extensions");
               try {
                  pkcs10_result.merge(test_pkcs10_ext(*key, padding_scheme, hash, rng));
               } catch(std::exception& e) {
                  pkcs10_result.test_failure("test_pkcs10_ext " + algo, e.what());
               }
               results.push_back(pkcs10_result);

               Test::Result self_issued_result("X509 Self Issued");
               try {
                  self_issued_result.merge(test_self_issued(*key, algo, padding_scheme, hash, rng));
               } catch(std::exception& e) {
                  self_issued_result.test_failure("test_self_issued " + algo, e.what());
               }
               results.push_back(self_issued_result);

               Test::Result extensions_result("X509 Extensions");
               try {
                  extensions_result.merge(test_x509_extensions(*key, algo, padding_scheme, hash, rng));
               } catch(std::exception& e) {
                  extensions_result.test_failure("test_extensions " + algo, e.what());
               }
               results.push_back(extensions_result);

               Test::Result custom_dn_result("X509 Custom DN");
               try {
                  custom_dn_result.merge(test_custom_dn_attr(*key, algo, padding_scheme, hash, rng));
               } catch(std::exception& e) {
                  custom_dn_result.test_failure("test_custom_dn_attr " + algo, e.what());
               }
               results.push_back(custom_dn_result);
            }
         }

         /*
         These are algos which cannot sign but can be included in certs
         */
         // TODO(Botan4) remove "Kyber" when Kyber R3 is dropped
         const std::vector<std::string> enc_algos = {
            "DH", "ECDH", "ElGamal", "Kyber", "ML-KEM", "FrodoKEM", "ClassicMcEliece"};

         for(const std::string& algo : enc_algos) {
            const auto key = make_a_private_key(algo, rng);

            if(key) {
               results.push_back(test_valid_constraints(*key, algo));
            }
         }

   #if defined(BOTAN_TARGET_OS_HAS_FILESYSTEM) && defined(BOTAN_HAS_EMSA_PKCS1) && defined(BOTAN_HAS_EMSA_PSSR) && \
      defined(BOTAN_HAS_RSA)
         Test::Result pad_config_result("X509 Padding Config");
         try {
            pad_config_result.merge(test_padding_config());
         } catch(const std::exception& e) {
            pad_config_result.test_failure("test_padding_config", e.what());
         }
         results.push_back(pad_config_result);
   #endif

   #if defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)
         results.push_back(test_x509_utf8());
         results.push_back(test_x509_subject_key_id_derivation());
         results.push_back(test_x509_serial_decoding());
      #if defined(BOTAN_HAS_ECDSA) && defined(BOTAN_HAS_SHA2_32)
         results.push_back(test_x509_serial_revocation_matching());
         results.push_back(test_x509_crl_unexpected_tag());
         results.push_back(test_x509_tn_auth_list_path_validation());
      #endif
         results.push_back(test_x509_any_key_extended_usage());
         results.push_back(test_x509_bmpstring());
         results.push_back(test_x509_teletex());
         results.push_back(test_crl_dn_name());
         results.push_back(test_rdn_multielement_set_name());
         results.push_back(test_x509_decode_list());
         results.push_back(test_x509_objects_containing_pem());
         results.push_back(test_x509_deprecated_loaders_der_containing_pem());
         results.push_back(test_x509_parse_der_pem());
         results.push_back(test_x509_parse_pem_bundle());
         results.push_back(test_x509_parse_file());
         results.push_back(test_rsa_oaep());
         results.push_back(test_x509_spki_with_signature_oid());
         results.push_back(test_x509_authority_info_access_extension());
         results.push_back(test_x509_ldap_empty_authority_uris());
         results.push_back(test_crl_issuing_distribution_point_extension());
         results.push_back(test_verify_gost2012_cert());
         results.push_back(test_parse_rsa_pss_cert());
         results.push_back(test_x509_tn_auth_list_extension_decode());
   #endif

   #if defined(BOTAN_HAS_HSS_LMS) || defined(BOTAN_HAS_XMSS_RFC8391)
         results.push_back(test_hash_based_sig_default_trusted_hashes(rng));
   #endif

         results.push_back(test_x509_encode_authority_info_access_extension());
         results.push_back(test_x509_tn_auth_list_extension_encode());
         results.push_back(test_x509_tn_auth_list_encompasses());
         results.push_back(test_x509_serial_number_type());
         results.push_back(test_x509_cert_options_string());
         results.push_back(test_x509_extension());
         results.push_back(test_x509_extension_decode_duplicate());
         results.push_back(test_x509_certificate_policies_decode());
         results.push_back(test_x509_wrong_context_certificate_extensions());
         results.push_back(test_x509_wrong_context_crl_extensions());
         results.push_back(test_x509_dates());
         results.push_back(test_cert_status_strings());
         results.push_back(test_x509_uninit());
         results.push_back(test_crl_entry_negative_serial());

         return results;
      }
};

BOTAN_REGISTER_TEST("x509", "x509_unit", X509_Cert_Unit_Tests);

class X509_Cert_Cache_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("X509_Certificate_Cache");

         auto rng = Test::new_rng(__func__);
         const auto key = Botan::create_private_key("ECDSA", *rng, "secp256r1");
         if(!key) {
            result.note_missing("ECDSA/secp256r1");
            return {result};
         }

         // Distinct certificates (same key, different subjects)
         const size_t cache_size = 32;
         const size_t count = cache_size + 16;
         std::vector<std::vector<uint8_t>> encodings;
         for(size_t i = 0; i < count; ++i) {
            const Botan::X509_Cert_Options opts("Cache Test " + std::to_string(i) + "/US");
            encodings.push_back(Botan::X509::create_self_signed_cert(opts, *key, "SHA-256", *rng).BER_encode());
         }

         Botan::X509_Certificate_Cache cache(cache_size);

         // A repeated lookup is served from the cache, i.e. shares the parsed data
         {
            const auto first = cache.find_or_insert(encodings[0]);
            const auto second = cache.find_or_insert(encodings[0]);
            result.test_is_true("repeated lookup shares the parsed certificate",
                                first.certificate_data_sha256().data() == second.certificate_data_sha256().data());
         }

         // Fill the cache to capacity ...
         for(size_t i = 0; i < cache_size; ++i) {
            cache.find_or_insert(encodings[i]);
         }

         // ... then look up pairs of further certificates alternately. Only the
         // first lookup of each may miss; since the least recently used entry is
         // evicted, the two certificates can never evict each other.
         const size_t rounds = 50;
         size_t misses = 0;
         for(size_t p = cache_size; p + 1 < count; p += 2) {
            auto a = cache.find_or_insert(encodings[p]);
            auto b = cache.find_or_insert(encodings[p + 1]);
            for(size_t r = 0; r < rounds; ++r) {
               const auto a2 = cache.find_or_insert(encodings[p]);
               if(a2.certificate_data_sha256().data() != a.certificate_data_sha256().data()) {
                  ++misses;
                  a = a2;
               }
               const auto b2 = cache.find_or_insert(encodings[p + 1]);
               if(b2.certificate_data_sha256().data() != b.certificate_data_sha256().data()) {
                  ++misses;
                  b = b2;
               }
            }
         }
         result.test_sz_eq("alternating lookups after overflow always hit the cache", misses, 0);

         return {result};
      }
};

BOTAN_REGISTER_TEST("x509", "x509_cert_cache", X509_Cert_Cache_Tests);

#endif

}  // namespace

}  // namespace Botan_Tests
