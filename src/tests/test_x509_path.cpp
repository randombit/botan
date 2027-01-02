/*
* (C) 2006,2011,2012,2014,2015 Jack Lloyd
* (C) 2022 René Meusel, Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_X509_CERTIFICATES)
   #include "test_arb_eq.h"
   #include <botan/assert.h>
   #include <botan/ber_dec.h>
   #include <botan/exceptn.h>
   #include <botan/pk_keys.h>
   #include <botan/pkcs10.h>
   #include <botan/rng.h>
   #include <botan/x509_crl.h>
   #include <botan/x509_ext.h>
   #include <botan/x509path.h>
   #include <botan/internal/calendar.h>
   #include <botan/internal/filesystem.h>
   #include <botan/internal/fmt.h>
   #include <botan/internal/parsing.h>

   #if defined(BOTAN_HAS_ECDSA)
      #include <botan/ec_group.h>
   #endif

   #include <algorithm>
   #include <fstream>
   #include <limits>
   #include <map>
   #include <string>
   #include <vector>
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_X509_CERTIFICATES) && defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)

[[maybe_unused]] std::map<std::string, std::string> read_results(const std::string& results_file,
                                                                 const char delim = ':') {
   std::ifstream in(results_file);
   if(!in.good()) {
      throw Test_Error("Failed reading " + results_file);
   }

   std::map<std::string, std::string> m;
   std::string line;
   while(in.good()) {
      std::getline(in, line);
      if(line.empty()) {
         continue;
      }
      if(line[0] == '#') {
         continue;
      }

      std::vector<std::string> parts = split_on(line, delim);

      if(parts.size() != 2) {
         throw Test_Error("Invalid line " + line);
      }

      m[parts[0]] = parts[1];
   }

   return m;
}

[[maybe_unused]] std::vector<Botan::X509_Certificate> load_cert_file(const std::string& filename) {
   std::ifstream in(filename, std::ios::binary);
   const std::vector<uint8_t> contents(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>{});

   if(!contents.empty() && contents[0] == 0x30) {
      std::vector<Botan::X509_Certificate> certs;
      Botan::BER_Decoder dec(contents, Botan::BER_Decoder::Limits::DER());
      while(dec.more_items()) {
         Botan::X509_Certificate cert;
         dec.decode(cert);
         certs.push_back(std::move(cert));
      }
      return certs;
   }

   return Botan::X509_Certificate::parse_pem_bundle(std::string(contents.begin(), contents.end()));
}

[[maybe_unused]] std::set<Botan::Certificate_Status_Code> flatten(const Botan::CertificatePathStatusCodes& codes) {
   std::set<Botan::Certificate_Status_Code> result;

   for(const auto& statuses : codes) {
      result.insert(statuses.begin(), statuses.end());
   }

   return result;
}

// Accepts the 1024 bit RSA keys and SHA-1 signatures of the older test suites
[[maybe_unused]] Botan::Path_Validation_Options legacy_rsa_sha1_options() {
   return Botan::Path_Validation_Options().with_accepted_key_algorithm("RSA", 1024).with_trusted_hash("SHA-1");
}

[[maybe_unused]] std::vector<Botan::Path_Validation_Options> options_to_test(
   const Botan::Path_Validation_Options& options) {
   return {options, options.with_non_self_signed_trust_anchors()};
}

// The default policy, except that signatures created by the key of one certificate are refused
class Policy_Rejecting_Key final : public Botan::Path_Validation_Policy {
   public:
      explicit Policy_Rejecting_Key(const Botan::X509_Certificate& cert) :
            m_rejected_key(cert.subject_public_key()->subject_public_key()) {}

      bool key_is_acceptable(const Botan::Public_Key& key) const override {
         return key.subject_public_key() != m_rejected_key && Path_Validation_Policy::key_is_acceptable(key);
      }

   private:
      std::vector<uint8_t> m_rejected_key;
};

// The default policy, except that exactly the named hashes are trusted
class Policy_Trusting_Hashes final : public Botan::Path_Validation_Policy {
   public:
      explicit Policy_Trusting_Hashes(std::set<std::string> hashes) : m_hashes(std::move(hashes)) {}

      bool hash_is_trusted(std::string_view hash_name) const override {
         return m_hashes.contains(std::string(hash_name));
      }

   private:
      std::set<std::string> m_hashes;
};

// The default policy, except that revocation information is required for all certificates
class Policy_Requiring_Revocation_Info final : public Botan::Path_Validation_Policy {
   public:
      bool require_revocation_information() const override { return true; }

      bool ocsp_all_intermediates() const override { return true; }
};

   #if defined(BOTAN_HAS_RSA) && defined(BOTAN_HAS_EMSA_PKCS1)

class X509test_Path_Validation_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;
         for(const auto& restrictions : options_to_test(legacy_rsa_sha1_options())) {
            auto partial_res = run_with_restrictions(restrictions);
            results.insert(results.end(), partial_res.begin(), partial_res.end());
         }
         return results;
      }

   private:
      std::vector<Test::Result> run_with_restrictions(const Botan::Path_Validation_Options& restrictions) {
         std::vector<Test::Result> results;

         // Test certs generated by https://github.com/yymax/x509test
         const auto root = Botan::X509_Certificate::parse_file(Test::data_file("x509/x509test/root.pem"));
         Botan::Certificate_Store_In_Memory trusted;
         trusted.add_certificate(root);

         const auto validation_time = Botan::calendar_point(2016, 10, 21, 4, 20, 0).to_std_timepoint();

         for(const auto& [filename, expected_result] : read_results(Test::data_file("x509/x509test/expected.txt"))) {
            Test::Result result("X509test path validation");
            result.start_timer();

            const std::vector<Botan::X509_Certificate> certs =
               load_cert_file(Test::data_file("x509/x509test/" + filename));

            if(certs.empty()) {
               throw Test_Error("Failed to read certs from " + filename);
            }

            Botan::Path_Validation_Result path_result = Botan::x509_path_validate(
               certs, restrictions, trusted, "www.tls.test", Botan::Usage_Type::TLS_SERVER_AUTH, validation_time);

            if(path_result.successful_validation() && path_result.trust_root() != root) {
               path_result = Botan::Path_Validation_Result(Botan::Certificate_Status_Code::CANNOT_ESTABLISH_TRUST);
            }

            result.test_str_eq("test " + filename, path_result.result_string(), expected_result);
            result.test_str_eq("test no warnings string", path_result.warnings_string(), "");
            result.test_is_true("test no warnings", path_result.no_warnings());
            result.end_timer();
            results.push_back(result);
         }

         // test softfail
         {
            Test::Result result("X509test path validation softfail");
            result.start_timer();

            // this certificate must not have a OCSP URL
            const std::string filename = "ValidAltName.pem";
            const std::vector<Botan::X509_Certificate> certs =
               load_cert_file(Test::data_file("x509/x509test/" + filename));
            if(certs.empty()) {
               throw Test_Error("Failed to read certs from " + filename);
            }

            Botan::Path_Validation_Result path_result =
               Botan::x509_path_validate(certs,
                                         restrictions,
                                         trusted,
                                         "www.tls.test",
                                         Botan::Usage_Type::TLS_SERVER_AUTH,
                                         validation_time,
                                         /* activate check_ocsp_online */ std::chrono::milliseconds(1000),
                                         {});

            if(path_result.successful_validation() && path_result.trust_root() != root) {
               path_result = Botan::Path_Validation_Result(Botan::Certificate_Status_Code::CANNOT_ESTABLISH_TRUST);
            }

            // certificate verification succeed even if no OCSP URL (softfail)
            result.test_is_true("test success", path_result.successful_validation());
            result.test_str_eq("test " + filename, path_result.result_string(), "Verified");
      #if defined(BOTAN_TARGET_OS_HAS_THREADS) && defined(BOTAN_HAS_HTTP_UTIL)
            // if softfail, there is warnings
            result.test_is_true("test warnings", !path_result.no_warnings());
            result.test_str_eq("test warnings string", path_result.warnings_string(), "[0] OCSP URL not available");
      #else
            result.test_is_true("test warnings", !path_result.no_warnings());
            result.test_str_eq("test warnings string",
                               path_result.warnings_string(),
                               "[0] OCSP requests not available, no HTTP support compiled in");
      #endif
            result.end_timer();
            results.push_back(result);
         }

         return results;
      }
};

BOTAN_REGISTER_TEST("x509", "x509_path_x509test", X509test_Path_Validation_Tests);

class NIST_Path_Validation_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override;

   private:
      std::vector<Test::Result> run_with_restrictions(const Botan::Path_Validation_Options& restrictions);
};

std::vector<Test::Result> NIST_Path_Validation_Tests::run() {
   std::vector<Test::Result> results;
   const auto options =
      legacy_rsa_sha1_options().with_required_revocation_information().with_ocsp_for_all_intermediates();
   for(const auto& restrictions : options_to_test(options)) {
      auto partial_res = run_with_restrictions(restrictions);
      results.insert(results.end(), partial_res.begin(), partial_res.end());
   }
   return results;
}

std::vector<Test::Result> NIST_Path_Validation_Tests::run_with_restrictions(
   const Botan::Path_Validation_Options& restrictions) {
   if(Botan::has_filesystem_impl() == false) {
      return {Test::Result::Note("NIST path validation", "Skipping due to missing filesystem access")};
   }

   std::vector<Test::Result> results;

   /**
   * Code to run the X.509v3 processing tests described in "Conformance
   *  Testing of Relying Party Client Certificate Path Processing Logic",
   *  which is available on NIST's web site.
   *
   * https://csrc.nist.gov/projects/pki-testing/x-509-path-validation-test-suite
   *
   * Known Failures/Problems:
   *  - Policy extensions are not implemented, so we skip tests #34-#53.
   *  - Tests #75 and #76 are skipped as they make use of relatively
   *    obscure CRL extensions which are not supported.
   */
   const std::map<std::string, std::string> expected = read_results(Test::data_file("x509/nist/expected.txt"));

   const auto root_cert = Botan::X509_Certificate::parse_file(Test::data_file("x509/nist/root.crt"));
   const auto root_crl = Botan::X509_CRL::parse_file(Test::data_file("x509/nist/root.crl"));

   const auto validation_time = Botan::calendar_point(2018, 4, 1, 9, 30, 33).to_std_timepoint();

   for(const auto& [test_name, expected_result] : expected) {
      Test::Result result("NIST path validation");
      result.start_timer();

      try {
         const auto all_files = Test::files_in_data_dir("x509/nist/" + test_name);

         Botan::Certificate_Store_In_Memory store;
         store.add_certificate(root_cert);
         store.add_crl(root_crl);

         std::vector<Botan::X509_Certificate> end_certs = {
            Botan::X509_Certificate::parse_file(Test::data_file("x509/nist/" + test_name + "/end.crt"))};

         for(const auto& file : all_files) {
            if(file.ends_with(".crt") && file != "end.crt") {
               end_certs.push_back(Botan::X509_Certificate::parse_file(file));
            } else if(file.ends_with(".crl")) {
               store.add_crl(Botan::X509_CRL::parse_file(file));
            }
         }

         const Botan::Path_Validation_Result validation_result = Botan::x509_path_validate(
            end_certs, restrictions, store, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

         result.test_str_eq(test_name + " path validation result", validation_result.result_string(), expected_result);
      } catch(std::exception& e) {
         result.test_failure(test_name, e.what());
      }

      result.end_timer();
      results.push_back(result);
   }

   return results;
}

BOTAN_REGISTER_TEST("x509", "x509_path_nist", NIST_Path_Validation_Tests);

class Extended_Path_Validation_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override;
};

std::vector<Test::Result> Extended_Path_Validation_Tests::run() {
   if(Botan::has_filesystem_impl() == false) {
      return {Test::Result::Note("Extended x509 path validation", "Skipping due to missing filesystem access")};
   }

   std::vector<Test::Result> results;

   const auto validation_time = Botan::calendar_point(2017, 9, 1, 9, 30, 33).to_std_timepoint();

   for(const auto& [test_name, expected_result] : read_results(Test::data_file("x509/extended/expected.txt"))) {
      Test::Result result("Extended X509 path validation");
      result.start_timer();

      const auto all_files = Test::files_in_data_dir("x509/extended/" + test_name);

      Botan::Certificate_Store_In_Memory store;

      for(const auto& file : all_files) {
         if(file.ends_with(".crt") && file != "end.crt") {
            store.add_certificate(Botan::X509_Certificate::parse_file(file));
         }
      }

      const auto end_user =
         Botan::X509_Certificate::parse_file(Test::data_file("x509/extended/" + test_name + "/end.crt"));

      const Botan::Path_Validation_Options restrictions;
      const Botan::Path_Validation_Result validation_result =
         Botan::x509_path_validate(end_user, restrictions, store, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

      result.test_str_eq(test_name + " path validation result", validation_result.result_string(), expected_result);

      result.end_timer();
      results.push_back(result);
   }

   return results;
}

BOTAN_REGISTER_TEST("x509", "x509_path_extended", Extended_Path_Validation_Tests);

      #if defined(BOTAN_HAS_PSS)

class PSS_Path_Validation_Tests : public Test {
   public:
      std::vector<Test::Result> run() override;
};

std::vector<Test::Result> PSS_Path_Validation_Tests::run() {
   if(Botan::has_filesystem_impl() == false) {
      return {Test::Result::Note("RSA-PSS X509 signature validation", "Skipping due to missing filesystem access")};
   }

   std::vector<Test::Result> results;

   const auto validation_times = read_results(Test::data_file("x509/pss_certs/validation_times.txt"));

   auto validation_times_iter = validation_times.begin();

   for(const auto& [test_name, expected_result] : read_results(Test::data_file("x509/pss_certs/expected.txt"))) {
      Test::Result result("RSA-PSS X509 signature validation");
      result.start_timer();

      const auto all_files = Test::files_in_data_dir("x509/pss_certs/" + test_name);

      std::optional<Botan::X509_CRL> crl;
      std::optional<Botan::X509_Certificate> end;
      std::optional<Botan::X509_Certificate> root;
      Botan::Certificate_Store_In_Memory store;
      std::optional<Botan::PKCS10_Request> csr;

      const auto validation_year = Botan::parse_u32((validation_times_iter++)->second);
      if(!validation_year) {
         throw Test_Error("Invalid validation year for PSS path validation test " + test_name);
      }

      const auto validation_time = Botan::calendar_point(*validation_year, 1, 1, 0, 0, 0).to_std_timepoint();

      for(const auto& file : all_files) {
         if(file.find("end.crt") != std::string::npos) {
            // Some of these files also hold the CA certificate, after the end entity
            end = load_cert_file(file).front();
         } else if(file.find("root.crt") != std::string::npos) {
            root = Botan::X509_Certificate::parse_file(file);
            store.add_certificate(*root);
         } else if(file.ends_with(".crl")) {
            crl = Botan::X509_CRL::parse_file(file);
         } else if(file.ends_with(".csr")) {
            csr = Botan::PKCS10_Request::parse_file(file);
         }
      }

      if(end && crl && root) {
         // CRL test
         const std::vector<Botan::X509_Certificate> cert_path = {*end, *root};
         const std::vector<std::optional<Botan::X509_CRL>> crls = {crl};
         const auto restrictions = Botan::Path_Validation_Options().with_trusted_hash("SHA-1");  // SHA-1 is used
         const auto crl_status = Botan::PKIX::check_crl(cert_path, crls, validation_time, restrictions);

         result.test_str_eq(test_name + " check_crl result",
                            Botan::Path_Validation_Result::status_string(Botan::PKIX::overall_status(crl_status)),
                            expected_result);
      } else if(end && root) {
         // CRT chain test

         const auto restrictions = Botan::Path_Validation_Options().with_trusted_hash("SHA-1");  // SHA-1 is used

         const Botan::Path_Validation_Result validation_result =
            Botan::x509_path_validate(*end, restrictions, store, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

         result.test_str_eq(test_name + " path validation result", validation_result.result_string(), expected_result);
      } else if(end && !root) {
         // CRT self signed test
         const auto pubkey = end->subject_public_key();
         const bool accept = expected_result == "Verified";
         result.test_bool_eq(test_name + " verify signature", end->check_signature(*pubkey), accept);
      } else if(csr) {
         // PKCS#10 Request test
         const auto pubkey = csr->subject_public_key();
         const bool accept = expected_result == "Verified";
         result.test_bool_eq(test_name + " verify signature", csr->check_signature(*pubkey), accept);
      }

      result.end_timer();
      results.push_back(result);
   }

   return results;
}

BOTAN_REGISTER_TEST("x509", "x509_path_rsa_pss", PSS_Path_Validation_Tests);

      #endif

class Validate_V1Cert_Test final : public Test {
   public:
      std::vector<Test::Result> run() override;
};

std::vector<Test::Result> Validate_V1Cert_Test::run() {
   if(Botan::has_filesystem_impl() == false) {
      return {Test::Result::Note("BSI path validation", "Skipping due to missing filesystem access")};
   }

   const std::vector<Test::Result> results;

   const std::string root_crt = Test::data_file("x509/misc/v1ca/root.pem");
   const std::string int_crt = Test::data_file("x509/misc/v1ca/int.pem");
   const std::string ee_crt = Test::data_file("x509/misc/v1ca/ee.pem");

   const auto validation_time = Botan::calendar_point(2019, 4, 19, 23, 0, 0).to_std_timepoint();

   const auto root = Botan::X509_Certificate::parse_file(root_crt);
   const auto intermediate = Botan::X509_Certificate::parse_file(int_crt);
   const auto ee_cert = Botan::X509_Certificate::parse_file(ee_crt);

   Botan::Certificate_Store_In_Memory trusted;
   trusted.add_certificate(root);

   const std::vector<Botan::X509_Certificate> chain = {ee_cert, intermediate};

   const Botan::Path_Validation_Options restrictions;
   const Botan::Path_Validation_Result validation_result =
      Botan::x509_path_validate(chain, restrictions, trusted, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

   Test::Result result("Verifying using v1 certificate");
   result.test_str_eq("Path validation result", validation_result.result_string(), "Verified");

   const Botan::Certificate_Store_In_Memory empty;

   const std::vector<Botan::X509_Certificate> new_chain = {ee_cert, intermediate, root};

   const Botan::Path_Validation_Result validation_result2 =
      Botan::x509_path_validate(new_chain, restrictions, empty, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

   result.test_str_eq("Path validation result", validation_result2.result_string(), "Cannot establish trust");

   return {result};
}

BOTAN_REGISTER_TEST("x509", "x509_v1_ca", Validate_V1Cert_Test);

class Validate_V2Uid_in_V1_Test final : public Test {
   public:
      std::vector<Test::Result> run() override;
};

std::vector<Test::Result> Validate_V2Uid_in_V1_Test::run() {
   if(Botan::has_filesystem_impl() == false) {
      return {Test::Result::Note("Path validation", "Skipping due to missing filesystem access")};
   }

   const std::vector<Test::Result> results;

   const std::string root_crt = Test::data_file("x509/v2-in-v1/root.pem");
   const std::string int_crt = Test::data_file("x509/v2-in-v1/int.pem");
   const std::string ee_crt = Test::data_file("x509/v2-in-v1/leaf.pem");

   const auto validation_time = Botan::calendar_point(2020, 1, 1, 1, 0, 0).to_std_timepoint();

   const auto root = Botan::X509_Certificate::parse_file(root_crt);
   const auto intermediate = Botan::X509_Certificate::parse_file(int_crt);
   const auto ee_cert = Botan::X509_Certificate::parse_file(ee_crt);

   Botan::Certificate_Store_In_Memory trusted;
   trusted.add_certificate(root);

   const std::vector<Botan::X509_Certificate> chain = {ee_cert, intermediate};

   const Botan::Path_Validation_Options restrictions;
   const Botan::Path_Validation_Result validation_result =
      Botan::x509_path_validate(chain, restrictions, trusted, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

   Test::Result result("Verifying v1 certificate using v2 uid fields");
   result.test_is_false("Path validation failed", validation_result.successful_validation());
   result.test_str_eq(
      "Path validation result", validation_result.result_string(), "Encountered v2 identifiers in v1 certificate");

   return {result};
}

BOTAN_REGISTER_TEST("x509", "x509_v2uid_in_v1", Validate_V2Uid_in_V1_Test);

class Validate_NoRevAvail_Test final : public Test {
   public:
      std::vector<Test::Result> run() override;
};

std::vector<Test::Result> Validate_NoRevAvail_Test::run() {
   if(Botan::has_filesystem_impl() == false) {
      return {Test::Result::Note("Path validation", "Skipping due to missing filesystem access")};
   }

   const std::string root_crt = Test::data_file("x509/short_lived/root.pem");
   const std::string int_crt = Test::data_file("x509/short_lived/int.pem");
   const std::string ee_crt = Test::data_file("x509/short_lived/leaf.pem");

   // Leaf is valid Mar 23 12:02:41 - Mar 24 12:02:40 2026 UTC
   const auto validation_time = Botan::calendar_point(2026, 3, 23, 13, 0, 0).to_std_timepoint();

   const auto root = Botan::X509_Certificate::parse_file(root_crt);
   const auto intermediate = Botan::X509_Certificate::parse_file(int_crt);
   const auto ee_cert = Botan::X509_Certificate::parse_file(ee_crt);

   Botan::Certificate_Store_In_Memory trusted;
   trusted.add_certificate(root);

   const std::vector<Botan::X509_Certificate> chain = {ee_cert, intermediate};

   Test::Result result("RFC 9608 noRevAvail extension");

   const auto* nra = ee_cert.v3_extensions().get_extension_object_as<Botan::Cert_Extension::NoRevocationAvailable>();
   result.test_not_null("leaf cert has noRevAvail extension", nra);
   result.test_is_true(
      "noRevAvail is not critical",
      !ee_cert.v3_extensions().critical_extension_set(Botan::Cert_Extension::NoRevocationAvailable::static_oid()));

   const Botan::Path_Validation_Options default_restrictions;
   const Botan::Path_Validation_Result default_result = Botan::x509_path_validate(
      chain, default_restrictions, trusted, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

   result.test_is_true("Default path validation succeeds", default_result.successful_validation());

   // require_revocation_information=true: still passes because noRevAvail says to skip the check
   const auto require_rev_restrictions = Botan::Path_Validation_Options().with_required_revocation_information();
   const Botan::Path_Validation_Result require_rev_result = Botan::x509_path_validate(
      chain, require_rev_restrictions, trusted, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

   result.test_is_true("Path validation skips revocation when noRevAvail present",
                       require_rev_result.successful_validation());
   result.test_str_eq("Path validation result", require_rev_result.result_string(), "Verified");

   return {result};
}

BOTAN_REGISTER_TEST("x509", "x509_no_rev_avail", Validate_NoRevAvail_Test);

class Cross_Signed_Mesh_Path_Test final : public Test {
   public:
      std::vector<Test::Result> run() override;
};

std::vector<Test::Result> Cross_Signed_Mesh_Path_Test::run() {
   if(Botan::has_filesystem_impl() == false) {
      return {Test::Result::Note("Path validation", "Skipping due to missing filesystem access")};
   }

   Test::Result result("X509 cross-signed mesh path building");

   /*
   * Roots A, B, C are mutually cross-signed (six cross certificates), so
   * many valid paths exist from the leaf to the trusted self-signed Root A.
   * Since the trusted root issued the intermediate directly, path building
   * should return the minimal path leaf -> A1 -> Root A rather than one
   * winding through the cross-signatures.
   */
   const auto root = Botan::X509_Certificate::parse_file(Test::data_file("x509/cross_signed_mesh/root_a.pem"));

   std::vector<Botan::X509_Certificate> chain;
   chain.push_back(Botan::X509_Certificate::parse_file(Test::data_file("x509/cross_signed_mesh/leaf.pem")));
   chain.push_back(Botan::X509_Certificate::parse_file(Test::data_file("x509/cross_signed_mesh/int_a1.pem")));
   for(const std::string cross : {"a_by_b", "a_by_c", "b_by_a", "b_by_c", "c_by_a", "c_by_b"}) {
      chain.push_back(
         Botan::X509_Certificate::parse_file(Test::data_file("x509/cross_signed_mesh/cross_" + cross + ".pem")));
   }

   const auto validation_time = Botan::calendar_point(2030, 1, 1, 0, 0, 0).to_std_timepoint();

   Botan::Certificate_Store_In_Memory trusted;
   trusted.add_certificate(root);

   const auto restrictions = Botan::Path_Validation_Options().with_accepted_key_algorithm("ECDSA", 256);
   const Botan::Path_Validation_Result path_result = Botan::x509_path_validate(
      chain, restrictions, trusted, "mesh.example.com", Botan::Usage_Type::UNSPECIFIED, validation_time);

   result.test_is_true("Cross-signed mesh validates", path_result.successful_validation());

   if(path_result.successful_validation()) {
      result.test_sz_eq("Validated path is minimal", path_result.cert_path().size(), 3);
      result.test_is_true("Path ends at the trust anchor", path_result.trust_root() == root);
   }

   return {result};
}

BOTAN_REGISTER_TEST("x509", "x509_path_cross_signed_mesh", Cross_Signed_Mesh_Path_Test);

class Future_Dates_Path_Test final : public Test {
   public:
      std::vector<Test::Result> run() override;
};

std::vector<Test::Result> Future_Dates_Path_Test::run() {
   if(Botan::has_filesystem_impl() == false) {
      return {Test::Result::Note("Path validation", "Skipping due to missing filesystem access")};
   }

   Test::Result result("X509 far future date handling");

   /*
   * The issuing CA uses the RFC 5280 99991231235959Z notAfter sentinel and the
   * leaf is valid only during the year 2981, exercising decoding of GeneralizedTime
   * values at the top of the representable range and well past 2050.
   *
   * The leaf potentially can't be validated, if std::chrono::system_clock::time_point
   * cannot represent year 2981, which is the case for libstdc++
   */
   const auto ca = Botan::X509_Certificate::parse_file(Test::data_file("x509/future_dates/ca.pem"));
   const auto leaf = Botan::X509_Certificate::parse_file(Test::data_file("x509/future_dates/leaf.pem"));

   result.test_str_eq("CA notAfter is the 9999 sentinel", ca.not_after().to_string(), "99991231235959Z");
   result.test_str_eq("CA notAfter readable form", ca.not_after().readable_string(), "9999/12/31 23:59:59 UTC");
   result.test_str_eq("Leaf notBefore is in 2981", leaf.not_before().to_string(), "29810101000000Z");
   result.test_str_eq("Leaf notAfter is in 2981", leaf.not_after().to_string(), "29811231235959Z");

   // The chain is structurally sound: the leaf signature verifies under the CA key
   const auto ca_key = ca.subject_public_key();
   result.test_is_true("Leaf is signed by the CA", leaf.check_signature(*ca_key));
   result.test_is_true("CA is self-signed", ca.is_self_signed());

   Botan::Certificate_Store_In_Memory trusted;
   trusted.add_certificate(ca);

   const std::vector<Botan::X509_Certificate> chain = {leaf};

   // At a present-day reference time the CA (notAfter 9999) is current, so path
   // validation fails specifically because the leaf is not yet valid, confirming
   // the sentinel notAfter is decoded and compared as a valid future date.
   const auto validation_time = Botan::calendar_point(2026, 1, 1, 0, 0, 0).to_std_timepoint();

   const auto restrictions = Botan::Path_Validation_Options().with_accepted_key_algorithm("ECDSA", 256);
   const Botan::Path_Validation_Result path_result = Botan::x509_path_validate(
      chain, restrictions, trusted, "future.example.com", Botan::Usage_Type::UNSPECIFIED, validation_time);

   result.test_is_true("Leaf is not yet valid at present", !path_result.successful_validation());
   result.test_str_eq(
      "Validation fails on the leaf, not the 9999 CA", path_result.result_string(), "Certificate is not yet valid");

   return {result};
}

BOTAN_REGISTER_TEST("x509", "x509_path_future_dates", Future_Dates_Path_Test);

class Validate_Invalid_OCSP_NoCheck_Test final : public Test {
   public:
      std::vector<Test::Result> run() override;
};

std::vector<Test::Result> Validate_Invalid_OCSP_NoCheck_Test::run() {
   if(Botan::has_filesystem_impl() == false) {
      return {Test::Result::Note("Path validation", "Skipping due to missing filesystem access")};
   }

   Test::Result result("Invalid use of OCSP nocheck extension");

   const std::string root_crt = Test::data_file("x509/invalid_ocsp_nocheck/root.pem");
   const std::string ee_crt = Test::data_file("x509/invalid_ocsp_nocheck/leaf.pem");

   const auto validation_time = Botan::calendar_point(2026, 5, 19, 4, 58, 33).to_std_timepoint();

   const auto root = Botan::X509_Certificate::parse_file(root_crt);
   const auto ee_cert = Botan::X509_Certificate::parse_file(ee_crt);

   Botan::Certificate_Store_In_Memory trusted;
   trusted.add_certificate(root);

   const std::vector<Botan::X509_Certificate> chain = {ee_cert};

   const auto ocsp_nocheck_oid = Botan::OID::from_name("PKIX.OCSP.NoCheck").value();
   result.test_is_true("leaf has OCSP nocheck extension", ee_cert.v3_extensions().extension_set(ocsp_nocheck_oid));
   result.test_is_false("leaf is not an OCSP responder", ee_cert.allowed_usage(Botan::Usage_Type::OCSP_RESPONDER));

   const auto restrictions = Botan::Path_Validation_Options().with_accepted_key_algorithm("ECDSA", 256);
   const Botan::Path_Validation_Result validation_result =
      Botan::x509_path_validate(chain, restrictions, trusted, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

   result.test_is_false("Path validation failed", validation_result.successful_validation());
   result.test_enum_eq("Result code is INVALID_OCSP_NOCHECK",
                       validation_result.result(),
                       Botan::Certificate_Status_Code::INVALID_OCSP_NOCHECK);
   result.test_str_eq(
      "Path validation result string", validation_result.result_string(), "Invalid use of OCSP NoCheck extension");

   return {result};
}

BOTAN_REGISTER_TEST("x509", "x509_invalid_ocsp_nocheck", Validate_Invalid_OCSP_NoCheck_Test);

class Validate_Name_Constraint_CaseInsensitive final : public Test {
   public:
      std::vector<Test::Result> run() override;
};

std::vector<Test::Result> Validate_Name_Constraint_CaseInsensitive::run() {
   if(Botan::has_filesystem_impl() == false) {
      return {Test::Result::Note("Path validation", "Skipping due to missing filesystem access")};
   }

   const std::vector<Test::Result> results;

   const std::string root_crt = Test::data_file("x509/misc/name_constraint_ci/root.pem");
   const std::string int_crt = Test::data_file("x509/misc/name_constraint_ci/int.pem");
   const std::string ee_crt = Test::data_file("x509/misc/name_constraint_ci/leaf.pem");

   const auto validation_time = Botan::calendar_point(2021, 5, 8, 1, 0, 0).to_std_timepoint();

   const auto root = Botan::X509_Certificate::parse_file(root_crt);
   const auto intermediate = Botan::X509_Certificate::parse_file(int_crt);
   const auto ee_cert = Botan::X509_Certificate::parse_file(ee_crt);

   Botan::Certificate_Store_In_Memory trusted;
   trusted.add_certificate(root);

   const std::vector<Botan::X509_Certificate> chain = {ee_cert, intermediate};

   const Botan::Path_Validation_Options restrictions;
   const Botan::Path_Validation_Result validation_result =
      Botan::x509_path_validate(chain, restrictions, trusted, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

   Test::Result result("DNS name constraints are case insensitive");
   result.test_is_true("Path validation succeeded", validation_result.successful_validation());

   return {result};
}

BOTAN_REGISTER_TEST("x509", "x509_name_constraint_ci", Validate_Name_Constraint_CaseInsensitive);

class Validate_Name_Constraint_NoCheckSelf final : public Test {
   public:
      std::vector<Test::Result> run() override;
};

std::vector<Test::Result> Validate_Name_Constraint_NoCheckSelf::run() {
   if(Botan::has_filesystem_impl() == false) {
      return {Test::Result::Note("Path validation", "Skipping due to missing filesystem access")};
   }

   const std::vector<Test::Result> results;

   const std::string root_crt = Test::data_file("x509/misc/nc_skip_self/root.pem");
   const std::string int_crt = Test::data_file("x509/misc/nc_skip_self/int.pem");
   const std::string ee_crt = Test::data_file("x509/misc/nc_skip_self/leaf.pem");

   const auto validation_time = Botan::calendar_point(2021, 5, 8, 1, 0, 0).to_std_timepoint();

   const auto root = Botan::X509_Certificate::parse_file(root_crt);
   const auto intermediate = Botan::X509_Certificate::parse_file(int_crt);
   const auto ee_cert = Botan::X509_Certificate::parse_file(ee_crt);

   Botan::Certificate_Store_In_Memory trusted;
   trusted.add_certificate(root);

   const std::vector<Botan::X509_Certificate> chain = {ee_cert, intermediate};

   const Botan::Path_Validation_Options restrictions;
   const Botan::Path_Validation_Result validation_result =
      Botan::x509_path_validate(chain, restrictions, trusted, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

   Test::Result result("Name constraints do not apply to the certificate which includes them");
   result.test_is_true("Path validation succeeded", validation_result.successful_validation());

   return {result};
}

BOTAN_REGISTER_TEST("x509", "x509_name_constraint_no_check_self", Validate_Name_Constraint_NoCheckSelf);

class Root_Cert_Time_Check_Test final : public Test {
   public:
      std::vector<Test::Result> run() override {
         if(Botan::has_filesystem_impl() == false) {
            return {Test::Result::Note("Path validation", "Skipping due to missing filesystem access")};
         }

         const std::string trusted_root_crt = Test::data_file("x509/misc/root_cert_time_check/root.crt");
         const std::string leaf_crt = Test::data_file("x509/misc/root_cert_time_check/leaf.crt");

         const auto trusted_root_cert = Botan::X509_Certificate::parse_file(trusted_root_crt);
         const auto leaf_cert = Botan::X509_Certificate::parse_file(leaf_crt);

         Botan::Certificate_Store_In_Memory trusted;
         trusted.add_certificate(trusted_root_cert);

         const std::vector<Botan::X509_Certificate> chain = {leaf_cert};

         Test::Result result("Root cert time check");

         const auto assert_path_validation_result = [&](std::string_view descr,
                                                        bool ignore_trusted_root_time_range,
                                                        uint32_t year,
                                                        Botan::Certificate_Status_Code exp_status,
                                                        std::optional<Botan::Certificate_Status_Code> exp_warning =
                                                           std::nullopt) {
            const auto restrictions =
               Botan::Path_Validation_Options().with_ignored_trusted_root_time_range(ignore_trusted_root_time_range);

            const Botan::Path_Validation_Result validation_result =
               Botan::x509_path_validate(chain,
                                         restrictions,
                                         trusted,
                                         "",
                                         Botan::Usage_Type::UNSPECIFIED,
                                         Botan::calendar_point(year, 1, 1, 1, 0, 0).to_std_timepoint());
            const std::string descr_str = Botan::fmt(
               "Root cert validity range {}: {}", ignore_trusted_root_time_range ? "ignored" : "checked", descr);

            result.test_enum_eq(descr_str, validation_result.result(), exp_status);
            const auto warnings = validation_result.warnings();
            BOTAN_ASSERT_NOMSG(warnings.size() == 2);
            result.test_is_true("No warning for leaf cert", warnings.at(0).empty());
            if(exp_warning) {
               result.test_is_true("Warning for root cert",
                                   warnings.at(1).size() == 1 && warnings.at(1).contains(*exp_warning));
            } else {
               result.test_is_true("No warning for root cert", warnings.at(1).empty());
            }
         };
         // (Trusted) root cert validity range: 2022-2028
         // Leaf cert validity range: 2020-2030

         // Trusted root time range is checked
         assert_path_validation_result(
            "Root and leaf certs in validity range", false, 2025, Botan::Certificate_Status_Code::OK);
         assert_path_validation_result(
            "Root and leaf certs are expired", false, 2031, Botan::Certificate_Status_Code::CERT_HAS_EXPIRED);
         assert_path_validation_result(
            "Root and leaf certs are not yet valid", false, 2019, Botan::Certificate_Status_Code::CERT_NOT_YET_VALID);
         assert_path_validation_result(
            "Root cert is expired, leaf cert not", false, 2029, Botan::Certificate_Status_Code::CERT_HAS_EXPIRED);
         assert_path_validation_result("Root cert is not yet valid, leaf cert is",
                                       false,
                                       2021,
                                       Botan::Certificate_Status_Code::CERT_NOT_YET_VALID);

         // Trusted root time range is ignored
         assert_path_validation_result(
            "Root and leaf certs in validity range", true, 2025, Botan::Certificate_Status_Code::OK);
         assert_path_validation_result("Root and leaf certs are expired",
                                       true,
                                       2031,
                                       Botan::Certificate_Status_Code::CERT_HAS_EXPIRED,
                                       Botan::Certificate_Status_Code::TRUSTED_CERT_HAS_EXPIRED);
         assert_path_validation_result("Root and leaf certs are not yet valid",
                                       true,
                                       2019,
                                       Botan::Certificate_Status_Code::CERT_NOT_YET_VALID,
                                       Botan::Certificate_Status_Code::TRUSTED_CERT_NOT_YET_VALID);
         assert_path_validation_result("Root cert is expired, leaf cert not",
                                       true,
                                       2029,
                                       Botan::Certificate_Status_Code::OK,
                                       Botan::Certificate_Status_Code::TRUSTED_CERT_HAS_EXPIRED);
         assert_path_validation_result("Root cert is not yet valid, leaf cert is",
                                       true,
                                       2021,
                                       Botan::Certificate_Status_Code::OK,
                                       Botan::Certificate_Status_Code::TRUSTED_CERT_NOT_YET_VALID);

         return {result};
      }
};

BOTAN_REGISTER_TEST("x509", "x509_root_cert_time_check", Root_Cert_Time_Check_Test);

class Non_Self_Signed_Trust_Anchors_Test final : public Test {
   private:
      using Cert_Path = std::vector<Botan::X509_Certificate>;

      std::vector<Botan::X509_Certificate> get_valid_cert_chain() {
         // Test certs generated by https://github.com/yymax/x509test
         const std::string valid_chain_pem = "x509/x509test/ValidChained.pem";
         auto certs = load_cert_file(Test::data_file(valid_chain_pem));
         if(certs.size() != 5) {
            throw Test_Error(Botan::fmt("Failed to read all certs from {}", valid_chain_pem));
         }
         return certs;
      }

      /// Time point fits for all certificates used in this class
      std::chrono::system_clock::time_point get_validation_time() {
         return Botan::calendar_point(2016, 10, 21, 4, 20, 0).to_std_timepoint();
      }

      Botan::X509_Certificate get_self_signed_ee_cert() {
         const std::string valid_chain_pem = "x509/misc/self-signed-end-entity.pem";
         return Botan::X509_Certificate::parse_file(Test::data_file(valid_chain_pem));
      }

      std::vector<Test::Result> path_validate_test() {
         std::vector<Test::Result> results;

         const auto restrictions = legacy_rsa_sha1_options().with_non_self_signed_trust_anchors();
         const auto certs = get_valid_cert_chain();
         const auto validation_time = get_validation_time();

         const std::vector<std::tuple<std::string_view, Cert_Path, Botan::X509_Certificate>>
            info_w_end_certs_w_trust_anchor{
               {"length 1", Cert_Path{certs.at(0)}, certs.at(0)},
               {"length 2", Cert_Path{certs.at(0), certs.at(1)}, certs.at(1)},
               {"length 3 (store not in chain)", Cert_Path{certs.at(0), certs.at(1)}, certs.at(2)},
               {"length 4 (shuffled)", Cert_Path{certs.at(0), certs.at(3), certs.at(2), certs.at(1)}, certs.at(3)},
               {"full", Cert_Path{certs.at(0), certs.at(1), certs.at(2), certs.at(3), certs.at(4)}, certs.at(4)},
            };

         for(const auto& [info, end_certs, trust_anchor] : info_w_end_certs_w_trust_anchor) {
            Test::Result result(
               Botan::fmt("Non-self-signed trust anchor without require_self_signed_trust_anchors ({})", info));

            const Botan::Certificate_Store_In_Memory trusted(trust_anchor);

            auto path_result = Botan::x509_path_validate(
               end_certs, restrictions, trusted, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

            if(path_result.successful_validation() && path_result.trust_root() != trust_anchor) {
               path_result = Botan::Path_Validation_Result(Botan::Certificate_Status_Code::CANNOT_ESTABLISH_TRUST);
            }

            result.test_str_eq(
               "path validation failed", path_result.result_string(), to_string(Botan::Certificate_Status_Code::OK));

            results.push_back(result);
         }
         return results;
      }

      std::vector<Test::Result> build_path_test() {
         std::vector<Test::Result> results;

         const auto restrictions = legacy_rsa_sha1_options().with_non_self_signed_trust_anchors();
         const auto certs = get_valid_cert_chain();

         // Helper to create a cert path {certs[0],...,certs[last_cert]}
         const auto path_to = [&](size_t last_cert) -> Cert_Path {
            BOTAN_ASSERT_NOMSG(last_cert <= certs.size());
            return {certs.begin(), certs.begin() + last_cert + 1};
         };

         // Helper to create a cert store of all certificates in certs given by their indices
         const auto store_of = [&](auto... cert_indices) -> Botan::Certificate_Store_In_Memory {
            Botan::Certificate_Store_In_Memory cert_store;
            (cert_store.add_certificate(certs.at(cert_indices)), ...);
            return cert_store;
         };

         const std::vector<std::tuple<std::string, Botan::Certificate_Store_In_Memory, std::vector<Cert_Path>>>
            test_names_with_stores_with_expected_paths{
               {"root in store", store_of(4), std::vector<Cert_Path>{path_to(4)}},
               {"intermediate in store", store_of(2), std::vector<Cert_Path>{path_to(2)}},
               {"leaf in store", store_of(0), std::vector<Cert_Path>{path_to(0)}},
               {"leaf, intermediate, and root in store",
                store_of(0, 1, 4),
                std::vector<Cert_Path>{path_to(0), path_to(1), path_to(4)}},
               {"all in store",
                store_of(0, 1, 2, 3, 4),
                std::vector<Cert_Path>{path_to(0), path_to(1), path_to(2), path_to(3), path_to(4)}},
            };

         for(auto [test_name, cert_store, expected_paths] : test_names_with_stores_with_expected_paths) {
            Test::Result result(Botan::fmt("Build certificate paths ({})", test_name));

            std::vector<Cert_Path> cert_paths;
            const auto build_all_res =
               Botan::PKIX::build_all_certificate_paths(cert_paths, {&cert_store}, certs.at(0), certs);
            result.test_str_eq("build_all_certificate_paths result",
                               to_string(build_all_res),
                               to_string(Botan::Certificate_Status_Code::OK));
            test_arb_eq(result, "build_all_certificate_paths paths", cert_paths, expected_paths);

            // Capped enumeration: asking for fewer than the available paths returns
            // EXCEEDED_SEARCH_LIMITS with exactly that many paths.
            if(expected_paths.size() > 1) {
               std::vector<Cert_Path> capped_paths;
               const auto capped_res = Botan::PKIX::build_all_certificate_paths(
                  capped_paths, {&cert_store}, certs.at(0), certs, expected_paths.size() - 1);
               result.test_enum_eq("build_all_certificate_paths capped result",
                                   capped_res,
                                   Botan::Certificate_Status_Code::EXCEEDED_SEARCH_LIMITS);
               result.test_sz_eq(
                  "build_all_certificate_paths capped count", capped_paths.size(), expected_paths.size() - 1);
            }

            Cert_Path cert_path;
            const auto build_path_res =
               Botan::PKIX::build_certificate_path(cert_path, {&cert_store}, certs.at(0), certs);
            result.test_str_eq("build_certificate_path result",
                               to_string(build_path_res),
                               to_string(Botan::Certificate_Status_Code::OK));

            if(std::ranges::find(cert_paths, path_to(4)) != cert_paths.end()) {
               test_arb_eq(result, "build_certificate_path (with self-signed anchor)", cert_path, path_to(4));
            } else {
               test_arb_eq(
                  result, "build_certificate_path (without self-signed anchor)", cert_path, expected_paths.at(0));
            }
            results.push_back(result);
         }

         return results;
      }

      std::vector<Test::Result> forbidden_self_signed_trust_anchors_test() {
         const auto restrictions = legacy_rsa_sha1_options();  // non-self-signed anchors are forbidden
         const auto certs = get_valid_cert_chain();
         const auto validation_time = get_validation_time();

         Botan::Certificate_Store_In_Memory cert_store(certs.at(3));

         Test::Result result("Build certificate paths with only non-self-signed trust anchors (forbidden)");

         const auto path_result = Botan::x509_path_validate(
            certs, restrictions, {&cert_store}, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

         result.test_str_eq("unexpected path validation result",
                            path_result.result_string(),
                            to_string(Botan::Certificate_Status_Code::CANNOT_ESTABLISH_TRUST));

         const auto check_chain_result = Botan::PKIX::check_chain(
            {certs.at(0), certs.at(1), certs.at(2)}, validation_time, "", Botan::Usage_Type::UNSPECIFIED, restrictions);

         result.test_str_ne("unexpected check_chain result",
                            Botan::Path_Validation_Result(check_chain_result, {}).result_string(),
                            to_string(Botan::Certificate_Status_Code::OK));

         return {result};
      }

      Test::Result stand_alone_root_test(std::string_view test_name,
                                         const Botan::Path_Validation_Options& restrictions,
                                         const Botan::X509_Certificate& standalone_cert,
                                         Botan::Certificate_Status_Code expected_result) {
         Test::Result result(test_name);

         const auto validation_time = get_validation_time();
         Botan::Certificate_Store_In_Memory cert_store(standalone_cert);

         const auto path_result = Botan::x509_path_validate(
            standalone_cert, restrictions, {&cert_store}, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

         if(path_result.result() == Botan::Certificate_Status_Code::CERT_PUBKEY_INVALID) {
            result.test_note("CERT_PUBKEY_INVALID encountered - was that key type disabled at build time?");
         } else {
            result.test_str_eq(
               "unexpected x509_path_validate result", path_result.result_string(), to_string(expected_result));
         }

         return result;
      }

      std::vector<Test::Result> stand_alone_root_tests() {
         const auto self_signed_trust_anchor_forbidden = legacy_rsa_sha1_options();
         const auto self_signed_trust_anchor_allowed = legacy_rsa_sha1_options().with_non_self_signed_trust_anchors();

         const auto cert_chain = get_valid_cert_chain();
         const auto& self_signed_root = cert_chain.at(4);
         const auto& ica = cert_chain.at(3);
         const auto& self_signed_ee = get_self_signed_ee_cert();

         return {
            stand_alone_root_test("Standalone self-signed root (non-self-signed trust anchors forbidden)",
                                  self_signed_trust_anchor_forbidden,
                                  self_signed_root,
                                  Botan::Certificate_Status_Code::OK),
            stand_alone_root_test("Standalone self-signed root (non-self-signed trust anchors allowed)",
                                  self_signed_trust_anchor_allowed,
                                  self_signed_root,
                                  Botan::Certificate_Status_Code::OK),

            stand_alone_root_test("Standalone self-signed end entity (non-self-signed trust anchors forbidden)",
                                  self_signed_trust_anchor_forbidden,
                                  self_signed_ee,
                                  Botan::Certificate_Status_Code::OK),
            stand_alone_root_test("Standalone self-signed end entity (non-self-signed trust anchors allowed)",
                                  self_signed_trust_anchor_allowed,
                                  self_signed_ee,
                                  Botan::Certificate_Status_Code::OK),

            stand_alone_root_test("Standalone intermediate certificate (non-self-signed trust anchors forbidden)",
                                  self_signed_trust_anchor_forbidden,
                                  ica,
                                  Botan::Certificate_Status_Code::CANNOT_ESTABLISH_TRUST),
            stand_alone_root_test("Standalone intermediate certificate (non-self-signed trust anchors allowed)",
                                  self_signed_trust_anchor_allowed,
                                  ica,
                                  Botan::Certificate_Status_Code::OK),
         };
      }

   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

         auto res = path_validate_test();
         results.insert(results.end(), res.begin(), res.end());

         res = build_path_test();
         results.insert(results.end(), res.begin(), res.end());

         res = forbidden_self_signed_trust_anchors_test();
         results.insert(results.end(), res.begin(), res.end());

         res = stand_alone_root_tests();
         results.insert(results.end(), res.begin(), res.end());

         return results;
      }
};

BOTAN_REGISTER_TEST("x509", "x509_non_self_signed_trust_anchors", Non_Self_Signed_Trust_Anchors_Test);

class BSI_Path_Validation_Tests final : public Test

{
   public:
      std::vector<Test::Result> run() override;

   private:
      std::vector<Test::Result> run_with_restrictions(const Botan::Path_Validation_Options& restrictions);
};

std::vector<Test::Result> BSI_Path_Validation_Tests::run() {
   std::vector<Test::Result> results;
   for(const auto& restrictions : options_to_test(Botan::Path_Validation_Options())) {
      auto partial_res = run_with_restrictions(restrictions);
      results.insert(results.end(), partial_res.begin(), partial_res.end());
   }
   return results;
}

std::vector<Test::Result> BSI_Path_Validation_Tests::run_with_restrictions(
   const Botan::Path_Validation_Options& restriction_template) {
   if(Botan::has_filesystem_impl() == false) {
      return {Test::Result::Note("BSI path validation", "Skipping due to missing filesystem access")};
   }

   std::vector<Test::Result> results;

   for(const auto& [test_name, expected_result] : read_results(Test::data_file("x509/bsi/expected.txt"), '$')) {
      Test::Result result("BSI path validation");
      result.start_timer();

      const auto all_files = Test::files_in_data_dir("x509/bsi/" + test_name);

      Botan::Certificate_Store_In_Memory trusted;
      std::vector<Botan::X509_Certificate> certs;

      #if defined(BOTAN_HAS_MD5)
      const bool has_md5 = true;
      #else
      const bool has_md5 = false;
      #endif

      const auto validation_time = Botan::calendar_point(2017, 8, 19, 12, 0, 0).to_std_timepoint();

      // By convention: if CRL is a substring if the test name,
      // we need to check the CRLs
      bool use_crl = false;
      if(test_name.find("CRL") != std::string::npos) {
         use_crl = true;
      }

      try {
         for(const auto& file : all_files) {
            // found a trust anchor
            if(file.find("TA") != std::string::npos) {
               trusted.add_certificate(Botan::X509_Certificate::parse_file(file));
            }
            // found the target certificate. It needs to be at the front of certs
            else if(file.find("TC") != std::string::npos) {
               certs.insert(certs.begin(), Botan::X509_Certificate::parse_file(file));
            }
            // found a certificate that might be part of a valid certificate chain to the trust anchor
            else if(file.find(".crt") != std::string::npos) {
               certs.push_back(Botan::X509_Certificate::parse_file(file));
            } else if(file.find(".crl") != std::string::npos) {
               trusted.add_crl(Botan::X509_CRL::parse_file(file));
            }
         }

         const auto restrictions =
            restriction_template.with_required_revocation_information(use_crl).with_ocsp_for_all_intermediates(use_crl);

         /*
          * Following the test document, the test are executed 16 times with
          * randomly chosen order of the available certificates. However, the target
          * certificate needs to stay in front.
          * For certain test, the order in which the certificates are given to
          * the validation function may be relevant, i.e. if issuer DNs are
          * ambiguous.
          */
         class random_bit_generator {
            public:
               using result_type = size_t;

               static constexpr result_type min() { return 0; }

               static constexpr result_type max() { return std::numeric_limits<size_t>::max(); }

               result_type operator()() {
                  size_t s = 0;
                  m_rng.randomize(reinterpret_cast<uint8_t*>(&s), sizeof(s));
                  return s;
               }

               explicit random_bit_generator(Botan::RandomNumberGenerator& rng) : m_rng(rng) {}

            private:
               Botan::RandomNumberGenerator& m_rng;
         } rbg(this->rng());

         for(size_t r = 0; r < 16; r++) {
            std::shuffle(++(certs.begin()), certs.end(), rbg);

            const Botan::Path_Validation_Result validation_result = Botan::x509_path_validate(
               certs, restrictions, trusted, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

            // We expect to be warned
            if(expected_result.starts_with("Warning: ")) {
               const std::string stripped = expected_result.substr(std::string("Warning: ").size());
               bool found_warning = false;
               for(const auto& warning_set : validation_result.warnings()) {
                  for(const auto& warning : warning_set) {
                     const std::string warning_str(Botan::to_string(warning));
                     if(stripped == warning_str) {
                        result.test_str_eq(test_name + " path validation result", warning_str, stripped);
                        found_warning = true;
                     }
                  }
               }
               if(!found_warning) {
                  result.test_failure(test_name, "Did not receive the expected warning: " + stripped);
               }
            } else {
               if(expected_result == "Hash function used is considered too weak for security" && has_md5 == false) {
                  result.test_str_eq(test_name + " path validation result",
                                     validation_result.result_string(),
                                     "Certificate signed with unknown/unavailable algorithm");
               } else {
                  result.test_str_eq(
                     test_name + " path validation result", validation_result.result_string(), expected_result);
               }
            }
         }
      }

      /* Some certificates are rejected when executing the X509_Certificate constructor
       * by throwing a Decoding_Error exception.
       */
      catch(const Botan::Exception& e) {
         if(e.error_type() == Botan::ErrorType::DecodingFailure) {
            result.test_str_eq(test_name + " path validation result", e.what(), expected_result);
         } else {
            result.test_failure(test_name, e.what());
         }
      }

      result.end_timer();
      results.push_back(result);
   }

   return results;
}

BOTAN_REGISTER_TEST("x509", "x509_path_bsi", BSI_Path_Validation_Tests);

class Path_Validation_With_OCSP_Tests final : public Test {
   public:
      static Botan::X509_Certificate load_test_X509_cert(const std::string& path) {
         return Botan::X509_Certificate::parse_file(Test::data_file(path));
      }

      static std::optional<Botan::OCSP::Response> load_test_OCSP_resp(const std::string& path) {
         return Botan::OCSP::Response(Test::read_binary_data_file(path));
      }

      static Test::Result validate_with_ocsp_with_next_update_without_max_age() {
         Test::Result result("path check with ocsp with next_update w/o max_age");
         Botan::Certificate_Store_In_Memory trusted;

         const Botan::Path_Validation_Options restrictions;

         const auto ee = load_test_X509_cert("x509/ocsp/randombit.pem");
         const auto ca = load_test_X509_cert("x509/ocsp/letsencrypt.pem");
         const auto trust_root = load_test_X509_cert("x509/ocsp/identrust.pem");
         trusted.add_certificate(trust_root);

         const std::vector<Botan::X509_Certificate> cert_path = {ee, ca, trust_root};

         std::optional<const Botan::OCSP::Response> ocsp = load_test_OCSP_resp("x509/ocsp/randombit_ocsp.der");

         const auto check_path = [&](const std::chrono::system_clock::time_point valid_time,
                                     const Botan::Certificate_Status_Code expected_status) {
            const auto path_result = Botan::x509_path_validate(cert_path,
                                                               restrictions,
                                                               trusted,
                                                               "",
                                                               Botan::Usage_Type::UNSPECIFIED,
                                                               valid_time,
                                                               std::chrono::milliseconds(0),
                                                               {ocsp});

            return result.test_str_eq(
               "Expected status", path_result.result_string(), Botan::to_string(expected_status));
         };

         check_path(Botan::calendar_point(2016, 11, 11, 12, 30, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OCSP_NOT_YET_VALID);
         check_path(Botan::calendar_point(2016, 11, 18, 12, 30, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OK);
         check_path(Botan::calendar_point(2016, 11, 20, 8, 30, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OK);
         check_path(Botan::calendar_point(2016, 11, 28, 8, 30, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OCSP_HAS_EXPIRED);

         return result;
      }

      static Test::Result validate_with_ocsp_with_next_update_with_max_age() {
         Test::Result result("path check with ocsp with next_update with max_age");
         Botan::Certificate_Store_In_Memory trusted;

         const auto restrictions = Botan::Path_Validation_Options().with_max_ocsp_age(std::chrono::minutes(59));

         const auto ee = load_test_X509_cert("x509/ocsp/randombit.pem");
         const auto ca = load_test_X509_cert("x509/ocsp/letsencrypt.pem");
         const auto trust_root = load_test_X509_cert("x509/ocsp/identrust.pem");
         trusted.add_certificate(trust_root);

         const std::vector<Botan::X509_Certificate> cert_path = {ee, ca, trust_root};

         auto ocsp = load_test_OCSP_resp("x509/ocsp/randombit_ocsp.der");

         const auto check_path = [&](const std::chrono::system_clock::time_point valid_time,
                                     const Botan::Certificate_Status_Code expected) {
            const auto path_result = Botan::x509_path_validate(cert_path,
                                                               restrictions,
                                                               trusted,
                                                               "",
                                                               Botan::Usage_Type::UNSPECIFIED,
                                                               valid_time,
                                                               std::chrono::milliseconds(0),
                                                               {ocsp});

            return result.test_is_true(std::string("Status: '") + Botan::to_string(expected) + "' should match '" +
                                          Botan::to_string(path_result.result()) + "'",
                                       path_result.result() == expected);
         };

         check_path(Botan::calendar_point(2016, 11, 11, 12, 30, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OCSP_NOT_YET_VALID);
         check_path(Botan::calendar_point(2016, 11, 18, 12, 30, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OK);
         check_path(Botan::calendar_point(2016, 11, 20, 8, 30, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OK);
         check_path(Botan::calendar_point(2016, 11, 28, 8, 30, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OCSP_HAS_EXPIRED);

         return result;
      }

      static Test::Result validate_with_ocsp_without_next_update_without_max_age() {
         Test::Result result("path check with ocsp w/o next_update w/o max_age");
         Botan::Certificate_Store_In_Memory trusted;

         // max_age=0 means unbounded (the default is now finite)
         const auto restrictions = Botan::Path_Validation_Options().with_max_ocsp_age(std::chrono::seconds(0));

         const auto ee = load_test_X509_cert("x509/ocsp/patrickschmidt.pem");
         const auto ca = load_test_X509_cert("x509/ocsp/bdrive_encryption.pem");
         const auto trust_root = load_test_X509_cert("x509/ocsp/bdrive_root.pem");

         trusted.add_certificate(trust_root);

         const std::vector<Botan::X509_Certificate> cert_path = {ee, ca, trust_root};

         auto ocsp = load_test_OCSP_resp("x509/ocsp/patrickschmidt_ocsp.der");

         const auto check_path = [&](const std::chrono::system_clock::time_point valid_time,
                                     const Botan::Certificate_Status_Code expected) {
            const auto path_result = Botan::x509_path_validate(cert_path,
                                                               restrictions,
                                                               trusted,
                                                               "",
                                                               Botan::Usage_Type::UNSPECIFIED,
                                                               valid_time,
                                                               std::chrono::milliseconds(0),
                                                               {ocsp});

            return result.test_is_true(std::string("Status: '") + Botan::to_string(expected) + "' should match '" +
                                          Botan::to_string(path_result.result()) + "'",
                                       path_result.result() == expected);
         };

         check_path(Botan::calendar_point(2019, 5, 28, 7, 0, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OCSP_NOT_YET_VALID);
         check_path(Botan::calendar_point(2019, 5, 28, 7, 30, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OK);
         check_path(Botan::calendar_point(2019, 5, 28, 8, 0, 0).to_std_timepoint(), Botan::Certificate_Status_Code::OK);
         // Well past 7 days: unbounded, so still OK
         check_path(Botan::calendar_point(2019, 6, 10, 7, 30, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OK);

         return result;
      }

      static Test::Result validate_with_ocsp_without_next_update_default_restrictions() {
         Test::Result result("path check with ocsp w/o next_update under default max_age");
         Botan::Certificate_Store_In_Memory trusted;

         const Botan::Path_Validation_Options restrictions;

         const auto ee = load_test_X509_cert("x509/ocsp/patrickschmidt.pem");
         const auto ca = load_test_X509_cert("x509/ocsp/bdrive_encryption.pem");
         const auto trust_root = load_test_X509_cert("x509/ocsp/bdrive_root.pem");

         trusted.add_certificate(trust_root);

         const std::vector<Botan::X509_Certificate> cert_path = {ee, ca, trust_root};

         auto ocsp = load_test_OCSP_resp("x509/ocsp/patrickschmidt_ocsp.der");

         const auto check_path = [&](const std::chrono::system_clock::time_point valid_time,
                                     const Botan::Certificate_Status_Code expected) {
            const auto path_result = Botan::x509_path_validate(cert_path,
                                                               restrictions,
                                                               trusted,
                                                               "",
                                                               Botan::Usage_Type::UNSPECIFIED,
                                                               valid_time,
                                                               std::chrono::milliseconds(0),
                                                               {ocsp});

            return result.test_is_true(std::string("Status: '") + Botan::to_string(expected) + "' should match '" +
                                          Botan::to_string(path_result.result()) + "'",
                                       path_result.result() == expected);
         };

         check_path(Botan::calendar_point(2019, 5, 28, 7, 30, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OK);
         check_path(Botan::calendar_point(2019, 6, 10, 7, 30, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OCSP_IS_TOO_OLD);

         return result;
      }

      static Test::Result validate_with_ocsp_without_next_update_with_max_age() {
         Test::Result result("path check with ocsp w/o next_update with max_age");
         Botan::Certificate_Store_In_Memory trusted;

         const auto restrictions = Botan::Path_Validation_Options().with_max_ocsp_age(std::chrono::minutes(59));

         const auto ee = load_test_X509_cert("x509/ocsp/patrickschmidt.pem");
         const auto ca = load_test_X509_cert("x509/ocsp/bdrive_encryption.pem");
         const auto trust_root = load_test_X509_cert("x509/ocsp/bdrive_root.pem");

         trusted.add_certificate(trust_root);

         const std::vector<Botan::X509_Certificate> cert_path = {ee, ca, trust_root};

         auto ocsp = load_test_OCSP_resp("x509/ocsp/patrickschmidt_ocsp.der");

         const auto check_path = [&](const std::chrono::system_clock::time_point valid_time,
                                     const Botan::Certificate_Status_Code expected) {
            const auto path_result = Botan::x509_path_validate(cert_path,
                                                               restrictions,
                                                               trusted,
                                                               "",
                                                               Botan::Usage_Type::UNSPECIFIED,
                                                               valid_time,
                                                               std::chrono::milliseconds(0),
                                                               {ocsp});

            return result.test_is_true(std::string("Status: '") + Botan::to_string(expected) + "' should match '" +
                                          Botan::to_string(path_result.result()) + "'",
                                       path_result.result() == expected);
         };

         check_path(Botan::calendar_point(2019, 5, 28, 7, 0, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OCSP_NOT_YET_VALID);
         check_path(Botan::calendar_point(2019, 5, 28, 7, 30, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OK);
         check_path(Botan::calendar_point(2019, 5, 28, 8, 0, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OCSP_IS_TOO_OLD);

         return result;
      }

      static Test::Result validate_with_ocsp_with_authorized_responder() {
         Test::Result result("path check with ocsp response from authorized responder certificate");
         Botan::Certificate_Store_In_Memory trusted;

         const auto restrictions =
            Botan::Path_Validation_Options().with_required_revocation_information().with_ocsp_for_all_intermediates();

         const auto ee = load_test_X509_cert("x509/ocsp/bdr.pem");
         const auto ca = load_test_X509_cert("x509/ocsp/bdr-int.pem");
         const auto trust_root = load_test_X509_cert("x509/ocsp/bdr-root.pem");

         // These OCSP responses are signed by an authorized OCSP responder
         // certificate issued by `ca` and `trust_root` respectively. Note that
         // the responder certificates contain the "OCSP No Check" extension,
         // meaning that they themselves do not need a revocation check via OCSP.
         auto ocsp_ee = load_test_OCSP_resp("x509/ocsp/bdr-ocsp-resp.der");
         auto ocsp_ca = load_test_OCSP_resp("x509/ocsp/bdr-int-ocsp-resp.der");

         trusted.add_certificate(trust_root);
         const std::vector<Botan::X509_Certificate> cert_path = {ee, ca, trust_root};

         const auto check_path = [&](const std::chrono::system_clock::time_point valid_time,
                                     const Botan::Certificate_Status_Code expected) {
            const auto path_result = Botan::x509_path_validate(cert_path,
                                                               restrictions,
                                                               trusted,
                                                               "",
                                                               Botan::Usage_Type::UNSPECIFIED,
                                                               valid_time,
                                                               std::chrono::milliseconds(0),
                                                               {ocsp_ee, ocsp_ca});

            return result.test_is_true(std::string("Status: '") + Botan::to_string(expected) + "' should match '" +
                                          Botan::to_string(path_result.result()) + "'",
                                       path_result.result() == expected);
         };

         check_path(Botan::calendar_point(2022, 9, 18, 16, 30, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OCSP_NOT_YET_VALID);
         check_path(Botan::calendar_point(2022, 9, 19, 16, 30, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OK);
         check_path(Botan::calendar_point(2022, 9, 20, 16, 30, 0).to_std_timepoint(),
                    Botan::Certificate_Status_Code::OCSP_HAS_EXPIRED);

         return result;
      }

      static Test::Result validate_with_ocsp_with_authorized_responder_without_keyusage() {
         Test::Result result(
            "path check with ocsp response from authorized responder certificate (without sufficient key usage)");
         Botan::Certificate_Store_In_Memory trusted;

         const auto restrictions = Botan::Path_Validation_Options().with_required_revocation_information();

         // See `src/scripts/mychain_creater.sh` if you need to recreate those
         const auto ee = load_test_X509_cert("x509/ocsp/mychain_ee.pem");
         const auto ca = load_test_X509_cert("x509/ocsp/mychain_int.pem");
         const auto trust_root = load_test_X509_cert("x509/ocsp/mychain_root.pem");

         const auto ocsp_ee_delegate = load_test_OCSP_resp("x509/ocsp/mychain_ocsp_for_ee_delegate_signed.der").value();
         const auto ocsp_ee_delegate_malformed =
            load_test_OCSP_resp("x509/ocsp/mychain_ocsp_for_ee_delegate_signed_malformed.der").value();

         trusted.add_certificate(trust_root);
         const std::vector<Botan::X509_Certificate> cert_path = {ee, ca, trust_root};

         const auto check_path = [&](const std::chrono::system_clock::time_point valid_time,
                                     const Botan::OCSP::Response& ocsp_ee,
                                     const Botan::Certificate_Status_Code expected,
                                     const std::optional<Botan::Certificate_Status_Code> also_expected = std::nullopt) {
            const auto path_result = Botan::x509_path_validate(cert_path,
                                                               restrictions,
                                                               trusted,
                                                               "",
                                                               Botan::Usage_Type::UNSPECIFIED,
                                                               valid_time,
                                                               std::chrono::milliseconds(0),
                                                               {ocsp_ee});

            result.test_u32_eq("should result in expected validation status code",
                               static_cast<uint32_t>(path_result.result()),
                               static_cast<uint32_t>(expected));
            if(also_expected) {
               result.test_is_true("Secondary error is also present",
                                   flatten(path_result.all_statuses()).contains(also_expected.value()));
            }
         };

         check_path(Botan::calendar_point(2022, 9, 22, 23, 30, 0).to_std_timepoint(),
                    ocsp_ee_delegate,
                    Botan::Certificate_Status_Code::VERIFIED);
         check_path(Botan::calendar_point(2022, 10, 8, 23, 30, 0).to_std_timepoint(),
                    ocsp_ee_delegate,
                    Botan::Certificate_Status_Code::CERT_HAS_EXPIRED,
                    Botan::Certificate_Status_Code::OCSP_ISSUER_NOT_TRUSTED);
         check_path(Botan::calendar_point(2022, 9, 22, 23, 30, 0).to_std_timepoint(),
                    ocsp_ee_delegate_malformed,
                    Botan::Certificate_Status_Code::OCSP_RESPONSE_MISSING_KEYUSAGE,
                    Botan::Certificate_Status_Code::OCSP_ISSUER_NOT_TRUSTED);

         return result;
      }

      static Test::Result validate_with_forged_ocsp_using_self_signed_cert() {
         Test::Result result("path check with forged ocsp using self-signed certificate");
         Botan::Certificate_Store_In_Memory trusted;

         const auto restrictions = Botan::Path_Validation_Options().with_required_revocation_information();

         const auto ee = load_test_X509_cert("x509/ocsp/randombit.pem");
         const auto ca = load_test_X509_cert("x509/ocsp/letsencrypt.pem");
         const auto trust_root = load_test_X509_cert("x509/ocsp/identrust.pem");
         trusted.add_certificate(trust_root);

         const std::vector<Botan::X509_Certificate> cert_path = {ee, ca, trust_root};

         const auto check_path = [&](const std::string& forged_ocsp,
                                     const Botan::Certificate_Status_Code expected,
                                     const Botan::Certificate_Status_Code also_expected) {
            const auto ocsp = load_test_OCSP_resp(forged_ocsp);
            const auto path_result =
               Botan::x509_path_validate(cert_path,
                                         restrictions,
                                         trusted,
                                         "",
                                         Botan::Usage_Type::UNSPECIFIED,
                                         Botan::calendar_point(2016, 11, 18, 12, 30, 0).to_std_timepoint(),
                                         std::chrono::milliseconds(0),
                                         {ocsp});

            result.test_enum_eq(
               "Path validation with forged OCSP response should fail with", path_result.result(), expected);
            result.test_is_true("Secondary error is also present",
                                flatten(path_result.all_statuses()).contains(also_expected));
            result.test_note("Validation result", Botan::to_string(path_result.result()));
         };

         // In both cases the path validation should detect the forged OCSP
         // response and generate an appropriate error. By no means it should
         // follow the unauthentic OCSP response.
         check_path("x509/ocsp/randombit_ocsp_forged_valid.der",
                    Botan::Certificate_Status_Code::OCSP_ISSUER_NOT_TRUSTED,
                    Botan::Certificate_Status_Code::OCSP_ISSUER_NOT_TRUSTED);
         check_path("x509/ocsp/randombit_ocsp_forged_revoked.der",
                    Botan::Certificate_Status_Code::OCSP_ISSUER_NOT_TRUSTED,
                    Botan::Certificate_Status_Code::OCSP_ISSUER_NOT_TRUSTED);

         return result;
      }

      static Test::Result validate_with_ocsp_self_signed_by_intermediate_cert() {
         Test::Result result(
            "path check with ocsp response for intermediate that is (maliciously) self-signed by the intermediate");
         Botan::Certificate_Store_In_Memory trusted;

         const auto restrictions =
            Botan::Path_Validation_Options().with_required_revocation_information().with_ocsp_for_all_intermediates();

         // See `src/scripts/mychain_creater.sh` if you need to recreate those
         const auto ee = load_test_X509_cert("x509/ocsp/mychain_ee.pem");
         const auto ca = load_test_X509_cert("x509/ocsp/mychain_int.pem");
         const auto trust_root = load_test_X509_cert("x509/ocsp/mychain_root.pem");

         // this OCSP response for EE is valid (signed by intermediate cert)
         const auto ocsp_ee = load_test_OCSP_resp("x509/ocsp/mychain_ocsp_for_ee.der");

         // this OCSP response for Intermediate is malicious (signed by intermediate itself)
         const auto ocsp_ca = load_test_OCSP_resp("x509/ocsp/mychain_ocsp_for_int_self_signed.der");

         trusted.add_certificate(trust_root);
         const std::vector<Botan::X509_Certificate> cert_path = {ee, ca, trust_root};

         const auto path_result =
            Botan::x509_path_validate(cert_path,
                                      restrictions,
                                      trusted,
                                      "",
                                      Botan::Usage_Type::UNSPECIFIED,
                                      Botan::calendar_point(2022, 9, 22, 22, 30, 0).to_std_timepoint(),
                                      std::chrono::milliseconds(0),
                                      {ocsp_ee, ocsp_ca});
         result.test_is_true("should reject intermediate OCSP response",
                             path_result.result() == Botan::Certificate_Status_Code::OCSP_ISSUER_NOT_FOUND);
         result.test_note("Validation result", Botan::to_string(path_result.result()));

         return result;
      }

      static Test::Result validate_with_ocsp_softfail_statuses() {
         Test::Result result("path check with OCSP softfail statuses");
         Botan::Certificate_Store_In_Memory trusted;

         const auto ee = load_test_X509_cert("x509/ocsp/randombit.pem");
         const auto ca = load_test_X509_cert("x509/ocsp/letsencrypt.pem");
         const auto trust_root = load_test_X509_cert("x509/ocsp/identrust.pem");
         trusted.add_certificate(trust_root);

         const std::vector<Botan::X509_Certificate> cert_path = {ee, ca, trust_root};

         // A time when all certificates in the chain are valid
         const auto valid_time = Botan::calendar_point(2016, 11, 18, 12, 30, 0).to_std_timepoint();

         const auto check_path = [&](const Botan::Path_Validation_Options& restrictions,
                                     const Botan::OCSP::Response& dummy_ocsp,
                                     const Botan::Certificate_Status_Code expected) {
            const auto path_result = Botan::x509_path_validate(cert_path,
                                                               restrictions,
                                                               trusted,
                                                               "",
                                                               Botan::Usage_Type::UNSPECIFIED,
                                                               valid_time,
                                                               std::chrono::milliseconds(0),
                                                               {dummy_ocsp});

            result.test_enum_eq("expected overall validation result", path_result.result(), expected);
            result.test_is_true("softfail status is retained in the result",
                                flatten(path_result.all_statuses()).contains(dummy_ocsp.dummy_status().value()));
            result.test_is_true("softfail status is visible as a warning",
                                flatten(path_result.warnings()).contains(dummy_ocsp.dummy_status().value()));
         };

         const auto server_not_available = Botan::OCSP::Response::dummy_server_not_available_response();
         const auto no_revocation_url = Botan::OCSP::Response::dummy_no_revocation_url_response();

         // Without a revocation requirement, softfail statuses are just warnings
         const Botan::Path_Validation_Options relaxed;
         check_path(relaxed, server_not_available, Botan::Certificate_Status_Code::VERIFIED);
         check_path(relaxed, no_revocation_url, Botan::Certificate_Status_Code::VERIFIED);

         // By default softfail statuses do not satisfy a revocation requirement
         const auto strict = Botan::Path_Validation_Options().with_required_revocation_information();
         check_path(strict, server_not_available, Botan::Certificate_Status_Code::NO_REVOCATION_DATA);
         check_path(strict, no_revocation_url, Botan::Certificate_Status_Code::NO_REVOCATION_DATA);

         // With accept_ocsp_softfail set, softfail statuses satisfy the requirement
         const auto strict_accepting_softfail = strict.with_accepted_ocsp_softfail();
         check_path(strict_accepting_softfail, server_not_available, Botan::Certificate_Status_Code::VERIFIED);
         check_path(strict_accepting_softfail, no_revocation_url, Botan::Certificate_Status_Code::VERIFIED);

         // A stapled unsigned error response (here tryLater) is not a softfail
         // condition; only failures of our own fetch attempts are forgiven
         {
            const Botan::OCSP::Response try_later(std::vector<uint8_t>{0x30, 0x03, 0x0A, 0x01, 0x03});
            const auto path_result = Botan::x509_path_validate(cert_path,
                                                               strict_accepting_softfail,
                                                               trusted,
                                                               "",
                                                               Botan::Usage_Type::UNSPECIFIED,
                                                               valid_time,
                                                               std::chrono::milliseconds(0),
                                                               {try_later});
            result.test_enum_eq("stapled tryLater still requires revocation data",
                                path_result.result(),
                                Botan::Certificate_Status_Code::NO_REVOCATION_DATA);
         }

         return result;
      }

      static Test::Result merge_revocation_status_ocsp_softfail() {
         Test::Result result("PKIX::merge_revocation_status OCSP softfail handling");

         const auto no_rev_data = Botan::Certificate_Status_Code::NO_REVOCATION_DATA;

         // Chain of (ee, intermediate, root) with a softfail OCSP status for
         // both the ee and the intermediate
         const auto run_merge = [](const Botan::Certificate_Status_Code softfail,
                                   const Botan::Path_Validation_Options& restrictions,
                                   const Botan::CertificatePathStatusCodes& crl_status = {}) {
            Botan::CertificatePathStatusCodes chain_status(3);
            const Botan::CertificatePathStatusCodes ocsp_status = {{softfail}, {softfail}};
            Botan::PKIX::merge_revocation_status(chain_status, crl_status, ocsp_status, restrictions);
            return chain_status;
         };

         for(const auto softfail : {Botan::Certificate_Status_Code::OCSP_SERVER_NOT_AVAILABLE,
                                    Botan::Certificate_Status_Code::OCSP_NO_REVOCATION_URL,
                                    Botan::Certificate_Status_Code::OCSP_NO_HTTP}) {
            const auto code_name = std::string(Botan::to_string(softfail));

            {
               const auto strict = Botan::Path_Validation_Options()
                                      .with_required_revocation_information()
                                      .with_ocsp_for_all_intermediates();
               const auto status = run_merge(softfail, strict);
               result.test_is_true("strict: ee is flagged for " + code_name, status[0].contains(no_rev_data));
               result.test_is_true("strict: intermediate is flagged for " + code_name, status[1].contains(no_rev_data));
               result.test_is_true("strict: softfail status retained for " + code_name, status[0].contains(softfail));
            }

            {
               const auto accepting = Botan::Path_Validation_Options()
                                         .with_required_revocation_information()
                                         .with_ocsp_for_all_intermediates()
                                         .with_accepted_ocsp_softfail();
               const auto status = run_merge(softfail, accepting);
               result.test_is_false("accepting: ee is not flagged for " + code_name, status[0].contains(no_rev_data));
               result.test_is_false("accepting: intermediate is not flagged for " + code_name,
                                    status[1].contains(no_rev_data));
               result.test_is_true("accepting: softfail status retained for " + code_name,
                                   status[0].contains(softfail));

               // Even when accepted, the softfail condition must surface as a warning
               const Botan::Path_Validation_Result pvr(status, {});
               result.test_is_true("accepting: validation succeeds for " + code_name, pvr.successful_validation());
               result.test_is_false("accepting: warnings are non-empty for " + code_name, pvr.no_warnings());
               result.test_is_true("accepting: softfail status is a warning for " + code_name,
                                   flatten(pvr.warnings()).contains(softfail));
            }
         }

         {
            // A successful CRL check satisfies the requirement even if OCSP softfailed
            const auto strict = Botan::Path_Validation_Options().with_required_revocation_information();
            const auto status = run_merge(Botan::Certificate_Status_Code::OCSP_SERVER_NOT_AVAILABLE,
                                          strict,
                                          {{Botan::Certificate_Status_Code::VALID_CRL_CHECKED}});
            result.test_is_false("crl: ee is not flagged", status[0].contains(no_rev_data));
         }

         return result;
      }

      static Test::Result check_ocsp_with_custom_policy() {
         Test::Result result("ocsp check with a custom path validation policy");

         const auto ee = load_test_X509_cert("x509/ocsp/bdr.pem");
         const auto ca = load_test_X509_cert("x509/ocsp/bdr-int.pem");
         const auto trust_root = load_test_X509_cert("x509/ocsp/bdr-root.pem");
         const auto responder = load_test_X509_cert("x509/ocsp/bdr-ocsp-responder.pem");

         // These are signed by delegated responders issued by `ca` and `trust_root` respectively
         const auto ocsp_ee = load_test_OCSP_resp("x509/ocsp/bdr-ocsp-resp.der");
         const auto ocsp_ca = load_test_OCSP_resp("x509/ocsp/bdr-int-ocsp-resp.der");

         Botan::Certificate_Store_In_Memory trusted;
         trusted.add_certificate(trust_root);

         const std::vector<Botan::X509_Certificate> cert_path = {ee, ca, trust_root};
         const auto valid_time = Botan::calendar_point(2022, 9, 19, 16, 30, 0).to_std_timepoint();

         const auto ee_status = [&](const Botan::Path_Validation_Policy& policy) {
            const auto status = Botan::PKIX::check_ocsp(cert_path, {ocsp_ee}, {&trusted}, valid_time, policy);
            return status.empty() ? std::set<Botan::Certificate_Status_Code>() : status[0];
         };

         result.test_is_true(
            "Default policy accepts the response",
            ee_status(Botan::Path_Validation_Policy()).contains(Botan::Certificate_Status_Code::OCSP_RESPONSE_GOOD));

         // The responder's key is consulted when verifying the signature on the response
         const auto rejecting_responder = ee_status(Policy_Rejecting_Key(responder));
         result.test_is_true("Rejected responder key is reported",
                             rejecting_responder.contains(Botan::Certificate_Status_Code::SIGNATURE_METHOD_TOO_WEAK));
         result.test_is_false("Rejected responder key is not a problem with the responder's chain",
                              rejecting_responder.contains(Botan::Certificate_Status_Code::OCSP_ISSUER_NOT_TRUSTED));
         result.test_is_false("Response from rejected responder key is not used",
                              rejecting_responder.contains(Botan::Certificate_Status_Code::OCSP_RESPONSE_GOOD));

         // The root's key signs nothing here except within the responder's own chain
         const auto rejecting_root = ee_status(Policy_Rejecting_Key(trust_root));
         result.test_is_true("Policy is applied to the chain of the responder",
                             rejecting_root.contains(Botan::Certificate_Status_Code::OCSP_ISSUER_NOT_TRUSTED));
         result.test_is_false("Response from untrusted responder is not used",
                              rejecting_root.contains(Botan::Certificate_Status_Code::OCSP_RESPONSE_GOOD));

         const auto no_hashes = ee_status(Policy_Trusting_Hashes({}));
         result.test_is_true("Untrusted hash is reported",
                             no_hashes.contains(Botan::Certificate_Status_Code::UNTRUSTED_HASH));
         result.test_is_false("Response using untrusted hash is not used",
                              no_hashes.contains(Botan::Certificate_Status_Code::OCSP_RESPONSE_GOOD));

         // Here the response is signed by the issuing CA itself
         {
            const std::vector<Botan::X509_Certificate> direct_path = {load_test_X509_cert("x509/ocsp/randombit.pem"),
                                                                      load_test_X509_cert("x509/ocsp/letsencrypt.pem"),
                                                                      load_test_X509_cert("x509/ocsp/identrust.pem")};
            const auto direct_ocsp = load_test_OCSP_resp("x509/ocsp/randombit_ocsp.der");
            const auto direct_time = Botan::calendar_point(2016, 11, 18, 12, 30, 0).to_std_timepoint();

            Botan::Certificate_Store_In_Memory direct_trusted;
            direct_trusted.add_certificate(direct_path.back());

            const auto direct_status = [&](const Botan::Path_Validation_Policy& policy) {
               const auto status =
                  Botan::PKIX::check_ocsp(direct_path, {direct_ocsp}, {&direct_trusted}, direct_time, policy);
               return status.empty() ? std::set<Botan::Certificate_Status_Code>() : status[0];
            };

            result.test_is_true("Default policy accepts the CA signed response",
                                direct_status(Botan::Path_Validation_Policy())
                                   .contains(Botan::Certificate_Status_Code::OCSP_RESPONSE_GOOD));

            const auto direct_no_hashes = direct_status(Policy_Trusting_Hashes({}));
            result.test_is_true("Untrusted hash on CA signed response is reported",
                                direct_no_hashes.contains(Botan::Certificate_Status_Code::UNTRUSTED_HASH));
            result.test_sz_eq("Untrusted hash is the only status", direct_no_hashes.size(), 1);
         }

         // Revocation information is not demanded for the responder certificates themselves
         const auto path_result = Botan::x509_path_validate(cert_path,
                                                            Policy_Requiring_Revocation_Info(),
                                                            trusted,
                                                            "",
                                                            Botan::Usage_Type::UNSPECIFIED,
                                                            valid_time,
                                                            std::chrono::milliseconds(0),
                                                            {ocsp_ee, ocsp_ca});

         result.test_enum_eq("Path validates under a policy requiring revocation information",
                             path_result.result(),
                             Botan::Certificate_Status_Code::OK);

         return result;
      }

      std::vector<Test::Result> run() override {
         return {check_ocsp_with_custom_policy(),
                 validate_with_ocsp_with_next_update_without_max_age(),
                 validate_with_ocsp_with_next_update_with_max_age(),
                 validate_with_ocsp_without_next_update_without_max_age(),
                 validate_with_ocsp_without_next_update_with_max_age(),
                 validate_with_ocsp_without_next_update_default_restrictions(),
                 validate_with_ocsp_with_authorized_responder(),
                 validate_with_ocsp_with_authorized_responder_without_keyusage(),
                 validate_with_forged_ocsp_using_self_signed_cert(),
                 validate_with_ocsp_self_signed_by_intermediate_cert(),
                 validate_with_ocsp_softfail_statuses(),
                 merge_revocation_status_ocsp_softfail()};
      }
};

BOTAN_REGISTER_TEST("x509", "x509_path_with_ocsp", Path_Validation_With_OCSP_Tests);

   #endif

   #if defined(BOTAN_HAS_ECDSA)

class CVE_2020_0601_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("CVE-2020-0601");

         if(!Botan::EC_Group::supports_application_specific_group()) {
            result.test_note("Skipping as application specific groups are not supported");
            return {result};
         }

         if(!Botan::EC_Group::supports_named_group("secp384r1")) {
            result.test_note("Skipping as secp384r1 is not supported");
            return {result};
         }

         const auto& secp384r1 = Botan::EC_Group::from_name("secp384r1");
         const Botan::OID curveball_oid("1.3.6.1.4.1.25258.4.2020.601");
         const auto curveball = Botan::EC_Group::register_custom_group(
            curveball_oid,
            secp384r1.get_p(),
            secp384r1.get_a(),
            secp384r1.get_b(),
            BigInt(
               "0xC711162A761D568EBEB96265D4C3CEB4F0C330EC8F6DD76E39BCC849ABABB8E34378D581065DEFC77D9FCED6B39075DE"),
            BigInt(
               "0x0CB090DE23BAC8D13E67E019A91B86311E5F342DEE17FD15FB7E278A32A1EAC98FC97E18CB2F3B2C487A7DA6F40107AC"),
            secp384r1.get_order());

         const auto ca_crt = Botan::X509_Certificate::parse_file(Test::data_file("x509/cve-2020-0601/ca.pem"));
         const auto fake_ca_crt =
            Botan::X509_Certificate::parse_file(Test::data_file("x509/cve-2020-0601/fake_ca.pem"));
         const auto ee_crt = Botan::X509_Certificate::parse_file(Test::data_file("x509/cve-2020-0601/ee.pem"));

         Botan::Certificate_Store_In_Memory trusted;
         trusted.add_certificate(ca_crt);

         const Botan::Path_Validation_Options restrictions;

         const auto valid_time = Botan::calendar_point(2020, 1, 20, 0, 0, 0).to_std_timepoint();

         const auto path_result1 = Botan::x509_path_validate(std::vector<Botan::X509_Certificate>{ee_crt, fake_ca_crt},
                                                             restrictions,
                                                             trusted,
                                                             "",
                                                             Botan::Usage_Type::UNSPECIFIED,
                                                             valid_time,
                                                             std::chrono::milliseconds(0),
                                                             {});

         result.test_is_true("Validation failed", !path_result1.successful_validation());

         result.test_is_true("Expected status",
                             path_result1.result() == Botan::Certificate_Status_Code::CANNOT_ESTABLISH_TRUST);

         const auto path_result2 = Botan::x509_path_validate(std::vector<Botan::X509_Certificate>{ee_crt},
                                                             restrictions,
                                                             trusted,
                                                             "",
                                                             Botan::Usage_Type::UNSPECIFIED,
                                                             valid_time,
                                                             std::chrono::milliseconds(0),
                                                             {});

         result.test_is_true("Validation failed", !path_result2.successful_validation());

         result.test_is_true("Expected status",
                             path_result2.result() == Botan::Certificate_Status_Code::CERT_ISSUER_NOT_FOUND);

         // Verify the signature from the bad CA is actually correct
         Botan::Certificate_Store_In_Memory frusted;
         frusted.add_certificate(fake_ca_crt);

         const auto path_result3 = Botan::x509_path_validate(std::vector<Botan::X509_Certificate>{ee_crt},
                                                             restrictions,
                                                             frusted,
                                                             "",
                                                             Botan::Usage_Type::UNSPECIFIED,
                                                             valid_time,
                                                             std::chrono::milliseconds(0),
                                                             {});

         result.test_is_true("Validation succeeded", path_result3.successful_validation());

         return {result};
      }
};

BOTAN_REGISTER_TEST("x509", "x509_cve_2020_0601", CVE_2020_0601_Tests);

class Path_Validation_With_Immortal_CRL final : public Test {
   public:
      std::vector<Test::Result> run() override {
         // RFC 5280 defines the nextUpdate field as "optional" (in line with
         // the original X.509 standard), but then requires all conforming CAs
         // to always define it. For best compatibility we must deal with both.
         Test::Result result("Using a CRL without a nextUpdate field");

         if(Botan::has_filesystem_impl() == false) {
            result.test_note("Skipping due to missing filesystem access");
            return {result};
         }

         const auto root =
            Botan::X509_Certificate::parse_file(Test::data_file("x509/misc/crl_without_nextupdate/ca.pem"));
         const auto revoked_subject =
            Botan::X509_Certificate::parse_file(Test::data_file("x509/misc/crl_without_nextupdate/01.pem"));
         const auto valid_subject =
            Botan::X509_Certificate::parse_file(Test::data_file("x509/misc/crl_without_nextupdate/42.pem"));

         // Check that a CRL without nextUpdate is parsable
         const auto crl =
            Botan::X509_CRL::parse_file(Test::data_file("x509/misc/crl_without_nextupdate/valid_forever.crl"));
         result.test_is_true("this update is set", crl.this_update().time_is_set());
         result.test_is_true("next update is not set", !crl.next_update().time_is_set());
         result.test_is_true("CRL is not empty", !crl.get_revoked().empty());

         // Ensure that we support the used sig algo, otherwish stop here
         if(!Botan::EC_Group::supports_named_group("brainpool512r1")) {
            result.test_note("Cannot test path validation because signature algorithm is not support in this build");
            return {result};
         }

         Botan::Certificate_Store_In_Memory trusted;
         trusted.add_certificate(root);
         trusted.add_crl(crl);

         // Just before the CA and subject certificates expire
         // (validity from 01 March 2025 to 24 February 2026)
         const auto valid_time = Botan::calendar_point(2026, 2, 23, 0, 0, 0).to_std_timepoint();

         const auto restrictions = Botan::Path_Validation_Options().with_required_revocation_information();

         // Validate a certificate that is not listed in the CRL
         const auto valid = Botan::x509_path_validate(
            valid_subject, restrictions, trusted, "", Botan::Usage_Type::UNSPECIFIED, valid_time);
         if(!result.test_is_true("Valid certificate", valid.successful_validation())) {
            result.test_note(valid.result_string());
         }

         // Ensure that a certificate listed in the CRL is recognized as revoked
         const auto revoked = Botan::x509_path_validate(
            revoked_subject, restrictions, trusted, "", Botan::Usage_Type::UNSPECIFIED, valid_time);
         if(!result.test_is_true("No valid certificate", !revoked.successful_validation())) {
            result.test_note(revoked.result_string());
         }
         result.test_enum_eq(
            "Certificate is revoked", revoked.result(), Botan::Certificate_Status_Code::CERT_IS_REVOKED);

         return {result};
      }
};

BOTAN_REGISTER_TEST("x509", "x509_path_immortal_crl", Path_Validation_With_Immortal_CRL);

class Path_Validation_CRL_Trusted_Hash_Test final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("CRL signatures are subject to trusted hashes");

         if(Botan::has_filesystem_impl() == false) {
            result.test_note("Skipping due to missing filesystem access");
            return {result};
         }

         const auto ca = Botan::X509_Certificate::parse_file(Test::data_file("x509/crl_hash/ca.pem"));
         const auto leaf = Botan::X509_Certificate::parse_file(Test::data_file("x509/crl_hash/leaf.pem"));
         const auto crl_sha256 = Botan::X509_CRL::parse_file(Test::data_file("x509/crl_hash/crl_sha256.pem"));
         const auto crl_sha1 = Botan::X509_CRL::parse_file(Test::data_file("x509/crl_hash/crl_sha1.pem"));

         const auto validation_time = Botan::calendar_point(2027, 1, 1, 0, 0, 0).to_std_timepoint();
         const std::vector<Botan::X509_Certificate> cert_path = {leaf, ca};

         const auto default_restrictions = Botan::Path_Validation_Options()
                                              .with_accepted_key_algorithm("ECDSA", 256)
                                              .with_required_revocation_information();
         const auto sha1_restrictions = default_restrictions.with_trusted_hash("SHA-1");

         const auto crl_status = [&](const Botan::X509_CRL& crl, const Botan::Path_Validation_Options& r) {
            const std::vector<std::optional<Botan::X509_CRL>> crls = {crl};
            const auto status = Botan::PKIX::check_crl(cert_path, crls, validation_time, r);
            return status.empty() ? std::set<Botan::Certificate_Status_Code>() : status[0];
         };

         const auto path_validate = [&](const Botan::X509_CRL& crl, const Botan::Path_Validation_Options& r) {
            Botan::Certificate_Store_In_Memory trusted;
            trusted.add_certificate(ca);
            trusted.add_crl(crl);
            return Botan::x509_path_validate(leaf, r, trusted, "", Botan::Usage_Type::UNSPECIFIED, validation_time);
         };

         result.test_is_true(
            "SHA-256 CRL accepted",
            crl_status(crl_sha256, default_restrictions).contains(Botan::Certificate_Status_Code::VALID_CRL_CHECKED));

         const auto sha256_result = path_validate(crl_sha256, default_restrictions);
         if(!result.test_is_true("Path validation with SHA-256 CRL", sha256_result.successful_validation())) {
            result.test_note(sha256_result.result_string());
         }

         const auto sha1_default = crl_status(crl_sha1, default_restrictions);
         result.test_is_true("SHA-1 CRL rejected by default",
                             sha1_default.contains(Botan::Certificate_Status_Code::UNTRUSTED_HASH));
         result.test_is_false("SHA-1 CRL not used by default",
                              sha1_default.contains(Botan::Certificate_Status_Code::VALID_CRL_CHECKED));

         const auto sha1_default_result = path_validate(crl_sha1, default_restrictions);
         result.test_is_false("Path validation with SHA-1 CRL fails by default",
                              sha1_default_result.successful_validation());
         result.test_enum_eq("Path validation with SHA-1 CRL has no revocation data",
                             sha1_default_result.result(),
                             Botan::Certificate_Status_Code::NO_REVOCATION_DATA);
         result.test_is_true(
            "Path validation with SHA-1 CRL reports untrusted hash",
            !sha1_default_result.all_statuses().empty() &&
               sha1_default_result.all_statuses()[0].contains(Botan::Certificate_Status_Code::UNTRUSTED_HASH));

      #if defined(BOTAN_HAS_SHA1)
         result.test_is_true(
            "SHA-1 CRL accepted when SHA-1 is trusted",
            crl_status(crl_sha1, sha1_restrictions).contains(Botan::Certificate_Status_Code::VALID_CRL_CHECKED));

         const auto sha1_allowed_result = path_validate(crl_sha1, sha1_restrictions);
         if(!result.test_is_true("Path validation with SHA-1 CRL when SHA-1 is trusted",
                                 sha1_allowed_result.successful_validation())) {
            result.test_note(sha1_allowed_result.result_string());
         }
      #endif

         return {result};
      }
};

BOTAN_REGISTER_TEST("x509", "x509_path_crl_trusted_hash", Path_Validation_CRL_Trusted_Hash_Test);

   #endif

   #if defined(BOTAN_HAS_XMSS_RFC8391)

class XMSS_Path_Validation_Tests final : public Test {
   public:
      static Test::Result validate_self_signed(const std::string& name,
                                               const std::string& file,
                                               const Botan::calendar_point& valid_at) {
         Test::Result result(name);

         const Botan::Path_Validation_Options restrictions;
         const auto self_signed = Botan::X509_Certificate::parse_file(Test::data_file("x509/xmss/" + file));

         // Path validation does not verify the trust anchor's signature, so check it directly
         result.test_is_true("Self-signature verifies", self_signed.check_signature(*self_signed.subject_public_key()));

         const auto cert_path = std::vector<Botan::X509_Certificate>{self_signed};
         const auto valid_time = valid_at.to_std_timepoint();

         const auto status = Botan::PKIX::overall_status(
            Botan::PKIX::check_chain(cert_path, valid_time, "", Botan::Usage_Type::UNSPECIFIED, restrictions));
         result.test_str_eq("Cert validation status", Botan::to_string(status), "Verified");
         return result;
      }

      std::vector<Test::Result> run() override {
         if(Botan::has_filesystem_impl() == false) {
            return {Test::Result::Note("XMSS path validation", "Skipping due to missing filesystem access")};
         }

         // The ISARA and BouncyCastle certificates use the legacy OID and public key
         // encoding from draft-vangeest-x509-hash-sigs, the RFC 9802 certificate the
         // final ones
         const Botan::calendar_point legacy_certs_valid_at(2019, 10, 8, 4, 45, 0);
         const Botan::calendar_point rfc9802_cert_valid_at(2026, 5, 8, 4, 45, 0);

         return {
            validate_self_signed("XMSS path validation with certificate created by ISARA corp",
                                 "xmss_isara_root.pem",
                                 legacy_certs_valid_at),
            validate_self_signed("XMSS path validation with certificate created by BouncyCastle",
                                 "xmss_bouncycastle_sha256_10_root.pem",
                                 legacy_certs_valid_at),
            validate_self_signed(
               "XMSS path validation with certificate from RFC 9802", "xmss_rfc9802_root.pem", rfc9802_cert_valid_at)};
      }
};

BOTAN_REGISTER_TEST("x509", "x509_path_xmss", XMSS_Path_Validation_Tests);

   #endif

   #if defined(BOTAN_HAS_RSA) && defined(BOTAN_HAS_EMSA_PKCS1)

class CVE_2026_35580_Test final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("CVE-2026-35580");

         const Botan::Path_Validation_Options restrictions;

         const auto end_entity =
            Botan::X509_Certificate::parse_file(Test::data_file("x509/cve_2026_35580/end_entity.pem"));
         const auto trusted_root = Botan::X509_Certificate::parse_file(Test::data_file("x509/cve_2026_35580/root.pem"));

         const auto validation_time = Botan::calendar_point(2026, 3, 29, 0, 0, 0).to_std_timepoint();

         Botan::Certificate_Store_In_Memory trusted;
         trusted.add_certificate(trusted_root);

         const auto validation_result = Botan::x509_path_validate(
            {end_entity}, restrictions, {&trusted}, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

         result.test_str_eq(
            "Cert validation status", Botan::to_string(validation_result.result()), "Cannot establish trust");

         return {result};
      }
};

BOTAN_REGISTER_TEST("x509", "x509_cve_2026_35580", CVE_2026_35580_Test);

   #endif

   #if defined(BOTAN_HAS_ECDSA)

/**
* Test that the certificate path building DFS correctly handles constructing
* paths with many possible intermediates.
*/
class Path_Building_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         if(Botan::has_filesystem_impl() == false) {
            return {Test::Result::Note("X509 path building", "Skipping due to missing filesystem access")};
         }

         const std::string base_dir = "x509/path_building";
         const auto validation_time = Botan::calendar_point(2026, 4, 1, 4, 20, 0).to_std_timepoint();

         // Load root into trust store
         Botan::Certificate_Store_In_Memory trust_store;
         trust_store.add_certificate(Botan::X509_Certificate::parse_file(Test::data_file(base_dir + "/root.pem")));

         // Load the intermediates
         std::vector<Botan::X509_Certificate> intermediates;
         for(const auto& file : Test::files_in_data_dir(base_dir)) {
            if(file.find("level1_") != std::string::npos || file.find("level2_") != std::string::npos) {
               intermediates.push_back(Botan::X509_Certificate::parse_file(file));
            }
         }

         Test::Result result("X509 path building DFS");
         result.start_timer();

         const auto restrictions = Botan::Path_Validation_Options().with_accepted_key_algorithm("ECDSA", 256);

         for(const auto& [test_name, expected_result] : read_results(Test::data_file(base_dir + "/expected.txt"))) {
            const auto end_entity =
               Botan::X509_Certificate::parse_file(Test::data_file(Botan::fmt("{}/{}", base_dir, test_name)));

            std::vector<Botan::X509_Certificate> end_certs;
            end_certs.push_back(end_entity);
            end_certs.insert(end_certs.end(), intermediates.begin(), intermediates.end());

            const Botan::Path_Validation_Result validation_result = Botan::x509_path_validate(
               end_certs, restrictions, {&trust_store}, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

            result.test_str_eq(
               test_name + " path validation result", validation_result.result_string(), expected_result);
         }

         result.end_timer();
         return {result};
      }
};

BOTAN_REGISTER_TEST("x509", "x509_path_building", Path_Building_Tests);

/**
* Test that the certificate path verification fails fast on invalid signatures
*/
class Verification_Exits_Early_For_Signature_Error_Test final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("X509 path signature verification order");

         const std::string base_dir = "x509/sig_verify_order";

         const auto load = [&](std::string_view label) {
            return Botan::X509_Certificate::parse_file(Test::data_file(Botan::fmt("{}/{}.pem", base_dir, label)));
         };

         // Both int1 and leaf have invalid signatures
         const std::vector<Botan::X509_Certificate> path = {load("leaf"), load("int2"), load("int1"), load("root")};

         const auto validation_time = Botan::calendar_point(2026, 6, 1, 0, 0, 0).to_std_timepoint();
         const Botan::Path_Validation_Options restrictions;

         const auto status =
            Botan::PKIX::check_chain(path, validation_time, "", Botan::Usage_Type::UNSPECIFIED, restrictions);

         result.test_sz_eq("status size", status.size(), path.size());

         result.test_is_true("root has no errors", status[3].empty());
         result.test_is_true("int1 has signature error",
                             status[2].contains(Botan::Certificate_Status_Code::SIGNATURE_ERROR));
         // Verification stops at int1, so int2 and the leaf are never examined
         result.test_is_true("int2 was not checked", status[1].empty());
         result.test_is_true("leaf was not checked", status[0].empty());

         result.test_str_eq("overall status",
                            Botan::to_string(Botan::PKIX::overall_status(status)),
                            Botan::to_string(Botan::Certificate_Status_Code::SIGNATURE_ERROR));

         return {result};
      }
};

BOTAN_REGISTER_TEST("x509",
                    "x509_path_verify_exits_early_on_bad_sig",
                    Verification_Exits_Early_For_Signature_Error_Test);

/**
* Test that the signature on the trust anchor itself is not verified
*/
class Trust_Anchor_Signature_Not_Verified_Test final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("X509 trust anchor signature is not verified");

         const auto root = Botan::X509_Certificate::parse_file(Test::data_file("x509/bad_root_self_sig/root.pem"));
         const auto leaf = Botan::X509_Certificate::parse_file(Test::data_file("x509/bad_root_self_sig/leaf.pem"));

         result.test_is_true("Root appears self-signed", root.is_self_signed());
         result.test_is_false("Root self-signature is invalid", root.check_signature(*root.subject_public_key()));
         result.test_is_true("Leaf is signed by the root", leaf.check_signature(*root.subject_public_key()));

         Botan::Certificate_Store_In_Memory trusted;
         trusted.add_certificate(root);

         const auto validation_time = Botan::calendar_point(2026, 6, 1, 0, 0, 0).to_std_timepoint();
         const auto restrictions = Botan::Path_Validation_Options().with_accepted_key_algorithm("ECDSA", 256);

         const auto path_result =
            Botan::x509_path_validate(leaf, restrictions, trusted, "", Botan::Usage_Type::UNSPECIFIED, validation_time);

         result.test_is_true("Path validation succeeds", path_result.successful_validation());
         result.test_str_eq("Path validation result", path_result.result_string(), "Verified");

         return {result};
      }
};

BOTAN_REGISTER_TEST("x509", "x509_path_trust_anchor_sig_not_verified", Trust_Anchor_Signature_Not_Verified_Test);

class Path_Validation_Policy_Tests final : public Test {
   private:
      static Test::Result test_defaults() {
         Test::Result result("X509 path validation policy defaults");

         const Botan::Path_Validation_Policy policy;
         const Botan::Path_Validation_Restrictions restrictions;

         result.test_bool_eq("require_revocation_information",
                             policy.require_revocation_information(),
                             restrictions.require_revocation_information());
         result.test_bool_eq(
            "ocsp_all_intermediates", policy.ocsp_all_intermediates(), restrictions.ocsp_all_intermediates());
         result.test_is_true("max_ocsp_age", policy.max_ocsp_age() == restrictions.max_ocsp_age());
         result.test_is_true("trusted_ocsp_responders",
                             policy.trusted_ocsp_responders() == restrictions.trusted_ocsp_responders());
         result.test_bool_eq("ignore_trusted_root_time_range",
                             policy.ignore_trusted_root_time_range(),
                             restrictions.ignore_trusted_root_time_range());
         result.test_bool_eq("require_self_signed_trust_anchors",
                             policy.require_self_signed_trust_anchors(),
                             restrictions.require_self_signed_trust_anchors());
         result.test_bool_eq(
            "accept_ocsp_softfail", policy.accept_ocsp_softfail(), restrictions.accept_ocsp_softfail());

         for(const std::string hash : {"SHA-224",
                                       "SHA-256",
                                       "SHA-384",
                                       "SHA-512",
                                       "SHAKE-256(512)",
                                       "SHAKE-256(912)",
                                       "SHAKE-256(240)",
                                       "Truncated(SHA-256,192)"}) {
            result.test_is_true("Policy trusts " + hash, policy.hash_is_trusted(hash));
            result.test_is_true("Restrictions trust " + hash, restrictions.hash_is_trusted(hash));
         }

         for(const std::string hash : {"SHA-1", "MD5", "Streebog-256", "SHA-3(256)", ""}) {
            result.test_is_false("Policy does not trust '" + hash + "'", policy.hash_is_trusted(hash));
            result.test_is_false("Restrictions do not trust '" + hash + "'", restrictions.hash_is_trusted(hash));
         }

         const auto test_key = [&](const std::string& cert_file, bool expected) {
            const auto key = Botan::X509_Certificate::parse_file(Test::data_file(cert_file)).subject_public_key();
            result.test_bool_eq("Policy on key of " + cert_file, policy.key_is_acceptable(*key), expected);
            result.test_bool_eq("Restrictions on key of " + cert_file, restrictions.key_is_acceptable(*key), expected);
         };

         test_key("x509/crl_hash/ca.pem", true);
      #if defined(BOTAN_HAS_RSA)
         // A 1024 bit RSA key
         test_key("x509/nist/root.crt", false);
      #endif

         // The existing quirks of Path_Validation_Restrictions
         const Botan::Path_Validation_Restrictions weak(false, 80);
         result.test_is_true("Strength of 80 implies trusting SHA-1", weak.hash_is_trusted("SHA-1"));

         const Botan::Path_Validation_Restrictions any_hash(false, 110, false, std::set<std::string>());
         result.test_is_true("Empty set of hashes trusts everything", any_hash.hash_is_trusted("MD5"));

         return result;
      }

      static Test::Result test_custom_policy() {
         Test::Result result("X509 path validation with a custom policy");

         // Trusts SHA-1 in addition to the defaults, without accepting weaker keys
         class Policy_Also_Trusting_SHA1 final : public Botan::Path_Validation_Policy {
            public:
               bool hash_is_trusted(std::string_view hash_name) const override {
                  return hash_name == "SHA-1" || Path_Validation_Policy::hash_is_trusted(hash_name);
               }

               bool require_revocation_information() const override { return true; }
         };

         const auto ca = Botan::X509_Certificate::parse_file(Test::data_file("x509/crl_hash/ca.pem"));
         const auto leaf = Botan::X509_Certificate::parse_file(Test::data_file("x509/crl_hash/leaf.pem"));
         const auto crl_sha256 = Botan::X509_CRL::parse_file(Test::data_file("x509/crl_hash/crl_sha256.pem"));
         const auto crl_sha1 = Botan::X509_CRL::parse_file(Test::data_file("x509/crl_hash/crl_sha1.pem"));

         const auto validation_time = Botan::calendar_point(2027, 1, 1, 0, 0, 0).to_std_timepoint();

         const auto path_validate = [&](const Botan::Path_Validation_Policy& policy, const Botan::X509_CRL& crl) {
            Botan::Certificate_Store_In_Memory trusted;
            trusted.add_certificate(ca);
            trusted.add_crl(crl);
            return Botan::x509_path_validate(
               leaf, policy, trusted, "", Botan::Usage_Type::UNSPECIFIED, validation_time);
         };

         const auto leaf_statuses = [](const Botan::Path_Validation_Result& path_result) {
            const auto& all = path_result.all_statuses();
            return all.empty() ? std::set<Botan::Certificate_Status_Code>() : all[0];
         };

         const auto default_result = path_validate(Botan::Path_Validation_Policy(), crl_sha256);
         result.test_enum_eq("Default policy", default_result.result(), Botan::Certificate_Status_Code::OK);

         const auto rejected_key = path_validate(Policy_Rejecting_Key(ca), crl_sha256);
         result.test_enum_eq(
            "Rejected issuer key", rejected_key.result(), Botan::Certificate_Status_Code::SIGNATURE_METHOD_TOO_WEAK);

         // The key of the end entity certificate is not examined
         const auto rejected_leaf_key = path_validate(Policy_Rejecting_Key(leaf), crl_sha256);
         result.test_enum_eq("Rejected end entity key", rejected_leaf_key.result(), Botan::Certificate_Status_Code::OK);

         const auto rejected_hash = path_validate(Policy_Trusting_Hashes({"SHA-384"}), crl_sha256);
         result.test_enum_eq("Rejected hash", rejected_hash.result(), Botan::Certificate_Status_Code::UNTRUSTED_HASH);

         const auto sha256_crl = path_validate(Policy_Also_Trusting_SHA1(), crl_sha256);
         result.test_enum_eq("SHA-256 CRL", sha256_crl.result(), Botan::Certificate_Status_Code::OK);
         result.test_is_true("SHA-256 CRL was used",
                             leaf_statuses(sha256_crl).contains(Botan::Certificate_Status_Code::VALID_CRL_CHECKED));

         const auto sha1_crl_default = path_validate(Policy_Requiring_Revocation_Info(), crl_sha1);
         result.test_enum_eq("SHA-1 CRL is not used by default",
                             sha1_crl_default.result(),
                             Botan::Certificate_Status_Code::NO_REVOCATION_DATA);
         result.test_is_true("SHA-1 CRL reports untrusted hash",
                             leaf_statuses(sha1_crl_default).contains(Botan::Certificate_Status_Code::UNTRUSTED_HASH));

      #if defined(BOTAN_HAS_SHA1)
         const auto sha1_crl = path_validate(Policy_Also_Trusting_SHA1(), crl_sha1);
         result.test_enum_eq("SHA-1 CRL with SHA-1 trusted", sha1_crl.result(), Botan::Certificate_Status_Code::OK);
         result.test_is_true("SHA-1 CRL was used",
                             leaf_statuses(sha1_crl).contains(Botan::Certificate_Status_Code::VALID_CRL_CHECKED));
      #endif

         return result;
      }

      static Test::Result test_certificate_signature_hook() {
         Test::Result result("X509 path validation certificate signature hook");

      #if defined(BOTAN_HAS_SHA2_64)
         if(!Botan::EC_Group::supports_named_group("secp384r1")) {
            result.note_missing("secp384r1");
            return result;
         }

         // Records each signature it is asked about, and rejects one signature algorithm
         class Policy_Rejecting_Signature final : public Botan::Path_Validation_Policy {
            public:
               explicit Policy_Rejecting_Signature(std::string_view rejected) :
                     m_rejected(Botan::OID::from_string(rejected)) {}

               bool certificate_signature_is_acceptable(const Botan::AlgorithmIdentifier& signature_algorithm,
                                                        const Botan::Public_Key& issuer_key) const override {
                  m_seen.emplace_back(signature_algorithm.oid(), issuer_key.subject_public_key());
                  return signature_algorithm.oid() != m_rejected;
               }

               const std::vector<std::pair<Botan::OID, std::vector<uint8_t>>>& seen() const { return m_seen; }

            private:
               Botan::OID m_rejected;
               mutable std::vector<std::pair<Botan::OID, std::vector<uint8_t>>> m_seen;
         };

         // The root signs itself with ECDSA/SHA-512, and the end entity with ECDSA/SHA-384
         const auto root =
            Botan::X509_Certificate::parse_file(Test::data_file("x509/tls_chain_sig_scheme/ecdsa_root.pem"));
         const auto leaf =
            Botan::X509_Certificate::parse_file(Test::data_file("x509/tls_chain_sig_scheme/ecdsa_leaf.pem"));

         Botan::Certificate_Store_In_Memory trusted;
         trusted.add_certificate(root);

         const auto validation_time = Botan::calendar_point(2027, 1, 1, 0, 0, 0).to_std_timepoint();

         const auto validate = [&](const Botan::Path_Validation_Policy& policy) {
            return Botan::x509_path_validate(leaf, policy, trusted, "", Botan::Usage_Type::UNSPECIFIED, validation_time)
               .result();
         };

         const Policy_Rejecting_Signature rejecting_sha512("ECDSA/SHA-512");
         result.test_enum_eq("Signature of the trust anchor is not checked",
                             validate(rejecting_sha512),
                             Botan::Certificate_Status_Code::OK);
         result.test_sz_eq("Consulted once", rejecting_sha512.seen().size(), 1);
         if(rejecting_sha512.seen().size() == 1) {
            result.test_str_eq("With the end entity signature algorithm",
                               rejecting_sha512.seen()[0].first.to_formatted_string(),
                               "ECDSA/SHA-384");
            result.test_bin_eq("With the issuer key",
                               rejecting_sha512.seen()[0].second,
                               root.subject_public_key()->subject_public_key());
         }

         result.test_enum_eq("Rejected certificate signature",
                             validate(Policy_Rejecting_Signature("ECDSA/SHA-384")),
                             Botan::Certificate_Status_Code::SIGNATURE_METHOD_TOO_WEAK);
      #endif

         return result;
      }

      static Test::Result test_options() {
         Test::Result result("X509 path validation options");

         const Botan::Path_Validation_Policy defaults;
         const Botan::Path_Validation_Options options;

         result.test_bool_eq("default require_revocation_information",
                             options.require_revocation_information(),
                             defaults.require_revocation_information());
         result.test_bool_eq(
            "default ocsp_all_intermediates", options.ocsp_all_intermediates(), defaults.ocsp_all_intermediates());
         result.test_is_true("default max_ocsp_age", options.max_ocsp_age() == defaults.max_ocsp_age());
         result.test_is_true("default trusted_ocsp_responders", options.trusted_ocsp_responders() == nullptr);
         result.test_bool_eq("default ignore_trusted_root_time_range",
                             options.ignore_trusted_root_time_range(),
                             defaults.ignore_trusted_root_time_range());
         result.test_bool_eq("default require_self_signed_trust_anchors",
                             options.require_self_signed_trust_anchors(),
                             defaults.require_self_signed_trust_anchors());
         result.test_bool_eq(
            "default accept_ocsp_softfail", options.accept_ocsp_softfail(), defaults.accept_ocsp_softfail());

         result.test_is_true("with_required_revocation_information",
                             options.with_required_revocation_information().require_revocation_information());
         result.test_is_false("with_required_revocation_information(false)",
                              options.with_required_revocation_information()
                                 .with_required_revocation_information(false)
                                 .require_revocation_information());
         result.test_is_true("with_ocsp_for_all_intermediates",
                             options.with_ocsp_for_all_intermediates().ocsp_all_intermediates());
         result.test_is_true(
            "with_max_ocsp_age",
            options.with_max_ocsp_age(std::chrono::minutes(5)).max_ocsp_age() == std::chrono::minutes(5));
         result.test_is_true("with_accepted_ocsp_softfail",
                             options.with_accepted_ocsp_softfail().accept_ocsp_softfail());
         result.test_is_true("with_ignored_trusted_root_time_range",
                             options.with_ignored_trusted_root_time_range().ignore_trusted_root_time_range());
         result.test_is_false("with_non_self_signed_trust_anchors",
                              options.with_non_self_signed_trust_anchors().require_self_signed_trust_anchors());

         const auto responders = std::make_shared<Botan::Certificate_Store_In_Memory>();
         result.test_is_true(
            "with_trusted_ocsp_responders",
            options.with_trusted_ocsp_responders(responders).trusted_ocsp_responders() == responders.get());

         result.test_is_false("The original is not modified", options.require_revocation_information());

         const auto with_sha1 = options.with_trusted_hash("SHA-1");
         result.test_is_false("SHA-1 is not trusted by default", options.hash_is_trusted("SHA-1"));
         result.test_is_true("with_trusted_hash", with_sha1.hash_is_trusted("SHA-1"));
         result.test_is_true("with_trusted_hash keeps the defaults", with_sha1.hash_is_trusted("SHA-256"));
         result.test_is_false("with_untrusted_hash", options.with_untrusted_hash("SHA-256").hash_is_trusted("SHA-256"));
         result.test_is_true("with_untrusted_hash keeps the other defaults",
                             options.with_untrusted_hash("SHA-256").hash_is_trusted("SHA-384"));
         result.test_is_false("The last setting for a hash is used",
                              with_sha1.with_untrusted_hash("SHA-1").hash_is_trusted("SHA-1"));

         const auto ca = Botan::X509_Certificate::parse_file(Test::data_file("x509/crl_hash/ca.pem"));
         const auto p256 = ca.subject_public_key();

         result.test_is_true("P-256 is accepted by default", options.key_is_acceptable(*p256));
         result.test_is_false("with_minimum_key_strength",
                              options.with_minimum_key_strength(192).key_is_acceptable(*p256));
         result.test_is_true(
            "with_accepted_key_algorithm takes the place of the strength",
            options.with_minimum_key_strength(192).with_accepted_key_algorithm("ECDSA", 256).key_is_acceptable(*p256));
         result.test_is_false("with_accepted_key_algorithm checks the length",
                              options.with_accepted_key_algorithm("ECDSA", 384).key_is_acceptable(*p256));
         result.test_is_false("with_forbidden_key_algorithm",
                              options.with_forbidden_key_algorithm("ECDSA").key_is_acceptable(*p256));
         result.test_is_true("Other algorithms are not affected",
                             options.with_forbidden_key_algorithm("RSA").key_is_acceptable(*p256));
         result.test_is_true("The last setting for an algorithm is used",
                             options.with_forbidden_key_algorithm("ECDSA")
                                .with_accepted_key_algorithm("ECDSA", 256)
                                .key_is_acceptable(*p256));

         const auto ec384 = options.with_minimum_ec_key_length(384);
         result.test_is_true("with_minimum_ec_key_length at the key length",
                             options.with_minimum_ec_key_length(256).key_is_acceptable(*p256));
         result.test_is_false("with_minimum_ec_key_length above the key length", ec384.key_is_acceptable(*p256));
         result.test_is_false("Minimum EC key length applies whatever the strength",
                              ec384.with_minimum_key_strength(80).key_is_acceptable(*p256));
         result.test_is_false("Minimum EC key length applies to an accepted key algorithm",
                              ec384.with_accepted_key_algorithm("ECDSA", 256).key_is_acceptable(*p256));
         result.test_is_false(
            "Minimum EC key length does not loosen the strength",
            options.with_minimum_ec_key_length(256).with_minimum_key_strength(192).key_is_acceptable(*p256));

         if(Botan::EC_Group::supports_named_group("secp384r1")) {
            const auto p384 =
               Botan::X509_Certificate::parse_file(Test::data_file("x509/tls_chain_sig_scheme/ecdsa_root.pem"))
                  .subject_public_key();
            result.test_is_true("P-384 accepted with a minimum EC key length of 384", ec384.key_is_acceptable(*p384));
         }

      #if defined(BOTAN_HAS_ED25519)
         const auto ed25519 =
            Botan::X509_Certificate::parse_file(Test::data_file("x509/tls_chain_key_algo/ed25519_root.pem"))
               .subject_public_key();
         result.test_is_true("Ed25519 accepted by default", options.key_is_acceptable(*ed25519));
         result.test_is_false("Minimum EC key length applies to Ed25519", ec384.key_is_acceptable(*ed25519));
      #endif

      #if defined(BOTAN_HAS_RSA)
         // A 1024 bit RSA key
         const auto rsa1024 =
            Botan::X509_Certificate::parse_file(Test::data_file("x509/nist/root.crt")).subject_public_key();
         const auto accepting_rsa1024 = options.with_accepted_key_algorithm("RSA", 1024);

         result.test_is_false("1024 bit RSA is rejected by default", options.key_is_acceptable(*rsa1024));
         result.test_is_true("1024 bit RSA accepted by length", accepting_rsa1024.key_is_acceptable(*rsa1024));
         result.test_is_false("Accepting a key algorithm does not affect the hashes",
                              accepting_rsa1024.hash_is_trusted("SHA-1"));
         result.test_is_false("1024 bit RSA rejected by length",
                              options.with_accepted_key_algorithm("RSA", 2048).key_is_acceptable(*rsa1024));
         result.test_is_true("Minimum EC key length does not apply to RSA",
                             accepting_rsa1024.with_minimum_ec_key_length(4096).key_is_acceptable(*rsa1024));
      #endif

         const auto leaf = Botan::X509_Certificate::parse_file(Test::data_file("x509/crl_hash/leaf.pem"));
         const auto validation_time = Botan::calendar_point(2027, 1, 1, 0, 0, 0).to_std_timepoint();

         Botan::Certificate_Store_In_Memory trusted;
         trusted.add_certificate(ca);
         trusted.add_crl(Botan::X509_CRL::parse_file(Test::data_file("x509/crl_hash/crl_sha256.pem")));

         const auto validate = [&](const Botan::Path_Validation_Options& opts) {
            return Botan::x509_path_validate(leaf, opts, trusted, "", Botan::Usage_Type::UNSPECIFIED, validation_time)
               .result();
         };

         result.test_enum_eq("Validation with default options", validate(options), Botan::Certificate_Status_Code::OK);
         result.test_enum_eq("Validation requiring revocation information",
                             validate(options.with_required_revocation_information()),
                             Botan::Certificate_Status_Code::OK);
         result.test_enum_eq("Validation with a minimum strength above the issuer key",
                             validate(options.with_minimum_key_strength(192)),
                             Botan::Certificate_Status_Code::SIGNATURE_METHOD_TOO_WEAK);
         result.test_enum_eq("Validation with an accepted key algorithm",
                             validate(options.with_minimum_key_strength(192).with_accepted_key_algorithm("ECDSA", 256)),
                             Botan::Certificate_Status_Code::OK);
         result.test_enum_eq("Validation with a forbidden key algorithm",
                             validate(options.with_forbidden_key_algorithm("ECDSA")),
                             Botan::Certificate_Status_Code::SIGNATURE_METHOD_TOO_WEAK);
         result.test_enum_eq("Validation with a minimum EC key length at the issuer key",
                             validate(options.with_minimum_ec_key_length(256)),
                             Botan::Certificate_Status_Code::OK);
         result.test_enum_eq("Validation with a minimum EC key length above the issuer key",
                             validate(options.with_minimum_ec_key_length(257)),
                             Botan::Certificate_Status_Code::SIGNATURE_METHOD_TOO_WEAK);
         result.test_enum_eq("Validation with an untrusted hash",
                             validate(options.with_untrusted_hash("SHA-256")),
                             Botan::Certificate_Status_Code::UNTRUSTED_HASH);

         return result;
      }

   public:
      std::vector<Test::Result> run() override {
         if(Botan::has_filesystem_impl() == false) {
            return {Test::Result::Note("X509 path validation policy", "Skipping due to missing filesystem access")};
         }

         return {test_defaults(), test_custom_policy(), test_certificate_signature_hook(), test_options()};
      }
};

BOTAN_REGISTER_TEST("x509", "x509_path_validation_policy", Path_Validation_Policy_Tests);

   #endif

#endif

}  // namespace

}  // namespace Botan_Tests
