/*
* (C) 1999-2019 Jack Lloyd
* (C) 2019      René Meusel
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_CERTSTOR_FLATFILE)

   #include "test_certstor_utils.h"
   #include <botan/certstor_flatfile.h>
   #include <algorithm>

namespace Botan_Tests {

namespace {

std::string get_valid_ca_bundle_path() {
   return Test::data_file("x509/misc/certstor/valid_ca_bundle.pem");
}

std::string get_ca_bundle_containing_user_cert() {
   return Test::data_file("x509/misc/certstor/ca_bundle_containing_non_ca.pem");
}

Test::Result open_certificate_store() {
   Test::Result result("Flatfile Certificate Store - Open Store");

   try {
      result.start_timer();
      const Botan::Flatfile_Certificate_Store unused(get_valid_ca_bundle_path());
      result.end_timer();
      result.test_sz_gt("found some certificates", unused.all_subjects().size(), 0);
   } catch(std::exception& e) {
      result.test_failure(e.what());
   }

   result.test_success();

   return result;
}

Test::Result find_certificate_by_pubkey_sha1() {
   Test::Result result("Flatfile Certificate Store - Find Certificate by SHA1(pubkey)");

   try {
      result.start_timer();
      const Botan::Flatfile_Certificate_Store certstore(get_valid_ca_bundle_path());
      auto cert = certstore.find_cert_by_pubkey_sha1(get_key_id());
      result.end_timer();

      if(result.test_opt_not_null("found certificate", cert)) {
         auto cns = cert->subject_dn().get_attribute("CN");
         result.test_sz_eq("exactly one CN", cns.size(), 1);
         result.test_str_eq("CN", cns.front(), get_subject_cn());
      }
   } catch(std::exception& e) {
      result.test_failure(e.what());
   }

   result.test_throws("on invalid SHA1 hash data", [&] {
      const Botan::Flatfile_Certificate_Store certstore(get_valid_ca_bundle_path());
      certstore.find_cert_by_pubkey_sha1({});
   });

   return result;
}

Test::Result find_cert_by_subject_dn() {
   Test::Result result("Flatfile Certificate Store - Find Certificate by subject DN");

   try {
      const auto dn = get_dn();

      result.start_timer();
      const Botan::Flatfile_Certificate_Store certstore(get_valid_ca_bundle_path());
      auto cert = certstore.find_cert(dn, std::vector<uint8_t>());
      result.end_timer();

      if(result.test_opt_not_null("found certificate", cert)) {
         auto cns = cert->subject_dn().get_attribute("CN");
         result.test_sz_eq("exactly one CN", cns.size(), 1);
         result.test_str_eq("CN", cns.front(), get_subject_cn());
      }
   } catch(std::exception& e) {
      result.test_failure(e.what());
   }

   return result;
}

Test::Result find_cert_by_utf8_subject_dn() {
   Test::Result result("Flatfile Certificate Store - Find Certificate by UTF8 subject DN");

   try {
      const auto dn = get_utf8_dn();

      result.start_timer();
      const Botan::Flatfile_Certificate_Store certstore(get_valid_ca_bundle_path());
      auto cert = certstore.find_cert(dn, std::vector<uint8_t>());

      result.end_timer();

      if(result.test_opt_not_null("found certificate", cert)) {
         auto cns = cert->subject_dn().get_attribute("CN");
         result.test_sz_eq("exactly one CN", cns.size(), 1);
         result.test_str_eq("CN", cns.front(), "D-TRUST Root Class 3 CA 2 EV 2009");
      }
   } catch(std::exception& e) {
      result.test_failure(e.what());
   }

   return result;
}

Test::Result find_cert_by_subject_dn_and_key_id() {
   Test::Result result("Flatfile Certificate Store - Find Certificate by subject DN and key ID");

   try {
      const auto dn = get_dn();

      result.start_timer();
      const Botan::Flatfile_Certificate_Store certstore(get_valid_ca_bundle_path());
      auto cert = certstore.find_cert(dn, get_key_id());
      result.end_timer();

      if(result.test_opt_not_null("found certificate", cert)) {
         auto cns = cert->subject_dn().get_attribute("CN");
         result.test_sz_eq("exactly one CN", cns.size(), 1);
         result.test_str_eq("CN", cns.front(), get_subject_cn());
      }
   } catch(std::exception& e) {
      result.test_failure(e.what());
   }

   return result;
}

Test::Result find_certs_by_subject_dn_and_key_id() {
   Test::Result result("Flatfile Certificate Store - Find Certificates by subject DN and key ID");

   try {
      const auto dn = get_dn();

      result.start_timer();
      const Botan::Flatfile_Certificate_Store certstore(get_valid_ca_bundle_path());
      auto certs = certstore.find_all_certs(dn, get_key_id());
      result.end_timer();

      if(result.test_is_true("result not empty", !certs.empty()) &&
         result.test_sz_eq("exactly one certificate", certs.size(), 1)) {
         auto cns = certs.front().subject_dn().get_attribute("CN");
         result.test_sz_eq("exactly one CN", cns.size(), 1);
         result.test_str_eq("CN", cns.front(), get_subject_cn());
      }
   } catch(std::exception& e) {
      result.test_failure(e.what());
   }

   return result;
}

Test::Result find_all_subjects() {
   Test::Result result("Flatfile Certificate Store - Find all Certificate Subjects");

   try {
      result.start_timer();
      const Botan::Flatfile_Certificate_Store certstore(get_valid_ca_bundle_path());
      auto subjects = certstore.all_subjects();
      result.end_timer();

      if(result.test_is_true("result not empty", !subjects.empty())) {
         const auto dn = get_dn();
         const auto needle = std::find_if(
            subjects.cbegin(), subjects.cend(), [=](const Botan::X509_DN& subject) { return subject == dn; });

         if(result.test_is_true("found expected certificate", needle != subjects.end())) {
            result.test_is_true("expected certificate", *needle == dn);
         }
      }
   } catch(std::exception& e) {
      result.test_failure(e.what());
   }

   return result;
}

Test::Result no_certificate_matches() {
   Test::Result result("Flatfile Certificate Store - can deal with no matches (regression test)");

   try {
      const auto dn = get_unknown_dn();
      const auto kid = get_unknown_key_id();

      result.start_timer();
      const Botan::Flatfile_Certificate_Store certstore(get_valid_ca_bundle_path());

      const auto certs = certstore.find_all_certs(dn, kid);
      const auto cert = certstore.find_cert(dn, kid);
      const auto pubk_cert = certstore.find_cert_by_pubkey_sha1(kid);
      result.end_timer();

      result.test_is_true("find_all_certs did not find the dummy", certs.empty());
      result.test_is_true("find_cert did not find the dummy", !cert);
      result.test_is_true("find_cert_by_pubkey_sha1 did not find the dummy", !pubk_cert);
   } catch(std::exception& e) {
      result.test_failure(e.what());
   }

   return result;
}

Test::Result certstore_contains_user_certificate() {
   Test::Result result("Flatfile Certificate Store - rejects bundles with non-CA certs");

   try {
      result.start_timer();
      const Botan::Flatfile_Certificate_Store certstore(get_ca_bundle_containing_user_cert());
      result.test_failure("CA bundle with non-CA certs should be rejected");
   } catch(Botan::Invalid_Argument&) {
      result.test_success();
   }

   return result;
}

Test::Result find_cert_by_issuer_dn_and_serial_number() {
   Test::Result result("Flatfile Certificate Store - Find Certificate by issuer DN and serial number");

   try {
      result.start_timer();
      const Botan::Flatfile_Certificate_Store certstore(get_valid_ca_bundle_path());
      auto cert = certstore.find_cert_by_issuer_dn_and_serial_number(get_dn(), get_serial_number());
      result.end_timer();

      if(result.test_opt_not_null("found certificate", cert)) {
         auto cns = cert->subject_dn().get_attribute("CN");
         result.test_sz_eq("exactly one CN", cns.size(), 1);
         result.test_str_eq("CN", cns.front(), get_subject_cn());
         result.test_bin_eq("serial number", cert->serial_number(), get_serial_number());
      }
   } catch(std::exception& e) {
      result.test_failure(e.what());
   }

   return result;
}

std::vector<std::string> subject_cns(const Botan::Flatfile_Certificate_Store& store) {
   std::vector<std::string> cns;
   for(const auto& dn : store.all_subjects()) {
      cns.push_back(dn.get_first_attribute("CN"));
   }
   std::sort(cns.begin(), cns.end());
   return cns;
}

Test::Result trusted_certificates() {
   Test::Result result("Flatfile Certificate Store - TRUSTED CERTIFICATE objects");

   try {
      const Botan::Flatfile_Certificate_Store certstore(Test::data_file("x509/misc/certstor/trusted_ca_bundle.pem"));
      const auto cns = subject_cns(certstore);
      result.test_sz_eq("all four roots loaded", cns.size(), 4);
      result.test_is_true("generated root loaded", std::find(cns.begin(), cns.end(), "Generated Root") != cns.end());
   } catch(std::exception& e) {
      result.test_failure(e.what());
   }

   return result;
}

Test::Result mixed_bundle() {
   Test::Result result("Flatfile Certificate Store - malformed and foreign objects are skipped");

   try {
      const Botan::Flatfile_Certificate_Store certstore(Test::data_file("x509/misc/certstor/mixed_ca_bundle.pem"));
      const auto cns = subject_cns(certstore);
      // The three roots of valid_ca_bundle.pem, but not the generated root,
      // which only appears with malformed trust settings or a truncated body
      result.test_sz_eq("three roots loaded", cns.size(), 3);
      result.test_is_true("generated root skipped", std::find(cns.begin(), cns.end(), "Generated Root") == cns.end());
      result.test_is_true("X509 CERTIFICATE label accepted",
                          std::find(cns.begin(), cns.end(), "D-TRUST Root Class 3 CA 2 EV 2009") != cns.end());
   } catch(std::exception& e) {
      result.test_failure(e.what());
   }

   return result;
}

class Certstor_Flatfile_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

         results.push_back(open_certificate_store());
         results.push_back(find_certificate_by_pubkey_sha1());
         results.push_back(find_cert_by_subject_dn());
         results.push_back(find_cert_by_utf8_subject_dn());
         results.push_back(find_cert_by_subject_dn_and_key_id());
         results.push_back(find_certs_by_subject_dn_and_key_id());
         results.push_back(find_all_subjects());
         results.push_back(no_certificate_matches());
         results.push_back(certstore_contains_user_certificate());
         results.push_back(find_cert_by_issuer_dn_and_serial_number());
         results.push_back(trusted_certificates());
         results.push_back(mixed_bundle());

         return results;
      }
};

BOTAN_REGISTER_TEST("x509", "certstor_flatfile", Certstor_Flatfile_Tests);

}  // namespace

}  // namespace Botan_Tests

#endif
