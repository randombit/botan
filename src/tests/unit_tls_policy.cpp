/*
* TLS Policy tests
*
* (C) 2016 Juraj Somorovsky
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_TLS)
   #include <botan/assert.h>
   #include <botan/certstor.h>
   #include <botan/ocsp.h>
   #include <botan/pk_keys.h>
   #include <botan/tls_callbacks.h>
   #include <botan/tls_ciphersuite.h>
   #include <botan/tls_exceptn.h>
   #include <botan/tls_policy.h>
   #include <botan/tls_signature_scheme.h>
   #include <botan/x509_crl.h>
   #include <botan/x509cert.h>
   #include <botan/internal/calendar.h>
   #include <algorithm>
#endif

#if defined(BOTAN_HAS_RSA)
   #include <botan/rsa.h>
#endif

#if defined(BOTAN_HAS_ECC_GROUP)
   #include <botan/ec_group.h>
#endif

#if defined(BOTAN_HAS_ECDH)
   #include <botan/ecdh.h>
#endif

#if defined(BOTAN_HAS_ECDSA)
   #include <botan/ecdsa.h>
#endif

#if defined(BOTAN_HAS_DIFFIE_HELLMAN)
   #include <botan/dh.h>
   #include <botan/dl_group.h>
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_TLS)
class Null_Callbacks final : public Botan::TLS::Callbacks {
   public:
      void tls_emit_data(std::span<const uint8_t> /*data*/) override {}

      void tls_record_received(uint64_t /*seq_no*/, std::span<const uint8_t> /*data*/) override {}

      void tls_alert(Botan::TLS::Alert /*alert*/) override {}
};

class TLS_Policy_Unit_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

         results.push_back(test_peer_key_acceptable_rsa(this->rng()));
         results.push_back(test_peer_key_acceptable_ecdh(this->rng()));
         results.push_back(test_peer_key_acceptable_ecdsa(this->rng()));
         results.push_back(test_peer_key_acceptable_dh());
         results.push_back(test_key_exchange_groups_to_offer());
         results.push_back(test_minimum_ecdh_group_size_selection());
         results.push_back(test_minimum_dh_group_size_selection());
         results.push_back(test_group_sizes_match_keys(this->rng()));
         results.push_back(test_signature_scheme_preference());
         results.push_back(test_choose_key_exchange_group());
         results.push_back(test_require_extended_master_secret());
         results.push_back(test_dtls_refuses_weak_ciphersuites());
         results.push_back(test_default_groups_are_available());
         results.push_back(test_group_availability_matches_key_generation(this->rng()));
         results.push_back(test_text_policy_lists());
         results.push_back(test_cert_chain_validation());
   #if defined(BOTAN_HAS_TLS_13_PQC) && defined(BOTAN_HAS_ML_KEM) && defined(BOTAN_HAS_X25519)
         results.push_back(test_hybrid_peer_key_acceptable(this->rng()));
   #endif

         return results;
      }

      static Test::Result test_text_policy_lists() {
         Test::Result result("TLS Text_Policy list parsing");

         Botan::TLS::Text_Policy policy("ciphers =  AES-256/GCM \t ChaCha20Poly1305  AES-128/GCM\n");

         const std::vector<std::string> expected = {"AES-256/GCM", "ChaCha20Poly1305", "AES-128/GCM"};
         const auto ciphers = policy.allowed_ciphers();
         if(result.test_sz_eq("runs of whitespace separate names", ciphers.size(), expected.size())) {
            for(size_t i = 0; i != expected.size(); ++i) {
               result.test_str_eq("cipher name", ciphers[i], expected[i]);
            }
         }

         policy.set("ciphers", "AES-256/GCM ");
         result.test_sz_eq("trailing space is ignored", policy.allowed_ciphers().size(), 1);

         return result;
      }

   #if defined(BOTAN_HAS_TLS_13_PQC) && defined(BOTAN_HAS_ML_KEM) && defined(BOTAN_HAS_X25519)
      static Test::Result test_hybrid_peer_key_acceptable(Botan::RandomNumberGenerator& rng) {
         Test::Result result("TLS Policy minimum ECDH group size ignores hybrid groups");

         class Min_ECDH_384_Policy final : public Botan::TLS::Policy {
            public:
               size_t minimum_ecdh_group_size() const override { return 384; }
         };

         Null_Callbacks callbacks;
         const auto group = Botan::TLS::Group_Params::HYBRID_X25519_ML_KEM_768;
         const auto key = callbacks.tls_kem_generate_key(group, rng);
         const auto key_share = key->raw_public_key_bits();

         result.test_no_throw("X25519 component is not counted",
                              [&] { callbacks.tls_kem_encapsulate(group, key_share, rng, Min_ECDH_384_Policy()); });
         result.test_no_throw("accepted by the default policy",
                              [&] { callbacks.tls_kem_encapsulate(group, key_share, rng, Botan::TLS::Policy()); });

         return result;
      }
   #endif

      static Test::Result test_default_groups_are_available() {
         Test::Result result("TLS Policy default groups are available");

         const Botan::TLS::Policy policy;
         for(const auto group : policy.key_exchange_groups()) {
            result.test_is_true(group.to_string().value_or("unknown") + " is available", group.is_available());
         }

         return result;
      }

      static Test::Result test_group_availability_matches_key_generation(Botan::RandomNumberGenerator& rng) {
         Test::Result result("TLS group availability matches key generation");

         Null_Callbacks callbacks;
         for(uint32_t code = 0; code <= 0xFFFF; ++code) {
            const Botan::TLS::Group_Params group(static_cast<uint16_t>(code));
            const auto name = group.to_string();
            if(!name.has_value()) {
               continue;
            }

            bool generated = false;
            try {
               generated = callbacks.tls_kem_generate_key(group, rng) != nullptr;
            } catch(const std::exception&) {}

            result.test_bool_eq(name.value() + " is available", group.is_available(), generated);
         }

         return result;
      }

      // RFC 9147 4.5.3 forbids _CCM_8 in DTLS absent forgery safeguards Botan does
      // not implement, and CBC+HMAC keeps a residual timing channel that DTLS
      // makes observable many times per association. Both are refused for DTLS
      // while remaining available to stream TLS.
      static Test::Result test_dtls_refuses_weak_ciphersuites() {
         Test::Result result("TLS Policy DTLS ciphersuite refusals");

         class Permissive_Policy final : public Botan::TLS::Policy {
            public:
               std::vector<std::string> allowed_ciphers() const override {
                  return {"AES-256/CCM(8)", "AES-128/CCM(8)", "AES-256/CCM", "AES-128/CCM", "AES-128/GCM", "AES-128"};
               }

               std::vector<std::string> allowed_macs() const override { return {"AEAD", "SHA-256", "SHA-1"}; }

               bool allow_tls12() const override { return true; }

               bool allow_dtls12() const override { return true; }
         };

         const Permissive_Policy policy;

         const auto classify = [&](Botan::TLS::Protocol_Version version) {
            size_t ccm_8 = 0;
            size_t cbc = 0;
            for(const auto id : policy.ciphersuite_list(version)) {
               const auto suite = Botan::TLS::Ciphersuite::by_id(id);
               if(!suite.has_value()) {
                  continue;
               }
               if(suite->uses_short_authentication_tag()) {
                  ccm_8 += 1;
               }
               if(suite->cbc_ciphersuite()) {
                  cbc += 1;
               }
            }
            return std::make_pair(ccm_8, cbc);
         };

         const auto [tls_ccm_8, tls_cbc] = classify(Botan::TLS::Protocol_Version::TLS_V12);
         const auto [dtls_ccm_8, dtls_cbc] = classify(Botan::TLS::Protocol_Version::DTLS_V12);

         // Guard against the test passing because the policy offered none at all.
   #if defined(BOTAN_HAS_AEAD_CCM)
         result.test_is_true("TLS 1.2 still offers CCM_8 suites", tls_ccm_8 > 0);
   #endif
   #if defined(BOTAN_HAS_TLS_CBC)
         result.test_is_true("TLS 1.2 still offers CBC suites", tls_cbc > 0);
   #endif
         BOTAN_UNUSED(tls_ccm_8, tls_cbc);

         result.test_sz_eq("DTLS 1.2 offers no CCM_8 suite", dtls_ccm_8, 0);
         result.test_sz_eq("DTLS 1.2 offers no CBC suite", dtls_cbc, 0);
         result.test_sz_gte("DTLS 1.2 still has usable suites",
                            policy.ciphersuite_list(Botan::TLS::Protocol_Version::DTLS_V12).size(),
                            1);

         return result;
      }

      static Test::Result test_require_extended_master_secret() {
         Test::Result result("TLS Policy require_extended_master_secret");

         const Botan::TLS::Policy default_policy;
         result.test_is_true("default Policy requires EMS", default_policy.require_extended_master_secret());

         using TP = Botan::TLS::Text_Policy;
         result.test_is_true("default text policy requires EMS", TP("").require_extended_master_secret());
         result.test_is_true("text policy override disables EMS requirement",
                             !TP("require_extended_master_secret = false").require_extended_master_secret());
         result.test_is_true("text policy override re-enables EMS requirement",
                             TP("require_extended_master_secret = true").require_extended_master_secret());
         return result;
      }

   private:
      static Test::Result test_peer_key_acceptable_rsa([[maybe_unused]] Botan::RandomNumberGenerator& rng) {
         Test::Result result("TLS Policy RSA key verification");
   #if defined(BOTAN_HAS_RSA)
         const auto rsa_key_1024 = std::make_unique<Botan::RSA_PrivateKey>(rng, 1024);
         const Botan::TLS::Policy policy;

         try {
            policy.check_peer_key_acceptable(*rsa_key_1024);
            result.test_failure("Incorrectly accepting 1024 bit RSA keys");
         } catch(Botan::TLS::TLS_Exception&) {
            result.test_success("Correctly rejecting 1024 bit RSA keys");
         }

         const auto rsa_key_2048 = std::make_unique<Botan::RSA_PrivateKey>(rng, 2048);
         policy.check_peer_key_acceptable(*rsa_key_2048);
         result.test_success("Correctly accepting 2048 bit RSA keys");
   #endif
         return result;
      }

      static Test::Result test_peer_key_acceptable_ecdh([[maybe_unused]] Botan::RandomNumberGenerator& rng) {
         Test::Result result("TLS Policy ECDH key verification");
   #if defined(BOTAN_HAS_ECDH)

         const Botan::TLS::Policy policy;

         if(Botan::EC_Group::supports_named_group("secp192r1")) {
            const auto group_192 = Botan::EC_Group::from_name("secp192r1");
            const auto ecdh_192 = std::make_unique<Botan::ECDH_PrivateKey>(rng, group_192);

            try {
               policy.check_peer_key_acceptable(*ecdh_192);
               result.test_failure("Incorrectly accepting 192 bit EC keys");
            } catch(Botan::TLS::TLS_Exception&) {
               result.test_success("Correctly rejecting 192 bit EC keys");
            }
         }

         if(Botan::EC_Group::supports_named_group("secp256r1")) {
            const auto group_256 = Botan::EC_Group::from_name("secp256r1");
            const auto ecdh_256 = std::make_unique<Botan::ECDH_PrivateKey>(rng, group_256);
            policy.check_peer_key_acceptable(*ecdh_256);
            result.test_success("Correctly accepting 256 bit EC keys");
         }
   #endif
         return result;
      }

      static Test::Result test_peer_key_acceptable_ecdsa([[maybe_unused]] Botan::RandomNumberGenerator& rng) {
         Test::Result result("TLS Policy ECDSA key verification");
   #if defined(BOTAN_HAS_ECDSA)
         const Botan::TLS::Policy policy;

         if(Botan::EC_Group::supports_named_group("secp192r1")) {
            const auto group_192 = Botan::EC_Group::from_name("secp192r1");
            const auto ecdsa_192 = std::make_unique<Botan::ECDSA_PrivateKey>(rng, group_192);

            try {
               policy.check_peer_key_acceptable(*ecdsa_192);
               result.test_failure("Incorrectly accepting 192 bit EC keys");
            } catch(Botan::TLS::TLS_Exception&) {
               result.test_success("Correctly rejecting 192 bit EC keys");
            }
         }

         if(Botan::EC_Group::supports_named_group("secp256r1")) {
            const auto group_256 = Botan::EC_Group::from_name("secp256r1");
            const auto ecdsa_256 = std::make_unique<Botan::ECDSA_PrivateKey>(rng, group_256);
            policy.check_peer_key_acceptable(*ecdsa_256);
            result.test_success("Correctly accepting 256 bit EC keys");
         }
   #endif
         return result;
      }

      static Test::Result test_peer_key_acceptable_dh() {
         Test::Result result("TLS Policy DH key verification");
   #if defined(BOTAN_HAS_DIFFIE_HELLMAN)
         const BigInt g("2");
         const BigInt p("58458002095536094658683755258523362961421200751439456159756164191494576279467");
         const Botan::DL_Group grp(p, g);
         const Botan::BigInt x("46205663093589612668746163860870963912226379131190812163519349848291472898748");
         const auto dhkey = std::make_unique<Botan::DH_PrivateKey>(grp, x);

         const Botan::TLS::Policy policy;
         try {
            policy.check_peer_key_acceptable(*dhkey);
            result.test_failure("Incorrectly accepting short bit DH keys");
         } catch(Botan::TLS::TLS_Exception&) {
            result.test_success("Correctly rejecting short bit DH keys");
         }
   #endif
         return result;
      }

      static Test::Result test_cert_chain_validation() {
         Test::Result result("TLS Policy certificate chain validation");

   #if defined(BOTAN_HAS_ECDSA) && defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)
         class Fixed_Time_Callbacks final : public Botan::TLS::Callbacks {
            public:
               void tls_emit_data(std::span<const uint8_t> /*data*/) override {}

               void tls_record_received(uint64_t /*seq_no*/, std::span<const uint8_t> /*data*/) override {}

               void tls_alert(Botan::TLS::Alert /*alert*/) override {}

               explicit Fixed_Time_Callbacks(std::chrono::system_clock::time_point now) : m_now(now) {}

               std::chrono::system_clock::time_point tls_current_timestamp() override { return m_now; }

            private:
               std::chrono::system_clock::time_point m_now;
         };

         // The CA has a P-256 key and signs with SHA-256
         const auto ca = Botan::X509_Certificate::parse_file(Test::data_file("x509/crl_hash/ca.pem"));
         const auto leaf = Botan::X509_Certificate::parse_file(Test::data_file("x509/crl_hash/leaf.pem"));
         const auto crl_sha256 = Botan::X509_CRL::parse_file(Test::data_file("x509/crl_hash/crl_sha256.pem"));
         const auto crl_sha1 = Botan::X509_CRL::parse_file(Test::data_file("x509/crl_hash/crl_sha1.pem"));

         using TP = Botan::TLS::Text_Policy;

         const auto chain_is_accepted = [&](const std::optional<Botan::X509_CRL>& crl, const TP& policy) {
            Botan::Certificate_Store_In_Memory trusted;
            trusted.add_certificate(ca);
            if(crl.has_value()) {
               trusted.add_crl(crl.value());
            }

            Fixed_Time_Callbacks callbacks(Botan::calendar_point(2027, 1, 1, 0, 0, 0).to_std_timepoint());
            try {
               callbacks.tls_verify_cert_chain({leaf}, {}, {&trusted}, Botan::Usage_Type::UNSPECIFIED, "", policy);
               return true;
            } catch(Botan::TLS::TLS_Exception&) {
               return false;
            }
         };

         result.test_is_true("Chain accepted by default policy", chain_is_accepted(crl_sha256, TP("")));

         result.test_is_false("Chain rejected without revocation information", chain_is_accepted(std::nullopt, TP("")));
         result.test_is_true("Chain accepted without revocation information if not required",
                             chain_is_accepted(std::nullopt, TP("require_cert_revocation_info = false")));

         result.test_is_true("Chain accepted at the strength of the issuer key",
                             chain_is_accepted(crl_sha256, TP("minimum_signature_strength = 128")));
         result.test_is_false("Chain rejected above the strength of the issuer key",
                              chain_is_accepted(crl_sha256, TP("minimum_signature_strength = 129")));

         result.test_is_false("SHA-1 signed CRL not used by default", chain_is_accepted(crl_sha1, TP("")));
         result.test_is_false("SHA-1 signed CRL not used at 80 bit strength",
                              chain_is_accepted(crl_sha1, TP("minimum_signature_strength = 80")));
         result.test_is_true("SHA-256 signed CRL used at 80 bit strength",
                             chain_is_accepted(crl_sha256, TP("minimum_signature_strength = 80")));

         result.test_is_true("Chain accepted at the size of the ECDSA issuer key",
                             chain_is_accepted(crl_sha256, TP("minimum_ecdsa_group_size = 256")));
         result.test_is_false("Chain rejected above the size of the ECDSA issuer key",
                              chain_is_accepted(crl_sha256, TP("minimum_ecdsa_group_size = 257")));
         result.test_is_false(
            "Minimum ECDSA size applies whatever the minimum strength",
            chain_is_accepted(crl_sha256, TP("minimum_signature_strength = 80\nminimum_ecdsa_group_size = 384")));
         result.test_is_true("Minimum RSA size does not apply to ECDSA keys",
                             chain_is_accepted(crl_sha256, TP("minimum_rsa_bits = 4096")));
         result.test_is_false("Chain rejected if ECDSA is not an allowed signature method",
                              chain_is_accepted(crl_sha256, TP("signature_methods = RSA")));

         // A root issuing an end entity certificate, with the root trusted
         const auto root_and_leaf_accepted =
            [&](const std::string& root_file, const std::string& leaf_file, const Botan::TLS::Policy& policy) {
               const auto root = Botan::X509_Certificate::parse_file(Test::data_file(root_file));
               const auto end_entity = Botan::X509_Certificate::parse_file(Test::data_file(leaf_file));

               Botan::Certificate_Store_In_Memory trusted;
               trusted.add_certificate(root);

               Fixed_Time_Callbacks callbacks(Botan::calendar_point(2027, 1, 1, 0, 0, 0).to_std_timepoint());
               try {
                  callbacks.tls_verify_cert_chain(
                     {end_entity}, {}, {&trusted}, Botan::Usage_Type::UNSPECIFIED, "", policy);
                  return true;
               } catch(Botan::TLS::TLS_Exception&) {
                  return false;
               }
            };

         // Each chain here is a root issuing a P-384 ECDSA end entity certificate
         const auto key_algo_chain_is_accepted = [&](const std::string& root_algo, const std::string& policy_text) {
            const std::string dir = "x509/tls_chain_key_algo/";
            return root_and_leaf_accepted(dir + root_algo + "_root.pem",
                                          dir + root_algo + "_leaf.pem",
                                          TP("require_cert_revocation_info = false\n" + policy_text));
         };

      #if defined(BOTAN_HAS_ED25519)
         result.test_is_false("Chain with an Ed25519 issuer rejected", key_algo_chain_is_accepted("ed25519", ""));
         result.test_is_false("Chain with an Ed25519 issuer rejected even if Ed25519 is allowed",
                              key_algo_chain_is_accepted("ed25519", "signature_methods = ECDSA RSA Ed25519"));
      #endif

      #if defined(BOTAN_HAS_ML_DSA)
         result.test_is_false("Chain with an ML-DSA issuer rejected if ML-DSA is not allowed",
                              key_algo_chain_is_accepted("mldsa", "signature_methods = ECDSA RSA"));
         result.test_is_true("Chain with an ML-DSA issuer accepted if ML-DSA is allowed",
                             key_algo_chain_is_accepted("mldsa", "signature_methods = ECDSA RSA ML-DSA"));
      #endif

      #if defined(BOTAN_HAS_RSA) && defined(BOTAN_HAS_EMSA_PKCS1)
         // Here both the intermediate and the root have 2048 bit RSA keys
         const auto rsa_leaf = Botan::X509_Certificate::parse_file(Test::data_file("x509/ocsp/bdr.pem"));
         const auto rsa_int = Botan::X509_Certificate::parse_file(Test::data_file("x509/ocsp/bdr-int.pem"));
         const auto rsa_root = Botan::X509_Certificate::parse_file(Test::data_file("x509/ocsp/bdr-root.pem"));

         const auto rsa_chain_is_accepted = [&](const std::string& policy_text) {
            Botan::Certificate_Store_In_Memory trusted;
            trusted.add_certificate(rsa_root);

            const TP policy("require_cert_revocation_info = false\n" + policy_text);

            Fixed_Time_Callbacks callbacks(Botan::calendar_point(2022, 9, 19, 16, 30, 0).to_std_timepoint());
            try {
               callbacks.tls_verify_cert_chain(
                  {rsa_leaf, rsa_int}, {}, {&trusted}, Botan::Usage_Type::UNSPECIFIED, "", policy);
               return true;
            } catch(Botan::TLS::TLS_Exception&) {
               return false;
            }
         };

         result.test_is_true("RSA chain accepted by default sizes", rsa_chain_is_accepted(""));
         result.test_is_true("RSA chain accepted at the size of the issuer keys",
                             rsa_chain_is_accepted("minimum_rsa_bits = 2048"));
         result.test_is_false("RSA chain rejected above the size of the issuer keys",
                              rsa_chain_is_accepted("minimum_rsa_bits = 2049"));
         result.test_is_false("Minimum RSA size applies whatever the minimum strength",
                              rsa_chain_is_accepted("minimum_signature_strength = 80\nminimum_rsa_bits = 3072"));
         result.test_is_false("Minimum strength applies whatever the minimum RSA size",
                              rsa_chain_is_accepted("minimum_signature_strength = 128\nminimum_rsa_bits = 1024"));
         result.test_is_true("Minimum ECDSA size does not apply to RSA keys",
                             rsa_chain_is_accepted("minimum_ecdsa_group_size = 521"));
         result.test_is_false("RSA chain rejected if RSA is not an allowed signature method",
                              rsa_chain_is_accepted("signature_methods = ECDSA"));
      #endif

         using Sig = Botan::TLS::Signature_Scheme;

         class Cert_Schemes_Policy final : public Botan::TLS::Text_Policy {
            public:
               explicit Cert_Schemes_Policy(std::optional<std::vector<Sig>> schemes, const std::string& text = "") :
                     Text_Policy("require_cert_revocation_info = false\n" + text), m_schemes(std::move(schemes)) {}

               std::optional<std::vector<Sig>> acceptable_certificate_signature_schemes() const override {
                  return m_schemes;
               }

            private:
               std::optional<std::vector<Sig>> m_schemes;
         };

         const std::string scheme_dir = "x509/tls_chain_sig_scheme/";

      #if defined(BOTAN_HAS_SHA2_64)
         // The root has a P-384 key, signs itself with SHA-512 and the end entity with SHA-384
         if(Botan::EC_Group::supports_named_group("secp384r1")) {
            const auto ecdsa_chain_is_accepted = [&](const Botan::TLS::Policy& policy) {
               return root_and_leaf_accepted(scheme_dir + "ecdsa_root.pem", scheme_dir + "ecdsa_leaf.pem", policy);
            };

            result.test_is_true("Chain accepted by default",
                                ecdsa_chain_is_accepted(Cert_Schemes_Policy(std::nullopt)));
            result.test_is_true("Acceptable signature schemes do not apply to certificates",
                                ecdsa_chain_is_accepted(
                                   Cert_Schemes_Policy(std::nullopt, "acceptable_signature_schemes = ECDSA_SHA256")));
            result.test_is_true("Signature of the trust anchor is not checked",
                                ecdsa_chain_is_accepted(Cert_Schemes_Policy(std::vector<Sig>{Sig::ECDSA_SHA384})));
            result.test_is_false(
               "Chain rejected if its signature scheme is not acceptable",
               ecdsa_chain_is_accepted(Cert_Schemes_Policy(std::vector<Sig>{Sig::ECDSA_SHA256, Sig::ECDSA_SHA512})));
            result.test_is_false("Chain rejected if no certificate signature scheme is acceptable",
                                 ecdsa_chain_is_accepted(Cert_Schemes_Policy(std::vector<Sig>{})));
         }
      #endif

      #if defined(BOTAN_HAS_RSA) && defined(BOTAN_HAS_PSS) && defined(BOTAN_HAS_SHA2_64)
         // The end entity certificates are signed with RSA-PSS and SHA-256, with a salt of 32 or 20 bytes
         const auto pss_chain_is_accepted = [&](const std::string& leaf_file, std::optional<std::vector<Sig>> schemes) {
            return root_and_leaf_accepted(
               scheme_dir + "rsa_root.pem", scheme_dir + leaf_file, Cert_Schemes_Policy(std::move(schemes)));
         };

         result.test_is_true("RSA-PSS chain accepted by default",
                             pss_chain_is_accepted("rsa_pss_leaf.pem", std::nullopt));
         result.test_is_true("RSA-PSS chain accepted with its scheme",
                             pss_chain_is_accepted("rsa_pss_leaf.pem", std::vector<Sig>{Sig::RSA_PSS_SHA256}));
         result.test_is_false(
            "RSA-PSS chain rejected with another hash",
            pss_chain_is_accepted("rsa_pss_leaf.pem", std::vector<Sig>{Sig::RSA_PSS_SHA384, Sig::RSA_PKCS1_SHA256}));
         result.test_is_false("RSA-PSS chain rejected with a salt shorter than the hash",
                              pss_chain_is_accepted("rsa_pss_salt20_leaf.pem", std::vector<Sig>{Sig::RSA_PSS_SHA256}));
      #endif
   #endif

         return result;
      }

      static Test::Result test_key_exchange_groups_to_offer() {
         Test::Result result("TLS Policy key share offering");

         using G = Botan::TLS::Group_Params;
         using TP = Botan::TLS::Text_Policy;

         const auto same_groups = [](const std::vector<G>& a, const std::vector<G>& b) {
            return a.size() == b.size() &&
                   std::all_of(a.begin(), a.end(), [&](G g) { return std::find(b.begin(), b.end(), g) != b.end(); });
         };

         // Skips (rather than fails) when the build lacks one of the groups
         const auto check_offers =
            [&](std::string_view what, const std::vector<G>& groups, const std::vector<G>& expected) {
               std::string config = "key_exchange_groups =";
               for(const auto g : groups) {
                  if(!g.is_available()) {
                     return;
                  }
                  config += " " + g.to_string().value();
               }
               result.test_is_true(what, same_groups(TP(config).key_exchange_groups_to_offer(), expected));
            };

         const G x25519_mlkem768(G::HYBRID_X25519_ML_KEM_768);
         const G p384(G::SECP384R1);

         if(x25519_mlkem768.is_available() && p384.is_available()) {
            const std::vector<G> expected = {x25519_mlkem768, p384};
            result.test_is_true("default TLS Policy offers X25519/ML-KEM-768 and P-384",
                                same_groups(Botan::TLS::Policy().key_exchange_groups_to_offer(), expected));
            result.test_is_true("default behaviour from text policy",
                                same_groups(TP("").key_exchange_groups_to_offer(), expected));
         }

         check_offers("first ECC group without PQ or P-384", {G::X25519, G::SECP256R1}, {G::X25519});
         check_offers("P-384 even if not the first ECC group", {G::X25519, G::SECP256R1, G::SECP384R1}, {G::SECP384R1});
         check_offers("first PQ group plus ECC",
                      {G::HYBRID_SECP256R1_ML_KEM_768, G::HYBRID_X25519_ML_KEM_768, G::X25519},
                      {G::HYBRID_SECP256R1_ML_KEM_768, G::X25519});
         check_offers("PQ group only", {G::HYBRID_X25519_ML_KEM_768}, {G::HYBRID_X25519_ML_KEM_768});
         check_offers("skips groups not usable in TLS 1.3",
                      {G::BRAINPOOL512R1, G::BRAINPOOL256R1TLS13},
                      {G::BRAINPOOL256R1TLS13});
         check_offers("falls back to the first group", {G::FFDHE_2048, G::FFDHE_3072}, {G::FFDHE_2048});

         result.test_is_true("no offerings",
                             TP("key_exchange_groups_to_offer = none").key_exchange_groups_to_offer().empty());

         const std::string two_groups = "key_exchange_groups_to_offer = secp256r1 ffdhe/ietf/4096";
         result.test_sz_eq("list of offerings (size)", TP(two_groups).key_exchange_groups_to_offer().size(), 2);
         result.test_is_true("list of offerings (0)",
                             TP(two_groups).key_exchange_groups_to_offer()[0] == Botan::TLS::Group_Params::SECP256R1);
         result.test_is_true("list of offerings (1)",
                             TP(two_groups).key_exchange_groups_to_offer()[1] == Botan::TLS::Group_Params::FFDHE_4096);

         return result;
      }

      static Test::Result test_minimum_ecdh_group_size_selection() {
         Test::Result result("TLS Policy minimum ECDH group size in group selection");

         using GP = Botan::TLS::Group_Params;
         using TP = Botan::TLS::Text_Policy;

         const GP x25519 = GP::X25519;
         const GP p256 = GP::SECP256R1;
         const GP p384 = GP::SECP384R1;

         if(!x25519.is_available() || !p256.is_available() || !p384.is_available()) {
            result.note_missing("x25519, secp256r1 and secp384r1");
            return result;
         }

         const TP policy("key_exchange_groups = x25519 secp256r1 secp384r1\nminimum_ecdh_group_size = 384\n");

         const auto offers = policy.key_exchange_groups_to_offer();
         if(result.test_sz_eq("one share offered", offers.size(), 1)) {
            result.test_u16_eq("share of the first large enough group", offers[0].wire_code(), p384.wire_code());
         }

         result.test_u16_eq("offered small share is not selected",
                            policy.choose_key_exchange_group({x25519, p256, p384}, {x25519}).wire_code(),
                            p384.wire_code());
         result.test_u16_eq("small groups are not selected",
                            policy.choose_key_exchange_group({x25519, p256}, {}).wire_code(),
                            GP(GP::NONE).wire_code());

         const TP only_small("key_exchange_groups = x25519\nminimum_ecdh_group_size = 384\n");
         result.test_is_true("no share offered if no group is large enough",
                             only_small.key_exchange_groups_to_offer().empty());

         const GP hybrid = GP::HYBRID_X25519_ML_KEM_768;
         if(hybrid.is_available()) {
            const TP hybrid_policy("key_exchange_groups = x25519/ML-KEM-768 x25519\nminimum_ecdh_group_size = 384\n");
            result.test_u16_eq("hybrid group is selected",
                               hybrid_policy.choose_key_exchange_group({x25519, hybrid}, {hybrid}).wire_code(),
                               hybrid.wire_code());

            const auto hybrid_offers = hybrid_policy.key_exchange_groups_to_offer();
            if(result.test_sz_eq("one hybrid share offered", hybrid_offers.size(), 1)) {
               result.test_u16_eq("hybrid share offered", hybrid_offers[0].wire_code(), hybrid.wire_code());
            }
         }

         return result;
      }

      static Test::Result test_minimum_dh_group_size_selection() {
         Test::Result result("TLS Policy minimum DH group size in group selection");

         using GP = Botan::TLS::Group_Params;
         using TP = Botan::TLS::Text_Policy;

         const GP ffdhe2048 = GP::FFDHE_2048;
         const GP ffdhe3072 = GP::FFDHE_3072;

         if(!ffdhe2048.is_available() || !ffdhe3072.is_available()) {
            result.note_missing("FFDHE groups");
            return result;
         }

         const TP policy("key_exchange_groups = ffdhe/ietf/2048 ffdhe/ietf/3072\nminimum_dh_group_size = 3072\n");

         const auto offers = policy.key_exchange_groups_to_offer();
         if(result.test_sz_eq("one share offered", offers.size(), 1)) {
            result.test_u16_eq("share of the first large enough group", offers[0].wire_code(), ffdhe3072.wire_code());
         }

         result.test_u16_eq("offered small share is not selected",
                            policy.choose_key_exchange_group({ffdhe2048, ffdhe3072}, {ffdhe2048}).wire_code(),
                            ffdhe3072.wire_code());
         result.test_u16_eq("small groups are not selected",
                            policy.choose_key_exchange_group({ffdhe2048}, {}).wire_code(),
                            GP(GP::NONE).wire_code());
         result.test_u16_eq(
            "default DH group is large enough", policy.default_dh_group().wire_code(), ffdhe3072.wire_code());

         result.test_u16_eq(
            "default DH group without FFDHE groups",
            TP("key_exchange_groups = secp384r1\nminimum_dh_group_size = 3072\n").default_dh_group().wire_code(),
            ffdhe3072.wire_code());
         result.test_u16_eq("default DH group of the default policy",
                            Botan::TLS::Policy().default_dh_group().wire_code(),
                            ffdhe2048.wire_code());
         result.test_u16_eq("no default DH group if none is large enough",
                            TP("minimum_dh_group_size = 8193\n").default_dh_group().wire_code(),
                            GP(GP::NONE).wire_code());

         return result;
      }

      static Test::Result test_group_sizes_match_keys(Botan::RandomNumberGenerator& rng) {
         Test::Result result("TLS Policy group sizes match the key sizes");

         class Single_Group_Policy final : public Botan::TLS::Policy {
            public:
               Single_Group_Policy(Botan::TLS::Group_Params group, size_t min_bits) :
                     m_group(group), m_min_bits(min_bits) {}

               std::vector<Botan::TLS::Group_Params> key_exchange_groups() const override { return {m_group}; }

               size_t minimum_ecdh_group_size() const override { return m_min_bits; }

               size_t minimum_dh_group_size() const override { return m_min_bits; }

            private:
               Botan::TLS::Group_Params m_group;
               size_t m_min_bits;
         };

         Null_Callbacks callbacks;
         for(uint32_t code = 0; code <= 0xFFFF; ++code) {
            const Botan::TLS::Group_Params group(static_cast<uint16_t>(code));
            if(!(group.is_pure_ecc_group() || group.is_dh_named_group()) || !group.is_available()) {
               continue;
            }

            const auto name = group.to_string().value_or("unknown");
            const size_t bits = callbacks.tls_generate_ephemeral_key(group, rng)->key_length();

            result.test_u16_eq(name + " selected at its own size",
                               Single_Group_Policy(group, bits).choose_key_exchange_group({group}, {}).wire_code(),
                               group.wire_code());
            result.test_u16_eq(name + " not selected below its size",
                               Single_Group_Policy(group, bits + 1).choose_key_exchange_group({group}, {}).wire_code(),
                               Botan::TLS::Group_Params(Botan::TLS::Group_Params::NONE).wire_code());
         }

         return result;
      }

      static Test::Result test_signature_scheme_preference() {
         Test::Result result("TLS Policy signature scheme preference");
   #if defined(BOTAN_HAS_ML_DSA)
         using Sig = Botan::TLS::Signature_Scheme;
         const std::vector<Sig> preferred = {Sig::ML_DSA_65, Sig::ML_DSA_87, Sig::ML_DSA_44};
         const auto schemes = Botan::TLS::Policy().allowed_signature_schemes();

         if(result.test_sz_gte("default TLS Policy has ML-DSA schemes", schemes.size(), preferred.size())) {
            for(size_t i = 0; i != preferred.size(); ++i) {
               result.test_u16_eq(
                  "default TLS Policy prefers ML-DSA", schemes[i].wire_code(), preferred[i].wire_code());
            }
         }
   #endif
         return result;
      }

      static Test::Result test_choose_key_exchange_group() {
         Test::Result result("TLS Policy default key exchange group selection");

         using G = Botan::TLS::Group_Params;

         // Skips (rather than fails) when the build lacks one of the groups
         const auto check = [&](std::string_view what,
                                const std::vector<G>& supported_by_peer,
                                const std::vector<G>& offered_by_peer,
                                G expected) {
            for(const auto g : supported_by_peer) {
               if(!g.is_available()) {
                  return;
               }
            }
            const auto chosen = Botan::TLS::Policy().choose_key_exchange_group(supported_by_peer, offered_by_peer);
            result.test_u16_eq(what, chosen.wire_code(), expected.wire_code());
         };

         check("PQ share is taken",
               {G::HYBRID_X25519_ML_KEM_768, G::X25519},
               {G::HYBRID_X25519_ML_KEM_768, G::X25519},
               G::HYBRID_X25519_ML_KEM_768);
         check("PQ group without a share is requested",
               {G::X25519, G::SECP256R1, G::HYBRID_X25519_ML_KEM_768},
               {G::X25519},
               G::HYBRID_X25519_ML_KEM_768);
         check("peer's order decides between PQ shares",
               {G::HYBRID_SECP256R1_ML_KEM_768, G::HYBRID_X25519_ML_KEM_768},
               {G::HYBRID_SECP256R1_ML_KEM_768, G::HYBRID_X25519_ML_KEM_768},
               G::HYBRID_SECP256R1_ML_KEM_768);
         check("classical share is taken without PQ support",
               {G::X25519, G::SECP256R1, G::SECP384R1},
               {G::X25519},
               G::X25519);
         check("larger groups preferred without a share", {G::X25519, G::SECP256R1, G::SECP384R1}, {}, G::SECP384R1);

         return result;
      }
};

BOTAN_REGISTER_TEST("tls", "tls_policy", TLS_Policy_Unit_Tests);

#endif

}  // namespace

}  // namespace Botan_Tests
