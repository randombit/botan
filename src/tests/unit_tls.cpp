/*
* (C) 2014,2015,2018 Jack Lloyd
*     2016 Matthias Gierlings
*     2017 René Korthaus, Rohde & Schwarz Cybersecurity
*     2017 Harry Reimann, Rohde & Schwarz Cybersecurity
*     2023 René Meusel, Rohde & Schwarz Cybersecurity
*     2026 René Meusel, Rohde & Schwarz Networks and Cybersecurity
*     2025 Lars Dürkop, CARIAD SE
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"
#include <chrono>
#include <memory>
#include <vector>

#if defined(BOTAN_HAS_TLS) && defined(BOTAN_HAS_RSA)

   #include <botan/aead.h>
   #include <botan/block_cipher.h>
   #include <botan/certstor.h>
   #include <botan/dl_group.h>
   #include <botan/hash.h>
   #include <botan/kdf.h>
   #include <botan/mac.h>
   #include <botan/rng.h>
   #include <botan/tls_callbacks.h>
   #include <botan/tls_client.h>
   #include <botan/tls_crypto_operations.h>
   #include <botan/tls_exceptn.h>
   #include <botan/tls_extensions.h>
   #include <botan/tls_external_psk.h>
   #include <botan/tls_handshake_msg.h>

   #if defined(BOTAN_HAS_TLS_13)
      #include <botan/tls_messages_13.h>
   #endif
   #include <botan/tls_policy.h>
   #include <botan/tls_server.h>
   #include <botan/tls_session_manager_memory.h>
   #include <botan/tls_session_manager_noop.h>
   #include <botan/tls_signature_scheme.h>
   #include <botan/internal/fmt.h>
   #include <botan/internal/stl_util.h>
   #include <botan/internal/tls_reader.h>

   #include <botan/ec_group.h>
   #include <botan/ecdh.h>
   #include <botan/ecdsa.h>
   #include <botan/hex.h>
   #include <botan/pk_ops.h>
   #include <botan/pkcs10.h>
   #include <botan/rsa.h>
   #include <botan/x509_ca.h>
   #include <botan/x509self.h>

   #if defined(BOTAN_HAS_TLS_SQLITE3_SESSION_MANAGER)
      #include <botan/tls_session_manager_sqlite.h>
   #endif

#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_TLS) && defined(BOTAN_HAS_RSA)

class Credentials_Manager_Test final : public Botan::Credentials_Manager {
   public:
      Credentials_Manager_Test(bool with_client_certs,
                               const Botan::X509_Certificate& rsa_cert,
                               Botan::Private_Key* rsa_key,
                               const Botan::X509_Certificate& rsa_ca,
                               const Botan::X509_CRL& rsa_crl,
                               const Botan::X509_Certificate& ecdsa_cert,
                               Botan::Private_Key* ecdsa_key,
                               const Botan::X509_Certificate& ecdsa_ca,
                               const Botan::X509_CRL& ecdsa_crl) :
            m_rsa_cert(rsa_cert),
            m_rsa_ca(rsa_ca),
            m_rsa_key(rsa_key),
            m_ecdsa_cert(ecdsa_cert),
            m_ecdsa_ca(ecdsa_ca),
            m_ecdsa_key(ecdsa_key),
            m_provides_client_certs(with_client_certs) {
         auto store = std::make_unique<Botan::Certificate_Store_In_Memory>();
         store->add_certificate(m_rsa_ca);
         store->add_certificate(m_ecdsa_ca);
         store->add_crl(rsa_crl);
         store->add_crl(ecdsa_crl);

         m_stores.push_back(std::move(store));
      }

      std::vector<Botan::Certificate_Store*> trusted_certificate_authorities(const std::string& /*type*/,
                                                                             const std::string& /*context*/) override {
         std::vector<Botan::Certificate_Store*> v;
         v.reserve(m_stores.size());
         for(const auto& store : m_stores) {
            v.push_back(store.get());
         }
         return v;
      }

      std::vector<Botan::X509_Certificate> find_cert_chain(
         const std::vector<std::string>& cert_key_types,
         const std::vector<Botan::AlgorithmIdentifier>& cert_signature_schemes,
         const std::vector<Botan::X509_DN>& acceptable_CAs,
         const std::string& type,
         const std::string& context) override {
         BOTAN_UNUSED(context);
         std::vector<Botan::X509_Certificate> chain;

         if(m_acceptable_cas.empty()) {
            m_acceptable_cas = acceptable_CAs;
         }

         if(type == "tls-client" && m_provides_client_certs) {
            m_last_client_cert_key_types = cert_key_types;
            m_last_client_cert_sig_scheme_count = cert_signature_schemes.size();
         }

         if(type == "tls-server" || (type == "tls-client" && m_provides_client_certs)) {
            for(const auto& key_type : cert_key_types) {
               if(key_type == "RSA") {
                  chain.push_back(m_rsa_cert);
                  chain.push_back(m_rsa_ca);
                  break;
               } else if(key_type == "ECDSA") {
                  chain.push_back(m_ecdsa_cert);
                  chain.push_back(m_ecdsa_ca);
                  break;
               }
            }
         }

         return chain;
      }

      std::shared_ptr<Botan::Private_Key> private_key_for(const Botan::X509_Certificate& crt,
                                                          const std::string& /*type*/,
                                                          const std::string& /*context*/) override {
         if(crt == m_rsa_cert) {
            return m_rsa_key;
         }
         if(crt == m_ecdsa_cert) {
            return m_ecdsa_key;
         }
         return nullptr;
      }

      Botan::secure_vector<uint8_t> session_ticket_key() override {
         return Botan::hex_decode_locked("AABBCCDDEEFF012345678012345678");
      }

      Botan::secure_vector<uint8_t> dtls_cookie_secret() override {
         return Botan::hex_decode_locked("4AEA5EAD279CADEB537A594DA0E9DE3A");
      }

      std::vector<Botan::TLS::ExternalPSK> find_preshared_keys(
         std::string_view host,
         Botan::TLS::Connection_Side whoami,
         const std::vector<std::string>& identities = {},
         const std::optional<std::string>& prf = std::nullopt) override {
         if(identities.empty()) {
            return Botan::Credentials_Manager::find_preshared_keys(host, whoami, identities, prf);
         }

         std::vector<Botan::TLS::ExternalPSK> psks;

         if(host == "server.example.com") {
            // PSKs for server and client are equal. For the sake of clarity,
            // we're not simplifying this code further
            if(whoami == Botan::TLS::Connection_Side::Client) {
               psks.emplace_back(
                  std::string{}, "SHA-256", Botan::hex_decode_locked("20B602D1475F2DF888FCB60D2AE03AFD"));
            }

            if(whoami == Botan::TLS::Connection_Side::Server) {
               psks.emplace_back(
                  std::string{}, "SHA-256", Botan::hex_decode_locked("20B602D1475F2DF888FCB60D2AE03AFD"));
            }
         }

         return psks;
      }

      const std::vector<Botan::X509_DN>& get_acceptable_cas() const { return m_acceptable_cas; }

      // The cert_key_types and number of cert_signature_schemes passed to the
      // most recent tls-client find_cert_chain() call, used to check that the
      // TLS 1.2 client narrows its credential selection to the peer's
      // CertificateRequest signature_algorithms.
      const std::vector<std::string>& last_client_cert_key_types() const { return m_last_client_cert_key_types; }

      size_t last_client_cert_sig_scheme_count() const { return m_last_client_cert_sig_scheme_count; }

   private:
      Botan::X509_Certificate m_rsa_cert, m_rsa_ca;
      std::shared_ptr<Botan::Private_Key> m_rsa_key;

      Botan::X509_Certificate m_ecdsa_cert, m_ecdsa_ca;
      std::shared_ptr<Botan::Private_Key> m_ecdsa_key;

      std::vector<std::unique_ptr<Botan::Certificate_Store>> m_stores;
      bool m_provides_client_certs;
      std::vector<Botan::X509_DN> m_acceptable_cas;
      std::vector<std::string> m_last_client_cert_key_types;
      size_t m_last_client_cert_sig_scheme_count = 0;
};

std::shared_ptr<Credentials_Manager_Test> create_creds(Botan::RandomNumberGenerator& rng,
                                                       const Botan::EC_Group& ecdsa_params,
                                                       bool with_client_certs) {
   const size_t rsa_params = 1024;

   const auto rsa_ca_key = std::make_unique<Botan::RSA_PrivateKey>(rng, rsa_params);
   auto rsa_srv_key = std::make_unique<Botan::RSA_PrivateKey>(rng, rsa_params);

   const auto ecdsa_ca_key = std::make_unique<Botan::ECDSA_PrivateKey>(rng, ecdsa_params);
   auto ecdsa_srv_key = std::make_unique<Botan::ECDSA_PrivateKey>(rng, ecdsa_params);

   Botan::X509_Cert_Options rsa_ca_opts("RSA Test CA/VT");
   Botan::X509_Cert_Options ecdsa_ca_opts("ECDSA Test CA/VT");
   rsa_ca_opts.CA_key(1);
   ecdsa_ca_opts.CA_key(1);

   const Botan::X509_Certificate rsa_ca_cert =
      Botan::X509::create_self_signed_cert(rsa_ca_opts, *rsa_ca_key, "SHA-256", rng);
   const Botan::X509_Certificate ecdsa_ca_cert =
      Botan::X509::create_self_signed_cert(ecdsa_ca_opts, *ecdsa_ca_key, "SHA-256", rng);

   const Botan::X509_Cert_Options server_opts("server.example.com");

   const Botan::PKCS10_Request rsa_req = Botan::X509::create_cert_req(server_opts, *rsa_srv_key, "SHA-256", rng);
   const Botan::PKCS10_Request ecdsa_req = Botan::X509::create_cert_req(server_opts, *ecdsa_srv_key, "SHA-256", rng);

   const Botan::X509_CA rsa_ca(rsa_ca_cert, *rsa_ca_key, "SHA-256", rng);
   const Botan::X509_CA ecdsa_ca(ecdsa_ca_cert, *ecdsa_ca_key, "SHA-256", rng);

   typedef std::chrono::duration<int, std::ratio<31556926>> years;
   const auto now = std::chrono::system_clock::now();

   const Botan::X509_Time start_time(now);
   const Botan::X509_Time end_time(now + years(1));

   const Botan::X509_Certificate rsa_srv_cert = rsa_ca.sign_request(rsa_req, rng, start_time, end_time);
   const Botan::X509_Certificate ecdsa_srv_cert = ecdsa_ca.sign_request(ecdsa_req, rng, start_time, end_time);

   const Botan::X509_CRL rsa_crl = rsa_ca.new_crl(rng);
   const Botan::X509_CRL ecdsa_crl = ecdsa_ca.new_crl(rng);

   return std::make_shared<Credentials_Manager_Test>(with_client_certs,
                                                     rsa_srv_cert,
                                                     rsa_srv_key.release(),
                                                     rsa_ca_cert,
                                                     rsa_crl,
                                                     ecdsa_srv_cert,
                                                     ecdsa_srv_key.release(),
                                                     ecdsa_ca_cert,
                                                     ecdsa_crl);
}

std::shared_ptr<Credentials_Manager_Test> create_creds(Botan::RandomNumberGenerator& rng,
                                                       bool with_client_certs = false) {
   // RSA and ECDSA are required for the TLS module, but we need to find an
   // ECC group that is supported in this build or skip this test.
   //
   // secp256r1 is excluded because the Strict_Policy requires at least SHA-384
   // and TLS 1.3 enforces that hash lengths match the key strength.
   const auto ec_group = Test::supported_ec_group_name({"secp384r1", "secp521r1"});
   if(!ec_group) {
      return nullptr;
   }

   return create_creds(rng, Botan::EC_Group::from_name(*ec_group), with_client_certs);
}

/**
 * Register numsp256d1 as an application specific curve, which has no TLS
 * group or signature scheme code point
 */
Botan::EC_Group register_numsp256d1() {
   static const Botan::EC_Group group = [] {
      const Botan::BigInt p("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF43");
      const Botan::BigInt a("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF40");
      const Botan::BigInt b("0x25581");
      const Botan::BigInt order("0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE43C8275EA265C6020AB20294751A825");

      const Botan::BigInt g_x("0x01");
      const Botan::BigInt g_y("0x696F1853C1E466D7FC82C96CCEEEDD6BD02C2F9375894EC10BF46306C2B56C77");

      const Botan::OID oid("1.3.6.1.4.1.25258.4.1");

      Botan::OID::register_oid(oid, "numsp256d1");

      // Creating this object implicitly registers the curve for future use ...
      return Botan::EC_Group::register_custom_group(oid, p, a, b, g_x, g_y, order);
   }();

   return group;
}

class TLS_Handshake_Test final {
   private:
      using generate_ephemeral_ecdh_key_clbk = std::function<std::unique_ptr<Botan::PK_Key_Agreement_Key>(
         Botan::TLS::Group_Params, Botan::RandomNumberGenerator&, Botan::EC_Point_Format)>;
      using ephemeral_key_agreement_clbk =
         std::function<Botan::secure_vector<uint8_t>(const std::variant<Botan::TLS::Group_Params, Botan::DL_Group>&,
                                                     const Botan::PK_Key_Agreement_Key&,
                                                     const std::vector<uint8_t>&,
                                                     Botan::RandomNumberGenerator&,
                                                     const Botan::TLS::Policy&)>;
      using custom_kdf_clbk = std::function<std::unique_ptr<Botan::KDF>(std::string_view)>;

   public:
      TLS_Handshake_Test(const std::string& test_descr,
                         Botan::TLS::Protocol_Version offer_version,
                         const std::shared_ptr<Credentials_Manager_Test>& creds,
                         const std::shared_ptr<const Botan::TLS::Policy>& client_policy,
                         const std::shared_ptr<const Botan::TLS::Policy>& server_policy,
                         const std::shared_ptr<Botan::RandomNumberGenerator>& rng,
                         const std::shared_ptr<Botan::TLS::Session_Manager>& client_sessions,
                         const std::shared_ptr<Botan::TLS::Session_Manager>& server_sessions,
                         bool expect_client_auth,
                         std::optional<Botan::TLS::Protocol_Version> expected_version = std::nullopt,
                         std::shared_ptr<Botan::TLS::CryptoOperations> crypto = nullptr) :
            m_offer_version(offer_version),
            m_results(test_descr),
            m_creds(creds),
            m_client_policy(client_policy),
            m_client_sessions(client_sessions),
            m_rng(rng),
            m_crypto(std::move(crypto)),
            m_client_auth(expect_client_auth) {
         const auto negotiated = expected_version.value_or(offer_version);
         m_server_cb = std::make_shared<Test_Callbacks>(m_results, negotiated, m_s2c, m_server_recv);
         m_client_cb = std::make_shared<Test_Callbacks>(m_results, negotiated, m_c2s, m_client_recv);

         const bool is_dtls = offer_version.is_datagram_protocol();

         if(m_crypto) {
            m_server = std::make_unique<Botan::TLS::Server>(
               m_server_cb, m_crypto, server_sessions, m_creds, server_policy, m_rng, is_dtls);
         } else {
            m_server = std::make_unique<Botan::TLS::Server>(
               m_server_cb, server_sessions, m_creds, server_policy, m_rng, is_dtls);
         }
      }

      void go();

      const Test::Result& results() const { return m_results; }

      Test::Result& results() { return m_results; }

      void set_custom_client_tls_session_established_callback(
         std::function<void(const Botan::TLS::Session_Summary&)> clbk) {
         BOTAN_ASSERT_NONNULL(m_client_cb);
         m_client_cb->set_custom_tls_session_established_callback(std::move(clbk));
      }

      void set_custom_server_tls_session_established_callback(
         std::function<void(const Botan::TLS::Session_Summary&)> clbk) {
         BOTAN_ASSERT_NONNULL(m_server_cb);
         m_server_cb->set_custom_tls_session_established_callback(std::move(clbk));
      }

      void set_custom_client_tls_should_persist_callback(std::function<bool(const Botan::TLS::Session&)> clbk) {
         BOTAN_ASSERT_NONNULL(m_client_cb);
         m_client_cb->set_custom_tls_should_persist_callback(std::move(clbk));
      }

      void set_custom_client_tls_generate_ephemeral_ecdh_key_callback(generate_ephemeral_ecdh_key_clbk clbk) {
         BOTAN_ASSERT_NONNULL(m_client_cb);
         m_client_cb->set_custom_client_tls_generate_ephemeral_ecdh_key_callback(std::move(clbk));
      }

      void set_custom_client_tls_ephemeral_key_agreement_callback(ephemeral_key_agreement_clbk clbk) {
         BOTAN_ASSERT_NONNULL(m_client_cb);
         m_client_cb->set_custom_client_tls_ephemeral_key_agreement_callback(std::move(clbk));
      }

      void set_client_expected_handshake_alert(Botan::TLS::Alert alert) {
         BOTAN_ASSERT_NONNULL(m_client_cb);
         m_client_cb->set_expected_handshake_alert(alert);
      }

      void set_server_expected_handshake_alert(Botan::TLS::Alert alert) {
         BOTAN_ASSERT_NONNULL(m_server_cb);
         m_server_cb->set_expected_handshake_alert(alert);
      }

      // Tests that drive an intentional handshake abort (eg via a throwing
      // tls_session_established callback) call this so the end-of-test
      // completion assertion in go() is suppressed.
      void expect_handshake_failure() { m_expect_handshake_completion = false; }

      void expect_session_resumption() { m_expect_session_resumption = true; }

      void set_client_custom_kdf_callback(custom_kdf_clbk clbk) {
         BOTAN_ASSERT_NONNULL(m_client_cb);
         m_client_cb->set_custom_kdf_callback(std::move(clbk));
      }

      void set_server_custom_kdf_callback(custom_kdf_clbk clbk) {
         BOTAN_ASSERT_NONNULL(m_server_cb);
         m_server_cb->set_custom_kdf_callback(std::move(clbk));
      }

   private:
      class Test_Extension : public Botan::TLS::Extension {
         public:
            static Botan::TLS::Extension_Code static_type() {
               // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
               return static_cast<Botan::TLS::Extension_Code>(666);
            }

            Botan::TLS::Extension_Code type() const override { return static_type(); }

            std::vector<uint8_t> serialize(Botan::TLS::Connection_Side /*whoami*/) const override { return m_buf; }

            const std::vector<uint8_t>& value() const { return m_buf; }

            bool empty() const override { return false; }

            explicit Test_Extension(Botan::TLS::Connection_Side side) {
               const uint8_t client_extn[6] = {'c', 'l', 'i', 'e', 'n', 't'};
               const uint8_t server_extn[6] = {'s', 'e', 'r', 'v', 'e', 'r'};

               Botan::TLS::append_tls_length_value(
                  m_buf, (side == Botan::TLS::Connection_Side::Client) ? client_extn : server_extn, 6, 1);
            }

         private:
            std::vector<uint8_t> m_buf;
      };

      class Test_Callbacks final : public Botan::TLS::Callbacks {
         public:
            Test_Callbacks(Test::Result& results,
                           Botan::TLS::Protocol_Version expected_version,
                           std::vector<uint8_t>& outbound,
                           std::vector<uint8_t>& recv_buf) :
                  m_results(results), m_expected_version(expected_version), m_outbound(outbound), m_recv(recv_buf) {}

            Test_Callbacks(Test_Callbacks&&) = delete;
            Test_Callbacks(const Test_Callbacks&) = delete;
            Test_Callbacks& operator=(const Test_Callbacks&) = delete;
            Test_Callbacks& operator=(Test_Callbacks&&) = delete;

            ~Test_Callbacks() override {
               if(m_expected_handshake_alert.has_value()) {
                  m_results.test_failure("Expected: " + m_expected_handshake_alert->type_string() +
                                         " during handshake");
               }
            }

            void tls_emit_data(std::span<const uint8_t> bits) override {
               m_outbound.insert(m_outbound.end(), bits.begin(), bits.end());
            }

            void tls_record_received(uint64_t /*seq*/, std::span<const uint8_t> bits) override {
               m_recv.insert(m_recv.end(), bits.begin(), bits.end());
            }

            void tls_alert(Botan::TLS::Alert alert) override {
               // TODO test that it is a no_renegotiation alert

               if(m_expected_handshake_alert.has_value()) {
                  if(m_expected_handshake_alert->type() != alert.type()) {
                     m_results.test_failure("Got unexpected alert: " + alert.type_string() +
                                            " expected: " + m_expected_handshake_alert->type_string());
                  } else {
                     // acknowledge that the expected Alert was detected
                     m_results.test_note("saw expected alert", m_expected_handshake_alert->type_string());
                     m_expected_handshake_alert.reset();
                  }
               }
            }

            void tls_modify_extensions(Botan::TLS::Extensions& extn,
                                       Botan::TLS::Connection_Side which_side,
                                       Botan::TLS::Handshake_Type msg_type) override {
               // We don't alter any TLS 1.3 ServerHellos (including the special
               // HelloRetryRequest), as Botan explicitly rejects any custom
               // extensions in those messages. Even though RFC 9846 doesn't
               // explicitly forbid them.
               if(m_expected_version.is_tls_13_or_later() &&
                  (msg_type == Botan::TLS::Handshake_Type::HelloRetryRequest ||
                   msg_type == Botan::TLS::Handshake_Type::ServerHello)) {
                  return;
               }

               // When updating a previously-sent ClientHello after having received
               // a HelloRetryRequest, we don't want to re-add the test extension.
               if(!extn.has<Test_Extension>()) {
                  extn.add(new Test_Extension(which_side));  // NOLINT(*-owning-memory)
               }

               // Insert an unsupported signature scheme as highest prio, to ensure we are tolerant of this
               if(const auto* sig_algs = extn.get<Botan::TLS::Signature_Algorithms>()) {
                  std::vector<Botan::TLS::Signature_Scheme> schemes = sig_algs->supported_schemes();
                  // 0x0301 is RSA PKCS1/SHA-224, which is not supported anymore
                  // NOLINTNEXTLINE(*.EnumCastOutOfRange)
                  constexpr auto unsupported_sig_scheme = Botan::TLS::Signature_Scheme::Code(0x0301);

                  // Don't inadvertently add the unsupported signature scheme
                  // multiple times, e.g. when updating a ClientHello after
                  // receiving a HelloRetryRequest.
                  if(!Botan::value_exists(schemes, unsupported_sig_scheme)) {
                     schemes.insert(schemes.begin(), unsupported_sig_scheme);

                     // This replaces the previous extension value
                     extn.remove_extension(Botan::TLS::Extension_Code::SignatureAlgorithms);
                     extn.add(new Botan::TLS::Signature_Algorithms(schemes));  // NOLINT(*-owning-memory)
                  }
               }

               // In TLS 1.3 ClientHellos the PSK extension must always be the
               // very last extension.
               extn.reorder(std::array{Botan::TLS::Extension_Code::PresharedKey});
            }

            void tls_examine_extensions(const Botan::TLS::Extensions& extn,
                                        Botan::TLS::Connection_Side which_side,
                                        Botan::TLS::Handshake_Type msg_type) override {
               // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
               const auto extn_id = static_cast<Botan::TLS::Extension_Code>(666);
               Botan::TLS::Extension* test_extn = extn.get(extn_id);

               if(test_extn == nullptr) {
                  // The test extension won't be added to any TLS 1.3 ServerHello
                  // or HelloRetryRequest messages, so we don't expect it.
                  if(!m_expected_version.is_tls_13_or_later() ||
                     (msg_type != Botan::TLS::Handshake_Type::HelloRetryRequest &&
                      msg_type != Botan::TLS::Handshake_Type::ServerHello)) {
                     m_results.test_failure("Did not receive test extension from peer");
                  }
               } else {
                  Botan::TLS::Unknown_Extension* unknown_ext = dynamic_cast<Botan::TLS::Unknown_Extension*>(test_extn);

                  if(unknown_ext != nullptr) {
                     const std::vector<uint8_t> val = unknown_ext->value();

                     if(m_results.test_sz_eq("Expected size for test extn", val.size(), 7)) {
                        if(which_side == Botan::TLS::Connection_Side::Client) {
                           m_results.test_bin_eq("Expected extension value", val, "06636C69656E74");
                        } else {
                           m_results.test_bin_eq("Expected extension value", val, "06736572766572");
                        }
                     }
                  } else {
                     m_results.test_failure("Unknown extension type had unexpected type at runtime");
                  }
               }
            }

            void tls_session_established(const Botan::TLS::Session_Summary& session) override {
               const std::string session_report = "Session established " + session.version().to_string() + " " +
                                                  session.ciphersuite().to_string() + " " +
                                                  Botan::hex_encode(session.session_id().get());

               m_results.test_note(session_report);

               if(m_session_established_callback) {
                  m_session_established_callback(session);
               }

               if(session.version() != m_expected_version) {
                  m_results.test_failure("Expected " + m_expected_version.to_string() + " negotiated " +
                                         session.version().to_string());
               }

               if(m_summary.has_value()) {
                  m_results.test_failure("Session established callback called multiple times");
               }

               m_summary.emplace(session);
            }

            std::string tls_server_choose_app_protocol(const std::vector<std::string>& protos) override {
               m_results.test_sz_eq("ALPN protocol count", protos.size(), 2);
               m_results.test_str_eq("ALPN protocol 1", protos[0], "test/1");
               m_results.test_str_eq("ALPN protocol 2", protos[1], "test/2");
               return "test/1";
            }

            std::string tls_peer_network_identity() override { return "test-peer"; }

            std::unique_ptr<Botan::PK_Key_Agreement_Key> tls_generate_ephemeral_key(
               const std::variant<Botan::TLS::Group_Params, Botan::DL_Group>& group,
               Botan::RandomNumberGenerator& rng) override {
               const bool is_group = std::holds_alternative<Botan::TLS::Group_Params>(group);

               if(is_group && std::get<Botan::TLS::Group_Params>(group).wire_code() == 0xFEE1) {
                  const auto ec_group = Botan::EC_Group::from_name("numsp256d1");
                  return std::make_unique<Botan::ECDH_PrivateKey>(rng, ec_group);
               }

               if(is_group && m_generate_ephemeral_ecdh_key_callback) {
                  return m_generate_ephemeral_ecdh_key_callback(
                     std::get<Botan::TLS::Group_Params>(group), rng, Botan::EC_Point_Format::Uncompressed);
               }

               return Botan::TLS::Callbacks::tls_generate_ephemeral_key(group, rng);
            }

            std::unique_ptr<Botan::PK_Key_Agreement_Key> tls12_generate_ephemeral_ecdh_key(
               Botan::TLS::Group_Params group,
               Botan::RandomNumberGenerator& rng,
               Botan::EC_Point_Format tls12_ecc_pubkey_encoding_format) override {
               if(m_generate_ephemeral_ecdh_key_callback) {
                  return m_generate_ephemeral_ecdh_key_callback(group, rng, tls12_ecc_pubkey_encoding_format);
               }

               return Botan::TLS::Callbacks::tls12_generate_ephemeral_ecdh_key(
                  group, rng, tls12_ecc_pubkey_encoding_format);
            }

            Botan::secure_vector<uint8_t> tls_ephemeral_key_agreement(
               const std::variant<Botan::TLS::Group_Params, Botan::DL_Group>& group,
               const Botan::PK_Key_Agreement_Key& private_key,
               const std::vector<uint8_t>& public_value,
               Botan::RandomNumberGenerator& rng,
               const Botan::TLS::Policy& policy) override {
               if(m_ephemeral_key_agreement_callback) {
                  return m_ephemeral_key_agreement_callback(group, private_key, public_value, rng, policy);
               }

               if(std::holds_alternative<Botan::TLS::Group_Params>(group) &&
                  std::get<Botan::TLS::Group_Params>(group).wire_code() == 0xFEE1) {
                  const auto ec_group = Botan::EC_Group::from_name("numsp256d1");
                  const auto ec_point = Botan::EC_AffinePoint(ec_group, public_value);
                  const Botan::ECDH_PublicKey peer_key(ec_group, ec_point);
                  const Botan::PK_Key_Agreement ka(private_key, rng, "Raw");
                  return ka.derive_key(0, peer_key.public_value()).bits_of();
               }

               return Botan::TLS::Callbacks::tls_ephemeral_key_agreement(group, private_key, public_value, rng, policy);
            }

            std::unique_ptr<Botan::KDF> tls12_protocol_specific_kdf(std::string_view prf_algo) const override {
               if(m_custom_kdf_callback) {
                  return m_custom_kdf_callback(prf_algo);
               } else {
                  return Botan::TLS::Callbacks::tls12_protocol_specific_kdf(prf_algo);
               }
            }

            void set_custom_tls_session_established_callback(
               std::function<void(const Botan::TLS::Session_Summary&)> clbk) {
               m_session_established_callback = std::move(clbk);
            }

            void set_custom_client_tls_generate_ephemeral_ecdh_key_callback(generate_ephemeral_ecdh_key_clbk clbk) {
               m_generate_ephemeral_ecdh_key_callback = std::move(clbk);
            }

            void set_custom_tls_should_persist_callback(std::function<bool(const Botan::TLS::Session&)> clbk) {
               m_should_persist_callback = std::move(clbk);
            }

            bool tls_should_persist_resumption_information(const Botan::TLS::Session& session) override {
               if(m_should_persist_callback) {
                  return m_should_persist_callback(session);
               }
               return Botan::TLS::Callbacks::tls_should_persist_resumption_information(session);
            }

            void set_custom_client_tls_ephemeral_key_agreement_callback(ephemeral_key_agreement_clbk clbk) {
               m_ephemeral_key_agreement_callback = std::move(clbk);
            }

            void set_expected_handshake_alert(Botan::TLS::Alert alert) { m_expected_handshake_alert = alert; }

            void set_custom_kdf_callback(custom_kdf_clbk clbk) { m_custom_kdf_callback = std::move(clbk); }

            const std::optional<Botan::TLS::Session_Summary>& summary() const { return m_summary; }

         private:
            Test::Result& m_results;
            const Botan::TLS::Protocol_Version m_expected_version;
            std::vector<uint8_t>& m_outbound;
            std::vector<uint8_t>& m_recv;

            std::function<void(const Botan::TLS::Session_Summary&)> m_session_established_callback;
            std::function<bool(const Botan::TLS::Session&)> m_should_persist_callback;
            generate_ephemeral_ecdh_key_clbk m_generate_ephemeral_ecdh_key_callback;
            ephemeral_key_agreement_clbk m_ephemeral_key_agreement_callback;
            custom_kdf_clbk m_custom_kdf_callback;
            std::optional<Botan::TLS::Alert> m_expected_handshake_alert;
            std::optional<Botan::TLS::Session_Summary> m_summary;
      };

      const Botan::TLS::Protocol_Version m_offer_version;
      Test::Result m_results;

      std::shared_ptr<Credentials_Manager_Test> m_creds;
      std::shared_ptr<const Botan::TLS::Policy> m_client_policy;
      std::shared_ptr<Botan::TLS::Session_Manager> m_client_sessions;
      std::shared_ptr<Botan::RandomNumberGenerator> m_rng;

      std::shared_ptr<Botan::TLS::CryptoOperations> m_crypto;
      std::shared_ptr<Test_Callbacks> m_client_cb;

      std::shared_ptr<Test_Callbacks> m_server_cb;
      std::unique_ptr<Botan::TLS::Server> m_server;

      const bool m_client_auth;
      bool m_expect_handshake_completion = true;
      bool m_expect_session_resumption = false;

      std::vector<uint8_t> m_c2s, m_s2c, m_client_recv, m_server_recv;
      std::vector<std::string> m_caught_tls_exceptions;
};

void TLS_Handshake_Test::go() {
   m_results.start_timer();

   const std::vector<std::string> protocols_offered = {"test/1", "test/2"};

   // Choose random application data to send
   const size_t c_len = 1 + ((static_cast<size_t>(m_rng->next_byte()) << 4) ^ m_rng->next_byte());
   std::vector<uint8_t> client_msg(c_len);
   m_rng->randomize(client_msg.data(), client_msg.size());
   bool client_has_written = false;

   const size_t s_len = 1 + ((static_cast<size_t>(m_rng->next_byte()) << 4) ^ m_rng->next_byte());
   std::vector<uint8_t> server_msg(s_len);
   m_rng->randomize(server_msg.data(), server_msg.size());
   bool server_has_written = false;

   std::unique_ptr<Botan::TLS::Client> client;
   if(m_crypto) {
      client = std::make_unique<Botan::TLS::Client>(m_client_cb,
                                                    m_crypto,
                                                    m_client_sessions,
                                                    m_creds,
                                                    m_client_policy,
                                                    m_rng,
                                                    Botan::TLS::Server_Information("server.example.com"),
                                                    m_offer_version,
                                                    protocols_offered);
   } else {
      client = std::make_unique<Botan::TLS::Client>(m_client_cb,
                                                    m_client_sessions,
                                                    m_creds,
                                                    m_client_policy,
                                                    m_rng,
                                                    Botan::TLS::Server_Information("server.example.com"),
                                                    m_offer_version,
                                                    protocols_offered);
   }

   size_t rounds = 0;

   bool client_handshake_completed = false;
   bool server_handshake_completed = false;

   while(true) {
      ++rounds;

      if(rounds > 25) {
         m_results.test_failure("Still here after many rounds, deadlock?");
         break;
      }

      if(!client_handshake_completed && client->is_handshake_complete()) {
         client_handshake_completed = true;
      }

      if(!server_handshake_completed && m_server->is_handshake_complete()) {
         server_handshake_completed = true;
      }

      if(client->is_handshake_complete() && client->is_active() && !client_has_written) {
         m_results.test_str_eq("client ALPN protocol", client->application_protocol(), "test/1");

         size_t sent_so_far = 0;
         while(sent_so_far != client_msg.size()) {
            const size_t left = client_msg.size() - sent_so_far;
            const size_t rnd12 = (m_rng->next_byte() << 4) ^ m_rng->next_byte();
            const size_t sending = std::min(left, rnd12);

            client->send(&client_msg[sent_so_far], sending);
            sent_so_far += sending;
         }

         if(m_client_cb->summary()->version().is_pre_tls_13()) {
            client->send_warning_alert(Botan::TLS::Alert::NoRenegotiation);
         }
         client_has_written = true;
      }

      if(m_server && m_server->is_handshake_complete() && m_server->is_active() && !server_has_written) {
         m_results.test_str_eq("server ALPN protocol", m_server->application_protocol(), "test/1");

         size_t sent_so_far = 0;
         while(sent_so_far != server_msg.size()) {
            const size_t left = server_msg.size() - sent_so_far;
            const size_t rnd12 = (m_rng->next_byte() << 4) ^ m_rng->next_byte();
            const size_t sending = std::min(left, rnd12);

            m_server->send(&server_msg[sent_so_far], sending);
            sent_so_far += sending;
         }

         if(m_server_cb->summary()->version().is_pre_tls_13()) {
            m_server->send_warning_alert(Botan::TLS::Alert::NoRenegotiation);
         }
         server_has_written = true;
      }

      if(!m_c2s.empty()) {
         /*
         * Use this as a temp value to hold the queues as otherwise they
         * might end up appending more in response to messages during the
         * handshake.
         */
         std::vector<uint8_t> input;
         std::swap(m_c2s, input);

         try {
            const size_t needed = m_server->received_data(input.data(), input.size());
            m_results.test_sz_eq("full packet received (server)", needed, 0);
         } catch(const std::exception& e) {
            m_caught_tls_exceptions.push_back(e.what());
         }

         continue;
      }

      if(!m_s2c.empty()) {
         std::vector<uint8_t> input;
         std::swap(m_s2c, input);

         try {
            const size_t needed = client->received_data(input.data(), input.size());
            m_results.test_sz_eq("full packet received (client)", needed, 0);
         } catch(const std::exception& e) {
            m_caught_tls_exceptions.push_back(e.what());
         }

         continue;
      }

      if(!m_client_recv.empty()) {
         m_results.test_bin_eq("client recv", m_client_recv, server_msg);
      }

      if(!m_server_recv.empty()) {
         m_results.test_bin_eq("server recv", m_server_recv, client_msg);
      }

      if(client->is_closed() && m_server->is_closed()) {
         break;
      }

      if(m_server->is_active()) {
         const std::vector<Botan::X509_Certificate> certs = m_server->peer_cert_chain();
         if(m_client_auth) {
            m_results.test_sz_eq("got client certs", certs.size(), 2);

            const std::vector<Botan::X509_DN> acceptable_CAs = m_creds->get_acceptable_cas();

            m_results.test_sz_eq("client got CA list", acceptable_CAs.size(), 2);  // RSA + ECDSA

            for(const Botan::X509_DN& dn : acceptable_CAs) {
               m_results.test_str_eq("Expected CA country field", dn.get_first_attribute("C"), "VT");
            }
         } else {
            m_results.test_sz_eq("no client certs", certs.size(), 0);
         }
      }

      if(!m_server_recv.empty() && !m_client_recv.empty()) {
         const Botan::SymmetricKey client_key = client->key_material_export("label", "context", 32);
         const Botan::SymmetricKey server_key = m_server->key_material_export("label", "context", 32);

         m_results.test_bin_eq("TLS key material export", client_key.bits_of(), server_key.bits_of());

         m_results.test_is_true("Client is active", client->is_active());
         m_results.test_is_false("Client is not closed", client->is_closed());
         client->close();
         m_results.test_is_false("Client is no longer active", client->is_active());
         m_results.test_is_true("Client is closed", client->is_closed_for_writing());
      }
   }

   // The receive loop above swallows exceptions raised during received_data().
   // Without an explicit completion assertion, a handshake that aborts via
   // exception still reports "all ok" because the server alert + close path
   // unwinds cleanly. Assert that both sides reached is_active() unless the
   // test was deliberately set up to drive a handshake abort.
   if(m_expect_handshake_completion) {
      if(!m_caught_tls_exceptions.empty()) {
         for(const auto& e : m_caught_tls_exceptions) {
            m_results.test_note("TLS exception", e);
         }
      }

      m_results.test_is_true("client handshake completed", client_handshake_completed);
      m_results.test_is_true("server handshake completed", server_handshake_completed);

      const auto& client_summary = m_client_cb->summary();
      const auto& server_summary = m_server_cb->summary();

      if(m_results.test_is_true("client finished handshake", client_summary.has_value())) {
         m_results.test_bool_eq(
            "client session resumption", client_summary->was_resumption(), m_expect_session_resumption);
      }

      if(m_results.test_is_true("server finished handshake", server_summary.has_value())) {
         m_results.test_bool_eq(
            "server session resumption", server_summary->was_resumption(), m_expect_session_resumption);
      }
   }

   m_results.end_timer();
}

class Test_Policy final : public Botan::TLS::Text_Policy {
   public:
      Test_Policy() : Text_Policy("") {}

      size_t dtls_initial_timeout() const override { return 1; }

      size_t dtls_maximum_timeout() const override { return 8; }

      size_t minimum_rsa_bits() const override { return 1024; }

      size_t minimum_signature_strength() const override { return 80; }
};

   #if defined(BOTAN_HAS_TLS_12)
/**
 * The ECDSA test certificates use secp384r1 (or secp521r1), and the server
 * only uses a certificate whose curve the client offered.
 */
class Suite_B_128_Test_Policy final : public Botan::TLS::NSA_Suite_B_128 {
   public:
      std::vector<Botan::TLS::Group_Params> key_exchange_groups() const override {
         return {Botan::TLS::Group_Params::SECP256R1,
                 Botan::TLS::Group_Params::SECP384R1,
                 Botan::TLS::Group_Params::SECP521R1};
      }
};
   #endif

/**
 * This mocks a custom ECDH adapter class that essentially just wraps an
 * ordinary ECDH key to mimic a typical hardware-based ECDH key.
 */
class HardwareEcdhKey final : public Botan::PK_Key_Agreement_Key {
   public:
      HardwareEcdhKey(Botan::EC_Group group,
                      Botan::RandomNumberGenerator& rng,
                      Botan::EC_Point_Format public_key_format) :
            m_group(std::move(group)),
            m_public_key_format(public_key_format),
            m_key(std::make_unique<Botan::ECDH_PrivateKey>(rng, m_group)) {}

      std::string algo_name() const override { return m_key->algo_name(); }

      size_t estimated_strength() const override { return m_key->estimated_strength(); }

      bool supports_operation(Botan::PublicKeyOperation op) const override {
         return op == Botan::PublicKeyOperation::KeyAgreement;
      }

      bool check_key(Botan::RandomNumberGenerator& rng, bool strong) const override {
         return m_key->check_key(rng, strong);
      }

      size_t key_length() const override { return m_key->key_length(); }

      Botan::AlgorithmIdentifier algorithm_identifier() const override {
         throw Botan::Not_Implemented("TLS should never call Public_Key::algorithm_identifier()");
      }

      std::vector<uint8_t> raw_public_key_bits() const override { return m_key->public_value(m_public_key_format); }

      std::vector<uint8_t> public_key_bits() const override {
         throw Botan::Not_Implemented("TLS should never call Public_Key::public_key_bits()");
         // ... instead it should always call raw_public_key_bits() to get the public value
         // in the format required by TLS.
      }

      std::vector<uint8_t> public_value() const override {
         throw Botan::Not_Implemented("TLS should never call Public_Key::public_value()");
         // ... instead it should always call raw_public_key_bits() to get the public value
         // in the format required by TLS.
      }

      Botan::secure_vector<uint8_t> private_key_bits() const override {
         throw Botan::Not_Implemented("This mocks a hardware key and thus hides its private bits");
      }

      std::unique_ptr<Botan::Public_Key> public_key() const override { return m_key->public_key(); }

      std::unique_ptr<Botan::Private_Key> generate_another(Botan::RandomNumberGenerator& rng) const override {
         return std::make_unique<HardwareEcdhKey>(m_group, rng, m_public_key_format);
      }

      std::unique_ptr<Botan::PK_Ops::Key_Agreement> _create_key_agreement_op(
         Botan::RandomNumberGenerator& rng, const Botan::PK_Key_Agreement_Options_Reader& options) const override {
         return m_key->_create_key_agreement_op(rng, options);
      }

   private:
      Botan::EC_Group m_group;
      Botan::EC_Point_Format m_public_key_format;
      std::unique_ptr<Botan::ECDH_PrivateKey> m_key;
};

class Counting_Crypto_Operations final : public Botan::TLS::CryptoOperations {
   public:
      size_t calls(std::string_view name) const {
         auto i = m_calls.find(std::string(name));
         return i == m_calls.end() ? 0 : i->second;
      }

      std::unique_ptr<Botan::HashFunction> create_hash(std::string_view algorithm, Hash_Usage usage) const override {
         ++m_calls["create_hash"];
         return CryptoOperations::create_hash(algorithm, usage);
      }

      std::unique_ptr<Botan::MessageAuthenticationCode> create_mac(std::string_view algorithm,
                                                                   MAC_Usage usage) const override {
         ++m_calls["create_mac"];
         return CryptoOperations::create_mac(algorithm, usage);
      }

      std::unique_ptr<Botan::KDF> create_kdf(std::string_view algorithm, KDF_Usage usage) const override {
         ++m_calls["create_kdf"];
         if(usage == KDF_Usage::KeySchedule && algorithm.starts_with("TLS-12-PRF(")) {
            ++m_calls["tls12_prf"];
         }
         return CryptoOperations::create_kdf(algorithm, usage);
      }

      std::unique_ptr<Botan::BlockCipher> create_block_cipher(std::string_view algorithm,
                                                              Block_Cipher_Usage usage) const override {
         ++m_calls["create_block_cipher"];
         return CryptoOperations::create_block_cipher(algorithm, usage);
      }

      std::unique_ptr<Botan::AEAD_Mode> create_aead(std::string_view algorithm,
                                                    Botan::Cipher_Dir direction,
                                                    AEAD_Usage usage) const override {
         ++m_calls["create_aead"];
         return CryptoOperations::create_aead(algorithm, direction, usage);
      }

      std::unique_ptr<Botan::Public_Key> load_public_key(
         std::span<const uint8_t> subject_public_key_info) const override {
         ++m_calls["load_public_key"];
         return CryptoOperations::load_public_key(subject_public_key_info);
      }

      std::vector<uint8_t> sign_message(const Botan::Private_Key& key,
                                        Botan::RandomNumberGenerator& rng,
                                        Botan::TLS::Signature_Scheme scheme,
                                        std::span<const uint8_t> msg) override {
         ++m_calls["sign_message"];
         return CryptoOperations::sign_message(key, rng, scheme, msg);
      }

      bool verify_message(const Botan::Public_Key& key,
                          Botan::TLS::Signature_Scheme scheme,
                          std::span<const uint8_t> msg,
                          std::span<const uint8_t> sig) override {
         ++m_calls["verify_message"];
         return CryptoOperations::verify_message(key, scheme, msg, sig);
      }

      std::unique_ptr<Botan::Private_Key> generate_ephemeral_key(Botan::TLS::Group_Params group,
                                                                 Botan::RandomNumberGenerator& rng) override {
         ++m_calls["generate_ephemeral_key"];
         return CryptoOperations::generate_ephemeral_key(group, rng);
      }

      std::unique_ptr<Botan::Private_Key> tls12_generate_ephemeral_dh_key(const Botan::DL_Group& group,
                                                                          Botan::RandomNumberGenerator& rng) override {
         ++m_calls["tls12_generate_ephemeral_dh_key"];
         return CryptoOperations::tls12_generate_ephemeral_dh_key(group, rng);
      }

      std::unique_ptr<Botan::Public_Key> deserialize_peer_public_key(Botan::TLS::Group_Params group,
                                                                     std::span<const uint8_t> key_bits) override {
         ++m_calls["deserialize_peer_public_key"];
         return CryptoOperations::deserialize_peer_public_key(group, key_bits);
      }

      std::unique_ptr<Botan::Public_Key> tls12_deserialize_peer_dh_public_key(
         const Botan::DL_Group& group, std::span<const uint8_t> key_bits) override {
         ++m_calls["tls12_deserialize_peer_dh_public_key"];
         return CryptoOperations::tls12_deserialize_peer_dh_public_key(group, key_bits);
      }

      Botan::KEM_Encapsulation kem_encapsulate(Botan::TLS::Group_Params group,
                                               std::span<const uint8_t> encoded_public_key,
                                               Botan::RandomNumberGenerator& rng,
                                               const Botan::TLS::Policy& policy) override {
         ++m_calls["kem_encapsulate"];
         return CryptoOperations::kem_encapsulate(group, encoded_public_key, rng, policy);
      }

      Botan::secure_vector<uint8_t> kem_decapsulate(Botan::TLS::Group_Params group,
                                                    const Botan::Private_Key& private_key,
                                                    std::span<const uint8_t> encapsulated_bytes,
                                                    Botan::RandomNumberGenerator& rng,
                                                    const Botan::TLS::Policy& policy) override {
         ++m_calls["kem_decapsulate"];
         return CryptoOperations::kem_decapsulate(group, private_key, encapsulated_bytes, rng, policy);
      }

      Botan::secure_vector<uint8_t> ephemeral_key_agreement(Botan::TLS::Group_Params group,
                                                            const Botan::Private_Key& private_key,
                                                            std::span<const uint8_t> public_value,
                                                            Botan::RandomNumberGenerator& rng,
                                                            const Botan::TLS::Policy& policy) override {
         ++m_calls["ephemeral_key_agreement"];
         return CryptoOperations::ephemeral_key_agreement(group, private_key, public_value, rng, policy);
      }

      Botan::secure_vector<uint8_t> tls12_ephemeral_dh_key_agreement(const Botan::DL_Group& group,
                                                                     const Botan::Private_Key& private_key,
                                                                     std::span<const uint8_t> public_value,
                                                                     Botan::RandomNumberGenerator& rng,
                                                                     const Botan::TLS::Policy& policy) override {
         ++m_calls["tls12_ephemeral_dh_key_agreement"];
         return CryptoOperations::tls12_ephemeral_dh_key_agreement(group, private_key, public_value, rng, policy);
      }

      std::vector<uint8_t> tls12_rsa_encrypt_pre_master_secret(const Botan::Public_Key& key,
                                                               std::span<const uint8_t> pre_master_secret,
                                                               Botan::RandomNumberGenerator& rng) override {
         ++m_calls["tls12_rsa_encrypt_pre_master_secret"];
         return CryptoOperations::tls12_rsa_encrypt_pre_master_secret(key, pre_master_secret, rng);
      }

      Botan::secure_vector<uint8_t> tls12_rsa_decrypt_pre_master_secret(
         const Botan::Private_Key& key,
         std::span<const uint8_t> encrypted_pre_master_secret,
         Botan::RandomNumberGenerator& rng) override {
         ++m_calls["tls12_rsa_decrypt_pre_master_secret"];
         return CryptoOperations::tls12_rsa_decrypt_pre_master_secret(key, encrypted_pre_master_secret, rng);
      }

   private:
      mutable std::map<std::string, size_t> m_calls;
};

class TLS_Unit_Tests final : public Test {
   private:
      static std::vector<Botan::TLS::Protocol_Version> legacy_versions() {
         return {
   #if defined(BOTAN_HAS_TLS_12)
            Botan::TLS::Protocol_Version::TLS_V12, Botan::TLS::Protocol_Version::DTLS_V12,
   #endif
         };
      }

      static std::vector<Botan::TLS::Protocol_Version> available_versions() {
         return {
   #if defined(BOTAN_HAS_TLS_12)
            Botan::TLS::Protocol_Version::TLS_V12, Botan::TLS::Protocol_Version::DTLS_V12,
   #endif

   #if defined(BOTAN_HAS_TLS_13)
               Botan::TLS::Protocol_Version::TLS_V13,
   #endif
         };
      }

      // Policy::ciphersuite_list refuses both CBC+HMAC and _CCM_8 suites for
      // DTLS, so those policies leave no DTLS ciphersuite to negotiate.
      static std::vector<Botan::TLS::Protocol_Version> versions_for_policy(
         std::vector<Test::Result>& results,
         std::vector<Botan::TLS::Protocol_Version> versions,
         const Botan::TLS::Policy& policy,
         const std::string& cipher_policy,
         const std::string& mac_policy) {
         const bool cbc_hmac = (mac_policy != "AEAD") && (cipher_policy != "NULL");
         const bool short_tag = cipher_policy.find("CCM(8)") != std::string::npos;

         if(cbc_hmac || short_tag) {
            std::erase_if(versions, [](const auto& version) { return version.is_datagram_protocol(); });
            Test::Result result("DTLS ciphersuite filtering");
   #if defined(BOTAN_HAS_TLS_12)
            result.test_sz_gte("At least one testable version remains", versions.size(), 1);

            // Leaving DTLS out is only right if the policy has nothing to offer
            // there. Otherwise this would quietly skip a handshake that works.
            result.test_throws<Botan::Invalid_State>("Policy offers no DTLS ciphersuite", [&] {
               policy.ciphersuite_list(Botan::TLS::Protocol_Version::DTLS_V12);
            });
   #else
            BOTAN_UNUSED(policy);
   #endif
            results.push_back(result);
         }
         return versions;
      }

      static void enable_versions([[maybe_unused]] const std::shared_ptr<Test_Policy>& policy,
                                  [[maybe_unused]] std::span<const Botan::TLS::Protocol_Version> versions) {
         for(const auto& version : versions) {
            if(version == Botan::TLS::Protocol_Version::TLS_V12) {
               policy->set("allow_tls12", "true");
            } else if(version == Botan::TLS::Protocol_Version::DTLS_V12) {
               policy->set("allow_dtls12", "true");
            } else if(version == Botan::TLS::Protocol_Version::TLS_V13) {
               policy->set("allow_tls13", "true");
            } else if(version == Botan::TLS::Protocol_Version::DTLS_V13) {
               policy->set("allow_dtls13", "true");
            } else {
               throw Test_Error("Unknown version " + version.to_string());
            }
         }
      }

      // Unlike enable_versions(), this first disables all known version flags so
      // Policy defaults cannot leave unwanted versions enabled. Useful for
      // asymmetric client/server negotiation and downgrade tests.
      static void set_allowed_versions(const std::shared_ptr<Test_Policy>& policy,
                                       std::span<const Botan::TLS::Protocol_Version> versions) {
         policy->set("allow_tls12", "false");
         policy->set("allow_tls13", "false");
         policy->set("allow_dtls12", "false");
         policy->set("allow_dtls13", "false");

         enable_versions(policy, versions);
      }

      static std::shared_ptr<Botan::TLS::Session_Manager> make_session_manager(
         const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
   #if defined(BOTAN_HAS_TLS_SQLITE3_SESSION_MANAGER)
         return std::make_shared<Botan::TLS::Session_Manager_SQLite>("geheimes passwort", rng, ":memory:", 5);
   #else
         return std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);
   #endif
      }

      static void test_with_policy(const std::string& test_descr,
                                   std::vector<Test::Result>& results,
                                   const std::shared_ptr<Credentials_Manager_Test>& creds,
                                   const std::vector<Botan::TLS::Protocol_Version>& versions,
                                   const std::shared_ptr<const Botan::TLS::Policy>& policy,
                                   std::shared_ptr<Botan::RandomNumberGenerator>& rng,
                                   bool client_auth = false) {
         try {
            for(const auto& version : versions) {
               const auto client_ses = make_session_manager(rng);
               const auto server_ses = make_session_manager(rng);

               TLS_Handshake_Test test(version.to_string() + " " + test_descr,
                                       version,
                                       creds,
                                       policy,
                                       policy,
                                       rng,
                                       client_ses,
                                       server_ses,
                                       client_auth);
               test.go();
               results.push_back(test.results());

               TLS_Handshake_Test test_resumption(version.to_string() + " " + test_descr,
                                                  version,
                                                  creds,
                                                  policy,
                                                  policy,
                                                  rng,
                                                  client_ses,
                                                  server_ses,
                                                  client_auth);
               test_resumption.expect_session_resumption();
               test_resumption.go();
               results.push_back(test_resumption.results());
            }
         } catch(std::exception& e) {
            results.push_back(Test::Result::Failure(test_descr, e.what()));
         }
      }

      /**
       * Legacy versions are TLS 1.2 and DTLS 1.2, which allow combinations of
       * various ciphers, MACs and key exchange methods that aren't supported
       * in TLS 1.3 anymore.
       */
      static void test_legacy_versions(const std::string& test_descr,
                                       std::vector<Test::Result>& results,
                                       const std::shared_ptr<Credentials_Manager_Test>& creds,
                                       std::shared_ptr<Botan::RandomNumberGenerator>& rng,
                                       const std::string& kex_policy,
                                       const std::string& cipher_policy,
                                       const std::string& mac_policy = "AEAD",
                                       bool etm_policy = true,
                                       bool client_auth = false) {
         const auto policy = std::make_shared<Test_Policy>();
         policy->set("ciphers", cipher_policy);
         policy->set("macs", mac_policy);
         policy->set("key_exchange_methods", kex_policy);
         policy->set("negotiate_encrypt_then_mac", etm_policy ? "true" : "false");

         enable_versions(policy, legacy_versions());

         if(kex_policy.find("RSA") != std::string::npos) {
            policy->set("signature_methods", "RSA IMPLICIT");
         }

         const auto versions = versions_for_policy(results, legacy_versions(), *policy, cipher_policy, mac_policy);

         return test_with_policy(test_descr, results, creds, versions, policy, rng, client_auth);
      }

      /**
       * Modern versions are both TLS 1.2 and 1.3, as well as their DTLS
       * counterparts, but with the restrictions that TLS 1.3 imposes on
       * ciphers, MACs and key exchange methods.
       */
      static void test_modern_versions(const std::string& test_descr,
                                       std::vector<Test::Result>& results,
                                       const std::shared_ptr<Credentials_Manager_Test>& creds,
                                       std::shared_ptr<Botan::RandomNumberGenerator>& rng,
                                       const std::string& kex_policy,
                                       const std::string& cipher_policy,
                                       const std::string& mac_policy = "AEAD",
                                       bool client_auth = false) {
         const std::map<std::string, std::string> no_extra_policies;
         return test_modern_versions(
            test_descr, results, creds, rng, kex_policy, cipher_policy, mac_policy, no_extra_policies, client_auth);
      }

      static void test_modern_versions(const std::string& test_descr,
                                       std::vector<Test::Result>& results,
                                       const std::shared_ptr<Credentials_Manager_Test>& creds,
                                       std::shared_ptr<Botan::RandomNumberGenerator>& rng,
                                       const std::string& kex_policy,
                                       const std::string& cipher_policy,
                                       const std::string& mac_policy,
                                       const std::map<std::string, std::string>& extra_policies,
                                       bool client_auth = false) {
         const auto policy = std::make_shared<Test_Policy>();
         policy->set("ciphers", cipher_policy);
         policy->set("macs", mac_policy);
         policy->set("key_exchange_methods", kex_policy);

         enable_versions(policy, available_versions());

         if(kex_policy.find("RSA") != std::string::npos) {
            policy->set("signature_methods", "RSA IMPLICIT");
         }

         for(const auto& kv : extra_policies) {
            policy->set(kv.first, kv.second);
         }

         const auto versions = versions_for_policy(results, available_versions(), *policy, cipher_policy, mac_policy);

         return test_with_policy(test_descr, results, creds, versions, policy, rng, client_auth);
      }

   #if defined(BOTAN_HAS_TLS_12)
      /**
       * A TLS 1.2 client holding several credentials must present the one whose
       * key can sign under the CertificateRequest's signature_algorithms (RFC
       * 5246 7.4.4 / 7.4.6), not merely the first matching certificate_type.
       * Here the server requests client authentication but offers only ECDSA
       * signature schemes, so the client -- which holds both an RSA and an ECDSA
       * credential -- must select the ECDSA one and complete the handshake.
       */
      void test_tls12_client_cert_selection(std::vector<Test::Result>& results,
                                            const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         using PV = Botan::TLS::Protocol_Version;

         Test::Result result("TLS 1.2 client certificate selection honors signature_algorithms");

         const auto creds = create_creds(*rng, true /* with_client_certs */);
         if(!creds) {
            result.test_note("Skipped, no ECC group available in this build");
            results.push_back(result);
            return;
         }

         const std::array<PV, 1> tls12{PV::TLS_V12};

         const auto client_policy = std::make_shared<Test_Policy>();
         client_policy->set("key_exchange_methods", "ECDH");
         set_allowed_versions(client_policy, tls12);

         const auto server_policy = std::make_shared<Test_Policy>();
         server_policy->set("key_exchange_methods", "ECDH");
         set_allowed_versions(server_policy, tls12);
         // The server's CertificateRequest offers ECDSA signature schemes only.
         server_policy->set("acceptable_signature_schemes", "ECDSA_SHA256 ECDSA_SHA384 ECDSA_SHA512");

         TLS_Handshake_Test test("TLS v1.2 ECDSA-only client-auth request",
                                 PV::TLS_V12,
                                 creds,
                                 client_policy,
                                 server_policy,
                                 rng,
                                 make_session_manager(rng),
                                 make_session_manager(rng),
                                 true /* expect_client_auth */);
         test.go();
         results.push_back(test.results());

         const auto& key_types = creds->last_client_cert_key_types();
         result.test_sz_eq("client narrowed cert selection to a single key type", key_types.size(), 1);
         if(!key_types.empty()) {
            result.test_str_eq("client selected its ECDSA credential", key_types[0], "ECDSA");
         }
         result.test_is_true("offered signature schemes were passed to the credentials manager",
                             creds->last_client_cert_sig_scheme_count() > 0);
         results.push_back(result);
      }

      /**
       * A TLS 1.2 server that cannot send a CertificateRequest must fail the
       * handshake if it requires client certificates, and otherwise continue
       * without client authentication.
       */
      void test_tls12_client_auth_without_signature_schemes(std::vector<Test::Result>& results,
                                                            const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         using PV = Botan::TLS::Protocol_Version;
         using SS = Botan::TLS::Signature_Scheme;

         class Client_Auth_Schemes_Policy final : public Botan::TLS::Text_Policy {
            public:
               Client_Auth_Schemes_Policy(bool require_client_auth, std::vector<SS> schemes) :
                     Text_Policy("allow_tls13 = false\n"),
                     m_require_client_auth(require_client_auth),
                     m_schemes(std::move(schemes)) {}

               size_t minimum_rsa_bits() const override { return 1024; }

               size_t minimum_signature_strength() const override { return 80; }

               bool require_client_certificate_authentication() const override { return m_require_client_auth; }

               bool request_client_certificate_authentication() const override { return true; }

               std::vector<SS> acceptable_signature_schemes() const override { return m_schemes; }

            private:
               bool m_require_client_auth;
               std::vector<SS> m_schemes;
         };

         const auto creds = create_creds(*rng, true /* with_client_certs */);
         if(!creds) {
            results.push_back(Test::Result::Note("TLS 1.2 client auth", "no ECC group available"));
            return;
         }

         const auto client_policy = std::make_shared<Test_Policy>();
         set_allowed_versions(client_policy, std::array<PV, 1>{PV::TLS_V12});

         const std::vector<std::pair<std::string, std::vector<SS>>> scheme_lists = {
            {"no acceptable signature schemes", {}},
            {"only TLS 1.3 signature schemes",
             { SS::ECDSA_BRAINPOOL256R1_TLS13_SHA256,
               SS::ECDSA_BRAINPOOL384R1_TLS13_SHA384,
               SS::ECDSA_BRAINPOOL512R1_TLS13_SHA512 }},
         };

         for(const auto& [schemes_name, schemes] : scheme_lists) {
            for(const bool require_client_auth : {true, false}) {
               const std::string mode = require_client_auth ? "required" : "optional";
               TLS_Handshake_Test test(Botan::fmt("TLS v1.2 {} client auth with {}", mode, schemes_name),
                                       PV::TLS_V12,
                                       creds,
                                       client_policy,
                                       std::make_shared<Client_Auth_Schemes_Policy>(require_client_auth, schemes),
                                       rng,
                                       make_session_manager(rng),
                                       make_session_manager(rng),
                                       false);
               if(require_client_auth) {
                  test.set_client_expected_handshake_alert(Botan::TLS::Alert::HandshakeFailure);
                  test.expect_handshake_failure();
               }
               test.go();
               results.push_back(test.results());
            }
         }
      }

      /**
       * Certificates on curves that have no TLS code point can be used in
       * TLS 1.2, but not in TLS 1.3 which names the curve in the signature scheme
       */
      void test_application_specific_curve_certificates(std::vector<Test::Result>& results,
                                                        const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         using PV = Botan::TLS::Protocol_Version;

         if(!Botan::EC_Group::supports_application_specific_group()) {
            results.push_back(
               Test::Result::Note("TLS application specific curve certificates", "not supported in this build"));
            return;
         }

         const auto numsp256d1 = register_numsp256d1();

         for(const auto version : available_versions()) {
            if(version.is_datagram_protocol()) {
               continue;
            }

            for(const bool client_auth : {false, true}) {
               const auto policy = std::make_shared<Test_Policy>();
               policy->set("key_exchange_methods", "ECDH");
               policy->set("signature_methods", "ECDSA");
               set_allowed_versions(policy, std::array<PV, 1>{version});

               TLS_Handshake_Test test(version.to_string() + " certificate on an application specific curve" +
                                          (client_auth ? " with client auth" : ""),
                                       version,
                                       create_creds(*rng, numsp256d1, client_auth),
                                       policy,
                                       policy,
                                       rng,
                                       make_session_manager(rng),
                                       make_session_manager(rng),
                                       client_auth);

               // RFC 8446 4.2.3
               //    ECDSA algorithms:  Indicates a signature algorithm using ECDSA
               //    [ECDSA], the corresponding curve as defined in ANSI X9.62 [ECDSA]
               //    and FIPS 186-4 [DSS], [...]
               if(!version.is_pre_tls_13()) {
                  test.set_client_expected_handshake_alert(Botan::TLS::Alert::HandshakeFailure);
                  test.expect_handshake_failure();
               }

               test.go();
               results.push_back(test.results());
            }
         }
      }

      /**
       * TLS 1.2 resumption must keep the state of the session, and must not
       * resume sessions that were vetoed or whose connection failed.
       */
      void test_tls12_resumption_consistency(std::vector<Test::Result>& results,
                                             const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         using PV = Botan::TLS::Protocol_Version;

         const auto creds = create_creds(*rng, false /* no client certs */);
         if(!creds) {
            results.push_back(Test::Result::Note("TLS 1.2 resumption consistency", "no ECC group available"));
            return;
         }

         const auto make_policy = [](PV version, const std::map<std::string, std::string>& extra = {}) {
            auto policy = std::make_shared<Test_Policy>();
            policy->set("key_exchange_methods", "ECDH");
            set_allowed_versions(policy, std::array<PV, 1>{version});
            for(const auto& [key, value] : extra) {
               policy->set(key, value);
            }
            return policy;
         };

         struct Phase {
               std::string name;
               std::shared_ptr<Test_Policy> client_policy;
               std::shared_ptr<Test_Policy> server_policy;
               bool expect_resumption;
               // Without the initializer, phases that omit setup warn about a missing field
               std::function<void(TLS_Handshake_Test&)> setup = {};  // NOLINT(*-redundant-member-init)
         };

         const auto run = [&](const std::string& scenario,
                              PV version,
                              const std::vector<Phase>& phases,
                              std::optional<size_t> remaining_client_sessions = std::nullopt) {
            const auto client_ses = make_session_manager(rng);
            const auto server_ses = make_session_manager(rng);
            for(const auto& phase : phases) {
               TLS_Handshake_Test test(scenario + ": " + phase.name,
                                       version,
                                       creds,
                                       phase.client_policy,
                                       phase.server_policy,
                                       rng,
                                       client_ses,
                                       server_ses,
                                       false);
               if(phase.expect_resumption) {
                  test.expect_session_resumption();
               }
               if(phase.setup) {
                  phase.setup(test);
               }
               test.go();
               results.push_back(test.results());
            }

            if(remaining_client_sessions.has_value()) {
               Test::Result result(scenario);
               result.test_sz_eq("sessions remaining in the client's cache",
                                 client_ses->remove_all(),
                                 remaining_client_sessions.value());
               results.push_back(result);
            }
         };

         const auto policy = make_policy(PV::TLS_V12);

         run("TLS 1.2 resumption vetoed by the client",
             PV::TLS_V12,
             {
                {"initial", policy, policy, false},
                {"resumed and vetoed",
                 policy,
                 policy,
                 true,
                 [](TLS_Handshake_Test& test) {
                    test.set_custom_client_tls_should_persist_callback([](const auto&) { return false; });
                 }},
                {"not resumed again", policy, policy, false},
             });

         run("TLS 1.2 resumption failing with a fatal alert",
             PV::TLS_V12,
             {
                {"initial", policy, policy, false},
                {"resumption aborted by the client",
                 policy,
                 policy,
                 false,
                 [](TLS_Handshake_Test& test) {
                    test.set_custom_client_tls_session_established_callback([](const Botan::TLS::Session_Summary&) {
                       throw Botan::TLS::TLS_Exception(Botan::TLS::Alert::AccessDenied, "test abort");
                    });
                    test.set_server_expected_handshake_alert(Botan::TLS::Alert::AccessDenied);
                    test.expect_handshake_failure();
                 }},
             },
             0 /* the offered session was forgotten */);

      #if defined(BOTAN_HAS_TLS_CBC)
         {
            const std::map<std::string, std::string> cbc = {{"ciphers", "AES-128"}, { "macs", "SHA-256" }};
            auto etm_policy = make_policy(PV::TLS_V12, cbc);
            etm_policy->set("negotiate_encrypt_then_mac", "true");
            auto no_etm_policy = make_policy(PV::TLS_V12, cbc);
            no_etm_policy->set("negotiate_encrypt_then_mac", "false");

            const auto expect_etm = [&results](TLS_Handshake_Test& test) {
               test.set_custom_client_tls_session_established_callback(
                  [&results](const Botan::TLS::Session_Summary& summary) {
                     Test::Result result("TLS 1.2 resumption retains encrypt-then-MAC");
                     result.test_is_true("resumed session uses encrypt-then-MAC", summary.supports_encrypt_then_mac());
                     results.push_back(result);
                  });
            };

            run("TLS 1.2 resumption after the server disabled encrypt-then-MAC",
                PV::TLS_V12,
                {
                   {"initial", etm_policy, etm_policy, false},
                   {"resumed", etm_policy, no_etm_policy, true, expect_etm},
                });
         }
      #endif

         // A session's DTLS-SRTP profile that is no longer acceptable is not resumed
         {
            auto srtp_1 = make_policy(PV::DTLS_V12, {{ "srtp_profiles", "1" }});
            auto srtp_2 = make_policy(PV::DTLS_V12, {{ "srtp_profiles", "2" }});

            run("DTLS 1.2 resumption after the server changed its SRTP profiles",
                PV::DTLS_V12,
                {
                   {"initial", srtp_1, srtp_1, false},
                   {"not resumed", srtp_1, srtp_2, false},
                });

            run("DTLS 1.2 resumption after the client changed its SRTP profiles",
                PV::DTLS_V12,
                {
                   {"initial", srtp_1, srtp_1, false},
                   {"not resumed", srtp_2, srtp_1, false},
                });
         }
      }

      /**
       * The DTLS-SRTP profile negotiated via the use_srtp extension (RFC 5764)
       * is connection state that must survive session resumption: the
       * abbreviated ClientHello and ServerHello have to carry use_srtp again so
       * both peers still report the profile after the resumed handshake.
       */
      void test_dtls12_srtp_resumption(std::vector<Test::Result>& results,
                                       const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         using PV = Botan::TLS::Protocol_Version;

         Test::Result result("DTLS 1.2 SRTP profile survives session resumption");

         auto creds = create_creds(*rng, false /* no client certs */);
         if(!creds) {
            result.test_note("Skipped, no ECC group available in this build");
            results.push_back(result);
            return;
         }

         const uint16_t expected_profile = 0x0001;  // srtp_aes128_cm_hmac_sha1_80

         const auto make_policy = [&] {
            auto policy = std::make_shared<Test_Policy>();
            policy->set("key_exchange_methods", "ECDH");
            policy->set("srtp_profiles", "1");
            set_allowed_versions(policy, std::array<PV, 1>{PV::DTLS_V12});
            return policy;
         };
         auto client_policy = make_policy();
         auto server_policy = make_policy();

         auto client_ses = make_session_manager(rng);
         auto server_ses = make_session_manager(rng);

         const auto run_phase = [&](const std::string& phase, bool resumption) {
            TLS_Handshake_Test test("DTLS v1.2 SRTP " + phase,
                                    PV::DTLS_V12,
                                    creds,
                                    client_policy,
                                    server_policy,
                                    rng,
                                    client_ses,
                                    server_ses,
                                    false /* expect_client_auth */);

            uint16_t client_profile = 0;
            uint16_t server_profile = 0;
            test.set_custom_client_tls_session_established_callback(
               [&](const Botan::TLS::Session_Summary& s) { client_profile = s.dtls_srtp_profile(); });
            test.set_custom_server_tls_session_established_callback(
               [&](const Botan::TLS::Session_Summary& s) { server_profile = s.dtls_srtp_profile(); });
            if(resumption) {
               test.expect_session_resumption();
            }

            test.go();
            results.push_back(test.results());

            result.test_sz_eq(phase + ": client reports SRTP profile", client_profile, expected_profile);
            result.test_sz_eq(phase + ": server reports SRTP profile", server_profile, expected_profile);
         };

         run_phase("initial handshake", false);
         run_phase("resumed handshake", true);

         results.push_back(result);
      }
   #endif

      /**
       * Exercise asymmetric client/server version policies: successful TLS 1.3
       * to 1.2 downgrades (client-side and server-side) and hard mismatches
       * that must abort with protocol_version.
       */
      void test_version_negotiation(std::vector<Test::Result>& results,
                                    const std::shared_ptr<Credentials_Manager_Test>& creds,
                                    const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         using PV = Botan::TLS::Protocol_Version;

         struct Case {
               std::string name;
               std::vector<PV> client_versions;
               std::vector<PV> server_versions;
               PV offer_version;
               std::optional<PV> expected_version;  // nullopt => handshake must fail
         };

         const auto cases = std::array{
            Case{
               .name = "Client downgrade TLS 1.3 to 1.2",
               .client_versions = {PV::TLS_V12, PV::TLS_V13},
               .server_versions = {PV::TLS_V12},
               .offer_version = PV::TLS_V13,
               .expected_version = PV::TLS_V12,
            },
            Case{
               .name = "Server downgrade TLS 1.3 to 1.2",
               .client_versions = {PV::TLS_V12},
               .server_versions = {PV::TLS_V12, PV::TLS_V13},
               .offer_version = PV::TLS_V12,
               .expected_version = PV::TLS_V12,
            },
            Case{
               .name = "No shared version (client TLS 1.3 only)",
               .client_versions = {PV::TLS_V13},
               .server_versions = {PV::TLS_V12},
               .offer_version = PV::TLS_V13,
               .expected_version = std::nullopt,
            },
            Case{
               .name = "No shared version (server TLS 1.3 only)",
               .client_versions = {PV::TLS_V12},
               .server_versions = {PV::TLS_V13},
               .offer_version = PV::TLS_V12,
               .expected_version = std::nullopt,
            },

         };

         const auto make_policy = [&](std::span<const PV> versions) {
            auto policy = std::make_shared<Test_Policy>();
            policy->set("ciphers", "AES-128/GCM");
            policy->set("macs", "AEAD");
            policy->set("key_exchange_methods", "ECDH");
            set_allowed_versions(policy, versions);
            return policy;
         };

         for(const auto& c : cases) {
            const auto client_policy = make_policy(c.client_versions);
            const auto server_policy = make_policy(c.server_versions);
            const auto client_ses = make_session_manager(rng);
            const auto server_ses = make_session_manager(rng);

            TLS_Handshake_Test test(c.name,
                                    c.offer_version,
                                    creds,
                                    client_policy,
                                    server_policy,
                                    rng,
                                    client_ses,
                                    server_ses,
                                    false,
                                    c.expected_version);

            const bool expect_version_mismatch = !c.expected_version.has_value();
            if(expect_version_mismatch) {
               test.set_client_expected_handshake_alert(Botan::TLS::Alert::ProtocolVersion);
               test.expect_handshake_failure();
            }

            test.go();
            results.push_back(test.results());

            if(expect_version_mismatch) {
               continue;
            }

            TLS_Handshake_Test test_resumption(c.name,
                                               c.offer_version,
                                               creds,
                                               client_policy,
                                               server_policy,
                                               rng,
                                               client_ses,
                                               server_ses,
                                               false,
                                               c.expected_version);

            test_resumption.expect_session_resumption();
            test_resumption.go();
            results.push_back(test_resumption.results());
         }
      }

      void test_session_established_abort(std::vector<Test::Result>& results,
                                          std::shared_ptr<Credentials_Manager_Test> creds,
                                          std::shared_ptr<Botan::RandomNumberGenerator> rng) {
         auto policy = std::make_shared<Test_Policy>();
         auto noop_session_manager = std::make_shared<Botan::TLS::Session_Manager_Noop>();

         const auto client_aborts = [&](const std::exception_ptr& ex, Botan::TLS::Alert expected_server_alert) {
            for(const auto version : available_versions()) {
               TLS_Handshake_Test test("Client aborts in tls_session_established with " +
                                          expected_server_alert.type_string() + ": " + version.to_string(),
                                       version,
                                       creds,
                                       policy,
                                       policy,
                                       rng,
                                       noop_session_manager,
                                       noop_session_manager,
                                       false);
               test.set_custom_client_tls_session_established_callback(
                  [=](const auto&) { std::rethrow_exception(ex); });
               test.set_server_expected_handshake_alert(expected_server_alert);
               test.expect_handshake_failure();

               test.go();
               results.push_back(test.results());
            }
         };

         const auto server_aborts = [&](const std::exception_ptr& ex, Botan::TLS::Alert expected_server_alert) {
            for(const auto version : available_versions()) {
               TLS_Handshake_Test test("Server aborts in tls_session_established with " +
                                          expected_server_alert.type_string() + ": " + version.to_string(),
                                       version,
                                       creds,
                                       policy,
                                       policy,
                                       rng,
                                       noop_session_manager,
                                       noop_session_manager,
                                       false);
               test.set_custom_server_tls_session_established_callback(
                  [=](const auto&) { std::rethrow_exception(ex); });
               test.set_client_expected_handshake_alert(expected_server_alert);
               test.expect_handshake_failure();

               test.go();
               results.push_back(test.results());
            }
         };

         client_aborts(std::make_exception_ptr(
                          Botan::TLS::TLS_Exception(Botan::TLS::Alert::AccessDenied, "some test TLS exception")),
                       Botan::TLS::Alert::AccessDenied);
         client_aborts(std::make_exception_ptr(Botan::Invalid_Authentication_Tag("some symmetric crypto failed :o)")),
                       Botan::TLS::Alert::BadRecordMac);
         client_aborts(std::make_exception_ptr(std::runtime_error("something strange happened")),
                       Botan::TLS::Alert::InternalError);

         server_aborts(std::make_exception_ptr(
                          Botan::TLS::TLS_Exception(Botan::TLS::Alert::AccessDenied, "some server test TLS exception")),
                       Botan::TLS::Alert::AccessDenied);
         server_aborts(std::make_exception_ptr(
                          Botan::Invalid_Authentication_Tag("some symmetric crypto failed in the server :o)")),
                       Botan::TLS::Alert::BadRecordMac);
         server_aborts(std::make_exception_ptr(std::runtime_error("something strange happened in the server")),
                       Botan::TLS::Alert::InternalError);
      }

      void test_custom_ecdh_provider(std::vector<Test::Result>& results,
                                     const std::shared_ptr<Credentials_Manager_Test>& creds,
                                     const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         const auto noop_session_manager = std::make_shared<Botan::TLS::Session_Manager_Noop>();

         const auto groups = {
            Botan::TLS::Group_Params::SECP256R1,
            Botan::TLS::Group_Params::BRAINPOOL256R1,
            Botan::TLS::Group_Params::BRAINPOOL512R1,
         };

         const auto versions = available_versions();

         const auto groups_and_versions = [&]() {
            std::vector<std::pair<Botan::TLS::Group_Params, Botan::TLS::Protocol_Version>> out;
            for(const auto& group : groups) {
               for(const auto& version : versions) {
                  out.emplace_back(group, version);
               }
            }
            return out;
         };

         for(const auto& [ecdh_group, version] : groups_and_versions()) {
            if(!Botan::EC_Group::supports_named_group(ecdh_group.to_string().value())) {
               continue;
            }

            // TLS 1.3 uses the Brainpool group code points of RFC 8734
            const auto group_for_version = [](Botan::TLS::Group_Params group,
                                              Botan::TLS::Protocol_Version ver) -> Botan::TLS::Group_Params {
               if(!ver.is_pre_tls_13() && group == Botan::TLS::Group_Params::BRAINPOOL256R1) {
                  return Botan::TLS::Group_Params::BRAINPOOL256R1TLS13;
               } else if(!ver.is_pre_tls_13() && group == Botan::TLS::Group_Params::BRAINPOOL512R1) {
                  return Botan::TLS::Group_Params::BRAINPOOL512R1TLS13;
               } else {
                  return group;
               }
            }(ecdh_group, version);

            const auto policy = std::make_shared<Test_Policy>();
            policy->set("groups", "0x" + Botan::hex_encode(Botan::store_be(group_for_version.wire_code())));

            TLS_Handshake_Test test("Client uses a custom ECDH provider for " + ecdh_group.to_string().value() +
                                       " in " + version.to_string(),
                                    version,
                                    creds,
                                    policy,
                                    policy,
                                    rng,
                                    noop_session_manager,
                                    noop_session_manager,
                                    false);

            auto& test_results = test.results();

            bool generator_called = false;
            bool agreement_called = false;

            test.set_custom_client_tls_generate_ephemeral_ecdh_key_callback(
               [&](const Botan::TLS::Group_Params& group,
                   Botan::RandomNumberGenerator& clbk_rng,
                   Botan::EC_Point_Format format) -> std::unique_ptr<Botan::PK_Key_Agreement_Key> {
                  generator_called = true;
                  test_results.require("tls_generate_ephemeral_ecdh_key_callback called for ECDH",
                                       group.is_ecdh_named_curve());
                  const auto ec_group = Botan::EC_Group::from_name(group.to_algorithm_spec().value());
                  return std::make_unique<HardwareEcdhKey>(ec_group, clbk_rng, format);
               });

            test.set_custom_client_tls_ephemeral_key_agreement_callback(
               [&](const std::variant<Botan::TLS::Group_Params, Botan::DL_Group>& group,
                   const Botan::PK_Key_Agreement_Key& private_key,
                   const std::vector<uint8_t>& peer_public_value,
                   Botan::RandomNumberGenerator& clbk_rng,
                   const Botan::TLS::Policy&) -> Botan::secure_vector<uint8_t> {
                  agreement_called = true;

                  const auto* group_params = std::get_if<Botan::TLS::Group_Params>(&group);
                  test_results.require("tls_ephemeral_key_agreement_callback called with a TLS group",
                                       group_params != nullptr);
                  test_results.require("tls_ephemeral_key_agreement_callback called with an ECDH group",
                                       group_params->is_ecdh_named_curve());

                  const auto* hwkey = dynamic_cast<const HardwareEcdhKey*>(&private_key);
                  test_results.require("tls_ephemeral_key_agreement_callback called with a HardwareEcdhKey",
                                       hwkey != nullptr);

                  const Botan::PK_Key_Agreement ka(private_key, clbk_rng, "Raw");
                  return ka.derive_key(0 /* no KDF */, peer_public_value).bits_of();
               });

            test.go();
            test.results().test_is_true("custom generation was used", generator_called);
            test.results().test_is_true("custom agreement was used", agreement_called);
            results.push_back(test.results());
         }
      }

      class CustomKDF : public Botan::KDF {
         public:
            std::string name() const override { return "CustomKDF"; }

            std::unique_ptr<KDF> new_object() const override { return std::make_unique<CustomKDF>(); }

            // always returns a static master secret
            void perform_kdf(std::span<uint8_t> key,
                             std::span<const uint8_t> /*secret*/,
                             std::span<const uint8_t> /*salt*/,
                             std::span<const uint8_t> /*label*/) const override {
               std::fill(key.begin(), key.end(), 0xAA);
            }
      };

      void test_crypto_operations(std::vector<Test::Result>& results,
                                  const std::shared_ptr<Credentials_Manager_Test>& creds,
                                  const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         using PV = Botan::TLS::Protocol_Version;
         auto make_policy = [](std::span<const PV> versions) {
            auto policy = std::make_shared<Test_Policy>();
            policy->set("ciphers", "AES-128/GCM");
            policy->set("macs", "AEAD");
            policy->set("key_exchange_methods", "ECDH");
            policy->set("key_exchange_groups", "secp256r1 secp384r1");
            set_allowed_versions(policy, versions);
            return policy;
         };

         auto exercise = [&](const std::string& name,
                             PV offer,
                             PV negotiated,
                             const std::shared_ptr<Test_Policy>& client_policy,
                             const std::shared_ptr<Test_Policy>& server_policy) {
            auto crypto = std::make_shared<Counting_Crypto_Operations>();
            auto client_sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);
            auto server_sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);
            TLS_Handshake_Test handshake(name,
                                         offer,
                                         creds,
                                         client_policy,
                                         server_policy,
                                         rng,
                                         client_sessions,
                                         server_sessions,
                                         false,
                                         negotiated,
                                         crypto);
            handshake.go();
            auto& result = handshake.results();
            for(const auto* operation : {"create_hash",
                                         "create_kdf",
                                         "create_aead",
                                         "load_public_key",
                                         "sign_message",
                                         "verify_message",
                                         "generate_ephemeral_key",
                                         "deserialize_peer_public_key",
                                         "ephemeral_key_agreement"}) {
               result.test_sz_gt(std::string("uses custom ") + operation, crypto->calls(operation), 0);
            }
            result.test_sz_gte("custom AEADs on both endpoints", crypto->calls("create_aead"), 4);
            if(negotiated.is_tls_13_or_later()) {
               for(const auto* operation : {"create_mac", "kem_encapsulate", "kem_decapsulate"}) {
                  result.test_sz_gt(std::string("uses custom ") + operation, crypto->calls(operation), 0);
               }
            } else {
               result.test_sz_gt("custom TLS 1.2 PRF", crypto->calls("tls12_prf"), 0);
               if(negotiated.is_datagram_protocol()) {
                  result.test_sz_gt("custom DTLS cookie MAC", crypto->calls("create_mac"), 0);
               }
            }
            results.push_back(result);

            // Resumption creates fresh transcript and record state through the same provider.
            const auto hashes_before = crypto->calls("create_hash");
            const auto aeads_before = crypto->calls("create_aead");
            TLS_Handshake_Test resumed(name + " resumed",
                                       offer,
                                       creds,
                                       client_policy,
                                       server_policy,
                                       rng,
                                       client_sessions,
                                       server_sessions,
                                       false,
                                       negotiated,
                                       crypto);
            resumed.expect_session_resumption();
            resumed.go();
            resumed.results().test_sz_gt("resumption uses custom hashes", crypto->calls("create_hash"), hashes_before);
            resumed.results().test_sz_gte(
               "resumption uses custom AEADs", crypto->calls("create_aead"), aeads_before + 4);
            results.push_back(resumed.results());
         };

         for(const auto version : available_versions()) {
            const std::array versions = {version};
            exercise("CryptoOperations " + version.to_string(),
                     version,
                     version,
                     make_policy(versions),
                     make_policy(versions));
         }

   #if defined(BOTAN_HAS_TLS_13)
         const std::array<PV, 1> modern = {PV::TLS_V13};
         auto client = make_policy(modern);
         auto server = make_policy(modern);
         client->set("key_exchange_groups_to_offer", "secp256r1");
         server->set("key_exchange_groups", "secp384r1");
         exercise("CryptoOperations HelloRetryRequest", PV::TLS_V13, PV::TLS_V13, client, server);
   #endif

   #if defined(BOTAN_HAS_TLS_12) && defined(BOTAN_HAS_TLS_13)
         const std::array<PV, 1> legacy = {PV::TLS_V12};
         const std::array<PV, 2> both = {PV::TLS_V12, PV::TLS_V13};
         exercise(
            "CryptoOperations client downgrade", PV::TLS_V13, PV::TLS_V12, make_policy(both), make_policy(legacy));
         exercise(
            "CryptoOperations server downgrade", PV::TLS_V12, PV::TLS_V12, make_policy(legacy), make_policy(both));
   #endif

   #if defined(BOTAN_HAS_TLS_12)
         {
            const std::array<PV, 1> tls12 = {PV::TLS_V12};
            const auto policy = make_policy(tls12);
            policy->set("key_exchange_methods", "RSA");
            policy->set("signature_methods", "RSA IMPLICIT");
            const auto crypto = std::make_shared<Counting_Crypto_Operations>();
            const auto sessions = std::make_shared<Botan::TLS::Session_Manager_Noop>();
            TLS_Handshake_Test handshake("CryptoOperations RSA key exchange",
                                         PV::TLS_V12,
                                         creds,
                                         policy,
                                         policy,
                                         rng,
                                         sessions,
                                         sessions,
                                         false,
                                         PV::TLS_V12,
                                         crypto);
            handshake.go();
            handshake.results().test_sz_eq(
               "client uses custom RSA encryption", crypto->calls("tls12_rsa_encrypt_pre_master_secret"), 1);
            handshake.results().test_sz_eq(
               "server uses custom RSA decryption", crypto->calls("tls12_rsa_decrypt_pre_master_secret"), 1);
            results.push_back(handshake.results());
         }
   #endif

   #if defined(BOTAN_HAS_TLS_12) && defined(BOTAN_HAS_DIFFIE_HELLMAN)
         {
            // The server picks a named group, the client sees explicit group parameters
            const std::array<PV, 1> tls12 = {PV::TLS_V12};
            const auto policy = make_policy(tls12);
            policy->set("key_exchange_methods", "DH");
            policy->set("key_exchange_groups", "ffdhe/ietf/2048");
            const auto crypto = std::make_shared<Counting_Crypto_Operations>();
            const auto sessions = std::make_shared<Botan::TLS::Session_Manager_Noop>();
            TLS_Handshake_Test handshake("CryptoOperations finite field DH",
                                         PV::TLS_V12,
                                         creds,
                                         policy,
                                         policy,
                                         rng,
                                         sessions,
                                         sessions,
                                         false,
                                         PV::TLS_V12,
                                         crypto);
            handshake.go();
            auto& result = handshake.results();
            result.test_sz_eq("server generates for the named group", crypto->calls("generate_ephemeral_key"), 1);
            result.test_sz_eq("server agrees for the named group", crypto->calls("ephemeral_key_agreement"), 1);
            result.test_sz_eq("server loads the client key", crypto->calls("deserialize_peer_public_key"), 1);
            result.test_sz_eq(
               "client generates for explicit parameters", crypto->calls("tls12_generate_ephemeral_dh_key"), 1);
            result.test_sz_eq(
               "client agrees for explicit parameters", crypto->calls("tls12_ephemeral_dh_key_agreement"), 1);
            result.test_sz_eq("client loads the server key", crypto->calls("tls12_deserialize_peer_dh_public_key"), 1);
            results.push_back(result);
         }
   #endif
      }

      static void test_tls12_rsa_pre_master_secret(std::vector<Test::Result>& results,
                                                   Botan::RandomNumberGenerator& rng) {
         Test::Result result("CryptoOperations TLS 1.2 RSA pre-master secret");
         Botan::TLS::CryptoOperations crypto;
         const Botan::RSA_PrivateKey key(rng, 1024);

         const auto pms = rng.random_vec<std::vector<uint8_t>>(48);
         const auto ctext = crypto.tls12_rsa_encrypt_pre_master_secret(key, pms, rng);
         result.test_bin_eq(
            "decrypts the pre-master secret", crypto.tls12_rsa_decrypt_pre_master_secret(key, ctext, rng), pms);

         auto corrupted = ctext;
         corrupted[corrupted.size() / 2] ^= 0x01;
         auto too_long = ctext;
         too_long.push_back(0x00);
         const std::vector<uint8_t> too_short(ctext.begin(), ctext.end() - 1);
         const auto wrong_length = crypto.tls12_rsa_encrypt_pre_master_secret(key, std::span{pms}.first(47), rng);

         const std::vector<std::pair<std::string, std::vector<uint8_t>>> invalid = {
            {"corrupted", corrupted}, {"too long", too_long}, {"too short", too_short}, {"wrong length", wrong_length}};

         for(const auto& entry : invalid) {
            // Not structured bindings, since Clang 14 cannot capture those in a lambda
            const std::string& what = entry.first;
            const std::vector<uint8_t>& bad = entry.second;
            result.test_no_throw(what + " ciphertext is not an error", [&] {
               const auto decrypted = crypto.tls12_rsa_decrypt_pre_master_secret(key, bad, rng);
               result.test_sz_eq(what + " ciphertext gives 48 bytes", decrypted.size(), 48);
               result.test_bin_ne(what + " ciphertext gives random bytes", decrypted, pms);
            });
         }

         results.push_back(result);
      }

      void test_custom_kdf_provider(std::vector<Test::Result>& results,
                                    const std::shared_ptr<Credentials_Manager_Test>& creds,
                                    const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         const auto noop_session_manager = std::make_shared<Botan::TLS::Session_Manager_Noop>();

         const auto policy = std::make_shared<Test_Policy>();

         TLS_Handshake_Test test("Client and Server use a custom KDF provider in TLS 1.2",
                                 Botan::TLS::Protocol_Version::TLS_V12,
                                 creds,
                                 policy,
                                 policy,
                                 rng,
                                 noop_session_manager,
                                 noop_session_manager,
                                 false);

         bool client_custom_kdf_called = false;
         bool server_custom_kdf_called = false;

         test.set_client_custom_kdf_callback([&](std::string_view) -> std::unique_ptr<Botan::KDF> {
            client_custom_kdf_called = true;
            return std::make_unique<CustomKDF>();
         });

         test.set_server_custom_kdf_callback([&](std::string_view) -> std::unique_ptr<Botan::KDF> {
            server_custom_kdf_called = true;
            return std::make_unique<CustomKDF>();
         });

         test.go();

         test.results().test_is_true("custom KDF was used on client side", client_custom_kdf_called);
         test.results().test_is_true("custom KDF was used on server side", server_custom_kdf_called);
         results.push_back(test.results());
      }

      class Recording_PRF_Callbacks final : public Botan::TLS::Callbacks {
         public:
            void tls_emit_data(std::span<const uint8_t> /*data*/) override {}

            void tls_record_received(uint64_t /*seq*/, std::span<const uint8_t> /*data*/) override {}

            void tls_alert(Botan::TLS::Alert /*alert*/) override {}

            std::unique_ptr<Botan::KDF> tls12_protocol_specific_kdf(std::string_view prf_algo) const override {
               m_prf_algos.emplace_back(prf_algo);
               return Botan::TLS::Callbacks::tls12_protocol_specific_kdf(prf_algo);
            }

            const std::vector<std::string>& prf_algos() const { return m_prf_algos; }

         private:
            mutable std::vector<std::string> m_prf_algos;
      };

      static void test_tls12_prf_callback_forwarding(std::vector<Test::Result>& results) {
         Test::Result result("DefaultCryptoOperations forwards the TLS 1.2 PRF to the callback");
         using KDF_Usage = Botan::TLS::CryptoOperations::KDF_Usage;

         const auto callbacks = std::make_shared<Recording_PRF_Callbacks>();
         const Botan::TLS::DefaultCryptoOperations crypto(callbacks);

         const auto prf = crypto.create_kdf("TLS-12-PRF(SHA-256)", KDF_Usage::KeySchedule);
         result.test_str_eq("PRF from the callback", prf->name(), "TLS-12-PRF(HMAC(SHA-256))");

         // Not the TLS 1.2 key schedule, so the callback is not involved
         crypto.create_kdf("TLS-12-PRF(SHA-256)", KDF_Usage::PskImport);
   #if defined(BOTAN_HAS_HKDF)
         crypto.create_kdf("HKDF-Expand(SHA-256)", KDF_Usage::KeySchedule);
   #endif

         result.test_sz_eq("only the TLS 1.2 PRF reaches the callback", callbacks->prf_algos().size(), 1);
         if(callbacks->prf_algos().size() == 1) {
            result.test_str_eq("callback receives the PRF hash", callbacks->prf_algos().front(), "SHA-256");
         }

         const auto legacy = callbacks->Botan::TLS::Callbacks::tls12_protocol_specific_kdf("SHA-1");
         result.test_str_eq("SHA-1 suites use the SHA-256 PRF", legacy->name(), "TLS-12-PRF(HMAC(SHA-256))");

         results.push_back(result);
      }

      static void test_load_public_key_requires_der(std::vector<Test::Result>& results) {
         Test::Result result("CryptoOperations::load_public_key accepts only DER");
         const Botan::TLS::CryptoOperations crypto;

         // RFC 8410 10.1, in DER and in PEM
         const auto ed25519_spki = Botan::hex_decode(
            "302A300506032B657003210019BF44096984CDFE8541BAC167DC3B96C85086AA30B6B6CB0C5C38AD703166E1");
         const std::string ed25519_pem =
            "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n";

   #if defined(BOTAN_HAS_ED25519)
         result.test_str_eq("DER is accepted", crypto.load_public_key(ed25519_spki)->algo_name(), "Ed25519");
   #endif

         const std::vector<uint8_t> pem_bytes(ed25519_pem.begin(), ed25519_pem.end());
         result.test_throws<Botan::Decoding_Error>("PEM is rejected", [&] { crypto.load_public_key(pem_bytes); });

         auto trailing = ed25519_spki;
         trailing.push_back(0x00);
         result.test_throws<Botan::Decoding_Error>("trailing data is rejected",
                                                   [&] { crypto.load_public_key(trailing); });

         const auto empty_key = Botan::hex_decode("300A300506032B6570030100");
         result.test_throws<Botan::Decoding_Error>("empty key is rejected", [&] { crypto.load_public_key(empty_key); });

         // An RSA key whose modulus bytes contain the PEM above, assembled by hand
         const auto rsa_spki = Botan::hex_decode(
            "30818F300D06092A864886F70D0101010500037E00307B02747F0A2D2D2D2D2D424547494E205055424C4943204B45592D2D2D2D2D0A4D436F77425159444B325677417945414762394543576D457A663646516272425A3977376C73685168716F777472624C44467734725841785A75453D0A2D2D2D2D2D454E44205055424C4943204B45592D2D2D2D2D0A010203010001");
         const auto rsa_key = crypto.load_public_key(rsa_spki);
         result.test_str_eq("PEM inside a DER key is not decoded", rsa_key->algo_name(), "RSA");
         result.test_sz_eq("outer RSA modulus is used", rsa_key->key_length(), 927);

         results.push_back(result);
      }

      class Useless_Record_Callbacks final : public Botan::TLS::Callbacks {
         public:
            explicit Useless_Record_Callbacks(std::vector<uint8_t>& outbound) : m_outbound(outbound) {}

            void tls_emit_data(std::span<const uint8_t> bits) override {
               m_outbound.insert(m_outbound.end(), bits.begin(), bits.end());
            }

            void tls_record_received(uint64_t /*seq*/, std::span<const uint8_t> /*bits*/) override {}

            void tls_alert(Botan::TLS::Alert alert) override { m_alerts.push_back(alert); }

            void tls_session_established(const Botan::TLS::Session_Summary& /*session*/) override {}

            const std::vector<Botan::TLS::Alert>& alerts() const { return m_alerts; }

         private:
            std::vector<uint8_t>& m_outbound;
            std::vector<Botan::TLS::Alert> m_alerts;
      };

   #if defined(BOTAN_HAS_TLS_DOWNGRADE_SUPPORT)
      void test_downgrade_transcript_buffer_limit(std::vector<Test::Result>& results,
                                                  const std::shared_ptr<Credentials_Manager_Test>& creds,
                                                  const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         using PV = Botan::TLS::Protocol_Version;
         const auto sessions = std::make_shared<Botan::TLS::Session_Manager_Noop>();

         const auto check_limit = [&](PV version, size_t limit) {
            Test::Result result("TLS downgrade transcript limit with " + version.to_string() + " ClientHello");
            std::vector<uint8_t> c2s;
            std::vector<uint8_t> s2c;
            const auto client_cb = std::make_shared<Useless_Record_Callbacks>(c2s);
            const auto server_cb = std::make_shared<Useless_Record_Callbacks>(s2c);
            const auto client_policy = std::make_shared<Test_Policy>();
            const auto server_policy = std::make_shared<Test_Policy>();
            set_allowed_versions(client_policy, std::array{version});
            set_allowed_versions(server_policy, std::array<PV, 2>{PV::TLS_V12, PV::TLS_V13});
            server_policy->set("downgrade_transcript_buffer_limit", std::to_string(limit));
            if(version == PV::TLS_V13) {
               client_policy->set("key_exchange_groups_to_offer", "x25519/ML-KEM-768");
            }

            Botan::TLS::Server server(server_cb, sessions, creds, server_policy, rng);
            const Botan::TLS::Client client(client_cb,
                                            sessions,
                                            creds,
                                            client_policy,
                                            rng,
                                            Botan::TLS::Server_Information("server.example.com"),
                                            version);

            // The server must buffer the entire ClientHello before it can rule
            // out a downgrade.
            const std::span<const uint8_t> hello(c2s);
            if(result.test_sz_gt("ClientHello exceeds the limit", hello.size(), limit)) {
               server.received_data(hello.first(limit));
               result.test_throws<Botan::TLS::TLS_Exception>("one more byte exceeds the cumulative limit",
                                                             "Downgrade transcript buffer limit exceeded",
                                                             [&] { server.received_data(hello.subspan(limit, 1)); });
               result.test_is_true("server closed the connection", server.is_closed());
            }
            results.push_back(result);
         };

         check_limit(PV::TLS_V12, 64);
         if(Botan::TLS::Group_Params(Botan::TLS::Group_Params::HYBRID_X25519_ML_KEM_768).is_available()) {
            check_limit(PV::TLS_V13, 1024);
         }
      }
   #endif

      void test_useless_record_limit(std::vector<Test::Result>& results,
                                     const std::shared_ptr<Credentials_Manager_Test>& creds,
                                     const std::shared_ptr<Botan::RandomNumberGenerator>& rng,
                                     Botan::TLS::Protocol_Version version,
                                     const std::string& limit) {
         Test::Result result("TLS useless record limit " + version.to_string() + " limit=" + limit);

         try {
            std::vector<uint8_t> c2s;
            std::vector<uint8_t> s2c;
            const auto client_cb = std::make_shared<Useless_Record_Callbacks>(c2s);
            const auto server_cb = std::make_shared<Useless_Record_Callbacks>(s2c);

            auto policy = std::make_shared<Botan::TLS::Text_Policy>("");
            policy->set("allow_tls12", version.is_pre_tls_13() ? "true" : "false");
            policy->set("allow_tls13", version.is_pre_tls_13() ? "false" : "true");
            policy->set("minimum_rsa_bits", "1024");
            policy->set("minimum_signature_strength", "80");
            policy->set("max_useless_records", limit);

            const auto session_manager = std::make_shared<Botan::TLS::Session_Manager_Noop>();

            Botan::TLS::Server server(server_cb, session_manager, creds, policy, rng);
            Botan::TLS::Client client(client_cb,
                                      session_manager,
                                      creds,
                                      policy,
                                      rng,
                                      Botan::TLS::Server_Information("server.example.com"),
                                      version);

            const auto pump = [&]() {
               while(!c2s.empty() || !s2c.empty()) {
                  if(!c2s.empty()) {
                     std::vector<uint8_t> input;
                     std::swap(c2s, input);
                     try {
                        server.received_data(input);
                     } catch(const Botan::TLS::TLS_Exception&) {}
                  }
                  if(!s2c.empty()) {
                     std::vector<uint8_t> input;
                     std::swap(s2c, input);
                     client.received_data(input);
                  }
               }
            };

            const auto send_warnings = [&](size_t count) {
               for(size_t i = 0; i != count; ++i) {
                  client.send_warning_alert(Botan::TLS::Alert::UserCanceled);
               }
               pump();
            };

            pump();
            result.test_is_true("client is active", client.is_active());
            result.test_is_true("server is active", server.is_active());

            // Application data in between resets the count
            for(size_t i = 0; i != 3; ++i) {
               send_warnings(4);
               client.send("x");
               pump();
            }
            result.test_is_true("server tolerates 4 consecutive warnings", server.is_active());
            result.test_sz_eq("server saw every warning", server_cb->alerts().size(), 12);

            send_warnings(5);

            if(limit == "none") {
               result.test_is_true("server tolerates any number of warnings", server.is_active());
               send_warnings(100);
               result.test_is_true("server still active", server.is_active());
            } else {
               result.test_is_true("server closed after 5 consecutive warnings", server.is_closed());
               result.test_sz_eq("client got one alert", client_cb->alerts().size(), 1);
               if(!client_cb->alerts().empty()) {
                  result.test_is_true("alert is fatal", client_cb->alerts()[0].is_fatal());
                  result.test_enum_eq("alert is unexpected_message",
                                      client_cb->alerts()[0].type(),
                                      Botan::TLS::Alert::UnexpectedMessage);
               }
            }
         } catch(const std::exception& e) {
            result.test_failure("useless record limit", e.what());
         }

         results.push_back(result);
      }

   #if defined(BOTAN_HAS_TLS_12)
      class No_EMS_Callbacks final : public Botan::TLS::Callbacks {
         public:
            explicit No_EMS_Callbacks(std::vector<uint8_t>& outbound, bool offer_ems) :
                  m_outbound(outbound), m_offer_ems(offer_ems) {}

            void tls_emit_data(std::span<const uint8_t> bits) override {
               m_outbound.insert(m_outbound.end(), bits.begin(), bits.end());
            }

            void tls_record_received(uint64_t /*seq*/, std::span<const uint8_t> /*bits*/) override {}

            void tls_alert(Botan::TLS::Alert /*alert*/) override {}

            void tls_modify_extensions(Botan::TLS::Extensions& extn,
                                       Botan::TLS::Connection_Side side,
                                       Botan::TLS::Handshake_Type which_message) override {
               if(!m_offer_ems && side == Botan::TLS::Connection_Side::Client &&
                  which_message == Botan::TLS::Handshake_Type::ClientHello) {
                  extn.remove_extension(Botan::TLS::Extension_Code::ExtendedMasterSecret);
               }
            }

         private:
            std::vector<uint8_t>& m_outbound;
            bool m_offer_ems;
      };

      void test_tls12_psk_without_hint(std::vector<Test::Result>& results,
                                       const std::shared_ptr<Credentials_Manager_Test>& creds,
                                       const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         Test::Result result("TLS 1.2 PSK without identity hint omits ServerKeyExchange");

         class Inspecting_Callbacks final : public Botan::TLS::Callbacks {
            public:
               explicit Inspecting_Callbacks(std::vector<uint8_t>& outbound) : m_outbound(outbound) {}

               void tls_emit_data(std::span<const uint8_t> bits) override {
                  m_outbound.insert(m_outbound.end(), bits.begin(), bits.end());
               }

               void tls_record_received(uint64_t /*seq*/, std::span<const uint8_t> /*bits*/) override {}

               void tls_alert(Botan::TLS::Alert /*alert*/) override {}

               void tls_inspect_handshake_msg(const Botan::TLS::Handshake_Message& message) override {
                  m_types.push_back(message.type());
               }

               bool saw(Botan::TLS::Handshake_Type type) const {
                  return std::find(m_types.begin(), m_types.end(), type) != m_types.end();
               }

            private:
               std::vector<uint8_t>& m_outbound;
               std::vector<Botan::TLS::Handshake_Type> m_types;
         };

         try {
            std::vector<uint8_t> c2s;
            std::vector<uint8_t> s2c;
            const auto client_cb = std::make_shared<Inspecting_Callbacks>(c2s);
            const auto server_cb = std::make_shared<Inspecting_Callbacks>(s2c);

            auto policy = std::make_shared<Botan::TLS::Text_Policy>("");
            policy->set("allow_tls13", "false");
            policy->set("key_exchange_methods", "PSK");
            policy->set("ciphers", "AES-128/GCM");

            const auto session_manager = std::make_shared<Botan::TLS::Session_Manager_Noop>();

            Botan::TLS::Server server(server_cb, session_manager, creds, policy, rng);
            Botan::TLS::Client client(client_cb,
                                      session_manager,
                                      creds,
                                      policy,
                                      rng,
                                      Botan::TLS::Server_Information("server.example.com"),
                                      Botan::TLS::Protocol_Version::TLS_V12);

            while(!c2s.empty() || !s2c.empty()) {
               std::vector<uint8_t> input;
               std::swap(c2s, input);
               server.received_data(input);
               input.clear();
               std::swap(s2c, input);
               client.received_data(input);
            }

            result.test_is_true("handshake complete", client.is_active() && server.is_active());
            result.test_is_true("ServerHelloDone received",
                                client_cb->saw(Botan::TLS::Handshake_Type::ServerHelloDone));
            result.test_is_false("no ServerKeyExchange received",
                                 client_cb->saw(Botan::TLS::Handshake_Type::ServerKeyExchange));
         } catch(const std::exception& e) {
            result.test_failure("PSK without hint", e.what());
         }

         results.push_back(result);
      }

      void test_tls12_exporter_requirements(std::vector<Test::Result>& results,
                                            const std::shared_ptr<Credentials_Manager_Test>& creds,
                                            const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         for(const bool use_ems : {true, false}) {
            Test::Result result(std::string("TLS 1.2 exporter ") + (use_ems ? "with" : "without") +
                                " extended master secret");

            try {
               std::vector<uint8_t> c2s;
               std::vector<uint8_t> s2c;
               const auto client_cb = std::make_shared<No_EMS_Callbacks>(c2s, use_ems);
               const auto server_cb = std::make_shared<No_EMS_Callbacks>(s2c, true);

               auto policy = std::make_shared<Botan::TLS::Text_Policy>("");
               policy->set("allow_tls13", "false");
               policy->set("minimum_rsa_bits", "1024");
               policy->set("minimum_signature_strength", "80");
               policy->set("require_extended_master_secret", "false");

               const auto session_manager = std::make_shared<Botan::TLS::Session_Manager_Noop>();

               Botan::TLS::Server server(server_cb, session_manager, creds, policy, rng);
               Botan::TLS::Client client(client_cb,
                                         session_manager,
                                         creds,
                                         policy,
                                         rng,
                                         Botan::TLS::Server_Information("server.example.com"),
                                         Botan::TLS::Protocol_Version::TLS_V12);

               while(!c2s.empty() || !s2c.empty()) {
                  std::vector<uint8_t> input;
                  std::swap(c2s, input);
                  server.received_data(input);
                  input.clear();
                  std::swap(s2c, input);
                  client.received_data(input);
               }
               result.test_is_true("handshake complete", client.is_active() && server.is_active());

               if(use_ems) {
                  result.test_bin_eq("both sides export the same key",
                                     client.key_material_export("label", "context", 32).bits_of(),
                                     server.key_material_export("label", "context", 32).bits_of());

                  const std::string long_context(65536, 'c');
                  result.test_throws<Botan::Invalid_Argument>(
                     "context too long", [&] { client.key_material_export("label", long_context, 32); });
               } else {
                  result.test_throws<Botan::Invalid_State>("client refuses to export",
                                                           [&] { client.key_material_export("label", "", 32); });
                  result.test_throws<Botan::Invalid_State>("server refuses to export",
                                                           [&] { server.key_material_export("label", "", 32); });
               }
            } catch(const std::exception& e) {
               result.test_failure("exporter requirements", e.what());
            }

            results.push_back(result);
         }
      }
   #endif

      void test_sent_alert_validation(std::vector<Test::Result>& results,
                                      const std::shared_ptr<Credentials_Manager_Test>& creds,
                                      const std::shared_ptr<Botan::RandomNumberGenerator>& rng,
                                      Botan::TLS::Protocol_Version version) {
         Test::Result result("TLS sent alert validation " + version.to_string());

         try {
            std::vector<uint8_t> c2s;
            std::vector<uint8_t> s2c;
            const auto client_cb = std::make_shared<Useless_Record_Callbacks>(c2s);
            const auto server_cb = std::make_shared<Useless_Record_Callbacks>(s2c);

            auto policy = std::make_shared<Botan::TLS::Text_Policy>("");
            policy->set("allow_tls12", version.is_pre_tls_13() ? "true" : "false");
            policy->set("allow_tls13", version.is_pre_tls_13() ? "false" : "true");
            policy->set("minimum_rsa_bits", "1024");
            policy->set("minimum_signature_strength", "80");

            const auto session_manager = std::make_shared<Botan::TLS::Session_Manager_Noop>();

            Botan::TLS::Server server(server_cb, session_manager, creds, policy, rng);
            Botan::TLS::Client client(client_cb,
                                      session_manager,
                                      creds,
                                      policy,
                                      rng,
                                      Botan::TLS::Server_Information("server.example.com"),
                                      version);

            const auto pump = [&]() {
               while(!c2s.empty() || !s2c.empty()) {
                  if(!c2s.empty()) {
                     std::vector<uint8_t> input;
                     std::swap(c2s, input);
                     server.received_data(input);
                  }
                  if(!s2c.empty()) {
                     std::vector<uint8_t> input;
                     std::swap(s2c, input);
                     client.received_data(input);
                  }
               }
            };

            pump();
            result.test_is_true("client is active", client.is_active());

            // A type that has no single byte encoding is not sent at all
            // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
            client.send_warning_alert(static_cast<Botan::TLS::Alert::Type>(0x128));
            result.test_is_true("no record was emitted", c2s.empty());
            result.test_is_true("client is still active", client.is_active());

            client.send_warning_alert(Botan::TLS::Alert::BadRecordMac);
            pump();
            result.test_sz_eq("server received one alert", server_cb->alerts().size(), 1);
            if(!server_cb->alerts().empty()) {
               const auto& alert = server_cb->alerts()[0];
               result.test_enum_eq("alert type", alert.type(), Botan::TLS::Alert::BadRecordMac);
               // TLS 1.3 always sends error alerts with level fatal
               result.test_bool_eq("alert level", alert.is_fatal(), !version.is_pre_tls_13());
            }
         } catch(const std::exception& e) {
            result.test_failure("sent alert validation", e.what());
         }

         results.push_back(result);
      }

   #if defined(BOTAN_HAS_TLS_13)
      class KeyUpdate_Counting_Callbacks final : public Botan::TLS::Callbacks {
         public:
            explicit KeyUpdate_Counting_Callbacks(std::vector<uint8_t>& outbound, bool respond_to_close_notify = true) :
                  m_outbound(outbound), m_respond_to_close_notify(respond_to_close_notify) {}

            void tls_emit_data(std::span<const uint8_t> bits) override {
               m_outbound.insert(m_outbound.end(), bits.begin(), bits.end());
            }

            void tls_record_received(uint64_t /*seq*/, std::span<const uint8_t> bits) override {
               m_received.insert(m_received.end(), bits.begin(), bits.end());
            }

            void tls_alert(Botan::TLS::Alert /*alert*/) override {}

            void tls_session_established(const Botan::TLS::Session_Summary& /*session*/) override {}

            /**
            * Received KeyUpdates also pass through tls_inspect_handshake_msg.
            * KeyUpdates are never sent from within received_data(), so feeding
            * incoming data through here separates the two directions.
            */
            void deliver(Botan::TLS::Channel& channel, std::span<const uint8_t> data) {
               m_receiving = true;
               try {
                  channel.received_data(data);
               } catch(...) {
                  m_receiving = false;
                  throw;
               }
               m_receiving = false;
            }

            void tls_inspect_handshake_msg(const Botan::TLS::Handshake_Message& message) override {
               // Counts the KeyUpdate messages sent by this side of the channel
               if(!m_receiving && message.type() == Botan::TLS::Handshake_Type::KeyUpdate) {
                  ++m_key_updates_sent;

                  const auto* key_update = dynamic_cast<const Botan::TLS::Key_Update*>(&message);
                  if(key_update != nullptr && key_update->expects_reciprocation()) {
                     ++m_key_updates_requested;
                  }
               }
            }

            bool tls_peer_closed_connection() override { return m_respond_to_close_notify; }

            size_t key_updates_sent() const { return m_key_updates_sent; }

            size_t key_updates_requested() const { return m_key_updates_requested; }

            const std::vector<uint8_t>& received() const { return m_received; }

         private:
            std::vector<uint8_t>& m_outbound;
            std::vector<uint8_t> m_received;
            size_t m_key_updates_sent = 0;
            size_t m_key_updates_requested = 0;
            bool m_respond_to_close_notify;
            bool m_receiving = false;
      };

      class KeyUpdate_Test_Policy final : public Botan::TLS::Text_Policy {
         public:
            explicit KeyUpdate_Test_Policy(uint64_t records_per_key, uint64_t min_key_update_interval_ms = 0) :
                  Text_Policy(""), m_min_key_update_interval_ms(min_key_update_interval_ms) {
               set("allow_tls12", "false");
               set("allow_tls13", "true");
               set("records_per_traffic_key", std::to_string(records_per_key));
               set("minimum_rsa_bits", "1024");
               set("minimum_signature_strength", "80");

               // Session tickets would show up in the read-side record
               // counters; disable them to keep the counts deterministic
               set("new_session_tickets_upon_handshake_success", "0");
            }

            uint64_t minimum_key_update_interval_ms() const override { return m_min_key_update_interval_ms; }

         private:
            uint64_t m_min_key_update_interval_ms;
      };

      void test_tls13_automatic_key_updates(std::vector<Test::Result>& results,
                                            const std::shared_ptr<Credentials_Manager_Test>& creds,
                                            const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         Test::Result result("TLS 1.3 automatic key updates");

         try {
            std::vector<uint8_t> c2s;
            std::vector<uint8_t> s2c;
            const auto client_cb = std::make_shared<KeyUpdate_Counting_Callbacks>(c2s);
            const auto server_cb = std::make_shared<KeyUpdate_Counting_Callbacks>(s2c);

            // The client rekeys after 4 records and requests reciprocal
            // updates; the server never rekeys of its own accord.
            const auto client_policy = std::make_shared<KeyUpdate_Test_Policy>(4);
            const auto server_policy = std::make_shared<KeyUpdate_Test_Policy>(0);

            const auto session_manager = std::make_shared<Botan::TLS::Session_Manager_Noop>();

            Botan::TLS::Server server(server_cb, session_manager, creds, server_policy, rng);
            Botan::TLS::Client client(client_cb,
                                      session_manager,
                                      creds,
                                      client_policy,
                                      rng,
                                      Botan::TLS::Server_Information("server.example.com"),
                                      Botan::TLS::Protocol_Version::TLS_V13);

            const auto pump = [&]() {
               while(!c2s.empty() || !s2c.empty()) {
                  if(!c2s.empty()) {
                     std::vector<uint8_t> input;
                     std::swap(c2s, input);
                     server_cb->deliver(server, input);
                  }
                  if(!s2c.empty()) {
                     std::vector<uint8_t> input;
                     std::swap(s2c, input);
                     client_cb->deliver(client, input);
                  }
               }
            };

            pump();
            result.test_is_true("client is active", client.is_active());
            result.test_is_true("server is active", server.is_active());

            std::vector<uint8_t> client_msg(16);
            rng->randomize(client_msg.data(), client_msg.size());
            for(const uint8_t byte : client_msg) {
               client.send(&byte, 1);
            }
            pump();

            // With a limit of 4 records per key, 16 one-record sends cross the
            // limit before the 5th, 9th and 13th record.
            result.test_sz_eq("client initiated key updates", client_cb->key_updates_sent(), 3);
            result.test_bin_eq("server received client data intact", server_cb->received(), client_msg);
            result.test_sz_eq("server has not responded yet", server_cb->key_updates_sent(), 0);

            // The server's reciprocal KeyUpdate is deferred until it sends
            // application data, and multiple requests coalesce into one.
            const std::vector<uint8_t> server_msg{'r', 'e', 'p', 'l', 'y'};
            server.send(server_msg.data(), server_msg.size());
            pump();

            result.test_sz_eq("server sent a single reciprocal key update", server_cb->key_updates_sent(), 1);
            result.test_bin_eq("client received server data intact", client_cb->received(), server_msg);

            client.close();
            pump();
            result.test_is_true("client is closed", client.is_closed());
            result.test_is_true("server is closed", server.is_closed());
         } catch(const std::exception& e) {
            result.test_failure("automatic key updates", e.what());
         }

         results.push_back(result);

         Test::Result disabled_result("TLS 1.3 automatic key updates disabled");

         try {
            std::vector<uint8_t> c2s;
            std::vector<uint8_t> s2c;
            const auto client_cb = std::make_shared<KeyUpdate_Counting_Callbacks>(c2s);
            const auto server_cb = std::make_shared<KeyUpdate_Counting_Callbacks>(s2c);

            const auto client_policy = std::make_shared<KeyUpdate_Test_Policy>(0);
            const auto server_policy = std::make_shared<KeyUpdate_Test_Policy>(0);

            const auto session_manager = std::make_shared<Botan::TLS::Session_Manager_Noop>();

            Botan::TLS::Server server(server_cb, session_manager, creds, server_policy, rng);
            Botan::TLS::Client client(client_cb,
                                      session_manager,
                                      creds,
                                      client_policy,
                                      rng,
                                      Botan::TLS::Server_Information("server.example.com"),
                                      Botan::TLS::Protocol_Version::TLS_V13);

            const auto pump = [&]() {
               while(!c2s.empty() || !s2c.empty()) {
                  if(!c2s.empty()) {
                     std::vector<uint8_t> input;
                     std::swap(c2s, input);
                     server_cb->deliver(server, input);
                  }
                  if(!s2c.empty()) {
                     std::vector<uint8_t> input;
                     std::swap(s2c, input);
                     client_cb->deliver(client, input);
                  }
               }
            };

            pump();
            disabled_result.test_is_true("client is active", client.is_active());

            std::vector<uint8_t> client_msg(16);
            rng->randomize(client_msg.data(), client_msg.size());
            for(const uint8_t byte : client_msg) {
               client.send(&byte, 1);
            }
            pump();

            disabled_result.test_sz_eq("client sent no key updates", client_cb->key_updates_sent(), 0);
            disabled_result.test_sz_eq("server sent no key updates", server_cb->key_updates_sent(), 0);
            disabled_result.test_bin_eq("server received client data intact", server_cb->received(), client_msg);

            client.close();
            pump();
         } catch(const std::exception& e) {
            disabled_result.test_failure("automatic key updates disabled", e.what());
         }

         results.push_back(disabled_result);

         Test::Result half_rtt_result("TLS 1.3 automatic key updates deferred during half-RTT");

         try {
            std::vector<uint8_t> c2s;
            std::vector<uint8_t> s2c;
            const auto client_cb = std::make_shared<KeyUpdate_Counting_Callbacks>(c2s);
            const auto server_cb = std::make_shared<KeyUpdate_Counting_Callbacks>(s2c);

            const auto client_policy = std::make_shared<KeyUpdate_Test_Policy>(0);
            const auto server_policy = std::make_shared<KeyUpdate_Test_Policy>(1);

            const auto session_manager = std::make_shared<Botan::TLS::Session_Manager_Noop>();

            Botan::TLS::Server server(server_cb, session_manager, creds, server_policy, rng);
            Botan::TLS::Client client(client_cb,
                                      session_manager,
                                      creds,
                                      client_policy,
                                      rng,
                                      Botan::TLS::Server_Information("server.example.com"),
                                      Botan::TLS::Protocol_Version::TLS_V13);

            const auto deliver = [&](std::vector<uint8_t>& transport, Botan::TLS::Channel& receiver) {
               std::vector<uint8_t> input;
               std::swap(transport, input);
               const auto& cb = (&receiver == &server) ? server_cb : client_cb;
               cb->deliver(receiver, input);
            };

            // Deliver the ClientHello; once the server responded with its
            // flight up to Finished it may send half-RTT data. The default
            // policy has the server request a PQ key share via a
            // HelloRetryRequest first, hence the extra round trips.
            deliver(c2s, server);
            for(size_t round = 0; !server.is_active() && round < 2; ++round) {
               deliver(s2c, client);
               deliver(c2s, server);
            }
            half_rtt_result.test_is_true("server can send half-RTT data", server.is_active());
            half_rtt_result.test_is_false("server handshake is not complete", server.is_handshake_complete());

            const std::vector<uint8_t> half_rtt_data{'h', 'r', 't'};
            for(const uint8_t byte : half_rtt_data) {
               server.send(&byte, 1);
            }

            // Despite exceeding the record limit, no KeyUpdate may be sent
            // before the handshake is complete.
            half_rtt_result.test_sz_eq("no key update during half-RTT", server_cb->key_updates_sent(), 0);

            // Deliver the server's flight (and half-RTT data) to the client,
            // then the client's Finished back to the server.
            deliver(s2c, client);
            half_rtt_result.test_bin_eq("client received half-RTT data", client_cb->received(), half_rtt_data);
            deliver(c2s, server);
            half_rtt_result.test_is_true("server handshake is complete", server.is_handshake_complete());

            // The next record sent is now over the limit and triggers the
            // deferred key update.
            const uint8_t final_byte = '!';
            server.send(&final_byte, 1);
            half_rtt_result.test_sz_eq("deferred key update was sent", server_cb->key_updates_sent(), 1);

            deliver(s2c, client);
            const std::vector<uint8_t> expected{'h', 'r', 't', '!'};
            half_rtt_result.test_bin_eq("client received all server data", client_cb->received(), expected);

            client.close();
            while(!c2s.empty() || !s2c.empty()) {
               deliver(c2s, server);
               deliver(s2c, client);
            }
         } catch(const std::exception& e) {
            half_rtt_result.test_failure("automatic key updates deferred during half-RTT", e.what());
         }

         results.push_back(half_rtt_result);

         Test::Result read_result("TLS 1.3 read-side key update request");

         try {
            std::vector<uint8_t> c2s;
            std::vector<uint8_t> s2c;
            const auto client_cb = std::make_shared<KeyUpdate_Counting_Callbacks>(c2s);
            const auto server_cb = std::make_shared<KeyUpdate_Counting_Callbacks>(s2c);

            // Client rekeys after 4 records sent and requests a peer update
            // after 6 records received; the server never rekeys on its own.
            const auto client_policy = std::make_shared<KeyUpdate_Test_Policy>(4);
            const auto server_policy = std::make_shared<KeyUpdate_Test_Policy>(0);

            const auto session_manager = std::make_shared<Botan::TLS::Session_Manager_Noop>();

            Botan::TLS::Server server(server_cb, session_manager, creds, server_policy, rng);
            Botan::TLS::Client client(client_cb,
                                      session_manager,
                                      creds,
                                      client_policy,
                                      rng,
                                      Botan::TLS::Server_Information("server.example.com"),
                                      Botan::TLS::Protocol_Version::TLS_V13);

            auto pump = [&]() {
               while(!c2s.empty() || !s2c.empty()) {
                  if(!c2s.empty()) {
                     std::vector<uint8_t> input;
                     std::swap(c2s, input);
                     server_cb->deliver(server, input);
                  }
                  if(!s2c.empty()) {
                     std::vector<uint8_t> input;
                     std::swap(s2c, input);
                     client_cb->deliver(client, input);
                  }
               }
            };

            const auto client_sends = [&](const std::vector<uint8_t>& bytes) {
               for(const uint8_t byte : bytes) {
                  client.send(&byte, 1);
                  pump();
               }
            };

            pump();
            read_result.test_is_true("client is active", client.is_active());

            // 5 records received stay below the read-side threshold of 6, so
            // that a peer tracking its own write-side limit of 4 or 5 would
            // have updated by itself before we ask it to
            const std::vector<uint8_t> server_msg{'0', '1', '2', '3', '4'};
            for(const uint8_t byte : server_msg) {
               server.send(&byte, 1);
            }
            pump();
            client_sends({'x'});
            read_result.test_sz_eq("below read threshold, no key update", client_cb->key_updates_sent(), 0);

            // Two more records cross the read threshold; the application-silent
            // server processes everything but defers its reciprocal KeyUpdate
            const std::vector<uint8_t> server_msg2{'5', '6'};
            for(const uint8_t byte : server_msg2) {
               server.send(&byte, 1);
            }
            pump();

            // The first send requests a key update; the request stays
            // outstanding so further sends must not request again. The 5th
            // send crosses the client's own write limit, which still rekeys
            // but without requesting.
            client_sends({'a', 'b', 'c', 'd', 'e', 'f'});
            read_result.test_sz_eq("two key updates were sent", client_cb->key_updates_sent(), 2);
            read_result.test_sz_eq("only one requested reciprocation", client_cb->key_updates_requested(), 1);
            read_result.test_sz_eq("server has not responded yet", server_cb->key_updates_sent(), 0);

            // Once the server sends application data it must reciprocate,
            // with a single KeyUpdate and without requesting
            const uint8_t reply = 'R';
            server.send(&reply, 1);
            pump();
            read_result.test_sz_eq("server reciprocated once", server_cb->key_updates_sent(), 1);
            read_result.test_sz_eq("server did not request", server_cb->key_updates_requested(), 0);

            // The peer's KeyUpdate reset the read-side counter; no new
            // request until the threshold is crossed again
            client_sends({'g'});
            read_result.test_sz_eq("no further key update", client_cb->key_updates_sent(), 2);

            const std::vector<uint8_t> client_total{'x', 'a', 'b', 'c', 'd', 'e', 'f', 'g'};
            read_result.test_bin_eq("server received client data intact", server_cb->received(), client_total);
            const std::vector<uint8_t> server_total{'0', '1', '2', '3', '4', '5', '6', 'R'};
            read_result.test_bin_eq("client received server data intact", client_cb->received(), server_total);

            client.close();
            pump();
         } catch(const std::exception& e) {
            read_result.test_failure("read-side key update request", e.what());
         }

         results.push_back(read_result);

         Test::Result crossed_result("TLS 1.3 key updates crossing in flight");

         try {
            std::vector<uint8_t> c2s;
            std::vector<uint8_t> s2c;
            const auto client_cb = std::make_shared<KeyUpdate_Counting_Callbacks>(c2s);
            const auto server_cb = std::make_shared<KeyUpdate_Counting_Callbacks>(s2c);

            // The client rate limits received KeyUpdates aggressively; the
            // server rekeys after 3 records
            const auto client_policy = std::make_shared<KeyUpdate_Test_Policy>(0, 60000);
            const auto server_policy = std::make_shared<KeyUpdate_Test_Policy>(3);

            const auto session_manager = std::make_shared<Botan::TLS::Session_Manager_Noop>();

            Botan::TLS::Server server(server_cb, session_manager, creds, server_policy, rng);
            Botan::TLS::Client client(client_cb,
                                      session_manager,
                                      creds,
                                      client_policy,
                                      rng,
                                      Botan::TLS::Server_Information("server.example.com"),
                                      Botan::TLS::Protocol_Version::TLS_V13);

            const auto deliver = [&](std::vector<uint8_t>& transport, Botan::TLS::Channel& receiver) {
               std::vector<uint8_t> input;
               std::swap(transport, input);
               const auto& cb = (&receiver == &server) ? server_cb : client_cb;
               cb->deliver(receiver, input);
            };

            while(!c2s.empty() || !s2c.empty()) {
               deliver(c2s, server);
               deliver(s2c, client);
            }
            crossed_result.test_is_true("handshake complete",
                                        client.is_handshake_complete() && server.is_handshake_complete());

            // The client requests a key update while, still unaware of the
            // request, the server's own write limit triggers a requesting
            // KeyUpdate of its own: the two requests cross in flight
            client.update_traffic_keys(true /* request_peer_update */);

            const std::vector<uint8_t> server_msg{'0', '1', '2', '3'};
            for(const uint8_t byte : server_msg) {
               server.send(&byte, 1);
            }

            // Now the server learns of the client's request and reciprocates
            // with its next record. The client ends up processing the server's
            // own KeyUpdate and the reciprocation back to back.
            deliver(c2s, server);
            const uint8_t last_byte = '4';
            server.send(&last_byte, 1);
            deliver(s2c, client);

            crossed_result.test_is_true("client survived back to back key updates", client.is_active());
            const std::vector<uint8_t> expected{'0', '1', '2', '3', '4'};
            crossed_result.test_bin_eq("client received server data intact", client_cb->received(), expected);
            crossed_result.test_sz_eq("server sent two key updates", server_cb->key_updates_sent(), 2);
            crossed_result.test_sz_eq("server requested once", server_cb->key_updates_requested(), 1);

            // The client still owes the server a reciprocal KeyUpdate for the
            // server's own request
            const uint8_t client_byte = 'x';
            client.send(&client_byte, 1);
            deliver(c2s, server);
            crossed_result.test_sz_eq("client sent two key updates", client_cb->key_updates_sent(), 2);
            crossed_result.test_sz_eq("client requested once", client_cb->key_updates_requested(), 1);
            crossed_result.test_bin_eq(
               "server received client data intact", server_cb->received(), std::vector<uint8_t>{'x'});

            client.close();
            while(!c2s.empty() || !s2c.empty()) {
               deliver(c2s, server);
               deliver(s2c, client);
            }
         } catch(const std::exception& e) {
            crossed_result.test_failure("key updates crossing in flight", e.what());
         }

         results.push_back(crossed_result);

         Test::Result reversed_result("TLS 1.3 solicited reciprocation preceding a request");

         try {
            std::vector<uint8_t> c2s;
            std::vector<uint8_t> s2c;
            const auto client_cb = std::make_shared<KeyUpdate_Counting_Callbacks>(c2s);
            const auto server_cb = std::make_shared<KeyUpdate_Counting_Callbacks>(s2c);

            const auto client_policy = std::make_shared<KeyUpdate_Test_Policy>(0, 60000);
            const auto server_policy = std::make_shared<KeyUpdate_Test_Policy>(3);

            const auto session_manager = std::make_shared<Botan::TLS::Session_Manager_Noop>();

            Botan::TLS::Server server(server_cb, session_manager, creds, server_policy, rng);
            Botan::TLS::Client client(client_cb,
                                      session_manager,
                                      creds,
                                      client_policy,
                                      rng,
                                      Botan::TLS::Server_Information("server.example.com"),
                                      Botan::TLS::Protocol_Version::TLS_V13);

            const auto deliver = [&](std::vector<uint8_t>& transport, Botan::TLS::Channel& receiver) {
               std::vector<uint8_t> input;
               std::swap(transport, input);
               const auto& cb = (&receiver == &server) ? server_cb : client_cb;
               cb->deliver(receiver, input);
            };

            while(!c2s.empty() || !s2c.empty()) {
               deliver(c2s, server);
               deliver(s2c, client);
            }
            reversed_result.test_is_true("handshake complete",
                                         client.is_handshake_complete() && server.is_handshake_complete());

            // This time the server sees the client's request right away and
            // reciprocates with its first record; its own write limit then
            // triggers a requesting KeyUpdate a few records later. The
            // reciprocation must not count against the rate limit, or the
            // server's own legitimate request would be rejected.
            client.update_traffic_keys(true /* request_peer_update */);
            deliver(c2s, server);

            const std::vector<uint8_t> server_msg{'0', '1', '2', '3'};
            for(const uint8_t byte : server_msg) {
               server.send(&byte, 1);
            }
            deliver(s2c, client);

            reversed_result.test_is_true("client survived back to back key updates", client.is_active());
            reversed_result.test_bin_eq("client received server data intact", client_cb->received(), server_msg);
            reversed_result.test_sz_eq("server sent two key updates", server_cb->key_updates_sent(), 2);
            reversed_result.test_sz_eq("server requested once", server_cb->key_updates_requested(), 1);

            const uint8_t client_byte = 'x';
            client.send(&client_byte, 1);
            deliver(c2s, server);
            reversed_result.test_sz_eq("client sent two key updates", client_cb->key_updates_sent(), 2);
            reversed_result.test_sz_eq("client requested once", client_cb->key_updates_requested(), 1);

            client.close();
            while(!c2s.empty() || !s2c.empty()) {
               deliver(c2s, server);
               deliver(s2c, client);
            }
         } catch(const std::exception& e) {
            reversed_result.test_failure("solicited reciprocation preceding a request", e.what());
         }

         results.push_back(reversed_result);

         Test::Result half_closed_result("TLS 1.3 sending on a half-closed connection");

         try {
            std::vector<uint8_t> c2s;
            std::vector<uint8_t> s2c;
            const auto client_cb = std::make_shared<KeyUpdate_Counting_Callbacks>(c2s);
            // The server keeps its write side open after the peer's close_notify
            const auto server_cb = std::make_shared<KeyUpdate_Counting_Callbacks>(s2c, false);

            const auto client_policy = std::make_shared<KeyUpdate_Test_Policy>(0);
            const auto server_policy = std::make_shared<KeyUpdate_Test_Policy>(4);

            const auto session_manager = std::make_shared<Botan::TLS::Session_Manager_Noop>();

            Botan::TLS::Server server(server_cb, session_manager, creds, server_policy, rng);
            Botan::TLS::Client client(client_cb,
                                      session_manager,
                                      creds,
                                      client_policy,
                                      rng,
                                      Botan::TLS::Server_Information("server.example.com"),
                                      Botan::TLS::Protocol_Version::TLS_V13);

            const auto pump = [&]() {
               while(!c2s.empty() || !s2c.empty()) {
                  if(!c2s.empty()) {
                     std::vector<uint8_t> input;
                     std::swap(c2s, input);
                     server_cb->deliver(server, input);
                  }
                  if(!s2c.empty()) {
                     std::vector<uint8_t> input;
                     std::swap(s2c, input);
                     client_cb->deliver(client, input);
                  }
               }
            };

            pump();
            half_closed_result.test_is_true("handshake complete",
                                            client.is_handshake_complete() && server.is_handshake_complete());

            // The client closes its write side; the server processes the
            // close_notify, discards its read keys and stays open for writing
            // (RFC 8446 6.1: close_notify does not affect the read side of
            // the sender nor the write side of the receiver).
            client.close();
            pump();

            half_closed_result.test_is_true("server is closed for reading", server.is_closed_for_reading());
            half_closed_result.test_is_false("server is not closed for writing", server.is_closed_for_writing());

            // Sending on the half-closed connection must not fail. Regression:
            // the traffic-based key update check dereferenced the read epoch
            // that was removed along with the close_notify.
            const std::vector<uint8_t> server_msg{'b', 'y', 'e'};
            server.send(server_msg.data(), server_msg.size());
            pump();

            half_closed_result.test_is_true("server is still active", server.is_active());
            half_closed_result.test_bin_eq("client received server data intact", client_cb->received(), server_msg);
            half_closed_result.test_sz_eq("no key update below the write limit", server_cb->key_updates_sent(), 0);

            // Three more records bring the server to its write limit of 4;
            // the next send must rekey. As the peer will never send again,
            // the server must not request a reciprocal KeyUpdate.
            const std::vector<uint8_t> more_msg{'1', '2', '3'};
            for(const uint8_t byte : more_msg) {
               server.send(&byte, 1);
            }
            pump();
            half_closed_result.test_sz_eq("no key update before the write limit", server_cb->key_updates_sent(), 0);

            const uint8_t limit_byte = '4';
            server.send(&limit_byte, 1);
            pump();

            half_closed_result.test_sz_eq("write limit triggered a key update", server_cb->key_updates_sent(), 1);
            half_closed_result.test_sz_eq(
               "no reciprocal update requested from half-closed peer", server_cb->key_updates_requested(), 0);
            half_closed_result.test_is_true("server is still active after key update", server.is_active());

            const std::vector<uint8_t> expected_msg{'b', 'y', 'e', '1', '2', '3', '4'};
            half_closed_result.test_bin_eq("client received all server data", client_cb->received(), expected_msg);

            server.close();
            pump();
            half_closed_result.test_is_true("server is closed", server.is_closed());
         } catch(const std::exception& e) {
            half_closed_result.test_failure("sending on a half-closed connection", e.what());
         }

         results.push_back(half_closed_result);
      }
   #endif

   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

         auto rng = Test::new_shared_rng(this->test_name());

         const auto creds = create_creds(*rng);
         if(!creds) {
            // Credentials manager creation failed, likely no EC group available
            // Skip this test entirely
            return {Test::Result::Note("TLS unit tests", "Skipping due to missing credentials")};
         }

   #if defined(BOTAN_HAS_TLS_CBC)
         for(const bool etm_setting : {false, true}) {
            test_legacy_versions("AES-128 RSA", results, creds, rng, "RSA", "AES-128", "SHA-256 SHA-1", etm_setting);
            test_legacy_versions("AES-128 ECDH", results, creds, rng, "ECDH", "AES-128", "SHA-256 SHA-1", etm_setting);

      #if defined(BOTAN_HAS_DES)
            test_legacy_versions("3DES RSA", results, creds, rng, "RSA", "3DES", "SHA-1", etm_setting);
            test_legacy_versions("3DES ECDH", results, creds, rng, "ECDH", "3DES", "SHA-1", etm_setting);
      #endif
         }

         test_legacy_versions("AES-128 DH", results, creds, rng, "DH", "AES-128", "SHA-256");

   #endif

   #if defined(BOTAN_HAS_TLS_NULL)
         test_legacy_versions("NULL PSK", results, creds, rng, "PSK", "NULL", "SHA-256");
   #endif

         const auto strict_policy = std::make_shared<Botan::TLS::Strict_Policy>();
         test_with_policy("Strict policy", results, creds, available_versions(), strict_policy, rng);

   #if defined(BOTAN_HAS_TLS_12)
         const auto suiteb_128 = std::make_shared<Suite_B_128_Test_Policy>();
         test_with_policy("Suite B", results, creds, {Botan::TLS::Protocol_Version::TLS_V12}, suiteb_128, rng);
   #endif

         test_legacy_versions("AES-128/GCM RSA", results, creds, rng, "RSA", "AES-128/GCM");
         test_modern_versions("AES-128/GCM ECDH", results, creds, rng, "ECDH", "AES-128/GCM");

         test_modern_versions(
            "AES-128/GCM ECDH RSA", results, creds, rng, "ECDH", "AES-128/GCM", "AEAD", {{"signature_methods", "RSA"}});

         test_modern_versions("AES-128/GCM ECDH no OCSP",
                              results,
                              creds,
                              rng,
                              "ECDH",
                              "AES-128/GCM",
                              "AEAD",
                              {{"support_cert_status_message", "false"}});

   #if defined(BOTAN_HAS_CAMELLIA) && defined(BOTAN_HAS_AEAD_GCM)
         test_legacy_versions("Camellia-128/GCM ECDH", results, creds, rng, "ECDH", "Camellia-128/GCM", "AEAD");
   #endif

   #if defined(BOTAN_HAS_ARIA)
         test_legacy_versions("ARIA/GCM ECDH", results, creds, rng, "ECDH", "ARIA-128/GCM", "AEAD");
   #endif

         // Note: TLS 1.3 actually does not support point compression and will
         //       simply ignore this policy configuration. Nevertheless, the
         //       handshake should complete successfully.
         test_modern_versions("AES-128/GCM point compression",
                              results,
                              creds,
                              rng,
                              "ECDH",
                              "AES-128/GCM",
                              "AEAD",
                              {{"use_ecc_point_compression", "true"}});
         test_modern_versions(
            "AES-256/GCM p521", results, creds, rng, "ECDH", "AES-256/GCM", "AEAD", {{"groups", "secp521r1"}});

         // TLS 1.3 tickets must not be issued with a lifetime above 7 days,
         // even if the policy allows longer (or unlimited) lifetimes
         test_modern_versions("AES-128/GCM 8 day ticket lifetime",
                              results,
                              creds,
                              rng,
                              "ECDH",
                              "AES-128/GCM",
                              "AEAD",
                              {{"session_ticket_lifetime", "691200"}});
         test_modern_versions("AES-128/GCM unlimited ticket lifetime",
                              results,
                              creds,
                              rng,
                              "ECDH",
                              "AES-128/GCM",
                              "AEAD",
                              {{"session_ticket_lifetime", "0"}});

         if(Botan::EC_Group::supports_named_group("brainpool256r1")) {
            test_modern_versions("AES-128/GCM bp256r1",
                                 results,
                                 creds,
                                 rng,
                                 "ECDH",
                                 "AES-128/GCM",
                                 "AEAD",
                                 {{"groups", "brainpool256r1 brainpool256r1tls13"}});
         }

   #if defined(BOTAN_HAS_X25519)
         test_modern_versions("AES-128/GCM x25519", results, creds, rng, "ECDH", "AES-128/GCM", "AEAD", {{
                                 "groups",
                                 "x25519"
                              }});

         if(Botan::EC_Group::supports_named_group("secp521r1")) {
            test_modern_versions("AES-128/GCM minimum ECDH 384",
                                 results,
                                 creds,
                                 rng,
                                 "ECDH",
                                 "AES-128/GCM",
                                 "AEAD",
                                 {{"groups", "x25519 secp256r1 secp521r1"},
                                  { "minimum_ecdh_group_size",
                                    "384" }});
         }
   #endif

         test_modern_versions("AES-128/GCM minimum ECDH 384 default groups",
                              results,
                              creds,
                              rng,
                              "ECDH",
                              "AES-128/GCM",
                              "AEAD",
                              {{"minimum_ecdh_group_size", "384"}});

         test_modern_versions("AES-128/GCM FFDHE-2048",
                              results,
                              creds,
                              rng,
                              "DH",
                              "AES-128/GCM",
                              "AEAD",
                              {{"groups", "ffdhe/ietf/2048"}});

         test_modern_versions("AES-128/GCM minimum DH 3072",
                              results,
                              creds,
                              rng,
                              "DH",
                              "AES-128/GCM",
                              "AEAD",
                              {{"groups", "ffdhe/ietf/2048 ffdhe/ietf/3072"}, {"minimum_dh_group_size", "3072"}});

         // In TLS 1.2 the client sends no FFDHE groups, so the server uses its default_dh_group()
         if(Botan::EC_Group::supports_named_group("secp384r1")) {
            test_modern_versions("AES-128/GCM minimum DH 3072 default DH group",
                                 results,
                                 creds,
                                 rng,
                                 "DH",
                                 "AES-128/GCM",
                                 "AEAD",
                                 {{"groups", "secp384r1"}, {"minimum_dh_group_size", "3072"}});
         }

         test_modern_versions("AES-128/GCM with record padding",
                              results,
                              creds,
                              rng,
                              "ECDH",
                              "AES-128/GCM",
                              "AEAD",
                              {{"minimum_record_size", "2048"}});

         const auto creds_with_client_cert = create_creds(*rng, true);
         if(creds_with_client_cert) {
            test_modern_versions(
               "AES-256/GCM client certs", results, creds_with_client_cert, rng, "ECDH", "AES-256/GCM", "AEAD", true);
         }

   #if defined(BOTAN_HAS_AEAD_OCB)
         test_legacy_versions("AES-256/OCB ECDH", results, creds, rng, "ECDH", "AES-256/OCB(12)");
   #endif

   #if defined(BOTAN_HAS_AEAD_CHACHA20_POLY1305)
         test_modern_versions("ChaCha20Poly1305 ECDH", results, creds, rng, "ECDH", "ChaCha20Poly1305");
   #endif

         test_modern_versions("AES-128/GCM PSK", results, creds, rng, "PSK", "AES-128/GCM");

   #if defined(BOTAN_HAS_AEAD_CCM)
         test_modern_versions("AES-128/CCM PSK", results, creds, rng, "PSK", "AES-128/CCM");
         test_modern_versions("AES-128/CCM-8 PSK", results, creds, rng, "PSK", "AES-128/CCM(8)");
   #endif

         test_modern_versions("AES-128/GCM ECDHE_PSK", results, creds, rng, "ECDHE_PSK", "AES-128/GCM");

         // Test with a custom curve, which the callbacks implement as numsp256d1
         if(Botan::EC_Group::supports_application_specific_group()) {
            register_numsp256d1();

            test_modern_versions("AES-256/GCM numsp256d1",
                                 results,
                                 creds,
                                 rng,
                                 "ECDH",
                                 "AES-256/GCM",
                                 "AEAD",
                                 {{"groups", "0xFEE1"}, {"minimum_ecdh_group_size", "112"}});
         }

         // Test connection abort by the application
         // by throwing in Callbacks::tls_session_established()

         test_session_established_abort(results, creds, rng);

         // TLS 1.2 client certificate selection honors the CertificateRequest's
         // signature_algorithms (RFC 5246 7.4.4 / 7.4.6)

   #if defined(BOTAN_HAS_TLS_12)
         test_tls12_client_cert_selection(results, rng);
         test_tls12_client_auth_without_signature_schemes(results, rng);
         test_application_specific_curve_certificates(results, rng);

         // DTLS-SRTP profile must survive session resumption (RFC 5764)
         test_dtls12_srtp_resumption(results, rng);

         test_tls12_resumption_consistency(results, rng);
   #endif

         // TLS version negotiation / downgrade (and mismatch failures)

   #if defined(BOTAN_HAS_TLS_DOWNGRADE_SUPPORT)
         test_version_negotiation(results, creds, rng);
         test_downgrade_transcript_buffer_limit(results, creds, rng);
   #endif

         // Use tls12_generate_ephemeral_ecdh_key() / tls_generate_ephemeral_key() to
         // establish a custom ECDH provider mocking some hardware adapter for key
         // generation and tls_ephemeral_key_agreement() for performing the key agreement.

         test_custom_ecdh_provider(results, creds, rng);

         // Automatic KeyUpdates after a policy-defined number of records

   #if defined(BOTAN_HAS_TLS_13)
         test_tls13_automatic_key_updates(results, creds, rng);
   #endif

         // Too many consecutive warning alerts close the connection

         for(const std::string limit : {"4", "none"}) {
   #if defined(BOTAN_HAS_TLS_12)
            test_useless_record_limit(results, creds, rng, Botan::TLS::Protocol_Version::TLS_V12, limit);
   #endif
   #if defined(BOTAN_HAS_TLS_13)
            test_useless_record_limit(results, creds, rng, Botan::TLS::Protocol_Version::TLS_V13, limit);
   #endif
         }

   #if defined(BOTAN_HAS_TLS_12)
         test_sent_alert_validation(results, creds, rng, Botan::TLS::Protocol_Version::TLS_V12);
         test_tls12_exporter_requirements(results, creds, rng);
         test_tls12_psk_without_hint(results, creds, rng);
   #endif
   #if defined(BOTAN_HAS_TLS_13)
         test_sent_alert_validation(results, creds, rng, Botan::TLS::Protocol_Version::TLS_V13);
   #endif

         test_crypto_operations(results, creds, rng);
         test_load_public_key_requires_der(results);
   #if defined(BOTAN_HAS_TLS_12)
         test_tls12_rsa_pre_master_secret(results, *rng);
   #endif

         // Test using a custom KDF instead of the original TLS 1.2 KDF
         // (this is a TLS 1.2 specific feature)

   #if defined(BOTAN_HAS_TLS_12)
         test_custom_kdf_provider(results, creds, rng);
         test_tls12_prf_callback_forwarding(results);
   #endif

         return results;
      }
};

BOTAN_REGISTER_TEST("tls", "unit_tls", TLS_Unit_Tests);

#endif

}  // namespace

}  // namespace Botan_Tests
