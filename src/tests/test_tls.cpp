/*
* (C) 2014,2015,2017,2018 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"
#include <array>
#include <fstream>
#include <memory>

#if defined(BOTAN_HAS_TLS)
   #include "test_rng.h"

   #include <botan/asn1_obj.h>
   #include <botan/bigint.h>
   #include <botan/der_enc.h>
   #include <botan/hex.h>
   #include <botan/mem_ops.h>
   #include <botan/tls_alert.h>
   #include <botan/tls_callbacks.h>
   #include <botan/tls_exceptn.h>
   #include <botan/tls_external_psk.h>
   #include <botan/tls_policy.h>
   #include <botan/tls_session.h>
   #include <botan/tls_signature_scheme.h>
   #include <botan/tls_version.h>
   #include <botan/x509cert.h>
   #include <botan/internal/fmt.h>
   #include <set>

   #if defined(BOTAN_HAS_TLS_CBC)
      #include <botan/block_cipher.h>
      #include <botan/mac.h>
      #include <botan/internal/tls_cbc.h>
   #endif

   #if defined(BOTAN_HAS_TLS_NULL)
      #include <botan/internal/tls_null.h>
   #endif

   #if defined(BOTAN_HAS_TLS_13)
      #include <botan/tls_psk_13.h>
   #endif

   #if defined(BOTAN_HAS_TLS_13) && defined(BOTAN_HAS_ED25519)
      #include <botan/ed25519.h>
   #endif

   #if defined(BOTAN_HAS_TLS_12)
      #include <botan/credentials_manager.h>
      #include <botan/tls_client.h>
      #include <botan/tls_server.h>
      #include <botan/tls_session_manager_memory.h>
   #endif
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_TLS)

   #if defined(BOTAN_HAS_TLS_13) && defined(BOTAN_HAS_ED25519)
class Default_RPK_Callbacks : public Botan::TLS::Callbacks {
   public:
      void tls_emit_data(std::span<const uint8_t> /*data*/) override {}

      void tls_record_received(uint64_t /*seq_no*/, std::span<const uint8_t> /*data*/) override {}

      void tls_alert(Botan::TLS::Alert /*alert*/) override {}
};

// Deprecated: remove along with the Callbacks::tls_verify_raw_public_key taking a Public_Key
class Legacy_RPK_Callbacks final : public Default_RPK_Callbacks {
   public:
      void tls_verify_raw_public_key(const Botan::Public_Key& raw_public_key,
                                     Botan::Usage_Type /*usage*/,
                                     std::string_view /*hostname*/,
                                     const Botan::TLS::Policy& /*policy*/) override {
         m_verified_key = raw_public_key.subject_public_key();
      }

      const std::vector<uint8_t>& verified_key() const { return m_verified_key; }

   private:
      std::vector<uint8_t> m_verified_key;
};
   #endif

class TLS_Session_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("TLS::Session");

         const Botan::TLS::Session session(Botan::secure_vector<uint8_t>(48, 0xCC),
                                           Botan::TLS::Protocol_Version::TLS_V12,
                                           0xC02F,
                                           Botan::TLS::Connection_Side::Client,
                                           true,
                                           false,
                                           std::vector<Botan::X509_Certificate>(),
                                           Botan::TLS::Server_Information("server"),
                                           0x0000,
                                           std::chrono::system_clock::now());

         const std::string pem = session.PEM_encode();
         const Botan::TLS::Session session_from_pem(pem);
         result.test_bin_eq("Roundtrip from pem", session.DER_encode(), session_from_pem.DER_encode());

         const auto der = session.DER_encode();
         const Botan::TLS::Session session_from_der(der);
         result.test_bin_eq("Roundtrip from der", session.DER_encode(), session_from_der.DER_encode());

         const Botan::SymmetricKey key("ABCDEF");
         const std::vector<uint8_t> ctext1 = session.encrypt(key, this->rng());
         const std::vector<uint8_t> ctext2 = session.encrypt(key, this->rng());

         result.test_bin_ne("TLS session encryption is non-deterministic", ctext1, ctext2);

         result.test_bin_eq(
            "TLS session encryption same header", std::span{ctext1}.first(12), "068B5A9D396C0000F2322CAE");
         result.test_bin_eq(
            "TLS session encryption same header", std::span{ctext2}.first(12), "068B5A9D396C0000F2322CAE");

         const Botan::TLS::Session dsession = Botan::TLS::Session::decrypt(ctext1.data(), ctext1.size(), key);

         Fixed_Output_RNG frng1("00112233445566778899AABBCCDDEEFF802802802802802802802802");
         const std::vector<uint8_t> ctextf1 = session.encrypt(key, frng1);
         Fixed_Output_RNG frng2("00112233445566778899AABBCCDDEEFF802802802802802802802802");
         const std::vector<uint8_t> ctextf2 = session.encrypt(key, frng2);

         result.test_bin_eq("Only randomness comes from RNG", ctextf1, ctextf2);

         const Botan::TLS::Session session2(Botan::secure_vector<uint8_t>{0xCC, 0xEE},
                                            Botan::TLS::Protocol_Version::TLS_V12,
                                            0xBAAD,  // cipher suite does not exist
                                            Botan::TLS::Connection_Side::Client,
                                            true,
                                            false,
                                            std::vector<Botan::X509_Certificate>(),
                                            Botan::TLS::Server_Information("server"),
                                            0x0000,
                                            std::chrono::system_clock::now());
         const std::string pem_with_unknown_ciphersuite = session2.PEM_encode();

         result.test_throws("unknown ciphersuite during session parsing",
                            "Serialized TLS session contains unknown cipher suite (47789)",
                            [&] { Botan::TLS::Session{pem_with_unknown_ciphersuite}; });

         return {
            result, decoding_validation(),
   #if defined(BOTAN_HAS_TLS_13)
               raw_public_key_storage(),
   #endif
         };
      }

   private:
   #if defined(BOTAN_HAS_TLS_13)
      static Botan::TLS::Session tls13_session_with_raw_public_key(std::span<const uint8_t> spki) {
         return Botan::TLS::Session(Botan::secure_vector<uint8_t>(32, 0x42),
                                    std::nullopt,
                                    0,
                                    std::chrono::seconds(3600),
                                    Botan::TLS::Protocol_Version::TLS_V13,
                                    0x1301,
                                    Botan::TLS::Connection_Side::Client,
                                    {},
                                    spki,
                                    Botan::TLS::Server_Information("server"),
                                    0,
                                    std::chrono::system_clock::now());
      }

      static Test::Result raw_public_key_storage() {
         Test::Result result("TLS::Session raw public key");

         // SubjectPublicKeyInfo of an unassigned algorithm (OID 1.2.3.4)
         const auto unknown_spki = Botan::hex_decode("300E300506032A030403050001020304");

         const Botan::TLS::Session session(tls13_session_with_raw_public_key(unknown_spki).DER_encode());
         result.test_bin_eq("SPKI survives serialization", session.peer_raw_public_key_info(), unknown_spki);
         result.test_is_true("credential type is RawPublicKey",
                             session.peer_credential_type() == Botan::TLS::Certificate_Type::RawPublicKey);

         const auto no_rpk = tls13_session_with_raw_public_key({});
         result.test_is_true("no raw public key", no_rpk.peer_raw_public_key_info().empty());
         result.test_is_true("no credential type", !no_rpk.peer_credential_type().has_value());

         // Deprecated: remove along with Session_Base::peer_raw_public_key
         result.test_throws<Botan::Decoding_Error>("key is only decoded on request",
                                                   [&] { session.peer_raw_public_key(); });
         result.test_is_true("no raw public key to decode", no_rpk.peer_raw_public_key() == nullptr);

      #if defined(BOTAN_HAS_ED25519)
         // RFC 8410 10.1
         const auto ed25519_spki = Botan::hex_decode(
            "302A300506032B657003210019BF44096984CDFE8541BAC167DC3B96C85086AA30B6B6CB0C5C38AD703166E1");

         // Deprecated: remove along with Session_Base::peer_raw_public_key
         const Botan::TLS::Session ed25519_session(tls13_session_with_raw_public_key(ed25519_spki).DER_encode());
         const auto key = ed25519_session.peer_raw_public_key();
         if(result.test_not_null("Ed25519 key is decoded", key)) {
            result.test_str_eq("decoded algorithm", key->algo_name(), "Ed25519");
            result.test_bin_eq("decoded key", key->subject_public_key(), ed25519_spki);
         }

         // Deprecated: remove along with the Session constructors taking a Public_Key
         const auto ed25519_key = std::make_shared<Botan::Ed25519_PublicKey>(std::span{ed25519_spki}.last(32));
         const Botan::TLS::Session from_key(Botan::secure_vector<uint8_t>(32, 0x42),
                                            std::nullopt,
                                            0,
                                            std::chrono::seconds(3600),
                                            Botan::TLS::Protocol_Version::TLS_V13,
                                            0x1301,
                                            Botan::TLS::Connection_Side::Client,
                                            {},
                                            ed25519_key,
                                            Botan::TLS::Server_Information("server"),
                                            std::chrono::system_clock::now());
         result.test_bin_eq("Public_Key is stored as its SPKI", from_key.peer_raw_public_key_info(), ed25519_spki);

         // Deprecated: remove along with the Callbacks::tls_verify_raw_public_key taking a Public_Key
         const Botan::TLS::Policy policy;
         Default_RPK_Callbacks default_callbacks;
         result.test_throws<Botan::TLS::TLS_Exception>("raw public keys are rejected by default", [&] {
            default_callbacks.tls_verify_raw_public_key(
               ed25519_spki, Botan::Usage_Type::TLS_SERVER_AUTH, "server", policy);
         });

         Legacy_RPK_Callbacks legacy_callbacks;
         Botan::TLS::Callbacks& callbacks = legacy_callbacks;
         callbacks.tls_verify_raw_public_key(ed25519_spki, Botan::Usage_Type::TLS_SERVER_AUTH, "server", policy);
         result.test_bin_eq(
            "SPKI is decoded for the Public_Key callback", legacy_callbacks.verified_key(), ed25519_spki);
      #endif

         return result;
      }
   #endif

      struct Encoded_Session_Fields {
            uint64_t start_time = 1700000000;
            size_t major_version = 3;
            size_t minor_version = 3;
            size_t ciphersuite = 0xC02F;
            size_t port = 443;
            size_t srtp_profile = 0;
            uint64_t lifetime_hint = 86400;
      };

      static std::vector<uint8_t> encode_session(const Encoded_Session_Fields& f) {
         const bool tls13 = (f.major_version == 3 && f.minor_version == 4);

         return Botan::DER_Encoder()
            .start_sequence()
            .encode(size_t(20231031))
            .encode(Botan::BigInt::from_u64(f.start_time))
            .encode(f.major_version)
            .encode(f.minor_version)
            .encode(f.ciphersuite)
            .encode(static_cast<size_t>(Botan::TLS::Connection_Side::Client))
            .encode(true)
            .encode(false)
            .encode(std::vector<uint8_t>(tls13 ? 32 : 48, 0x42), Botan::ASN1_Type::OctetString)
            .start_sequence()
            .end_cons()
            .encode(std::vector<uint8_t>(), Botan::ASN1_Type::OctetString)
            .encode(Botan::ASN1_String("server", Botan::ASN1_Type::Utf8String))
            .encode(Botan::ASN1_String("", Botan::ASN1_Type::Utf8String))
            .encode(f.port)
            .encode(f.srtp_profile)
            .encode(false)
            .encode(size_t(0))
            .encode(size_t(0))
            .encode(Botan::BigInt::from_u64(f.lifetime_hint))
            .end_cons()
            .get_contents_unlocked();
      }

      static Test::Result decoding_validation() {
         Test::Result result("TLS::Session decoding validation");

         const auto decodes = [&](const std::string& what, const Encoded_Session_Fields& f) {
            result.test_no_throw(what, [&] { Botan::TLS::Session{encode_session(f)}; });
         };

         const auto rejects = [&](const std::string& what, const Encoded_Session_Fields& f) {
            result.test_throws<Botan::Decoding_Error>(what, [&] { Botan::TLS::Session{encode_session(f)}; });
         };

         decodes("baseline TLS 1.2 session", {});

         rejects("unknown protocol version", {.minor_version = 7});
         rejects("SSLv3 protocol version", {.minor_version = 0});
         rejects("start time beyond the system clock's range", {.start_time = uint64_t(1) << 63});
         rejects("port above 65535", {.port = 65536});
         rejects("SRTP profile above 65535", {.srtp_profile = 0x10001});
         rejects("lifetime beyond std::chrono::seconds", {.lifetime_hint = uint64_t(1) << 63});

   #if defined(BOTAN_HAS_TLS_13)
         decodes("TLS 1.3 session with a 7 day lifetime",
                 {.minor_version = 4, .ciphersuite = 0x1301, .lifetime_hint = 604800});
         rejects("TLS 1.3 session with a lifetime above 7 days",
                 {.minor_version = 4, .ciphersuite = 0x1301, .lifetime_hint = 604801});
   #endif

         return result;
      }
};

BOTAN_REGISTER_TEST("tls", "tls_session", TLS_Session_Tests);

   #if defined(BOTAN_HAS_TLS_CBC)

class TLS_CBC_Padding_Tests final : public Text_Based_Test {
   public:
      TLS_CBC_Padding_Tests() : Text_Based_Test("tls_cbc_padding.vec", "Record,Output") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         const std::vector<uint8_t> record = vars.get_req_bin("Record");
         const size_t output = vars.get_req_sz("Output");

         const uint16_t res = Botan::TLS::check_tls_cbc_padding(record.data(), record.size());

         Test::Result result("TLS CBC padding check");
         result.test_sz_eq("Expected", res, output);
         return result;
      }
};

BOTAN_REGISTER_TEST("tls", "tls_cbc_padding", TLS_CBC_Padding_Tests);

class TLS_CBC_Tests final : public Text_Based_Test {
   public:
      class ZeroMac : public Botan::MessageAuthenticationCode {
         public:
            explicit ZeroMac(size_t mac_len) : m_mac_len(mac_len) {}

            void clear() override {}

            std::string name() const override { return "ZeroMac"; }

            size_t output_length() const override { return m_mac_len; }

            void add_data(std::span<const uint8_t> /*input*/) override {}

            void final_result(std::span<uint8_t> out) override {
               for(size_t i = 0; i != m_mac_len; ++i) {
                  out[i] = 0;
               }
            }

            bool has_keying_material() const override { return true; }

            Botan::Key_Length_Specification key_spec() const override {
               return Botan::Key_Length_Specification(0, 0, 1);
            }

            std::unique_ptr<MessageAuthenticationCode> new_object() const override {
               return std::make_unique<ZeroMac>(m_mac_len);
            }

         private:
            void start_msg(std::span<const uint8_t> /*nonce*/) override {}

            void key_schedule(std::span<const uint8_t> /* key */) override {}

            size_t m_mac_len;
      };

      class Noop_Block_Cipher : public Botan::BlockCipher {
         public:
            explicit Noop_Block_Cipher(size_t bs) : m_bs(bs) {}

            void encrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const override {
               Botan::copy_mem(out, in, blocks * m_bs);
            }

            void decrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const override {
               Botan::copy_mem(out, in, blocks * m_bs);
            }

            size_t block_size() const override { return m_bs; }

            void clear() override {}

            std::string name() const override { return "noop"; }

            bool has_keying_material() const override { return true; }

            Botan::Key_Length_Specification key_spec() const override {
               return Botan::Key_Length_Specification(0, 0, 1);
            }

            std::unique_ptr<BlockCipher> new_object() const override {
               return std::make_unique<Noop_Block_Cipher>(m_bs);
            }

         private:
            void key_schedule(std::span<const uint8_t> /*key*/) override {}

            size_t m_bs;
      };

      TLS_CBC_Tests() : Text_Based_Test("tls_cbc.vec", "Blocksize,MACsize,Record,Valid") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("TLS CBC");

         const size_t block_size = vars.get_req_sz("Blocksize");
         const size_t mac_len = vars.get_req_sz("MACsize");
         const std::vector<uint8_t> record = vars.get_req_bin("Record");
         const bool is_valid = vars.get_req_sz("Valid") == 1;

         // todo test permutations
         const bool encrypt_then_mac = false;

         Botan::TLS::TLS_CBC_HMAC_AEAD_Decryption tls_cbc(std::make_unique<Noop_Block_Cipher>(block_size),
                                                          std::make_unique<ZeroMac>(mac_len),
                                                          0,
                                                          0,
                                                          Botan::TLS::Protocol_Version::TLS_V12,
                                                          encrypt_then_mac);

         tls_cbc.set_key(std::vector<uint8_t>(0));
         std::vector<uint8_t> ad(13);
         tls_cbc.set_associated_data(ad.data(), ad.size());

         Botan::secure_vector<uint8_t> vec(record.begin(), record.end());

         try {
            tls_cbc.finish(vec, 0);
            if(is_valid) {
               result.test_success("Accepted valid TLS-CBC ciphertext");
            } else {
               result.test_failure("Accepted invalid TLS-CBC ciphertext");
            }
         } catch(std::exception&) {
            if(is_valid) {
               result.test_failure("Rejected valid TLS-CBC ciphertext");
            } else {
               result.test_success("Accepted invalid TLS-CBC ciphertext");
            }
         }

         return result;
      }
};

class TLS_CBC_KAT_Tests final : public Text_Based_Test {
   public:
      TLS_CBC_KAT_Tests() :
            Text_Based_Test(
               "tls_cbc_kat.vec",
               "BlockCipher,MAC,KeylenCipher,KeylenMAC,EncryptThenMAC,Protocol,Key,AssociatedData,Nonce,Plaintext,Ciphertext") {
      }

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("TLS CBC KAT");

         run_kat<Botan::TLS::TLS_CBC_HMAC_AEAD_Encryption>(result, vars);
         run_kat<Botan::TLS::TLS_CBC_HMAC_AEAD_Decryption>(result, vars);

         return result;
      }

      bool skip_this_test(const std::string& /*header*/, const VarMap& vars) override {
         try {
            std::ignore = get_cipher_and_mac(vars);
            return false;
         } catch(const Botan::Lookup_Error&) {
            return true;
         }
      }

   private:
      [[nodiscard]] static std::pair<std::unique_ptr<Botan::BlockCipher>,
                                     std::unique_ptr<Botan::MessageAuthenticationCode>>
      get_cipher_and_mac(const VarMap& vars) {
         return {
            Botan::BlockCipher::create_or_throw(vars.get_req_str("BlockCipher")),
            Botan::MessageAuthenticationCode::create_or_throw(vars.get_req_str("MAC")),
         };
      }

      template <typename T>
         requires(std::same_as<T, Botan::TLS::TLS_CBC_HMAC_AEAD_Encryption> ||
                  std::same_as<T, Botan::TLS::TLS_CBC_HMAC_AEAD_Decryption>)
      static void run_kat(Test::Result& result, const VarMap& vars) {
         constexpr bool encrypt = std::same_as<T, Botan::TLS::TLS_CBC_HMAC_AEAD_Encryption>;
         constexpr auto direction = [] {
            if constexpr(encrypt) {
               return "encryption";
            } else {
               return "decryption";
            }
         }();

         const auto keylen_cipher = vars.get_req_sz("KeylenCipher");
         const auto keylen_mac = vars.get_req_sz("KeylenMAC");
         const auto encrypt_then_mac = vars.get_req_bool("EncryptThenMAC");
         const auto protocol = [&] {
            const auto p = vars.get_req_str("Protocol");
            if(p == "TLS") {
               return Botan::TLS::Version_Code::TLS_V12;
            } else if(p == "DTLS") {
               return Botan::TLS::Version_Code::DTLS_V12;
            } else {
               throw Test_Error("unexpected protocol version");
            }
         }();

         const auto key = vars.get_req_bin("Key");
         const auto ad = vars.get_req_bin("AssociatedData");
         const auto nonce = vars.get_req_bin("Nonce");
         const auto pt = vars.get_req_bin("Plaintext");
         const auto ct = vars.get_req_bin("Ciphertext");

         auto [cipher, mac] = get_cipher_and_mac(vars);

         auto tls_cbc = T(std::move(cipher), std::move(mac), keylen_cipher, keylen_mac, protocol, encrypt_then_mac);

         tls_cbc.set_key(key);
         tls_cbc.set_associated_data(ad);

         std::vector<uint8_t> in(pt.begin(), pt.end());
         std::vector<uint8_t> out(ct.begin(), ct.end());

         if constexpr(!encrypt) {
            std::swap(in, out);
         }

         result.test_is_true("requires the entire message", tls_cbc.requires_entire_message());
         result.test_sz_gte("output_length is an upper bound", tls_cbc.output_length(in.size()), out.size());

         // Test 1: process the entire message at once
         std::vector<uint8_t> inout = in;
         tls_cbc.start(nonce);
         tls_cbc.finish(inout);  // in-place processing ('in' should now contain 'out')
         result.test_bin_eq(std::string("expected output of ") + direction, inout, out);

         // Test 2: process the message in chunks
         auto in_span = std::span{in};
         tls_cbc.start(nonce);
         constexpr size_t chunk_size = 7;
         while(in_span.size() >= chunk_size && in_span.size() > tls_cbc.minimum_final_size() + chunk_size) {
            tls_cbc.process(in_span.first(chunk_size));
            in_span = in_span.subspan(chunk_size);
         }

         std::vector<uint8_t> chunked_out(in_span.begin(), in_span.end());
         tls_cbc.finish(chunked_out);
         result.test_bin_eq(std::string("expected output with chunking of ") + direction, chunked_out, out);
      }
};

BOTAN_REGISTER_TEST("tls", "tls_cbc", TLS_CBC_Tests);
BOTAN_REGISTER_TEST("tls", "tls_cbc_kat", TLS_CBC_KAT_Tests);

   #endif

   #if defined(BOTAN_HAS_TLS_NULL)

class TLS_Null_Tests final : public Text_Based_Test {
   public:
      TLS_Null_Tests() : Text_Based_Test("tls_null.vec", "Hash,Key,AssociatedData,Message,Fragment") {}

      void encryption_test(Test::Result& result,
                           const std::string& hash,
                           const std::vector<uint8_t>& key,
                           const std::vector<uint8_t>& associated_data,
                           const std::vector<uint8_t>& message,
                           const std::vector<uint8_t>& expected_tls_fragment) {
         auto mac = Botan::MessageAuthenticationCode::create_or_throw(Botan::fmt("HMAC({})", hash));

         const auto mac_output_length = mac->output_length();
         Botan::TLS::TLS_NULL_HMAC_AEAD_Encryption tls_null_encrypt(std::move(mac), mac_output_length);

         tls_null_encrypt.set_key(key);
         tls_null_encrypt.set_associated_data(associated_data);
         tls_null_encrypt.start();

         Botan::secure_vector<uint8_t> buffer(message.begin(), message.end());
         tls_null_encrypt.finish(buffer);

         result.test_bin_eq("Encrypted TLS fragment matches expectation", buffer, expected_tls_fragment);
      }

      void decryption_test(Test::Result& result,
                           const std::string& hash,
                           const std::vector<uint8_t>& key,
                           const std::vector<uint8_t>& associated_data,
                           const std::vector<uint8_t>& expected_message,
                           const std::vector<uint8_t>& tls_fragment,
                           const std::string& header) {
         auto mac = Botan::MessageAuthenticationCode::create_or_throw(Botan::fmt("HMAC({})", hash));

         const auto mac_output_length = mac->output_length();
         Botan::TLS::TLS_NULL_HMAC_AEAD_Decryption tls_null_decrypt(std::move(mac), mac_output_length);

         tls_null_decrypt.set_key(key);
         tls_null_decrypt.set_associated_data(associated_data);
         tls_null_decrypt.start();

         Botan::secure_vector<uint8_t> buffer(tls_fragment.begin(), tls_fragment.end());

         if(header == "InvalidMAC") {
            result.test_throws("TLS_NULL_HMAC_AEAD_Decryption::finish()", "Message authentication failure", [&]() {
               tls_null_decrypt.finish(buffer, 0);
            });
         } else {
            tls_null_decrypt.finish(buffer, 0);
            result.test_bin_eq("Decrypted TLS fragment matches expectation", buffer, expected_message);
         }
      }

      void chunked_test(Test::Result& result,
                        const std::string& hash,
                        const std::vector<uint8_t>& key,
                        const std::vector<uint8_t>& associated_data,
                        const std::vector<uint8_t>& message,
                        const std::vector<uint8_t>& tls_fragment) {
         auto mac = Botan::MessageAuthenticationCode::create_or_throw(Botan::fmt("HMAC({})", hash));
         const auto mac_output_length = mac->output_length();
         Botan::TLS::TLS_NULL_HMAC_AEAD_Encryption tls_null_encrypt(std::move(mac), mac_output_length);

         tls_null_encrypt.set_key(key);
         tls_null_encrypt.set_associated_data(associated_data);

         for(size_t split : {size_t(0), message.size() / 2, message.size()}) {
            Botan::secure_vector<uint8_t> first(message.begin(), message.begin() + split);
            Botan::secure_vector<uint8_t> rest(message.begin() + split, message.end());
            tls_null_encrypt.start();
            tls_null_encrypt.update(first);
            tls_null_encrypt.finish(rest);
            first.insert(first.end(), rest.begin(), rest.end());
            result.test_bin_eq("Chunked encryption matches expectation", first, tls_fragment);
         }
      }

      void misuse_test(Test::Result& result,
                       const std::string& hash,
                       const std::vector<uint8_t>& key,
                       const std::vector<uint8_t>& associated_data) {
         const auto make_mac = [&] {
            return Botan::MessageAuthenticationCode::create_or_throw(Botan::fmt("HMAC({})", hash));
         };
         const size_t mac_len = make_mac()->output_length();

         result.test_throws<Botan::Invalid_Argument>("zero MAC key length",
                                                     [&] { Botan::TLS::TLS_NULL_HMAC_AEAD_Encryption(make_mac(), 0); });

         Botan::TLS::TLS_NULL_HMAC_AEAD_Encryption enc(make_mac(), mac_len);
         enc.set_key(key);
         result.test_throws<Botan::Invalid_State>("start without associated data", [&] { enc.start(); });

         enc.set_associated_data(associated_data);
         enc.set_key(key);
         result.test_throws<Botan::Invalid_State>("associated data cleared by set_key", [&] { enc.start(); });

         enc.set_associated_data(associated_data);
         enc.start();
         Botan::secure_vector<uint8_t> buf(4);
         result.test_throws<Botan::Invalid_Argument>("encryption offset past the end", [&] { enc.finish(buf, 5); });

         Botan::TLS::TLS_NULL_HMAC_AEAD_Decryption dec(make_mac(), mac_len);
         dec.set_key(key);
         dec.set_associated_data(associated_data);
         dec.start();
         Botan::secure_vector<uint8_t> dbuf(mac_len + 4);
         result.test_throws<Botan::Invalid_Argument>("decryption offset past the end",
                                                     [&] { dec.finish(dbuf, dbuf.size() + 1); });
         result.test_throws<Botan::Invalid_Argument>("decryption offset wrapping the tag length",
                                                     [&] { dec.finish(dbuf, SIZE_MAX - mac_len + 1); });
      }

      void invalid_ad_length_test(Test::Result& result,
                                  const std::string& hash,
                                  const std::vector<uint8_t>& associated_data) {
         auto mac = Botan::MessageAuthenticationCode::create_or_throw(Botan::fmt("HMAC({})", hash));

         const auto mac_output_length = mac->output_length();
         Botan::TLS::TLS_NULL_HMAC_AEAD_Decryption tls_null_decrypt(std::move(mac), mac_output_length);

         result.test_throws<Botan::Invalid_Argument>("TLS_NULL_HMAC_AEAD_Decryption::set_associated_data()",
                                                     [&]() { tls_null_decrypt.set_associated_data(associated_data); });
      }

      Test::Result run_one_test(const std::string& header, const VarMap& vars) override {
         Test::Result result("TLS Null Cipher");

         const std::string hash = vars.get_req_str("Hash");
         const std::vector<uint8_t> key = vars.get_req_bin("Key");
         const std::vector<uint8_t> associated_data = vars.get_req_bin("AssociatedData");
         const std::vector<uint8_t> expected_message = vars.get_req_bin("Message");
         const std::vector<uint8_t> tls_fragment = vars.get_req_bin("Fragment");

         if(header.empty()) {
            encryption_test(result, hash, key, associated_data, expected_message, tls_fragment);
            decryption_test(result, hash, key, associated_data, expected_message, tls_fragment, header);
            chunked_test(result, hash, key, associated_data, expected_message, tls_fragment);
            misuse_test(result, hash, key, associated_data);
         }

         if(header == "InvalidMAC") {
            decryption_test(result, hash, key, associated_data, expected_message, tls_fragment, header);
         }

         if(header == "InvalidAssociatedDataLength") {
            invalid_ad_length_test(result, hash, associated_data);
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("tls", "tls_null", TLS_Null_Tests);

   #endif

class Test_TLS_Alert_Strings : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("TLS::Alert::type_string");

         const std::vector<Botan::TLS::Alert::Type> alert_types = {
            Botan::TLS::Alert::CloseNotify,
            Botan::TLS::Alert::UnexpectedMessage,
            Botan::TLS::Alert::BadRecordMac,
            Botan::TLS::Alert::DecryptionFailed,
            Botan::TLS::Alert::RecordOverflow,
            Botan::TLS::Alert::DecompressionFailure,
            Botan::TLS::Alert::HandshakeFailure,
            Botan::TLS::Alert::NoCertificate,
            Botan::TLS::Alert::BadCertificate,
            Botan::TLS::Alert::UnsupportedCertificate,
            Botan::TLS::Alert::CertificateRevoked,
            Botan::TLS::Alert::CertificateExpired,
            Botan::TLS::Alert::CertificateUnknown,
            Botan::TLS::Alert::IllegalParameter,
            Botan::TLS::Alert::UnknownCA,
            Botan::TLS::Alert::AccessDenied,
            Botan::TLS::Alert::DecodeError,
            Botan::TLS::Alert::DecryptError,
            Botan::TLS::Alert::ExportRestriction,
            Botan::TLS::Alert::ProtocolVersion,
            Botan::TLS::Alert::InsufficientSecurity,
            Botan::TLS::Alert::InternalError,
            Botan::TLS::Alert::InappropriateFallback,
            Botan::TLS::Alert::UserCanceled,
            Botan::TLS::Alert::NoRenegotiation,
            Botan::TLS::Alert::MissingExtension,
            Botan::TLS::Alert::UnsupportedExtension,
            Botan::TLS::Alert::CertificateUnobtainable,
            Botan::TLS::Alert::UnrecognizedName,
            Botan::TLS::Alert::BadCertificateStatusResponse,
            Botan::TLS::Alert::BadCertificateHashValue,
            Botan::TLS::Alert::UnknownPSKIdentity,
            Botan::TLS::Alert::CertificateRequired,
            Botan::TLS::Alert::GeneralError,
            Botan::TLS::Alert::NoApplicationProtocol,
         };

         std::set<std::string> seen;

         for(const auto alert : alert_types) {
            const std::string str = Botan::TLS::Alert(alert).type_string();
            result.test_sz_eq("No duplicate strings", seen.count(str), 0);
            seen.insert(str);
         }

         const Botan::TLS::Alert unknown_alert = Botan::TLS::Alert(std::array<uint8_t, 2>{01, 66});

         result.test_str_eq("Unknown alert str", unknown_alert.type_string(), "unrecognized_alert_66");

         const Botan::TLS::Alert general_error = Botan::TLS::Alert(std::array<uint8_t, 2>{02, 117});
         result.test_str_eq("general_error str", general_error.type_string(), "general_error");

         result.test_is_true("Alert with type 255 is valid",
                             // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
                             Botan::TLS::Alert(static_cast<Botan::TLS::Alert::Type>(255)).is_valid());
         result.test_is_false("Empty alert is not valid", Botan::TLS::Alert().is_valid());
         result.test_is_false("Alert with type 512 is not valid",
                              // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
                              Botan::TLS::Alert(static_cast<Botan::TLS::Alert::Type>(512), true).is_valid());

         return {result};
      }
};

BOTAN_REGISTER_TEST("tls", "tls_alert_strings", Test_TLS_Alert_Strings);

   #if defined(BOTAN_HAS_TLS_12)

// Test that NoRenegotiation warning only tears down a pending state if
// there is already an active state
class Test_TLS12_NoRenegotiation_During_Initial_Handshake : public Test {
   private:
      class Capture_Callbacks final : public Botan::TLS::Callbacks {
         public:
            void tls_emit_data(std::span<const uint8_t> bits) override {
               m_emitted.insert(m_emitted.end(), bits.begin(), bits.end());
            }

            void tls_record_received(uint64_t /*seq*/, std::span<const uint8_t> /*data*/) override {}

            void tls_alert(Botan::TLS::Alert alert) override { m_alerts.push_back(alert); }

            std::span<const Botan::TLS::Alert> alerts() const { return m_alerts; }

            std::span<const uint8_t> emitted() const { return m_emitted; }

         private:
            std::vector<uint8_t> m_emitted;
            std::vector<Botan::TLS::Alert> m_alerts;
      };

   public:
      std::vector<Test::Result> run() override {
         Test::Result result("TLS 1.2 NoRenegotiation alert during initial handshake");

         const auto rng = Test::new_shared_rng(this->test_name());
         const auto callbacks = std::make_shared<Capture_Callbacks>();
         const auto sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);
         const auto creds = std::make_shared<Botan::Credentials_Manager>();
         const auto policy = std::make_shared<Botan::TLS::Policy>();

         Botan::TLS::Client client(callbacks,
                                   sessions,
                                   creds,
                                   policy,
                                   rng,
                                   Botan::TLS::Server_Information("server.example.com"),
                                   Botan::TLS::Protocol_Version::TLS_V12);

         result.test_is_true("client emitted ClientHello", !callbacks->emitted().empty());
         result.test_is_true("client not active yet", !client.is_active());

         // RFC 5246: record header type=21 (alert) version=0x0303, length=2, followed by
         // alert level=1 (warning), description=100 (no_renegotiation)
         const std::vector<uint8_t> no_renegotiation_alert = {21, 0x03, 0x03, 0x00, 0x02, 1, 100};
         result.test_no_throw("alert record accepted", [&]() { (void)client.received_data(no_renegotiation_alert); });

         const auto alerts = callbacks->alerts();
         result.test_sz_eq("alert was delivered to application", alerts.size(), 1);
         if(!alerts.empty()) {
            result.test_is_true("alert was no_renegotiation", alerts[0].type() == Botan::TLS::Alert::NoRenegotiation);
         }
         result.test_is_true("client still not active", !client.is_active());
         result.test_is_true("client not closed", !client.is_closed());

         /*
         Here we use renegotiate as a probe as to the internal state.

         If there is already a pending state, renegotiate silently returns. But if
         the state is torn down then renegotiate will throw because there is neither
         an active or pending state.
         */
         result.test_no_throw("pending handshake state survived", [&]() { client.renegotiate(); });

         return {result};
      }
};

BOTAN_REGISTER_TEST("tls",
                    "tls12_no_renegotiation_during_initial_handshake",
                    Test_TLS12_NoRenegotiation_During_Initial_Handshake);

// A TLS server must not negotiate DTLS on a stream transport
class Test_TLS12_Server_Rejects_DTLS_ClientHello final : public Test {
   private:
      class Capture_Callbacks final : public Botan::TLS::Callbacks {
         public:
            void tls_emit_data(std::span<const uint8_t> bits) override {
               m_emitted.insert(m_emitted.end(), bits.begin(), bits.end());
            }

            void tls_record_received(uint64_t /*seq*/, std::span<const uint8_t> /*data*/) override {}

            void tls_alert(Botan::TLS::Alert /*alert*/) override {}

            std::span<const uint8_t> emitted() const { return m_emitted; }

         private:
            std::vector<uint8_t> m_emitted;
      };

   public:
      std::vector<Test::Result> run() override {
         Test::Result result("TLS 1.2 server rejects a DTLS ClientHello");

         const auto rng = Test::new_shared_rng(this->test_name());
         const auto callbacks = std::make_shared<Capture_Callbacks>();
         const auto sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);
         const auto creds = std::make_shared<Botan::Credentials_Manager>();
         const auto policy = std::make_shared<Botan::TLS::Text_Policy>("allow_tls13 = false");

         Botan::TLS::Server server(callbacks, sessions, creds, policy, rng);

         // A DTLS 1.2 ClientHello (including the empty cookie) in a TLS record
         const auto client_hello = Botan::hex_decode(
            "160303002E"
            "0100002A"
            "FEFD"
            "0000000000000000000000000000000000000000000000000000000000000000"
            "00"
            "00"
            "0002C02B"
            "0100");

         result.test_throws<Botan::Decoding_Error>("ClientHello is rejected",
                                                   [&] { server.received_data(client_hello); });

         // A decode_error alert framed as a TLS record
         result.test_bin_eq("alert", callbacks->emitted(), "15030300020232");
         return {result};
      }
};

BOTAN_REGISTER_TEST("tls", "tls12_server_rejects_dtls_client_hello", Test_TLS12_Server_Rejects_DTLS_ClientHello);

// A DTLS server must neither negotiate stream TLS nor skip the cookie exchange
class Test_DTLS12_Server_Rejects_TLS_ClientHello final : public Test {
   private:
      class Capture_Callbacks final : public Botan::TLS::Callbacks {
         public:
            void tls_emit_data(std::span<const uint8_t> bits) override {
               m_emitted.insert(m_emitted.end(), bits.begin(), bits.end());
            }

            void tls_record_received(uint64_t /*seq*/, std::span<const uint8_t> /*data*/) override {}

            void tls_alert(Botan::TLS::Alert /*alert*/) override {}

            std::string tls_peer_network_identity() override { return "test-peer"; }

            std::span<const uint8_t> emitted() const { return m_emitted; }

         private:
            std::vector<uint8_t> m_emitted;
      };

      class Cookie_Credentials final : public Botan::Credentials_Manager {
         public:
            Botan::secure_vector<uint8_t> dtls_cookie_secret() override {
               return Botan::secure_vector<uint8_t>(32, 0x42);
            }
      };

   public:
      std::vector<Test::Result> run() override {
         Test::Result result("DTLS 1.2 server rejects a TLS ClientHello");

         const auto rng = Test::new_shared_rng(this->test_name());
         const auto callbacks = std::make_shared<Capture_Callbacks>();
         const auto sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);
         const auto creds = std::make_shared<Cookie_Credentials>();
         // A suite that needs no certificate, and the TLS 1.2 a default policy allows
         auto policy = std::make_shared<Botan::TLS::Text_Policy>("");
         policy->set("allow_tls13", "false");
         policy->set("key_exchange_methods", "PSK");
         policy->set("ciphers", "AES-128/GCM");

         Botan::TLS::Server server(callbacks, sessions, creds, policy, rng, true);

         // A TLS 1.2 ClientHello (without a cookie field) in a DTLS record
         const auto client_hello = Botan::hex_decode(
            "16FEFD00000000000000000040"
            "010000340000000000000034"
            "0303"
            "0000000000000000000000000000000000000000000000000000000000000000"
            "00"
            "000200A8"
            "0100"
            "0009"
            "00170000"
            "FF01000100");

         try {
            server.received_data(client_hello);
            result.test_failure("ClientHello was accepted");
         } catch(const Botan::Decoding_Error& e) {
            // The flavor mismatch is rejected while deserializing the Client
            // Hello and surfaces as a decode_error alert (see below).
            result.test_str_contains("rejection reason", e.what(), "unexpected protocol flavor");
         }

         // Neither a HelloVerifyRequest nor a ServerHello, just the alert
         const auto emitted = callbacks->emitted();
         result.test_is_true("an alert record was sent", !emitted.empty() && emitted[0] == 0x15);
         result.test_is_true("alert is fatal/decode_error",
                             emitted.size() >= 2 && emitted[emitted.size() - 2] == 0x02 && emitted.back() == 0x32);
         return {result};
      }
};

BOTAN_REGISTER_TEST("tls", "dtls12_server_rejects_tls_client_hello", Test_DTLS12_Server_Rejects_TLS_ClientHello);

// Invalid arguments and configurations are rejected with an exception
class Test_TLS_API_Argument_Validation final : public Test {
   private:
      class Null_Callbacks final : public Botan::TLS::Callbacks {
         public:
            void tls_emit_data(std::span<const uint8_t> /*data*/) override {}

            void tls_record_received(uint64_t /*seq*/, std::span<const uint8_t> /*data*/) override {}

            void tls_alert(Botan::TLS::Alert /*alert*/) override {}
      };

      class Permissive_Policy final : public Botan::TLS::Policy {
         public:
            bool acceptable_protocol_version(Botan::TLS::Protocol_Version /*version*/) const override { return true; }
      };

      class DTLS_Policy final : public Botan::TLS::Policy {
         public:
            DTLS_Policy(size_t mtu, size_t initial_timeout, size_t maximum_timeout) :
                  m_mtu(mtu), m_initial_timeout(initial_timeout), m_maximum_timeout(maximum_timeout) {}

            size_t dtls_default_mtu() const override { return m_mtu; }

            size_t dtls_initial_timeout() const override { return m_initial_timeout; }

            size_t dtls_maximum_timeout() const override { return m_maximum_timeout; }

         private:
            size_t m_mtu;
            size_t m_initial_timeout;
            size_t m_maximum_timeout;
      };

      class Overwriting_Policy final : public Botan::TLS::Text_Policy {
         public:
            explicit Overwriting_Policy(std::string_view text) : Text_Policy(text) {}

            bool overwrite(const std::string& key, std::string_view value) { return set_value(key, value, true); }
      };

   public:
      std::vector<Test::Result> run() override {
         Test::Result result("TLS API argument validation");

         const auto rng = Test::new_shared_rng(this->test_name());
         const auto callbacks = std::make_shared<Null_Callbacks>();
         const auto sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);
         const auto creds = std::make_shared<Botan::Credentials_Manager>();
         const std::shared_ptr<const Botan::TLS::Policy> null_policy;

         result.test_throws<Botan::Invalid_Argument>(
            "server with null policy", [&] { Botan::TLS::Server(callbacks, sessions, creds, null_policy, rng); });
         result.test_throws<Botan::Invalid_Argument>(
            "client with null policy", [&] { Botan::TLS::Client(callbacks, sessions, creds, null_policy, rng); });

         result.test_throws("client offering TLS 1.1", [&] {
            Botan::TLS::Client(callbacks,
                               sessions,
                               creds,
                               std::make_shared<Permissive_Policy>(),
                               rng,
                               Botan::TLS::Server_Information(),
                               Botan::TLS::Protocol_Version::TLS_V11);
         });

         const auto dtls_client = [&](size_t mtu, size_t initial_timeout, size_t maximum_timeout) {
            Botan::TLS::Client(callbacks,
                               sessions,
                               creds,
                               std::make_shared<DTLS_Policy>(mtu, initial_timeout, maximum_timeout),
                               rng,
                               Botan::TLS::Server_Information(),
                               Botan::TLS::Protocol_Version::DTLS_V12);
         };
         result.test_no_throw("DTLS client with valid policy", [&] { dtls_client(1232, 1000, 60000); });
         result.test_throws<Botan::Invalid_Argument>("DTLS MTU above 65535", [&] { dtls_client(65536, 1000, 60000); });
         result.test_throws<Botan::Invalid_Argument>("DTLS initial timeout of zero",
                                                     [&] { dtls_client(1232, 0, 60000); });
         result.test_throws<Botan::Invalid_Argument>("DTLS maximum timeout of zero",
                                                     [&] { dtls_client(1232, 1000, 0); });

         result.test_is_true("DTLS 1.3 is a valid version",
                             Botan::TLS::Protocol_Version(Botan::TLS::Protocol_Version::DTLS_V13).valid());

         Overwriting_Policy policy("allow_tls12 = true");
         result.test_is_true("overwrite reports success", policy.overwrite("allow_tls12", "false"));
         result.test_is_false("overwrite replaced the value", policy.allow_tls12());

         // Indented lines and CRLF line endings
         const Botan::TLS::Text_Policy indented("  ciphers = AES-256/GCM AES-128/GCM \r\n\tallow_tls12 = false\r\n");
         result.test_sz_eq("indented list setting", indented.allowed_ciphers().size(), 2);
         result.test_is_false("CRLF boolean setting", indented.allow_tls12());

      #if defined(BOTAN_HAS_TLS_13)
         const std::vector<uint8_t> psk_key(32, 0x42);
         const std::vector<uint8_t> identity = {'i', 'd'};
         result.test_throws<Botan::Invalid_Argument>("PSK importer with an empty key",
                                                     [&] { Botan::TLS::PSKImporter({}, identity, {}, "SHA-256"); });

         const std::vector<uint8_t> long_identity(65500, 'x');
         const Botan::TLS::PSKImporter importer(psk_key, long_identity, {}, "SHA-256");
         result.test_throws<Botan::Invalid_Argument>("PSK importer identity too long for the extension", [&] {
            importer.derive_imported_psk(Botan::TLS::Protocol_Version::TLS_V13, "SHA-256");
         });
      #endif

         return {result};
      }
};

BOTAN_REGISTER_TEST("tls", "tls_api_argument_validation", Test_TLS_API_Argument_Validation);

// A cached session whose ticket cannot fit into a ClientHello must not prevent
// the client from connecting
class Test_TLS12_Oversized_Session_Ticket final : public Test {
   private:
      class Emit_Callbacks final : public Botan::TLS::Callbacks {
         public:
            void tls_emit_data(std::span<const uint8_t> bits) override {
               m_emitted.insert(m_emitted.end(), bits.begin(), bits.end());
            }

            void tls_record_received(uint64_t /*seq*/, std::span<const uint8_t> /*data*/) override {}

            void tls_alert(Botan::TLS::Alert /*alert*/) override {}

            std::span<const uint8_t> emitted() const { return m_emitted; }

         private:
            std::vector<uint8_t> m_emitted;
      };

   public:
      std::vector<Test::Result> run() override {
         Test::Result result("TLS 1.2 client with an oversized cached session ticket");

         const auto rng = Test::new_shared_rng(this->test_name());
         const auto callbacks = std::make_shared<Emit_Callbacks>();
         const auto sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);
         const auto creds = std::make_shared<Botan::Credentials_Manager>();
         const auto policy = std::make_shared<Botan::TLS::Policy>();
         const Botan::TLS::Server_Information server_info("server.example.com");

         const Botan::TLS::Session session(Botan::secure_vector<uint8_t>(48, 0x42),
                                           Botan::TLS::Protocol_Version::TLS_V12,
                                           0xC02F,
                                           Botan::TLS::Connection_Side::Client,
                                           true,
                                           false,
                                           {},
                                           server_info,
                                           0,
                                           std::chrono::system_clock::now());
         sessions->store(session, Botan::TLS::Session_Ticket(std::vector<uint8_t>(65535, 0xAB)));

         result.test_no_throw("client sends a ClientHello", [&] {
            const Botan::TLS::Client client(
               callbacks, sessions, creds, policy, rng, server_info, Botan::TLS::Protocol_Version::TLS_V12);
         });

         result.test_is_true("ClientHello was emitted", !callbacks->emitted().empty());
         result.test_sz_lt("ClientHello does not contain the ticket", callbacks->emitted().size(), 65535);

         return {result};
      }
};

BOTAN_REGISTER_TEST("tls", "tls12_oversized_session_ticket", Test_TLS12_Oversized_Session_Ticket);

   #endif

   #if defined(BOTAN_HAS_TLS_12) && defined(BOTAN_HAS_TLS_13) && defined(BOTAN_HAS_TLS_13_PQC) && \
      defined(BOTAN_HAS_X25519) && defined(BOTAN_HAS_X448)

class Test_TLS_Policy_Text : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("TLS Policy");

         const std::vector<std::string> policies = {"default", "suiteb_128", "suiteb_192", "strict", "datagram", "bsi"};

         for(const std::string& policy : policies) {
            const std::string from_policy_obj = tls_policy_string(policy);

            const std::string policy_file = policy + (policy == "default" || policy == "strict" ? "_tls13" : "");

            const std::string from_file = read_tls_policy(policy_file);

            if(from_policy_obj != from_file) {
               const std::string d = diff(from_policy_obj, from_file);
               result.test_failure(Botan::fmt("Values for TLS policy from {} don't match (diff {})", policy_file, d));
            } else {
               result.test_success("Values from TLS policy from " + policy_file + " match");
            }
         }

         return {result};
      }

   private:
      static std::string diff(const std::string& a_str, const std::string& b_str) {
         std::istringstream a_ss(a_str);
         std::istringstream b_ss(b_str);

         std::ostringstream diff;

         for(;;) {
            if(!a_ss && !b_ss) {
               break;  // done
            }

            std::string a_line;
            std::getline(a_ss, a_line, '\n');

            std::string b_line;
            std::getline(b_ss, b_line, '\n');

            if(a_line != b_line) {
               diff << "- " << a_line << "\n"
                    << "+ " << b_line << "\n";
            }
         }

         return diff.str();
      }

      static std::string read_tls_policy(const std::string& policy_str) {
         const std::string fspath = Test::data_file("tls-policy/" + policy_str + ".txt");

         std::ifstream is(fspath.c_str());
         if(!is.good()) {
            throw Test_Error("Missing policy file " + fspath);
         }

         const Botan::TLS::Text_Policy policy(is);
         return policy.to_string();
      }

      static std::string tls_policy_string(const std::string& policy_str) {
         std::unique_ptr<Botan::TLS::Policy> policy;
         if(policy_str == "default") {
            policy = std::make_unique<Botan::TLS::Policy>();
         } else if(policy_str == "suiteb_128") {
            policy = std::make_unique<Botan::TLS::NSA_Suite_B_128>();
         } else if(policy_str == "suiteb_192") {
            policy = std::make_unique<Botan::TLS::NSA_Suite_B_192>();
         } else if(policy_str == "bsi") {
            policy = std::make_unique<Botan::TLS::BSI_TR_02102_2>();
         } else if(policy_str == "strict") {
            policy = std::make_unique<Botan::TLS::Strict_Policy>();
         } else if(policy_str == "datagram") {
            policy = std::make_unique<Botan::TLS::Datagram_Policy>();
         } else {
            throw Test_Error("Unknown TLS policy type '" + policy_str + "'");
         }

         return policy->to_string();
      }
};

BOTAN_REGISTER_TEST("tls", "tls_policy_text", Test_TLS_Policy_Text);
   #endif

class Test_TLS_Ciphersuites : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("TLS::Ciphersuite");

         for(size_t csuite_id = 0; csuite_id <= 0xFFFF; ++csuite_id) {
            const uint16_t csuite_id16 = static_cast<uint16_t>(csuite_id);
            auto ciphersuite = Botan::TLS::Ciphersuite::by_id(csuite_id16);

            if(ciphersuite && ciphersuite->valid()) {
               result.test_is_false("Valid Ciphersuite is not SCSV", Botan::TLS::Ciphersuite::is_scsv(csuite_id16));

               if(ciphersuite->cbc_ciphersuite() == false && ciphersuite->null_ciphersuite() == false) {
                  result.test_is_true("Expected AEAD ciphersuite", ciphersuite->aead_ciphersuite());
                  result.test_str_eq("Expected MAC name for AEAD ciphersuites", ciphersuite->mac_algo(), "AEAD");
               } else {
                  result.test_is_false("Did not expect AEAD ciphersuite", ciphersuite->aead_ciphersuite());
                  result.test_str_eq("MAC algo and PRF algo same for CBC and NULL suites",
                                     ciphersuite->prf_algo(),
                                     ciphersuite->mac_algo());
               }

               if(ciphersuite->null_ciphersuite()) {
                  result.test_str_eq("Expected NULL ciphersuite", ciphersuite->cipher_algo(), "NULL");
               };

               // TODO more tests here
            }
         }

         return {result};
      }
};

BOTAN_REGISTER_TEST("tls", "tls_ciphersuites", Test_TLS_Ciphersuites);

class Test_TLS_Algo_Strings : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

         results.push_back(test_auth_method_strings());
         results.push_back(test_kex_algo_strings());
         results.push_back(test_tls_sig_method_strings());

         return results;
      }

   private:
      static Test::Result test_tls_sig_method_strings() {
         Test::Result result("TLS::Signature_Scheme");

         std::set<std::string> scheme_strs;
         for(const auto scheme : Botan::TLS::Signature_Scheme::all_available_schemes()) {
            const std::string scheme_str = scheme.to_string();

            result.test_sz_eq("Scheme strings unique", scheme_strs.count(scheme_str), 0);

            scheme_strs.insert(scheme_str);
         }

         return result;
      }

      static Test::Result test_auth_method_strings() {
         Test::Result result("TLS::Auth_Method");

         const std::vector<Botan::TLS::Auth_Method> auth_methods({
            Botan::TLS::Auth_Method::RSA,
            Botan::TLS::Auth_Method::ECDSA,
            Botan::TLS::Auth_Method::IMPLICIT,
         });

         for(const Botan::TLS::Auth_Method meth : auth_methods) {
            const std::string meth_str = Botan::TLS::auth_method_to_string(meth);
            result.test_str_not_empty("Method string is not empty", meth_str);
            const Botan::TLS::Auth_Method meth2 = Botan::TLS::auth_method_from_string(meth_str);
            result.test_is_true("Decoded method matches", meth == meth2);
         }

         return result;
      }

      static Test::Result test_kex_algo_strings() {
         Test::Result result("TLS::Kex_Algo");

         const std::vector<Botan::TLS::Kex_Algo> kex_algos({Botan::TLS::Kex_Algo::STATIC_RSA,
                                                            Botan::TLS::Kex_Algo::DH,
                                                            Botan::TLS::Kex_Algo::ECDH,
                                                            Botan::TLS::Kex_Algo::PSK,
                                                            Botan::TLS::Kex_Algo::ECDHE_PSK});

         for(const Botan::TLS::Kex_Algo meth : kex_algos) {
            const std::string meth_str = Botan::TLS::kex_method_to_string(meth);
            result.test_str_not_empty("Method string is not empty", meth_str);
            const Botan::TLS::Kex_Algo meth2 = Botan::TLS::kex_method_from_string(meth_str);
            result.test_is_true("Decoded method matches", meth == meth2);
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("tls", "tls_algo_strings", Test_TLS_Algo_Strings);

   #if defined(BOTAN_HAS_TLS_13)

class TLS13_PSK_Import_Tests final : public Text_Based_Test {
   public:
      TLS13_PSK_Import_Tests() :
            Text_Based_Test("tls_13_psk_import.vec", "Key,Identity,TargetHash,Output", "Context") {}

      Test::Result run_one_test(const std::string& hash_name, const VarMap& vars) override {
         Test::Result result("PSK Import " + hash_name);

         const auto key = vars.get_req_bin("Key");
         const auto identity = vars.get_req_bin("Identity");
         const auto context = vars.get_opt_bin("Context");
         const auto target_hash = vars.get_req_str("TargetHash");
         const auto expected = vars.get_req_bin("Output");

         const Botan::TLS::PSKImporter importer(key, identity, context, hash_name);
         auto psk = importer.derive_imported_psk(Botan::TLS::Protocol_Version::TLS_V13, target_hash);

         result.test_is_true("PSK is marked as imported", psk.is_imported());
         result.test_str_eq("PRF algo matches target hash", psk.prf_algo(), target_hash);
         result.test_bin_eq("Derived PSK", psk.extract_master_secret(), expected);

         return result;
      }
};

BOTAN_REGISTER_TEST("tls", "tls13_psk_import", TLS13_PSK_Import_Tests);

   #endif

#endif

}  // namespace

}  // namespace Botan_Tests
