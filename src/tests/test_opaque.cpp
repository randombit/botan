/*
* Tests for the OPAQUE-3DH augmented PAKE of RFC 9807
* (C) 2026 CB Farrell
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_PAKE_OPAQUE)
   #include "test_rng.h"
   #include <botan/opaque.h>
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_PAKE_OPAQUE)

std::vector<uint8_t> cat_bin(std::vector<uint8_t> a, const std::vector<uint8_t>& b) {
   a.insert(a.end(), b.begin(), b.end());
   return a;
}

class OPAQUE_KAT_Tests final : public Text_Based_Test {
   public:
      OPAQUE_KAT_Tests() :
            Text_Based_Test("pake/opaque.vec",
                            "Context,OprfSeed,CredentialIdentifier,Password,EnvelopeNonce,MaskingNonce,ServerPrivateKey,"
                            "ServerPublicKey,ServerNonce,ClientNonce,ClientKeyshareSeed,ServerKeyshareSeed,BlindRegistration,"
                            "BlindLogin,ClientPublicKey,Envelope,RegistrationRequest,RegistrationResponse,RegistrationUpload,"
                            "KE1,KE2,KE3,ExportKey,SessionKey",
                            "ClientIdentity,ServerIdentity") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("OPAQUE KAT");

         const auto config = Botan::OPAQUE::Configuration::rfc9807_p256_sha256().with_ksf(Botan::OPAQUE::KSF::identity());
         const auto context = vars.get_req_bin("Context");
         const auto client_identity = vars.get_opt_bin("ClientIdentity");
         const auto server_identity = vars.get_opt_bin("ServerIdentity");
         const auto credential_identifier = vars.get_req_bin("CredentialIdentifier");
         const auto password = vars.get_req_bin("Password");

         const auto setup = Botan::OPAQUE::ServerSetup::from_parts(config, vars.get_req_bin("ServerPrivateKey"), vars.get_req_bin("OprfSeed"), this->rng());
         result.test_bin_eq("Server public key", setup.server_public_key(), vars.get_req_bin("ServerPublicKey"));

         // Registration. Each step draws all of its random values first, in the RFC's order; the blinding of the
         // scalar multiplications then falls through to the test RNG.
         Botan::OPAQUE::RegistrationClient reg_client(config);
         Fixed_Output_RNG blind_reg_rng(this->rng());
         blind_reg_rng.add_entropy(vars.get_req_bin("BlindRegistration"));
         const auto request = reg_client.create_request(password, blind_reg_rng);
         result.test_bin_eq("RegistrationRequest", request, vars.get_req_bin("RegistrationRequest"));

         const Botan::OPAQUE::RegistrationServer reg_server(config, setup);
         const auto response = reg_server.create_response(request, credential_identifier, this->rng());
         result.test_bin_eq("RegistrationResponse", response, vars.get_req_bin("RegistrationResponse"));

         Fixed_Output_RNG envelope_rng(this->rng());
         envelope_rng.add_entropy(vars.get_req_bin("EnvelopeNonce"));
         const auto registration = reg_client.finalize(response, server_identity, client_identity, envelope_rng);
         result.test_bin_eq("Client public key", registration.record.client_public_key(), vars.get_req_bin("ClientPublicKey"));
         result.test_bin_eq("Envelope", registration.record.envelope(), vars.get_req_bin("Envelope"));
         result.test_bin_eq("RegistrationUpload", registration.record.serialize(), vars.get_req_bin("RegistrationUpload"));
         result.test_bin_eq("Export key at registration", registration.export_key, vars.get_req_bin("ExportKey"));

         const auto record = Botan::OPAQUE::RegistrationRecord::deserialize(config, vars.get_req_bin("RegistrationUpload"));

         // Login: the randomness of each step in the order the RFC draws it
         Botan::OPAQUE::ClientContext client(config, context);
         Fixed_Output_RNG ke1_rng(this->rng());
         ke1_rng.add_entropy(cat_bin(cat_bin(vars.get_req_bin("BlindLogin"), vars.get_req_bin("ClientNonce")), vars.get_req_bin("ClientKeyshareSeed")));
         const auto ke1 = client.generate_ke1(password, ke1_rng);
         result.test_bin_eq("KE1", ke1, vars.get_req_bin("KE1"));

         Botan::OPAQUE::ServerContext server(config, setup, context);
         Fixed_Output_RNG ke2_rng(this->rng());
         ke2_rng.add_entropy(cat_bin(cat_bin(vars.get_req_bin("MaskingNonce"), vars.get_req_bin("ServerNonce")), vars.get_req_bin("ServerKeyshareSeed")));
         const auto ke2 = server.generate_ke2(ke1, record, credential_identifier, client_identity, server_identity, ke2_rng);
         result.test_bin_eq("KE2", ke2, vars.get_req_bin("KE2"));

         const auto finished = client.generate_ke3(ke2, client_identity, server_identity, this->rng());
         result.test_bin_eq("KE3", finished.ke3, vars.get_req_bin("KE3"));
         result.test_bin_eq("Client session key", finished.session_key, vars.get_req_bin("SessionKey"));
         result.test_bin_eq("Export key at login", finished.export_key, vars.get_req_bin("ExportKey"));

         const auto server_session_key = server.server_finish(finished.ke3);
         result.test_bin_eq("Server session key", server_session_key, vars.get_req_bin("SessionKey"));

         return result;
      }
};

BOTAN_REGISTER_TEST("pake", "opaque_kat", OPAQUE_KAT_Tests);

class OPAQUE_Fake_Tests final : public Text_Based_Test {
   public:
      OPAQUE_Fake_Tests() :
            Text_Based_Test("pake/opaque_fake.vec",
                            "Context,OprfSeed,CredentialIdentifier,MaskingNonce,ClientPublicKey,ServerPrivateKey,ServerPublicKey,"
                            "ServerNonce,ServerKeyshareSeed,MaskingKey,KE1,KE2",
                            "ClientIdentity,ServerIdentity") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("OPAQUE fake record");

         const auto config = Botan::OPAQUE::Configuration::rfc9807_p256_sha256().with_ksf(Botan::OPAQUE::KSF::identity());
         const auto setup = Botan::OPAQUE::ServerSetup::from_parts(config, vars.get_req_bin("ServerPrivateKey"), vars.get_req_bin("OprfSeed"), this->rng());
         result.test_bin_eq("Server public key", setup.server_public_key(), vars.get_req_bin("ServerPublicKey"));

         // The fake record: a public key, a masking key, and an envelope of zeros (RFC 9807 section 6.3.2.2)
         const std::vector<uint8_t> zero_envelope(config.envelope_size(), 0);
         const auto fake_record = Botan::OPAQUE::RegistrationRecord::deserialize(
            config, cat_bin(cat_bin(vars.get_req_bin("ClientPublicKey"), vars.get_req_bin("MaskingKey")), zero_envelope));

         Botan::OPAQUE::ServerContext server(config, setup, vars.get_req_bin("Context"));
         Fixed_Output_RNG ke2_rng(this->rng());
         ke2_rng.add_entropy(cat_bin(cat_bin(vars.get_req_bin("MaskingNonce"), vars.get_req_bin("ServerNonce")), vars.get_req_bin("ServerKeyshareSeed")));
         const auto ke2 = server.generate_ke2(vars.get_req_bin("KE1"), fake_record, vars.get_req_bin("CredentialIdentifier"),
                                              vars.get_opt_bin("ClientIdentity"), vars.get_opt_bin("ServerIdentity"), ke2_rng);
         result.test_bin_eq("KE2 for an unknown client", ke2, vars.get_req_bin("KE2"));

         return result;
      }
};

BOTAN_REGISTER_TEST("pake", "opaque_fake", OPAQUE_Fake_Tests);

class OPAQUE_RT_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

         const auto base = Botan::OPAQUE::Configuration::rfc9807_p256_sha256();
         results.push_back(test_round_trip("identity KSF", base.with_ksf(Botan::OPAQUE::KSF::identity())));
         results.push_back(test_round_trip("Argon2id", base.with_ksf(Botan::OPAQUE::KSF::argon2id(64, 1, 1))));
         results.push_back(test_round_trip("scrypt", base.with_ksf(Botan::OPAQUE::KSF::scrypt(1024, 8, 1))));
         results.push_back(test_fake_record(base.with_ksf(Botan::OPAQUE::KSF::identity())));

         return results;
      }

   private:
      Test::Result test_round_trip(const std::string& name, const Botan::OPAQUE::Configuration& config) {
         Test::Result result("OPAQUE round trip " + name);
         result.start_timer();

         const auto setup = Botan::OPAQUE::ServerSetup::generate(config, this->rng());
         const auto setup2 = Botan::OPAQUE::ServerSetup::deserialize(config, setup.serialize());
         result.test_bin_eq("Server setup round trips", setup2.serialize(), setup.serialize());

         const std::vector<uint8_t> password = {'c', 'o', 'r', 'r', 'e', 'c', 't', ' ', 'h', 'o', 'r', 's', 'e'};
         const std::vector<uint8_t> wrong_password = {'w', 'r', 'o', 'n', 'g', ' ', 'h', 'o', 'r', 's', 'e'};
         const std::vector<uint8_t> client_identity = {'a', 'l', 'i', 'c', 'e'};
         const std::vector<uint8_t> server_identity = {'b', 'o', 'b'};
         const auto credential_identifier = this->rng().random_vec<std::vector<uint8_t>>(16);
         const auto context = this->rng().random_vec<std::vector<uint8_t>>(10);

         // Registration
         Botan::OPAQUE::RegistrationClient reg_client(config);
         const auto request = reg_client.create_request(password, this->rng());
         result.test_sz_eq("Registration request size", request.size(), config.element_size());
         const Botan::OPAQUE::RegistrationServer reg_server(config, setup);
         const auto response = reg_server.create_response(request, credential_identifier, this->rng());
         result.test_sz_eq("Registration response size", response.size(), config.element_size() + config.public_key_size());
         const auto registration = reg_client.finalize(response, server_identity, client_identity, this->rng());
         result.test_sz_eq("Record size", registration.record.serialize().size(),
                           config.public_key_size() + config.hash_size() + config.envelope_size());
         const auto record = Botan::OPAQUE::RegistrationRecord::deserialize(config, registration.record.serialize());
         result.test_bin_eq("Record round trips", record.serialize(), registration.record.serialize());

         // A successful login
         {
            Botan::OPAQUE::ClientContext client(config, context);
            Botan::OPAQUE::ServerContext server(config, setup, context);
            const auto ke1 = client.generate_ke1(password, this->rng());
            result.test_sz_eq("KE1 size", ke1.size(), config.element_size() + config.nonce_size() + config.public_key_size());
            const auto ke2 = server.generate_ke2(ke1, record, credential_identifier, client_identity, server_identity, this->rng());
            result.test_sz_eq("KE2 size", ke2.size(),
                              config.element_size() + config.nonce_size() + config.public_key_size() + config.envelope_size() +
                                 config.nonce_size() + config.public_key_size() + config.mac_size());
            const auto finished = client.generate_ke3(ke2, client_identity, server_identity, this->rng());
            result.test_sz_eq("KE3 size", finished.ke3.size(), config.mac_size());
            const auto server_key = server.server_finish(finished.ke3);
            result.test_bin_eq("Session keys match", finished.session_key, server_key);
            result.test_bin_eq("Export key matches registration", finished.export_key, registration.export_key);
            result.test_throws("The server finishes only once", [&]() { server.server_finish(finished.ke3); });
         }

         // Identities left empty default to the public keys on both sides
         {
            Botan::OPAQUE::RegistrationClient reg_client2(config);
            const auto request2 = reg_client2.create_request(password, this->rng());
            const auto response2 = reg_server.create_response(request2, credential_identifier, this->rng());
            const auto registration2 = reg_client2.finalize(response2, {}, {}, this->rng());
            Botan::OPAQUE::ClientContext client(config, context);
            Botan::OPAQUE::ServerContext server(config, setup, context);
            const auto ke1 = client.generate_ke1(password, this->rng());
            const auto ke2 = server.generate_ke2(ke1, registration2.record, credential_identifier, {}, {}, this->rng());
            const auto finished = client.generate_ke3(ke2, {}, {}, this->rng());
            result.test_bin_eq("Session keys match with default identities", finished.session_key, server.server_finish(finished.ke3));
         }

         // The wrong password: the client cannot recover its envelope, and the server never finishes
         {
            Botan::OPAQUE::ClientContext client(config, context);
            Botan::OPAQUE::ServerContext server(config, setup, context);
            const auto ke1 = client.generate_ke1(wrong_password, this->rng());
            const auto ke2 = server.generate_ke2(ke1, record, credential_identifier, client_identity, server_identity, this->rng());
            result.test_throws("Wrong password is detected by the client", [&]() { client.generate_ke3(ke2, client_identity, server_identity, this->rng()); });
            const std::vector<uint8_t> forged_ke3(config.mac_size(), 0);
            result.test_throws("Server rejects a forged client MAC", [&]() { server.server_finish(forged_ke3); });
         }

         // A tampered KE2 is detected by the client
         {
            Botan::OPAQUE::ClientContext client(config, context);
            Botan::OPAQUE::ServerContext server(config, setup, context);
            const auto ke1 = client.generate_ke1(password, this->rng());
            auto ke2 = server.generate_ke2(ke1, record, credential_identifier, client_identity, server_identity, this->rng());
            ke2.back() ^= 0x01;
            result.test_throws("Tampered server MAC is detected", [&]() { client.generate_ke3(ke2, client_identity, server_identity, this->rng()); });
         }

         // Mismatched identities are detected
         {
            Botan::OPAQUE::ClientContext client(config, context);
            Botan::OPAQUE::ServerContext server(config, setup, context);
            const auto ke1 = client.generate_ke1(password, this->rng());
            const std::vector<uint8_t> other_identity = {'e', 'v', 'e'};
            const auto ke2 = server.generate_ke2(ke1, record, credential_identifier, other_identity, server_identity, this->rng());
            result.test_throws("A different client identity is detected", [&]() { client.generate_ke3(ke2, client_identity, server_identity, this->rng()); });
         }

         result.end_timer();
         return result;
      }

      Test::Result test_fake_record(const Botan::OPAQUE::Configuration& config) {
         Test::Result result("OPAQUE fake record path");

         const auto setup = Botan::OPAQUE::ServerSetup::generate(config, this->rng());
         const auto fake = Botan::OPAQUE::RegistrationRecord::fake(config, this->rng());
         result.test_sz_eq("Fake record size", fake.serialize().size(), config.public_key_size() + config.hash_size() + config.envelope_size());
         const std::vector<uint8_t> zero_envelope(config.envelope_size(), 0);
         result.test_bin_eq("Fake record carries a zero envelope", fake.envelope(), zero_envelope);

         const std::vector<uint8_t> password = {'p', 'w'};
         Botan::OPAQUE::ClientContext client(config);
         Botan::OPAQUE::ServerContext server(config, setup);
         const auto ke1 = client.generate_ke1(password, this->rng());
         const auto ke2 = server.generate_ke2(ke1, fake, this->rng().random_vec<std::vector<uint8_t>>(8), {}, {}, this->rng());
         result.test_sz_eq("Fake KE2 has the size of a real one", ke2.size(),
                           config.element_size() + config.nonce_size() + config.public_key_size() + config.envelope_size() +
                              config.nonce_size() + config.public_key_size() + config.mac_size());
         result.test_throws("The client cannot complete a login against a fake record", [&]() { client.generate_ke3(ke2, {}, {}, this->rng()); });

         return result;
      }
};

BOTAN_REGISTER_TEST("pake", "opaque_rt", OPAQUE_RT_Tests);

#endif

}  // namespace

}  // namespace Botan_Tests
