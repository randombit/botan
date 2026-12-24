#include <botan/auto_rng.h>
#include <botan/opaque.h>
#include <iostream>

int main() {
   const auto as_span = [](std::string_view s) -> std::span<const uint8_t> {
      return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
   };

   // Both peers must agree on the configuration, the identities and the
   // context string. The key stretching parameters here are small so the
   // example runs quickly; see RFC 9807 section 7 for recommended ones.
   const auto config = Botan::OPAQUE::Configuration::rfc9807_p256_sha256().with_ksf(Botan::OPAQUE::KSF::argon2id(8192, 1, 1));
   const auto client_identity = as_span("alice@example.com");
   const auto server_identity = as_span("example.com");
   const auto context = as_span("botan opaque example");
   const auto password = as_span("correct horse battery staple");

   Botan::AutoSeeded_RNG rng;

   // The server's long term material, created once and stored
   const auto setup = Botan::OPAQUE::ServerSetup::generate(config, rng);

   // Registration, performed once. The server identifies the account by a
   // credential identifier, and never sees the password.
   const auto credential_identifier = as_span("account-1234");
   Botan::OPAQUE::RegistrationClient reg_client(config);
   const auto request = reg_client.create_request(password, rng);
   const Botan::OPAQUE::RegistrationServer reg_server(config, setup);
   const auto response = reg_server.create_response(request, credential_identifier, rng);
   const auto registration = reg_client.finalize(response, server_identity, client_identity, rng);

   // The server stores the record; the client may keep its export key
   const auto record = registration.record;

   // Login, performed for each session
   Botan::OPAQUE::ClientContext client(config, context);
   Botan::OPAQUE::ServerContext server(config, setup, context);

   const auto ke1 = client.generate_ke1(password, rng);
   const auto ke2 = server.generate_ke2(ke1, record, credential_identifier, client_identity, server_identity, rng);

   // The client checks the server's authentication (an exception is thrown
   // if the password is wrong or the server is not genuine) and answers
   const auto finished = client.generate_ke3(ke2, client_identity, server_identity, rng);

   // The server checks the client's authentication
   const auto server_session_key = server.server_finish(finished.ke3);

   if(finished.session_key == server_session_key && finished.export_key == registration.export_key) {
      std::cout << "Key exchange worked\n";
      return 0;
   } else {
      // This should never happen, as long as server_finish succeeded
      std::cout << "Something went wrong\n";
      return 1;
   }
}
