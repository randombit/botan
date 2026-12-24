/*
* Fuzzer for the OPAQUE-3DH and OPRF message and key parsers
* (C) 2026 CB Farrell
*
* Botan is released under the Simplified BSD License (see license.txt)
*/
#include "fuzzers.h"

#include <botan/opaque.h>
#include <botan/oprf.h>

namespace {

const Botan::OPAQUE::Configuration& config() {
   static const auto cfg = Botan::OPAQUE::Configuration::rfc9807_p256_sha256();
   return cfg;
}

const Botan::OPAQUE::ServerSetup& setup() {
   static const auto s = Botan::OPAQUE::ServerSetup::generate(config(), fuzzer_rng());
   return s;
}

const Botan::OPAQUE::RegistrationRecord& fake_record() {
   static const auto r = Botan::OPAQUE::RegistrationRecord::fake(config(), fuzzer_rng());
   return r;
}

template <typename F>
void expect_refusal_or_success(F&& f) {
   try {
      f();
   } catch(Botan::Exception&) {
      // A malformed input is refused with a Botan exception; anything else is a bug
   }
}

}  // namespace

void fuzz(std::span<const uint8_t> in) {
   if(in.size() > 1024) {
      return;
   }

   static const auto suite = Botan::OPRF::Ciphersuite::rfc9497_p256_sha256();
   static const std::vector<uint8_t> password = {'p', 'w'};
   static const std::vector<uint8_t> credential_identifier = {'i', 'd'};

   // Keys and records from hostile bytes
   expect_refusal_or_success([&]() { Botan::OPRF::PublicKey::deserialize(suite, in); });
   expect_refusal_or_success([&]() { Botan::OPRF::PrivateKey::deserialize(suite, Botan::OPRF::Mode::VOPRF, in); });
   expect_refusal_or_success([&]() { Botan::OPAQUE::RegistrationRecord::deserialize(config(), in); });
   expect_refusal_or_success([&]() { Botan::OPAQUE::ServerSetup::deserialize(config(), in); });

   // An OPRF server evaluating a hostile blinded element
   expect_refusal_or_success([&]() {
      static const Botan::OPRF::Server server(Botan::OPRF::PrivateKey::generate(suite, Botan::OPRF::Mode::OPRF, fuzzer_rng()));
      server.blind_evaluate(in, fuzzer_rng());
   });

   // A server answering a hostile KE1 for an unknown client
   expect_refusal_or_success([&]() {
      Botan::OPAQUE::ServerContext server(config(), setup());
      server.generate_ke2(in, fake_record(), credential_identifier, {}, {}, fuzzer_rng());
   });

   // A client processing a hostile KE2
   expect_refusal_or_success([&]() {
      Botan::OPAQUE::ClientContext client(config());
      client.generate_ke1(password, fuzzer_rng());
      client.generate_ke3(in, {}, {}, fuzzer_rng());
   });

   // A registration client processing a hostile response
   expect_refusal_or_success([&]() {
      Botan::OPAQUE::RegistrationClient client(config());
      client.create_request(password, fuzzer_rng());
      client.finalize(in, {}, {}, fuzzer_rng());
   });
}
