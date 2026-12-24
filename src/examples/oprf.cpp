#include <botan/auto_rng.h>
#include <botan/oprf.h>
#include <iostream>

int main() {
   const auto as_span = [](std::string_view s) -> std::span<const uint8_t> {
      return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
   };

   Botan::AutoSeeded_RNG rng;

   // A verifiable OPRF: the client checks the server's proof under its public key
   const auto suite = Botan::OPRF::Ciphersuite::rfc9497_p256_sha256();
   const auto mode = Botan::OPRF::Mode::VOPRF;

   const auto key = Botan::OPRF::PrivateKey::generate(suite, mode, rng);
   const auto server_public_key = key.public_key(rng);

   const Botan::OPRF::Server server(key);
   const Botan::OPRF::Client client(suite, mode, server_public_key);

   // The client blinds two inputs and sends the blinded elements
   const std::vector<std::vector<uint8_t>> inputs = {
      std::vector<uint8_t>(as_span("first input").begin(), as_span("first input").end()),
      std::vector<uint8_t>(as_span("second input").begin(), as_span("second input").end()),
   };
   std::vector<Botan::OPRF::Blinded> blinded;
   std::vector<std::vector<uint8_t>> blinded_elements;
   for(const auto& input : inputs) {
      blinded.push_back(client.blind(input, rng));
      blinded_elements.push_back(blinded.back().blinded_element);
   }

   // The server evaluates them under its key and proves it did so
   const auto evaluation = server.blind_evaluate(blinded_elements, rng);

   // The client verifies the proof (an exception is thrown if it is invalid) and unblinds
   const auto outputs = client.finalize_batch(inputs, blinded, evaluation.evaluated_elements, evaluation.proof, rng);

   // The outputs equal what the server computes directly, but the server never saw the inputs
   if(outputs[0] == server.evaluate(inputs[0], rng) && outputs[1] == server.evaluate(inputs[1], rng)) {
      std::cout << "OPRF worked\n";
      return 0;
   } else {
      std::cout << "Something went wrong\n";
      return 1;
   }
}
