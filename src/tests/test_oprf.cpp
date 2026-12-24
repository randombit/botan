/*
* Tests for the OPRF, VOPRF and POPRF protocols of RFC 9497
* (C) 2026 CB Farrell
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_PAKE_OPRF)
   #include "test_rng.h"
   #include <botan/ec_group.h>
   #include <botan/oprf.h>
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_PAKE_OPRF)

std::optional<Botan::OPRF::Ciphersuite> oprf_suite(const std::string& name) {
   using Botan::OPRF::Ciphersuite;

   if(name == "P256-SHA256") {
      return Ciphersuite::rfc9497_p256_sha256();
   } else if(name == "P384-SHA384") {
      if(!Botan::EC_Group::supports_named_group("secp384r1")) {
         return std::nullopt;
      }
      return Ciphersuite::rfc9497_p384_sha384();
   } else if(name == "P521-SHA512") {
      if(!Botan::EC_Group::supports_named_group("secp521r1")) {
         return std::nullopt;
      }
      return Ciphersuite::rfc9497_p521_sha512();
   } else {
      throw Test_Error("Unknown OPRF ciphersuite in test data: " + name);
   }
}

Botan::OPRF::Mode oprf_mode(const std::string& name) {
   if(name == "OPRF") {
      return Botan::OPRF::Mode::OPRF;
   } else if(name == "VOPRF") {
      return Botan::OPRF::Mode::VOPRF;
   } else if(name == "POPRF") {
      return Botan::OPRF::Mode::POPRF;
   } else {
      throw Test_Error("Unknown OPRF mode in test data: " + name);
   }
}

std::string mode_name(Botan::OPRF::Mode mode) {
   switch(mode) {
      case Botan::OPRF::Mode::OPRF:
         return "OPRF";
      case Botan::OPRF::Mode::VOPRF:
         return "VOPRF";
      case Botan::OPRF::Mode::POPRF:
         return "POPRF";
   }
   return "?";
}

class OPRF_KAT_Tests final : public Text_Based_Test {
   public:
      OPRF_KAT_Tests() :
            Text_Based_Test("pake/oprf.vec",
                            "Suite,Mode,Seed,KeyInfo,skSm,Input,Blind,BlindedElement,EvaluationElement,Output",
                            "pkSm,Info,Proof,ProofRandomScalar") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("OPRF KAT");

         const auto suite = oprf_suite(vars.get_req_str("Suite"));
         if(!suite) {
            result.test_note("Skipping test vector; group not supported in this build");
            return result;
         }
         const auto mode = oprf_mode(vars.get_req_str("Mode"));
         result.test_note(vars.get_req_str("Suite") + " " + mode_name(mode));

         const auto sk = Botan::OPRF::PrivateKey::derive(*suite, mode, vars.get_req_bin("Seed"), vars.get_req_bin("KeyInfo"));
         result.test_bin_eq("DeriveKeyPair private key", sk.serialize(), vars.get_req_bin("skSm"));
         if(vars.has_key("pkSm")) {
            result.test_bin_eq("DeriveKeyPair public key", sk.public_key(this->rng()).serialize(), vars.get_req_bin("pkSm"));
         }

         const auto inputs = vars.get_req_bin_list("Input");
         const auto blinds = vars.get_req_bin_list("Blind");
         const auto exp_blinded = vars.get_req_bin_list("BlindedElement");
         const auto exp_evaluated = vars.get_req_bin_list("EvaluationElement");
         const auto exp_outputs = vars.get_req_bin_list("Output");
         const auto info = vars.get_opt_bin("Info");

         if(inputs.size() != blinds.size() || inputs.size() != exp_blinded.size() || inputs.size() != exp_evaluated.size() ||
            inputs.size() != exp_outputs.size()) {
            throw Test_Error("Inconsistent list lengths in OPRF test data");
         }

         const Botan::OPRF::Server server(sk);
         const Botan::OPRF::Client client =
            (mode == Botan::OPRF::Mode::OPRF) ? Botan::OPRF::Client(*suite, mode) : Botan::OPRF::Client(*suite, mode, sk.public_key(this->rng()));

         std::vector<Botan::OPRF::Blinded> blinded;
         std::vector<std::vector<uint8_t>> blinded_elements;
         for(size_t i = 0; i != inputs.size(); ++i) {
            // The blind is the first value drawn; the blinding of the multiplications falls through to the test RNG
            Fixed_Output_RNG blind_rng(this->rng());
            blind_rng.add_entropy(blinds[i]);
            const auto b = (mode == Botan::OPRF::Mode::POPRF) ? client.blind(inputs[i], info, blind_rng) : client.blind(inputs[i], blind_rng);
            result.test_bin_eq("BlindedElement", b.blinded_element, exp_blinded[i]);
            blinded_elements.push_back(b.blinded_element);
            blinded.push_back(b);
         }

         if(mode == Botan::OPRF::Mode::OPRF) {
            for(size_t i = 0; i != inputs.size(); ++i) {
               const auto evaluated = server.blind_evaluate(blinded_elements[i], this->rng());
               result.test_bin_eq("EvaluationElement", evaluated, exp_evaluated[i]);
               result.test_bin_eq("Output", client.finalize(inputs[i], blinded[i], evaluated, this->rng()), exp_outputs[i]);
               result.test_bin_eq("Evaluate", server.evaluate(inputs[i], this->rng()), exp_outputs[i]);
            }
         } else {
            // The proof scalar is the first value drawn; the rest falls through to the test RNG
            Fixed_Output_RNG proof_rng(this->rng());
            proof_rng.add_entropy(vars.get_req_bin("ProofRandomScalar"));
            const auto evaluation = (mode == Botan::OPRF::Mode::VOPRF) ? server.blind_evaluate(blinded_elements, proof_rng)
                                                                        : server.blind_evaluate(blinded_elements, info, proof_rng);
            result.test_sz_eq("Evaluation count", evaluation.evaluated_elements.size(), inputs.size());
            for(size_t i = 0; i != inputs.size(); ++i) {
               result.test_bin_eq("EvaluationElement", evaluation.evaluated_elements[i], exp_evaluated[i]);
            }
            result.test_bin_eq("Proof", evaluation.proof, vars.get_req_bin("Proof"));

            const auto outputs = (mode == Botan::OPRF::Mode::VOPRF)
                                    ? client.finalize_batch(inputs, blinded, evaluation.evaluated_elements, evaluation.proof, this->rng())
                                    : client.finalize_batch(inputs, info, blinded, evaluation.evaluated_elements, evaluation.proof, this->rng());
            result.test_sz_eq("Output count", outputs.size(), inputs.size());
            for(size_t i = 0; i != outputs.size(); ++i) {
               result.test_bin_eq("Output", outputs[i], exp_outputs[i]);
               const auto direct = (mode == Botan::OPRF::Mode::POPRF) ? server.evaluate(inputs[i], info, this->rng()) : server.evaluate(inputs[i], this->rng());
               result.test_bin_eq("Evaluate", direct, exp_outputs[i]);
            }

            auto bad_proof = evaluation.proof;
            bad_proof.back() ^= 0x01;
            result.test_throws("A corrupted proof is rejected", [&]() {
               if(mode == Botan::OPRF::Mode::VOPRF) {
                  client.finalize_batch(inputs, blinded, evaluation.evaluated_elements, bad_proof, this->rng());
               } else {
                  client.finalize_batch(inputs, info, blinded, evaluation.evaluated_elements, bad_proof, this->rng());
               }
            });
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("pake", "oprf_kat", OPRF_KAT_Tests);

class OPRF_RT_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

         for(const auto& [name, suite] : suites()) {
            for(const auto mode : {Botan::OPRF::Mode::OPRF, Botan::OPRF::Mode::VOPRF, Botan::OPRF::Mode::POPRF}) {
               results.push_back(test_round_trip(name, suite, mode));
            }
         }

         return results;
      }

   private:
      std::vector<std::pair<std::string, Botan::OPRF::Ciphersuite>> suites() {
         std::vector<std::pair<std::string, Botan::OPRF::Ciphersuite>> out;
         out.emplace_back("P256-SHA256", Botan::OPRF::Ciphersuite::rfc9497_p256_sha256());
         if(Botan::EC_Group::supports_named_group("secp384r1")) {
            out.emplace_back("P384-SHA384", Botan::OPRF::Ciphersuite::rfc9497_p384_sha384());
         }
         if(Botan::EC_Group::supports_named_group("secp521r1")) {
            out.emplace_back("P521-SHA512", Botan::OPRF::Ciphersuite::rfc9497_p521_sha512());
         }
         return out;
      }

      Test::Result test_round_trip(const std::string& name, const Botan::OPRF::Ciphersuite& suite, Botan::OPRF::Mode mode) {
         Test::Result result("OPRF round trip " + name + " " + mode_name(mode));
         result.start_timer();

         const auto sk = Botan::OPRF::PrivateKey::generate(suite, mode, this->rng());
         result.test_sz_eq("Private key size", sk.serialize().size(), suite.scalar_size());
         result.test_sz_eq("Public key size", sk.public_key(this->rng()).serialize().size(), suite.element_size());

         const auto sk2 = Botan::OPRF::PrivateKey::deserialize(suite, mode, sk.serialize());
         result.test_bin_eq("Private key round trips", sk2.serialize(), sk.serialize());
         const auto pk2 = Botan::OPRF::PublicKey::deserialize(suite, sk.public_key(this->rng()).serialize());
         result.test_bin_eq("Public key round trips", pk2.serialize(), sk.public_key(this->rng()).serialize());

         const Botan::OPRF::Server server(sk);
         const Botan::OPRF::Client client =
            (mode == Botan::OPRF::Mode::OPRF) ? Botan::OPRF::Client(suite, mode) : Botan::OPRF::Client(suite, mode, sk.public_key(this->rng()));

         const std::vector<std::vector<uint8_t>> inputs = {
            this->rng().random_vec<std::vector<uint8_t>>(8), this->rng().random_vec<std::vector<uint8_t>>(33), {}};
         const auto info = this->rng().random_vec<std::vector<uint8_t>>(12);

         std::vector<Botan::OPRF::Blinded> blinded;
         std::vector<std::vector<uint8_t>> blinded_elements;
         for(const auto& input : inputs) {
            const auto b = (mode == Botan::OPRF::Mode::POPRF) ? client.blind(input, info, this->rng()) : client.blind(input, this->rng());
            result.test_sz_eq("Blinded element size", b.blinded_element.size(), suite.element_size());
            blinded_elements.push_back(b.blinded_element);
            blinded.push_back(b);
         }

         if(mode == Botan::OPRF::Mode::OPRF) {
            for(size_t i = 0; i != inputs.size(); ++i) {
               const auto evaluated = server.blind_evaluate(blinded_elements[i], this->rng());
               const auto output = client.finalize(inputs[i], blinded[i], evaluated, this->rng());
               result.test_sz_eq("Output size", output.size(), suite.hash_size());
               result.test_bin_eq("Client output equals the server's Evaluate", output, server.evaluate(inputs[i], this->rng()));
            }
         } else {
            const auto evaluation = (mode == Botan::OPRF::Mode::VOPRF) ? server.blind_evaluate(blinded_elements, this->rng())
                                                                        : server.blind_evaluate(blinded_elements, info, this->rng());
            result.test_sz_eq("Proof size", evaluation.proof.size(), 2 * suite.scalar_size());
            const auto outputs = (mode == Botan::OPRF::Mode::VOPRF)
                                    ? client.finalize_batch(inputs, blinded, evaluation.evaluated_elements, evaluation.proof, this->rng())
                                    : client.finalize_batch(inputs, info, blinded, evaluation.evaluated_elements, evaluation.proof, this->rng());
            for(size_t i = 0; i != inputs.size(); ++i) {
               const auto direct = (mode == Botan::OPRF::Mode::POPRF) ? server.evaluate(inputs[i], info, this->rng()) : server.evaluate(inputs[i], this->rng());
               result.test_bin_eq("Client output equals the server's Evaluate", outputs[i], direct);
            }

            // A proof from a different key is rejected
            const auto other = Botan::OPRF::PrivateKey::generate(suite, mode, this->rng());
            const Botan::OPRF::Server other_server(other);
            const auto other_evaluation = (mode == Botan::OPRF::Mode::VOPRF)
                                             ? other_server.blind_evaluate(blinded_elements, this->rng())
                                             : other_server.blind_evaluate(blinded_elements, info, this->rng());
            result.test_throws("Proof under another key is rejected", [&]() {
               if(mode == Botan::OPRF::Mode::VOPRF) {
                  client.finalize_batch(inputs, blinded, other_evaluation.evaluated_elements, other_evaluation.proof, this->rng());
               } else {
                  client.finalize_batch(inputs, info, blinded, other_evaluation.evaluated_elements, other_evaluation.proof, this->rng());
               }
            });
         }

         // A different key gives a different output
         const auto other_key = Botan::OPRF::PrivateKey::generate(suite, mode, this->rng());
         const Botan::OPRF::Server other_server(other_key);
         const auto direct = (mode == Botan::OPRF::Mode::POPRF) ? server.evaluate(inputs[0], info, this->rng()) : server.evaluate(inputs[0], this->rng());
         const auto other_direct = (mode == Botan::OPRF::Mode::POPRF) ? other_server.evaluate(inputs[0], info, this->rng())
                                                                      : other_server.evaluate(inputs[0], this->rng());
         result.test_bin_ne("Different keys give different outputs", direct, other_direct);

         // Invalid encodings are refused (RFC 9497 section 2.1: DeserializeElement and DeserializeScalar MUST reject them)
         const std::vector<uint8_t> not_a_point(suite.element_size(), 0xFF);
         result.test_throws("An invalid element encoding is rejected", [&]() { server.blind_evaluate(not_a_point, this->rng()); });
         const std::vector<uint8_t> not_a_scalar(suite.scalar_size(), 0xFF);
         result.test_throws("An out of range scalar is rejected",
                            [&]() { Botan::OPRF::PrivateKey::deserialize(suite, mode, not_a_scalar); });

         result.end_timer();
         return result;
      }
};

BOTAN_REGISTER_TEST("pake", "oprf_rt", OPRF_RT_Tests);

#endif

}  // namespace

}  // namespace Botan_Tests
