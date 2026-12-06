/*
* (C) 2023 Jack Lloyd
*     2023 Fabian Albert, René Meusel - Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_SLH_DSA)

   #include <botan/assert.h>
   #include <botan/hash.h>
   #include <botan/slh_dsa.h>
   #include <botan/internal/loadstor.h>
   #include <botan/internal/slh_dsa_address.h>
   #include <botan/internal/slh_dsa_fors.h>
   #include <botan/internal/slh_dsa_hash.h>

namespace Botan_Tests {

namespace {

class SLH_DSA_FORS_Test_Base : public Text_Based_Test {
   private:
      static Botan::SLH_DSA_Address read_address(std::span<const uint8_t> address_buffer) {
         BOTAN_ASSERT_NOMSG(address_buffer.size() == 32);

         std::array<uint32_t, 8> adrs{};
         for(size_t i = 0; i < 8; ++i) {
            adrs[i] = Botan::load_be<uint32_t>(address_buffer.data(), i);
         }

         return Botan::SLH_DSA_Address(adrs);
      }

   public:
      explicit SLH_DSA_FORS_Test_Base(const std::string& data_file) :
            Text_Based_Test(data_file, "SphincsParameterSet,Address,SecretSeed,PublicSeed,PublicKey,Msg,HashSig") {}

      bool skip_this_test(const std::string& /*header*/, const VarMap& vars) override {
         const auto params = Botan::SLH_DSA_Parameters::create(vars.get_req_str("SphincsParameterSet"));
         return !params.is_available();
      }

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) final {
         Test::Result result("SLH-DSA's FORS");

         auto params = Botan::SLH_DSA_Parameters::create(vars.get_req_str("SphincsParameterSet"));

         const auto secret_seed = Botan::SlhDsaSecretSeed(vars.get_req_bin("SecretSeed"));
         const auto public_seed = Botan::SlhDsaPublicSeed(vars.get_req_bin("PublicSeed"));

         const auto hashed_message = Botan::SlhDsaHashedMessage(vars.get_req_bin("Msg"));

         // Depending on the SLH-DSA's configuration the resulting signature is
         // hashed either with SHA-3 or SHA-256 to reduce the inner dependencies
         // on other hash function modules.
         const auto hash_algo_spec = [&]() -> std::string {
            if(params.hash_type() == Botan::SLH_DSA_Hash_Type::Shake256) {
               return "SHA-3(256)";
            } else {
               return "SHA-256";
            }
         }();
         auto hash = Botan::HashFunction::create(hash_algo_spec);

         if(!hash) {
            result.test_note("Skipping due to missing hash function");
            return result;
         }

         auto hashes = Botan::SLH_DSA_Hash_Functions::create(params, public_seed);
         const Botan::SLH_DSA_Address address = read_address(vars.get_req_bin("Address"));

         Botan::ForsSignature sig(params.fors_signature_bytes());

         auto pk = Botan::fors_sign_and_pkgen(sig, hashed_message, secret_seed, address, params, *hashes);

         const auto pk_ref = Botan::SlhDsaTreeNode(vars.get_req_bin("PublicKey"));
         result.test_bin_eq("Derived public key", pk, pk_ref);

         const auto hashed_sig_ref = Botan::ForsSignature(vars.get_req_bin("HashSig"));
         result.test_bin_eq("Signature result", hash->process(sig), hashed_sig_ref.get());

         auto pk_from_sig = Botan::fors_public_key_from_signature(hashed_message, sig, address, params, *hashes);
         result.test_bin_eq("Public key from signature", pk_from_sig, pk);

         return result;
      }
};

class SLH_DSA_FORS_Test final : public SLH_DSA_FORS_Test_Base {
   public:
      SLH_DSA_FORS_Test() : SLH_DSA_FORS_Test_Base("pubkey/slh_dsa_fors.vec") {}
};

BOTAN_REGISTER_TEST("pubkey", "slh_dsa_fors", SLH_DSA_FORS_Test);

   // TODO(Botan4) remove this when SPHINCS+ is dropped
   #if defined(BOTAN_HAS_SPHINCS_PLUS)
class SPHINCS_Plus_FORS_Test final : public SLH_DSA_FORS_Test_Base {
   public:
      SPHINCS_Plus_FORS_Test() : SLH_DSA_FORS_Test_Base("pubkey/sphincsplus_fors.vec") {}
};

BOTAN_REGISTER_TEST("pubkey", "sphincsplus_fors", SPHINCS_Plus_FORS_Test);
   #endif

}  // namespace

}  // namespace Botan_Tests

#endif  // BOTAN_HAS_SLH_DSA
