/*
* (C) 2023 Jack Lloyd
*     2023 Fabian Albert, René Meusel, Amos Treiber - Rohde & Schwarz Cybersecurity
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
   #include <botan/internal/slh_dsa_hash.h>
   #include <botan/internal/slh_dsa_wots.h>

namespace Botan_Tests {

namespace {

class SLH_DSA_WOTS_Test_Base : public Text_Based_Test {
   private:
      static std::pair<Botan::SLH_DSA_Address, Botan::TreeNodeIndex> read_address_and_leaf_idx(
         std::span<const uint8_t> address_buffer) {
         BOTAN_ASSERT_NOMSG(address_buffer.size() == 32);

         std::array<uint32_t, 8> adrs{};
         for(size_t i = 0; i < 8; ++i) {
            adrs[i] = Botan::load_be<uint32_t>(address_buffer.data(), i);
         }

         return std::make_pair(Botan::SLH_DSA_Address(adrs), Botan::TreeNodeIndex(adrs[5]));
      }

   public:
      explicit SLH_DSA_WOTS_Test_Base(const std::string& data_file) :
            Text_Based_Test(data_file,
                            "SphincsParameterSet,Address,SecretSeed,PublicSeed,HashedWotsPk,Msg,HashedWotsSig") {}

      bool skip_this_test(const std::string& /*header*/, const VarMap& vars) override {
         [[maybe_unused]] const auto params =
            Botan::SLH_DSA_Parameters::create(vars.get_req_str("SphincsParameterSet"));
         return !params.is_available();
      }

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) final {
         Test::Result result("SLH-DSA's WOTS+");

         auto params = Botan::SLH_DSA_Parameters::create(vars.get_req_str("SphincsParameterSet"));

         auto [address, leaf_idx] = read_address_and_leaf_idx(vars.get_req_bin("Address"));
         const auto secret_seed = Botan::SlhDsaSecretSeed(vars.get_req_bin("SecretSeed"));
         const auto public_seed = Botan::SlhDsaPublicSeed(vars.get_req_bin("PublicSeed"));
         auto hashed_pk_ref = Botan::SlhDsaTreeNode(vars.get_req_bin("HashedWotsPk"));
         const auto root_to_sign = Botan::SlhDsaTreeNode(vars.get_req_bin("Msg"));
         const auto hashed_wots_sig_ref = Botan::WotsSignature(vars.get_req_bin("HashedWotsSig"));

         auto hashes = Botan::SLH_DSA_Hash_Functions::create(params, public_seed);

         // Depending on the SLH-DSA's configuration the resulting WOTS+ signature is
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

         // Addresses used for signing
         auto leaf_addr = Botan::SLH_DSA_Address::as_subtree_from(address);
         auto pk_addr_sign_and_pkgen = Botan::SLH_DSA_Address::as_subtree_from(address).set_type(
            Botan::SLH_DSA_Address_Type::WotsPublicKeyCompression);

         // Address used for hashing the WOTS+ public key
         auto pk_addr_pk_from_sig = Botan::SLH_DSA_Address::as_subtree_from(address).set_type(
            Botan::SLH_DSA_Address_Type::WotsPublicKeyCompression);
         pk_addr_pk_from_sig.set_keypair_address(leaf_idx);

         // Prepare the message
         const auto wots_steps = Botan::chain_lengths(root_to_sign, params);

         // Test: WOTS+ Signature and Public Key Generation
         Botan::WotsSignature sig_out(params.n() * params.wots_len());
         Botan::SlhDsaTreeNode hashed_pk_out(params.n());
         wots_sign_and_pkgen(Botan::StrongSpan<Botan::WotsSignature>(sig_out),
                             std::span<uint8_t>(hashed_pk_out.get()),
                             secret_seed,
                             leaf_idx,
                             1 /* leaf_count */,
                             leaf_idx,
                             wots_steps,
                             leaf_addr,
                             pk_addr_sign_and_pkgen,
                             params,
                             *hashes);

         result.test_bin_eq("WOTS+ signature generation", hash->process(sig_out), hashed_wots_sig_ref.get());
         result.test_bin_eq("WOTS+ public key generation", hashed_pk_out, hashed_pk_ref);

         // Test: Create PK from signature (Verification)
         const Botan::WotsPublicKey wots_pk_from_sig =
            Botan::wots_public_key_from_signature(root_to_sign, sig_out, address, params, *hashes);

         // The WOTS+ PK is hashed like for creating a leaf.
         result.test_bin_eq("WOTS+ public key from signature",
                            hashes->T<Botan::SlhDsaTreeNode>(pk_addr_pk_from_sig, wots_pk_from_sig),
                            hashed_pk_ref);

         return result;
      }
};

class SLH_DSA_WOTS_Test final : public SLH_DSA_WOTS_Test_Base {
   public:
      SLH_DSA_WOTS_Test() : SLH_DSA_WOTS_Test_Base("pubkey/slh_dsa_wots.vec") {}
};

BOTAN_REGISTER_TEST("pubkey", "slh_dsa_wots", SLH_DSA_WOTS_Test);

   // TODO(Botan4) remove this when SPHINCS+ is dropped
   #if defined(BOTAN_HAS_SPHINCS_PLUS)
class SPHINCS_Plus_WOTS_Test final : public SLH_DSA_WOTS_Test_Base {
   public:
      SPHINCS_Plus_WOTS_Test() : SLH_DSA_WOTS_Test_Base("pubkey/sphincsplus_wots.vec") {}
};

BOTAN_REGISTER_TEST("pubkey", "sphincsplus_wots", SPHINCS_Plus_WOTS_Test);
   #endif

}  // namespace

}  // namespace Botan_Tests

#endif  // BOTAN_HAS_SLH_DSA
