/*
* (C) 2016 René Korthaus, Sirrix AG
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#include "test_rng.h"

#if defined(BOTAN_HAS_ECKCDSA)
   #include "test_pubkey.h"
   #include <botan/ec_group.h>
   #include <botan/eckcdsa.h>
   #include <botan/hash.h>
   #include <botan/pubkey.h>
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_ECKCDSA)

class ECKCDSA_Signature_KAT_Tests final : public PK_Signature_Generation_Test {
   public:
      ECKCDSA_Signature_KAT_Tests() :
            PK_Signature_Generation_Test("ECKCDSA", "pubkey/eckcdsa.vec", "Group,X,Hash,Msg,Nonce,Signature") {}

      bool skip_this_test(const std::string& /*header*/, const VarMap& vars) override {
         return !Botan::EC_Group::supports_named_group(vars.get_req_str("Group"));
      }

      std::unique_ptr<Botan::Private_Key> load_private_key(const VarMap& vars) override {
         const std::string group_id = vars.get_req_str("Group");
         const BigInt x = vars.get_req_bn("X");
         const auto group = Botan::EC_Group::from_name(group_id);

         return std::make_unique<Botan::ECKCDSA_PrivateKey>(this->rng(), group, x);
      }

      std::string default_padding(const VarMap& vars) const override { return vars.get_req_str("Hash"); }

      std::unique_ptr<Botan::RandomNumberGenerator> test_rng(const std::vector<uint8_t>& nonce) const override {
         // eckcdsa signature generation extracts more random than just the nonce,
         // but the nonce is extracted first
         return std::make_unique<Fixed_Output_Position_RNG>(nonce, 1, this->rng());
      }
};

class ECKCDSA_Keygen_Tests final : public PK_Key_Generation_Test {
   public:
      std::vector<std::string> keygen_params() const override { return {"secp256r1", "secp384r1", "secp521r1"}; }

      std::string algo_name() const override { return "ECKCDSA"; }

      std::unique_ptr<Botan::Public_Key> public_key_from_raw(std::string_view keygen_params,
                                                             std::string_view /* provider */,
                                                             std::span<const uint8_t> raw_pk) const override {
         const auto group = Botan::EC_Group(keygen_params);
         const auto public_key = Botan::EC_AffinePoint(group, raw_pk);
         return std::make_unique<Botan::ECKCDSA_PublicKey>(group, public_key);
      }
};

/*
* The public key prefix is sized by the hash block size, so a hash which does
* not define one must be rejected
*/
class ECKCDSA_Hash_Block_Size_Test final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("ECKCDSA requires a hash with a block size");

         if(!Botan::EC_Group::supports_named_group("secp256r1")) {
            result.test_note("Skipping - secp256r1 not available");
            return {result};
         }

         const Botan::ECKCDSA_PrivateKey key(this->rng(), Botan::EC_Group::from_name("secp256r1"));

         for(const std::string hash : {"Ascon-Hash256", "Parallel(SHA-256,SHA-512)", "Truncated(SHA-512,256)"}) {
            const auto fn = Botan::HashFunction::create(hash);
            if(fn == nullptr) {
               continue;
            }

            result.test_sz_eq(hash + " has no block size", fn->hash_block_size(), 0);

            const std::string expected = "ECKCDSA cannot be used with " + hash + " as it has no defined block size";

            result.test_throws<Botan::Invalid_Argument>(
               hash + " rejected by signer", expected, [&] { const Botan::PK_Signer signer(key, this->rng(), hash); });
            result.test_throws<Botan::Invalid_Argument>(
               hash + " rejected by verifier", expected, [&] { const Botan::PK_Verifier verifier(key, hash); });
         }

         return {result};
      }
};

/*
* The public key prefix must be hashed even if update is never called
*/
class ECKCDSA_Empty_Message_Test final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("ECKCDSA empty message without update");

         if(!Botan::EC_Group::supports_named_group("secp256r1")) {
            result.test_note("Skipping - secp256r1 not available");
            return {result};
         }

         const Botan::ECKCDSA_PrivateKey key(this->rng(), Botan::EC_Group::from_name("secp256r1"));
         const std::vector<uint8_t> empty;

         Botan::PK_Signer signer(key, this->rng(), "SHA-256");
         Botan::PK_Verifier verifier(key, "SHA-256");

         const auto sig = signer.signature(this->rng());
         result.test_is_true("signature without update is valid", verifier.verify_message(empty, sig));

         const auto sig2 = signer.sign_message(empty, this->rng());
         result.test_is_true("verification without update", verifier.check_signature(sig2));

         return {result};
      }
};

BOTAN_REGISTER_TEST("pubkey", "eckcdsa_empty_message", ECKCDSA_Empty_Message_Test);
BOTAN_REGISTER_TEST("pubkey", "eckcdsa_hash_block_size", ECKCDSA_Hash_Block_Size_Test);
BOTAN_REGISTER_TEST("pubkey", "eckcdsa_sign", ECKCDSA_Signature_KAT_Tests);
BOTAN_REGISTER_TEST("pubkey", "eckcdsa_keygen", ECKCDSA_Keygen_Tests);

#endif

}  // namespace

}  // namespace Botan_Tests
