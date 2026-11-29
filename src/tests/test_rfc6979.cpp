/*
* (C) 2014,2015 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_RFC6979_GENERATOR) && defined(BOTAN_HAS_DL_GROUP)
   #include <botan/bigint.h>
   #include <botan/dl_group.h>
   #include <botan/hash.h>
   #include <botan/internal/dl_scalar.h>
   #include <botan/internal/rfc6979.h>
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_RFC6979_GENERATOR) && defined(BOTAN_HAS_DL_GROUP)

class RFC6979_KAT_Tests final : public Text_Based_Test {
   public:
      RFC6979_KAT_Tests() : Text_Based_Test("rfc6979.vec", "Q,X,H,K") {}

      Test::Result run_one_test(const std::string& hash, const VarMap& vars) override {
         const BigInt Q = vars.get_req_bn("Q");
         const BigInt X = vars.get_req_bn("X");
         const BigInt H = vars.get_req_bn("H");
         const BigInt K = vars.get_req_bn("K");

         Test::Result result("RFC 6979 nonce generation");

         const auto hash_func = Botan::HashFunction::create(hash);

         if(!hash_func) {
            result.test_note("Skipping due to missing hash", hash);
            return result;
         }

         // Nonce generation only depends on q, so any p larger than q will do
         const Botan::DL_Group group(2 * Q + 1, Q, BigInt::from_word(2));

         const auto x = Botan::DL_Scalar::from_bigint(group, X);
         const auto h = Botan::DL_Scalar::from_bigint(group, H);
         const auto h1 = Botan::DL_Scalar::from_bigint(group, H + 1);

         Botan::RFC6979_Nonce_Generator gen(hash, Q.bits(), x);

         result.test_bn_eq("vector matches", gen.nonce_for(group, h).to_bigint(), K);
         result.test_bn_ne("different output for H+1", gen.nonce_for(group, h1).to_bigint(), K);
         result.test_bn_eq("vector matches when run again", gen.nonce_for(group, h).to_bigint(), K);

         return result;
      }
};

BOTAN_REGISTER_TEST("pubkey", "rfc6979", RFC6979_KAT_Tests);

#endif

}  // namespace

}  // namespace Botan_Tests
