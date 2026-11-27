/*
* Extended Hash-Based Signatures Tests
*
* (C) 2014,2015 Jack Lloyd
* (C) 2016,2018 Matthias Gierlings
*
* Botan is released under the Simplified BSD License (see license.txt)
**/

#include "tests.h"

#if defined(BOTAN_HAS_XMSS_RFC8391)
   #include "test_pubkey.h"
   #include "test_rng.h"
   #include <botan/asn1_obj.h>
   #include <botan/ber_dec.h>
   #include <botan/der_enc.h>
   #include <botan/hash.h>
   #include <botan/hex.h>
   #include <botan/pem.h>
   #include <botan/pk_keys.h>
   #include <botan/pk_options.h>
   #include <botan/pkcs8.h>
   #include <botan/pubkey.h>
   #include <botan/xmss.h>
   #include <botan/internal/buffer_slicer.h>
   #include <botan/internal/concat_util.h>
   #include <botan/internal/filesystem.h>
   #include <botan/internal/fmt.h>
   #include <botan/internal/loadstor.h>
   #include <botan/internal/merkle_tree.h>
   #include <botan/internal/target_info.h>
   #include <array>
   #include <set>

   #if defined(BOTAN_TARGET_OS_HAS_THREADS)
      #include <future>
   #endif

   #if defined(BOTAN_HAS_THREAD_UTILS)
      #include <botan/internal/thread_pool.h>
      #include <chrono>
      #include <thread>
   #endif

   #if defined(BOTAN_TARGET_OS_HAS_POSIX1)
      #include <sys/wait.h>
      #include <unistd.h>
   #endif
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_XMSS_RFC8391)

bool xmss_hash_available(const Botan::XMSS_Parameters& params) {
   return Botan::HashFunction::create(params.hash_function_name()) != nullptr;
}

class XMSS_Signature_Tests final : public Text_Based_Test {
   public:
      XMSS_Signature_Tests() : Text_Based_Test("pubkey/xmss_sig.vec", "Params,Msg,PrivateKey,HashSig") {}

      bool skip_this_test(const std::string& /*header*/, const VarMap& vars) override {
         const std::string param_str = vars.get_req_str("Params");
         const auto params = Botan::XMSS_Parameters::from_name("XMSS-" + param_str);
         const bool fast_params = param_str == "SHAKE_10_256" || param_str == "SHA2_10_192";
         return !(xmss_hash_available(params) && (fast_params || Test::run_long_tests()));
      }

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("XMSS/" + vars.get_req_str("Params") + " signature generation");

         auto sha256 = Botan::HashFunction::create("SHA-256");
         if(sha256 == nullptr) {
            result.note_missing("SHA-256");
            return result;
         }

         const auto msg = vars.get_req_bin("Msg");
         const Botan::XMSS_PrivateKey priv_key(vars.get_req_bin("PrivateKey"));

         Botan::PK_Signer signer(priv_key, this->rng(), Botan::PK_Signature_Options());
         const auto signature = signer.sign_message(msg, this->rng());

         result.test_sz_eq("signature has the announced length", signature.size(), signer.signature_length());
         result.test_bin_eq(
            "generated expected signature hash", sha256->process(signature), vars.get_req_bin("HashSig"));

         const auto pub_key = Botan::Public_Key::parse_der(priv_key.public_key()->subject_public_key());
         Botan::PK_Verifier verifier(*pub_key, Botan::PK_Signature_Options());
         check_verification(result, "signature verifies", verifier, msg, signature, true, this->rng());
         result.test_is_false("modified signature rejected",
                              verifier.verify_message(msg, Test::mutate_vec(signature, this->rng())));
         result.test_is_true("signature still verifies", verifier.verify_message(msg, signature));

         // Each signature uses the next leaf index, so only the first one matches the KAT
         for(const auto input : message_inputs(msg)) {
            const auto next_signature = sign_message(signer, input, msg, this->rng(), this->rng());
            result.test_is_true(Botan::fmt("next signature verifies (message {})", to_string(input)),
                                verifier.verify_message(msg, next_signature));
         }

         return result;
      }
};

class XMSS_Signature_Verify_Tests final : public PK_Signature_Verification_Test {
   public:
      XMSS_Signature_Verify_Tests() :
            PK_Signature_Verification_Test("XMSS", "pubkey/xmss_verify.vec", "Params,Msg,PublicKey,Signature") {}

      std::string default_padding(const VarMap& /*vars*/) const override { return ""; }

      std::string printed_params(const VarMap& vars, const std::string& /*padding*/) const override {
         return vars.get_req_str("Params");
      }

      std::unique_ptr<Botan::Public_Key> load_public_key(const VarMap& vars) override {
         const std::vector<uint8_t> raw_key = vars.get_req_bin("PublicKey");
         return std::make_unique<Botan::XMSS_PublicKey>(Botan::AlgorithmIdentifier(), raw_key);
      }
};

/**
 * Checks that modifying any input of a successful verification causes rejection
 */
class XMSS_Signature_Verify_Invalid_Tests final : public Text_Based_Test {
   public:
      XMSS_Signature_Verify_Invalid_Tests() :
            Text_Based_Test("pubkey/xmss_verify.vec", "Params,Msg,PublicKey,Signature") {}

      bool skip_this_test(const std::string& /*header*/, const VarMap& vars) override {
         return !xmss_hash_available(params_of(vars.get_req_bin("PublicKey")));
      }

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("XMSS verify invalid signature");

         const auto msg = vars.get_req_bin("Msg");
         const auto raw_pk = vars.get_req_bin("PublicKey");
         const auto sig = vars.get_req_bin("Signature");

         const auto params = params_of(raw_pk);
         const size_t n = params.element_size();

         const Botan::XMSS_PublicKey pk(raw_pk);
         Botan::PK_Verifier verifier(pk, Botan::PK_Signature_Options());

         const auto rejects_sig = [&](std::string_view what, std::span<const uint8_t> bad_sig) {
            result.test_is_false(what, verifier.verify_message(msg, bad_sig));
         };

         const auto rejects_msg = [&](std::string_view what, std::span<const uint8_t> bad_msg) {
            result.test_is_false(what, verifier.verify_message(bad_msg, sig));
         };

         const auto rejects_key = [&](std::string_view what, std::span<const uint8_t> bad_pk) {
            const Botan::XMSS_PublicKey other_pk(bad_pk);
            Botan::PK_Verifier other_verifier(other_pk, Botan::PK_Signature_Options());
            result.test_is_false(what, other_verifier.verify_message(msg, sig));
         };

         // A signature is index || randomness || WOTS+ signature || authentication path
         const size_t randomness = 4;
         const size_t wots_sig = randomness + n;
         const size_t auth_path = wots_sig + params.len() * n;

         rejects_sig("modified randomness", modify_byte(sig, randomness, n));
         rejects_sig("modified WOTS+ signature", modify_byte(sig, wots_sig, params.len() * n));
         rejects_sig("modified authentication path", modify_byte(sig, auth_path, params.tree_height() * n));

         const auto with_index = [&](uint32_t index) {
            auto bad_sig = sig;
            Botan::store_be(index, bad_sig.data());
            return bad_sig;
         };

         const auto leaves = static_cast<uint32_t>(params.total_number_of_signatures());
         const auto index = Botan::load_be<uint32_t>(sig.data(), 0);
         rejects_sig("index of the sibling leaf", with_index(index ^ 1));
         rejects_sig("smallest out of range index", with_index(leaves));
         rejects_sig("out of range index equal modulo the number of leaves", with_index(index + leaves));

         const auto truncated = [&](size_t length) { return std::span(sig).first(length); };
         rejects_sig("empty signature", {});
         rejects_sig("incomplete index", truncated(3));
         rejects_sig("only an index", truncated(4));
         rejects_sig("missing authentication path", truncated(auth_path));
         rejects_sig("missing last authentication path node", truncated(sig.size() - n));
         rejects_sig("missing last byte", truncated(sig.size() - 1));
         rejects_sig("missing first byte", std::span(sig).subspan(1));

         for(const size_t extra : {size_t(1), n, 1 + Test::random_index(rng(), 500)}) {
            const auto junk = rng().random_vec<std::vector<uint8_t>>(extra);
            rejects_sig("added prefix", Botan::concat(junk, sig));
            rejects_sig("added suffix", Botan::concat(sig, junk));
         }

         rejects_msg("extended message", Botan::concat(msg, std::vector<uint8_t>{0}));
         if(!msg.empty()) {
            rejects_msg("modified message", modify_byte(msg, 0, msg.size()));
            rejects_msg("truncated message", std::span(msg).first(msg.size() - 1));
            rejects_msg("empty message", {});
         }

         // A public key is algorithm id || root || public seed
         rejects_key("modified root", modify_byte(raw_pk, 4, n));
         rejects_key("modified public seed", modify_byte(raw_pk, 4 + n, n));

         for(uint32_t id = 1; id <= Botan::XMSS_Parameters::XMSS_SHAKE256_20_192; ++id) {
            const auto other =
               Botan::XMSS_Parameters::from_id(static_cast<Botan::XMSS_Parameters::xmss_algorithm_t>(id));
            const bool same_sizes = other.element_size() == n && other.tree_height() == params.tree_height();
            if(same_sizes && !(other == params) && xmss_hash_available(other)) {
               auto bad_pk = raw_pk;
               Botan::store_be(id, bad_pk.data());
               rejects_key(Botan::fmt("key claims to be {}", other.name()), bad_pk);
            }
         }

         result.test_is_true("unmodified signature is accepted", verifier.verify_message(msg, sig));

         return result;
      }

   private:
      static Botan::XMSS_Parameters params_of(std::span<const uint8_t> raw_pk) {
         const auto id = Botan::load_be(raw_pk.first<4>());
         return Botan::XMSS_Parameters::from_id(static_cast<Botan::XMSS_Parameters::xmss_algorithm_t>(id));
      }

      std::vector<uint8_t> modify_byte(std::vector<uint8_t> v, size_t offset, size_t length) {
         v.at(offset + Test::random_index(rng(), length)) ^= rng().next_nonzero_byte();
         return v;
      }
};

class XMSS_Keygen_Tests final : public PK_Key_Generation_Test {
   public:
      std::vector<std::string> keygen_params() const override { return {"XMSS-SHA2_10_256", "XMSS-SHA2_10_192"}; }

      std::string algo_name() const override { return "XMSS"; }

      std::unique_ptr<Botan::Public_Key> public_key_from_raw(std::string_view /* keygen_params */,
                                                             std::string_view /* provider */,
                                                             std::span<const uint8_t> raw_pk) const override {
         Botan::BufferSlicer s(raw_pk);
         const auto oid = Botan::XMSS_Parameters::xmss_algorithm_t(Botan::load_be(s.take<4>()));
         const auto p = Botan::XMSS_Parameters::from_id(oid);
         auto root = s.copy_as_secure_vector(p.element_size());
         auto public_seed = s.copy_as_secure_vector(p.element_size());

         return std::make_unique<Botan::XMSS_PublicKey>(oid, std::move(root), std::move(public_seed));
      }
};

/**
 * Tests that the key generation is compatible with the reference implementation
 *   based on: https://github.com/XMSS/xmss-reference/tree/171ccbd
 */
class XMSS_Keygen_Reference_Test final : public Text_Based_Test {
   public:
      XMSS_Keygen_Reference_Test() :
            Text_Based_Test("pubkey/xmss_keygen_reference.vec",
                            "Params,SecretSeed,PublicSeed,SecretPrf,PublicKey,PrivateKey") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) final {
         Test::Result result(vars.get_req_str("Params"));

         Fixed_Output_RNG fixed_rng;
         const auto add_entropy = [&](auto v) { fixed_rng.add_entropy(v.data(), v.size()); };

         // The order of the RNG values is dependent on the order they are pulled
         // from the RNG in XMSS_PrivateKey::generate_keygen_material
         add_entropy(vars.get_req_bin("PublicSeed"));
         add_entropy(vars.get_req_bin("SecretPrf"));
         add_entropy(vars.get_req_bin("SecretSeed"));

         const auto xmss_algo = Botan::XMSS_Parameters::xmss_id_from_string(vars.get_req_str("Params"));
         const Botan::XMSS_PrivateKey keypair(xmss_algo, fixed_rng);

         // The encoding continues with the tree data cached by Botan
         const auto expected_sk = vars.get_req_bin("PrivateKey");
         const auto sk = keypair.raw_private_key();
         result.test_bin_eq("Generated private key matches", std::span(sk).first(expected_sk.size()), expected_sk);
         result.test_bin_eq("Generated public key matches", keypair.raw_public_key(), vars.get_req_bin("PublicKey"));

         return result;
      }

      bool skip_this_test(const std::string& /*header*/, const VarMap& vars) override {
         const std::string param_str = vars.get_req_str("Params");
         const auto params = Botan::XMSS_Parameters::from_name(param_str);
         const bool fast_params = param_str == "XMSS-SHA2_10_256";
         return !(xmss_hash_available(params) && (fast_params || Test::run_long_tests()));
      }
};

std::vector<Test::Result> xmss_statefulness() {
   auto rng = Test::new_rng(__func__);

   auto sign_something = [&rng](auto& sk) {
      auto msg = Botan::hex_decode("deadbeef");

      Botan::PK_Signer signer(sk, *rng, Botan::PK_Signature_Options());
      return signer.sign_message(msg, *rng);
   };

   // An XMSS-SHA2_10_256 private key whose unused leaf index is at 1023,
   // ie that has exactly one signature left
   const auto almost_exhausted_sk_bytes = Botan::hex_decode(
      "000000011BBB81273E8057724A2A894593A1A688B3271410B3BEAB9F5587337BCDCBBF5C4E43AB"
      "0AB2F88258E5AC54BB252E39335AE9B0D4AF0C0347EA45B8AA0AA3804C000003FFAC0C29C1ACD3"
      //                                                         ~~1023~~
      "19DA96E9C8EE4E28C2078441A76B6BB8BAFD358F67FBCBFC559B55C37C01FFADBB118099759EEB"
      "A3B07643F73BCB4AAC546E244B57782D6BEABC");

   // The 4 byte unused leaf index is stored just after the raw public key
   // (4 byte OID, 32 byte root, 32 byte public seed)
   const size_t leaf_idx_offset = 68;

   return {CHECK("signing alters state",
                 [&](auto& result) {
                    Botan::XMSS_PrivateKey sk(Botan::XMSS_Parameters::XMSS_SHA2_10_256, *rng);
                    result.test_opt_u64_eq("allows 1024 signatures", sk.remaining_operations(), 1024);

                    sign_something(sk);

                    result.test_opt_u64_eq("allows 1023 signatures", sk.remaining_operations(), 1023);
                 }),

           CHECK("state can become exhausted",
                 [&](auto& result) {
                    Botan::XMSS_PrivateKey sk(almost_exhausted_sk_bytes);
                    result.test_opt_u64_eq("allow one last signature", sk.remaining_operations(), 1);

                    sign_something(sk);

                    result.test_opt_u64_eq("allow no more signatures", sk.remaining_operations(), 0);
                    result.test_throws("no more signing", [&] { sign_something(sk); });

                    // The exhausted state must survive a serialization round trip
                    const Botan::XMSS_PrivateKey sk2(sk.raw_private_key());
                    result.test_opt_u64_eq("reloaded key allows no signatures", sk2.remaining_operations(), 0);
                    result.test_throws("no signing with reloaded key", [&] { sign_something(sk2); });
                 }),

           CHECK("out of range leaf index is rejected on load",
                 [&](Test::Result& result) {
                    auto skbytes = almost_exhausted_sk_bytes;
                    Botan::store_be(static_cast<uint32_t>(1025), &skbytes[leaf_idx_offset]);
                    result.test_throws<Botan::Decoding_Error>("no key with leaf index 2^h + 1",
                                                              [&] { const Botan::XMSS_PrivateKey sk(skbytes); });
                 }),

           CHECK("copies differing only in SK_PRF share state",
                 [&](auto& result) {
                    const Botan::XMSS_PrivateKey sk(Botan::XMSS_Parameters::XMSS_SHA2_10_256, *rng);
                    auto skbytes = sk.raw_private_key();

                    // SK_PRF immediately follows the leaf index
                    skbytes[leaf_idx_offset + 4] ^= 0x01;
                    const Botan::XMSS_PrivateKey variant(skbytes);

                    const auto sig1 = sign_something(sk);
                    result.test_opt_u64_eq(
                       "signing with one key is seen by the other", variant.remaining_operations(), 1023);

                    const auto sig2 = sign_something(variant);
                    result.test_u64_eq("first signature used leaf 0", Botan::load_be<uint32_t>(sig1.data(), 0), 0);
                    result.test_u64_eq("second signature used leaf 1", Botan::load_be<uint32_t>(sig2.data(), 0), 1);
                 }),

           CHECK("separately loaded copies share state", [&](auto& result) {
              const Botan::XMSS_PrivateKey sk(Botan::XMSS_Parameters::XMSS_SHA2_10_256, *rng);
              const auto skbytes = sk.raw_private_key();

              const Botan::XMSS_PrivateKey copy1(skbytes);
              const Botan::XMSS_PrivateKey copy2(skbytes);

              const auto sig1 = sign_something(copy1);
              result.test_opt_u64_eq("signing with one copy is seen by the other", copy2.remaining_operations(), 1023);

              const auto sig2 = sign_something(copy2);

              // The first four bytes of an XMSS signature encode the leaf index
              result.test_u64_eq("first signature used leaf 0", Botan::load_be<uint32_t>(sig1.data(), 0), 0);
              result.test_u64_eq("second signature used leaf 1", Botan::load_be<uint32_t>(sig2.data(), 0), 1);
           })};
}

Test::Result xmss_invalid_signatures() {
   Test::Result result("XMSS invalid signatures");

   auto rng = Test::new_rng(__func__);

   const auto params = Botan::XMSS_Parameters::from_id(Botan::XMSS_Parameters::XMSS_SHA2_10_256);
   const size_t n = params.element_size();
   const std::vector<uint8_t> msg = {0xde, 0xad, 0xbe, 0xef};

   const Botan::XMSS_PrivateKey sk(params.oid(), *rng);
   Botan::PK_Signer signer(sk, *rng, Botan::PK_Signature_Options());
   Botan::PK_Verifier verifier(sk, Botan::PK_Signature_Options());

   // Signatures of the same message using sibling leaves
   const auto sig0 = signer.sign_message(msg, *rng);
   const auto sig1 = signer.sign_message(msg, *rng);

   for(size_t bit = 0; bit != 32; ++bit) {
      auto bad_sig = sig1;
      bad_sig[bit / 8] ^= static_cast<uint8_t>(0x80 >> (bit % 8));
      result.test_is_false(Botan::fmt("flipped bit {} of index", bit), verifier.verify_message(msg, bad_sig));
   }

   // The randomness, each WOTS+ chain and each authentication path node
   const size_t elements = 1 + params.len() + params.tree_height();
   result.test_sz_eq("signature size", sig1.size(), 4 + elements * n);
   for(size_t i = 0; i != elements; ++i) {
      auto bad_sig = sig1;
      bad_sig[4 + i * n + Test::random_index(*rng, n)] ^= rng->next_nonzero_byte();
      result.test_is_false(Botan::fmt("modified element {}", i), verifier.verify_message(msg, bad_sig));
   }

   // Every way of combining the index, randomness, WOTS+ signature and authentication path of both signatures
   const std::array<size_t, 5> bounds = {0, 4, 4 + n, 4 + n + params.len() * n, sig0.size()};
   for(size_t from_sig1 = 0b0001; from_sig1 != 0b1111; ++from_sig1) {
      auto bad_sig = sig0;
      for(size_t part = 0; part != 4; ++part) {
         if(((from_sig1 >> part) & 1) == 1) {
            const auto bytes = std::span(sig1).subspan(bounds[part], bounds[part + 1] - bounds[part]);
            std::copy(bytes.begin(), bytes.end(), std::span(bad_sig).subspan(bounds[part]).begin());
         }
      }
      result.test_is_false(Botan::fmt("combined signatures {}", from_sig1), verifier.verify_message(msg, bad_sig));
   }

   result.test_is_true("first signature is accepted", verifier.verify_message(msg, sig0));
   result.test_is_true("second signature is accepted", verifier.verify_message(msg, sig1));

   return result;
}

std::vector<Test::Result> xmss_legacy_private_key() {
   const auto legacy_xmss_public_key = Botan::hex_decode(
      "00000001C49B128365E23D97C2D36A2AC26E0B448FCEF77A5ED68EFDC460E787D0EDB67"
      "68EAC3E82B04B84571C49684ED822F8179FDFF1C825DA9F9EA78F5D50A21E6341");

   // With Botan 3.0 we implemented a multi-target attack mitigation as
   // suggested by NIST's SP.800-208. This private key was generated before that.
   const auto legacy_xmss_private_key = Botan::hex_decode(
      "04818800000001C49B128365E23D97C2D36A2AC26E0B448FCEF77A5ED68EFDC460E787D"
      "0EDB6768EAC3E82B04B84571C49684ED822F8179FDFF1C825DA9F9EA78F5D50A21E6341"
      "0000000059FF2307F3D05577B1B259A64B5D8DB8FDF51A4EA898D23B3F4F574961ED7A6"
      "A7F42ADD11F527ED757E79183A2FABA0E37E1C3C8C6E6468B4AB44305D3920DAE");

   const auto legacy_signature = Botan::hex_decode(
      "0000000049BB2EDE36E46FD63C5DBA3F60A2F628E3116452DAB39A60A4E321110EC45D1"
      "CE7CD3F33F736B8ACABB9D2FA0764645F1FD708E84B82BED1D94B2FD4A4AF72DE4B68AE"
      "2B7E95A99B752C6CD74DF3180754A2B663F164616B07E0212224CA3A66887DDA3083090"
      "010310D9F16BB087DE1F346FD2C2693AC5DE11DE24181A21AF3F2CFF6535C11D2072078"
      "D291E939BC95C8F3CD4A59225774EB291B8CDE7A90AF03030BF05F71FCD2BD0C4462E6B"
      "9FAC751B5E896370966357B3032A2650895502566FFCD99C309548C5091785DC145A511"
      "E591F39495EF86B1CFBBA654BB289A3B61BCB4C5967773182396D384E76D6007FD9698C"
      "55F8F4DA4A21EA97FBDF7B40B4289917B51067307BAC0507DBB39E4B618B799AAD8D08D"
      "FB4C10B648AFC66BFB071472FC6ADEC311008FF1D4C4F32BE664DCEF829375E3A92A0F0"
      "C9D7C4613B778172ACF81F7EFEE1D76A4AF0C1195292BE694F655374B68C3DB9E4C82F2"
      "8FF2EEC3AE9B5D1EDC807608E1A08246408CECBE5816BCC6585A9558A8EAE57619EAEE3"
      "1DE879138FAE3EACBFF180F71ED4BD28497BDCDE4CF37D40FDDE92D3422A1DA99CEEDC4"
      "063656E81E3F9398E9333BB3BCE7A0FC594D12F9A9E82D3FE89E66C49F07144737D56B1"
      "B0DCE1B98AC3B3619C4D85C77416C286998652A0A08A9F0D5B51BBD4040C0A07373130C"
      "1E9C0194F649018D67AF050353BE08E3E5E750D7E9D85C9C7283F5293212C8D372BBFDA"
      "8D28A581B42C90BE0C5E68FC63A3E0812656EB0D57CE9758ADD8436F57B9FD402EE42E9"
      "25CA68A52BEEE972871C9559819C9BAED8FD3BA508DCC9945415B603330A82CAEAA8001"
      "9EB1332E191E06EC8FA325BCE49B903BFC4244608A42E673D3DFA8202F49AE5C150AB56"
      "D4C720E32719498835D35D7062FCF2A969F552B11672CB7061E7C565B960C2BA8EB0780"
      "49365202674D07617DD516D2C598C71669D43EE63852BC758ABFD042097FEC7E3F9B855"
      "9AF3043630F00AEB9DF8B549076FBB2F786D0BD16C889439F45D441AF3EBC16E70AF7B5"
      "98D36A9F3A5FA05D5D438D1A563C9AC11B73A6A9976AD3DC78190F3289F35D019D5DF59"
      "DD3262608643509C25FF4C6056C7528BB551680F6A5E637F60C5951593F7E701C297DA0"
      "FDB289D1D47E2CE1F5E3CD6703069F773860152C903962B0F8704E6B89201296C05D6DA"
      "81CC0E3848E8C07400A9B3962013642E25F2332FC820463890D97F3BD34DDC4318E2EA1"
      "E65BE4F5613854856497BE2C4B894731DCD45209038C80855EB4150EE5D4CC6BE6859A6"
      "D71A02AD693E2F43BD5736859B7F295BA068503510347637ABF19D67F984BAA9AFE577B"
      "BC4EFF50FD7F2F56305DF9F0393DDB02F20BA554DFF9ACF6748E8FFE433267CCBE0C434"
      "900672987D00197116F61FACE800C42FAA1957D95679F4CDCA392E5CAC26E84F523D23D"
      "C209C19E8E42FAF1269A6C07BDC3E89304E479D2F71A7BCDDBF485BA65662013DD4F35C"
      "1CB7CBB7FD9388DD048AA5CB5AF01A7DB63E20BCB43B2C7AB2CBC9C9232CE5099055915"
      "6D18B0BD44B46C813CC2E0C29361790B3EE61EF6946AE3197A8B0226B47E8931A9841DA"
      "6A976EB1A105F0487AFD294BE69B4021BF60EFDA826DC69C1A2BAE015CD0D13DD614E8A"
      "71B885FFB9CDBF8BCF157BAF08D1A4EE24573235617F70049511AFF40D9243D2398C8F0"
      "05790D86F0956473BDBC5DEF4DFB12597F6BE67E3265E062356D4122D30B3BCDC60D736"
      "0D82FB0943DF88DC761018C7E43F7653A899D517709DE33AB2866BD44748A32E96BDCA2"
      "84763EEEEFAEF347FD8D31AE7BF98C21498240C5BBACD9F16A7B4C8B98C9AB1F9F10E17"
      "8F45483CBB6DFE3CF47EEB87CB5A563105DC2AA6B3174B407A3C20FDF82B4E7A825FD4E"
      "80FCD3A63A9FDA6182A69A1289A0A8EECB5AC381BC53048ECBFCAF26E4BA46179081325"
      "DBD89ACF9EF115667368F6604E2856AD107B5CA6BFA8E9253146D9CFB32E4359A2E7A3D"
      "3F6DCDA5EDCD09558B904D13D3CFA5E02D409EC6C610FBF9D0E1F34C9D5AF4F18F43527"
      "AA0A2BB687A12AE426E3A73BD75493DCCAAABEA83E1DB0BF9CC7589EE169A8A8C5FAAA7"
      "7D69405D9347D9642202E50B27229AE0A8E7482F06AC4FB9F039CECE7F056EC01F83549"
      "6977D845641254ACF420B6766F8CD1CE13DD9041B2BE7369EFE20FC5359DFD31166FBFF"
      "5D1C6EBB1FFB0A6C29CC64DE9F30EE3C643A3168403911B7DDA3E7B23090C444960FCE5"
      "6F9F1077D0D54658DAD1C65D388448982ACE87D426595CD38F50BF88755036551976A00"
      "310E66E0CB8BCBF5A51AE0F6418079F29C5F56DA9F7FD787B821C6346205C520794079F"
      "11858E7530CF494377F998E33323030D82A44D84F5209CC608F38C950D88B6A169D297F"
      "101A0D3E7DA3152F7D698ED3F6F6EE79B4F87E6032B98907E2FEC3AD1F44FA7816B568A"
      "31AF329B19636788498BE3C21A5676BDEB987F1BA213C8E86F5D39CEC9571EB5198645C"
      "D39EA26BE5598D47F3324F3D763D4E892A13C579F964B72369B40800B30088DE6140E94"
      "5B5F03C67015EC4E03065EC9126C2417F827EC526C852020D73BB6F97DED24081399D7B"
      "F7EE644B16A7BC601F32A312CFB98FF0E954DF0FCD2C61154B3D8CCC32DCFCCB172033D"
      "5F5ACB03369E323429123FB9EAB658CB072EA9CD058CAD76D78A6F0BA01BB5D36172DE7"
      "4DE17704A055509B3BDBE7032F4A0E3E7329CC646D06DE7C7ECF5EF030362CE079D3C3B"
      "DDB605A04918C16FE79251B7705DAC88A0C84E7C692E1AFF59968DE28CBDF001BBEA509"
      "A8A270B6BFD7E653B2228418E73F40A14F491FAEBAC8C11F346FB51C8E10DB63ED5C287"
      "DA7DDC692B8FE6998AC85EA29D4F9B5FEB3E062FFEEA23DAD536DDE783AFE43606D9685"
      "09F4695E55FE935DF20B8E9EFEE01DD21E733C22830A6E6086EBB4AC7CFB5DC5C6F9FBE"
      "F131BF636A129723E5D663FDCCF181AB996D158146602D567B48CEF809E4D3E5B7A7B64"
      "3C48EFCA7621534397B623AF23AE6F2BE7F2D7A6FBB2D7B64B96526B73DBA66A29F4260"
      "2BD9FF72A165431C15A570A5731D9426210F946FC682F181944F40DFB68314ACA43E321"
      "4AFDF11EA825B79425F0C864E354CA7E6C447AE9E0796AAB2B6720516D3FC0B73CFE98E"
      "F0D8E8D80A59DB9ADA0F03CF0444E1BED9ED9A75FBB6FD6D5BAD4F5FF66C8987ADA6F9F"
      "CA06CBAD1C9E329B844CC5BBF6CCC52852DE44B72EECAF34802043107542F5BFEA73944"
      "611AB035D6D7A8EBD3101F321A54C1DADC600419F8DA6BF3967E5B9E708BC4C3E901623"
      "E8FB6E87825757498A24A921EC601CC15399237D9C4115B678E8968A2095818D9261C4E"
      "8F94B9DCE3F74EC7E0479F6F6AB13676954390EF3B45D2292BF664D618CFE5ECFFBD391"
      "872B4F9F306A09B1238E7561942C7065FD14208F4D4A42752A9A747A29B8BE3C1658EDC"
      "6B250DBD1599FBB09A7F148A7AEFEAB26ADB728A330DD3F616C8A736D1BF4EA17F2C3BF"
      "A5E22C249FA9D1E7DA08DB351709C4");

   // The private key above is the OCTET STRING wrapped PKCS #8 payload of that
   // Botan version, which used the OID of draft-vangeest-x509-hash-sigs
   const Botan::AlgorithmIdentifier legacy_alg_id("XMSS-draft-vangeest", Botan::AlgorithmIdentifier::USE_EMPTY_PARAM);
   Botan::XMSS_PrivateKey legacy_secret_key = Botan::XMSS_PrivateKey(legacy_alg_id, legacy_xmss_private_key);
   auto public_key_from_secret_key = legacy_secret_key.public_key();
   Botan::XMSS_PublicKey legacy_public_key =
      Botan::XMSS_PublicKey(Botan::AlgorithmIdentifier(), legacy_xmss_public_key);

   const auto message = Botan::hex_decode("deadcafe");

   auto rng = Test::new_rng(__func__);

   return {
      CHECK("Use a legacy private key to create a signature",
            [&](auto& result) {
               Botan::PK_Signer signer(legacy_secret_key, *rng, Botan::PK_Signature_Options());
               auto signature = signer.sign_message(message, *rng);

               Botan::PK_Verifier verifier(*public_key_from_secret_key, Botan::PK_Signature_Options());
               result.test_is_true("legacy private key generates signatures that are still verifiable",
                                   verifier.verify_message(message, signature));
            }),

      CHECK("Verify a legacy signature",
            [&](auto& result) {
               Botan::PK_Verifier verifier(*public_key_from_secret_key, Botan::PK_Signature_Options());
               result.test_is_true("legacy private key generates signatures that are still verifiable",
                                   verifier.verify_message(message, legacy_signature));
            }),

      CHECK("Verify a new signature by a legacy private key with a legacy public key",
            [&](auto& result) {
               Botan::PK_Signer signer(legacy_secret_key, *rng, Botan::PK_Signature_Options());
               const auto signature = signer.sign_message(message, *rng);

               Botan::PK_Verifier verifier(legacy_public_key, Botan::PK_Signature_Options());
               result.test_is_true("legacy private key generates signatures that are still verifiable",
                                   verifier.verify_message(message, legacy_signature));
            }),
   };
}

std::vector<Test::Result> xmss_key_decoding() {
   return {CHECK("public key with trailing bytes is rejected",
                 [](Test::Result& result) {
                    const Botan::XMSS_PublicKey pk(Botan::XMSS_Parameters::XMSS_SHA2_10_256,
                                                   Botan::secure_vector<uint8_t>(32, 0x01),
                                                   Botan::secure_vector<uint8_t>(32, 0x02));
                    auto pkbytes = pk.raw_public_key_bits();

                    result.test_no_throw("key of exact length is accepted", [&] {
                       const Botan::XMSS_PublicKey loaded(Botan::AlgorithmIdentifier(), pkbytes);
                    });

                    pkbytes.push_back(0x00);
                    result.test_throws<Botan::Decoding_Error>("key with trailing data is rejected", [&] {
                       const Botan::XMSS_PublicKey loaded(Botan::AlgorithmIdentifier(), pkbytes);
                    });
                 }),

           CHECK("public key decoding rejects private key encodings", [](Test::Result& result) {
              const Botan::XMSS_PrivateKey sk(Botan::XMSS_Parameters::XMSS_SHA2_10_256,
                                              0,
                                              Botan::secure_vector<uint8_t>(32, 0x05),
                                              Botan::secure_vector<uint8_t>(32, 0x06),
                                              Botan::secure_vector<uint8_t>(32, 0x07),
                                              Botan::secure_vector<uint8_t>(32, 0x08));

              result.test_no_throw("encoded public key is accepted", [&] {
                 const Botan::XMSS_PublicKey loaded(Botan::AlgorithmIdentifier(), sk.public_key_bits());
              });
              // As returned by public_key_bits() before Botan 3.15
              result.test_no_throw("wrapped public key is accepted", [&] {
                 const auto wrapped = Botan::DER_Encoder()
                                         .encode(sk.raw_public_key_bits(), Botan::ASN1_Type::OctetString)
                                         .get_contents_unlocked();
                 const Botan::XMSS_PublicKey loaded(Botan::AlgorithmIdentifier(), wrapped);
                 result.test_bin_eq("same public key", loaded.raw_public_key_bits(), sk.raw_public_key_bits());
              });
              result.test_throws<Botan::Decoding_Error>("raw private key is rejected", [&] {
                 const Botan::XMSS_PublicKey loaded(Botan::AlgorithmIdentifier(), sk.raw_private_key());
              });
              result.test_throws<Botan::Decoding_Error>("DER encoded private key is rejected", [&] {
                 const Botan::XMSS_PublicKey loaded(Botan::AlgorithmIdentifier(), sk.private_key_bits());
              });
              result.test_throws<Botan::Decoding_Error>("wrapped private key is rejected", [&] {
                 const auto params = Botan::XMSS_Parameters::from_id(Botan::XMSS_Parameters::XMSS_SHA2_10_256);
                 const auto raw_sk = sk.raw_private_key();
                 const std::vector<uint8_t> legacy(raw_sk.begin(), raw_sk.begin() + params._raw_private_key_size());
                 const auto wrapped =
                    Botan::DER_Encoder().encode(legacy, Botan::ASN1_Type::OctetString).get_contents_unlocked();
                 const Botan::XMSS_PublicKey loaded(Botan::AlgorithmIdentifier(), wrapped);
              });
           })};
}

std::vector<Test::Result> xmss_wots_derivation_method() {
   return {CHECK("unknown WOTS+ derivation methods are rejected", [](Test::Result& result) {
      const auto oid = Botan::XMSS_Parameters::XMSS_SHA2_10_256;
      const Botan::secure_vector<uint8_t> private_seed(32, 0x01);
      const Botan::secure_vector<uint8_t> prf(32, 0x02);
      const Botan::secure_vector<uint8_t> root(32, 0x03);
      const Botan::secure_vector<uint8_t> public_seed(32, 0x04);
      // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
      const auto unknown_method = static_cast<Botan::WOTS_Derivation_Method>(3);

      const Botan::XMSS_PrivateKey sk(oid, 0, private_seed, prf, root, public_seed);
      auto skbytes = sk.raw_private_key();

      // The derivation method is the final byte of the legacy fields
      auto& method = skbytes.at(Botan::XMSS_Parameters::from_id(oid)._raw_private_key_size() - 1);
      method = 0;
      result.test_throws<Botan::Decoding_Error>("decoding rejects method 0", [&] {
         const Botan::XMSS_PrivateKey loaded(Botan::AlgorithmIdentifier(), skbytes);
      });

      method = 3;
      result.test_throws<Botan::Decoding_Error>("decoding rejects method 3", [&] {
         const Botan::XMSS_PrivateKey loaded(Botan::AlgorithmIdentifier(), skbytes);
      });

      result.test_throws<Botan::Invalid_Argument>("component constructor rejects unknown method", [&] {
         const Botan::XMSS_PrivateKey bad(oid, 0, private_seed, prf, root, public_seed, unknown_method);
      });

      result.test_throws<Botan::Invalid_Argument>("key generation rejects unknown method", [&] {
         auto rng = Test::new_rng("xmss_unknown_derivation_method");
         const Botan::XMSS_PrivateKey bad(oid, *rng, unknown_method);
      });
   })};
}

std::vector<Test::Result> xmss_key_identity() {
   auto rng = Test::new_rng(__func__);

   const auto oid = Botan::XMSS_Parameters::XMSS_SHA2_10_256;

   const auto random_value = [&]() { return rng->random_vec(32); };

   const auto nist = Botan::WOTS_Derivation_Method::NIST_SP800_208;
   const auto botan2x = Botan::WOTS_Derivation_Method::Botan2x;

   return {CHECK("keys differing only in public seed have separate state using NIST derivation",
                 [&](Test::Result& result) {
                    const auto private_seed = random_value();

                    const Botan::XMSS_PrivateKey sk1(
                       oid, 0, private_seed, random_value(), random_value(), random_value(), nist);
                    const Botan::XMSS_PrivateKey sk2(
                       oid, 5, private_seed, random_value(), random_value(), random_value(), nist);

                    result.test_opt_u64_eq("first key is unaffected", sk1.remaining_operations(), 1024);
                    result.test_opt_u64_eq("second key has its own state", sk2.remaining_operations(), 1019);
                 }),

           CHECK("keys differing only in public seed share state using Botan2x derivation",
                 [&](Test::Result& result) {
                    // Botan2x derives the WOTS+ keys from only the private seed
                    const auto private_seed = random_value();

                    const Botan::XMSS_PrivateKey sk1(
                       oid, 0, private_seed, random_value(), random_value(), random_value(), botan2x);
                    const Botan::XMSS_PrivateKey sk2(
                       oid, 5, private_seed, random_value(), random_value(), random_value(), botan2x);

                    result.test_opt_u64_eq("first key shares the state", sk1.remaining_operations(), 1019);
                    result.test_opt_u64_eq("second key shares the state", sk2.remaining_operations(), 1019);
                 }),

           CHECK("keys differing only in derivation method have separate state",
                 [&](Test::Result& result) {
                    const auto private_seed = random_value();
                    const auto prf = random_value();
                    const auto root = random_value();
                    const auto public_seed = random_value();

                    const Botan::XMSS_PrivateKey sk1(oid, 0, private_seed, prf, root, public_seed, nist);
                    const Botan::XMSS_PrivateKey sk2(oid, 5, private_seed, prf, root, public_seed, botan2x);

                    result.test_opt_u64_eq("first key is unaffected", sk1.remaining_operations(), 1024);
                    result.test_opt_u64_eq("second key has its own state", sk2.remaining_operations(), 1019);
                 }),

           CHECK("rejected import does not modify the state of an existing key", [&](Test::Result& result) {
              const auto private_seed = random_value();
              const auto root = random_value();
              const auto public_seed = random_value();

              const Botan::XMSS_PrivateKey sk(oid, 0, private_seed, random_value(), root, public_seed);

              result.test_throws<Botan::Invalid_Argument>("import with empty PRF is rejected", [&] {
                 const Botan::XMSS_PrivateKey bad(oid, 1024, private_seed, {}, root, public_seed);
              });

              result.test_opt_u64_eq("existing key is unaffected", sk.remaining_operations(), 1024);
           })};
}

std::vector<Test::Result> xmss_signature_length() {
   auto rng = Test::new_rng(__func__);

   return {CHECK("signature_length is exact", [&](auto& result) {
      const Botan::XMSS_PrivateKey sk(Botan::XMSS_Parameters::XMSS_SHA2_10_256, *rng);
      Botan::PK_Signer signer(sk, *rng, Botan::PK_Signature_Options());
      const auto sig = signer.sign_message(Botan::hex_decode("deadbeef"), *rng);
      result.test_sz_eq("signature_length matches signature size", signer.signature_length(), sig.size());
   })};
}

std::vector<Test::Result> xmss_check_key() {
   auto rng = Test::new_rng(__func__);

   return {CHECK("strong check_key detects an inconsistent root", [&](auto& result) {
      const Botan::XMSS_PrivateKey sk(Botan::XMSS_Parameters::XMSS_SHA2_10_256, *rng);
      result.test_is_true("generated key is valid", sk.check_key(*rng, true));

      auto skbytes = sk.raw_private_key();
      // The root immediately follows the 4 byte OID
      skbytes[4] ^= 0x01;
      const Botan::XMSS_PrivateKey bad_root(Botan::AlgorithmIdentifier(), skbytes);
      result.test_is_true("weak check does not recompute the root", bad_root.check_key(*rng, false));
      result.test_is_false("key with modified root is invalid", bad_root.check_key(*rng, true));
   })};
}

std::vector<Test::Result> xmss_fork_safety() {
   #if defined(BOTAN_TARGET_OS_HAS_POSIX1)
   // The child allocates and takes locks, which may deadlock if other test threads exist
   if(Test::options().test_threads() != 1) {
      return {};
   }

   return {CHECK("signer updated before fork cannot sign in the child", [](auto& result) {
      auto rng = Test::new_rng("xmss_fork_safety");

      const Botan::XMSS_PrivateKey sk(Botan::XMSS_Parameters::XMSS_SHA2_10_256, *rng);
      const std::vector<uint8_t> msg = {0xde, 0xad, 0xbe, 0xef};
      constexpr uint8_t child_signed = 1;
      constexpr uint8_t child_refused = 2;
      constexpr uint8_t child_other_exception = 3;

      Botan::PK_Signer signer(sk, *rng, Botan::PK_Signature_Options());
      signer.update(msg);
      result.test_opt_u64_eq("update does not reserve a leaf", sk.remaining_operations(), 1024);

      int fd[2];
      if(::pipe(fd) != 0) {
         result.test_failure("failed to create pipe");
         return;
      }

      const pid_t pid = ::fork();
      if(pid == -1) {
         ::close(fd[0]);
         ::close(fd[1]);

      #if defined(BOTAN_TARGET_OS_IS_EMSCRIPTEN)
         result.test_note("failed to fork process");
      #else
         result.test_failure("failed to fork process");
      #endif

         return;
      } else if(pid == 0) {
         ::close(fd[0]);

         // Signing may wait on worker threads which do not exist in the child
         ::alarm(30);

         uint8_t child_status = child_signed;

         try {
            const std::vector<uint8_t> suffix = {0x01};
            signer.update(suffix);
            signer.signature(*rng);
         } catch(const Botan::Invalid_State&) {
            child_status = child_refused;
         } catch(const std::exception&) {
            child_status = child_other_exception;
         }

         [[maybe_unused]] const ssize_t written = ::write(fd[1], &child_status, sizeof(child_status));
         ::close(fd[1]);

         ::execl("/bin/true", "true", NULL);  // NOLINT(*-vararg)
         ::_exit(0);
      }

      ::close(fd[1]);

      uint8_t child_status = 0;
      const ssize_t got = ::read(fd[0], &child_status, sizeof(child_status));
      if(got > 0) {
         result.test_sz_eq("expected status byte from child", static_cast<size_t>(got), sizeof(child_status));
         result.test_u8_eq("forked child refused to sign", child_status, child_refused);
      } else {
         result.test_failure("failed to read child status");
      }
      ::close(fd[0]);

      int status = 0;
      if(::waitpid(pid, &status, 0) == pid) {
         result.test_is_true("child exited successfully", WIFEXITED(status) && WEXITSTATUS(status) == 0);
      } else {
         result.test_failure("failed to wait for child process");
      }

      const auto sig = signer.signature(*rng);
      result.test_u64_eq("parent signature used leaf 0", Botan::load_be<uint32_t>(sig.data(), 0), 0);

      Botan::PK_Verifier verifier(sk, Botan::PK_Signature_Options());
      result.test_is_true("parent signature is valid", verifier.verify_message(msg, sig));
   })};
   #else
   return {};
   #endif
}

uint32_t u32_at(std::span<const uint8_t> bytes, size_t offset) {
   if(offset + sizeof(uint32_t) > bytes.size()) {
      throw Test_Error("XMSS private key encoding is shorter than expected");
   }
   return Botan::load_be<uint32_t>(bytes.subspan(offset).first<sizeof(uint32_t)>());
}

// The first four bytes of an XMSS signature encode the leaf index
uint32_t xmss_signature_index(std::span<const uint8_t> sig) {
   return Botan::load_be<uint32_t>(sig.first<sizeof(uint32_t)>());
}

/**
 * Offsets within an XMSS private key in the current format
 */
struct XMSS_SK_Layout final {
      size_t n;
      size_t root;
      size_t leaf_index;
      size_t prf;
      size_t private_seed;
      size_t legacy_end;
      size_t section_count;
      size_t treetop;
      size_t row;
      size_t row_size;
};

XMSS_SK_Layout xmss_sk_layout(const Botan::XMSS_Parameters& params) {
   XMSS_SK_Layout layout{};
   layout.n = params.element_size();
   layout.root = sizeof(uint32_t);
   layout.leaf_index = layout.root + 2 * layout.n;
   layout.prf = layout.leaf_index + sizeof(uint32_t);
   layout.private_seed = layout.prf + layout.n;
   layout.legacy_end = params._raw_private_key_size();
   layout.section_count = layout.legacy_end;
   // A freshly generated key has a single section, holding the treetop
   layout.treetop = layout.section_count + sizeof(uint32_t);
   layout.row = layout.treetop + 2 * sizeof(uint32_t);
   layout.row_size = Botan::Merkle_Treetop::row_size(static_cast<uint32_t>(params.tree_height()), layout.n);
   return layout;
}

/**
 * Tests of the private key encoding, and the tree data cached in the key.
 */
class XMSS_Encoding_Test_Base : public Test {
   protected:
      static constexpr auto Params = Botan::XMSS_Parameters::XMSS_SHA2_10_256;

      static Botan::XMSS_Parameters params() { return Botan::XMSS_Parameters::from_id(Params); }

      std::vector<uint8_t> message() const { return {0xde, 0xad, 0xbe, 0xef}; }

      std::vector<uint8_t> sign(const Botan::Private_Key& sk) const {
         Botan::PK_Signer signer(sk, Test::rng(), Botan::PK_Signature_Options());
         return signer.sign_message(message(), Test::rng());
      }

      bool verify(const Botan::Public_Key& pk, std::span<const uint8_t> sig) const {
         Botan::PK_Verifier verifier(pk, Botan::PK_Signature_Options());
         return verifier.verify_message(message(), sig);
      }

      static Botan::AlgorithmIdentifier xmss_sk_alg_id(std::string_view oid_name) {
         return Botan::AlgorithmIdentifier(Botan::OID::from_string(oid_name),
                                           Botan::AlgorithmIdentifier::USE_EMPTY_PARAM);
      }

      static Botan::XMSS_PrivateKey load(std::span<const uint8_t> bytes) {
         return Botan::XMSS_PrivateKey(xmss_sk_alg_id("XMSS-Private-Key"), bytes);
      }

      static Botan::XMSS_PrivateKey load_legacy(std::span<const uint8_t> bytes) {
         return Botan::XMSS_PrivateKey(xmss_sk_alg_id("XMSS-draft-vangeest"), bytes);
      }

      /**
       * The fields of the legacy format, which the current format starts with
       */
      static std::vector<uint8_t> legacy_fields(std::span<const uint8_t> bytes) {
         const auto layout = xmss_sk_layout(params());
         return std::vector<uint8_t>(bytes.begin(), bytes.begin() + layout.legacy_end);
      }

      /**
       * The legacy encoding, wrapped in an OCTET STRING as written by older versions
       */
      static std::vector<uint8_t> legacy_encoding(std::span<const uint8_t> bytes) {
         return Botan::DER_Encoder()
            .encode(legacy_fields(bytes), Botan::ASN1_Type::OctetString)
            .get_contents_unlocked();
      }

      static std::span<const uint8_t> treetop_row(std::span<const uint8_t> bytes) {
         const auto layout = xmss_sk_layout(params());
         return bytes.subspan(layout.row, layout.row_size);
      }

      Test::Result test_current_encoding() {
         Test::Result result("XMSS private key encoding");

         const auto layout = xmss_sk_layout(params());
         const Botan::XMSS_PrivateKey sk(Params, Test::rng());

         result.test_str_eq(
            "private key OID", sk.pkcs8_algorithm_identifier().oid().to_string(), "1.3.6.1.4.1.25258.1.20");

         const auto bytes = sk.private_key_bits();
         result.test_bin_eq("private key bits are the raw private key", sk.raw_private_key(), bytes);
         result.test_u32_eq("treetop is cached after key generation", u32_at(bytes, layout.section_count), 1);
         result.test_u32_eq("treetop section tag", u32_at(bytes, layout.treetop), 1);
         result.test_u32_eq("treetop section length",
                            u32_at(bytes, layout.treetop + sizeof(uint32_t)),
                            static_cast<uint32_t>(layout.row_size));
         result.test_sz_eq("treetop holds all 2^10 leaves", layout.row_size, 1024 * layout.n);
         result.test_sz_eq("encoding has no trailing data", bytes.size(), layout.row + layout.row_size);

         const auto loaded = load(bytes);
         result.test_bin_eq("loaded key has the same public key", loaded.public_key_bits(), sk.public_key_bits());
         result.test_bin_eq("encoding round trips", loaded.private_key_bits(), bytes);

         result.test_is_true("signature of generated key is valid", verify(sk, sign(sk)));
         const auto sig = sign(loaded);
         result.test_u32_eq("loaded key continues at the next index", xmss_signature_index(sig), 1);
         result.test_is_true("signature of loaded key is valid", verify(sk, sig));

         // A key constructed from its components only computes the tree when signing
         const auto field = [&](size_t offset) {
            return Botan::secure_vector<uint8_t>(bytes.begin() + offset, bytes.begin() + offset + layout.n);
         };
         const Botan::XMSS_PrivateKey from_components(Params,
                                                      2,
                                                      field(layout.private_seed),
                                                      field(layout.prf),
                                                      field(layout.root),
                                                      field(layout.root + layout.n));
         const auto uncached = from_components.private_key_bits();
         result.test_u32_eq("no cached tree before signing", u32_at(uncached, layout.section_count), 0);
         result.test_sz_eq("encoding without cached tree", uncached.size(), layout.section_count + sizeof(uint32_t));
         result.test_is_true("key without cached tree signs validly", verify(sk, sign(from_components)));
         result.test_bin_eq(
            "signing caches the treetop", treetop_row(from_components.private_key_bits()), treetop_row(bytes));

         return result;
      }

      Test::Result test_legacy_encoding() {
         Test::Result result("XMSS legacy private key encoding");

         const Botan::XMSS_PrivateKey sk(Params, Test::rng());
         sign(sk);

         const auto legacy = legacy_encoding(sk.private_key_bits());
         const auto loaded = load_legacy(legacy);
         result.test_bin_eq("legacy key has the same public key", loaded.public_key_bits(), sk.public_key_bits());

         const auto sig = sign(loaded);
         result.test_u32_eq("legacy key continues at the next index", xmss_signature_index(sig), 1);
         result.test_is_true("signature of legacy key is valid", verify(sk, sig));

         const auto reencoded = loaded.private_key_bits();
         const auto layout = xmss_sk_layout(params());
         result.test_u32_eq("re-encoded legacy key caches the treetop", u32_at(reencoded, layout.section_count), 1);
         result.test_bin_eq("re-encoded legacy key starts with the legacy fields",
                            legacy_fields(reencoded),
                            legacy_fields(sk.private_key_bits()));
         result.test_bin_eq("re-encoded treetop", treetop_row(reencoded), treetop_row(sk.private_key_bits()));

         result.test_throws<Botan::Decoding_Error>("legacy fields without an OCTET STRING",
                                                   [&] { load_legacy(legacy_fields(sk.private_key_bits())); });

         // A PKCS #8 structure as written by older versions
         const auto pkcs8 = Botan::DER_Encoder()
                               .start_sequence()
                               .encode(size_t(0))
                               .encode(xmss_sk_alg_id("XMSS-draft-vangeest"))
                               .encode(legacy, Botan::ASN1_Type::OctetString)
                               .end_cons()
                               .get_contents_unlocked();
         const auto from_pkcs8 = Botan::PKCS8::load_key(pkcs8);
         result.test_bin_eq(
            "legacy PKCS #8 key has the same public key", from_pkcs8->public_key_bits(), sk.public_key_bits());
         result.test_is_true("signature of legacy PKCS #8 key is valid", verify(sk, sign(*from_pkcs8)));

         return result;
      }

      Test::Result test_algorithm_identifiers() {
         Test::Result result("XMSS private key algorithm identifiers");

         const Botan::XMSS_PrivateKey sk(Params, Test::rng());
         const auto current = sk.private_key_bits();
         const auto legacy = legacy_encoding(current);

         const auto from_pkcs8 = Botan::PKCS8::load_key(sk.private_key_info());
         result.test_bin_eq("PKCS #8 round trip", from_pkcs8->private_key_bits(), current);

         const auto loads_raw = [&](std::string_view what, std::span<const uint8_t> bytes) {
            result.test_no_throw(what, [&] {
               const Botan::XMSS_PrivateKey key(Botan::AlgorithmIdentifier(), bytes);
               result.test_bin_eq("same public key", key.public_key_bits(), sk.public_key_bits());
            });
         };

         loads_raw("raw bytes in the current format", current);
         loads_raw("raw bytes in the legacy format", legacy);
         loads_raw("raw bytes in the legacy format without an OCTET STRING", legacy_fields(current));

         result.test_throws<Botan::Decoding_Error>("legacy OID with the current format", [&] { load_legacy(current); });
         result.test_throws<Botan::Decoding_Error>("current OID with the legacy format",
                                                   [&] { load(legacy_fields(current)); });
         result.test_throws<Botan::Decoding_Error>("private key OID with parameters", [&] {
            const Botan::XMSS_PrivateKey key(Botan::AlgorithmIdentifier(Botan::OID::from_string("XMSS-Private-Key"),
                                                                        Botan::AlgorithmIdentifier::USE_NULL_PARAM),
                                             current);
         });
         result.test_throws<Botan::Decoding_Error>(
            "unrelated OID", [&] { const Botan::XMSS_PrivateKey key(xmss_sk_alg_id("RSA"), current); });

         return result;
      }

      Test::Result test_root_is_taken_from_encoding() {
         Test::Result result("XMSS root is not recomputed on load");

         const auto layout = xmss_sk_layout(params());
         const Botan::XMSS_PrivateKey sk(Params, Test::rng());

         auto bytes = sk.private_key_bits();
         bytes.at(layout.private_seed) ^= 0x01;

         const auto corrupted = load(bytes);
         result.test_bin_eq(
            "public key is taken from the stored root", corrupted.public_key_bits(), sk.public_key_bits());

         result.test_is_true("strong key check of a valid key passes", sk.check_key(Test::rng(), true));
         result.test_is_true("weak key check does not compute the tree", corrupted.check_key(Test::rng(), false));
         result.test_is_true("strong key check detects a seed not matching the root",
                             !corrupted.check_key(Test::rng(), true));

         result.test_throws<Botan::Internal_Error>("a signature not matching the root is not released",
                                                   [&] { sign(corrupted); });
         result.test_throws<Botan::Invalid_State>("a seed not matching the root is detected once recomputed",
                                                  [&] { sign(corrupted); });

         return result;
      }

      Test::Result test_corrupt_cache_is_discarded() {
         Test::Result result("XMSS corrupted cache data");

         const auto layout = xmss_sk_layout(params());
         const Botan::XMSS_PrivateKey sk(Params, Test::rng());
         const auto bytes = sk.private_key_bits();

         const auto signs_validly_after_flipping = [&](std::string_view what, size_t offset) {
            auto corrupted = bytes;
            corrupted.at(offset) ^= 0x01;
            const auto loaded = load(corrupted);
            const auto sig = sign(loaded);
            result.test_is_true(Botan::fmt("{}: signature is valid", what), verify(sk, sig));
            result.test_bin_eq(Botan::fmt("{}: treetop is recomputed", what),
                               treetop_row(loaded.private_key_bits()),
                               treetop_row(bytes));
         };

         signs_validly_after_flipping("first leaf", layout.row);
         signs_validly_after_flipping("last leaf", layout.row + layout.row_size - 1);

         auto corrupted_root = bytes;
         corrupted_root.at(layout.root) ^= 0x01;
         const auto loaded = load(corrupted_root);
         result.test_throws<Botan::Invalid_State>("signing with a corrupted root fails", [&] { sign(loaded); });

         return result;
      }

      Test::Result test_unknown_sections_are_ignored() {
         Test::Result result("XMSS unknown private key sections");

         const auto layout = xmss_sk_layout(params());
         const Botan::XMSS_PrivateKey sk(Params, Test::rng());

         auto bytes = sk.private_key_bits();
         Botan::store_be(u32_at(bytes, layout.section_count) + 1, bytes.data() + layout.section_count);
         const auto unknown = Botan::concat<Botan::secure_vector<uint8_t>>(
            Botan::store_be(uint32_t(0x7fffffff)), Botan::store_be(uint32_t(3)), std::array<uint8_t, 3>{1, 2, 3});
         bytes.insert(bytes.end(), unknown.begin(), unknown.end());

         const auto loaded = load(bytes);
         result.test_is_true("key with an unknown section signs validly", verify(sk, sign(loaded)));

         return result;
      }

      Test::Result test_malformed_encodings_are_rejected() {
         Test::Result result("XMSS malformed private key encodings");

         const auto layout = xmss_sk_layout(params());
         const Botan::XMSS_PrivateKey sk(Params, Test::rng());
         const auto bytes = sk.private_key_bits();

         const auto rejects = [&](std::string_view what, const auto& patch) {
            auto patched = bytes;
            patch(patched);
            result.test_throws<Botan::Decoding_Error>(what, [&] { load(patched); });
         };

         rejects("trailing data", [](auto& b) { b.push_back(0); });
         rejects("truncated", [](auto& b) { b.pop_back(); });
         rejects("missing section", [&](auto& b) { Botan::store_be(uint32_t(2), b.data() + layout.section_count); });
         rejects("wrong treetop length", [&](auto& b) {
            Botan::store_be(static_cast<uint32_t>(layout.row_size - 1), b.data() + layout.treetop + sizeof(uint32_t));
         });
         rejects("two treetops", [&](auto& b) {
            Botan::store_be(uint32_t(2), b.data() + layout.section_count);
            const std::vector<uint8_t> section(b.begin() + layout.treetop, b.end());
            b.insert(b.end(), section.begin(), section.end());
         });
         rejects("unknown WOTS+ derivation method", [&](auto& b) { b.at(layout.legacy_end - 1) = 0; });

         return result;
      }

      Test::Result test_subtrees() {
         Test::Result result("XMSS trees with subtrees");

         // Trees higher than 10 store their nodes down to height h - 10 and
         // recompute the subtrees below as needed
         const auto params16 = Botan::XMSS_Parameters::from_id(Botan::XMSS_Parameters::XMSS_SHA2_16_256);
         const auto layout = xmss_sk_layout(params16);
         result.test_u32_eq("subtree height", Botan::Merkle_Treetop::subtree_height(16), 6);

         const Botan::XMSS_PrivateKey sk(params16.oid(), Test::rng());
         auto bytes = sk.private_key_bits();
         result.test_u32_eq("treetop is cached", u32_at(bytes, layout.section_count), 1);
         result.test_sz_eq("treetop holds 2^10 nodes", layout.row_size, 1024 * layout.n);
         result.test_is_true("signature using the subtree of key generation is valid", verify(sk, sign(sk)));

         // Index 63 is the last leaf of the first subtree
         Botan::store_be(uint32_t(63), bytes.data() + layout.leaf_index);
         const auto loaded = load(bytes);
         for(const uint32_t idx : {uint32_t(63), uint32_t(64)}) {
            const auto sig = sign(loaded);
            result.test_u32_eq("signature index", xmss_signature_index(sig), idx);
            result.test_is_true("signature using a recomputed subtree is valid", verify(sk, sig));
         }

         const auto reloaded = load(loaded.private_key_bits());
         const auto sig = sign(reloaded);
         result.test_u32_eq("reloaded key continues at the next index", xmss_signature_index(sig), 65);
         result.test_is_true("signature of reloaded key is valid", verify(sk, sig));

         return result;
      }

   #if defined(BOTAN_TARGET_OS_HAS_THREADS)
      Test::Result test_concurrent_signing() {
         Test::Result result("XMSS concurrent signing with separately loaded keys");

         const Botan::XMSS_PrivateKey sk(Params, Test::rng());
         const auto bytes = sk.private_key_bits();
         const auto legacy = legacy_encoding(bytes);

         // More threads than key objects, so some objects are shared between
         // threads. Half of the objects are loaded from the legacy encoding.
         constexpr size_t key_objects = 4;
         constexpr size_t threads = 8;
         constexpr size_t sigs_per_thread = 20;
         constexpr size_t total_sigs = threads * sigs_per_thread;

         std::vector<std::unique_ptr<Botan::XMSS_PrivateKey>> keys;
         for(size_t i = 0; i != key_objects; ++i) {
            keys.push_back(std::make_unique<Botan::XMSS_PrivateKey>((i % 2 == 0) ? load(bytes) : load_legacy(legacy)));
         }

         const auto thread_message = [](size_t t, size_t i) {
            return std::vector<uint8_t>{static_cast<uint8_t>(t), static_cast<uint8_t>(i)};
         };

         std::vector<std::future<std::vector<std::vector<uint8_t>>>> futures;
         futures.reserve(threads);
         for(size_t t = 0; t != threads; ++t) {
            futures.push_back(std::async(std::launch::async, [&, t]() {
               auto thread_rng = Test::new_rng(Botan::fmt("{} thread {}", result.who(), t));
               Botan::PK_Signer signer(*keys[t % key_objects], *thread_rng, Botan::PK_Signature_Options());
               std::vector<std::vector<uint8_t>> sigs;
               for(size_t i = 0; i != sigs_per_thread; ++i) {
                  sigs.push_back(signer.sign_message(thread_message(t, i), *thread_rng));
               }
               return sigs;
            }));
         }

         Botan::PK_Verifier verifier(sk, Botan::PK_Signature_Options());
         std::set<uint32_t> indices;
         for(size_t t = 0; t != threads; ++t) {
            try {
               const auto sigs = futures[t].get();
               for(size_t i = 0; i != sigs.size(); ++i) {
                  if(!verifier.verify_message(thread_message(t, i), sigs[i])) {
                     result.test_failure(Botan::fmt("signature {} of thread {} is invalid", i, t));
                  }
                  if(!indices.insert(xmss_signature_index(sigs[i])).second) {
                     result.test_failure(Botan::fmt("signature {} of thread {} reuses an index", i, t));
                  }
               }
            } catch(const std::exception& e) {
               result.test_failure(Botan::fmt("thread {} failed", t), e.what());
            }
         }

         result.test_sz_eq("each signature used its own index", indices.size(), total_sigs);
         result.test_is_true("indices are consecutive", !indices.empty() && *indices.rbegin() == total_sigs - 1);
         result.test_opt_u64_eq("all copies share the state", keys[1]->remaining_operations(), 1024 - total_sigs);

         const auto reloaded = load(keys[1]->private_key_bits());
         const auto sig = sign(reloaded);
         result.test_u32_eq("reloaded key continues after all threads", xmss_signature_index(sig), total_sigs);
         result.test_is_true("signature of reloaded key is valid", verify(sk, sig));

         return result;
      }
   #endif

   #if defined(BOTAN_HAS_THREAD_UTILS)
      /**
       * Computing a tree uses the thread pool, whose threads may themselves be
       * signing with the same key. That is the case if the application provides
       * a Work_Executor running on its own threads. Those threads must not wait
       * for a tree being computed elsewhere, which in turn waits for them.
       */
      Test::Result test_signing_within_pool_work() {
         Test::Result result("XMSS signing within thread pool work");

         // A key loaded from the legacy encoding computes its tree when it first signs
         const Botan::XMSS_PrivateKey generated(Params, Test::rng());
         const auto sk = load_legacy(legacy_encoding(generated.private_key_bits()));

         const auto sign_as = [&](size_t t) {
            auto thread_rng = Test::new_rng(Botan::fmt("{} thread {}", result.who(), t));
            Botan::PK_Signer signer(sk, *thread_rng, Botan::PK_Signature_Options());
            return signer.sign_message(std::vector<uint8_t>{static_cast<uint8_t>(t)}, *thread_rng);
         };

         auto& pool = Botan::Thread_Pool::global_instance();
         const size_t workers = pool.worker_count();
         const auto remaining = sk.remaining_operations();

         auto outside = std::async(std::launch::async, sign_as, workers);

         // Once it has reserved its leaf, that thread is computing the tree
         while(sk.remaining_operations() == remaining &&
               outside.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {
            std::this_thread::yield();
         }

         std::vector<Botan::Joining_Future<std::vector<uint8_t>>> in_pool;
         in_pool.reserve(workers);
         for(size_t t = 0; t != workers; ++t) {
            in_pool.push_back(pool.run(sign_as, t));
         }

         Botan::PK_Verifier verifier(sk, Botan::PK_Signature_Options());
         std::set<uint32_t> indices;
         for(size_t t = 0; t != workers + 1; ++t) {
            try {
               const auto sig = (t == workers) ? outside.get() : in_pool[t].get();
               result.test_is_true("signature is valid",
                                   verifier.verify_message(std::vector<uint8_t>{static_cast<uint8_t>(t)}, sig));
               indices.insert(xmss_signature_index(sig));
            } catch(const std::exception& e) {
               result.test_failure(Botan::fmt("thread {} failed", t), e.what());
            }
         }

         result.test_sz_eq("each signature used its own index", indices.size(), workers + 1);

         return result;
      }
   #endif
};

class XMSS_Encoding_Test final : public XMSS_Encoding_Test_Base {
   public:
      std::vector<Test::Result> run() final {
         std::vector<Test::Result> results = {test_current_encoding(),
                                              test_legacy_encoding(),
                                              test_algorithm_identifiers(),
                                              test_root_is_taken_from_encoding(),
                                              test_corrupt_cache_is_discarded(),
                                              test_unknown_sections_are_ignored(),
                                              test_malformed_encodings_are_rejected()};

   #if defined(BOTAN_TARGET_OS_HAS_THREADS)
         results.push_back(test_concurrent_signing());
   #endif

   #if defined(BOTAN_HAS_THREAD_UTILS)
         results.push_back(test_signing_within_pool_work());
   #endif

         return results;
      }
};

/**
 * Separate from XMSS_Encoding_Test, since computing a tree of height 16 is slow.
 */
class XMSS_Subtree_Test final : public XMSS_Encoding_Test_Base {
   public:
      std::vector<Test::Result> run() final {
         if(!Test::run_long_tests()) {
            return {};
         }
         return {test_subtrees()};
      }
};

std::vector<Test::Result> xmss_x509_encoding() {
   auto rng = Test::new_rng(__func__);

   const Botan::XMSS_PrivateKey sk(Botan::XMSS_Parameters::XMSS_SHA2_10_256, *rng);
   const auto pk = sk.public_key();
   const auto raw_pk = pk->raw_public_key_bits();

   return {
      CHECK("SubjectPublicKeyInfo encoding follows RFC 9802",
            [&](auto& result) {
               const auto spki = pk->subject_public_key();

               Botan::AlgorithmIdentifier alg_id;
               std::vector<uint8_t> key_bits;
               Botan::BER_Decoder(spki)
                  .start_sequence()
                  .decode(alg_id)
                  .decode(key_bits, Botan::ASN1_Type::BitString)
                  .end_cons()
                  .verify_end();

               result.test_str_eq("id-alg-xmss-hashsig OID", alg_id.oid().to_string(), "1.3.6.1.5.5.7.6.34");
               result.test_is_true("AlgorithmIdentifier parameters are absent", alg_id.parameters_are_empty());
               result.test_bin_eq("BIT STRING holds the raw public key without ASN.1 wrapping", key_bits, raw_pk);

               const auto loaded = Botan::Public_Key::parse_der(spki);
               result.test_str_eq("reloaded key algorithm", loaded->algo_name(), "XMSS");
               result.test_bin_eq("reloaded key matches", loaded->raw_public_key_bits(), raw_pk);
            }),

      CHECK("Legacy SubjectPublicKeyInfo with draft OID and OCTET STRING wrapping is accepted",
            [&](auto& result) {
               if(!Botan::has_filesystem_impl()) {
                  result.test_note("Skipping due to missing filesystem access");
                  return;
               }

               // The public key of the ISARA test certificate, encoded as specified in
               // draft-vangeest-x509-hash-sigs-03: legacy OID and OCTET STRING wrapped key
               const auto legacy_spki = Botan::PEM_Code::decode_check_label(
                  Test::read_data_file("x509/xmss/xmss_isara_root_legacy_pubkey.pem"), "PUBLIC KEY");

               Botan::AlgorithmIdentifier alg_id;
               std::vector<uint8_t> key_bits;
               Botan::BER_Decoder(legacy_spki)
                  .start_sequence()
                  .decode(alg_id)
                  .decode(key_bits, Botan::ASN1_Type::BitString)
                  .end_cons()
                  .verify_end();
               result.test_str_eq("test data uses the legacy OID", alg_id.oid().to_string(), "0.4.0.127.0.15.1.1.13.0");

               std::vector<uint8_t> wrapped_raw_pk;
               Botan::BER_Decoder(key_bits).decode(wrapped_raw_pk, Botan::ASN1_Type::OctetString).verify_end();

               const auto loaded = Botan::Public_Key::parse_der(legacy_spki);
               result.test_str_eq("legacy key algorithm", loaded->algo_name(), "XMSS");
               result.test_bin_eq(
                  "legacy key matches the OCTET STRING content", loaded->raw_public_key_bits(), wrapped_raw_pk);
               result.test_str_eq("re-encoding a legacy key uses the RFC 9802 OID",
                                  loaded->object_identifier().to_string(),
                                  "1.3.6.1.5.5.7.6.34");
               result.test_bin_eq(
                  "re-encoding a legacy key drops the OCTET STRING wrapper", loaded->public_key_bits(), wrapped_raw_pk);
            }),

      CHECK("Key encoding is selected by the OID",
            [&](auto& result) {
               if(!Botan::has_filesystem_impl()) {
                  result.test_note("Skipping due to missing filesystem access");
                  return;
               }

               // Test data generated by src/scripts/dev_tools/gen_xmss_encoding_testdata.py
               auto read_pem = [](const std::string& file, const std::string& label) {
                  return Botan::PEM_Code::decode_check_label(Test::read_data_file("x509/xmss/" + file), label);
               };
               auto load_pkcs8 = [&](const std::string& file) {
                  return Botan::PKCS8::load_key(read_pem(file, "PRIVATE KEY"));
               };

               // RFC 9802 OID: the SubjectPublicKeyInfo carries the raw public key
               const auto rfc_pk = Botan::Public_Key::parse_der(read_pem("xmss_rfc9802_pubkey.pem", "PUBLIC KEY"));
               result.test_str_eq("RFC 9802 public key algorithm", rfc_pk->algo_name(), "XMSS");
               const auto expected_raw_pk = rfc_pk->raw_public_key_bits();

               result.template test_throws<Botan::Decoding_Error>(
                  "RFC 9802 OID with OCTET STRING wrapped key is rejected", [&] {
                     Botan::Public_Key::parse_der(read_pem("xmss_rfc9802_pubkey_wrapped_invalid.pem", "PUBLIC KEY"));
                  });

               // draft-vangeest OID: the key must be wrapped in an OCTET STRING
               result.template test_throws<Botan::Decoding_Error>("legacy OID with raw key is rejected", [&] {
                  Botan::Public_Key::parse_der(read_pem("xmss_legacy_pubkey_raw_invalid.pem", "PUBLIC KEY"));
               });

               // The private arc OID of Botan versions before 2.13 is not an XMSS key anymore
               result.template test_throws<Botan::Decoding_Error>("pre-2.13 OID is rejected", [&] {
                  Botan::Public_Key::parse_der(read_pem("xmss_unknown_oid_pubkey_invalid.pem", "PUBLIC KEY"));
               });
               result.template test_throws<Botan::Decoding_Error>("constructor rejects a foreign OID", [&] {
                  const Botan::AlgorithmIdentifier foreign("XMSS-draft12", Botan::AlgorithmIdentifier::USE_EMPTY_PARAM);
                  const Botan::XMSS_PublicKey pk_with_foreign_oid(foreign, expected_raw_pk);
               });

               // PKCS #8: under the draft-vangeest OID the payload is the OCTET STRING
               // wrapped legacy private key; RFC 9802 defines no private key format
               const auto legacy_sk = load_pkcs8("xmss_legacy_privkey.pem");
               result.test_str_eq("legacy private key algorithm", legacy_sk->algo_name(), "XMSS");
               result.test_bin_eq("legacy private key matches the public key",
                                  legacy_sk->public_key()->raw_public_key_bits(),
                                  expected_raw_pk);
               result.test_str_eq("re-encoding a legacy private key uses the XMSS-Private-Key OID",
                                  legacy_sk->pkcs8_algorithm_identifier().oid().to_string(),
                                  "1.3.6.1.4.1.25258.1.20");

               result.template test_throws<Botan::Decoding_Error>(
                  "legacy OID with unwrapped private key payload is rejected",
                  [&] { load_pkcs8("xmss_legacy_privkey_raw_invalid.pem"); });

               result.template test_throws<Botan::Decoding_Error>("RFC 9802 OID for a private key is rejected", [&] {
                  load_pkcs8("xmss_rfc9802_privkey_invalid.pem");
               });
            }),
   };
}

BOTAN_REGISTER_TEST("pubkey", "xmss_sign", XMSS_Signature_Tests);
BOTAN_REGISTER_TEST("pubkey", "xmss_verify", XMSS_Signature_Verify_Tests);
BOTAN_REGISTER_TEST("pubkey", "xmss_verify_invalid", XMSS_Signature_Verify_Invalid_Tests);
BOTAN_REGISTER_TEST("pubkey", "xmss_keygen", XMSS_Keygen_Tests);
BOTAN_REGISTER_TEST("pubkey", "xmss_keygen_reference", XMSS_Keygen_Reference_Test);
BOTAN_REGISTER_TEST_FN("pubkey",
                       "xmss_unit_tests",
                       xmss_statefulness,
                       xmss_invalid_signatures,
                       xmss_legacy_private_key,
                       xmss_key_decoding,
                       xmss_wots_derivation_method,
                       xmss_key_identity,
                       xmss_signature_length,
                       xmss_check_key,
                       xmss_fork_safety,
                       xmss_x509_encoding);
BOTAN_REGISTER_TEST("pubkey", "xmss_encoding", XMSS_Encoding_Test);
BOTAN_REGISTER_TEST("pubkey", "xmss_subtrees", XMSS_Subtree_Test);

#endif

}  // namespace

}  // namespace Botan_Tests
