/*
 * Tests for ML-DSA (FIPS 204)
 *
 * (C) 2022-2024 Jack Lloyd
 * (C) 2022 Manuel Glaser, Michael Boric, René Meusel - Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#include "test_rng.h"
#include "tests.h"

#include <map>
#include <memory>
#include <vector>

#if defined(BOTAN_HAS_ML_DSA)
   #include "test_pubkey.h"
   #include <botan/ber_dec.h>
   #include <botan/data_src.h>
   #include <botan/der_enc.h>
   #include <botan/hash.h>
   #include <botan/hex.h>
   #include <botan/ml_dsa.h>
   #include <botan/module_lattice_keys.h>
   #include <botan/pem.h>
   #include <botan/pk_algs.h>
   #include <botan/pk_keys.h>
   #include <botan/pk_options.h>
   #include <botan/pkcs8.h>
   #include <botan/pubkey.h>
   #include <botan/internal/fmt.h>

   #if defined(BOTAN_HAS_X509) && defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)
      #include <botan/pkix_enums.h>
      #include <botan/x509cert.h>
   #endif
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_ML_DSA)

class ML_DSA_Verify_KAT_Tests final : public PK_Signature_Verification_Test {
   public:
      ML_DSA_Verify_KAT_Tests() :
            PK_Signature_Verification_Test("ML-DSA", "pubkey/ml_dsa_verify.vec", "Mode,Key,Msg,Signature,Valid") {}

      bool clear_between_callbacks() const override { return false; }

      std::string default_padding(const VarMap& /*unused*/) const override { return "Pure"; }

      std::unique_ptr<Botan::Public_Key> load_public_key(const VarMap& vars) override {
         const Botan::ML_DSA_Mode mode(vars.get_req_str("Mode"));
         return std::make_unique<Botan::ML_DSA_PublicKey>(vars.get_req_bin("Key"), mode);
      }
};

BOTAN_REGISTER_TEST("pubkey", "ml_dsa_verify", ML_DSA_Verify_KAT_Tests);

#endif

#if defined(BOTAN_HAS_ML_DSA) && defined(BOTAN_HAS_SHA3)

class ML_DSA_Sign_Edge_Case_Tests final : public Text_Based_Test {
   public:
      ML_DSA_Sign_Edge_Case_Tests() : Text_Based_Test("pubkey/ml_dsa_sign.vec", "Seed,Msg,HashSig") {}

      bool clear_between_callbacks() const override { return false; }

      bool skip_this_test(const std::string& mode, const VarMap& /*vars*/) override {
         return !Botan::ML_DSA_Mode(mode).is_available();
      }

      Test::Result run_one_test(const std::string& mode_name, const VarMap& vars) override {
         Test::Result result(mode_name + " signing edge cases");

         const Botan::ML_DSA_Mode mode(mode_name);
         const auto seed = vars.get_req_bin("Seed");
         const auto msg = vars.get_req_bin("Msg");
         const auto ref_sig_hash = vars.get_req_bin("HashSig");

         const Botan::ML_DSA_PrivateKey priv_key(seed, mode);
         Botan::PK_Signer signer(priv_key, this->rng(), Botan::PK_Signature_Options().with_deterministic_signature());

         auto sha3_256 = Botan::HashFunction::create_or_throw("SHA-3(256)");

         std::vector<uint8_t> signature;
         for(const auto input : message_inputs(msg)) {
            signature = sign_message(signer, input, msg, this->rng(), this->rng());
            result.test_bin_eq(Botan::fmt("generated expected signature hash (message {})", to_string(input)),
                               sha3_256->process(signature),
                               ref_sig_hash);
         }

         const Botan::ML_DSA_PublicKey pub_key(priv_key.public_key_bits(), mode);
         Botan::PK_Verifier verifier(pub_key, Botan::PK_Signature_Options());
         check_verification(result, "signature verifies", verifier, msg, signature, true, this->rng());
         result.test_is_false("modified signature rejected",
                              verifier.verify_message(msg, Test::mutate_vec(signature, this->rng())));

         return result;
      }
};

BOTAN_REGISTER_TEST("pubkey", "ml_dsa_sign", ML_DSA_Sign_Edge_Case_Tests);

#endif

#if defined(BOTAN_HAS_ML_DSA) && defined(BOTAN_HAS_AES) && defined(BOTAN_HAS_SHA3)

template <typename DerivedT>
class ML_DSA_KAT_Tests : public Text_Based_Test {
   public:
      // NOLINTNEXTLINE(*crtp-constructor-accessibility)
      ML_DSA_KAT_Tests() : Text_Based_Test(DerivedT::test_vector, "Seed,Msg,HashPk,HashSk,HashSig", "Sig") {}

      Test::Result run_one_test(const std::string& name, const VarMap& vars) override {
         Test::Result result(name);

         // read input from test file
         const auto ref_seed = vars.get_req_bin("Seed");
         const auto ref_msg = vars.get_req_bin("Msg");
         const auto ref_pk_hash = vars.get_req_bin("HashPk");
         const auto ref_sk_hash = vars.get_req_bin("HashSk");
         const auto ref_sig_hash = vars.get_req_bin("HashSig");
         const auto ref_sig = vars.get_opt_bin("Sig");

         auto sha3_256 = Botan::HashFunction::create_or_throw("SHA-3(256)");

         auto ml_dsa_test_rng = std::make_unique<CTR_DRBG_AES256>(ref_seed);

         const Botan::ML_DSA_PrivateKey priv_key(*ml_dsa_test_rng, DerivedT::mode);

         const auto sk_bytes = priv_key.raw_private_key_bits();
         result.test_bin_eq("generated expected private key hash", sha3_256->process(sk_bytes), ref_sk_hash);

         result.test_bin_eq(
            "generated expected public key hash", sha3_256->process(priv_key.public_key_bits()), ref_pk_hash);

         auto signer = Botan::PK_Signer(priv_key, *ml_dsa_test_rng, DerivedT::sign_param);
         auto signature = signer.sign_message(ref_msg.data(), ref_msg.size(), *ml_dsa_test_rng);

         result.test_bin_eq("generated expected signature hash", sha3_256->process(signature), ref_sig_hash);
         if(!ref_sig.empty()) {
            result.test_bin_eq("generated expected signature", signature, ref_sig);
         }

         const Botan::ML_DSA_PublicKey pub_key(priv_key.public_key_bits(), DerivedT::mode);
         auto verifier = Botan::PK_Verifier(pub_key, Botan::PK_Signature_Options());
         verifier.update(ref_msg.data(), ref_msg.size());
         result.test_is_true("signature verifies", verifier.check_signature(signature.data(), signature.size()));

         // test validating incorrect wrong signature
         auto mutated_signature = Test::mutate_vec(signature, this->rng());
         result.test_is_true("invalid signature rejected",
                             !verifier.check_signature(mutated_signature.data(), mutated_signature.size()));

         verifier.update(ref_msg.data(), ref_msg.size());
         result.test_is_true("signature verifies", verifier.check_signature(signature.data(), signature.size()));

         return result;
      }
};

   // NOLINTNEXTLINE(*-macro-usage)
   #define REGISTER_ML_DSA_KAT_TEST(m, rand)                                          \
      class ML_DSA##m##rand final : public ML_DSA_KAT_Tests<ML_DSA##m##rand> {        \
         public:                                                                      \
            constexpr static auto test_vector = "pubkey/ml-dsa-" #m "_" #rand ".vec"; \
            constexpr static auto mode = Botan::ML_DSA_Mode::ML_DSA_##m;              \
            constexpr static auto sign_param = #rand;                                 \
      };                                                                              \
      BOTAN_REGISTER_TEST("pubkey", "ml_dsa_kat_" #m "_" #rand, ML_DSA##m##rand)

REGISTER_ML_DSA_KAT_TEST(4x4, Deterministic);
REGISTER_ML_DSA_KAT_TEST(6x5, Deterministic);
REGISTER_ML_DSA_KAT_TEST(8x7, Deterministic);
REGISTER_ML_DSA_KAT_TEST(4x4, Randomized);
REGISTER_ML_DSA_KAT_TEST(6x5, Randomized);
REGISTER_ML_DSA_KAT_TEST(8x7, Randomized);

class ML_DSA_Roundtrip_Tests final : public Test {
   public:
      static Test::Result run_roundtrip(
         const char* test_name, Botan::ML_DSA_Mode mode, bool randomized, size_t strength, size_t psid) {
         Test::Result result(test_name);
         if(!mode.is_available()) {
            result.note_missing(mode.to_string());
            return result;
         }

         auto rng = Test::new_rng(test_name);

         const auto sign = [randomized, &rng](const auto& private_key, const auto& msg) {
            const std::string param = (randomized) ? "Randomized" : "Deterministic";
            auto signer = Botan::PK_Signer(private_key, *rng, param);
            return signer.sign_message(msg, *rng);
         };

         const auto verify = [](const auto& public_key, const auto& msg, const auto& signature) {
            auto verifier = Botan::PK_Verifier(public_key, Botan::PK_Signature_Options());
            verifier.update(msg);
            return verifier.check_signature(signature);
         };

         const std::string msg = "The quick brown fox jumps over the lazy dog.";
         const std::vector<uint8_t> msgvec(msg.data(), msg.data() + msg.size());

         const Botan::ML_DSA_PrivateKey priv_key(*rng, mode);
         const Botan::ML_DSA_PublicKey& pub_key = priv_key;

         result.test_sz_eq("key strength", priv_key.estimated_strength(), strength);
         result.test_sz_eq("key length", priv_key.key_length(), psid);
         result.test_sz_eq("key strength", pub_key.estimated_strength(), strength);
         result.test_sz_eq("key length", pub_key.key_length(), psid);

         const auto sig_before_codec = sign(priv_key, msgvec);

         const auto priv_key_encoded = priv_key.private_key_bits();
         const auto pub_key_encoded = priv_key.public_key_bits();

         const Botan::ML_DSA_PrivateKey priv_key_decoded(priv_key_encoded, mode);
         const Botan::ML_DSA_PublicKey pub_key_decoded(pub_key_encoded, mode);

         const auto sig_after_codec = sign(priv_key_decoded, msgvec);

         result.test_is_true("Pubkey: before,   Sig: before", verify(pub_key, msgvec, sig_before_codec));
         result.test_is_true("Pubkey: before,   Sig: after", verify(pub_key, msgvec, sig_after_codec));
         result.test_is_true("Pubkey: after,    Sig: after", verify(pub_key_decoded, msgvec, sig_after_codec));
         result.test_is_true("Pubkey: after,    Sig: before", verify(pub_key_decoded, msgvec, sig_before_codec));
         result.test_is_true("Pubkey: recalc'ed Sig: before", verify(priv_key_decoded, msgvec, sig_before_codec));
         result.test_is_true("Pubkey: recalc'ed Sig: after", verify(priv_key_decoded, msgvec, sig_after_codec));

         auto tampered_msgvec = msgvec;
         tampered_msgvec.front() = 'X';
         result.test_is_true("Pubkey: before,   Broken Sig: before",
                             !verify(pub_key, tampered_msgvec, sig_before_codec));
         result.test_is_true("Pubkey: before,   Broken Sig: after", !verify(pub_key, tampered_msgvec, sig_after_codec));
         result.test_is_true("Pubkey: after,    Broken Sig: after",
                             !verify(pub_key_decoded, tampered_msgvec, sig_after_codec));
         result.test_is_true("Pubkey: after,    Broken Sig: before",
                             !verify(pub_key_decoded, tampered_msgvec, sig_before_codec));
         result.test_is_true("Pubkey: recalc'ed Sig: before",
                             !verify(priv_key_decoded, tampered_msgvec, sig_before_codec));
         result.test_is_true("Pubkey: recalc'ed Sig: after",
                             !verify(priv_key_decoded, tampered_msgvec, sig_after_codec));

         // decoding via generic pk_algs.h
         const auto generic_pubkey_decoded = Botan::load_public_key(pub_key.algorithm_identifier(), pub_key_encoded);
         const auto generic_privkey_decoded =
            Botan::load_private_key(priv_key.algorithm_identifier(), priv_key_encoded);

         result.test_not_null("generic pubkey", generic_pubkey_decoded);
         result.test_not_null("generic privkey", generic_privkey_decoded);

         const auto sig_after_generic_codec = sign(*generic_privkey_decoded, msgvec);

         result.test_is_true("verification with generic public key",
                             verify(*generic_pubkey_decoded, msgvec, sig_before_codec));
         result.test_is_true("verification of signature with generic private key",
                             verify(*generic_pubkey_decoded, msgvec, sig_after_generic_codec));
         result.test_is_true("verification with generic private key",
                             verify(*generic_privkey_decoded, msgvec, sig_before_codec));

         return result;
      }

      std::vector<Test::Result> run() override {
         return {
            run_roundtrip("ML-DSA_4x4", Botan::ML_DSA_Mode::ML_DSA_4x4, false, 128, 44),
            run_roundtrip("ML-DSA_6x5", Botan::ML_DSA_Mode::ML_DSA_6x5, false, 192, 65),
            run_roundtrip("ML-DSA_8x7", Botan::ML_DSA_Mode::ML_DSA_8x7, false, 256, 87),
            run_roundtrip("ML-DSA_4x4_Randomized", Botan::ML_DSA_Mode::ML_DSA_4x4, true, 128, 44),
            run_roundtrip("ML-DSA_6x5_Randomized", Botan::ML_DSA_Mode::ML_DSA_6x5, true, 192, 65),
            run_roundtrip("ML-DSA_8x7_Randomized", Botan::ML_DSA_Mode::ML_DSA_8x7, true, 256, 87),
         };
      }
};

BOTAN_REGISTER_TEST("pubkey", "ml_dsa_roundtrips", ML_DSA_Roundtrip_Tests);

/*
* The "salt" option names the size of the randomness drawn during hedged
* signing, which differs between ML-DSA (32 byte rnd) and Dilithium round 3
* (the full 64 byte rho')
*/
class ML_DSA_Salt_Size_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("ML-DSA salt size option");

         const auto check =
            [&](const std::string& algo, const std::string& mode, size_t expected_salt, size_t wrong_salt) {
               std::unique_ptr<Botan::Private_Key> key;
               try {
                  key = Botan::create_private_key(algo, this->rng(), mode);
               } catch(const Botan::Lookup_Error&) {
                  /*ignore*/
               } catch(const Botan::Not_Implemented&) {
                  /*ignore*/
               }

               if(key == nullptr) {
                  result.test_note("Skipping " + mode + " - not available");
                  return;
               }

               const auto pub = key->public_key();
               const std::vector<uint8_t> msg = {0x61, 0x62, 0x63};

               result.test_no_throw(mode + " accepts its randomness size as salt", [&] {
                  Botan::PK_Signer signer(
                     *key, this->rng(), Botan::PK_Signature_Options().with_salt_size(expected_salt));
                  Botan::PK_Verifier verifier(*pub, Botan::PK_Signature_Options().with_salt_size(expected_salt));
                  result.test_is_true(mode + " sign/verify",
                                      verifier.verify_message(msg, signer.sign_message(msg, this->rng())));
               });

               result.test_throws(mode + " rejects another salt size", [&] {
                  const Botan::PK_Signer signer(
                     *key, this->rng(), Botan::PK_Signature_Options().with_salt_size(wrong_salt));
               });

               result.test_throws(mode + " rejects a salt when deterministic", [&] {
                  const Botan::PK_Signer signer(
                     *key,
                     this->rng(),
                     Botan::PK_Signature_Options().with_salt_size(expected_salt).with_deterministic_signature());
               });
            };

         check("ML-DSA", "ML-DSA-4x4", 32, 64);
         // TODO(Botan4) remove this when Dilithium R3 is dropped
         check("Dilithium", "Dilithium-4x4-r3", 64, 32);

         return {result};
      }
};

BOTAN_REGISTER_TEST("pubkey", "ml_dsa_salt_size", ML_DSA_Salt_Size_Tests);

class ML_DSA_Keygen_Tests final : public PK_Key_Generation_Test {
   public:
      std::vector<std::string> keygen_params() const override { return {"ML-DSA-4x4", "ML-DSA-6x5", "ML-DSA-8x7"}; }

      std::string algo_name() const override { return "ML-DSA"; }

      std::unique_ptr<Botan::Public_Key> public_key_from_raw(std::string_view keygen_params,
                                                             std::string_view /* provider */,
                                                             std::span<const uint8_t> raw_pk) const override {
         return std::make_unique<Botan::ML_DSA_PublicKey>(raw_pk, Botan::ML_DSA_Mode(keygen_params));
      }
};

BOTAN_REGISTER_TEST("pubkey", "ml_dsa_keygen", ML_DSA_Keygen_Tests);

   #if defined(BOTAN_HAS_X509) && defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)

class ML_DSA_Certificate_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> result_vec;

         const std::vector<std::string> cert_file_names = {
            "mldsa44_rfc9881.pem.crt", "mldsa65_rfc9881.pem.crt", "mldsa87_rfc9881.pem.crt"};

         for(const auto& cert_file : cert_file_names) {
            Botan::DataSource_Stream in(Test::data_file("x509/mldsa/" + cert_file));
            const Botan::X509_Certificate cert(in);
            Test::Result this_result(cert_file);
            const auto ver_res = cert.verify_signature(*cert.subject_public_key());
            this_result.test_is_true("signature of certificate verifies",
                                     ver_res.first == Botan::Certificate_Status_Code::OK);
            result_vec.push_back(this_result);
         }
         return result_vec;
      }
};

BOTAN_REGISTER_TEST("pubkey", "ml_dsa_certificate", ML_DSA_Certificate_Tests);

   #endif

#endif

#if defined(BOTAN_HAS_ML_DSA)

/**
 * The application context string of FIPS 204 (Algorithm 2 line 10, Algorithm 3
 * line 5), passed via PK_Signature_Options::with_context().
 */
class ML_DSA_Context_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override { return {test_ml_dsa_context()}; }

   private:
      static Test::Result test_ml_dsa_context() {
         Test::Result result("ML-DSA signature context");
         const auto mode = Botan::ML_DSA_Mode(Botan::ML_DSA_Mode::ML_DSA_4x4);
         if(!mode.is_available()) {
            result.note_missing(mode.to_string());
            return result;
         }
         auto rng = Test::new_rng("ML-DSA signature context");

         const std::string msg = "The quick brown fox jumps over the lazy dog.";
         const std::vector<uint8_t> msgvec(msg.data(), msg.data() + msg.size());

         const Botan::ML_DSA_PrivateKey priv_key(*rng, mode);
         const auto pub_key = priv_key.public_key();

         auto sign = [&](const Botan::PK_Signature_Options& options) {
            Botan::PK_Signer signer(priv_key, *rng, options);
            return signer.sign_message(msgvec, *rng);
         };
         auto verify = [&](const Botan::PK_Signature_Options& options, const std::vector<uint8_t>& signature) {
            Botan::PK_Verifier verifier(*pub_key, options);
            return verifier.verify_message(msgvec, signature);
         };

         const auto ctx_a = Botan::PK_Signature_Options().with_context("application A");
         const auto ctx_b = Botan::PK_Signature_Options().with_context("application B");
         const auto no_ctx = Botan::PK_Signature_Options();
         const auto empty_ctx = Botan::PK_Signature_Options().with_context(std::span<const uint8_t>{});

         const auto sig_a = sign(ctx_a);
         result.test_is_true("verifies with the same context", verify(ctx_a, sig_a));
         result.test_is_false("fails with a different context", verify(ctx_b, sig_a));
         result.test_is_false("fails without the context", verify(no_ctx, sig_a));

         const auto sig_none = sign(no_ctx);
         result.test_is_true("no context verifies without context", verify(no_ctx, sig_none));
         result.test_is_true("no context equals the empty context", verify(empty_ctx, sig_none));
         result.test_is_false("no context fails with a context", verify(ctx_a, sig_none));

         const auto det = Botan::PK_Signature_Options().with_context("application A").with_deterministic_signature();
         const auto sig_det1 = sign(det);
         const auto sig_det2 = sign(det);
         result.test_bin_eq("deterministic signature with context is stable", sig_det1, sig_det2);
         result.test_is_true("deterministic signature with context verifies", verify(ctx_a, sig_det1));

         const std::vector<uint8_t> max_ctx(255, 0x42);
         result.test_no_throw("a 255-byte context is accepted", [&] {
            const auto sig = sign(Botan::PK_Signature_Options().with_context(max_ctx));
            result.test_is_true("255-byte context verifies",
                                verify(Botan::PK_Signature_Options().with_context(max_ctx), sig));
         });
         const std::vector<uint8_t> too_long_ctx(256, 0x42);
         result.test_throws<Botan::Invalid_Argument>("a 256-byte context is rejected when signing", [&] {
            const Botan::PK_Signer signer(priv_key, *rng, Botan::PK_Signature_Options().with_context(too_long_ctx));
         });
         result.test_throws<Botan::Invalid_Argument>("a 256-byte context is rejected when verifying", [&] {
            const Botan::PK_Verifier verifier(*pub_key, Botan::PK_Signature_Options().with_context(too_long_ctx));
         });

         return result;
      }
};

BOTAN_REGISTER_TEST("pubkey", "ml_dsa_context", ML_DSA_Context_Tests);

class ML_DSA_Key_Validation_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         return {ml_dsa_expanded_private_key(),
                 ml_dsa_seed(),
                 ml_dsa_algorithm_identifier_parameters(),
                 ml_dsa_signer_option_validation()};
      }

   private:
      static Test::Result ml_dsa_expanded_private_key() {
         Test::Result result("ML-DSA expanded private key validation");

         const Botan::ML_DSA_Mode mode(Botan::ML_DSA_Mode::ML_DSA_6x5);
         if(!mode.is_available()) {
            result.note_missing(mode.to_string());
            return result;
         }

         auto rng = Test::new_rng(__func__);
         const Botan::ML_DSA_PrivateKey sk(*rng, mode);
         const auto sk_bits = sk.formatted_raw_private_key_bits(Botan::MlPrivateKeyFormat::Expanded);
         const auto pk_bits = sk.public_key_bits();

         // Layout: rho (32) || K (32) || tr (64) || s1 || s2 || t0
         // ML-DSA-65 has k = 6, l = 5, eta = 4: s1 and s2 take 128 bytes
         // per polynomial, t0 takes 416 bytes per polynomial.
         constexpr size_t tr_offset = 64;
         constexpr size_t s1_offset = 128;
         constexpr size_t t0_offset = s1_offset + (5 + 6) * 128;
         result.test_sz_eq("private key length", sk_bits.size(), t0_offset + 6 * 416);

         {
            const Botan::ML_DSA_PrivateKey loaded(sk_bits, mode);
            result.test_is_true("valid key passes weak check", loaded.check_key(*rng, false));
            result.test_is_true("valid key passes strong check", loaded.check_key(*rng, true));
         }

         // Any 13 bit value is a valid t0 coefficient, so a corrupted t0 is only
         // detectable by recomputing it from (rho, s1, s2)
         result.test_throws<Botan::Decoding_Error>("corrupted first byte of t0", [&] {
            auto corrupted = sk_bits;
            corrupted[t0_offset] ^= 0x01;
            Botan::ML_DSA_PrivateKey(corrupted, mode);
         });

         result.test_throws<Botan::Decoding_Error>("corrupted last byte of t0", [&] {
            auto corrupted = sk_bits;
            corrupted.back() ^= 0x80;
            Botan::ML_DSA_PrivateKey(corrupted, mode);
         });

         result.test_throws<Botan::Decoding_Error>("corrupted tr", [&] {
            auto corrupted = sk_bits;
            corrupted[tr_offset] ^= 0x01;
            Botan::ML_DSA_PrivateKey(corrupted, mode);
         });

         result.test_throws<Botan::Decoding_Error>("out of range s1 coefficient", [&] {
            auto corrupted = sk_bits;
            corrupted[s1_offset] = 0xFF;  // eta = 4 uses 4 bits per coefficient; 0xF is out of range
            Botan::ML_DSA_PrivateKey(corrupted, mode);
         });

         result.test_throws<Botan::Decoding_Error>("truncated private key", [&] {
            auto truncated = sk_bits;
            truncated.pop_back();
            Botan::ML_DSA_PrivateKey(truncated, mode);
         });

         result.test_throws<Botan::Decoding_Error>("truncated public key", [&] {
            auto truncated = pk_bits;
            truncated.pop_back();
            Botan::ML_DSA_PublicKey(truncated, mode);
         });

         result.test_throws<Botan::Decoding_Error>("empty public key",
                                                   [&] { Botan::ML_DSA_PublicKey(std::vector<uint8_t>(), mode); });

         return result;
      }

      static Test::Result ml_dsa_seed() {
         Test::Result result("ML-DSA private key seed validation");

         const Botan::ML_DSA_Mode mode(Botan::ML_DSA_Mode::ML_DSA_6x5);
         if(!mode.is_available()) {
            result.note_missing(mode.to_string());
            return result;
         }

         for(const size_t len : {size_t(0), size_t(31), size_t(33), size_t(64)}) {
            result.test_throws<Botan::Decoding_Error>("seed of " + std::to_string(len) + " bytes", [&] {
               Botan::ML_DSA_PrivateKey(std::vector<uint8_t>(len), mode);
            });
         }

         return result;
      }

      static Test::Result ml_dsa_algorithm_identifier_parameters() {
         Test::Result result("ML-DSA AlgorithmIdentifier parameter validation ordering");

         const std::vector<uint8_t> truncated_bits = {0x00};
         const std::vector<uint8_t> der_int_zero = {0x02, 0x01, 0x00};

         for(const Botan::ML_DSA_Mode mode :
             {Botan::ML_DSA_Mode::ML_DSA_4x4, Botan::ML_DSA_Mode::ML_DSA_6x5, Botan::ML_DSA_Mode::ML_DSA_8x7}) {
            if(!mode.is_available()) {
               result.note_missing(mode.to_string());
               continue;
            }

            const Botan::AlgorithmIdentifier alg_null(mode.object_identifier(),
                                                      Botan::AlgorithmIdentifier::USE_NULL_PARAM);
            const Botan::AlgorithmIdentifier alg_extra(mode.object_identifier(), der_int_zero);

            // Parameters must be rejected before attempting to decode key bits.
            result.test_throws<Botan::Decoding_Error>(
               mode.to_string() + " public key with DER NULL params fails before key decode",
               "Unexpected parameters for ML-DSA/Dilithium public key",
               [&] { static_cast<void>(Botan::ML_DSA_PublicKey(alg_null, truncated_bits)); });

            result.test_throws<Botan::Decoding_Error>(
               mode.to_string() + " private key with DER NULL params fails before key decode",
               "Unexpected parameters for ML-DSA/Dilithium private key",
               [&] { static_cast<void>(Botan::ML_DSA_PrivateKey(alg_null, truncated_bits)); });

            result.test_throws<Botan::Decoding_Error>(
               mode.to_string() + " public key with non-empty params fails before key decode",
               "Unexpected parameters for ML-DSA/Dilithium public key",
               [&] { static_cast<void>(Botan::ML_DSA_PublicKey(alg_extra, truncated_bits)); });

            result.test_throws<Botan::Decoding_Error>(
               mode.to_string() + " private key with non-empty params fails before key decode",
               "Unexpected parameters for ML-DSA/Dilithium private key",
               [&] { static_cast<void>(Botan::ML_DSA_PrivateKey(alg_extra, truncated_bits)); });
         }

         const Botan::ML_DSA_Mode mode(Botan::ML_DSA_Mode::ML_DSA_8x7);
         if(mode.is_available()) {
            auto rng = Test::new_rng(__func__);
            const Botan::ML_DSA_PrivateKey sk(*rng, mode);
            const Botan::ML_DSA_PublicKey pk_from_alg(sk.algorithm_identifier(), sk.public_key_bits());
            const Botan::ML_DSA_PrivateKey sk_from_alg(sk.algorithm_identifier(), sk.private_key_bits());
            result.test_bin_eq(
               "empty params public key round-trips", pk_from_alg.public_key_bits(), sk.public_key_bits());
            result.test_bin_eq(
               "empty params private key round-trips", sk_from_alg.public_key_bits(), sk.public_key_bits());
         }

         return result;
      }

      static Test::Result ml_dsa_signer_option_validation() {
         Test::Result result("ML-DSA signer option validation");

         const Botan::ML_DSA_Mode mode(Botan::ML_DSA_Mode::ML_DSA_8x7);
         if(!mode.is_available()) {
            result.note_missing(mode.to_string());
            return result;
         }

         auto rng = Test::new_rng(__func__);
         const Botan::ML_DSA_PrivateKey sk(*rng, mode);
         const auto pk = sk.public_key();

         const std::vector<uint8_t> ctx256(256, 0x42);
         result.test_throws<Botan::Invalid_Argument>(
            "PK_Signer rejects >255-byte context immediately", "ML-DSA context must not exceed 255 bytes", [&] {
               const Botan::PK_Signer signer(sk, *rng, Botan::PK_Signature_Options().with_context(ctx256));
            });

         result.test_throws<Botan::Invalid_Argument>(
            "PK_Signer rejects invalid salt_size immediately", "ML-DSA-8x7 can only be used with a 32 byte salt", [&] {
               const Botan::PK_Signer signer(sk, *rng, Botan::PK_Signature_Options().with_salt_size(16));
            });

         result.test_throws<Botan::Invalid_Argument>(
            "PK_Signer rejects salt_size with deterministic signature",
            "Dilithium cannot support a salt while also being deterministic",
            [&] {
               const Botan::PK_Signer signer(
                  sk, *rng, Botan::PK_Signature_Options().with_salt_size(32).with_deterministic_signature());
            });

         const std::vector<uint8_t> ctx255(255, 0x42);
         const std::vector<uint8_t> msg = {0x43, 0x4E, 0x53, 0x41, 0x32};
         const auto valid_opts = Botan::PK_Signature_Options().with_context(ctx255).with_deterministic_signature();
         Botan::PK_Signer signer(sk, *rng, valid_opts);
         Botan::PK_Verifier verifier(*pk, valid_opts);
         result.test_is_true("valid 255-byte context signs and verifies",
                             verifier.verify_message(msg, signer.sign_message(msg, *rng)));

         return result;
      }
};

BOTAN_REGISTER_TEST("pubkey", "ml_dsa_key_validation", ML_DSA_Key_Validation_Tests);

/**
 * Tests the private key format handling (Module_Lattice_PrivateKey interface)
 * with freshly generated keys for all available modes.
 */
class ML_DSA_Privkey_Format_Tests final : public Test {
   public:
      static Test::Result run_ml_dsa(const char* test_name, Botan::ML_DSA_Mode mode) {
         Test::Result result(test_name);
         if(!mode.is_available()) {
            result.note_missing(mode.to_string());
            return result;
         }
         using Botan::MlPrivateKeyFormat;
         auto rng = Test::new_rng(test_name);

         const Botan::ML_DSA_PrivateKey priv_key(*rng, mode);
         const Botan::Private_Key* generic_key = &priv_key;
         result.test_not_null("ML-DSA key is an ML private key",
                              dynamic_cast<const Botan::Module_Lattice_PrivateKey*>(generic_key));
         result.test_enum_eq(
            "generated ML-DSA key has format Seed", priv_key.private_key_format(), MlPrivateKeyFormat::Seed);

         const auto seed = priv_key.formatted_raw_private_key_bits(MlPrivateKeyFormat::Seed);
         result.test_sz_eq("seed has 32 bytes", seed.size(), 32);
         result.test_bin_eq("raw_private_key_bits() of a Seed key is the seed", priv_key.raw_private_key_bits(), seed);
         result.test_throws<Botan::Encoding_Error>(
            "no raw encoding of Both", [&] { priv_key.formatted_raw_private_key_bits(MlPrivateKeyFormat::Both); });

         const auto pkcs8 = Botan::PKCS8::BER_encode(priv_key);
         Botan::DataSource_Memory pkcs8_source(pkcs8);
         const auto reloaded = Botan::PKCS8::load_key(pkcs8_source);
         result.test_bin_eq("PKCS#8 round trip is byte-identical", Botan::PKCS8::BER_encode(*reloaded), pkcs8);
         const auto* reloaded_ml = dynamic_cast<const Botan::Module_Lattice_PrivateKey*>(reloaded.get());
         if(result.test_not_null("reloaded key is an ML private key", reloaded_ml)) {
            result.test_enum_eq(
               "reloaded key has format Seed", reloaded_ml->private_key_format(), MlPrivateKeyFormat::Seed);
         }

         for(const auto format : {MlPrivateKeyFormat::Seed, MlPrivateKeyFormat::Expanded, MlPrivateKeyFormat::Both}) {
            const auto encoded = priv_key.formatted_private_key_bits(format);
            const Botan::ML_DSA_PrivateKey decoded(encoded, mode);
            result.test_enum_eq("format is retained on decoding", decoded.private_key_format(), format);
            result.test_bin_eq("decoded key re-encodes identically", decoded.private_key_bits(), encoded);
            result.test_bin_eq(
               "decoded key has the same public key", decoded.raw_public_key_bits(), priv_key.raw_public_key_bits());
         }

         // Preserve the key material while replacing DER with valid, noncanonical BER.
         const auto nonminimal_length = [](Botan::secure_vector<uint8_t> encoded) {
            if(encoded[1] < 0x80) {
               // Use long form for a length that fits in short form.
               encoded.insert(encoded.begin() + 1, 0x81);
            } else {
               // Add a leading zero octet to a long-form length.
               ++encoded[1];
               encoded.insert(encoded.begin() + 2, 0x00);
            }
            return encoded;
         };
         const auto reject_ber = [&](const char* description, const Botan::secure_vector<uint8_t>& encoded) {
            result.test_throws<Botan::Decoding_Error>(description,
                                                      [&] { const Botan::ML_DSA_PrivateKey decoded(encoded, mode); });
         };

         reject_ber("seed with nonminimal length rejected",
                    nonminimal_length(priv_key.formatted_private_key_bits(MlPrivateKeyFormat::Seed)));
         reject_ber("expanded key with nonminimal length rejected",
                    nonminimal_length(priv_key.formatted_private_key_bits(MlPrivateKeyFormat::Expanded)));
         reject_ber("both with nonminimal sequence length rejected",
                    nonminimal_length(priv_key.formatted_private_key_bits(MlPrivateKeyFormat::Both)));

         auto encoded_seed = priv_key.formatted_private_key_bits(MlPrivateKeyFormat::Seed);
         encoded_seed[0] = 0x04;  // The seed in "both" is a universal OCTET STRING.
         const auto encoded_expanded = priv_key.formatted_private_key_bits(MlPrivateKeyFormat::Expanded);
         const auto encode_both = [](const auto& seed_encoding, const auto& expanded_encoding) {
            Botan::secure_vector<uint8_t> encoded;
            Botan::DER_Encoder(encoded)
               .start_sequence()
               .raw_bytes(seed_encoding)
               .raw_bytes(expanded_encoding)
               .end_cons();
            return encoded;
         };

         // A canonical outer SEQUENCE must not hide non-DER encodings of its fields.
         reject_ber("both with nonminimal seed length rejected",
                    encode_both(nonminimal_length(encoded_seed), encoded_expanded));
         reject_ber("both with nonminimal expanded key length rejected",
                    encode_both(encoded_seed, nonminimal_length(encoded_expanded)));

         Botan::secure_vector<uint8_t> indefinite_sequence = {0x30, 0x80};
         indefinite_sequence.insert(indefinite_sequence.end(), encoded_seed.begin(), encoded_seed.end());
         indefinite_sequence.insert(indefinite_sequence.end(), encoded_expanded.begin(), encoded_expanded.end());
         indefinite_sequence.insert(indefinite_sequence.end(), {0x00, 0x00});
         reject_ber("both with indefinite sequence length rejected", indefinite_sequence);

         const auto constructed_string = [](const auto& primitive_encoding) {
            Botan::secure_vector<uint8_t> encoded = {0x24, 0x80};
            encoded.insert(encoded.end(), primitive_encoding.begin(), primitive_encoding.end());
            encoded.insert(encoded.end(), {0x00, 0x00});
            return encoded;
         };
         reject_ber("both with constructed seed rejected",
                    encode_both(constructed_string(encoded_seed), encoded_expanded));
         reject_ber("both with constructed expanded key rejected",
                    encode_both(encoded_seed, constructed_string(encoded_expanded)));

         const auto raw_expanded = priv_key.formatted_raw_private_key_bits(MlPrivateKeyFormat::Expanded);
         const Botan::ML_DSA_PrivateKey from_raw_expanded(raw_expanded, mode);
         result.test_enum_eq("raw expanded key is decoded as Expanded",
                             from_raw_expanded.private_key_format(),
                             MlPrivateKeyFormat::Expanded);
         result.test_bin_eq(
            "raw_private_key_bits() of an Expanded key", from_raw_expanded.raw_private_key_bits(), raw_expanded);
         result.test_bin_eq("private_key_bits() of an Expanded key",
                            from_raw_expanded.private_key_bits(),
                            priv_key.formatted_private_key_bits(MlPrivateKeyFormat::Expanded));
         for(const auto format : {MlPrivateKeyFormat::Seed, MlPrivateKeyFormat::Both}) {
            result.test_throws<Botan::Encoding_Error>("expanded key cannot be encoded with seed (raw)", [&] {
               from_raw_expanded.formatted_raw_private_key_bits(format);
            });
            result.test_throws<Botan::Encoding_Error>("expanded key cannot be encoded with seed",
                                                      [&] { from_raw_expanded.formatted_private_key_bits(format); });
         }

         const Botan::ML_DSA_PrivateKey from_raw_seed(seed, mode);
         result.test_enum_eq(
            "raw seed is decoded as Seed", from_raw_seed.private_key_format(), MlPrivateKeyFormat::Seed);
         result.test_bin_eq("private_key_bits() of a Seed key",
                            from_raw_seed.private_key_bits(),
                            priv_key.formatted_private_key_bits(MlPrivateKeyFormat::Seed));

         const auto another = priv_key.generate_another(*rng);
         const auto* another_ml = dynamic_cast<const Botan::Module_Lattice_PrivateKey*>(another.get());
         if(result.test_not_null("generate_another() yields an ML private key", another_ml)) {
            result.test_enum_eq(
               "generate_another() yields format Seed", another_ml->private_key_format(), MlPrivateKeyFormat::Seed);
         }

         return result;
      }

      std::vector<Test::Result> run() override {
         return {
            run_ml_dsa("ML-DSA_4x4_formats", Botan::ML_DSA_Mode::ML_DSA_4x4),
            run_ml_dsa("ML-DSA_6x5_formats", Botan::ML_DSA_Mode::ML_DSA_6x5),
            run_ml_dsa("ML-DSA_8x7_formats", Botan::ML_DSA_Mode::ML_DSA_8x7),
         };
      }
};

BOTAN_REGISTER_TEST("pubkey", "ml_dsa_private_key_formats", ML_DSA_Privkey_Format_Tests);

#endif

#if defined(BOTAN_HAS_ML_DSA) && defined(BOTAN_HAS_AES) && defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)

class ML_DSA_Privkey_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         using Botan::MlPrivateKeyFormat;

         // Verbatim private key examples from RFC 9881: Appendix C.1 holds
         // valid keys in all three CHOICE formats, all derived from the seed
         // 000102...1e1f; Appendix C.4 holds keys with inconsistent seed
         // and expanded representations that must be rejected.
         struct TestFile {
               std::string filename;
               std::string algo_name;
               bool valid;
               MlPrivateKeyFormat format;
         };

         const std::vector<TestFile> files{
            {"rfc9881_mldsa44_seed.pem", "ML-DSA-4x4", true, MlPrivateKeyFormat::Seed},
            {"rfc9881_mldsa44_expanded.pem", "ML-DSA-4x4", true, MlPrivateKeyFormat::Expanded},
            {"rfc9881_mldsa44_both.pem", "ML-DSA-4x4", true, MlPrivateKeyFormat::Both},
            {"rfc9881_mldsa65_seed.pem", "ML-DSA-6x5", true, MlPrivateKeyFormat::Seed},
            {"rfc9881_mldsa65_expanded.pem", "ML-DSA-6x5", true, MlPrivateKeyFormat::Expanded},
            {"rfc9881_mldsa65_both.pem", "ML-DSA-6x5", true, MlPrivateKeyFormat::Both},
            {"rfc9881_mldsa87_seed.pem", "ML-DSA-8x7", true, MlPrivateKeyFormat::Seed},
            {"rfc9881_mldsa87_expanded.pem", "ML-DSA-8x7", true, MlPrivateKeyFormat::Expanded},
            {"rfc9881_mldsa87_both.pem", "ML-DSA-8x7", true, MlPrivateKeyFormat::Both},
            {"rfc9881_mldsa44_inconsistent_1.pem", "ML-DSA-4x4", false, MlPrivateKeyFormat::Both},
            {"rfc9881_mldsa44_inconsistent_2.pem", "ML-DSA-4x4", false, MlPrivateKeyFormat::Both},
            {"rfc9881_mldsa44_inconsistent_3.pem", "ML-DSA-4x4", false, MlPrivateKeyFormat::Both},
         };
         /* the same seed is used for all valid test vectors in RFC 9881 */
         const auto rfc_seed = Botan::hex_decode("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");

         auto format_suffix = [](MlPrivateKeyFormat format) -> std::string {
            switch(format) {
               case MlPrivateKeyFormat::Seed:
                  return "seed";
               case MlPrivateKeyFormat::Expanded:
                  return "expanded";
               case MlPrivateKeyFormat::Both:
                  return "both";
            }
            throw Test_Error("unknown private key format");
         };

         // The PKCS#8 privateKey field content of the RFC 9881 example key of
         // the given parameter set in the given format.
         auto rfc_private_key_bits = [&](const std::string& algo_name, MlPrivateKeyFormat format) {
            const std::string param_set = algo_name.substr(7, 1) + algo_name.substr(9, 1);  // e.g. "44"
            const std::string filename = "rfc9881_mldsa" + param_set + "_" + format_suffix(format) + ".pem";
            Botan::DataSource_Stream key_source(Test::data_file("pubkey", filename));
            return Botan::PKCS8::load_key(key_source)->private_key_bits();
         };

         std::vector<Test::Result> results;
         std::map<std::string, std::vector<uint8_t>> pubkey_by_mode;

         for(const auto& file : files) {
            Test::Result result("ML-DSA private key " + file.filename);

            std::unique_ptr<Botan::Private_Key> priv_key;
            try {
               Botan::DataSource_Stream key_source(Test::data_file("pubkey", file.filename));
               priv_key = Botan::PKCS8::load_key(key_source);
            } catch(const Botan::Decoding_Error&) {
               result.test_is_true("inconsistent ML-DSA key rejected", !file.valid);
               results.push_back(result);
               continue;
            }
            result.test_is_true("only valid keys are decodable", file.valid);
            if(!file.valid) {
               results.push_back(result);
               continue;
            }

            result.test_str_eq("algorithm name", priv_key->algo_name(), "ML-DSA");
            result.test_str_eq(
               "parameter set", priv_key->algorithm_identifier().oid().to_formatted_string(), file.algo_name);

            const auto* ml_key = dynamic_cast<const Botan::Module_Lattice_PrivateKey*>(priv_key.get());
            if(!result.test_not_null("ML-DSA key is an ML private key", ml_key)) {
               results.push_back(result);
               continue;
            }
            result.test_enum_eq("detected private key format", ml_key->private_key_format(), file.format);

            // The re-encoded PKCS#8 structure must be byte-identical to the RFC example.
            const auto rfc_der =
               Botan::PEM_Code::decode_check_label(Test::read_data_file("pubkey/" + file.filename), "PRIVATE KEY");
            result.test_bin_eq(
               "PKCS#8 re-encoding is identical to the RFC 9881 example", Botan::PKCS8::BER_encode(*priv_key), rfc_der);

            const bool has_seed = file.format != MlPrivateKeyFormat::Expanded;
            if(has_seed) {
               result.test_bin_eq("seed matches the RFC 9881 example seed", priv_key->raw_private_key_bits(), rfc_seed);
               result.test_bin_eq("formatted_raw_private_key_bits(Seed)",
                                  ml_key->formatted_raw_private_key_bits(MlPrivateKeyFormat::Seed),
                                  rfc_seed);
            } else {
               result.test_throws<Botan::Encoding_Error>("no seed available for an expanded-only key", [&] {
                  ml_key->formatted_raw_private_key_bits(MlPrivateKeyFormat::Seed);
               });
               Botan::secure_vector<uint8_t> raw_expanded;
               Botan::BER_Decoder(priv_key->private_key_bits()).decode(raw_expanded, Botan::ASN1_Type::OctetString);
               result.test_bin_eq("raw_private_key_bits() of an expanded-only key is the FIPS 204 key",
                                  priv_key->raw_private_key_bits(),
                                  raw_expanded);
               result.test_bin_eq("formatted_raw_private_key_bits(Expanded)",
                                  ml_key->formatted_raw_private_key_bits(MlPrivateKeyFormat::Expanded),
                                  raw_expanded);
            }
            result.test_throws<Botan::Encoding_Error>(
               "no raw encoding of Both", [&] { ml_key->formatted_raw_private_key_bits(MlPrivateKeyFormat::Both); });

            for(const auto format :
                {MlPrivateKeyFormat::Seed, MlPrivateKeyFormat::Expanded, MlPrivateKeyFormat::Both}) {
               const std::string desc = "formatted_private_key_bits(" + format_suffix(format) + ")";
               if(has_seed || format == MlPrivateKeyFormat::Expanded) {
                  result.test_bin_eq(desc + " matches the RFC 9881 example",
                                     ml_key->formatted_private_key_bits(format),
                                     rfc_private_key_bits(file.algo_name, format));
               } else {
                  result.test_throws<Botan::Encoding_Error>(desc + " fails without seed",
                                                            [&] { ml_key->formatted_private_key_bits(format); });
               }
            }

            std::vector<uint8_t> ref_msg = {0, 1, 2, 4};
            std::vector<uint8_t> rng_seed(48);
            Botan_Tests::CTR_DRBG_AES256 rng(rng_seed);
            auto signer = Botan::PK_Signer(*priv_key, rng, Botan::PK_Signature_Options());
            auto signature = signer.sign_message(ref_msg.data(), ref_msg.size(), rng);

            auto pub_key = priv_key->public_key();
            auto verifier = Botan::PK_Verifier(*pub_key, Botan::PK_Signature_Options());
            verifier.update(ref_msg.data(), ref_msg.size());
            result.test_is_true("signature verifies", verifier.check_signature(signature.data(), signature.size()));

            const auto reencoded_priv_key = Botan::PKCS8::BER_encode(*priv_key);
            Botan::DataSource_Memory reencoded_source(reencoded_priv_key);
            const auto redecoded_priv_key = Botan::PKCS8::load_key(reencoded_source);
            result.test_bin_eq("PKCS#8 encoding roundtrip for private ML-DSA key yields same public key",
                               priv_key->raw_public_key_bits(),
                               redecoded_priv_key->raw_public_key_bits());

            // All formats of one parameter set derive from the same seed and
            // must therefore agree on the public key.
            auto [it, inserted] = pubkey_by_mode.try_emplace(file.algo_name, priv_key->raw_public_key_bits());
            if(!inserted) {
               result.test_bin_eq("public key matches the other formats of " + file.algo_name,
                                  priv_key->raw_public_key_bits(),
                                  it->second);
            }

            results.push_back(result);
         }

         // Legacy raw encodings (not RFC 9881 conforming) must still be accepted
         // and are re-encoded in the corresponding RFC 9881 format.
         for(const auto& [algo_name, mode] : {std::pair{"ML-DSA-4x4", Botan::ML_DSA_Mode::ML_DSA_4x4},
                                              std::pair{"ML-DSA-6x5", Botan::ML_DSA_Mode::ML_DSA_6x5},
                                              std::pair{"ML-DSA-8x7", Botan::ML_DSA_Mode::ML_DSA_8x7}}) {
            Test::Result result(std::string("ML-DSA legacy raw private key encodings ") + algo_name);

            const Botan::ML_DSA_PrivateKey from_raw_seed(rfc_seed, mode);
            result.test_enum_eq(
               "raw seed is decoded as Seed", from_raw_seed.private_key_format(), MlPrivateKeyFormat::Seed);
            result.test_bin_eq("raw seed re-encodes as RFC 9881 seed format",
                               from_raw_seed.private_key_bits(),
                               rfc_private_key_bits(algo_name, MlPrivateKeyFormat::Seed));

            const auto raw_expanded = from_raw_seed.formatted_raw_private_key_bits(MlPrivateKeyFormat::Expanded);
            const Botan::ML_DSA_PrivateKey from_raw_expanded(raw_expanded, mode);
            result.test_enum_eq("raw expanded key is decoded as Expanded",
                                from_raw_expanded.private_key_format(),
                                MlPrivateKeyFormat::Expanded);
            result.test_bin_eq("raw expanded key re-encodes as RFC 9881 expanded format",
                               from_raw_expanded.private_key_bits(),
                               rfc_private_key_bits(algo_name, MlPrivateKeyFormat::Expanded));
            result.test_bin_eq(
               "raw_private_key_bits() of an Expanded key", from_raw_expanded.raw_private_key_bits(), raw_expanded);

            results.push_back(result);
         }

         return results;
      }
};

BOTAN_REGISTER_TEST("pubkey", "ml_dsa_private_key", ML_DSA_Privkey_Tests);

#endif

}  // namespace

}  // namespace Botan_Tests
