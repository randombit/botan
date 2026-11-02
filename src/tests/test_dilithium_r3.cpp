/*
 * Tests for Crystals Dilithium as specified in round 3 of the NIST competition
 * - KAT tests using the KAT vectors from
 *   https://csrc.nist.gov/CSRC/media/Projects/post-quantum-cryptography/documents/round-3/submissions/Dilithium-Round3.zip
 *
 * (C) 2022,2023 Jack Lloyd
 * (C) 2022 Manuel Glaser, Michael Boric, René Meusel - Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

// TODO(Botan4) remove this file when Dilithium R3 is dropped

#include "test_rng.h"
#include "tests.h"

#include <array>
#include <memory>
#include <numeric>
#include <vector>

#if defined(BOTAN_HAS_DILITHIUM) || defined(BOTAN_HAS_DILITHIUM_AES)
   #include "test_pubkey.h"
   #include <botan/hash.h>
   #include <botan/ml_dsa.h>
   #include <botan/module_lattice_keys.h>
   #include <botan/pk_algs.h>
   #include <botan/pk_keys.h>
   #include <botan/pk_options.h>
   #include <botan/pubkey.h>
#endif

namespace Botan_Tests {

namespace {

#if(defined(BOTAN_HAS_DILITHIUM) || defined(BOTAN_HAS_DILITHIUM_AES)) && defined(BOTAN_HAS_CTR_DRBG) && \
   defined(BOTAN_HAS_AES) && defined(BOTAN_HAS_SHA3)

struct Dilithium_R3_KAT_Input {
      std::vector<uint8_t> seed;
      std::vector<uint8_t> msg;
};

/**
 * Generate the inputs of the NIST KATs, which are the same for all parameter sets
 */
std::vector<Dilithium_R3_KAT_Input> dilithium_r3_kat_inputs() {
   std::array<uint8_t, 48> entropy_input{};
   std::iota(entropy_input.begin(), entropy_input.end(), uint8_t(0));
   auto rng = make_pqc_kat_drbg(entropy_input);

   std::vector<Dilithium_R3_KAT_Input> inputs;
   for(size_t count = 0; count != 100; ++count) {
      auto seed = rng->random_vec<std::vector<uint8_t>>(48);
      auto msg = rng->random_vec<std::vector<uint8_t>>(33 * (count + 1));
      inputs.push_back({std::move(seed), std::move(msg)});
   }
   return inputs;
}

template <typename DerivedT>
class Dilithium_R3_KAT_Tests : public Text_Based_Test {
   public:
      // NOLINTNEXTLINE(*crtp-constructor-accessibility)
      Dilithium_R3_KAT_Tests() : Text_Based_Test(DerivedT::test_vector, "Count,HashPk,HashSk,HashSig", "Sig") {}

      Test::Result run_one_test(const std::string& name, const VarMap& vars) override {
         Test::Result result(name);

         // read input from test file
         const auto& [ref_seed, ref_msg] = m_inputs.at(vars.get_req_sz("Count"));
         const auto ref_pk_hash = vars.get_req_bin("HashPk");
         const auto ref_sk_hash = vars.get_req_bin("HashSk");
         const auto ref_sig_hash = vars.get_req_bin("HashSig");
         const auto ref_sig = vars.get_opt_bin("Sig");

         auto sha3_256 = Botan::HashFunction::create_or_throw("SHA-3(256)");

         auto dilithium_test_rng = make_pqc_kat_drbg(ref_seed);

         const Botan::ML_DSA_PrivateKey priv_key(*dilithium_test_rng, DerivedT::mode);

         const auto sk_bytes = priv_key.private_key_bits();
         result.test_bin_eq("generated expected private key hash", sha3_256->process(sk_bytes), ref_sk_hash);

         result.test_bin_eq(
            "generated expected public key hash", sha3_256->process(priv_key.public_key_bits()), ref_pk_hash);

         auto signer = Botan::PK_Signer(priv_key, *dilithium_test_rng, DerivedT::sign_param);
         auto signature = signer.sign_message(ref_msg.data(), ref_msg.size(), *dilithium_test_rng);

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

   private:
      const std::vector<Dilithium_R3_KAT_Input> m_inputs = dilithium_r3_kat_inputs();
};

   // NOLINTNEXTLINE(*-macro-usage)
   #define REGISTER_DILITHIUM_R3_KAT_TEST(m, rand)                                         \
      class DILITHIUM##m##rand final : public Dilithium_R3_KAT_Tests<DILITHIUM##m##rand> { \
         public:                                                                           \
            constexpr static auto test_vector = "pubkey/dilithium_" #m "_" #rand ".vec";   \
            constexpr static auto mode = Botan::ML_DSA_Mode::Dilithium##m;                 \
            constexpr static auto sign_param = #rand;                                      \
      };                                                                                   \
      BOTAN_REGISTER_TEST("pubkey", "dilithium_r3_kat_" #m "_" #rand, DILITHIUM##m##rand)

   #if defined(BOTAN_HAS_DILITHIUM)
REGISTER_DILITHIUM_R3_KAT_TEST(4x4, Deterministic);
REGISTER_DILITHIUM_R3_KAT_TEST(6x5, Deterministic);
REGISTER_DILITHIUM_R3_KAT_TEST(8x7, Deterministic);
REGISTER_DILITHIUM_R3_KAT_TEST(4x4, Randomized);
REGISTER_DILITHIUM_R3_KAT_TEST(6x5, Randomized);
REGISTER_DILITHIUM_R3_KAT_TEST(8x7, Randomized);
   #endif

   #if defined(BOTAN_HAS_DILITHIUM_AES)
REGISTER_DILITHIUM_R3_KAT_TEST(4x4_AES, Deterministic);
REGISTER_DILITHIUM_R3_KAT_TEST(6x5_AES, Deterministic);
REGISTER_DILITHIUM_R3_KAT_TEST(8x7_AES, Deterministic);
REGISTER_DILITHIUM_R3_KAT_TEST(4x4_AES, Randomized);
REGISTER_DILITHIUM_R3_KAT_TEST(6x5_AES, Randomized);
REGISTER_DILITHIUM_R3_KAT_TEST(8x7_AES, Randomized);
   #endif

#endif

#if defined(BOTAN_HAS_DILITHIUM) || defined(BOTAN_HAS_DILITHIUM_AES)

class Dilithium_R3_Roundtrip_Tests final : public Test {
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
            run_roundtrip("Dilithium_4x4_Common", Botan::ML_DSA_Mode::Dilithium4x4, false, 128, 44),
            run_roundtrip("Dilithium_6x5_Common", Botan::ML_DSA_Mode::Dilithium6x5, false, 192, 65),
            run_roundtrip("Dilithium_8x7_Common", Botan::ML_DSA_Mode::Dilithium8x7, false, 256, 87),
            run_roundtrip("Dilithium_4x4_Common_Randomized", Botan::ML_DSA_Mode::Dilithium4x4, true, 128, 44),
            run_roundtrip("Dilithium_6x5_Common_Randomized", Botan::ML_DSA_Mode::Dilithium6x5, true, 192, 65),
            run_roundtrip("Dilithium_8x7_Common_Randomized", Botan::ML_DSA_Mode::Dilithium8x7, true, 256, 87),
            run_roundtrip("Dilithium_4x4_AES", Botan::ML_DSA_Mode::Dilithium4x4_AES, false, 128, 44),
            run_roundtrip("Dilithium_6x5_AES", Botan::ML_DSA_Mode::Dilithium6x5_AES, false, 192, 65),
            run_roundtrip("Dilithium_8x7_AES", Botan::ML_DSA_Mode::Dilithium8x7_AES, false, 256, 87),
            run_roundtrip("Dilithium_4x4_AES_Randomized", Botan::ML_DSA_Mode::Dilithium4x4_AES, true, 128, 44),
            run_roundtrip("Dilithium_6x5_AES_Randomized", Botan::ML_DSA_Mode::Dilithium6x5_AES, true, 192, 65),
            run_roundtrip("Dilithium_8x7_AES_Randomized", Botan::ML_DSA_Mode::Dilithium8x7_AES, true, 256, 87),
         };
      }
};

BOTAN_REGISTER_TEST("pubkey", "dilithium_r3_roundtrips", Dilithium_R3_Roundtrip_Tests);

class Dilithium_R3_Keygen_Tests final : public PK_Key_Generation_Test {
   public:
      std::vector<std::string> keygen_params() const override {
         const std::vector<std::string> all_instances = {
            "Dilithium-4x4-AES-r3",
            "Dilithium-6x5-AES-r3",
            "Dilithium-8x7-AES-r3",
            "Dilithium-4x4-r3",
            "Dilithium-6x5-r3",
            "Dilithium-8x7-r3",
         };

         std::vector<std::string> available_instances;

         for(const auto& mode : all_instances) {
            if(Botan::ML_DSA_Mode(mode).is_available()) {
               available_instances.push_back(mode);
            }
         }
         return available_instances;
      }

      std::string algo_name() const override { return "Dilithium"; }

      std::unique_ptr<Botan::Public_Key> public_key_from_raw(std::string_view keygen_params,
                                                             std::string_view /* provider */,
                                                             std::span<const uint8_t> raw_pk) const override {
         return std::make_unique<Botan::ML_DSA_PublicKey>(raw_pk, Botan::ML_DSA_Mode(keygen_params));
      }
};

BOTAN_REGISTER_TEST("pubkey", "dilithium_r3_keygen", Dilithium_R3_Keygen_Tests);

class Dilithium_R3_Context_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override { return {test_round3_rejects_context()}; }

   private:
      static Test::Result test_round3_rejects_context() {
         Test::Result result("Dilithium round 3 signature context");
         const auto mode = Botan::ML_DSA_Mode(Botan::ML_DSA_Mode::Dilithium4x4);
         if(!mode.is_available()) {
            result.note_missing(mode.to_string());
            return result;
         }
         auto rng = Test::new_rng("Dilithium round 3 signature context");
         const Botan::ML_DSA_PrivateKey priv_key(*rng, mode);
         const auto pub_key = priv_key.public_key();

         result.test_throws<Botan::Invalid_Argument>("round 3 rejects a context when signing", [&] {
            const Botan::PK_Signer signer(priv_key, *rng, Botan::PK_Signature_Options().with_context("ctx"));
         });
         result.test_throws<Botan::Invalid_Argument>("round 3 rejects a context when verifying", [&] {
            const Botan::PK_Verifier verifier(*pub_key, Botan::PK_Signature_Options().with_context("ctx"));
         });
         result.test_no_throw("round 3 without context still works",
                              [&] { const Botan::PK_Signer signer(priv_key, *rng, Botan::PK_Signature_Options()); });

         return result;
      }
};

BOTAN_REGISTER_TEST("pubkey", "dilithium_r3_context", Dilithium_R3_Context_Tests);

class Dilithium_R3_Key_Validation_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override { return {round3_expanded_private_key()}; }

   private:
      static Test::Result round3_expanded_private_key() {
         Test::Result result("Dilithium round 3 expanded private key validation");

         const Botan::ML_DSA_Mode mode(Botan::ML_DSA_Mode::Dilithium6x5);
         if(!mode.is_available()) {
            result.note_missing(mode.to_string());
            return result;
         }

         auto rng = Test::new_rng(__func__);
         const Botan::ML_DSA_PrivateKey sk(*rng, mode);
         const auto sk_bits = sk.private_key_bits();
         const auto pk_bits = sk.public_key_bits();

         // Layout: rho (32) || K (32) || tr (32) || s1 || s2 || t0
         // Dilithium-6x5 has k = 6, l = 5, eta = 4: s1 and s2 take 128 bytes
         // per polynomial, t0 takes 416 bytes per polynomial.
         constexpr size_t tr_offset = 64;
         constexpr size_t s1_offset = 96;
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
};

BOTAN_REGISTER_TEST("pubkey", "dilithium_r3_key_validation", Dilithium_R3_Key_Validation_Tests);

/**
 * Tests the private key format handling (Module_Lattice_PrivateKey interface)
 * with freshly generated keys for all available modes.
 */
class Dilithium_R3_Privkey_Format_Tests final : public Test {
   public:
      static Test::Result run_round3(const char* test_name, Botan::ML_DSA_Mode mode) {
         Test::Result result(test_name);
         if(!mode.is_available()) {
            result.note_missing(mode.to_string());
            return result;
         }
         using Botan::MlPrivateKeyFormat;
         auto rng = Test::new_rng(test_name);

         const Botan::ML_DSA_PrivateKey priv_key(*rng, mode);
         result.test_enum_eq(
            "Dilithium round 3 key has format Expanded", priv_key.private_key_format(), MlPrivateKeyFormat::Expanded);
         const auto expanded = priv_key.private_key_bits();
         result.test_bin_eq("raw_private_key_bits()", priv_key.raw_private_key_bits(), expanded);
         result.test_bin_eq("formatted_raw_private_key_bits(Expanded)",
                            priv_key.formatted_raw_private_key_bits(MlPrivateKeyFormat::Expanded),
                            expanded);
         result.test_bin_eq("formatted_private_key_bits(Expanded)",
                            priv_key.formatted_private_key_bits(MlPrivateKeyFormat::Expanded),
                            expanded);
         for(const auto format : {MlPrivateKeyFormat::Seed, MlPrivateKeyFormat::Both}) {
            result.test_throws<Botan::Encoding_Error>("round 3 key supports only Expanded (raw)",
                                                      [&] { priv_key.formatted_raw_private_key_bits(format); });
            result.test_throws<Botan::Encoding_Error>("round 3 key supports only Expanded",
                                                      [&] { priv_key.formatted_private_key_bits(format); });
         }
         const Botan::ML_DSA_PrivateKey decoded(expanded, mode);
         result.test_enum_eq(
            "decoded round 3 key has format Expanded", decoded.private_key_format(), MlPrivateKeyFormat::Expanded);
         result.test_bin_eq("decoded round 3 key re-encodes identically", decoded.private_key_bits(), expanded);

         return result;
      }

      std::vector<Test::Result> run() override {
         return {
            run_round3("Dilithium_4x4_formats", Botan::ML_DSA_Mode::Dilithium4x4),
            run_round3("Dilithium_6x5_formats", Botan::ML_DSA_Mode::Dilithium6x5),
            run_round3("Dilithium_8x7_formats", Botan::ML_DSA_Mode::Dilithium8x7),
            run_round3("Dilithium_4x4_AES_formats", Botan::ML_DSA_Mode::Dilithium4x4_AES),
            run_round3("Dilithium_6x5_AES_formats", Botan::ML_DSA_Mode::Dilithium6x5_AES),
            run_round3("Dilithium_8x7_AES_formats", Botan::ML_DSA_Mode::Dilithium8x7_AES),
         };
      }
};

BOTAN_REGISTER_TEST("pubkey", "dilithium_r3_private_key_formats", Dilithium_R3_Privkey_Format_Tests);

#endif

}  // namespace

}  // namespace Botan_Tests
