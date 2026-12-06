/*
 * Tests for Kyber as specified in round 3 of the NIST competition
 * - simple roundtrip test
 * - KAT tests using the KAT vectors from
 *   https://csrc.nist.gov/CSRC/media/Projects/post-quantum-cryptography/documents/round-3/submissions/Kyber-Round3.zip
 *
 * (C) 2021-2024 Jack Lloyd
 * (C) 2021-2022 Manuel Glaser and Michael Boric, Rohde & Schwarz Cybersecurity
 * (C) 2021-2022 René Meusel and Hannes Rantzsch, neXenio GmbH
 * (C) 2023-2024 René Meusel, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

// TODO(Botan4) remove this file when Kyber R3 is dropped

#include "test_pubkey_pqc.h"
#include "test_rng.h"
#include "tests.h"

#if defined(BOTAN_HAS_KYBER) || defined(BOTAN_HAS_KYBER_90S)
   #include "test_pubkey.h"
   #include <botan/hash.h>
   #include <botan/hex.h>
   #include <botan/ml_kem.h>
   #include <botan/module_lattice_keys.h>
   #include <botan/pubkey.h>
   #include <botan/internal/concat_util.h>
   #include <iterator>
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_KYBER) || defined(BOTAN_HAS_KYBER_90S)

class Kyber_R3_Roundtrip_Tests final : public Test {
   public:
      static Test::Result run_roundtrip_test(const char* test_name,
                                             Botan::ML_KEM_Mode mode,
                                             size_t strength,
                                             size_t psid) {
         Test::Result result(test_name);

         if(!mode.is_available()) {
            result.note_missing(mode.to_string());
            return result;
         }

         auto rng = Test::new_rng(test_name);

         const std::vector<uint8_t> empty_salt;

         // Alice
         const Botan::ML_KEM_PrivateKey priv_key(*rng, mode);
         const auto pub_key = priv_key.public_key();

         result.test_sz_eq("estimated strength private", priv_key.estimated_strength(), strength);
         result.test_sz_eq("estimated strength public", pub_key->estimated_strength(), strength);
         result.test_sz_eq("canonical parameter set identifier", priv_key.key_length(), psid);
         result.test_sz_eq("canonical parameter set identifier", pub_key->key_length(), psid);
         result.test_str_eq("algorithm name", priv_key.algo_name(), "Kyber");

         // Serialize
         const auto priv_key_bits = priv_key.private_key_bits();
         const auto pub_key_bits = pub_key->public_key_bits();

         // Bob (reading from serialized public key)
         const Botan::ML_KEM_PublicKey alice_pub_key(pub_key_bits, mode);
         auto enc = Botan::PK_KEM_Encryptor(alice_pub_key, "Raw", "base");
         const auto kem_result = enc.encrypt(*rng);

         // Alice (reading from serialized private key)
         const Botan::ML_KEM_PrivateKey alice_priv_key(priv_key_bits, mode);
         auto dec = Botan::PK_KEM_Decryptor(alice_priv_key, *rng, "Raw", "base");
         const auto key_alice = dec.decrypt(kem_result.encapsulated_shared_key(), 0 /* no KDF */, empty_salt);
         result.test_bin_eq("shared secrets are equal", key_alice, kem_result.shared_key());

         //
         // negative tests
         //

         // Broken cipher_text from Alice (wrong length)
         result.test_throws("fail to read cipher_text", "Kyber: unexpected ciphertext length", [&] {
            auto short_cipher_text = kem_result.encapsulated_shared_key();
            short_cipher_text.pop_back();
            dec.decrypt(short_cipher_text, 0, empty_salt);
         });

         // Invalid cipher_text from Alice
         Botan::secure_vector<uint8_t> reverse_cipher_text;
         std::copy(kem_result.encapsulated_shared_key().crbegin(),
                   kem_result.encapsulated_shared_key().crend(),
                   std::back_inserter(reverse_cipher_text));
         const auto key_alice_rev = dec.decrypt(reverse_cipher_text, 0, empty_salt);
         result.test_is_true("shared secrets are not equal", key_alice != key_alice_rev);

         // Try to decrypt the valid ciphertext again
         const auto key_alice_try2 = dec.decrypt(kem_result.encapsulated_shared_key(), 0 /* no KDF */, empty_salt);
         result.test_bin_eq("shared secrets are equal", key_alice_try2, kem_result.shared_key());

         return result;
      }

      std::vector<Test::Result> run() override {
         return {
            run_roundtrip_test("Kyber512_90s API", Botan::ML_KEM_Mode::Kyber512_90s, 128, 512),
            run_roundtrip_test("Kyber768_90s API", Botan::ML_KEM_Mode::Kyber768_90s, 192, 768),
            run_roundtrip_test("Kyber1024_90s API", Botan::ML_KEM_Mode::Kyber1024_90s, 256, 1024),
            run_roundtrip_test("Kyber512 API", Botan::ML_KEM_Mode::Kyber512_R3, 128, 512),
            run_roundtrip_test("Kyber768 API", Botan::ML_KEM_Mode::Kyber768_R3, 192, 768),
            run_roundtrip_test("Kyber1024 API", Botan::ML_KEM_Mode::Kyber1024_R3, 256, 1024),
         };
      }
};

BOTAN_REGISTER_TEST("pubkey", "kyber_r3_pairwise", Kyber_R3_Roundtrip_Tests);

class Kyber_R3_KAT_Tests final : public PK_PQC_KEM_KAT_Test {
   public:
      Kyber_R3_KAT_Tests() : PK_PQC_KEM_KAT_Test("Kyber", "pubkey/kyber_r3_kat.vec") {}

   private:
      Botan::ML_KEM_Mode get_mode(const std::string& mode) const { return Botan::ML_KEM_Mode(mode); }

      bool is_available(const std::string& mode) const final { return get_mode(mode).is_available(); }

      std::vector<uint8_t> map_value(const std::string& mode,
                                     std::span<const uint8_t> value,
                                     VarType var_type) const final {
         if(var_type == VarType::SharedSecret) {
            return {value.begin(), value.end()};
         }

         // We use different hash functions for Kyber 90s, as those are
         // consistent with the algorithm requirements of the implementations.
         const std::string_view hash_name = get_mode(mode).is_90s() ? "SHA-256" : "SHAKE-256(128)";

         auto hash = Botan::HashFunction::create_or_throw(hash_name);
         const auto digest = hash->process(value);
         return {digest.begin(), digest.begin() + 16};
      }

      Fixed_Output_RNG rng_for_keygen(const std::string& /*mode*/, Botan::RandomNumberGenerator& rng) const final {
         const auto seed = rng.random_vec(32);
         const auto z = rng.random_vec(32);
         return Fixed_Output_RNG(Botan::concat(seed, z));
      }

      Fixed_Output_RNG rng_for_encapsulation(const std::string& /*mode*/,
                                             Botan::RandomNumberGenerator& rng) const final {
         return Fixed_Output_RNG(rng.random_vec(32));
      }
};

BOTAN_REGISTER_TEST("pubkey", "kyber_r3_kat", Kyber_R3_KAT_Tests);

class Kyber_R3_Encoding_Test final : public Text_Based_Test {
   public:
      Kyber_R3_Encoding_Test() : Text_Based_Test("pubkey/kyber_r3_encodings.vec", "PrivateRaw,PublicRaw", "Error") {}

      bool skip_this_test(const std::string& algo_name, const VarMap& /*vars*/) override {
         return !Botan::ML_KEM_Mode(algo_name).is_available();
      }

      Test::Result run_one_test(const std::string& algo_name, const VarMap& vars) override {
         Test::Result result("kyber_r3_encodings");

         const auto mode = Botan::ML_KEM_Mode(algo_name);
         const auto pk_raw = Botan::hex_decode(vars.get_req_str("PublicRaw"));
         const auto sk_raw = Botan::hex_decode_locked(vars.get_req_str("PrivateRaw"));
         const auto error = vars.get_opt_str("Error", "");

         if(!error.empty()) {
            // negative tests
            result.test_throws("failing decoding", error, [&] {
               if(!sk_raw.empty()) {
                  Botan::ML_KEM_PrivateKey(sk_raw, mode);
               }
               if(!pk_raw.empty()) {
                  Botan::ML_KEM_PublicKey(pk_raw, mode);
               }
            });

            return result;
         }

         const auto skr = std::make_unique<Botan::ML_KEM_PrivateKey>(sk_raw, mode);
         const auto pkr = std::make_unique<Botan::ML_KEM_PublicKey>(pk_raw, mode);

         using Botan::MlPrivateKeyFormat;

         result.test_enum_eq(
            "round 3 keys use the expanded format", skr->private_key_format(), MlPrivateKeyFormat::Expanded);
         result.test_bin_eq("sk's encoding of pk", skr->public_key_bits(), pk_raw);
         result.test_bin_eq("sk's raw encoding of sk", skr->raw_private_key_bits(), sk_raw);
         result.test_bin_eq("round 3 sk's encoding of sk", skr->private_key_bits(), sk_raw);
         result.test_bin_eq("pk's encoding of pk", pkr->public_key_bits(), pk_raw);
         result.test_bin_eq(
            "sk's expanded encoding of sk", skr->formatted_raw_private_key_bits(MlPrivateKeyFormat::Expanded), sk_raw);

         const Botan::Private_Key* generic_sk = skr.get();
         result.test_not_null("sk is an ML private key",
                              dynamic_cast<const Botan::Module_Lattice_PrivateKey*>(generic_sk));
         result.test_bin_eq("private_key_bits() uses private_key_format()",
                            skr->private_key_bits(),
                            skr->formatted_private_key_bits(skr->private_key_format()));
         result.test_bin_eq("raw_private_key_bits() uses private_key_format()",
                            skr->raw_private_key_bits(),
                            skr->formatted_raw_private_key_bits(skr->private_key_format()));

         result.test_throws<Botan::Encoding_Error>(
            "no raw encoding of Both", [&] { skr->formatted_raw_private_key_bits(MlPrivateKeyFormat::Both); });
         result.test_throws<Botan::Encoding_Error>("no Both encoding for round 3",
                                                   [&] { skr->formatted_private_key_bits(MlPrivateKeyFormat::Both); });
         result.test_throws<Botan::Encoding_Error>("expanded-only keys do not support the seed format", [&] {
            skr->formatted_raw_private_key_bits(MlPrivateKeyFormat::Seed);
         });

         return result;
      }
};

BOTAN_REGISTER_TEST("pubkey", "kyber_r3_encodings", Kyber_R3_Encoding_Test);

/**
 * Tests the private key format handling (Module_Lattice_PrivateKey interface)
 * with freshly generated keys for all available modes.
 */
class Kyber_R3_Privkey_Format_Tests final : public Test {
   public:
      static Test::Result run_round3(const char* test_name, Botan::ML_KEM_Mode mode) {
         Test::Result result(test_name);
         if(!mode.is_available()) {
            result.note_missing(mode.to_string());
            return result;
         }
         using Botan::MlPrivateKeyFormat;
         auto rng = Test::new_rng(test_name);

         const Botan::ML_KEM_PrivateKey priv_key(*rng, mode);
         result.test_enum_eq(
            "Kyber round 3 key has format Expanded", priv_key.private_key_format(), MlPrivateKeyFormat::Expanded);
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
         const Botan::ML_KEM_PrivateKey decoded(expanded, mode);
         result.test_enum_eq(
            "decoded round 3 key has format Expanded", decoded.private_key_format(), MlPrivateKeyFormat::Expanded);
         result.test_bin_eq("decoded round 3 key re-encodes identically", decoded.private_key_bits(), expanded);

         return result;
      }

      std::vector<Test::Result> run() override {
         return {
            run_round3("Kyber-512-r3_formats", Botan::ML_KEM_Mode::Kyber512_R3),
            run_round3("Kyber-768-r3_formats", Botan::ML_KEM_Mode::Kyber768_R3),
            run_round3("Kyber-1024-r3_formats", Botan::ML_KEM_Mode::Kyber1024_R3),
            run_round3("Kyber-512-90s-r3_formats", Botan::ML_KEM_Mode::Kyber512_90s),
            run_round3("Kyber-768-90s-r3_formats", Botan::ML_KEM_Mode::Kyber768_90s),
            run_round3("Kyber-1024-90s-r3_formats", Botan::ML_KEM_Mode::Kyber1024_90s),
         };
      }
};

BOTAN_REGISTER_TEST("pubkey", "kyber_r3_private_key_formats", Kyber_R3_Privkey_Format_Tests);

class Kyber_R3_Keygen_Tests final : public PK_Key_Generation_Test {
   public:
      std::vector<std::string> keygen_params() const override {
         return {
   #if defined(BOTAN_HAS_KYBER_90S)
            "Kyber-512-90s-r3", "Kyber-768-90s-r3", "Kyber-1024-90s-r3",
   #endif
   #if defined(BOTAN_HAS_KYBER)
               "Kyber-512-r3", "Kyber-768-r3", "Kyber-1024-r3",
   #endif
         };
      }

      std::string algo_name() const override { return "Kyber"; }

      std::unique_ptr<Botan::Public_Key> public_key_from_raw(std::string_view keygen_params,
                                                             std::string_view /* provider */,
                                                             std::span<const uint8_t> raw_pk) const override {
         return std::make_unique<Botan::ML_KEM_PublicKey>(raw_pk, Botan::ML_KEM_Mode(keygen_params));
      }
};

BOTAN_REGISTER_TEST("pubkey", "kyber_r3_keygen", Kyber_R3_Keygen_Tests);

#endif

}  // namespace

}  // namespace Botan_Tests
