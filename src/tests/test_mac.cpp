/*
* (C) 2014,2015 Jack Lloyd
* (C) 2016 René Korthaus
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_MAC)
   #include <botan/exceptn.h>
   #include <botan/mac.h>
   #include <botan/rng.h>
   #include <botan/internal/fmt.h>
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_MAC)

class Message_Auth_Tests final : public Text_Based_Test {
   public:
      Message_Auth_Tests() : Text_Based_Test("mac", "Key,In,Out", "IV") {}

      std::vector<std::string> possible_providers(const std::string& algo) override {
         return provider_filter(Botan::MessageAuthenticationCode::providers(algo));
      }

      Test::Result run_one_test(const std::string& algo, const VarMap& vars) override {
         const std::vector<uint8_t> key = vars.get_req_bin("Key");
         const std::vector<uint8_t> input = vars.get_req_bin("In");
         const std::vector<uint8_t> expected = vars.get_req_bin("Out");
         const std::vector<uint8_t> iv = vars.get_opt_bin("IV");
         const std::vector<uint8_t> discarded_input = rng().random_vec<std::vector<uint8_t>>(rng().next_nonzero_byte());

         Test::Result result(algo);

         const std::vector<std::string> providers = possible_providers(algo);

         if(providers.empty()) {
            result.note_missing("MAC " + algo);
            return result;
         }

         for(const auto& provider_ask : providers) {
            auto mac = Botan::MessageAuthenticationCode::create(algo, provider_ask);

            if(!mac) {
               result.test_failure(Botan::fmt("MAC {} supported by {} but not found", algo, provider_ask));
               continue;
            }

            const std::string provider(mac->provider());

            result.test_str_not_empty("provider", provider);
            result.test_str_eq(provider, mac->name(), algo);

            try {
               std::vector<uint8_t> buf(128);
               mac->update(buf.data(), buf.size());
               result.test_failure("Was able to MAC without a key being set");
            } catch(Botan::Invalid_State&) {
               result.test_success("Trying to MAC with no key set fails");
            }

            result.test_is_false("key not set", mac->has_keying_material());
            mac->set_key(key);
            result.test_is_true("key set", mac->has_keying_material());
            mac->start(iv);
            mac->update(input);
            result.test_bin_eq(provider + " correct mac", mac->final(), expected);

            mac->set_key(key);
            mac->start(iv);
            mac->update(discarded_input);
            mac->start(iv);
            mac->update(input);
            result.test_bin_eq(provider + " start resets partial message", mac->final(), expected);

            mac->set_key(key);
            mac->start(iv);
            mac->update(discarded_input);
            mac->set_key(key);
            if(!iv.empty()) {
               mac->start(iv);
            }
            mac->update(input);
            result.test_bin_eq(provider + " set_key resets partial message", mac->final(), expected);

            mac->set_key(key);
            mac->start(iv);
            mac->update(input);
            result.test_bin_eq(provider + " correct mac (try 2)", mac->final(), expected);

            if(iv.empty()) {
               mac->set_key(key);
               mac->update(input);
               result.test_bin_eq(provider + " correct mac (no start call)", mac->final(), expected);
            }

            if(!mac->fresh_key_required_per_message()) {
               for(size_t i = 0; i != 3; ++i) {
                  mac->start(iv);
                  mac->update(input);
                  result.test_bin_eq(provider + " correct mac (same key)", mac->final(), expected);
               }
            }

            if(algo.starts_with("HMAC(")) {
               // Replace both cached pads, then restart after absorbing just the inner pad.
               mac->set_key(std::array<uint8_t, 1>{0x80});
               mac->final();
               mac->set_key(key);
               mac->update(discarded_input);
               mac->start();
               result.test_bin_eq("HMAC restart after rekey", mac->process(input), expected);
               result.test_bin_eq("HMAC reuse without start", mac->process(input), expected);
            }

            // Test to make sure clear() resets what we need it to
            mac->set_key(key);
            mac->start(iv);
            mac->update("some discarded input");
            mac->clear();
            result.test_is_false("key not set", mac->has_keying_material());

            // do the same to test verify_mac()
            mac->set_key(key);
            mac->start(iv);
            mac->update(input);

            // Test that clone works and does not affect parent object
            auto clone = mac->new_object();
            result.test_is_true("Clone has different pointer", mac.get() != clone.get());
            result.test_str_eq("Clone has same name", mac->name(), clone->name());
            clone->set_key(key);
            clone->start(iv);
            clone->update(this->rng().random_vec(32));

            result.test_is_true(provider + " verify mac", mac->verify_mac(expected.data(), expected.size()));

            if(input.size() > 2) {
               mac->set_key(key);  // Poly1305 requires the re-key
               mac->start(iv);

               mac->update(input[0]);
               mac->update(&input[1], input.size() - 2);
               mac->update(input[input.size() - 1]);

               result.test_bin_eq(provider + " split mac", mac->final(), expected);

               // do the same to test verify_mac()
               mac->set_key(key);
               mac->start(iv);

               mac->update(input[0]);
               mac->update(&input[1], input.size() - 2);
               mac->update(input[input.size() - 1]);

               result.test_is_true(provider + " split mac", mac->verify_mac(expected.data(), expected.size()));
            }

            mac->clear();

            try {
               std::vector<uint8_t> buf(128);
               mac->update(buf.data(), buf.size());
               result.test_failure("Was able to MAC without a key being set");
            } catch(Botan::Invalid_State&) {
               result.test_success("Trying to MAC with no key set (after clear) fails");
            }

            try {
               std::vector<uint8_t> buf(mac->output_length());
               mac->final(buf.data());
               result.test_failure("Was able to MAC without a key being set");
            } catch(Botan::Invalid_State&) {
               result.test_success("Trying to MAC with no key set (after clear) fails");
            }
         }

         return result;
      }

      std::vector<Test::Result> run_final_tests() override {
         return {
   #if defined(BOTAN_HAS_GMAC) && defined(BOTAN_HAS_AES)
            CHECK("GMAC requires a fresh nonce after each message", [](Test::Result& result) {
               auto gmac = Botan::MessageAuthenticationCode::create_or_throw("GMAC(AES-128)");
               gmac->set_key(std::vector<uint8_t>(16));
               gmac->start(std::vector<uint8_t>(12));
               gmac->update("some input");
               gmac->final();

               result.test_throws<Botan::Invalid_State>("update after final",
                                                        "GMAC was not used with a fresh nonce",
                                                        [&]() { gmac->update("some more input"); });
               result.test_throws<Botan::Invalid_State>(
                  "final after final", "GMAC was not used with a fresh nonce", [&]() { gmac->final(); });
            }),
   #endif
         };
      }
};

BOTAN_REGISTER_SERIALIZED_SMOKE_TEST("mac", "mac_algos", Message_Auth_Tests);

#endif

}  // namespace

}  // namespace Botan_Tests
