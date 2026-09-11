/*
* Extended Hash-Based Signatures Tests
*
* (C) 2014,2015 Jack Lloyd
* (C) 2016,2018 Matthias Gierlings
*
* Botan is released under the Simplified BSD License (see license.txt)
**/

#include "tests.h"

#if defined(BOTAN_HAS_XMSSMT_RFC8391)
   #include "test_pubkey.h"
   #include "test_rng.h"
   #include <botan/asn1_obj.h>
   #include <botan/data_src.h>
   #include <botan/hash.h>
   #include <botan/hex.h>
   #include <botan/pk_options.h>
   #include <botan/pkcs8.h>
   #include <botan/pubkey.h>
   #include <botan/xmssmt.h>
   #include <botan/internal/buffer_slicer.h>
   #include <botan/internal/concat_util.h>
   #include <botan/internal/filesystem.h>
   #include <botan/internal/fmt.h>
   #include <botan/internal/loadstor.h>
   #include <botan/internal/merkle_tree.h>
   #include <botan/internal/target_info.h>
   #include <algorithm>
   #include <array>
   #include <memory>
   #include <set>

   #if defined(BOTAN_TARGET_OS_HAS_THREADS)
      #include <future>
   #endif

   #if defined(BOTAN_HAS_THREAD_UTILS)
      #include <botan/internal/thread_pool.h>
      #include <chrono>
      #include <thread>
   #endif
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_XMSSMT_RFC8391)

bool xmssmt_hash_available(const Botan::XMSSMT_Parameters& params) {
   return Botan::HashFunction::create(params.hash_function_name()) != nullptr;
}

/**
 * Offsets within an XMSS^MT private key
 */
class XMSSMT_SK_Layout final {
   public:
      explicit XMSSMT_SK_Layout(const Botan::XMSSMT_Parameters& params) :
            m_n(params.element_size()),
            m_layers(params.tree_layers()),
            m_row_size(Botan::Merkle_Treetop::row_size(static_cast<uint32_t>(params.xmss_tree_height()), m_n)),
            m_sig_size((params.len() + params.xmss_tree_height()) * m_n) {}

      size_t root() const { return sizeof(uint32_t); }

      size_t leaf_index() const { return root() + 2 * m_n; }

      size_t prf() const { return leaf_index() + sizeof(uint64_t); }

      size_t private_seed() const { return prf() + m_n; }

      size_t section_count() const { return private_seed() + m_n; }

      /**
       * Start of the section holding the tree at @p layer, if all trees above it are present
       */
      size_t tree(size_t layer) const {
         const size_t trees_above = m_layers - 1 - layer;
         const size_t sigs_above = (trees_above > 0) ? trees_above - 1 : 0;
         return section_count() + sizeof(uint32_t) + trees_above * (tree_header_size + m_row_size) +
                sigs_above * m_sig_size;
      }

      size_t tree_length(size_t layer) const { return tree(layer) + sizeof(uint32_t); }

      size_t tree_layer(size_t layer) const { return tree(layer) + 2 * sizeof(uint32_t); }

      size_t tree_number(size_t layer) const { return tree(layer) + 3 * sizeof(uint32_t); }

      size_t row(size_t layer) const { return tree(layer) + tree_header_size; }

      size_t root_signature(size_t layer) const { return row(layer) + m_row_size; }

      size_t tree_end(size_t layer) const { return root_signature(layer) + ((layer + 1 == m_layers) ? 0 : m_sig_size); }

      size_t row_size() const { return m_row_size; }

      size_t sig_size() const { return m_sig_size; }

   private:
      // Tag, length, layer and tree number
      static constexpr size_t tree_header_size = 3 * sizeof(uint32_t) + sizeof(uint64_t);

      size_t m_n;
      size_t m_layers;
      size_t m_row_size;
      size_t m_sig_size;
};

// The reference vectors use the same fields as Botan up to the section
// count, but encode the index in ceil(h/8) bytes instead of eight.
std::vector<uint8_t> xmssmt_reference_key_fields(std::vector<uint8_t> bytes) {
   const auto params = Botan::XMSSMT_Parameters::from_encoded_key(bytes);
   const XMSSMT_SK_Layout layout(params);
   const size_t padding = sizeof(uint64_t) - params.encoded_idx_size();
   if(bytes.size() + padding != layout.section_count()) {
      throw Test_Error("Unexpected XMSS^MT reference private key length");
   }
   bytes.insert(bytes.begin() + layout.leaf_index(), padding, 0);
   return bytes;
}

Botan::secure_vector<uint8_t> xmssmt_key_at_index(const Botan::XMSSMT_PrivateKey& sk, uint64_t index) {
   auto bytes = sk.raw_private_key_bits();
   const XMSSMT_SK_Layout layout(Botan::XMSSMT_Parameters::from_encoded_key(bytes));
   Botan::store_be(index, &bytes[layout.leaf_index()]);
   return bytes;
}

uint32_t u32_at(std::span<const uint8_t> bytes, size_t offset) {
   if(offset + sizeof(uint32_t) > bytes.size()) {
      throw Test_Error("XMSS^MT private key encoding is shorter than expected");
   }
   return Botan::load_be<uint32_t>(bytes.subspan(offset).first<sizeof(uint32_t)>());
}

class XMSSMT_Signature_Tests final : public Text_Based_Test {
   public:
      XMSSMT_Signature_Tests() : Text_Based_Test("pubkey/xmssmt_sig.vec", "Params,Msg,PrivateKey,HashSig") {}

      bool skip_this_test(const std::string& /*header*/, const VarMap& vars) override {
         const std::string params = vars.get_req_str("Params");

         if(!xmssmt_hash_available(Botan::XMSSMT_Parameters::from_name("XMSSMT-" + params))) {
            return true;
         }

         if(Test::run_long_tests() == false) {
            // exclude all parameters with tree height greater 5 for normal tests
            if(params.find("60/3") != std::string::npos || params.find("60/6") != std::string::npos ||
               params.find("40/2") != std::string::npos || params.find("40/4") != std::string::npos ||
               params.find("20/2") != std::string::npos) {
               return true;
            }

            // only SHA2 for normal tests
            if(params.find("SHAKE") != std::string::npos) {
               return true;
            }

            // no 512-bit due to long runtimes for normal tests
            if(params.find("512") != std::string::npos) {
               return true;
            }

            return false;
         }

         return false;
      }

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) final {
         Test::Result result("XMSSMT/" + vars.get_req_str("Params") + " signature generation");

         const auto msg = vars.get_req_bin("Msg");
         auto bytes = xmssmt_reference_key_fields(vars.get_req_bin("PrivateKey"));
         bytes.resize(bytes.size() + sizeof(uint32_t));  // no cached trees
         const Botan::XMSSMT_PrivateKey sk(Botan::AlgorithmIdentifier(), bytes);
         // To save file space the signature is only stored in hashed form
         const auto hashed_sig_ref = vars.get_req_bin("HashSig");

         Botan::PK_Signer signer(sk, this->rng(), Botan::PK_Signature_Options());
         const auto signature = signer.sign_message(msg, this->rng());
         result.test_sz_eq("signature has the announced length", signature.size(), signer.signature_length());

         auto hash = Botan::HashFunction::create_or_throw("SHA-256");
         result.test_bin_eq("generated signature matches KAT", hash->process(signature), hashed_sig_ref);

         const auto pk = Botan::Public_Key::parse_der(sk.public_key()->subject_public_key());
         Botan::PK_Verifier verifier(*pk, Botan::PK_Signature_Options());
         result.test_is_true("signature is valid", verifier.verify_message(msg, signature));

         const auto mutated_signature = Test::mutate_vec(signature, this->rng());
         result.test_is_false("modified signature is invalid", verifier.verify_message(msg, mutated_signature));
         result.test_is_true("signature is valid after failed verification", verifier.verify_message(msg, signature));

         return result;
      }
};

class XMSSMT_Signature_Verify_Tests final : public PK_Signature_Verification_Test {
   public:
      XMSSMT_Signature_Verify_Tests() :
            PK_Signature_Verification_Test("XMSS^MT", "pubkey/xmssmt_verify.vec", "Params,Msg,PublicKey,Signature") {}

      std::string default_padding(const VarMap& /*vars*/) const override { return ""; }

      std::string printed_params(const VarMap& vars, const std::string& /*padding*/) const override {
         return vars.get_req_str("Params");
      }

      std::unique_ptr<Botan::Public_Key> load_public_key(const VarMap& vars) override {
         const std::vector<uint8_t> raw_key = vars.get_req_bin("PublicKey");
         return std::make_unique<Botan::XMSSMT_PublicKey>(Botan::AlgorithmIdentifier(), raw_key);
      }
};

/**
 * Sign using a random key and leaf index, then check that a change to any part
 * of the signature is detected
 */
class XMSSMT_Modified_Signature_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         // These use trees of height 5
         std::vector<std::string> shapes = {"20/4", "40/8", "60/12"};
         if(Test::run_long_tests()) {
            shapes.insert(shapes.end(), {"20/2", "40/4", "60/6"});
         }

         std::vector<Test::Result> results;
         for(const std::string& shape : shapes) {
            results.push_back(test_modified_signatures("XMSSMT-SHA2_" + shape + "_192"));
            results.push_back(test_modified_signatures("XMSSMT-SHA2_" + shape + "_256"));
            results.push_back(test_modified_signatures("XMSSMT-SHA2_" + shape + "_512"));
            results.push_back(test_modified_signatures("XMSSMT-SHAKE_" + shape + "_256"));
            results.push_back(test_modified_signatures("XMSSMT-SHAKE_" + shape + "_512"));
            results.push_back(test_modified_signatures("XMSSMT-SHAKE256_" + shape + "_192"));
            results.push_back(test_modified_signatures("XMSSMT-SHAKE256_" + shape + "_256"));
         }
         return results;
      }

   private:
      uint64_t random_below(uint64_t bound) {
         return Botan::load_be(this->rng().random_array<sizeof(uint64_t)>()) % bound;
      }

      Test::Result test_modified_signatures(const std::string& name) {
         Test::Result result(name + " modified signatures");

         const auto params = Botan::XMSSMT_Parameters::from_name(name);
         if(!xmssmt_hash_available(params)) {
            result.note_missing(params.hash_function_name());
            return result;
         }

         const Botan::XMSSMT_PrivateKey unused_sk(params.oid(), this->rng());
         const uint64_t index = random_below(params.total_number_of_signatures());
         const Botan::XMSSMT_PrivateKey sk(Botan::AlgorithmIdentifier(), xmssmt_key_at_index(unused_sk, index));

         const auto msg = this->rng().random_vec<std::vector<uint8_t>>(32);
         const auto sig =
            Botan::PK_Signer(sk, this->rng(), Botan::PK_Signature_Options()).sign_message(msg, this->rng());

         Botan::PK_Verifier verifier(unused_sk, Botan::PK_Signature_Options());
         result.test_is_true(Botan::fmt("signature with index {} is valid", index), verifier.verify_message(msg, sig));

         const auto flip_bit = [&](std::vector<uint8_t>& bytes, size_t offset, size_t length) {
            bytes.at(offset + static_cast<size_t>(random_below(length))) ^= static_cast<uint8_t>(1 << random_below(8));
         };

         size_t offset = 0;
         const auto rejects_change_to_next = [&](const std::string& what, size_t length) {
            auto modified = sig;
            flip_bit(modified, offset, length);
            if(!result.test_is_false("modified " + what, verifier.verify_message(msg, modified))) {
               result.test_note("index", std::to_string(index));
               result.test_note("accepted signature", modified);
            }
            offset += length;
         };

         const size_t n = params.element_size();
         rejects_change_to_next("index", params.encoded_idx_size());
         rejects_change_to_next("randomness", n);
         for(size_t layer = 0; layer != params.tree_layers(); ++layer) {
            rejects_change_to_next(Botan::fmt("WOTS+ signature in layer {}", layer), params.len() * n);
            rejects_change_to_next(Botan::fmt("authentication path in layer {}", layer), params.xmss_tree_height() * n);
         }
         result.test_sz_eq("all of the signature was tested", offset, sig.size());

         if(params.tree_height() % 8 != 0) {
            auto out_of_range = sig;
            out_of_range[0] |= 0x80;
            result.test_is_false("index out of range", verifier.verify_message(msg, out_of_range));
         }

         result.test_is_false("empty signature", verifier.verify_message(msg, std::vector<uint8_t>()));
         result.test_is_false("truncated signature",
                              verifier.verify_message(msg, std::span(sig).first(sig.size() - 1)));
         auto extended = sig;
         extended.push_back(0);
         result.test_is_false("extended signature", verifier.verify_message(msg, extended));

         auto other_msg = msg;
         flip_bit(other_msg, 0, other_msg.size());
         result.test_is_false("modified message", verifier.verify_message(other_msg, sig));

         const auto rejects_with_other_key = [&](std::string_view what, const auto& modify) {
            auto pk_bytes = unused_sk.raw_public_key_bits();
            modify(pk_bytes);
            const Botan::XMSSMT_PublicKey pk(Botan::AlgorithmIdentifier(), pk_bytes);
            result.test_is_false(what, Botan::PK_Verifier(pk, Botan::PK_Signature_Options()).verify_message(msg, sig));
         };
         rejects_with_other_key("modified root", [&](auto& pk) { flip_bit(pk, sizeof(uint32_t), n); });
         rejects_with_other_key("modified public seed", [&](auto& pk) { flip_bit(pk, sizeof(uint32_t) + n, n); });

         for(uint32_t id = 1; id <= Botan::XMSSMT_Parameters::XMSSMT_SHAKE256_60_12_192; ++id) {
            const auto other =
               Botan::XMSSMT_Parameters::from_id(static_cast<Botan::XMSSMT_Parameters::xmssmt_algorithm_t>(id));
            if(other.element_size() == n && !(other == params) && xmssmt_hash_available(other)) {
               rejects_with_other_key(Botan::fmt("key claims to be {}", other.name()),
                                      [&](auto& pk) { Botan::store_be(id, pk.data()); });
            }
         }

         result.test_is_true("signature is still valid", verifier.verify_message(msg, sig));

         return result;
      }
};

class XMSSMT_Keygen_Tests final : public PK_Key_Generation_Test {
   public:
      std::vector<std::string> keygen_params() const override {
         // Exercise each hash with short trees, then vary the tree heights
         // with SHA-256. The 60/3 and 40/2 parameter sets are too slow.
         std::vector<std::string> params = {
            "XMSSMT-SHA2_20/4_192",
            "XMSSMT-SHAKE256_20/4_192",
            "XMSSMT-SHA2_20/4_256",
            "XMSSMT-SHAKE_20/4_256",
            "XMSSMT-SHAKE256_20/4_256",
            "XMSSMT-SHA2_20/4_512",
            "XMSSMT-SHAKE_20/4_512",
            "XMSSMT-SHA2_20/2_256",
            "XMSSMT-SHA2_40/4_256",
            "XMSSMT-SHA2_40/8_256",
            "XMSSMT-SHA2_60/6_256",
            "XMSSMT-SHA2_60/12_256",
         };
         std::erase_if(params, [](std::string_view name) {
            return !xmssmt_hash_available(Botan::XMSSMT_Parameters::from_name(name));
         });
         return params;
      }

      std::string algo_name() const override { return "XMSSMT"; }

      std::unique_ptr<Botan::Public_Key> public_key_from_raw(std::string_view /* keygen_params */,
                                                             std::string_view /* provider */,
                                                             std::span<const uint8_t> raw_pk) const override {
         Botan::BufferSlicer s(raw_pk);
         const auto oid = Botan::XMSSMT_Parameters::xmssmt_algorithm_t(Botan::load_be(s.take<4>()));
         const auto p = Botan::XMSSMT_Parameters::from_id(oid);
         auto root = s.copy_as_secure_vector(p.element_size());
         auto public_seed = s.copy_as_secure_vector(p.element_size());

         return std::make_unique<Botan::XMSSMT_PublicKey>(oid, std::move(root), std::move(public_seed));
      }
};

/**
 * Tests that the key generation is compatible with the reference implementation
 *   based on: https://github.com/XMSS/xmss-reference/tree/171ccbd
 */
class XMSSMT_Keygen_Reference_Test final : public Text_Based_Test {
   public:
      XMSSMT_Keygen_Reference_Test() :
            Text_Based_Test("pubkey/xmssmt_keygen.vec", "Params,SecretSeed,PublicSeed,SecretPrf,PublicKey,PrivateKey") {
      }

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) final {
         Test::Result result(vars.get_req_str("Params"));

         Fixed_Output_RNG fixed_rng;
         const auto add_entropy = [&](auto v) { fixed_rng.add_entropy(v.data(), v.size()); };

         // The order of the RNG values is dependent on the order they are pulled
         // from the RNG in XMSSMT_PrivateKey::generate
         add_entropy(vars.get_req_bin("PublicSeed"));
         add_entropy(vars.get_req_bin("SecretPrf"));
         add_entropy(vars.get_req_bin("SecretSeed"));

         const auto params = Botan::XMSSMT_Parameters::from_name(vars.get_req_str("Params"));
         const Botan::XMSSMT_PrivateKey keypair(params.oid(), fixed_rng);

         // The generated key additionally holds the top tree
         auto fields = keypair.raw_private_key_bits();
         fields.resize(XMSSMT_SK_Layout(params).section_count());
         result.test_bin_eq(
            "Generated private key matches", fields, xmssmt_reference_key_fields(vars.get_req_bin("PrivateKey")));
         result.test_bin_eq(
            "Generated public key matches", keypair.raw_public_key_bits(), vars.get_req_bin("PublicKey"));

         return result;
      }

      bool skip_this_test(const std::string& /*header*/, const VarMap& vars) override {
         const std::string param_str = vars.get_req_str("Params");
         const auto params = Botan::XMSSMT_Parameters::from_name(param_str);

         /* generating keys with layer height of 5 is very fast */
         const bool fast_params = param_str.find("20/4") != std::string::npos ||
                                  param_str.find("40/8") != std::string::npos ||
                                  param_str.find("60/12") != std::string::npos;
         return !(xmssmt_hash_available(params) && (fast_params || Test::run_long_tests()));
      }
};

Test::Result xmssmt_parameters() {
   Test::Result result("XMSS^MT parameter sets");
   using Params = Botan::XMSSMT_Parameters;
   using Id = Params::xmssmt_algorithm_t;

   // RFC 8391 and SP 800-208 assign the same eight tree shapes to each hash, in order.
   struct Shape {
         size_t height;
         size_t layers;
   };

   constexpr Shape shapes[] = {{20, 2}, {20, 4}, {40, 2}, {40, 4}, {40, 8}, {60, 3}, {60, 6}, {60, 12}};

   struct Hash {
         std::string_view prefix;
         size_t bits;
         std::string_view name;
         uint32_t wots_id;
         size_t wots_len;
   };

   constexpr Hash hashes[] = {
      {"SHA2", 256, "SHA-256", 1, 67},
      {"SHA2", 512, "SHA-512", 2, 131},
      {"SHAKE", 256, "SHAKE-128(256)", 3, 67},
      {"SHAKE", 512, "SHAKE-256(512)", 4, 131},
      {"SHA2", 192, "Truncated(SHA-256,192)", 5, 51},
      {"SHAKE256", 256, "SHAKE-256(256)", 6, 67},
      {"SHAKE256", 192, "SHAKE-256(192)", 7, 51},
   };

   uint32_t id = 1;
   for(const auto& hash : hashes) {
      for(const auto& [height, layers] : shapes) {
         const auto name = Botan::fmt("XMSSMT-{}_{}/{}_{}", hash.prefix, height, layers, hash.bits);
         const auto params = Params::from_encoded_key(Botan::store_be(id));
         result.test_str_eq(name, params.name(), name);
         result.test_enum_eq(name + " ID", Params::from_name(name).oid(), static_cast<Id>(id));
         result.test_str_eq(name + " hash", params.hash_function_name(), hash.name);
         result.test_sz_eq(name + " element size", params.element_size(), hash.bits / 8);
         result.test_sz_eq(name + " hash ID size", params.hash_id_size(), hash.bits == 192 ? 4 : hash.bits / 8);
         result.test_sz_eq(name + " height", params.tree_height(), height);
         result.test_sz_eq(name + " layers", params.tree_layers(), layers);
         result.test_u32_eq(name + " WOTS+ ID", params.ots_oid(), hash.wots_id);
         result.test_sz_eq(name + " WOTS+ length", params.len(), hash.wots_len);
         ++id;
      }
   }

   for(const uint32_t invalid : {0U, 57U, 0xFFFFFFFFU}) {
      result.test_throws<Botan::Not_Implemented>("unknown ID", [&] { Params::from_id(static_cast<Id>(invalid)); });
      result.test_throws<Botan::Decoding_Error>("unknown encoded ID",
                                                [&] { Params::from_encoded_key(Botan::store_be(invalid)); });
   }
   result.test_throws<Botan::Lookup_Error>("unknown name", [] { Params::from_name("XMSSMT-SHA2_20/3_256"); });
   return result;
}

std::vector<Test::Result> xmssmt_statefulness() {
   auto rng = Test::new_rng(__func__);

   auto sign_something = [&rng](auto& sk) {
      auto msg = Botan::hex_decode("deadbeef");

      Botan::PK_Signer signer(sk, *rng, Botan::PK_Signature_Options());
      return signer.sign_message(msg, *rng);
   };

   const auto oid = Botan::XMSSMT_Parameters::XMSSMT_SHA2_20_4_256;
   const XMSSMT_SK_Layout layout(Botan::XMSSMT_Parameters::from_id(oid));

   return {CHECK("signing alters state",
                 [&](auto& result) {
                    const Botan::XMSSMT_PrivateKey sk(oid, *rng);
                    result.test_opt_u64_eq("allows 2^20 signatures", sk.remaining_operations(), 1048576);

                    sign_something(sk);

                    result.test_opt_u64_eq("allows 2^20-1 signatures", sk.remaining_operations(), 1048575);
                 }),

           CHECK("state can become exhausted",
                 [&](auto& result) {
                    const Botan::XMSSMT_PrivateKey fresh(oid, *rng);
                    const auto skbytes = xmssmt_key_at_index(fresh, 1048575);
                    const Botan::XMSSMT_PrivateKey sk(Botan::AlgorithmIdentifier(), skbytes);
                    result.test_opt_u64_eq("allow one last signature", sk.remaining_operations(), 1);

                    sign_something(sk);

                    result.test_opt_u64_eq("allow no more signatures", sk.remaining_operations(), 0);
                    result.test_throws("no more signing", [&] { sign_something(sk); });

                    // The exhausted state must survive a serialization round trip
                    const Botan::XMSSMT_PrivateKey sk2(Botan::AlgorithmIdentifier(), sk.private_key_bits());
                    result.test_opt_u64_eq("reloaded key allows no signatures", sk2.remaining_operations(), 0);
                    result.test_throws("no signing with reloaded key", [&] { sign_something(sk2); });
                 }),

           CHECK("out of range leaf index is rejected on load",
                 [&](Test::Result& result) {
                    const Botan::XMSSMT_PrivateKey fresh(oid, *rng);
                    const auto skbytes = xmssmt_key_at_index(fresh, 1048577);
                    result.test_throws<Botan::Decoding_Error>("no key with leaf index 2^h + 1", [&] {
                       const Botan::XMSSMT_PrivateKey sk(Botan::AlgorithmIdentifier(), skbytes);
                    });
                 }),

           CHECK("abandoned signer does not consume a leaf",
                 [&](auto& result) {
                    const Botan::XMSSMT_PrivateKey sk(oid, *rng);

                    Botan::PK_Signer signer(sk, *rng, Botan::PK_Signature_Options());
                    signer.update("message");
                    result.test_opt_u64_eq("update does not reserve a leaf", sk.remaining_operations(), 1048576);
                 }),

           CHECK("copies differing only in SK_PRF share state",
                 [&](auto& result) {
                    const Botan::XMSSMT_PrivateKey sk(oid, *rng);
                    auto skbytes = sk.private_key_bits();

                    skbytes[layout.prf()] ^= 0x01;
                    const Botan::XMSSMT_PrivateKey variant(Botan::AlgorithmIdentifier(), skbytes);

                    sign_something(sk);
                    result.test_opt_u64_eq(
                       "signing with one key is seen by the other", variant.remaining_operations(), 1048575);
                 }),

           CHECK("separately loaded copies share state", [&](auto& result) {
              const Botan::XMSSMT_PrivateKey sk(oid, *rng);
              const auto skbytes = sk.private_key_bits();

              const Botan::XMSSMT_PrivateKey copy1(Botan::AlgorithmIdentifier(), skbytes);
              const Botan::XMSSMT_PrivateKey copy2(Botan::AlgorithmIdentifier(), skbytes);

              const auto sig1 = sign_something(copy1);
              result.test_opt_u64_eq(
                 "signing with one copy is seen by the other", copy2.remaining_operations(), 1048575);

              const auto sig2 = sign_something(copy2);

              // The first three bytes of an XMSSMT-SHA2_20/4_256 signature encode the leaf index
              const auto leaf_index = [](const std::vector<uint8_t>& sig) {
                 return (static_cast<uint32_t>(sig[0]) << 16) | (static_cast<uint32_t>(sig[1]) << 8) | sig[2];
              };
              result.test_u64_eq("first signature used leaf 0", leaf_index(sig1), 0);
              result.test_u64_eq("second signature used leaf 1", leaf_index(sig2), 1);
           })};
}

std::vector<Test::Result> xmssmt_key_validation() {
   auto rng = Test::new_rng(__func__);

   const auto oid = Botan::XMSSMT_Parameters::XMSSMT_SHA2_20_4_256;

   return {CHECK("public key decoding",
                 [&](Test::Result& result) {
                    const Botan::XMSSMT_PrivateKey sk(oid, *rng);
                    const auto pkbytes = sk.public_key_bits();

                    const auto load = [](std::span<const uint8_t> bits,
                                         const Botan::AlgorithmIdentifier& alg_id = Botan::AlgorithmIdentifier()) {
                       const Botan::XMSSMT_PublicKey loaded(alg_id, bits);
                    };

                    result.test_no_throw("key of exact length is accepted", [&] { load(pkbytes); });

                    auto trailing = pkbytes;
                    trailing.push_back(0x00);
                    result.test_throws<Botan::Decoding_Error>("trailing data is rejected", [&] { load(trailing); });

                    result.test_throws<Botan::Decoding_Error>("private key is rejected",
                                                              [&] { load(sk.raw_private_key_bits()); });

                    auto unknown_params = pkbytes;
                    unknown_params[0] = 0xFF;
                    result.test_throws<Botan::Decoding_Error>("unknown parameter set is rejected",
                                                              [&] { load(unknown_params); });

                    const Botan::AlgorithmIdentifier xmss("XMSS", Botan::AlgorithmIdentifier::USE_EMPTY_PARAM);
                    result.test_throws<Botan::Decoding_Error>("XMSS OID is rejected", [&] { load(pkbytes, xmss); });
                 }),

           CHECK("rejected import does not modify the state of an existing key",
                 [&](Test::Result& result) {
                    const Botan::XMSSMT_PrivateKey sk(oid, *rng);
                    auto bytes = xmssmt_key_at_index(sk, 1048576);
                    bytes.push_back(0);  // trailing data after an otherwise valid exhausted key

                    result.test_throws<Botan::Decoding_Error>("import with trailing data is rejected", [&] {
                       const Botan::XMSSMT_PrivateKey bad(Botan::AlgorithmIdentifier(), bytes);
                    });

                    result.test_opt_u64_eq("existing key is unaffected", sk.remaining_operations(), 1048576);
                 }),

           CHECK("strong key check recomputes the root", [&](Test::Result& result) {
              const Botan::XMSSMT_PrivateKey sk(oid, *rng);
              result.test_is_true("generated key is valid", sk.check_key(*rng, true));

              auto skbytes = sk.private_key_bits();
              skbytes[XMSSMT_SK_Layout(Botan::XMSSMT_Parameters::from_id(oid)).root()] ^= 0x01;
              const Botan::XMSSMT_PrivateKey bad_root(Botan::AlgorithmIdentifier(), skbytes);
              result.test_is_true("weak check does not recompute the root", bad_root.check_key(*rng, false));
              result.test_is_false("key with modified root is invalid", bad_root.check_key(*rng, true));
           })};
}

/**
 * Tests of the private key encoding, and the trees cached in the key.
 */
class XMSSMT_Encoding_Test final : public Test {
   public:
      std::vector<Test::Result> run() final {
         std::vector<Test::Result> results = {test_encoding(),
                                              test_algorithm_identifiers(),
                                              test_tree_changes(),
                                              test_seed_not_matching_root(),
                                              test_corrupt_cache_is_discarded(),
                                              test_unknown_sections_are_ignored(),
                                              test_malformed_encodings_are_rejected(),
                                              test_exhausted_index(),
                                              test_subtrees()};

   #if defined(BOTAN_TARGET_OS_HAS_THREADS)
         results.push_back(test_concurrent_signing());
   #endif

   #if defined(BOTAN_HAS_THREAD_UTILS)
         results.push_back(test_signing_within_pool_work());
   #endif

         return results;
      }

   private:
      // Four layers of trees with 32 leaves
      static constexpr auto Params = Botan::XMSSMT_Parameters::XMSSMT_SHA2_20_4_256;
      static constexpr size_t Layers = 4;

      static XMSSMT_SK_Layout layout() { return XMSSMT_SK_Layout(Botan::XMSSMT_Parameters::from_id(Params)); }

      static std::vector<uint8_t> message() { return {0xde, 0xad, 0xbe, 0xef}; }

      std::vector<uint8_t> sign(const Botan::Private_Key& sk) const {
         Botan::PK_Signer signer(sk, Test::rng(), Botan::PK_Signature_Options());
         return signer.sign_message(message(), Test::rng());
      }

      static bool verify(const Botan::Public_Key& pk, std::span<const uint8_t> sig) {
         Botan::PK_Verifier verifier(pk, Botan::PK_Signature_Options());
         return verifier.verify_message(message(), sig);
      }

      static Botan::AlgorithmIdentifier alg_id(std::string_view oid_name) {
         return Botan::AlgorithmIdentifier(Botan::OID::from_string(oid_name),
                                           Botan::AlgorithmIdentifier::USE_EMPTY_PARAM);
      }

      static Botan::XMSSMT_PrivateKey load(std::span<const uint8_t> bytes) {
         return Botan::XMSSMT_PrivateKey(alg_id("XMSSMT-Private-Key"), bytes);
      }

      /**
       * The same key without any cached trees
       */
      static std::vector<uint8_t> without_trees(std::span<const uint8_t> bytes) {
         std::vector<uint8_t> fields(bytes.begin(), bytes.begin() + layout().section_count());
         fields.resize(fields.size() + sizeof(uint32_t));
         return fields;
      }

      static std::vector<uint8_t> trees(std::span<const uint8_t> bytes) {
         return std::vector<uint8_t>(bytes.begin() + layout().section_count(), bytes.end());
      }

      // The first three bytes of an XMSSMT-SHA2_20/4_256 signature encode the leaf index
      static uint32_t signature_index(std::span<const uint8_t> sig) {
         return Botan::make_uint32(0, sig[0], sig[1], sig[2]);
      }

      /**
       * The part of a signature which does not depend on the message
       */
      static std::vector<uint8_t> upper_layers(std::span<const uint8_t> sig) {
         return std::vector<uint8_t>(sig.end() - (Layers - 1) * layout().sig_size(), sig.end());
      }

      Test::Result test_encoding() {
         Test::Result result("XMSS^MT private key encoding");

         const auto lay = layout();
         const Botan::XMSSMT_PrivateKey sk(Params, Test::rng());

         const auto fresh = sk.private_key_bits();
         result.test_bin_eq("private key bits are the raw private key", sk.raw_private_key_bits(), fresh);
         result.test_u32_eq("top tree is cached after key generation", u32_at(fresh, lay.section_count()), 1);
         result.test_u32_eq("layer of the top tree", u32_at(fresh, lay.tree_layer(Layers - 1)), Layers - 1);
         result.test_sz_eq("encoding ends with the top tree", fresh.size(), lay.tree_end(Layers - 1));

         const auto first_sig = sign(sk);
         result.test_is_true("signature of generated key is valid", verify(sk, first_sig));

         const auto bytes = sk.raw_private_key_bits();
         result.test_u32_eq("all trees are cached after signing", u32_at(bytes, lay.section_count()), Layers);
         if(!result.test_sz_eq("encoding ends with the bottom tree", bytes.size(), lay.tree_end(0))) {
            return result;
         }
         const auto upper = upper_layers(first_sig);
         for(size_t layer = 0; layer != Layers; ++layer) {
            result.test_u32_eq("section tag", u32_at(bytes, lay.tree(layer)), 1);
            result.test_u32_eq("section layer", u32_at(bytes, lay.tree_layer(layer)), static_cast<uint32_t>(layer));
            if(layer + 1 < Layers) {
               result.test_bin_eq("cached root signature matches the next layer",
                                  std::span(bytes).subspan(lay.root_signature(layer), lay.sig_size()),
                                  std::span(upper).subspan(layer * lay.sig_size(), lay.sig_size()));
            }
         }

         // The cache must own its data once the import buffer is reused.
         auto input = bytes;
         const auto loaded = load(input);
         std::ranges::fill(input, 0);
         result.test_bin_eq("loaded key has the same public key", loaded.public_key_bits(), sk.public_key_bits());
         result.test_bin_eq("encoding round trips", loaded.private_key_bits(), bytes);

         const auto cached_sig = sign(loaded);
         result.test_u32_eq("loaded key continues at the next index", signature_index(cached_sig), 1);
         result.test_is_true("signature of loaded key is valid", verify(sk, cached_sig));

         const auto uncached = load(without_trees(bytes));
         result.test_bin_eq("key without trees has no sections", trees(uncached.private_key_bits()), {{0, 0, 0, 0}});
         const auto uncached_sig = sign(uncached);
         result.test_u32_eq("key without trees continues at the next index", signature_index(uncached_sig), 2);
         result.test_is_true("signature of key without trees is valid", verify(sk, uncached_sig));

         // Otherwise a one-time key would have signed two different roots
         result.test_bin_eq("upper layers from the cache", upper_layers(cached_sig), upper);
         result.test_bin_eq("upper layers from the seed", upper_layers(uncached_sig), upper);
         result.test_bin_eq("trees from the seed", trees(uncached.private_key_bits()), trees(bytes));

         return result;
      }

      Test::Result test_algorithm_identifiers() {
         Test::Result result("XMSS^MT private key algorithm identifiers");

         const Botan::XMSSMT_PrivateKey sk(Params, Test::rng());
         const auto bytes = sk.private_key_bits();

         result.test_str_eq(
            "private key OID", sk.pkcs8_algorithm_identifier().oid().to_string(), "1.3.6.1.4.1.25258.1.21");

         const auto from_pkcs8 = Botan::PKCS8::load_key(sk.private_key_info());
         result.test_bin_eq("PKCS #8 round trip", from_pkcs8->private_key_bits(), bytes);

         result.test_no_throw("no OID",
                              [&] { const Botan::XMSSMT_PrivateKey key(Botan::AlgorithmIdentifier(), bytes); });

         for(const auto* oid : {"XMSSMT", "XMSS-Private-Key"}) {
            result.test_throws<Botan::Decoding_Error>(Botan::fmt("{} OID", oid),
                                                      [&] { const Botan::XMSSMT_PrivateKey key(alg_id(oid), bytes); });
         }
         result.test_throws<Botan::Decoding_Error>("private key OID with parameters", [&] {
            const Botan::XMSSMT_PrivateKey key(Botan::AlgorithmIdentifier(Botan::OID::from_string("XMSSMT-Private-Key"),
                                                                          Botan::AlgorithmIdentifier::USE_NULL_PARAM),
                                               bytes);
         });

         return result;
      }

      Test::Result test_tree_changes() {
         Test::Result result("XMSS^MT signing across tree boundaries");

         const auto lay = layout();
         const Botan::XMSSMT_PrivateKey sk(Params, Test::rng());
         sign(sk);
         auto bytes = sk.private_key_bits();

         // The last index before the tree changes in 1, 2 and 3 layers
         for(const uint32_t changes : {1, 2, 3}) {
            const uint32_t last = (uint32_t(1) << (5 * changes)) - 1;

            Botan::store_be(uint64_t(last), &bytes[lay.leaf_index()]);
            const auto loaded = load(bytes);

            const auto last_sig = sign(loaded);
            result.test_u32_eq("last index of the tree", signature_index(last_sig), last);
            result.test_is_true("last signature of the tree is valid", verify(sk, last_sig));
            result.test_u32_eq("trees not used again are not saved",
                               u32_at(loaded.private_key_bits(), lay.section_count()),
                               Layers - changes);

            const auto next_sig = sign(loaded);
            result.test_u32_eq("first index of the next tree", signature_index(next_sig), last + 1);
            result.test_is_true("first signature of the next tree is valid", verify(sk, next_sig));

            bytes = loaded.private_key_bits();
            result.test_u32_eq("the next trees are saved", u32_at(bytes, lay.section_count()), Layers);

            const auto reloaded_sig = sign(load(bytes));
            result.test_is_true("signature of reloaded key is valid", verify(sk, reloaded_sig));
            result.test_bin_eq("upper layers of reloaded key", upper_layers(reloaded_sig), upper_layers(next_sig));
         }

         Botan::store_be(uint64_t(1048575), &bytes[lay.leaf_index()]);
         const auto loaded = load(bytes);
         result.test_is_true("very last signature is valid", verify(sk, sign(loaded)));
         result.test_u32_eq("exhausted key has no trees", u32_at(loaded.private_key_bits(), lay.section_count()), 0);

         return result;
      }

      Test::Result test_seed_not_matching_root() {
         Test::Result result("XMSS^MT seed not matching the root");

         const auto lay = layout();
         const Botan::XMSSMT_PrivateKey sk(Params, Test::rng());
         sign(sk);

         auto bytes = sk.private_key_bits();
         bytes.at(lay.private_seed()) ^= 0x01;
         const auto corrupted = load(bytes);

         result.test_throws<Botan::Internal_Error>("a signature not matching the root is not released",
                                                   [&] { sign(corrupted); });
         result.test_throws<Botan::Invalid_State>("a seed not matching the root is detected once recomputed",
                                                  [&] { sign(corrupted); });

         return result;
      }

      Test::Result test_corrupt_cache_is_discarded() {
         Test::Result result("XMSS^MT corrupted cache data");

         const auto lay = layout();
         const Botan::XMSSMT_PrivateKey sk(Params, Test::rng());
         const auto expected = upper_layers(sign(sk));
         const auto bytes = sk.private_key_bits();

         const auto signs_validly_after_flipping = [&](std::string_view what, size_t offset) {
            auto corrupted = bytes;
            corrupted.at(offset) ^= 0x01;
            const auto loaded = load(corrupted);
            const auto sig = sign(loaded);
            result.test_is_true(Botan::fmt("{}: signature is valid", what), verify(sk, sig));
            result.test_bin_eq(Botan::fmt("{}: upper layers are unchanged", what), upper_layers(sig), expected);
            result.test_bin_eq(
               Botan::fmt("{}: trees are recomputed", what), trees(loaded.private_key_bits()), trees(bytes));
         };

         for(size_t layer = 0; layer != Layers; ++layer) {
            const auto name = [&](std::string_view what) { return Botan::fmt("layer {} {}", layer, what); };
            signs_validly_after_flipping(name("tree number"), lay.tree_number(layer) + sizeof(uint64_t) - 1);
            signs_validly_after_flipping(name("first node"), lay.row(layer));
            signs_validly_after_flipping(name("last node"), lay.row(layer) + lay.row_size() - 1);
            if(layer + 1 != Layers) {
               signs_validly_after_flipping(name("WOTS+ signature"), lay.root_signature(layer));
               signs_validly_after_flipping(name("authentication path"), lay.tree_end(layer) - 1);
            }
         }

         auto corrupted_root = bytes;
         corrupted_root.at(lay.root()) ^= 0x01;
         const auto loaded = load(corrupted_root);
         result.test_throws<Botan::Invalid_State>("signing with a corrupted root fails", [&] { sign(loaded); });

         return result;
      }

      Test::Result test_unknown_sections_are_ignored() {
         Test::Result result("XMSS^MT unknown private key sections");

         const auto lay = layout();
         const Botan::XMSSMT_PrivateKey sk(Params, Test::rng());

         auto bytes = sk.private_key_bits();
         Botan::store_be(u32_at(bytes, lay.section_count()) + 1, &bytes[lay.section_count()]);
         const auto unknown = Botan::concat<Botan::secure_vector<uint8_t>>(
            Botan::store_be(uint32_t(0x7fffffff)), Botan::store_be(uint32_t(3)), std::array<uint8_t, 3>{1, 2, 3});
         bytes.insert(bytes.end(), unknown.begin(), unknown.end());

         const auto loaded = load(bytes);
         result.test_is_true("key with an unknown section signs validly", verify(sk, sign(loaded)));

         return result;
      }

      Test::Result test_malformed_encodings_are_rejected() {
         Test::Result result("XMSS^MT malformed private key encodings");

         const auto lay = layout();
         const Botan::XMSSMT_PrivateKey sk(Params, Test::rng());
         sign(sk);
         const auto bytes = sk.private_key_bits();

         const auto rejects = [&](std::string_view what, const auto& patch) {
            auto patched = bytes;
            patch(patched);
            result.test_throws<Botan::Decoding_Error>(what, [&] { load(patched); });
         };

         rejects("empty", [](auto& b) { b.clear(); });
         rejects("truncated fields", [&](auto& b) { b.resize(lay.section_count()); });
         rejects("truncated", [](auto& b) { b.pop_back(); });
         rejects("trailing data", [](auto& b) { b.push_back(0); });
         rejects("missing section", [&](auto& b) { Botan::store_be(uint32_t(Layers + 1), &b[lay.section_count()]); });
         rejects("wrong tree length", [&](auto& b) {
            Botan::store_be(static_cast<uint32_t>(lay.tree_end(0) - lay.tree_layer(0) - 1), &b[lay.tree_length(0)]);
         });
         rejects("empty tree", [&](auto& b) {
            b.resize(lay.tree_layer(0));
            Botan::store_be(uint32_t(0), &b[lay.tree_length(0)]);
         });
         rejects("layer out of range",
                 [&](auto& b) { Botan::store_be(uint32_t(Layers), &b[lay.tree_layer(Layers - 1)]); });
         rejects("repeated layer", [&](auto& b) { Botan::store_be(uint32_t(1), &b[lay.tree_layer(0)]); });

         return result;
      }

      Test::Result test_subtrees() {
         Test::Result result("XMSS^MT trees with subtrees");

         if(!Botan::has_filesystem_impl()) {
            result.test_note("Skipping due to missing filesystem access");
            return result;
         }

         // An XMSSMT-SHA2_40/2_192 key including both of its trees, since
         // computing these takes minutes. The next index is 1023, the last leaf
         // of the first subtree.
         Botan::DataSource_Memory pem(Test::read_data_file("pubkey/xmssmt_sha2_40_2_192.pem"));
         const auto sk = Botan::PKCS8::load_key(pem);

         for(size_t i = 0; i != 2; ++i) {
            result.test_is_true("signature using a recomputed subtree is valid", verify(*sk, sign(*sk)));
         }

         const auto reloaded = Botan::PKCS8::load_key(sk->private_key_info());
         result.test_is_true("signature of reloaded key is valid", verify(*sk, sign(*reloaded)));

         return result;
      }

      Test::Result test_exhausted_index() {
         Test::Result result("XMSS^MT index of exhausted keys");

         // 2^40 does not fit in the ceil(h/8) bytes used by signatures
         const Botan::XMSSMT_PrivateKey fresh(Botan::XMSSMT_Parameters::XMSSMT_SHA2_40_8_256, Test::rng());
         const auto sk = load(xmssmt_key_at_index(fresh, uint64_t(1) << 40));
         result.test_opt_u64_eq("key is exhausted", sk.remaining_operations(), 0);

         const auto bytes = sk.private_key_bits();
         const XMSSMT_SK_Layout lay(Botan::XMSSMT_Parameters::from_encoded_key(bytes));
         result.test_u64_eq("encoded index", Botan::load_be<uint64_t>(&bytes[lay.leaf_index()], 0), uint64_t(1) << 40);

         return result;
      }

   #if defined(BOTAN_TARGET_OS_HAS_THREADS)
      Test::Result test_concurrent_signing() {
         Test::Result result("XMSS^MT concurrent signing with separately loaded keys");

         const Botan::XMSSMT_PrivateKey sk(Params, Test::rng());
         const auto bytes = sk.private_key_bits();

         const auto uncached = without_trees(bytes);

         // More threads than key objects, so some objects are shared between
         // threads. The bottom tree changes every 32 signatures.
         constexpr size_t key_objects = 4;
         constexpr size_t threads = 8;
         constexpr size_t sigs_per_thread = 10;
         constexpr size_t total_sigs = threads * sigs_per_thread;

         std::vector<std::unique_ptr<Botan::XMSSMT_PrivateKey>> keys;
         for(size_t i = 0; i != key_objects; ++i) {
            keys.push_back(std::make_unique<Botan::XMSSMT_PrivateKey>((i % 2 == 0) ? load(bytes) : load(uncached)));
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
                  if(!indices.insert(signature_index(sigs[i])).second) {
                     result.test_failure(Botan::fmt("signature {} of thread {} reuses an index", i, t));
                  }
               }
            } catch(const std::exception& e) {
               result.test_failure(Botan::fmt("thread {} failed", t), e.what());
            }
         }

         result.test_sz_eq("each signature used its own index", indices.size(), total_sigs);
         result.test_is_true("indices are consecutive", !indices.empty() && *indices.rbegin() == total_sigs - 1);

         const auto sig = sign(load(keys[1]->private_key_bits()));
         result.test_u32_eq("reloaded key continues after all threads", signature_index(sig), total_sigs);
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
         Test::Result result("XMSS^MT signing within thread pool work");

         // Two layers of trees with 1024 leaves, which take long enough to compute
         // that the signatures overlap
         const Botan::XMSSMT_PrivateKey sk(Botan::XMSSMT_Parameters::XMSSMT_SHA2_20_2_256, Test::rng());

         const auto sign_as = [&](size_t t) {
            auto thread_rng = Test::new_rng(Botan::fmt("{} thread {}", result.who(), t));
            Botan::PK_Signer signer(sk, *thread_rng, Botan::PK_Signature_Options());
            return signer.sign_message(std::vector<uint8_t>{static_cast<uint8_t>(t)}, *thread_rng);
         };

         auto& pool = Botan::Thread_Pool::global_instance();
         const size_t workers = pool.worker_count();
         const auto remaining = sk.remaining_operations();

         auto outside = std::async(std::launch::async, sign_as, workers);

         // Once it has reserved its leaf, that thread is computing the bottom tree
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
               indices.insert(signature_index(sig));
            } catch(const std::exception& e) {
               result.test_failure(Botan::fmt("thread {} failed", t), e.what());
            }
         }

         result.test_sz_eq("each signature used its own index", indices.size(), workers + 1);

         return result;
      }
   #endif
};

BOTAN_REGISTER_TEST("pubkey", "xmssmt_sign", XMSSMT_Signature_Tests);
BOTAN_REGISTER_TEST("pubkey", "xmssmt_verify", XMSSMT_Signature_Verify_Tests);
BOTAN_REGISTER_TEST("pubkey", "xmssmt_modified_signatures", XMSSMT_Modified_Signature_Tests);
BOTAN_REGISTER_TEST("pubkey", "xmssmt_keygen", XMSSMT_Keygen_Tests);
BOTAN_REGISTER_TEST("pubkey", "xmssmt_keygen_reference", XMSSMT_Keygen_Reference_Test);
BOTAN_REGISTER_TEST("pubkey", "xmssmt_encoding", XMSSMT_Encoding_Test);
BOTAN_REGISTER_TEST_FN("pubkey", "xmssmt_unit_tests", xmssmt_parameters, xmssmt_statefulness, xmssmt_key_validation);

#endif

}  // namespace

}  // namespace Botan_Tests
