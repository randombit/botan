/*
* (C) 2017 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_PEM_CODEC)

   #include <botan/exceptn.h>
   #include <botan/hex.h>
   #include <botan/pem.h>
   #include <botan/internal/fmt.h>
   #include <botan/internal/mem_utils.h>

   #if defined(BOTAN_HAS_PUBLIC_KEY_CRYPTO)
      #include <botan/pk_keys.h>
   #endif

   #if defined(BOTAN_HAS_X509_CERTIFICATES)
      #include <botan/pkcs10.h>
      #include <botan/x509_crl.h>
      #include <botan/x509cert.h>
   #endif

namespace Botan_Tests {

namespace {

class PEM_Tests : public Test {
   private:
      static Test::Result test_decode_der_or_pem() {
         Test::Result result("PEM DER or PEM file contents");

         const auto decode = [](std::string_view input) {
            const auto [label, der] = Botan::PEM_Code::decode_der_or_pem(
               Botan::as_span_of_bytes(input.data(), input.size()), {"A", "B"}, "the test input");
            return label + ":" + Botan::hex_encode(der);
         };

         const std::string a = Botan::PEM_Code::encode(std::vector<uint8_t>{1, 2, 3}, "A");
         const std::string b = Botan::PEM_Code::encode(std::vector<uint8_t>{4, 5}, "B");
         const std::string other = Botan::PEM_Code::encode(std::vector<uint8_t>{9}, "OTHER");

         // An RFC 1421 encrypted key, with hyphens in its headers and body
         const std::string other_with_headers =
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n"
            "not-base64!\n-----END RSA PRIVATE KEY-----\n";
         const std::string other_hyphenated = "-----BEGIN X-Y Z-----\nAQ==\n-----END X-Y Z-----\n";
         const std::string spaced = "\n  -----BEGIN A----- \r\n  AQ ID \r\n\r\n-----END A-----  \n\n";

         result.test_str_eq("DER", decode(std::string("\x30\x00", 2)), ":3000");
         result.test_str_eq("one object among others", decode("text\n" + other + a + other), "A:010203");
         result.test_str_eq("another accepted label", decode(b), "B:0405");
         result.test_str_eq("whitespace is ignored", decode(spaced), "A:010203");
         result.test_str_eq("other objects are not decoded", decode(other_with_headers + a), "A:010203");
         result.test_str_eq("other labels with hyphens", decode(other_hyphenated + a), "A:010203");
         result.test_str_eq("text like a boundary", decode("-----BEGINNING OF REPORT-----\n" + a), "A:010203");
         result.test_throws<Botan::Decoding_Error>("two objects", [&]() { decode(a + b); });
         result.test_throws<Botan::Decoding_Error>("no object", [&]() { decode(other); });
         result.test_throws<Botan::Decoding_Error>("object with no end",
                                                   [&]() { decode("-----BEGIN OTHER-----\nAQ==\n" + a); });
         result.test_throws<Botan::Decoding_Error>("malformed object",
                                                   [&]() { decode("-----BEGIN B-----\nQR==\n-----END B-----\n"); });

         return result;
      }

      static Test::Result test_decode_bundle() {
         Test::Result result("PEM bundle");

         const auto decode = [](std::string_view input, bool skip_malformed) {
            std::string out;
            Botan::PEM_Code::decode_bundle(
               input, {"A", "B"}, skip_malformed, [&](std::string_view label, std::span<const uint8_t> contents) {
                  out += Botan::fmt("{}:{} ", label, Botan::hex_encode(contents));
               });
            return out;
         };

         const std::string a = Botan::PEM_Code::encode(std::vector<uint8_t>{1, 2, 3}, "A");
         const std::string b = Botan::PEM_Code::encode(std::vector<uint8_t>{4, 5}, "B");
         const std::string other = "-----BEGIN OTHER-----\nnot-base64!\n-----END OTHER-----\n";

         const std::string mixed = "text\n" + b + other + "-----BEGINNING OF REPORT-----\n" + a + a;
         for(const bool skip_malformed : {false, true}) {
            result.test_str_eq("no objects", decode("just text\n", skip_malformed), "");
            result.test_str_eq("objects in order", decode(mixed, skip_malformed), "B:0405 A:010203 A:010203 ");
         }

         const std::vector<std::pair<std::string, std::string>> malformed = {
            {"bad base64", "-----BEGIN A-----\nQR==\n-----END A-----\n"},
            {"no end", "-----BEGIN A-----\nAQID\n"},
            {"other object with no end", "-----BEGIN OTHER-----\nAQID\n"},
            {"mismatched end", "-----BEGIN A-----\nAQID\n-----END B-----\n"},
         };

         for(const auto& [what, bad] : malformed) {
            const std::string between = Botan::fmt("{}{}{}", b, bad, a);
            result.test_throws<Botan::Decoding_Error>(what + " is rejected", [&]() { decode(between, false); });
            result.test_str_eq(what + " is skipped", decode(between, true), "B:0405 A:010203 ");
            result.test_str_eq(what + " is skipped at the end", decode(Botan::fmt("{}{}", b, bad), true), "B:0405 ");
         }

         for(const bool skip_malformed : {false, true}) {
            result.test_throws<Test_Error>("exceptions from the callback are not skipped", [&]() {
               Botan::PEM_Code::decode_bundle(
                  a, {"A"}, skip_malformed, [](std::string_view /*label*/, std::span<const uint8_t> /*contents*/) {
                     throw Test_Error("callback");
                  });
            });
         }

         return result;
      }

   #if defined(BOTAN_TARGET_OS_HAS_FILESYSTEM) && defined(BOTAN_HAS_PUBLIC_KEY_CRYPTO)
      static Test::Result test_parse_file_of_directory() {
         Test::Result result("parse_file of a directory");

         // libstdc++ throws std::ios_base::failure when reading a directory, while libc++ reads nothing
         const std::string dir = Test::data_dir("x509");
         result.test_throws<Botan::Exception>("Public_Key", [&]() { Botan::Public_Key::parse_file(dir); });
      #if defined(BOTAN_HAS_X509_CERTIFICATES)
         result.test_throws<Botan::Exception>("X509_Certificate", [&]() { Botan::X509_Certificate::parse_file(dir); });
         result.test_throws<Botan::Exception>("X509_CRL", [&]() { Botan::X509_CRL::parse_file(dir); });
         result.test_throws<Botan::Exception>("PKCS10_Request", [&]() { Botan::PKCS10_Request::parse_file(dir); });
      #endif

         return result;
      }
   #endif

   public:
      std::vector<Test::Result> run() override {
         Test::Result result("PEM encoding");

         const std::vector<uint8_t> vec = {0, 1, 2, 3, 4};

         const std::string pem1 = Botan::PEM_Code::encode(vec, "BUNNY", 3);

         result.test_str_eq("PEM encoding", pem1, "-----BEGIN BUNNY-----\nAAE\nCAw\nQ=\n-----END BUNNY-----\n");

         std::string label1 = "this is overwritten";
         const Botan::secure_vector<uint8_t> decoded1 = Botan::PEM_Code::decode(pem1, label1);

         result.test_str_eq("PEM decoding label", label1, "BUNNY");

         const std::string after_text = "-----BEGINNING OF REPORT-----\n" + pem1;
         std::string label2;
         result.test_bin_eq(
            "PEM decoding after text like a boundary", Botan::PEM_Code::decode(after_text, label2), decoded1);
         result.test_str_eq("PEM decoding label after text like a boundary", label2, "BUNNY");
         result.test_bin_eq("PEM decoding with label after text like a boundary",
                            Botan::PEM_Code::decode_check_label(after_text, "BUNNY"),
                            decoded1);

         result.test_throws("PEM decoding unexpected label",
                            "PEM: Label mismatch, wanted 'FLOOFY' got 'BUNNY'",
                            [pem1]() { Botan::PEM_Code::decode_check_label(pem1, "FLOOFY"); });

         const std::string malformed_pem1 = "---BEGIN BUNNY-----\n-----END BUNNY-----";
         result.test_throws("PEM decoding bad init label", "PEM: No PEM header found", [malformed_pem1]() {
            Botan::PEM_Code::decode_check_label(malformed_pem1, "BUNNY");
         });

         const std::string malformed_pem2 = "-----BEGIN BUNNY-----\n-----END FLOOFY-----";
         result.test_throws("PEM decoding bad init label", "PEM: Malformed PEM trailer", [malformed_pem2]() {
            Botan::PEM_Code::decode_check_label(malformed_pem2, "BUNNY");
         });

         std::vector<Test::Result> results = {result, test_decode_der_or_pem(), test_decode_bundle()};
   #if defined(BOTAN_TARGET_OS_HAS_FILESYSTEM) && defined(BOTAN_HAS_PUBLIC_KEY_CRYPTO)
         results.push_back(test_parse_file_of_directory());
   #endif
         return results;
      }
};

BOTAN_REGISTER_TEST("pubkey", "pem", PEM_Tests);

}  // namespace

}  // namespace Botan_Tests

#endif
