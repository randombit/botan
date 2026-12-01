/*
* (C) 2021 Jack Lloyd
* (C) 2021 Hannes Rantzsch, René Meusel - neXenio
* (C) 2026 Amos Treiber, René Meusel - Rohde & Schwarz Networks and Cybersecurity GmbH
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_TLS_13)

   #include <botan/hex.h>
   #include <botan/tls_alert.h>
   #include <botan/tls_ciphersuite.h>
   #include <botan/tls_exceptn.h>
   #include <botan/tls_magic.h>
   #include <botan/tls_policy.h>
   #include <botan/internal/concat_util.h>
   #include <botan/internal/stl_util.h>
   #include <botan/internal/tls_cipher_state.h>
   #include <botan/internal/tls_record_layer_13.h>
   #include <array>
   #include <functional>
   #include <memory>
   #include <string>
   #include <variant>
   #include <vector>

namespace Botan_Tests {

namespace {

namespace TLS = Botan::TLS;

class Test_Policy : public Botan::TLS::Policy {
   public:
      explicit Test_Policy(std::function<size_t(size_t)> record_padding = {}) :
            m_record_padding(std::move(record_padding)) {}

      size_t record_padding_bytes(size_t plaintext_bytes) const override {
         return m_record_padding ? m_record_padding(plaintext_bytes) : 0;
      }

   private:
      std::function<size_t(size_t)> m_record_padding;
};

std::function<size_t(size_t)> pad_to_minimum_size(size_t minimum_record_size) {
   return [=](size_t plaintext_bytes) {
      return (plaintext_bytes < minimum_record_size) ? minimum_record_size - plaintext_bytes : 0;
   };
}

inline Botan::secure_vector<uint8_t> prepare_record(TLS::TLS_Record_Layer& rl,
                                                    const TLS::Policy& policy,
                                                    TLS::Record_Type type,
                                                    std::span<const uint8_t> payload,
                                                    TLS::Cipher_State* cipher_state) {
   Botan::secure_vector<uint8_t> out;
   rl.prepare_record(type, payload, policy, cipher_state, out);
   return out;
}

std::unique_ptr<TLS::Cipher_State> rfc8448_rtt1_handshake_traffic(
   Botan::TLS::Connection_Side side = Botan::TLS::Connection_Side::Client) {
   const auto transcript_hash = Botan::hex_decode(
      "86 0c 06 ed c0 78 58 ee 8e 78 f0 e7 42 8c 58 ed"
      "d6 b4 3f 2c a3 e6 e9 5f 02 ed 06 3c f0 e1 ca d8");
   auto shared_secret = Botan::hex_decode_locked(
      "8b d4 05 4f b5 5b 9d 63 fd fb ac f9 f0 4b 9f 0d"
      "35 e6 d6 3f 53 75 63 ef d4 62 72 90 0f 89 49 2d");
   const auto cipher = TLS::Ciphersuite::from_name("AES_128_GCM_SHA256").value();
   return TLS::Cipher_State::init_with_server_hello(
      side, TLS::TLS_Flavor::TLS, std::move(shared_secret), cipher, transcript_hash, {});
}

std::unique_ptr<TLS::Cipher_State> rfc8448_rtt1_appdata_traffic(
   Botan::TLS::Connection_Side side = Botan::TLS::Connection_Side::Client) {
   auto cs = rfc8448_rtt1_handshake_traffic(side);
   const auto transcript_hash_server_finished = Botan::hex_decode(
      "96 08 10 2a 0f 1c cc 6d b6 25 0b 7b 7e 41 7b 1a"
      "00 0e aa da 3d aa e4 77 7a 76 86 c9 ff 83 df 13");
   const auto transcript_hash_client_finished = Botan::hex_decode(
      "20 91 45 a9 6e e8 e2 a1 22 ff 81 00 47 cc 95 26"
      "84 65 8d 60 49 e8 64 29 42 6d b8 7c 54 ad 14 3d");
   cs->advance_with_server_finished(transcript_hash_server_finished);
   cs->advance_with_client_finished(transcript_hash_client_finished);
   BOTAN_ASSERT_NOMSG(cs->can_encrypt_application_traffic());
   BOTAN_ASSERT_NOMSG(cs->can_decrypt_application_traffic());
   return cs;
}

std::vector<Test::Result> record_size_boundaries() {
   auto parse_records = [](const std::vector<uint8_t>& data, TLS::Cipher_State* cs = nullptr) {
      // Parsing records is independent of the connection side, as the side only
      // influences the sending compat mode. Hence, a single run of this suite is
      // sufficient (arbitrarily hardcoded to server).
      auto rl = Botan::TLS::TLS_Record_Layer(TLS::Connection_Side::Server);
      rl.copy_data(data, true);
      return rl.next_record(cs);
   };

   return {CHECK("received the maximum size of an unprotected record",
                 [&](auto& result) {
                    std::vector<uint8_t> full_record{'\x16', '\x03', '\x03', '\x40', '\x00'};
                    full_record.resize(TLS::MAX_PLAINTEXT_SIZE + TLS::TLS_HEADER_SIZE);
                    const auto read = parse_records(full_record);
                    result.test_is_true("returned 'record'", !std::holds_alternative<TLS::BytesNeeded>(read));
                 }),

           CHECK("decryption would result in too large plaintext", [&](auto& result) {
              // In this case the ciphertext is within the allowed bounds, but the
              // decrypted plaintext would be too large.
              std::vector<uint8_t> huge_record{'\x17', '\x03', '\x03', '\x40', '\x12'};
              huge_record.resize(TLS::MAX_PLAINTEXT_SIZE + TLS::TLS_HEADER_SIZE + 16 /* AES-GCM tag */
                                 + 1                                                 /* encrypted type */
                                 + 1 /* illegal */);

              const auto cs = rfc8448_rtt1_handshake_traffic();
              result.test_throws("record too big",
                                 "Received an encrypted record that exceeds maximum plaintext size",
                                 [&] { parse_records(huge_record, cs.get()); });
           })};
}

std::vector<Test::Result> read_fragmented_records() {
   auto rl = Botan::TLS::TLS_Record_Layer(Botan::TLS::Connection_Side::Client);

   auto wait_for_more_bytes =
      [](Botan::TLS::BytesNeeded bytes_needed, auto& record_layer, std::vector<uint8_t> bytes, auto& result) {
         record_layer.copy_data(bytes, true);
         const auto rlr = record_layer.next_record();
         if(result.test_is_true("waiting for bytes", std::holds_alternative<TLS::BytesNeeded>(rlr))) {
            result.test_sz_eq("right amount", std::get<TLS::BytesNeeded>(rlr), bytes_needed);
         }
      };

   return {CHECK("change cipher spec in many small pieces",
                 [&](auto& result) {
                    const std::vector<uint8_t> ccs_record{'\x14', '\x03', '\x03', '\x00', '\x01', '\x01'};

                    wait_for_more_bytes(4, rl, {'\x14'}, result);
                    wait_for_more_bytes(3, rl, {'\x03'}, result);
                    wait_for_more_bytes(2, rl, {'\x03'}, result);
                    wait_for_more_bytes(1, rl, {'\x00'}, result);
                    wait_for_more_bytes(1, rl, {'\x01'}, result);

                    rl.copy_data(std::vector<uint8_t>{'\x01'}, true);
                    auto res1 = rl.next_record();
                    result.require("received something 1", !std::holds_alternative<TLS::BytesNeeded>(res1));

                    auto rec1 = std::get<TLS::ChangeCipherSpec_Record>(res1);
                    result.test_bin_eq("CCS byte is 0x01", rec1.payload, "01");

                    result.test_is_true("no more records", std::holds_alternative<TLS::BytesNeeded>(rl.next_record()));
                 }),

           CHECK("two change cipher specs in several pieces", [&](auto& result) {
              wait_for_more_bytes(1, rl, {'\x14', '\x03', '\x03', '\x00'}, result);

              rl.copy_data(std::vector<uint8_t>{'\x01', '\x01', /* second CCS starts here */ '\x14', '\x03'}, true);

              auto res2 = rl.next_record();
              result.require("received something 2", !std::holds_alternative<TLS::BytesNeeded>(res2));

              const auto rec2 = std::get<TLS::ChangeCipherSpec_Record>(res2);
              result.test_is_true("demands more bytes", std::holds_alternative<TLS::BytesNeeded>(rl.next_record()));

              wait_for_more_bytes(2, rl, {'\x03'}, result);

              rl.copy_data(std::vector<uint8_t>{'\x00', '\x01', '\x01'}, true);
              auto res3 = rl.next_record();
              result.require("received something 3", !std::holds_alternative<TLS::BytesNeeded>(res3));

              const auto rec3 = std::get<TLS::ChangeCipherSpec_Record>(res3);

              result.test_is_true("no more records", std::holds_alternative<TLS::BytesNeeded>(rl.next_record()));
           })};
}

std::vector<Test::Result> record_size_limits() {
   const auto record_length = [](auto& result, auto record) {
      result.require("has record", !std::holds_alternative<TLS::BytesNeeded>(record));
      return std::visit(Botan::overloaded{[&](TLS::BytesNeeded) -> size_t { return 0; },
                                          [](const auto& r) { return r.payload.size(); }},
                        record);
   };

   return {
      CHECK("no specified limits means protocol defaults",
            [&](Test::Result& result) {
               const auto csc = rfc8448_rtt1_appdata_traffic(Botan::TLS::Connection_Side::Client);
               auto rlc = Botan::TLS::TLS_Record_Layer(Botan::TLS::Connection_Side::Client);

               const auto rec1 = prepare_record(rlc,
                                                Test_Policy(),
                                                TLS::Record_Type::ApplicationData,
                                                std::vector<uint8_t>(Botan::TLS::MAX_PLAINTEXT_SIZE),
                                                csc.get());

               const auto css = rfc8448_rtt1_appdata_traffic(Botan::TLS::Connection_Side::Server);
               auto rls = Botan::TLS::TLS_Record_Layer(Botan::TLS::Connection_Side::Server);
               rls.copy_data(rec1, true);

               result.test_sz_eq("correct length record",
                                 record_length(result, rls.next_record(css.get())),
                                 Botan::TLS::MAX_PLAINTEXT_SIZE);

               result.test_throws<Botan::Invalid_Argument>(
                  "protocol default limit is enforced", "data size exceeds record payload size limit", [&] {
                     prepare_record(rlc,
                                    Test_Policy(),
                                    TLS::Record_Type::ApplicationData,
                                    std::vector<uint8_t>(Botan::TLS::MAX_PLAINTEXT_SIZE + 1),
                                    csc.get());
                  });
            }),

      CHECK(
         "outgoing record size limit",
         [&](Test::Result& result) {
            const auto cs = rfc8448_rtt1_appdata_traffic();
            auto rl = Botan::TLS::TLS_Record_Layer(Botan::TLS::Connection_Side::Client);

            rl.set_record_size_limits(127 + 1 /* content type byte */, Botan::TLS::MAX_PLAINTEXT_SIZE + 1);

            result.test_no_throw("application data", [&]() {
               prepare_record(
                  rl, Test_Policy(), TLS::Record_Type::ApplicationData, std::vector<uint8_t>(127), cs.get());
            });

            result.test_no_throw("handshake data", [&]() {
               prepare_record(rl, Test_Policy(), TLS::Record_Type::Handshake, std::vector<uint8_t>(127), cs.get());
            });

            result.test_throws<Botan::Invalid_Argument>(
               "application data exceeding the limit is rejected",
               "data size exceeds record payload size limit",
               [&]() {
                  prepare_record(
                     rl, Test_Policy(), TLS::Record_Type::ApplicationData, std::vector<uint8_t>(128), cs.get());
               });

            result.test_throws<Botan::Invalid_Argument>(
               "handshake data exceeding the limit is rejected", "data size exceeds record payload size limit", [&]() {
                  prepare_record(rl, Test_Policy(), TLS::Record_Type::Handshake, std::vector<uint8_t>(128), cs.get());
               });
         }),

      CHECK("outgoing record size limit can be changed",
            [&](Test::Result& result) {
               const auto cs = rfc8448_rtt1_appdata_traffic();
               auto rl = Botan::TLS::TLS_Record_Layer(Botan::TLS::Connection_Side::Client);

               rl.set_record_size_limits(127 + 1 /* content type byte */, Botan::TLS::MAX_PLAINTEXT_SIZE + 1);

               result.test_no_throw("allows smaller than previous limit", [&]() {
                  prepare_record(
                     rl, Test_Policy(), TLS::Record_Type::ApplicationData, std::vector<uint8_t>(127), cs.get());
               });

               rl.set_record_size_limits(Botan::TLS::MAX_PLAINTEXT_SIZE + 1, Botan::TLS::MAX_PLAINTEXT_SIZE + 1);

               result.test_no_throw("allows theoretical maximum", [&]() {
                  prepare_record(rl,
                                 Test_Policy(),
                                 TLS::Record_Type::ApplicationData,
                                 std::vector<uint8_t>(Botan::TLS::MAX_PLAINTEXT_SIZE),
                                 cs.get());
               });
            }),

      CHECK("outgoing record limit does not affect unencrypted records",
            [&](Test::Result& result) {
               auto rl = Botan::TLS::TLS_Record_Layer(Botan::TLS::Connection_Side::Client);

               rl.set_record_size_limits(127 + 1 /* content type byte */, Botan::TLS::MAX_PLAINTEXT_SIZE + 1);

               result.test_no_throw("allows theoretical maximum for unprotected record", [&] {
                  prepare_record(rl,
                                 Test_Policy(),
                                 TLS::Record_Type::Handshake,
                                 std::vector<uint8_t>(Botan::TLS::MAX_PLAINTEXT_SIZE),
                                 nullptr);
               });

               result.test_throws<Botan::Invalid_Argument>(
                  "unprotected record larger than the protocol limit is rejected",
                  "data size exceeds record payload size limit",
                  [&] {
                     prepare_record(rl,
                                    Test_Policy(),
                                    TLS::Record_Type::Handshake,
                                    std::vector<uint8_t>(Botan::TLS::MAX_PLAINTEXT_SIZE + 1),
                                    nullptr);
                  });
            }),

      CHECK("incoming limit is not checked on unprotected records",
            [&](Test::Result& result) {
               auto rlc = Botan::TLS::TLS_Record_Layer(Botan::TLS::Connection_Side::Client);

               rlc.set_record_size_limits(Botan::TLS::MAX_PLAINTEXT_SIZE + 1, 95 + 1);

               rlc.copy_data(Botan::concat(Botan::hex_decode("16 03 03 00 80"), std::vector<uint8_t>(128)), true);
               result.test_sz_eq("correct length record", record_length(result, rlc.next_record()), 128);
            }),

      CHECK("incoming limit is checked on protected records",
            [&](Test::Result& result) {
               constexpr size_t message_length = 105;

               auto css = rfc8448_rtt1_appdata_traffic();
               auto rls = Botan::TLS::TLS_Record_Layer(Botan::TLS::Connection_Side::Server);

               rls.set_record_size_limits(Botan::TLS::MAX_PLAINTEXT_SIZE + 1, message_length + 1);
               rls.copy_data(Botan::hex_decode("170303007a7b18af30323eb7a60629f6364a69807a966207008d04809355"
                                               "4e5b37c28b8595e493bc95dedae341d7cbddbe469ac2f92b513dc244a8df"
                                               "f73587f0a879345c2966189820edc5a58873188a4de5f6e98d0b180725f9"
                                               "2beec3b27a30c395ce53653f6278c30dc2a7379ed78be6d0362924a2cb8d"
                                               "c9b3daf435ae6e"),
                             true);

               result.test_sz_eq(
                  "correct length record", record_length(result, rls.next_record(css.get())), message_length);

               rls.copy_data(Botan::hex_decode("17030300987b18af30323eb7a60629f6364a69807a966207008d04809355"
                                               "4e5b37c28b8595e493bc95dedae341d7cbddbe469ac2f92b513dc244a8df"
                                               "f73587f0a879345c2966189820edc5a58873188a4de5f6e98d0b180725f9"
                                               "2beec3b27a30c395ce53653f6278c30dc2a7379ee00af947d947e1dccf47"
                                               "165c507c6c70682342aefce4cc9330b9808613f45cf792d31a16e2533c58"
                                               "795473aea6c700"),
                             true);

               result.test_throws("overflow detected",
                                  "Received an encrypted record that exceeds maximum plaintext size",
                                  [&] { rls.next_record(css.get()); });
            }),

      CHECK("padding requests are truncated to the negotiated record size limit",
            [&](Test::Result& result) {
               constexpr uint16_t limit = 1024;
               auto rl = Botan::TLS::TLS_Record_Layer(Botan::TLS::Connection_Side::Client);
               rl.set_record_size_limits(/* outgoing_limit = */ limit,
                                         /* incoming_limit = */ limit);

               auto cs = rfc8448_rtt1_appdata_traffic();
               const std::array<uint8_t, 5> data = {0x01, 0x02, 0x03, 0x04, 0x05};
               const auto cts = prepare_record(
                  rl, Test_Policy(pad_to_minimum_size(4096)), TLS::Record_Type::ApplicationData, data, cs.get());

               const auto expected_length = cs->encrypt_output_length(limit) + Botan::TLS::TLS_HEADER_SIZE;
               result.test_sz_eq("record was padded to the limit only", cts.size(), expected_length);
            }),

      CHECK("padding requests are truncated to the protocol's plaintext size limit",
            [&](Test::Result& result) {
               auto rl = Botan::TLS::TLS_Record_Layer(Botan::TLS::Connection_Side::Client);

               auto cs = rfc8448_rtt1_appdata_traffic();
               const std::array<uint8_t, 5> data = {0x01, 0x02, 0x03, 0x04, 0x05};
               const auto cts = prepare_record(rl,
                                               Test_Policy([](size_t) -> size_t { return 100000; }),
                                               TLS::Record_Type::ApplicationData,
                                               data,
                                               cs.get());

               const auto expected_length =
                  cs->encrypt_output_length(Botan::TLS::MAX_PLAINTEXT_SIZE + 1) + Botan::TLS::TLS_HEADER_SIZE;
               result.test_sz_eq("record was padded to the protocol limit only", cts.size(), expected_length);
            }),

      CHECK("preparing a record where minimum_record_size == maximum_size_limit",
            [&](Test::Result& result) {
               constexpr uint16_t limit = 1024;
               auto rl = Botan::TLS::TLS_Record_Layer(Botan::TLS::Connection_Side::Client);
               rl.set_record_size_limits(/* outgoing_limit = */ limit,
                                         /* incoming_limit = */ limit);

               auto cs = rfc8448_rtt1_appdata_traffic();
               const std::array<uint8_t, 5> data = {0x01, 0x02, 0x03, 0x04, 0x05};
               const auto record = prepare_record(
                  rl, Test_Policy(pad_to_minimum_size(limit)), TLS::Record_Type::ApplicationData, data, cs.get());

               const auto expected_length = cs->encrypt_output_length(limit) + Botan::TLS::TLS_HEADER_SIZE;
               result.test_sz_eq("encryption result has the correct length", record.size(), expected_length);
            }),

      CHECK("pad records to a block boundary",
            [&](Test::Result& result) {
               auto rl = Botan::TLS::TLS_Record_Layer(Botan::TLS::Connection_Side::Client);
               auto cs = rfc8448_rtt1_appdata_traffic();

               for(const size_t data_size : {0, 5, 31, 32, 100}) {
                  const auto cts = prepare_record(rl,
                                                  Test_Policy([](size_t ptb) { return (32 - ptb % 32) % 32; }),
                                                  TLS::Record_Type::ApplicationData,
                                                  std::vector<uint8_t>(data_size),
                                                  cs.get());

                  // plaintext is data plus one content type byte, rounded up
                  // to the next multiple of 32
                  const size_t padded_pt_size = (data_size + 1 + 31) / 32 * 32;
                  const auto expected_length = cs->encrypt_output_length(padded_pt_size) + Botan::TLS::TLS_HEADER_SIZE;
                  result.test_sz_eq("record is padded to a 32-byte boundary", cts.size(), expected_length);
               }
            }),
   };
}

std::vector<Test::Result> record_layer_api_surface() {
   return {
      CHECK("record payload size limit",
            [&](Test::Result& result) {
               auto rl = Botan::TLS::TLS_Record_Layer(Botan::TLS::Connection_Side::Client);
               const auto cs = rfc8448_rtt1_appdata_traffic();

               result.test_sz_eq("unprotected records may carry the protocol's plaintext maximum",
                                 rl.record_payload_size_limit(Test_Policy()),
                                 Botan::TLS::MAX_PLAINTEXT_SIZE);

               // The content type byte appended to protected plaintext counts
               // towards the record size limit
               result.test_sz_eq("protected records must account for the content type byte",
                                 rl.record_payload_size_limit(Test_Policy(), cs.get()),
                                 Botan::TLS::MAX_PLAINTEXT_SIZE);

               rl.set_record_size_limits(127 + 1 /* content type byte */, Botan::TLS::MAX_PLAINTEXT_SIZE + 1);

               result.test_sz_eq("negotiated outgoing limit is respected for protected records",
                                 rl.record_payload_size_limit(Test_Policy(), cs.get()),
                                 127);

               result.test_sz_eq("negotiated limit does not apply to unprotected records",
                                 rl.record_payload_size_limit(Test_Policy()),
                                 Botan::TLS::MAX_PLAINTEXT_SIZE);
            }),

      CHECK("record size limit argument validation",
            [&](Test::Result& result) {
               auto rl = Botan::TLS::TLS_Record_Layer(Botan::TLS::Connection_Side::Client);

               // RFC 8449 4.
               //    Endpoints MUST NOT send a "record_size_limit" extension
               //    with a value smaller than 64.
               result.test_throws<Botan::Invalid_Argument>("outgoing limit below 64 is rejected", [&] {
                  rl.set_record_size_limits(63, Botan::TLS::MAX_PLAINTEXT_SIZE + 1);
               });
               result.test_throws<Botan::Invalid_Argument>("incoming limit below 64 is rejected",
                                                           [&] { rl.set_record_size_limits(64, 63); });
               result.test_throws<Botan::Invalid_Argument>(
                  "incoming limit above the protocol maximum is rejected",
                  [&] { rl.set_record_size_limits(64, Botan::TLS::MAX_PLAINTEXT_SIZE + 2); });

               // RFC 8449 4.
               //    Even if a larger record size limit is provided by a peer,
               //    an endpoint MUST NOT send records larger than the
               //    protocol-defined limit [...]
               rl.set_record_size_limits(0xFFFF, Botan::TLS::MAX_PLAINTEXT_SIZE + 1);
               result.test_sz_eq("outgoing limit is clamped to the protocol maximum",
                                 rl.outgoing_record_size_limit(),
                                 Botan::TLS::MAX_PLAINTEXT_SIZE + 1);
            }),
   };
}

std::vector<Test::Result> record_number_reporting() {
   return {
      CHECK("unprotected records report something",
            [&](Test::Result& result) {
               auto rl = TLS::TLS_Record_Layer(TLS::Connection_Side::Client);
               Botan::secure_vector<uint8_t> out;
               const auto rn = rl.prepare_record(
                  TLS::Record_Type::Handshake, std::array<uint8_t, 5>{0}, Test_Policy(), nullptr, out);
               result.test_is_true("unprotected record reports the Unprotected epoch", rn.epoch.is_unprotected());
            }),

      CHECK("protected records report the cipher state's epoch and sequence number",
            [&](Test::Result& result) {
               const auto cs = rfc8448_rtt1_appdata_traffic(TLS::Connection_Side::Client);
               auto rl = TLS::TLS_Record_Layer(TLS::Connection_Side::Client);

               result.test_u64_eq("write sequence starts at 0", cs->current_write_sequence_number(), 0);

               Botan::secure_vector<uint8_t> out1;
               const auto rn1 = rl.prepare_record(
                  TLS::Record_Type::ApplicationData, std::array<uint8_t, 5>{0}, Test_Policy(), cs.get(), out1);
               result.test_is_true("first record reports the current write epoch",
                                   rn1.epoch == cs->current_write_epoch_number());
               result.test_u64_eq("first record reports sequence number 0", rn1.sequence_number, 0);
               result.test_u64_eq("write sequence advanced to 1", cs->current_write_sequence_number(), 1);

               Botan::secure_vector<uint8_t> out2;
               const auto rn2 = rl.prepare_record(
                  TLS::Record_Type::ApplicationData, std::array<uint8_t, 5>{0}, Test_Policy(), cs.get(), out2);
               result.test_is_true("second record reports the current write epoch",
                                   rn2.epoch == cs->current_write_epoch_number());
               result.test_u64_eq("second record reports sequence number 1", rn2.sequence_number, 1);
               result.test_u64_eq("write sequence advanced to 2", cs->current_write_sequence_number(), 2);
            }),
   };
}

std::vector<Test::Result> record_structure() {
   namespace TLS = Botan::TLS;

   const auto server_hello = Botan::hex_decode(
      "16 03 03 00 5a 02 00 00 56 03 03 a6"
      "af 06 a4 12 18 60 dc 5e 6e 60 24 9c d3 4c 95 93 0c 8a c5 cb 14"
      "34 da c1 55 77 2e d3 e2 69 28 00 13 01 00 00 2e 00 33 00 24 00"
      "1d 00 20 c9 82 88 76 11 20 95 fe 66 76 2b db f7 c6 72 e1 56 d6"
      "cc 25 3b 83 3d f1 dd 69 b1 b0 4e 75 1f 0f 00 2b 00 02 03 04");

   const auto encrypted =
      Botan::hex_decode("17 03 03 00 1A 90 78 6D 7E 6F A8 F7 67 1F 6D 05 F7 24 18 F5 DB 43 F7 0B 9E 48 A6 96 B6 5B EC");

   return {
      CHECK("can read a full record",
            [&](Test::Result& result) {
               TLS::Record_TLS record;
               record.append(server_hello);

               result.test_is_true("is complete", record.complete());
               result.test_sz_eq("has all bytes", record.missing_bytes_hint(), 0);
               result.test_enum_eq("has correct type", record.type(), TLS::Record_Type::Handshake);
               result.test_is_true("has correct version", record.legacy_version() == TLS::Protocol_Version(0x0303));
               result.test_sz_eq("has correct payload length", record.payload_length(), 90);
               result.test_sz_eq("has correct record size", record.stored_bytes(), 95);
            }),

      CHECK("can read a single header byte",
            [&](Test::Result& result) {
               TLS::Record_TLS record;
               record.append(std::span{server_hello}.first(1));

               result.test_is_false("is not complete", record.complete());
               result.test_sz_eq("has missing bytes", record.missing_bytes_hint(), 4 /* to complete the header */);
               result.test_sz_eq("has stored a single byte", record.stored_bytes(), 1);

               result.test_throws("cannot read type", [&] { record.type(); });
               result.test_throws("cannot read version", [&] { record.legacy_version(); });
               result.test_throws("cannot read length", [&] { record.payload_length(); });
            }),

      CHECK("can read a full header",
            [&](Test::Result& result) {
               TLS::Record_TLS record;
               record.append(std::span{server_hello}.first(TLS::TLS_HEADER_SIZE));

               result.test_is_false("is not complete", record.complete());
               result.test_sz_eq("has missing bytes", record.missing_bytes_hint(), 90 /* to complete the payload */);
               result.test_sz_eq("has stored the header bytes", record.stored_bytes(), TLS::TLS_HEADER_SIZE);

               result.test_enum_eq("has correct type", record.type(), TLS::Record_Type::Handshake);
               result.test_is_true("has correct version", record.legacy_version() == TLS::Protocol_Version(0x0303));
               result.test_sz_eq("has correct length", record.payload_length(), 90);
            }),

      CHECK("reads only one record from a larger buffer",
            [&](Test::Result& result) {
               TLS::Record_TLS record;
               record.append(Botan::concat(server_hello, encrypted));

               result.test_is_true("is complete", record.complete());
               result.test_sz_eq("has all bytes", record.missing_bytes_hint(), 0);
               result.test_sz_eq("has stored the header and payload bytes", record.stored_bytes(), 95);

               result.test_enum_eq("has correct type", record.type(), TLS::Record_Type::Handshake);
               result.test_is_true("has correct version", record.legacy_version() == TLS::Protocol_Version(0x0303));
               result.test_sz_eq("has correct length", record.payload_length(), 90);
            }),

      CHECK("incomplete record can be extended",
            [&](Test::Result& result) {
               TLS::Record_TLS record;

               result.test_is_false("is not complete", record.complete());
               result.test_sz_eq("has missing bytes", record.missing_bytes_hint(), TLS::TLS_HEADER_SIZE);
               result.test_sz_eq("has stored no bytes", record.stored_bytes(), 0);

               // Read the record byte-by-byte
               for(size_t i = 0; i < server_hello.size(); ++i) {
                  const size_t consumed = record.append(std::span{server_hello}.subspan(i, 1));
                  result.test_sz_eq("consumed one byte", consumed, 1);

                  if(i < TLS::TLS_HEADER_SIZE - 1) {
                     result.test_is_false("is not complete", record.complete());
                     result.test_sz_eq("has missing bytes", record.missing_bytes_hint(), TLS::TLS_HEADER_SIZE - i - 1);
                  } else if(i < server_hello.size() - 1) {
                     result.test_is_false("is not complete", record.complete());
                     result.test_sz_eq("has missing bytes", record.missing_bytes_hint(), server_hello.size() - i - 1);
                  }
               }

               result.test_is_true("is complete", record.complete());
               result.test_sz_eq("has all bytes", record.missing_bytes_hint(), 0);
               result.test_sz_eq("has stored the header and payload bytes", record.stored_bytes(), 95);
               result.test_enum_eq("has correct type", record.type(), TLS::Record_Type::Handshake);
               result.test_is_true("has correct version", record.legacy_version() == TLS::Protocol_Version(0x0303));
               result.test_sz_eq("has correct length", record.payload_length(), 90);
            }),

      CHECK("after reading only the header, the record completes given a larger buffer",
            [&](Test::Result& result) {
               const auto two_records = Botan::concat(server_hello, encrypted);
               TLS::Record_TLS record;
               record.append(std::span{two_records}.first(TLS::TLS_HEADER_SIZE));

               result.test_is_false("is not complete", record.complete());
               result.test_sz_eq("has missing bytes", record.missing_bytes_hint(), 90);
               result.test_sz_eq("has stored the header bytes", record.stored_bytes(), TLS::TLS_HEADER_SIZE);

               const size_t consumed = record.append(std::span{two_records}.subspan(TLS::TLS_HEADER_SIZE));
               result.test_sz_eq("consumed payload bytes of the first record", consumed, 90);

               result.test_is_true("is complete", record.complete());
               result.test_sz_eq("has all bytes", record.missing_bytes_hint(), 0);
               result.test_sz_eq("has stored the header and payload bytes", record.stored_bytes(), 95);
               result.test_enum_eq("has correct type", record.type(), TLS::Record_Type::Handshake);
               result.test_is_true("has correct version", record.legacy_version() == TLS::Protocol_Version(0x0303));
               result.test_sz_eq("has correct length", record.payload_length(), 90);
            }),

      CHECK("after reading a partial header, the record completes given a larger buffer",
            [&](Test::Result& result) {
               const auto two_records = Botan::concat(server_hello, encrypted);
               TLS::Record_TLS record;
               record.append(std::span{two_records}.first(TLS::TLS_HEADER_SIZE - 1));

               result.test_is_false("is not complete", record.complete());
               result.test_sz_eq("has missing bytes", record.missing_bytes_hint(), 1 /* to complete the header*/);
               result.test_sz_eq("has stored the header bytes", record.stored_bytes(), TLS::TLS_HEADER_SIZE - 1);

               const size_t consumed = record.append(std::span{two_records}.subspan(TLS::TLS_HEADER_SIZE - 1));
               result.test_sz_eq("consumed payload bytes of the first record", consumed, 91);

               result.test_is_true("is complete", record.complete());
               result.test_sz_eq("has all bytes", record.missing_bytes_hint(), 0);
               result.test_sz_eq("has stored the header and payload bytes", record.stored_bytes(), 95);
               result.test_enum_eq("has correct type", record.type(), TLS::Record_Type::Handshake);
               result.test_is_true("has correct version", record.legacy_version() == TLS::Protocol_Version(0x0303));
               result.test_sz_eq("has correct length", record.payload_length(), 90);
            }),

      CHECK("appending to an already-complete record is not allowed",
            [&](Test::Result& result) {
               TLS::Record_TLS record;
               record.append(server_hello);
               result.test_is_true("is complete", record.complete());
               result.test_throws("cannot append to a complete record",
                                  [&] { record.append(std::span{encrypted}.first(1)); });
            }),

      CHECK("after completing a record, the payload can be extracted",
            [&](Test::Result& result) {
               TLS::Record_TLS record;
               record.append(server_hello);

               result.require("complete", record.complete());
               auto payload = record.take_payload();
               result.test_bin_eq("payload", payload, std::span{server_hello}.subspan(TLS::TLS_HEADER_SIZE));
               result.test_is_false("not complete", record.complete());
            }),
   };
}

/**
 * Single reads and writes of the record layer. The rows are described at the
 * top of the data file.
 */
class TLS_13_Record_Layer_KAT final : public Text_Based_Test {
   public:
      TLS_13_Record_Layer_KAT() :
            Text_Based_Test("tls_13_record_layer.vec",
                            "Side,Exception",
                            "Keys,FinishedTranscripts,CompatMode,"
                            "Input,UnprotectedRecords,Records,BytesNeeded,"
                            "Record,PadTo,Output,Alert") {}

      Test::Result run_one_test(const std::string& header, const VarMap& vars) override {
         Test::Result result("TLS 1.3 record layer " + header);

         std::string exception;
         std::string alert;

         try {
            if(header == "read") {
               read(result, vars);
            } else {
               write(result, vars);
            }
         } catch(const TLS::TLS_Exception& ex) {
            exception = ex.what();
            alert = TLS::Alert(ex.type()).type_string();
         } catch(const std::exception& ex) {
            exception = ex.what();
         }

         // Some messages end in the place they were thrown from
         const auto expected = vars.get_req_str("Exception");
         result.test_str_eq("exception", expected.empty() ? exception : exception.substr(0, expected.size()), expected);
         result.test_str_eq("alert", alert, vars.get_opt_str("Alert", ""));

         return result;
      }

   private:
      static void read(Test::Result& result, const VarMap& vars) {
         const auto cipher_state = traffic_keys(vars);
         const auto expected =
            vars.has_key("Records") ? vars.get_req_bin_list("Records") : std::vector<std::vector<uint8_t>>();
         const size_t unprotected_records = vars.get_opt_sz("UnprotectedRecords", 0);

         TLS::TLS_Record_Layer record_layer(side(vars));
         if(!compat_mode(vars)) {
            record_layer.disable_receiving_compat_mode();
         }
         record_layer.copy_data(vars.get_opt_bin("Input"), true);

         for(size_t records_read = 0;; ++records_read) {
            const auto read =
               record_layer.next_record(records_read < unprotected_records ? nullptr : cipher_state.get());

            if(const auto* bytes_needed = std::get_if<TLS::BytesNeeded>(&read)) {
               result.test_sz_eq("number of records", records_read, expected.size());
               result.test_sz_eq("bytes needed", *bytes_needed, vars.get_opt_sz("BytesNeeded", 0));
               return;
            }

            result.require("record is expected", records_read < expected.size());
            result.test_bin_eq("record", type_and_content(read), expected[records_read]);
         }
      }

      static void write(Test::Result& result, const VarMap& vars) {
         const auto cipher_state = traffic_keys(vars);
         const auto record = vars.get_req_bin("Record");
         const Test_Policy policy(pad_to_minimum_size(vars.get_opt_sz("PadTo", 0)));

         TLS::TLS_Record_Layer record_layer(side(vars));
         if(!compat_mode(vars)) {
            record_layer.disable_sending_compat_mode();
         }

         const auto type = static_cast<TLS::Record_Type>(record.at(0));
         const auto content = std::span{record}.subspan(1);
         const auto output = prepare_record(record_layer, policy, type, content, cipher_state.get());
         result.test_bin_eq("output", output, vars.get_req_bin("Output"));
      }

      static TLS::Connection_Side side(const VarMap& vars) {
         const auto side = vars.get_req_str("Side");
         if(side != "Client" && side != "Server") {
            throw Test_Error("Unknown Side " + side);
         }
         return (side == "Client") ? TLS::Connection_Side::Client : TLS::Connection_Side::Server;
      }

      static bool compat_mode(const VarMap& vars) {
         return !vars.has_key("CompatMode") || vars.get_req_bool("CompatMode");
      }

      static std::unique_ptr<TLS::Cipher_State> traffic_keys(const VarMap& vars) {
         const auto keys = vars.get_opt_str("Keys", "None");
         if(keys == "None") {
            return nullptr;
         } else if(keys == "Handshake") {
            return rfc8448_rtt1_handshake_traffic(side(vars));
         } else if(keys != "Application") {
            throw Test_Error("Unknown Keys " + keys);
         } else if(!vars.has_key("FinishedTranscripts")) {
            return rfc8448_rtt1_appdata_traffic(side(vars));
         } else {
            const auto transcript_hashes = vars.get_req_bin_list("FinishedTranscripts");
            auto cipher_state = rfc8448_rtt1_handshake_traffic(side(vars));
            cipher_state->advance_with_server_finished(transcript_hashes.at(0));
            cipher_state->advance_with_client_finished(transcript_hashes.at(1));
            return cipher_state;
         }
      }

      static std::vector<uint8_t> type_and_content(const TLS::Record_Layer::ReadResult& read) {
         const auto with_type = [](TLS::Record_Type type, const TLS::Record_Content& record) {
            return Botan::concat<std::vector<uint8_t>>(std::array{static_cast<uint8_t>(type)}, record.payload);
         };

         return std::visit(
            Botan::overloaded{
               [&](const TLS::ChangeCipherSpec_Record& r) { return with_type(TLS::Record_Type::ChangeCipherSpec, r); },
               [&](const TLS::Alert_Record& r) { return with_type(TLS::Record_Type::Alert, r); },
               [&](const TLS::Handshake_Record& r) { return with_type(TLS::Record_Type::Handshake, r); },
               [&](const TLS::ApplicationData_Record& r) { return with_type(TLS::Record_Type::ApplicationData, r); },
               [&](const TLS::ACK_Record& r) { return with_type(TLS::Record_Type::ACK, r); },
               [](TLS::BytesNeeded) { return std::vector<uint8_t>(); },
            },
            read);
      }
};

BOTAN_REGISTER_TEST("tls", "tls_record_layer_13_kat", TLS_13_Record_Layer_KAT);

}  // namespace

BOTAN_REGISTER_TEST_FN("tls",
                       "tls_record_layer_13",
                       record_size_boundaries,
                       read_fragmented_records,
                       record_size_limits,
                       record_layer_api_surface,
                       record_number_reporting);

BOTAN_REGISTER_TEST_FN("tls", "tls_record_13", record_structure);

}  // namespace Botan_Tests

#endif
