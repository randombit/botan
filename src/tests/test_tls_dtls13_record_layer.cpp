/*
* (C) 2026 Jack Lloyd
* (C) 2026 Amos Treiber, René Meusel - Rohde & Schwarz Networks and Cybersecurity GmbH
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_DTLS_13)

   #include <botan/hex.h>
   #include <botan/tls.h>

   #include <botan/internal/buffer_slicer.h>
   #include <botan/internal/concat_util.h>
   #include <botan/internal/tls_cipher_state.h>
   #include <botan/internal/tls_cipher_state_dtls13.h>
   #include <botan/internal/tls_record_dtls13.h>
   #include <botan/internal/tls_record_layer_dtls13.h>
   #include <botan/internal/tls_types_13.h>
   #include <botan/internal/tls_utils_dtls13.h>

namespace TLS = Botan::TLS;

namespace Botan_Tests {

namespace {

constexpr auto epoch_appdata_0 = TLS::EpochNumber::create(3);

auto create_policy(std::optional<uint16_t> minimum_record_size = {},
                   std::optional<size_t> maximum_queued_acknowledgements = {},
                   std::optional<size_t> maximum_deprotection_failures = {},
                   std::optional<size_t> mtu = {},
                   std::optional<size_t> padding_bytes = {}) {
   class Test_Policy : public Botan::TLS::Policy {
      public:
         Test_Policy(std::optional<uint16_t> minimum_record_size,
                     std::optional<size_t> maximum_queued_acknowledgements,
                     std::optional<size_t> maximum_deprotection_failures,
                     std::optional<size_t> mtu,
                     std::optional<size_t> padding_bytes) :
               m_minimum_record_size(minimum_record_size),
               m_maximum_queued_acknowledgements(maximum_queued_acknowledgements),
               m_maximum_deprotection_failures(maximum_deprotection_failures),
               m_mtu(mtu),
               m_padding_bytes(padding_bytes) {}

         size_t record_padding_bytes(size_t plaintext_bytes) const override {
            if(m_padding_bytes.has_value()) {
               return *m_padding_bytes;
            }
            return plaintext_bytes < m_minimum_record_size ? *m_minimum_record_size - plaintext_bytes : 0;
         }

         size_t dtls_default_mtu() const override { return m_mtu.value_or(Policy::dtls_default_mtu()); }

         size_t dtls_maximum_queued_acknowledgements() const override {
            return m_maximum_queued_acknowledgements.value_or(Policy::dtls_maximum_queued_acknowledgements());
         }

         size_t dtls_maximum_deprotection_failures() const override {
            return m_maximum_deprotection_failures.value_or(Policy::dtls_maximum_deprotection_failures());
         }

      private:
         std::optional<uint16_t> m_minimum_record_size;
         std::optional<size_t> m_maximum_queued_acknowledgements;
         std::optional<size_t> m_maximum_deprotection_failures;
         std::optional<size_t> m_mtu;
         std::optional<size_t> m_padding_bytes;
   };

   return std::make_shared<Test_Policy>(
      minimum_record_size, maximum_queued_acknowledgements, maximum_deprotection_failures, mtu, padding_bytes);
}

std::unique_ptr<TLS::Cipher_State> make_cipher_state(TLS::Connection_Side side,
                                                     std::string_view suite = "AES_128_GCM_SHA256") {
   const auto cipher = TLS::Ciphersuite::from_name(suite).value();
   return TLS::Cipher_State::init_with_server_hello(
      side, TLS::TLS_Flavor::DTLS, Botan::secure_vector<uint8_t>(32, 0x00), cipher, std::vector<uint8_t>(32, 0x00), {});
}

void advance_to_application_traffic(TLS::Cipher_State& cs) {
   const std::vector<uint8_t> dummy_transcript_hash(32, 0x42);
   cs.advance_with_server_finished(dummy_transcript_hash);
   cs.advance_with_client_finished(dummy_transcript_hash);
}

TLS::PackedHandshakeMessageFragments packed(std::span<const uint8_t> fragment) {
   return TLS::PackedHandshakeMessageFragments(std::vector<uint8_t>(fragment.begin(), fragment.end()));
}

Botan::secure_vector<uint8_t> prepare_record(TLS::DTLS_Record_Layer& rl,
                                             const TLS::Policy& policy,
                                             TLS::Record_Type type,
                                             std::span<const uint8_t> payload,
                                             TLS::Cipher_State* cipher_state = nullptr) {
   Botan::secure_vector<uint8_t> out;
   rl.prepare_record(type, payload, policy, cipher_state, out);
   return out;
}

Botan::secure_vector<uint8_t> prepare_handshake_record(TLS::DTLS_Record_Layer& rl,
                                                       const TLS::Policy& policy,
                                                       std::span<const uint8_t> fragment,
                                                       TLS::Cipher_State* cipher_state = nullptr) {
   Botan::secure_vector<uint8_t> out;
   rl.prepare_handshake_record(packed(fragment), out, policy, cipher_state);
   return out;
}

auto parse_header(std::span<const uint8_t> bytes, std::optional<size_t> cid_length) {
   Botan::BufferSlicer bs(bytes);
   return TLS::UnifiedHeader_DTLS::parse(bs, cid_length);
}

std::vector<Test::Result> read_clienthello_record() {
   const auto client_hello_record = Botan::hex_decode(  // from wolfssl
      "16 fe fd 00 00 00 00 00 00 00 00 01 fa 01 00 01 ee 00 00 00 00"
      "00 00 01 ee fe fd 9a 71 88 3e 33 0e f5 ac f3 1a 3e 34 b6 28 59"
      "cf b5 4b 25 14 e9 fd 7a 88 56 7b 3c 91 56 76 3a 4e 00 00 00 36"
      "13 02 13 01 13 03 c0 2c c0 2b c0 30 c0 2f 00 9f 00 9e cc a9 cc"
      "a8 cc aa c0 27 c0 23 c0 28 c0 24 c0 0a c0 09 c0 14 c0 13 00 6b"
      "00 67 00 39 00 33 cc 14 cc 13 cc 15 01 00 01 8e 00 2b 00 03 02"
      "fe fc 00 0d 00 1c 00 1a 06 03 05 03 04 03 08 06 08 0b 08 05 08"
      "0a 08 04 08 09 06 01 05 01 04 01 03 01 00 0a 00 10 00 0e 11 ed"
      "11 eb 00 19 00 18 00 17 00 15 01 00 00 16 00 00 00 33 01 4b 01"
      "49 00 17 00 41 04 9d 51 3d c7 9b ad 20 a2 4d 54 f7 24 72 ea 25"
      "df 33 0f 51 7e c6 69 34 db 6b 20 52 94 74 ee 2b 4e 3d ad 4b 5d"
      "d6 83 df 82 13 90 be f2 b6 55 67 87 cd a4 30 37 62 e0 6e 45 31"
      "04 1a 5e d0 56 17 97 01 00 01 00 13 9d f5 5b 77 eb 78 86 b2 87"
      "e4 f7 28 7b 09 62 99 ca 70 30 0a 7a 5d 1f 1a fd 78 fd 6a 7b 49"
      "49 ac 66 49 62 48 a7 bc 05 37 cd f0 c3 95 f4 f1 e5 d1 07 dc 8a"
      "48 4a 2a 73 c2 0f 2d 29 66 8f e2 33 69 79 f9 df c8 91 99 20 e4"
      "dc 6d 56 e4 a9 34 bd f5 bc d8 05 b6 f7 de 6c 0b 29 81 7b 60 c5"
      "58 2d 76 7c 4b d9 59 84 65 bb 19 90 a4 13 e4 69 db 5d 2b 7d 03"
      "c3 ef f1 fe 1d f6 3e 9b af fd 69 48 31 74 1a 54 6b 43 05 1c ae"
      "08 90 6d 4e 8b b4 86 e9 90 58 1e bb 34 06 9b 31 eb 11 18 4c aa"
      "84 14 a0 04 0f 71 1b 09 93 c2 b2 ca 0e c1 53 2b 9e 2c 5e 24 92"
      "73 09 72 54 82 40 14 a8 48 9c 9e ab 80 31 36 2c b1 5d fd b7 c1"
      "65 bb b6 c4 e1 9f 0c 53 5c 8d 08 95 28 9c 7a 69 b4 2c 4e 5a b0"
      "b4 9f a1 b3 cd d9 ff 37 78 2d 1f cf ff 4d 76 32 6c d5 fc eb 1a"
      "2c e2 9e 04 85 d3 af 10 3c 4c fa b6 6e 47 66");

   const auto policy = create_policy();

   return {
      CHECK("Parse ClientHello",
            [&](Test::Result& result) {
               TLS::DTLS_Record_Layer rl{*policy};
               result.test_is_true("ingest client hello", rl.copy_data(client_hello_record, false));

               const auto read = rl.next_record();
               result.require("received something", !std::holds_alternative<TLS::BytesNeeded>(read));
               const auto record = std::get<TLS::Handshake_Record>(read);

               result.test_enum_eq("received handshake", record.type, TLS::Record_Type::Handshake);
               result.test_u64_eq("sequence_number is 0", record.sequence_number.value(), 0);
               result.test_is_true("epoch is 0", record.epoch->is_unprotected());
               result.test_bin_eq("received handshake message",
                                  record.payload,
                                  std::span{client_hello_record}.subspan(Botan::TLS::Size_Limits::DTLS_HEADER_SIZE));

               result.test_is_true("no more records", std::holds_alternative<TLS::BytesNeeded>(rl.next_record()));
            }),

      CHECK("Reading records partially fails",
            [&](Test::Result& result) {
               // DTLS records must not span datagrams, but copy_data
               // in DTLS assumes to be called on a full datagram.
               TLS::DTLS_Record_Layer rl{*policy};

               // Not enough to read record header (13 bytes)
               result.test_is_false("partial header is discarded",
                                    rl.copy_data(std::span{client_hello_record}.first(10), false));
               result.test_is_true("nothing to read", std::holds_alternative<TLS::BytesNeeded>(rl.next_record()));

               // Full header provided, still just a partial datagram
               result.test_is_false("partial payload is discarded",
                                    rl.copy_data(std::span{client_hello_record}.first(13), false));
               result.test_is_true("nothing to read", std::holds_alternative<TLS::BytesNeeded>(rl.next_record()));

               // Syntactically invalid datagrams are silently discarded even
               // when a cryptographic association exists (RFC 9147 4.5.2).
               result.test_is_false("partial datagram is discarded with association",
                                    rl.copy_data(std::span{client_hello_record}.first(13), true));
               result.test_is_true("nothing to read", std::holds_alternative<TLS::BytesNeeded>(rl.next_record()));
            }),

      CHECK("legacy_record_version",
            [&](Test::Result& result) {
               // Invalid datagrams are silently discarded per RFC 9147 4.5.2,
               // regardless of whether a cryptographic association exists yet.
               auto bad_record = client_hello_record;
               bad_record[1] = 0x03;  // Invalid version
               bad_record[2] = 0x03;

               TLS::DTLS_Record_Layer rl{*policy};
               result.test_is_false("bad record version is discarded without association",
                                    rl.copy_data(bad_record, false));
               result.test_is_false("bad record version is discarded with association", rl.copy_data(bad_record, true));
               result.test_is_true("nothing to read", std::holds_alternative<TLS::BytesNeeded>(rl.next_record()));

               auto dtls10_record = client_hello_record;
               dtls10_record[1] = 0xFE;  // Only valid for initial ClientHello
               dtls10_record[2] = 0xFF;
               TLS::DTLS_Record_Layer rl2{*policy};
               result.test_is_true("ingest dtls10 record", rl2.copy_data(dtls10_record, false));
               const auto record = std::get<TLS::Handshake_Record>(rl2.next_record());
               result.test_enum_eq("received handshake", record.type, TLS::Record_Type::Handshake);

               rl2.disable_receiving_compat_mode();

               // RFC 9147 Section 4.
               //    legacy_record_version: This value MUST be set to {254, 253} for all
               //    records other than the initial ClientHello (i.e., one not generated
               //    after a HelloRetryRequest), where it may also be {254, 255} for
               //    compatibility purposes. It MUST be ignored for all purposes.
               //
               // I.e., we also must not reject such a record. It may even come from an
               // off-path attacker in DTLS.
               result.test_is_true("dtls10 record is accepted in strict mode", rl2.copy_data(dtls10_record, false));
            }),

      CHECK("invalid plaintext records are silently discarded",
            [&](Test::Result& result) {
               // RFC 9147 Section 4.1 & 4.5.2: invalid unauthenticated records
               // must be silently discarded rather than aborting the handshake.
               TLS::DTLS_Record_Layer rl{*policy};

               // Non-zero epoch in DTLSPlaintext (e.g. stale DTLS 1.2 epoch-1 record)
               auto epoch1_handshake = client_hello_record;
               epoch1_handshake[3] = 0x00;
               epoch1_handshake[4] = 0x01;
               result.test_is_false("epoch != 0 handshake record is discarded", rl.copy_data(epoch1_handshake, false));

               auto epoch1_appdata = epoch1_handshake;
               epoch1_appdata[0] = static_cast<uint8_t>(TLS::Record_Type::ApplicationData);
               result.test_is_false("epoch != 0 appdata record is discarded", rl.copy_data(epoch1_appdata, false));

               // Unknown content type (RFC 9147 4.1: rejected as failed deprotection)
               auto unknown_type = client_hello_record;
               unknown_type[0] = 99;
               result.test_is_false("unknown content type is discarded", rl.copy_data(unknown_type, false));

               // Unprotected ApplicationData at epoch 0 (non-empty and empty)
               auto plaintext_appdata = client_hello_record;
               plaintext_appdata[0] = static_cast<uint8_t>(TLS::Record_Type::ApplicationData);
               result.test_is_false("unprotected appdata is discarded", rl.copy_data(plaintext_appdata, false));

               const auto empty_appdata = Botan::hex_decode("17 fefd 0000 000000000000 0000");
               result.test_is_false("empty unprotected appdata is discarded", rl.copy_data(empty_appdata, false));

               // Zero-length Handshake record
               const auto empty_handshake = Botan::hex_decode("16 fefd 0000 ffffffffffff 0000");
               result.test_is_false("empty handshake record is discarded", rl.copy_data(empty_handshake, false));

               // Oversized DTLSPlaintext payload (> 2^14 bytes)
               constexpr uint16_t oversized_length = Botan::TLS::MAX_PLAINTEXT_SIZE + 1;
               const auto oversized_plaintext = Botan::concat<std::vector<uint8_t>>(
                  TLS::PlaintextHeader_DTLS{
                     .type = TLS::Record_Type::Handshake,
                     .legacy_version = TLS::Protocol_Version::DTLS_V12,
                     .sequence_number = 0,
                     .length = oversized_length,
                  }
                     .serialize(),
                  std::vector<uint8_t>(oversized_length, 0xAA));
               result.test_is_false("oversized plaintext record is discarded",
                                    rl.copy_data(oversized_plaintext, false));

               result.test_is_true("nothing to read", std::holds_alternative<TLS::BytesNeeded>(rl.next_record()));
            }),

      CHECK("epoch 0 round-trip",
            [&](Test::Result& result) {
               TLS::DTLS_Record_Layer rl_out{*policy};
               TLS::DTLS_Record_Layer rl_in{*policy};
               const std::array<std::vector<uint8_t>, 2> payloads = {Botan::hex_decode("deadbeef"),
                                                                     Botan::hex_decode("beefdead")};

               for(size_t i = 0; i < payloads.size(); i++) {
                  // Two round-trips to test sequence_number increment
                  const auto wire = prepare_handshake_record(rl_out, *policy, payloads[i]);
                  result.test_u64_eq(
                     "write sequence number incremented", rl_out.epoch0_sequence_numbers()->write, i + 1);

                  result.require("ingestion is successful", rl_in.copy_data(wire, false));
                  const auto record = std::get<TLS::Handshake_Record>(rl_in.next_record());

                  // Test that the created record can be read
                  result.test_enum_eq("type is Handshake", record.type, TLS::Record_Type::Handshake);
                  result.test_u64_eq("sequence_number is right", record.sequence_number.value(), i);
                  result.test_is_true("epoch is 0", record.epoch->is_unprotected());
                  result.test_bin_eq("payload matches", record.payload, payloads[i]);
               }
            }),

      CHECK("plaintext records do not advance the replay window",
            [&](Test::Result& result) {
               const auto make_plaintext_record =
                  [](TLS::Record_Type type, std::span<const uint8_t> payload, uint64_t sequence_number) {
                     const auto header =
                        TLS::PlaintextHeader_DTLS{
                           .type = type,
                           .legacy_version = TLS::Protocol_Version::DTLS_V12,
                           .sequence_number = sequence_number,
                           .length = static_cast<uint16_t>(payload.size()),
                        }
                           .serialize();

                     return Botan::concat<Botan::secure_vector<uint8_t>>(header, payload);
                  };

               TLS::DTLS_Record_Layer rl_in{*policy};

               // A forged plaintext record claiming the highest possible
               // sequence number. Epoch-0 records are unauthenticated, so
               // anyone can send this — it must not move the replay window.
               const auto forged =
                  make_plaintext_record(TLS::Record_Type::Handshake, Botan::hex_decode("deadbeef"), 0xFFFF'FFFF'FFFF);
               result.require("ingest forged record", rl_in.copy_data(forged, false));
               result.test_is_true("forged record is delivered",
                                   !std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record()));

               // A subsequent genuine record with a low sequence number must
               // not be rejected as too old. Without the exemption, the forged
               // record above would silently drop every later epoch-0 record
               // from the real peer (cf. the DTLS 1.2 handling in
               // tls_record.cpp which deliberately exempts epoch 0).
               const auto genuine =
                  make_plaintext_record(TLS::Record_Type::Handshake, Botan::hex_decode("beefdead"), 0);
               result.require("ingest genuine record", rl_in.copy_data(genuine, false));
               result.test_is_true("genuine record is not rejected as too old",
                                   !std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record()));
            }),

      CHECK(
         "records from a partially invalid datagram are dropped entirely",
         [&](Test::Result& result) {
            // Records are committed to the read buffer only once the
            // entire datagram was parsed successfully
            TLS::DTLS_Record_Layer rl_out{*policy};
            TLS::DTLS_Record_Layer rl_in{*policy};

            const auto valid_record = prepare_handshake_record(rl_out, *policy, Botan::hex_decode("deadbeef"));

            // A truncated record header trails the valid record, rendering
            // the entire datagram syntactically invalid.
            const auto datagram = Botan::concat<std::vector<uint8_t>>(valid_record, std::array<uint8_t, 2>{0x16, 0xFE});
            result.test_is_false("partially invalid datagram is discarded", rl_in.copy_data(datagram, false));
            result.test_is_true("valid record was not committed either",
                                std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record()));
         }),
   };
}

std::vector<Test::Result> protected_records() {
   const auto policy = create_policy();

   return {
      CHECK("basic round-trip",
            [&](Test::Result& result) {
               const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);

               TLS::DTLS_Record_Layer rl_out{*policy};
               TLS::DTLS_Record_Layer rl_in{*policy};

               advance_to_application_traffic(*cs_client);
               advance_to_application_traffic(*cs_server);

               const auto to_be_protected_payload = Botan::hex_decode("efbeadde");

               const auto record = prepare_record(
                  rl_out, *policy, TLS::Record_Type::ApplicationData, to_be_protected_payload, cs_client.get());

               result.test_u8_eq("epoch encoded as 001xxxEE", record[0] & 0xE3, 0x23);

               result.require("ingestion is successful", rl_in.copy_data(record, true));
               const auto deprotected = std::get<TLS::ApplicationData_Record>(rl_in.next_record(cs_server.get()));
               result.test_bin_eq("deprotected record matches payload", deprotected.payload, to_be_protected_payload);
               result.test_enum_eq("record type", deprotected.type, TLS::Record_Type::ApplicationData);
               result.test_u64_eq("record sequence_number", deprotected.sequence_number.value(), uint64_t{0});
               result.test_is_true("record epoch is application traffic",
                                   deprotected.epoch->application_traffic_index() == 0);
            }),

      CHECK("read protected record",
            [&](Test::Result& result) {
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);
               TLS::DTLS_Record_Layer rl_server{*policy};

               // Generated by Botan via prepare_record
               const auto wire = Botan::hex_decode(
                  "2e 76 cf 00 1b 9a c7 72 ae 54 cb f8 cc 7b 09 72"
                  "9d 4a 6f 78 89 c9 3b ff 4e 62 a5 3f 4f 34 c4 fb");
               result.require("parsing success", rl_server.copy_data(wire, true));

               const auto records = rl_server.next_record(cs_server.get());
               result.require("produced a record", !std::holds_alternative<TLS::BytesNeeded>(records));

               const auto& record = std::get<TLS::Handshake_Record>(records);
               result.test_bin_eq("payload matches", record.payload, "68656c6c6f2064746c73");
               result.test_enum_eq("type is Handshake", record.type, TLS::Record_Type::Handshake);
            }),

      CHECK("reading protected record without key state should drop the record",
            [&](Test::Result& result) {
               const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);
               TLS::DTLS_Record_Layer rl_client{*policy};
               TLS::DTLS_Record_Layer rl_server{*policy};

               const auto wire = prepare_handshake_record(
                  rl_client, *policy, Botan::hex_decode("68656c6c6f2064746c73"), cs_client.get());
               result.require("parsing success", rl_server.copy_data(wire, false));

               const auto records = rl_server.next_record(nullptr);
               result.require("produced no record", std::holds_alternative<TLS::BytesNeeded>(records));
            }),

      CHECK("read multiple protected records from one datagram",
            [&](Test::Result& result) {
               const auto cs_writer = make_cipher_state(TLS::Connection_Side::Server);
               const auto cs_reader = make_cipher_state(TLS::Connection_Side::Client);
               advance_to_application_traffic(*cs_writer);
               advance_to_application_traffic(*cs_reader);

               TLS::DTLS_Record_Layer rl_writer{*policy};
               TLS::DTLS_Record_Layer rl_reader{*policy};

               const auto payload1 = Botan::hex_decode("7365727665722068656c6c6f");
               const auto payload2 = Botan::hex_decode("617070207061796c6f6164");

               // A (post-handshake) Handshake record followed by an
               // ApplicationData record, coalesced into a single datagram.
               const auto record1 = prepare_handshake_record(rl_writer, *policy, payload1, cs_writer.get());
               const auto record2 =
                  prepare_record(rl_writer, *policy, TLS::Record_Type::ApplicationData, payload2, cs_writer.get());
               const auto wire = Botan::concat<std::vector<uint8_t>>(record1, record2);

               result.require("parsing success", rl_reader.copy_data(wire, true));

               const auto read1 = rl_reader.next_record(cs_reader.get());
               result.require("produced a record", !std::holds_alternative<TLS::BytesNeeded>(read1));

               const auto& r1 = std::get<TLS::Handshake_Record>(read1);
               result.test_bin_eq("payload matches", r1.payload, payload1);
               result.test_enum_eq("type is Handshake", r1.type, TLS::Record_Type::Handshake);

               const auto read2 = rl_reader.next_record(cs_reader.get());
               result.require("produced another record", !std::holds_alternative<TLS::BytesNeeded>(read2));

               const auto& r2 = std::get<TLS::ApplicationData_Record>(read2);
               result.test_bin_eq("payload matches", r2.payload, payload2);
               result.test_enum_eq("type is ApplicationData", r2.type, TLS::Record_Type::ApplicationData);

               result.test_is_true("no more records",
                                   std::holds_alternative<TLS::BytesNeeded>(rl_reader.next_record(cs_reader.get())));
            }),

      CHECK("tampered ciphertext is dropped",
            [&](Test::Result& result) {
               const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);

               TLS::DTLS_Record_Layer rl_client{*policy};
               TLS::DTLS_Record_Layer rl_server{*policy};

               auto wire = prepare_handshake_record(
                  rl_client, *policy, Botan::hex_decode("68656c6c6f2064746c73"), cs_client.get());
               wire.back() ^= 0x40;  // flip a bit in the last ciphertext byte

               result.test_is_true("datagram is accepted", rl_server.copy_data(wire, true));
               result.test_sz_eq(
                  "No records", std::get<Botan::TLS::BytesNeeded>(rl_server.next_record(cs_server.get())), 0);
               result.test_u64_eq(
                  "failed deprotection is counted", cs_server->current_read_epoch_deprotection_failures(), 1);
            }),

      CHECK("exceeding the deprotection failure limit closes the connection",
            [&](Test::Result& result) {
               constexpr size_t deprotection_failure_limit = 2;
               const auto strict_policy = create_policy({}, {}, deprotection_failure_limit);

               const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);
               advance_to_application_traffic(*cs_client);
               advance_to_application_traffic(*cs_server);

               TLS::DTLS_Record_Layer rl_out{*strict_policy};
               TLS::DTLS_Record_Layer rl_in{*strict_policy};

               auto wire = prepare_record(rl_out,
                                          *strict_policy,
                                          TLS::Record_Type::ApplicationData,
                                          Botan::hex_decode("deadbeef"),
                                          cs_client.get());
               wire.back() ^= 0x01;

               result.require("ingest tampered record", rl_in.copy_data(wire, true));
               result.test_is_true("first authentication failure is silently discarded",
                                   std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record(cs_server.get())));
               result.test_u64_eq(
                  "one deprotection failure counted", cs_server->current_read_epoch_deprotection_failures(), 1);

               result.require("ingest second tampered record", rl_in.copy_data(wire, true));
               result.test_is_true("second authentication failure is silently discarded",
                                   std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record(cs_server.get())));
               result.test_u64_eq(
                  "two deprotection failures counted", cs_server->current_read_epoch_deprotection_failures(), 2);

               result.require("ingest third tampered record", rl_in.copy_data(wire, true));
               result.test_throws<TLS::TLS_Exception>("deprotection failure limit exceeded",
                                                      "Too many deprotection failures in a read epoch",
                                                      [&] { rl_in.next_record(cs_server.get()); });
            }),

      CHECK("exceeding the deprotection failure limit in a retained epoch closes the connection",
            [&](Test::Result& result) {
               constexpr size_t deprotection_failure_limit = 2;
               const auto strict_policy = create_policy({}, {}, deprotection_failure_limit);

               const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);
               advance_to_application_traffic(*cs_client);
               advance_to_application_traffic(*cs_server);

               result.test_is_true("client advances its write epoch",
                                   cs_client->update_write_keys() == TLS::EpochNumber::create(4));
               result.test_is_true("server advances its read epoch",
                                   cs_server->update_read_keys() == TLS::EpochNumber::create(4));

               TLS::DTLS_Record_Layer rl_out{*strict_policy};
               TLS::DTLS_Record_Layer rl_in{*strict_policy};

               Botan::secure_vector<uint8_t> wire;
               TLS::as_dtls_cipher_state(cs_client.get())
                  ->protect_record(
                     TLS::Record_Type::ApplicationData, Botan::hex_decode("deadbeef"), 0, wire, epoch_appdata_0);
               wire.back() ^= 0x01;

               for(size_t i = 1; i <= deprotection_failure_limit; ++i) {
                  result.require("ingest tampered record", rl_in.copy_data(wire, true));
                  result.test_is_true("authentication failure is silently discarded",
                                      std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record(cs_server.get())));
               }

               result.require("newest epoch's counter did not move",
                              cs_server->current_read_epoch_deprotection_failures() == 0);

               result.require("ingest one more tampered record", rl_in.copy_data(wire, true));
               result.test_throws<TLS::TLS_Exception>("deprotection failure limit exceeded in retained epoch",
                                                      "Too many deprotection failures",
                                                      [&] { rl_in.next_record(cs_server.get()); });
            }),

      CHECK("protected ChangeCipherSpec (inner type) is rejected",
            [&](Test::Result& result) {
               const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);

               // The record layer refuses to emit CCS records for RFC compliance,
               // so we create a protected CCS via the cipher state directly.
               Botan::secure_vector<uint8_t> wire;
               TLS::as_dtls_cipher_state(cs_client.get())
                  ->protect_record(TLS::Record_Type::ChangeCipherSpec, Botan::hex_decode("01"), 0, wire);

               TLS::DTLS_Record_Layer rl{*policy};
               result.test_is_true("ingest doesn't reject protected datagram", rl.copy_data(wire, true));
               result.test_throws<TLS::TLS_Exception>("No records",
                                                      "Deprotected DTLS record had unexpected content type: 20",
                                                      [&] { rl.next_record(cs_server.get()); });
            }),

      CHECK("application data at the handshake epoch is rejected",
            [&](Test::Result& result) {
               const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);

               TLS::DTLS_Record_Layer rl_out{*policy};
               TLS::DTLS_Record_Layer rl_in{*policy};

               // Note that the record layer currently produces such a record
               // without complaint; the peer's cipher state rejects it.
               const auto record = prepare_record(
                  rl_out, *policy, TLS::Record_Type::ApplicationData, Botan::hex_decode("deadbeef"), cs_client.get());

               result.require("ingestion is successful", rl_in.copy_data(record, true));
               result.test_throws<TLS::TLS_Exception>("application data before handshake completion is rejected",
                                                      "Application data received before handshake completion",
                                                      [&] { rl_in.next_record(cs_server.get()); });
            }),

      CHECK("application data replayed at the handshake epoch is rejected after handshake completion",
            [&](Test::Result& result) {
               // Even with application traffic keys in place, application
               // data must not arrive at the handshake epoch
               const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);

               TLS::DTLS_Record_Layer rl_out{*policy};
               TLS::DTLS_Record_Layer rl_in{*policy};

               const auto record = prepare_record(
                  rl_out, *policy, TLS::Record_Type::ApplicationData, Botan::hex_decode("deadbeef"), cs_client.get());

               // The recipient has completed the handshake in the meantime
               // and holds application traffic secrets.
               advance_to_application_traffic(*cs_server);

               result.require("ingestion is successful", rl_in.copy_data(record, true));
               result.test_throws<TLS::TLS_Exception>("application data at the handshake epoch is rejected",
                                                      "Can't interleave application and handshake data",
                                                      [&] { rl_in.next_record(cs_server.get()); });
            }),

      CHECK("unprotected and protected records in a single datagram",
            [&](Test::Result& result) {
               // This simulates the situation where a datagram contains both
               // unprotected and protected records. The record layer should be
               // able to read both sequentially.
               //
               // Such a situation can occur in DTLS 1.3 for the first server
               // flight, where the server sends an unprotected ServerHello
               // followed by a protected EncryptedExtensions record...
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);
               const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);

               TLS::DTLS_Record_Layer rl_out{*policy};
               TLS::DTLS_Record_Layer rl_in{*policy};

               const std::array<std::vector<uint8_t>, 2> payloads = {
                  Botan::hex_decode("deadbeef"),
                  Botan::hex_decode("beefdead"),
               };

               // A single datagram that contains an unprotected Handshake
               // record followed by a protected (handshake traffic epoch)
               // Handshake record.
               const auto unprotected_record = prepare_handshake_record(rl_out, *policy, payloads[0]);
               const auto protected_record = prepare_handshake_record(rl_out, *policy, payloads[1], cs_server.get());
               const auto wire = Botan::concat<std::vector<uint8_t>>(unprotected_record, protected_record);

               result.require("reading hybrid datagram", rl_in.copy_data(wire, true));
               const auto unprotected = rl_in.next_record(nullptr);
               result.test_is_true("expect getting a record", !std::holds_alternative<TLS::BytesNeeded>(unprotected));
               const auto record1 = std::get<TLS::Handshake_Record>(unprotected);
               result.test_enum_eq("type is Handshake", record1.type, TLS::Record_Type::Handshake);
               result.test_bin_eq("payload matches", record1.payload, payloads[0]);

               const auto was_protected = rl_in.next_record(cs_client.get());
               result.test_is_true("expect getting a record", !std::holds_alternative<TLS::BytesNeeded>(was_protected));
               const auto record2 = std::get<TLS::Handshake_Record>(was_protected);
               result.test_enum_eq("type is Handshake", record2.type, TLS::Record_Type::Handshake);
               result.test_is_true("epoch is handshake traffic", record2.epoch->is_handshake_traffic());
               result.test_bin_eq("payload matches", record2.payload, payloads[1]);

               result.test_is_true("no more records",
                                   std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record(cs_client.get())));
            }),

      CHECK("duplicated and too-old protected records are rejected",
            [&](Test::Result& result) {
               const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);
               advance_to_application_traffic(*cs_client);
               advance_to_application_traffic(*cs_server);

               TLS::DTLS_Record_Layer rl_out{*policy};
               TLS::DTLS_Record_Layer rl_in{*policy};

               const auto payload = Botan::hex_decode("deadbeef");

               const auto first_record =
                  prepare_record(rl_out, *policy, TLS::Record_Type::ApplicationData, payload, cs_client.get());

               result.require("ingest first record", rl_in.copy_data(first_record, true));
               result.test_is_true("first record is delivered",
                                   !std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record(cs_server.get())));

               // Receiving the very same record again must not deliver it twice.
               // The duplicate deprotects successfully but is then rejected
               // by the replay window (RFC 9147 Section 4.5.1).
               result.test_is_true("ingest duplicate record", rl_in.copy_data(first_record, true));
               result.test_is_true("duplicate record is discarded",
                                   std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record(cs_server.get())));

               // Advance the replay window beyond the first record's sequence number
               for(uint64_t i = 0; i < TLS::Replay_Window_13::window_size; ++i) {
                  const auto record =
                     prepare_record(rl_out, *policy, TLS::Record_Type::ApplicationData, payload, cs_client.get());
                  result.require("ingest record", rl_in.copy_data(record, true));
                  result.require("record is delivered",
                                 !std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record(cs_server.get())));
               }

               // The first record's sequence number fell off the left edge of the window
               result.test_is_true("ingest too-old record", rl_in.copy_data(first_record, true));
               result.test_is_true("too-old record is discarded",
                                   std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record(cs_server.get())));

               // The record layer is still functional afterwards
               const auto fresh_record =
                  prepare_record(rl_out, *policy, TLS::Record_Type::ApplicationData, payload, cs_client.get());
               result.require("ingest fresh record", rl_in.copy_data(fresh_record, true));
               const auto read = rl_in.next_record(cs_server.get());
               result.require("fresh record is delivered", !std::holds_alternative<TLS::BytesNeeded>(read));
               result.test_bin_eq("payload matches", std::get<TLS::ApplicationData_Record>(read).payload, payload);
            }),

      CHECK(
         "replay windows are tracked per epoch",
         [&](Test::Result& result) {
            const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);
            const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);

            TLS::DTLS_Record_Layer rl_out{*policy};
            TLS::DTLS_Record_Layer rl_in{*policy};

            const auto payload = Botan::hex_decode("deadbeef");

            // Sequence number 0 in the handshake traffic epoch (application
            // data is not allowed, yet, hence a handshake-typed record)
            const auto handshake_record = prepare_handshake_record(rl_out, *policy, payload, cs_client.get());
            result.require("ingest handshake epoch record", rl_in.copy_data(handshake_record, true));
            const auto read1 = rl_in.next_record(cs_server.get());
            result.require("handshake epoch record is delivered", !std::holds_alternative<TLS::BytesNeeded>(read1));
            result.test_is_true("epoch is handshake traffic",
                                std::get<TLS::Handshake_Record>(read1).epoch->is_handshake_traffic());

            // Advance both cipher states to the application traffic epoch
            advance_to_application_traffic(*cs_client);
            advance_to_application_traffic(*cs_server);

            // Sequence number 0 in the application traffic epoch must be
            // accepted, because replay state is tracked per epoch...
            const auto app_record =
               prepare_record(rl_out, *policy, TLS::Record_Type::ApplicationData, payload, cs_client.get());
            result.require("ingest application epoch record", rl_in.copy_data(app_record, true));
            const auto read2 = rl_in.next_record(cs_server.get());
            result.require("application epoch record is delivered", !std::holds_alternative<TLS::BytesNeeded>(read2));
            result.test_is_true("epoch is application traffic",
                                std::get<TLS::ApplicationData_Record>(read2).epoch->application_traffic_index() == 0);
            result.test_u64_eq(
               "sequence number is 0", std::get<TLS::ApplicationData_Record>(read2).sequence_number.value(), 0);

            // ... while a duplicate in that epoch is still rejected.
            result.require("ingest duplicate application epoch record", rl_in.copy_data(app_record, true));
            result.test_is_true("duplicate is discarded",
                                std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record(cs_server.get())));
         }),

      CHECK("pruning replay windows only releases the state of older epochs",
            [&](Test::Result& result) {
               const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);

               TLS::DTLS_Record_Layer rl_out{*policy};
               TLS::DTLS_Record_Layer rl_in{*policy};

               const auto payload = Botan::hex_decode("deadbeef");

               const auto delivers = [&](std::span<const uint8_t> record) {
                  result.require("ingest record", rl_in.copy_data(record, true));
                  return !std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record(cs_server.get()));
               };

               // One record in the handshake traffic epoch...
               const auto handshake_record = prepare_handshake_record(rl_out, *policy, payload, cs_client.get());
               result.require("handshake epoch record is delivered", delivers(handshake_record));

               // ... and one in the application traffic epoch
               advance_to_application_traffic(*cs_client);
               advance_to_application_traffic(*cs_server);
               const auto app_record =
                  prepare_record(rl_out, *policy, TLS::Record_Type::ApplicationData, payload, cs_client.get());
               result.require("application epoch record is delivered", delivers(app_record));

               result.test_is_false("handshake epoch record is a replay", delivers(handshake_record));
               result.test_is_false("application epoch record is a replay", delivers(app_record));

               // The replay window of the handshake epoch is released. The replay state of the
               // application epoch is not affected. Note that the cipher state is not involved
               // here, it still holds the keys of the handshake epoch.
               rl_in.prune_replay_windows_older_than(epoch_appdata_0);

               result.test_is_false("application epoch record is still a replay", delivers(app_record));
               result.test_is_true("handshake epoch record is not remembered anymore", delivers(handshake_record));
               result.test_is_false("handshake epoch record is a replay again", delivers(handshake_record));

               // Pruning with an epoch that is not newer than any tracked one has no effect
               rl_in.prune_replay_windows_older_than(TLS::EpochNumber::unprotected());
               result.test_is_false("application epoch record is a replay after no-op pruning", delivers(app_record));
               result.test_is_false("handshake epoch record is a replay after no-op pruning",
                                    delivers(handshake_record));
            }),

      CHECK("plaintext records are discarded once a cryptographic association exists",
            [&](Test::Result& result) {
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);

               TLS::DTLS_Record_Layer rl_out{*policy};
               TLS::DTLS_Record_Layer rl_in{*policy};

               const auto plaintext_record = prepare_handshake_record(rl_out, *policy, Botan::hex_decode("deadbeef"));

               // RFC 9147 4.2.1: Implementations SHOULD discard records from
               // earlier epochs. Once the cipher state reads in the handshake
               // traffic epoch, plaintext (epoch 0) records are dropped.
               result.require("ingest plaintext record", rl_in.copy_data(plaintext_record, true));
               result.test_is_true("plaintext record is discarded",
                                   std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record(cs_server.get())));

               // The same record is delivered when read without a cipher state.
               TLS::DTLS_Record_Layer rl_in2{*policy};
               result.require("ingest plaintext record", rl_in2.copy_data(plaintext_record, false));
               result.test_is_true("plaintext record is delivered",
                                   !std::holds_alternative<TLS::BytesNeeded>(rl_in2.next_record(nullptr)));
            }),

      CHECK("plaintext ACK records are tolerated until the application traffic epoch",
            [&](Test::Result& result) {
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);

               TLS::DTLS_Record_Layer rl_out{*policy};
               TLS::DTLS_Record_Layer rl_in{*policy};

               const auto plaintext_ack =
                  prepare_record(rl_out, *policy, TLS::Record_Type::ACK, Botan::hex_decode("deadbeef"));

               // RFC 9147 7: ACKs are sent at an epoch equal to or higher than
               // the acknowledged record's, so epoch 0 ACKs must remain
               // acceptable while the handshake is in progress...
               result.require("ingest plaintext ACK", rl_in.copy_data(plaintext_ack, true));
               const auto read = rl_in.next_record(cs_server.get());
               result.require("plaintext ACK is delivered at the handshake epoch",
                              !std::holds_alternative<TLS::BytesNeeded>(read));
               result.test_enum_eq("record type is ACK", std::get<TLS::ACK_Record>(read).type, TLS::Record_Type::ACK);

               // ... but are discarded like any other plaintext record once
               // the application traffic epoch is reached.
               advance_to_application_traffic(*cs_server);

               TLS::DTLS_Record_Layer rl_in2{*policy};
               result.require("ingest plaintext ACK again", rl_in2.copy_data(plaintext_ack, true));
               result.test_is_true("plaintext ACK is discarded at the application traffic epoch",
                                   std::holds_alternative<TLS::BytesNeeded>(rl_in2.next_record(cs_server.get())));
            }),

      CHECK("plaintext ACK records are discarded after successfully receiving a protected record",
            [&](Test::Result& result) {
               const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);

               TLS::DTLS_Record_Layer rl_out{*policy};
               TLS::DTLS_Record_Layer rl_in{*policy};

               // Successfully deprotecting a protected record proves that the
               // peer is able to send authenticated records. From that point
               // on, plaintext ACK records must not be acted upon anymore and
               // are discarded like any other plaintext record (RFC 9147
               // 4.2.1: records from earlier epochs are discarded).
               const auto protected_record =
                  prepare_handshake_record(rl_out, *policy, Botan::hex_decode("deadbeef"), cs_client.get());
               result.require("ingest protected record", rl_in.copy_data(protected_record, true));
               const auto protected_read = rl_in.next_record(cs_server.get());
               result.require("protected record is delivered",
                              !std::holds_alternative<TLS::BytesNeeded>(protected_read));

               const auto plaintext_ack =
                  prepare_record(rl_out, *policy, TLS::Record_Type::ACK, Botan::hex_decode("deadbeef"));
               result.require("ingest plaintext ACK", rl_in.copy_data(plaintext_ack, true));
               result.test_is_true("plaintext ACK is discarded after a protected record was received",
                                   std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record(cs_server.get())));

               // The same holds when the cryptographic association is torn
               // down from the write direction (e.g. after sending a
               // close_notify alert, which clears our write keys): the peer
               // has already proven that it can send authenticated records,
               // so plaintext ACKs must still be ignored.
               cs_server->clear_write_keys();
               result.test_is_false("no cryptographic association after clearing the write keys",
                                    cs_server->has_cryptographic_association());

               result.require("ingest plaintext ACK without cryptographic association",
                              rl_in.copy_data(plaintext_ack, false));
               result.test_is_true("plaintext ACK is still discarded without a cryptographic association",
                                   std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record(cs_server.get())));

               // This also pins down copy_data() itself: a syntactically
               // valid but semantically invalid plaintext record (epoch
               // != 0) is discarded instead of tearing down the connection,
               // although the caller reports that no cryptographic
               // association exists anymore.
               auto semantically_invalid_ack = plaintext_ack;
               semantically_invalid_ack[3] = 0x00;  // epoch high byte
               semantically_invalid_ack[4] = 0x01;  // epoch low byte -> epoch 1
               result.test_is_false(
                  "semantically invalid plaintext record is discarded without a cryptographic association",
                  rl_in.copy_data(semantically_invalid_ack, false));
            }),

      CHECK("a protected record without a length field consumes the rest of the datagram",
            [&](Test::Result& result) {
               const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);

               TLS::DTLS_Record_Layer rl_out{*policy};
               TLS::DTLS_Record_Layer rl_in{*policy};

               const auto payload = Botan::hex_decode("deadbeef");
               const auto valid_record = prepare_handshake_record(rl_out, *policy, payload, cs_client.get());

               // RFC 9147 Section 4.3: The final record in a datagram can
               // omit the length field; it then consumes the entire rest of
               // the datagram. (epoch_bits=2, no CID, short seq_no, no length)
               const auto lengthless_record = Botan::concat<std::vector<uint8_t>>(
                  std::array<uint8_t, 2>{0b00100010, 0x2A}, std::vector<uint8_t>(16, 0xAA) /* garbage "ciphertext" */);

               const auto datagram = Botan::concat<std::vector<uint8_t>>(valid_record, lengthless_record);

               // A framing error would have rejected the datagram right away,
               // taking the valid record down with it.
               result.test_is_true("datagram with length-less final record is accepted",
                                   rl_in.copy_data(datagram, true));

               const auto read = rl_in.next_record(cs_server.get());
               result.require("record preceding the length-less one is delivered",
                              !std::holds_alternative<TLS::BytesNeeded>(read));
               result.test_bin_eq("payload matches", std::get<TLS::Handshake_Record>(read).payload, payload);

               result.test_is_true("length-less record is dropped after failed deprotection",
                                   std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record(cs_server.get())));
            }),

      CHECK("protected record with too little ciphertext for deprotection is discarded",
            [&](Test::Result& result) {
               TLS::DTLS_Record_Layer rl_in{*policy};

               // RFC 9147 4.2.3: unmasking the sequence number requires at
               // least 16 bytes of ciphertext; shorter records are rejected
               // as if they had failed deprotection.
               // (epoch_bits=2, no CID, short seq_no, no length)
               const auto wire = Botan::concat<std::vector<uint8_t>>(std::array<uint8_t, 2>{0b00100010, 0x2A},
                                                                     std::vector<uint8_t>(15, 0xAA));

               result.test_is_false("datagram is discarded", rl_in.copy_data(wire, true));
               result.test_is_true("nothing to read",
                                   std::holds_alternative<TLS::BytesNeeded>(rl_in.next_record(nullptr)));
            }),

        CHECK(
           "oversized protected record is discarded",
           [&](Test::Result& result) {
              TLS::DTLS_Record_Layer rl{*policy};

              // (epoch_bits=2, no CID, 16-bit seq_no, length present)
              constexpr uint16_t advertised_length = 20000;
              const auto wire = Botan::concat<std::vector<uint8_t>>(
                 std::array<uint8_t, 5>{0b00101110,
                                        0x00,
                                        0x00,
                                        static_cast<uint8_t>(advertised_length >> 8),
                                        static_cast<uint8_t>(advertised_length & 0xFF)},
                 std::vector<uint8_t>(advertised_length, 0xAA));

              result.test_is_false("oversized protected record is discarded without association",
                                   rl.copy_data(wire, false));
              result.test_is_false("oversized protected record is discarded with association", rl.copy_data(wire, true));
              result.test_is_true("nothing to read", std::holds_alternative<TLS::BytesNeeded>(rl.next_record(nullptr)));
           }),

      CHECK("record size limit depends on the protection epoch",
            [&](Test::Result& result) {
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);
               TLS::DTLS_Record_Layer rl{*policy};

               // Unprotected records use the 13-byte DTLSPlaintext header,
               // protected records use the shorter unified header but incur
               // AEAD expansion, so the payload limits differ per epoch.
               const auto limit_unprotected = rl.record_payload_size_limit(*policy, nullptr);
               const auto limit_epoch0 =
                  rl.record_payload_size_limit(*policy, cs_server.get(), TLS::EpochNumber::unprotected());
               const auto limit_protected =
                  rl.record_payload_size_limit(*policy, cs_server.get(), TLS::EpochNumber::handshake_traffic());

               result.test_is_true("cipher state alone does not protect", limit_unprotected == limit_epoch0);
               result.test_is_true("epoch 0 allows more payload than protected epochs", limit_epoch0 > limit_protected);
            }),

      CHECK("negotiated record size limit is respected for protected records",
            [&](Test::Result& result) {
               const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);
               advance_to_application_traffic(*cs_client);
               advance_to_application_traffic(*cs_server);

               TLS::DTLS_Record_Layer rl{*policy};
               const size_t mtu = policy->dtls_default_mtu();

               // Without negotiation, the MTU-derived limit applies to both
               // protected and unprotected records.
               const auto default_unprotected = rl.record_payload_size_limit(*policy, nullptr);
               const auto default_epoch0 =
                  rl.record_payload_size_limit(*policy, cs_client.get(), TLS::EpochNumber::unprotected());
               const auto default_protected =
                  rl.record_payload_size_limit(*policy, cs_client.get(), TLS::EpochNumber::handshake_traffic());
               result.test_sz_eq("unprotected records are capped by the MTU", default_unprotected, mtu - 13);
               result.test_sz_eq("unprotected epoch records are capped by the MTU", default_epoch0, mtu - 13);
               // 5-byte unified header, 1-byte content type, 16-byte AEAD tag
               result.test_sz_eq("protected records are capped by the MTU", default_protected, mtu - 22);

               // RFC 8449 4.
               //    When the "record_size_limit" extension is negotiated, an
               //    endpoint MUST NOT generate a protected record with plaintext
               //    that is larger than the RecordSizeLimit value it receives
               //    from its peer. Unprotected messages are not subject to this
               //    limit.
               //
               // The limit applies to the complete TLSInnerPlaintext, i.e. the
               // payload plus the encrypted content type byte. With the smallest
               // legal limit of 64, 63 payload bytes are left per record.
               rl.set_record_size_limits(64 /* peer's limit */, TLS::MAX_PLAINTEXT_SIZE + 1 /* our limit */);

               const auto limited_protected =
                  rl.record_payload_size_limit(*policy, cs_client.get(), TLS::EpochNumber::handshake_traffic());
               result.test_sz_eq(
                  "protected records honor the negotiated limit incl. content type byte", limited_protected, 63);
               result.test_sz_eq("unprotected records are not subject to the negotiated limit",
                                 rl.record_payload_size_limit(*policy, nullptr),
                                 default_unprotected);
               result.test_sz_eq(
                  "unprotected epoch records are not subject to the negotiated limit",
                  rl.record_payload_size_limit(*policy, cs_client.get(), TLS::EpochNumber::unprotected()),
                  default_unprotected);

               // A mid-size limit leaves room for the content type byte but is
               // still below the MTU-derived capacity.
               rl.set_record_size_limits(1200 /* peer's limit */, TLS::MAX_PLAINTEXT_SIZE + 1 /* our limit */);
               result.test_sz_eq(
                  "mid-size negotiated limit is honored",
                  rl.record_payload_size_limit(*policy, cs_client.get(), TLS::EpochNumber::handshake_traffic()),
                  1199);

               // A limit at or above the MTU-derived capacity does not shrink
               // the record payload limit any further.
               rl.set_record_size_limits(TLS::MAX_PLAINTEXT_SIZE + 1 /* peer's limit */,
                                         TLS::MAX_PLAINTEXT_SIZE + 1 /* our limit */);
               result.test_sz_eq(
                  "negotiated limit above the MTU capacity keeps the MTU-derived limit",
                  rl.record_payload_size_limit(*policy, cs_client.get(), TLS::EpochNumber::handshake_traffic()),
                  default_protected);
            }),

      CHECK("protected records honor the negotiated record size limit on the wire",
            [&](Test::Result& result) {
               const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);
               advance_to_application_traffic(*cs_client);
               advance_to_application_traffic(*cs_server);

               // The sender respects the 64-byte limit advertised by its peer;
               // the receiver advertised a limit of its own that is irrelevant
               // for the sender's records.
               TLS::DTLS_Record_Layer rl_out{*policy};
               rl_out.set_record_size_limits(64 /* peer's limit */, TLS::MAX_PLAINTEXT_SIZE + 1 /* our limit */);

               const std::vector<uint8_t> payload(63, 0x42);
               const auto record =
                  prepare_record(rl_out, *policy, TLS::Record_Type::ApplicationData, payload, cs_client.get());

               // 5-byte unified header + payload + 1-byte content type + 16-byte AEAD tag
               result.test_sz_eq("record at the negotiated limit", record.size(), 5 + 63 + 1 + 16);

               // RFC 8449 4. (mirroring the TLS 1.3 record layer's check)
               //    ... an endpoint MUST NOT generate a protected record with
               //    plaintext that is larger than the RecordSizeLimit value it
               //    receives from its peer.
               result.test_throws<Botan::Invalid_Argument>("payload beyond the negotiated limit is rejected", [&] {
                  const std::vector<uint8_t> oversized_payload(64, 0x42);
                  prepare_record(
                     rl_out, *policy, TLS::Record_Type::ApplicationData, oversized_payload, cs_client.get());
               });

               // The receiver accepts the record at the negotiated limit.
               TLS::DTLS_Record_Layer rl_in{*policy};
               rl_in.set_record_size_limits(TLS::MAX_PLAINTEXT_SIZE + 1 /* peer's limit */, 64 /* our limit */);
               result.require("ingestion is successful", rl_in.copy_data(record, true));
               const auto read = rl_in.next_record(cs_server.get());
               result.require("expect getting a record", !std::holds_alternative<TLS::BytesNeeded>(read));
               const auto content = std::get<TLS::ApplicationData_Record>(read);
               result.test_bin_eq("payload matches", content.payload, payload);
            }),

      CHECK("minimum record size is respected",
            [&](Test::Result& result) {
               const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);
               const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);
               advance_to_application_traffic(*cs_client);
               advance_to_application_traffic(*cs_server);

               const uint16_t minimum_record_size = 1024;

               const auto policy_with_padding = create_policy(minimum_record_size);
               TLS::DTLS_Record_Layer rl_out{*policy_with_padding};

               const std::vector<uint8_t> payload(1, 0x42);
               const auto record = prepare_record(
                  rl_out, *policy_with_padding, TLS::Record_Type::ApplicationData, payload, cs_client.get());

               // The lower bound does not include the unified record header
               // which has a variable length.
               const size_t expected_size_lower_bound = cs_client->encrypt_output_length(minimum_record_size);
               result.test_sz_gte("produced wire bytes", record.size(), expected_size_lower_bound);

               // decryption
               TLS::DTLS_Record_Layer rl_in{*policy_with_padding};
               result.require("ingestion is successful", rl_in.copy_data(record, true));
               const auto read = rl_in.next_record(cs_server.get());
               result.require("expect getting a record", !std::holds_alternative<TLS::BytesNeeded>(read));
               const auto content = std::get<TLS::ApplicationData_Record>(read);
               result.test_enum_eq("type is ApplicationData", content.type, TLS::Record_Type::ApplicationData);
               result.test_bin_eq("payload matches", content.payload, payload);
            }),

      CHECK("padding does not push datagrams past the configured MTU",
            [&](Test::Result& result) {
               // MTU 1232 with AES_128_GCM leaves a record payload budget of
               // 1210 bytes: 5 bytes unified header, 1 byte content type tag,
               // 16 bytes authentication tag.
               constexpr size_t mtu = 1232;
               const auto padding_policy = create_policy({}, {}, {}, mtu, 16 /* padding bytes */);

               const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);
               advance_to_application_traffic(*cs_client);

               TLS::DTLS_Record_Layer rl{*padding_policy};
               const auto payload_limit = rl.record_payload_size_limit(*padding_policy, cs_client.get());
               result.test_sz_eq("payload budget fills the datagram exactly", payload_limit, 1210);

               // 1. A padded record that occupies the datagram alone must not
               //    exceed the configured MTU.
               Botan::secure_vector<uint8_t> datagram;
               rl.prepare_record(TLS::Record_Type::ApplicationData,
                                 std::vector<uint8_t>(payload_limit, 0xAA),
                                 *padding_policy,
                                 cs_client.get(),
                                 datagram);
               result.test_sz_eq("padded record alone stays within the MTU", datagram.size(), mtu);

               // 2. Ditto for a record sharing the datagram with a previously
               //    marshalled record.
               datagram.clear();
               rl.prepare_record(TLS::Record_Type::ApplicationData,
                                 Botan::hex_decode("73686f7274"),  // "short"
                                 *padding_policy,
                                 cs_client.get(),
                                 datagram);
               const size_t prefix_size = datagram.size();

               const auto second_payload = std::vector<uint8_t>(payload_limit - prefix_size, 0xBB);
               rl.prepare_record(
                  TLS::Record_Type::ApplicationData, second_payload, *padding_policy, cs_client.get(), datagram);
               result.test_sz_eq("padded record sharing the datagram stays within the MTU", datagram.size(), mtu);
            }),

      CHECK("round-trip with all relevant cipher suites",
            [&](Test::Result& result) {
               const auto go = [&](std::string_view suite) {
                  const auto suite_cs_client = make_cipher_state(TLS::Connection_Side::Client, suite);
                  const auto suite_cs_server = make_cipher_state(TLS::Connection_Side::Server, suite);
                  advance_to_application_traffic(*suite_cs_client);
                  advance_to_application_traffic(*suite_cs_server);

                  TLS::DTLS_Record_Layer rl_out{*policy};
                  TLS::DTLS_Record_Layer rl_in{*policy};

                  // Short payload to make sure that certain cipher suites properly
                  // perform their implicit padding (See RFC 9147 4.2.3).
                  const auto payload = std::array<uint8_t, 2>{0x01, 0x02};
                  const auto record =
                     prepare_record(rl_out, *policy, TLS::Record_Type::ApplicationData, payload, suite_cs_client.get());
                  BOTAN_STATE_CHECK(record.size() >= 16);  // minimum record size for all suites

                  const bool read_success = rl_in.copy_data(record, true);
                  BOTAN_STATE_CHECK(read_success);

                  const auto out_record = rl_in.next_record(suite_cs_server.get());
                  BOTAN_STATE_CHECK(!std::holds_alternative<TLS::BytesNeeded>(out_record));

                  BOTAN_ASSERT_NOMSG(std::get<TLS::ApplicationData_Record>(out_record).payload.size() ==
                                     payload.size());
                  BOTAN_ASSERT_NOMSG(std::get<TLS::ApplicationData_Record>(out_record).payload[0] == payload[0]);
                  BOTAN_ASSERT_NOMSG(std::get<TLS::ApplicationData_Record>(out_record).payload[1] == payload[1]);
               };

               const auto suites = std::array {
                  "AES_128_GCM_SHA256", "AES_256_GCM_SHA384",
   #if defined(BOTAN_HAS_AEAD_CCM)
                     "AES_128_CCM_SHA256", "AES_128_CCM_8_SHA256",
   #endif
   #if defined(BOTAN_HAS_AEAD_CHACHA20_POLY1305)
                     "CHACHA20_POLY1305_SHA256",
   #endif
               };

               for(const auto& suite : suites) {
                  try {
                     go(suite);
                     result.test_success("round-trip with " + std::string(suite) + " succeeded");
                  } catch(const std::exception& e) {
                     result.test_failure("round-trip with " + std::string(suite) + " failed: " + e.what());
                  }
               }
            }),
   };
}

std::vector<Test::Result> retransmission() {
   const auto policy = create_policy();

   // Reads epoch and sequence number off a DTLSPlaintext record header:
   // type(1) || legacy_version(2) || epoch(2) || sequence_number(6) || length(2)
   const auto plaintext_record_number = [](const TLS::MarshalledRecord& record) -> std::pair<uint64_t, uint64_t> {
      const uint64_t epoch = (static_cast<uint64_t>(record[3]) << 8) | record[4];
      uint64_t seqno = 0;
      for(size_t i = 0; i < 6; ++i) {
         seqno = (seqno << 8) | record[5 + i];
      }
      return {epoch, seqno};
   };

   const auto payload1 = Botan::hex_decode("deadbeef");
   const auto payload2 = Botan::hex_decode("beefdead");
   const auto payload3 = Botan::hex_decode("beaddeef");

   return {
      CHECK("unacknowledged outgoing records are retransmitted until the flight state progresses",
            [&](Test::Result& result) {
               TLS::DTLS_Record_Layer rl{*policy};

               // a flight of two unprotected handshake records (epoch 0)
               Botan::secure_vector<uint8_t> out1;
               Botan::secure_vector<uint8_t> out2;
               const auto rn1 = rl.prepare_handshake_record(packed(payload1), out1, *policy, nullptr);
               const auto rn2 = rl.prepare_handshake_record(packed(payload2), out2, *policy, nullptr);
               result.test_is_true("first record in epoch 0", rn1.epoch.is_unprotected());
               result.test_u64_eq("first record sequence number", rn1.sequence_number, 0);
               result.test_u64_eq("second record sequence number", rn2.sequence_number, 1);

               const std::array<Botan::secure_vector<uint8_t>, 2> original = {out1, out2};

               const auto retransmission = rl.prepare_unacknowledged_records(*policy, nullptr);
               result.require("two records retransmitted", retransmission.size() == original.size());

               for(size_t i = 0; i < retransmission.size(); ++i) {
                  const auto retransmitted_rn = plaintext_record_number(retransmission[i]);

                  result.test_u64_eq("retransmission stays in epoch 0", retransmitted_rn.first, 0);
                  result.test_u64_eq("retransmission uses a fresh record sequence number",
                                     retransmitted_rn.second,
                                     original.size() + i);

                  // the record payload (and hence the handshake message with
                  // its message_seq) is reused unchanged
                  result.test_bin_eq("retransmitted payload is identical",
                                     std::span{retransmission[i].get()}.subspan(TLS::Size_Limits::DTLS_HEADER_SIZE),
                                     std::span{original[i]}.subspan(TLS::Size_Limits::DTLS_HEADER_SIZE));
               }

               rl.clear_resend_buffer();
               result.test_is_true("nothing left to retransmit",
                                   rl.prepare_unacknowledged_records(*policy, nullptr).empty());
            }),

      CHECK(
         "retransmission of a mixed flight with protected records",
         [&](Test::Result& result) {
            const auto cs_server = make_cipher_state(TLS::Connection_Side::Server);
            const auto cs_client = make_cipher_state(TLS::Connection_Side::Client);

            TLS::DTLS_Record_Layer rl_server{*policy};
            TLS::DTLS_Record_Layer rl_client{*policy};

            // Simulate a server's first flight, i.e., use an unprotected
            // record (ServerHello) followed by protected records (e.g.
            // EncryptedExtensions, Finished).
            Botan::secure_vector<uint8_t> unprotected;
            rl_server.prepare_handshake_record(packed(payload1), unprotected, *policy, nullptr);
            Botan::secure_vector<uint8_t> protected1;
            Botan::secure_vector<uint8_t> protected2;
            rl_server.prepare_handshake_record(packed(payload2), protected1, *policy, cs_server.get());
            rl_server.prepare_handshake_record(packed(payload3), protected2, *policy, cs_server.get());

            // The flight is lost and the server retransmits everything that
            // was not acknowledged.
            const auto retransmission = rl_server.prepare_unacknowledged_records(*policy, cs_server.get());
            result.require("three records retransmitted", retransmission.size() == 3);

            // The unprotected record is retransmitted in epoch 0 under a
            // fresh record sequence number (RFC 9147 Section 5.2, see the
            // test case above).
            const auto rn = plaintext_record_number(retransmission[0]);
            result.test_u64_eq("retransmission stays in epoch 0", rn.first, 0);
            result.test_u64_eq("fresh record sequence number", rn.second, 1);

            // The protected records are freshly re-encrypted
            const auto unified_header_len = TLS::UnifiedHeader_DTLS::expected_length(*policy, std::nullopt);
            const auto ciphertext = [&](const auto& record) { return std::span{record}.subspan(unified_header_len); };
            result.test_bin_ne("fresh encryption of first protected record",
                               ciphertext(retransmission[1].get()),
                               ciphertext(protected1));
            result.test_bin_ne("fresh encryption of second protected record",
                               ciphertext(retransmission[2].get()),
                               ciphertext(protected2));

            // The peer can read all retransmitted records.
            const auto expected_payloads = std::array{payload1, payload2, payload3};
            const auto expected_epochs = std::array{TLS::EpochNumber::unprotected(),
                                                    TLS::EpochNumber::handshake_traffic(),
                                                    TLS::EpochNumber::handshake_traffic()};
            const auto expected_seqnos = std::array<uint64_t, 3>{1, 2, 3};
            for(size_t i = 0; i < retransmission.size(); ++i) {
               result.require("ingestion is successful", rl_client.copy_data(retransmission[i].get(), true));

               // Plaintext records from an earlier epoch are discarded once a
               // cryptographic association exists (RFC 9147 Section 4.2.1), so
               // the retransmitted ServerHello is read without one.
               const auto read = (expected_epochs[i].is_protected()) ? rl_client.next_record(cs_client.get())
                                                                     : rl_client.next_record();
               result.require("record is delivered", !std::holds_alternative<TLS::BytesNeeded>(read));
               const auto& content = std::get<TLS::Handshake_Record>(read);
               result.test_bin_eq("payload round-trips", content.payload, expected_payloads[i]);
               result.test_is_true("epoch", content.epoch == expected_epochs[i]);
               result.test_u64_eq("fresh record sequence number", content.sequence_number.value(), expected_seqnos[i]);
            }

            rl_server.clear_resend_buffer();
            result.test_is_true("nothing left to retransmit",
                                rl_server.prepare_unacknowledged_records(*policy, nullptr).empty());
         }),

      CHECK("acknowledged records are not retransmitted",
            [&](Test::Result& result) {
               TLS::DTLS_Record_Layer rl_out{*policy};
               TLS::DTLS_Record_Layer rl_in{*policy};

               Botan::secure_vector<uint8_t> out;
               const auto rn = rl_out.prepare_handshake_record(packed(payload1), out, *policy, nullptr);
               result.test_is_true("record is unacknowledged", rl_out.has_unacknowledged_record(rn));

               // The peer receives the record and queues an acknowledgement
               // for it (RFC 9147 Section 7).
               result.require("ingestion is successful", rl_in.copy_data(out, false));
               const auto read = rl_in.next_record();
               result.require("record is delivered", !std::holds_alternative<TLS::BytesNeeded>(read));
               const auto& content = std::get<TLS::Handshake_Record>(read);

               result.test_is_true("nothing to acknowledge yet", !rl_in.has_outstanding_acknowledgements());
               rl_in.acknowledge_handshake_record(
                  TLS::RecordNumber{content.epoch.value(), content.sequence_number.value()}, *policy);
               result.test_is_true("acknowledgement is queued", rl_in.has_outstanding_acknowledgements());

               // The sender consumes the ACK record and stops retransmitting.
               result.test_enum_eq("all records acknowledged",
                                   rl_out.handle_acknowledgements(rl_in.acknowledgements()),
                                   TLS::ACK_Effect::ACKed_Everything);
               result.test_is_true("no unacknowledged records", !rl_out.has_unacknowledged_records());
               result.test_is_true("nothing left to retransmit",
                                   rl_out.prepare_unacknowledged_records(*policy, nullptr).empty());

               rl_in.clear_outstanding_acknowledgements();
               result.test_is_true("acknowledgement queue is cleared", !rl_in.has_outstanding_acknowledgements());
            }),

      CHECK("acknowledgements for any transmission clear the retransmission state",
            [&](Test::Result& result) {
               TLS::DTLS_Record_Layer rl{*policy};

               Botan::secure_vector<uint8_t> out_a;
               Botan::secure_vector<uint8_t> out_b;
               const auto rn_a1 = rl.prepare_handshake_record(packed(payload1), out_a, *policy, nullptr);
               const auto rn_b1 = rl.prepare_handshake_record(packed(payload2), out_b, *policy, nullptr);

               const auto retransmission = rl.prepare_unacknowledged_records(*policy, nullptr);
               result.require("two records retransmitted", retransmission.size() == 2);

               // Each retransmission gets a fresh record sequence number, but
               // the record stays associated with all of its transmission
               // numbers: acknowledging ANY of them clears it.
               const TLS::RecordNumber rn_a2{TLS::EpochNumber::unprotected(),
                                             plaintext_record_number(retransmission[0]).second};
               const TLS::RecordNumber rn_b2{TLS::EpochNumber::unprotected(),
                                             plaintext_record_number(retransmission[1]).second};

               result.test_is_true("original transmission of first record is pending",
                                   rl.has_unacknowledged_record(rn_a1));
               result.test_is_true("retransmission of first record is pending", rl.has_unacknowledged_record(rn_a2));
               result.test_is_true("original transmission of second record is pending",
                                   rl.has_unacknowledged_record(rn_b1));
               result.test_is_true("retransmission of second record is pending", rl.has_unacknowledged_record(rn_b2));

               const TLS::RecordNumber bogus{TLS::EpochNumber::handshake_traffic(), 42};
               result.test_enum_eq("unknown acknowledgement is ignored",
                                   rl.handle_acknowledgements(TLS::ACKs({bogus})),
                                   TLS::ACK_Effect::ACKed_Nothing);
               result.test_is_true("records are still pending", rl.has_unacknowledged_records());

               // Acknowledge the original transmission of the first record
               // and the retransmission of the second record.
               result.test_enum_eq("all records acknowledged",
                                   rl.handle_acknowledgements(TLS::ACKs({rn_a1, rn_b2})),
                                   TLS::ACK_Effect::ACKed_Everything);
               result.test_is_true("no unacknowledged records", !rl.has_unacknowledged_records());
               result.test_is_true("nothing left to retransmit",
                                   rl.prepare_unacknowledged_records(*policy, nullptr).empty());
            }),

      CHECK("effects of an ACK on the resend buffer",
            [&](Test::Result& result) {
               TLS::DTLS_Record_Layer rl{*policy};

               // With nothing outstanding, an ACK cannot acknowledge anything:
               // the (previously and still empty) resend buffer stays empty.
               const TLS::RecordNumber unknown{TLS::EpochNumber::handshake_traffic(), 42};
               result.test_enum_eq("empty resend buffer -> ACKed_Nothing",
                                   rl.handle_acknowledgements(TLS::ACKs({unknown})),
                                   TLS::ACK_Effect::ACKed_Nothing);

               // Even an ACK for a record number that was outstanding before
               // the resend buffer was cleared (e.g. implicitly acknowledged by
               // handshake progress) does not acknowledge anything.
               Botan::secure_vector<uint8_t> out;
               const auto rn_cleared = rl.prepare_handshake_record(packed(payload1), out, *policy, nullptr);
               rl.clear_resend_buffer();
               result.test_is_true("resend buffer is empty", !rl.has_unacknowledged_records());
               result.test_enum_eq("ACK for a cleared buffer -> ACKed_Nothing",
                                   rl.handle_acknowledgements(TLS::ACKs({rn_cleared})),
                                   TLS::ACK_Effect::ACKed_Nothing);

               // With two records outstanding, an ACK without record numbers
               // and an ACK for unknown record numbers are both no-ops.
               Botan::secure_vector<uint8_t> out_a;
               Botan::secure_vector<uint8_t> out_b;
               const auto rn_a = rl.prepare_handshake_record(packed(payload1), out_a, *policy, nullptr);
               const auto rn_b = rl.prepare_handshake_record(packed(payload2), out_b, *policy, nullptr);
               result.require("two records are outstanding", rl.has_unacknowledged_records());

               result.test_enum_eq("empty ACK -> ACKed_Nothing",
                                   rl.handle_acknowledgements(TLS::ACKs(std::vector<TLS::RecordNumber>{})),
                                   TLS::ACK_Effect::ACKed_Nothing);
               result.test_enum_eq("ACK for unknown record numbers -> ACKed_Nothing",
                                   rl.handle_acknowledgements(TLS::ACKs({unknown})),
                                   TLS::ACK_Effect::ACKed_Nothing);
               result.test_is_true("both records are still outstanding", rl.has_unacknowledged_records());

               // An ACK covering one of the outstanding records makes partial
               // progress; the other one remains to be retransmitted.
               result.test_enum_eq("partial ACK -> ACKed_Something",
                                   rl.handle_acknowledgements(TLS::ACKs({rn_a})),
                                   TLS::ACK_Effect::ACKed_Something);
               result.test_is_true("one record is still outstanding", rl.has_unacknowledged_records());

               // The ACK for the remaining record completes the flight.
               result.test_enum_eq("complete ACK -> ACKed_Everything",
                                   rl.handle_acknowledgements(TLS::ACKs({rn_b})),
                                   TLS::ACK_Effect::ACKed_Everything);
               result.test_is_true("no records are outstanding", !rl.has_unacknowledged_records());
            }),

      CHECK(
         "acknowledgement queue is trimmed to the most recent record numbers",
         [&](Test::Result& result) {
            const auto ack_policy = create_policy({}, 2);
            TLS::DTLS_Record_Layer rl{*policy};

            rl.acknowledge_handshake_record({TLS::EpochNumber::handshake_traffic(), 0}, *ack_policy);
            rl.acknowledge_handshake_record({TLS::EpochNumber::handshake_traffic(), 1}, *ack_policy);
            rl.acknowledge_handshake_record({TLS::EpochNumber::handshake_traffic(), 2}, *ack_policy);

            // RFC 9147 7.1: If space is limited, implementations SHOULD
            // favor including records which have not yet been acknowledged.
            const auto acks = rl.acknowledgements();
            result.require("queue is trimmed to the policy limit", acks.record_numbers().size() == 2);
            result.test_u64_eq("oldest acknowledgement was evicted", acks.record_numbers().front().sequence_number, 1);
            result.test_u64_eq("newest acknowledgement is retained", acks.record_numbers().back().sequence_number, 2);
         }),
   };
}

std::vector<Test::Result> unified_header() {
   return {
      CHECK("empty input is rejected",
            [&](Test::Result& result) {
               const auto bytes = std::array<uint8_t, 0>{};
               result.test_throws("empty input is rejected", [&] { parse_header(bytes, std::nullopt); });
            }),

      CHECK("input with malformed header byte is rejected",
            [&](Test::Result& result) {
               // epoch_bits=0, no CID, short seq_no, no length
               // prefix is not 0b001xxxxx, so it is malformed
               constexpr uint8_t malformed_header = 0b11100000;
               const auto bytes = std::array<uint8_t, 2>{malformed_header, 0x00 /* seqno */};
               result.test_throws("malformed header is rejected", [&] { parse_header(bytes, std::nullopt); });
            }),

      CHECK("input without sequence number is rejected",
            [&](Test::Result& result) {
               // epoch_bits=2, no CID, short seq_no, no length
               constexpr uint8_t minimal_header = 0b00100010;
               const auto bytes = std::array<uint8_t, 1>{minimal_header};
               result.test_throws("missing seqno is rejected", [&] { parse_header(bytes, std::nullopt); });
            }),

      CHECK("input with too short sequence number is rejected",
            [&](Test::Result& result) {
               // epoch_bits=2, no CID, long seq_no, no length
               constexpr uint8_t minimal_header_long_seqno = 0b00101010;
               const auto bytes = std::array<uint8_t, 2>{minimal_header_long_seqno, 0x00};
               result.test_throws("too short seqno is rejected", [&] { parse_header(bytes, std::nullopt); });
            }),

      CHECK("minimal unified header",
            [&](Test::Result& result) {
               // epoch_bits=2, no CID, short seq_no, no length
               constexpr uint8_t minimal_header = 0b00100010;
               const auto bytes = std::array<uint8_t, 2>{minimal_header, 0b00101010};

               const auto header = parse_header(bytes, std::nullopt);
               result.test_u8_eq("epoch bits", header.epoch_bits, 2);
               result.test_opt_is_null("no CID", header.connection_id);
               result.test_is_true("short seq no", std::holds_alternative<uint8_t>(header.sequence_number));
               result.test_u8_eq("seq_no", std::get<uint8_t>(header.sequence_number), 42);
               result.test_opt_is_null("no payload length", header.length);
               result.test_sz_eq("header length", header.serialized_byte_length(), 2);
            }),

      CHECK("input with missing payload length is rejected",
            [&](Test::Result& result) {
               // epoch_bits=2, no CID, short seq_no, with length
               constexpr uint8_t minimal_header_with_length = 0b00100110;

               const auto bytes = std::array<uint8_t, 2>{minimal_header_with_length, 0x00 /* seqno */};
               result.test_throws("missing payload length is rejected", [&] { parse_header(bytes, std::nullopt); });
            }),

      CHECK("input with truncated payload length is rejected",
            [&](Test::Result& result) {
               // epoch_bits=2, no CID, short seq_no, with length
               constexpr uint8_t minimal_header_with_length = 0b00100110;

               const auto bytes = std::array<uint8_t, 3>{
                  minimal_header_with_length,
                  0x00 /* seqno */,
                  0x01 /* partial payload length */,
               };
               result.test_throws("partial payload length is rejected", [&] { parse_header(bytes, std::nullopt); });
            }),

      CHECK("unified header with payload length",
            [&](Test::Result& result) {
               // epoch_bits=2, no CID, short seq_no, with length
               constexpr uint8_t minimal_header_with_length = 0b00100110;

               // Parsing validates that the advertised payload is actually
               // present in the input buffer.
               const auto bytes = Botan::concat<std::vector<uint8_t>>(
                  std::array<uint8_t, 4>{
                     minimal_header_with_length,
                     0x00 /* seqno */,
                     0x00,
                     0x10 /* payload length */,
                  },
                  std::vector<uint8_t>(16, 0xAA) /* dummy payload */);

               const auto header = parse_header(bytes, std::nullopt);
               result.test_u8_eq("epoch bits", header.epoch_bits, 2);
               result.test_opt_is_null("no CID", header.connection_id);
               result.test_is_true("short seq no", std::holds_alternative<uint8_t>(header.sequence_number));
               result.test_u8_eq("seq_no", std::get<uint8_t>(header.sequence_number), 0);
               result.test_opt_not_null("has payload length", header.length);
               result.test_u16_eq("payload length", *header.length, 16);
               result.test_sz_eq("header length", header.serialized_byte_length(), 4);
            }),

      CHECK("input with advertised but missing connection ID is rejected",
            [&](Test::Result& result) {
               const size_t connection_id_length = 7;

               // epoch_bits=2, with CID, short seq_no, no length
               constexpr uint8_t minimal_header_with_cid = 0b00110010;

               const auto bytes = std::array<uint8_t, 2>{minimal_header_with_cid, 0x00 /* seqno */};
               result.test_throws("missing connection ID is rejected",
                                  [&] { parse_header(bytes, connection_id_length); });
            }),

      CHECK("input with omitted connection ID is rejected",
            [&](Test::Result& result) {
               const size_t connection_id_length = 7;

               // epoch_bits=2, no CID, short seq_no, no length
               constexpr uint8_t minimal_header_without_cid = 0b00100010;

               const auto bytes = std::array<uint8_t, 2>{
                  minimal_header_without_cid, 0x00 /* seqno */
               };

               result.test_throws("omitted connection ID is rejected",
                                  [&] { parse_header(bytes, connection_id_length); });
            }),

      CHECK("input with truncated connection ID is rejected",
            [&](Test::Result& result) {
               const size_t connection_id_length = 7;

               // epoch_bits=2, with CID, short seq_no, no length
               constexpr uint8_t minimal_header_with_cid = 0b00110010;

               // clang-format off
               const auto bytes = std::array<uint8_t, 8>{
                  minimal_header_with_cid,
                  0x01, 0x02, 0x03, 0x04, 0x05, 0x06, // partial connection ID
                  0x00                                // sequence number
               };
               // clang-format on

               result.test_throws("partial connection ID is rejected",
                                  [&] { parse_header(bytes, connection_id_length); });
            }),

      CHECK("full unified header",
            [&](Test::Result& result) {
               const size_t connection_id_length = 7;

               // epoch_bits=2, with CID, long seq_no, with length
               constexpr uint8_t full_header = 0b00111110;

               // Parsing validates that the advertised payload is actually
               // present in the input buffer.
               // clang-format off
               const auto bytes = Botan::concat<std::vector<uint8_t>>(
                  std::array<uint8_t, 12>{
                     full_header,                              // header
                     0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, // connection ID
                     0x00, 0x2A,                               // sequence number
                     0x00, 0x10                                // payload length
                  },
                  std::vector<uint8_t>(16, 0xAA) /* dummy payload */);
               // clang-format on

               const auto header = parse_header(bytes, connection_id_length);
               result.test_u8_eq("epoch bits", header.epoch_bits, 2);
               result.test_opt_not_null("has CID", header.connection_id);
               result.test_bin_eq("CID matches", *header.connection_id, "01020304050607");
               result.test_is_true("long seq no", std::holds_alternative<uint16_t>(header.sequence_number));
               result.test_u16_eq("seq_no", std::get<uint16_t>(header.sequence_number), 42);
               result.test_opt_not_null("has payload length", header.length);
               result.test_u16_eq("payload length", *header.length, 16);
               result.test_sz_eq("header length", header.serialized_byte_length(), 12);
            }),

      CHECK("unified header with unsolicited CID is rejected",
            [&](Test::Result& result) {
               // clang-format off
               const auto bytes = std::array<uint8_t, 12>{
                  0b00111101,                               // header
                  0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, // connection ID
                  0x00, 0x2A,                               // sequence number
                  0x00, 0x10                                // payload length
               };
               // clang-format on

               result.test_throws("unsolicited CID is rejected", [&] { parse_header(bytes, std::nullopt); });
            }),

      CHECK("rendering a minimal unified header",
            [&](Test::Result& result) {
               const auto header = TLS::UnifiedHeader_DTLS{
                  .epoch_bits = 1,
                  .connection_id = std::nullopt,
                  .sequence_number = uint8_t{42},
                  .length = std::nullopt,
               };

               result.test_sz_eq("header length", header.serialized_byte_length(), 2);

               const auto bytes = header.serialize();
               result.test_bin_eq("serialization", bytes, "21 2A");
            }),

      CHECK("rendering a full unified header",
            [&](Test::Result& result) {
               const auto header = TLS::UnifiedHeader_DTLS{
                  .epoch_bits = 2,
                  .connection_id = Botan::TLS::ConnectionID({0x01, 0x02, 0x03, 0x04}),
                  .sequence_number = uint16_t{42},
                  .length = uint16_t{17},
               };

               result.test_sz_eq("header length", header.serialized_byte_length(), 9);

               const auto bytes = header.serialize();
               result.test_bin_eq("serialization", bytes, "3E 01 02 03 04 00 2A 00 11");
            }),

      CHECK("rendering a unified header without a CID",
            [&](Test::Result& result) {
               const auto header = TLS::UnifiedHeader_DTLS{
                  .epoch_bits = 3,
                  .connection_id = std::nullopt,
                  .sequence_number = uint16_t{42},
                  .length = uint16_t{17},
               };

               result.test_sz_eq("header length", header.serialized_byte_length(), 5);

               const auto bytes = header.serialize();
               result.test_bin_eq("serialization", bytes, "2F 00 2A 00 11");
            }),

      CHECK("rendering a unified header without payload length",
            [&](Test::Result& result) {
               const auto header = TLS::UnifiedHeader_DTLS{
                  .epoch_bits = 0,
                  .connection_id = Botan::TLS::ConnectionID({0x01, 0x02, 0x03, 0x04}),
                  .sequence_number = uint8_t{42},
                  .length = std::nullopt,
               };

               result.test_sz_eq("header length", header.serialized_byte_length(), 6);

               const auto bytes = header.serialize();
               result.test_bin_eq("serialization", bytes, "30 01 02 03 04 2A");
            }),

      CHECK("rendering into a too-short buffer is rejected",
            [&](Test::Result& result) {
               const auto header = TLS::UnifiedHeader_DTLS{
                  .epoch_bits = 0,
                  .connection_id = Botan::TLS::ConnectionID({0x01, 0x02, 0x03, 0x04}),
                  .sequence_number = uint8_t{42},
                  .length = std::nullopt,
               };

               std::array<uint8_t, 5> too_short{};
               result.test_sz_lt("buffer is too short", too_short.size(), header.serialized_byte_length());
               result.test_throws("rendering into too-short buffer is rejected",
                                  [&] { header.serialize_to(too_short); });
            }),

      CHECK("UnifiedHeader pre-determine header length",
            [&](Test::Result& result) {
               const auto policy = create_policy();

               const size_t r1 = TLS::UnifiedHeader_DTLS::expected_length(*policy, std::nullopt);
               result.test_sz_eq("UnifiedHeader w/o CID (default seqno and length)", r1, 5);

               const size_t r2 = TLS::UnifiedHeader_DTLS::expected_length(*policy, 0);
               result.test_sz_eq("UnifiedHeader w/ empty CID (default seqno and length)", r2, 5);

               const size_t r3 = TLS::UnifiedHeader_DTLS::expected_length(*policy, 4);
               result.test_sz_eq("UnifiedHeader w/ 4 byte CID (default seqno and length)", r3, 9);
            }),
   };
}

std::vector<Test::Result> replay_window() {
   return {
      CHECK("new window accepts sequence number 0",
            [](Test::Result& result) {
               TLS::Replay_Window_13 window;
               result.test_is_true("accepts seqno 0", window.accept(0));
            }),

      CHECK("new window accepts sequence number > 0",
            [](Test::Result& result) {
               TLS::Replay_Window_13 window;
               result.test_is_true("accepts seqno 1", window.accept(1));
            }),

      CHECK("window rejects duplicate sequence number",
            [](Test::Result& result) {
               TLS::Replay_Window_13 window;
               result.test_is_true("accepts seqno 0", window.accept(0));
               result.test_is_false("rejects duplicate seqno 0", window.accept(0));
            }),

      CHECK("window rejects sequence numbers that are too old",
            [](Test::Result& result) {
               TLS::Replay_Window_13 window;
               window.accept(TLS::Replay_Window_13::window_size);
               result.test_is_false("rejects too-old seqno", window.accept(0));
            }),

      CHECK("window slides along when higher sequence numbers are received",
            [](Test::Result& result) {
               TLS::Replay_Window_13 window;
               result.test_is_true("receive 0", window.accept(0));
               result.test_is_true("receive 5", window.accept(5));

               // Shift the window far enough to let 0, 1, and 2 fall off the
               // left side of the window.
               result.test_is_true("receive higher value", window.accept(TLS::Replay_Window_13::window_size + 2));
               result.test_is_false("rejects duplicate 5", window.accept(5));

               result.test_is_false("rejects too-old duplicate 0", window.accept(0));
               result.test_is_false("rejects too-old 1", window.accept(1));
               result.test_is_false("rejects too-old 2", window.accept(2));
               result.test_is_true("receive still-acceptable 3", window.accept(3));
            }),

      CHECK("window slides along for a large jump in sequence numbers",
            [](Test::Result& result) {
               constexpr auto large_seqno = TLS::Replay_Window_13::window_size * 5;

               TLS::Replay_Window_13 window;
               result.test_is_true("receive 0", window.accept(0));
               result.test_is_true("receive a much-later seqno", window.accept(large_seqno));

               result.test_is_false("rejects duplicate of much-later seqno", window.accept(large_seqno));
               result.test_is_false("rejects too-old seqno",
                                    window.accept(large_seqno - TLS::Replay_Window_13::window_size));
               result.test_is_true("receive still-acceptable seqno", window.accept(large_seqno - 1));
            }),

      CHECK("window works close to the maximum sequence number",
            [](Test::Result& result) {
               TLS::Replay_Window_13 window;
               constexpr auto max_seqno = std::numeric_limits<uint64_t>::max();

               result.test_is_true("receive max_seqno - 1", window.accept(max_seqno - 1));
               result.test_is_true("receive max_seqno", window.accept(max_seqno));

               result.test_is_false("rejects duplicate max_seqno - 1", window.accept(max_seqno - 1));
               result.test_is_false("rejects duplicate max_seqno", window.accept(max_seqno));
               result.test_is_false("rejects too-old max_seqno - window_size",
                                    window.accept(max_seqno - TLS::Replay_Window_13::window_size));
            }),

      CHECK("window tracks a completely filled window",
            [](Test::Result& result) {
               TLS::Replay_Window_13 window;

               for(uint64_t i = 0; i < TLS::Replay_Window_13::window_size; ++i) {
                  result.test_is_true("receive " + std::to_string(i), window.accept(i));
               }

               for(uint64_t i = 0; i < TLS::Replay_Window_13::window_size; ++i) {
                  result.test_is_false("rejects replay of " + std::to_string(i), window.accept(i));
               }

               // Slide by one: 0 falls off the left edge, everything else
               // is still tracked as a duplicate.
               result.test_is_true("receive window_size", window.accept(TLS::Replay_Window_13::window_size));
               result.test_is_false("rejects too-old 0", window.accept(0));

               for(uint64_t i = 1; i <= TLS::Replay_Window_13::window_size; ++i) {
                  result.test_is_false("rejects replay of " + std::to_string(i) + " after slide", window.accept(i));
               }
            }),
   };
}

std::vector<Test::Result> sequence_number_reconstruction() {
   // Shorthands for the 8-bit and 16-bit sequence number hints that may
   // appear in the DTLS 1.3 unified header (RFC 9147 Section 4 Figure 3).
   const auto hint8 = [](uint64_t hint) { return TLS::SequenceNumberHint{static_cast<uint8_t>(hint)}; };
   const auto hint16 = [](uint64_t hint) { return TLS::SequenceNumberHint{static_cast<uint16_t>(hint)}; };

   return {
      CHECK("in-order records reconstruct to the next sequence number",
            [&](Test::Result& result) {
               result.test_u64_eq("8-bit hint", TLS::reconstruct_full_sequence_number(5, hint8(6)), 6);
               result.test_u64_eq("16-bit hint", TLS::reconstruct_full_sequence_number(5, hint16(6)), 6);
            }),

      CHECK("the first record in an epoch may have sequence number 0",
            [&](Test::Result& result) {
               result.test_u64_eq("8-bit hint", TLS::reconstruct_full_sequence_number(0, hint8(0)), 0);
               result.test_u64_eq("16-bit hint", TLS::reconstruct_full_sequence_number(0, hint16(0)), 0);
            }),

      CHECK("reordered records reconstruct to sequence numbers in the past",
            [&](Test::Result& result) {
               // Record 266 arrives after 300 was already deprotected
               result.test_u64_eq(
                  "8-bit hint within window", TLS::reconstruct_full_sequence_number(300, hint8(10)), 266);

               // Record 255 arrives after 256 was already deprotected
               result.test_u64_eq(
                  "8-bit hint across window boundary", TLS::reconstruct_full_sequence_number(256, hint8(255)), 255);
               result.test_u64_eq("8-bit hint across window boundary (later)",
                                  TLS::reconstruct_full_sequence_number(512, hint8(255)),
                                  511);

               // Record 65535 arrives after 65536 was already deprotected
               result.test_u64_eq("16-bit hint across window boundary",
                                  TLS::reconstruct_full_sequence_number(65536, hint16(65535)),
                                  65535);
            }),

      CHECK("records after packet loss reconstruct to sequence numbers in the future",
            [&](Test::Result& result) {
               result.test_u64_eq("8-bit hint", TLS::reconstruct_full_sequence_number(0, hint8(42)), 42);
               result.test_u64_eq("16-bit hint", TLS::reconstruct_full_sequence_number(0, hint16(1000)), 1000);
               result.test_u64_eq(
                  "8-bit hint across window boundary", TLS::reconstruct_full_sequence_number(255, hint8(0)), 256);
               result.test_u64_eq(
                  "16-bit hint across window boundary", TLS::reconstruct_full_sequence_number(65535, hint16(0)), 65536);
            }),

      CHECK("at epoch start any hint reconstructs to itself",
            [&](Test::Result& result) {
               // Nothing was deprotected in the epoch, yet, so the closest
               // valid (i.e. non-negative) full sequence number is the hint.
               for(uint64_t hint : {0, 1, 127, 128, 129, 200, 255}) {
                  result.test_u64_eq(
                     "8-bit hint " + std::to_string(hint), TLS::reconstruct_full_sequence_number(0, hint8(hint)), hint);
               }

               for(uint64_t hint : {0, 1, 32767, 32768, 32769, 40000, 65535}) {
                  result.test_u64_eq("16-bit hint " + std::to_string(hint),
                                     TLS::reconstruct_full_sequence_number(0, hint16(hint)),
                                     hint);
               }
            }),

      CHECK(
         "hints in the upper half-window at epoch start do not underflow",
         [&](Test::Result& result) {
            // Regression test: subtracting the window from a candidate
            // smaller than the window would underflow below zero. The
            // closest valid sequence number is the hint itself.
            result.test_u64_eq("8-bit hint, nothing seen", TLS::reconstruct_full_sequence_number(0, hint8(200)), 200);
            result.test_u64_eq("8-bit hint, little seen", TLS::reconstruct_full_sequence_number(100, hint8(255)), 255);
            result.test_u64_eq(
               "16-bit hint, nothing seen", TLS::reconstruct_full_sequence_number(0, hint16(40000)), 40000);
            result.test_u64_eq(
               "16-bit hint, little seen", TLS::reconstruct_full_sequence_number(1000, hint16(65535)), 65535);
         }),

      CHECK(
         "hints at exactly half-window distance resolve to the higher sequence number",
         [&](Test::Result& result) {
            // 272 and 528 are both 128 away from the expected 301 + 99 = 400
            result.test_u64_eq("8-bit tie below expected", TLS::reconstruct_full_sequence_number(399, hint8(16)), 528);

            // 173 and 429 are both 128 away from the expected 301
            result.test_u64_eq("8-bit tie above expected", TLS::reconstruct_full_sequence_number(300, hint8(173)), 429);

            // 7233 and 72769 are both 32768 away from the expected 40001
            result.test_u64_eq(
               "16-bit tie below expected", TLS::reconstruct_full_sequence_number(40000, hint16(7233)), 72769);

            // 37233 and 102769 are both 32768 away from the expected 70001
            result.test_u64_eq(
               "16-bit tie above expected", TLS::reconstruct_full_sequence_number(70000, hint16(37233)), 102769);
         }),

      CHECK("records up to half a window ahead reconstruct to the future",
            [&](Test::Result& result) {
               result.test_u64_eq("8-bit hint, 127 ahead", TLS::reconstruct_full_sequence_number(0, hint8(128)), 128);
               result.test_u64_eq(
                  "16-bit hint, 32767 ahead", TLS::reconstruct_full_sequence_number(0, hint16(32768)), 32768);
            }),

      CHECK("reconstruction preserves the high bits of large sequence numbers",
            [&](Test::Result& result) {
               constexpr uint64_t base32 = uint64_t{1} << 32;
               result.test_u64_eq("8-bit hint, next across boundary",
                                  TLS::reconstruct_full_sequence_number(base32 + 255, hint8(0)),
                                  base32 + 256);
               result.test_u64_eq("8-bit hint, reordered across boundary",
                                  TLS::reconstruct_full_sequence_number(base32 + 256, hint8(255)),
                                  base32 + 255);

               constexpr uint64_t base48 = uint64_t{1} << 48;
               result.test_u64_eq("16-bit hint, next across boundary",
                                  TLS::reconstruct_full_sequence_number(base48 + 65535, hint16(0)),
                                  base48 + 65536);
               result.test_u64_eq("16-bit hint, reordered across boundary",
                                  TLS::reconstruct_full_sequence_number(base48 + 65536, hint16(65535)),
                                  base48 + 65535);
            }),

      CHECK("the hint's bit width determines the reconstruction window",
            [&](Test::Result& result) {
               // The same hint value reconstructs differently depending on
               // whether 8 or 16 bits were transmitted on the wire.
               result.test_u64_eq("8-bit hint", TLS::reconstruct_full_sequence_number(300, hint8(44)), 300);
               result.test_u64_eq("16-bit hint", TLS::reconstruct_full_sequence_number(300, hint16(44)), 44);
            }),
   };
}

}  // namespace

BOTAN_REGISTER_TEST_FN("tls", "dtls_record_layer_13_clienthello", read_clienthello_record);
BOTAN_REGISTER_TEST_FN("tls", "dtls_record_layer_13_protected", protected_records);
BOTAN_REGISTER_TEST_FN("tls", "dtls_record_layer_13_retransmission", retransmission);
BOTAN_REGISTER_TEST_FN("tls", "dtls_record_layer_13_unified_header", unified_header);
BOTAN_REGISTER_TEST_FN("tls", "dtls_record_layer_13_replay_window", replay_window);
BOTAN_REGISTER_TEST_FN("tls", "dtls_record_layer_13_sequence_number_reconstruction", sequence_number_reconstruction);

}  // namespace Botan_Tests

#endif
