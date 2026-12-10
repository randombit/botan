/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_TLS_12)

   #include <botan/rng.h>
   #include <botan/tls_exceptn.h>
   #include <botan/tls_handshake_msg.h>
   #include <botan/tls_magic.h>
   #include <botan/tls_policy.h>
   #include <botan/internal/concat_util.h>
   #include <botan/internal/fmt.h>
   #include <botan/internal/loadstor.h>
   #include <botan/internal/tls_handshake_io.h>
   #include <botan/internal/tls_seq_numbers.h>

   #include <algorithm>
   #include <cstring>
   #include <vector>

namespace Botan_Tests {

namespace {

using namespace Botan::TLS;

// Build a DTLS handshake record (12-byte header + payload). This is the
// stream-of-bytes that Datagram_Handshake_IO::add_record consumes; the
// outer DTLS record-layer header is stripped before this call.
std::vector<uint8_t> dtls_hs_record(Handshake_Type msg_type,
                                    uint32_t msg_len,
                                    uint16_t message_seq,
                                    uint32_t fragment_offset,
                                    std::span<const uint8_t> fragment_bytes) {
   const auto msg_len_bytes = Botan::store_be(msg_len);
   const auto fragment_offset_bytes = Botan::store_be(fragment_offset);
   const auto fragment_length_bytes = Botan::store_be(fragment_bytes.size());

   return Botan::concat<std::vector<uint8_t>>(Botan::store_be(msg_type),
                                              std::span{msg_len_bytes}.last<3>(),
                                              Botan::store_be(message_seq),
                                              std::span{fragment_offset_bytes}.last<3>(),
                                              std::span{fragment_length_bytes}.last<3>(),
                                              fragment_bytes);
}

// The body of a DTLS ClientHello as far as its cookie field (RFC 6347 4.2.1),
// padded to `len` bytes. This is as much as Datagram_Handshake_IO looks at.
std::vector<uint8_t> client_hello_body(size_t len, bool with_cookie, uint8_t fill = 0xC0) {
   constexpr size_t cookie_len = 16;
   constexpr size_t session_id_len_at = 2 + 32;
   constexpr size_t cookie_len_at = session_id_len_at + 1;

   const size_t cookie_end = cookie_len_at + 1 + (with_cookie ? cookie_len : 0);

   if(len < cookie_end + 6) {
      throw Test_Error("ClientHello body too short");
   }

   // The random, and all that follows the cookie
   std::vector<uint8_t> body(len, fill);

   // client_version
   body[0] = 0xFE;
   body[1] = 0xFD;

   // empty session_id
   body[session_id_len_at] = 0;

   body[cookie_len_at] = with_cookie ? cookie_len : 0;
   if(with_cookie) {
      std::fill_n(body.begin() + cookie_len_at + 1, cookie_len, static_cast<uint8_t>(fill ^ 0xFF));
   }

   return body;
}

class Datagram_IO_Fixture {
   public:
      static constexpr size_t k_max_handshake_msg_size = 65536;  // default TLS::Policy value

      explicit Datagram_IO_Fixture(uint64_t initial_timeout_ms = 1000,
                                   uint64_t max_timeout_ms = 60000,
                                   std::optional<size_t> max_retransmissions = std::nullopt,
                                   uint16_t mtu = 1500,
                                   size_t max_handshake_msg_size = k_max_handshake_msg_size,
                                   bool is_server = false) :
            m_io(
               [this](uint16_t, Record_Type type, const std::vector<uint8_t>& record) {
                  if(type == Record_Type::Handshake) {
                     ++m_handshake_records_sent;
                     m_sent_record_sizes.push_back(record.size());
                     m_last_handshake_record = record;
                  }
               },
               [this]() -> uint64_t { return m_clock_ms; },
               m_seqs,
               mtu,
               initial_timeout_ms,
               max_timeout_ms,
               max_retransmissions,
               max_handshake_msg_size,
               is_server) {}

      void feed(std::span<const uint8_t> record, uint16_t epoch = 0) {
         const uint64_t record_seq = static_cast<uint64_t>(epoch) << 48;
         m_io.add_record(record.data(), record.size(), Record_Type::Handshake, record_seq);
      }

      // As feed, for a record of epoch zero with this sequence number
      void feed_at_record_sequence(uint64_t record_seq, std::span<const uint8_t> record) {
         m_io.add_record(record.data(), record.size(), Record_Type::Handshake, record_seq);
      }

      // The sequence number the next record written under epoch zero gets,
      // which is used up by asking
      uint64_t take_epoch0_write_sequence() { return m_seqs.next_write_sequence(0); }

      // Retransmitted-flight variants reach the terminal-flight replay path a
      // finished association uses to answer a peer's retransmitted last flight.
      void feed_retransmitted(std::span<const uint8_t> record, uint16_t epoch = 0) {
         const uint64_t record_seq = static_cast<uint64_t>(epoch) << 48;
         m_io.add_retransmitted_record(record.data(), record.size(), Record_Type::Handshake, record_seq);
      }

      void feed_ccs_retransmitted(uint16_t epoch) {
         const uint64_t record_seq = static_cast<uint64_t>(epoch) << 48;
         const uint8_t ccs = 1;
         m_io.add_retransmitted_record(&ccs, 1, Record_Type::ChangeCipherSpec, record_seq);
      }

      std::pair<Handshake_Type, std::vector<uint8_t>> next_message() {
         return m_io.get_next_record(false, k_max_handshake_msg_size);
      }

      Datagram_Handshake_IO& io() { return m_io; }

      void advance_clock_ms(uint64_t delta) { m_clock_ms += delta; }

      uint64_t clock_ms() const { return m_clock_ms; }

      size_t handshake_records_sent() const { return m_handshake_records_sent; }

      // Sizes of the handshake payloads handed to the record layer, before
      // record framing and cipher expansion are added.
      const std::vector<size_t>& sent_record_sizes() const { return m_sent_record_sizes; }

      // message_seq in the header of the most recently sent handshake record
      size_t last_sent_message_seq() const {
         if(m_last_handshake_record.size() < 12) {
            throw Test_Error("No handshake record was sent");
         }
         return (static_cast<size_t>(m_last_handshake_record[4]) << 8) | m_last_handshake_record[5];
      }

      void reset_send_counter() {
         m_handshake_records_sent = 0;
         m_sent_record_sizes.clear();
      }

   private:
      uint64_t m_clock_ms = 0;
      size_t m_handshake_records_sent = 0;
      std::vector<size_t> m_sent_record_sizes;
      std::vector<uint8_t> m_last_handshake_record;
      Datagram_Sequence_Numbers m_seqs;
      Datagram_Handshake_IO m_io;
};

// Minimal Handshake_Message stub for tests that need to drive sends through
// Datagram_Handshake_IO::send (and therefore exercise the timer state).
class Stub_Handshake_Message final : public Botan::TLS::Handshake_Message {
   public:
      Stub_Handshake_Message(Handshake_Type type, std::vector<uint8_t> bytes) :
            m_type(type), m_bytes(std::move(bytes)) {}

      Handshake_Type type() const override { return m_type; }

      std::vector<uint8_t> serialize() const override { return m_bytes; }

   private:
      Handshake_Type m_type;
      std::vector<uint8_t> m_bytes;
};

std::vector<Test::Result> dtls12_handshake_io_tests() {
   const auto rng = Test::new_rng("dtls12_handshake_io_tests");

   auto make_payload = [&rng](size_t len) { return rng->random_vec<std::vector<uint8_t>>(len); };

   return {
      CHECK(
         "protected handshake records respect MTU",
         [&](Test::Result& result) {
            constexpr uint16_t mtu = 1232;           // the default policy value
            constexpr size_t cipher_expansion = 48;  // matches NULL_WITH_SHA384 overhead
            constexpr size_t dtls_header = Botan::TLS::DTLS_HEADER_SIZE;

            size_t largest = 0;
            size_t largest_body = 0;

            for(size_t body = 900; body <= 1300; ++body) {
               Datagram_IO_Fixture fix(1000, 60000, std::nullopt, mtu);
               const Stub_Handshake_Message msg(Handshake_Type::Certificate, std::vector<uint8_t>(body, 0xAB));
               fix.io().send_under_epoch(msg, 1);

               for(const size_t fragment : fix.sent_record_sizes()) {
                  const size_t on_the_wire = dtls_header + fragment + cipher_expansion;
                  if(on_the_wire > largest) {
                     largest = on_the_wire;
                     largest_body = body;
                  }
               }
            }

            result.test_is_true("Something was sent", largest > 0);
            result.test_sz_lte(Botan::fmt("Largest protected record ({} bytes from {} byte body) fits within MTU ({})",
                                          largest,
                                          largest_body,
                                          mtu),
                               largest,
                               mtu);

            // Epoch zero is unprotected, so the full MTU stays available there.
            Datagram_IO_Fixture plaintext(1000, 60000, std::nullopt, mtu);
            const Stub_Handshake_Message big(Handshake_Type::ClientHello, std::vector<uint8_t>(1150, 0xCD));
            plaintext.io().send_under_epoch(big, 0);
            result.test_sz_eq(
               "unprotected message of that size is not fragmented", plaintext.sent_record_sizes().size(), size_t(1));
         }),

      CHECK("single in-order ClientHello is delivered",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;
               const auto payload = make_payload(64);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 0, 0, payload));

               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("delivered ClientHello", type, Handshake_Type::ClientHello);
               result.test_bin_eq("payload matches", bytes, payload);
            }),

      CHECK("multi-fragment reassembly in order",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;
               const auto payload = make_payload(100);

               const std::vector<uint8_t> p1(payload.begin(), payload.begin() + 40);
               const std::vector<uint8_t> p2(payload.begin() + 40, payload.begin() + 75);
               const std::vector<uint8_t> p3(payload.begin() + 75, payload.end());

               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 100, 0, 0, p1));
               result.test_is_true("not yet complete", fix.next_message().first == Handshake_Type::None);

               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 100, 0, 40, p2));
               result.test_is_true("still not complete", fix.next_message().first == Handshake_Type::None);

               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 100, 0, 75, p3));

               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("delivered after final fragment", type, Handshake_Type::ClientHello);
               result.test_bin_eq("reassembled payload", bytes, payload);
            }),

      CHECK("out-of-order msg_seq waits for in-sequence message",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;
               const auto p_seq0 = make_payload(50);
               const auto p_seq1 = make_payload(60);

               // Deliver message_seq=1 first
               fix.feed(dtls_hs_record(Handshake_Type::Certificate, 60, 1, 0, p_seq1));
               result.test_is_true("seq=1 not delivered while waiting for seq=0",
                                   fix.next_message().first == Handshake_Type::None);

               // Now deliver message_seq=0; both should come out in order.
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 50, 0, 0, p_seq0));
               auto [t0, b0] = fix.next_message();
               result.test_enum_eq("first delivery is seq=0", t0, Handshake_Type::ClientHello);
               result.test_bin_eq("seq=0 payload", b0, p_seq0);

               auto [t1, b1] = fix.next_message();
               result.test_enum_eq("second delivery is seq=1", t1, Handshake_Type::Certificate);
               result.test_bin_eq("seq=1 payload", b1, p_seq1);
            }),

      // Regression test for the asymmetric DoS reported against the
      // claim-based reassembly budget: an attacker sends header-only records
      // for future message_seq values with a large declared msg_len. Before
      // the fix, those records reserved the entire claimed msg_len against
      // m_pending_reassembly_bytes and starved the legitimate ClientHello
      // arriving at message_seq=0.
      CHECK("header-only future-seq records do not block legit ClientHello",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;

               // Enough claims to exhaust the cap: 4 * 65536 == max_pending.
               for(uint16_t seq = 1; seq <= 4; ++seq) {
                  fix.feed(dtls_hs_record(
                     Handshake_Type::ClientHello, Datagram_IO_Fixture::k_max_handshake_msg_size, seq, 0, {}));
               }
               result.test_is_true("attacker records yield no in-sequence message",
                                   fix.next_message().first == Handshake_Type::None);

               // The legit ClientHello must still get through.
               const auto payload = make_payload(40);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 40, 0, 0, payload));
               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("legit ClientHello delivered", type, Handshake_Type::ClientHello);
               result.test_bin_eq("legit payload intact", bytes, payload);
            }),

      // A slot's charge is fixed by its claimed msg_length no matter how few of
      // its bytes actually arrive. These fragments also arrive out of sequence,
      // and out-of-sequence slots may only use part of the budget, so however
      // many are sent the message actually being waited on still gets through.
      CHECK("sparse one-byte segments cannot starve the expected message",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;

               const std::vector<uint8_t> one_byte = {0x42};
               const uint32_t big = Datagram_IO_Fixture::k_max_handshake_msg_size;

               for(uint32_t offset = 0; offset < 40000; offset += 2) {
                  fix.feed(dtls_hs_record(Handshake_Type::Certificate, big, 1, offset, one_byte));
               }

               const auto payload = make_payload(40);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 40, 0, 0, payload));

               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("expected message still delivered", type, Handshake_Type::ClientHello);
               result.test_bin_eq("its body is intact", bytes, payload);
            }),

      CHECK("fragments received before a HelloVerifyRequest are discarded",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;

               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 40, 0, 0, make_payload(40)));
               result.test_enum_eq("ClientHello delivered", fix.next_message().first, Handshake_Type::ClientHello);

               const std::vector<uint8_t> fragment = {0x42};
               for(uint16_t seq = 1; seq <= 3; ++seq) {
                  fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 1000, seq, 0, fragment));
               }
               result.test_sz_eq("future fragments are pending", fix.io().pending_reassembly_bytes(), 3000);

               const Stub_Handshake_Message hvr(Handshake_Type::HelloVerifyRequest, std::vector<uint8_t>(35, 0x11));
               fix.io().send(hvr);
               result.test_sz_eq("discarded by the HelloVerifyRequest", fix.io().pending_reassembly_bytes(), 0);
            }),

      CHECK("an incomplete retransmitted ClientHello is released once the cookie ClientHello arrives",
            [&](Test::Result& result) {
               // Without a policy limit on the message size
               Datagram_IO_Fixture fix(1000, 60000, std::nullopt, 1500, 0);

               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 40, 0, 0, make_payload(40)));
               fix.next_message();
               const Stub_Handshake_Message hvr(Handshake_Type::HelloVerifyRequest, std::vector<uint8_t>(35, 0x11));
               fix.io().send(hvr);

               // A retransmission of the initial ClientHello may not claim more
               // than half of the budget, which would starve the cookie ClientHello
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 0xFFFFFF, 0, 0, std::vector<uint8_t>{0x42}));
               result.test_sz_eq("oversized retransmission is not admitted", fix.io().pending_reassembly_bytes(), 0);

               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 1000, 0, 0, std::vector<uint8_t>{0x42}));
               result.test_sz_eq("partial retransmission is pending", fix.io().pending_reassembly_bytes(), 1000);

               const auto payload = make_payload(60);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 60, 1, 0, payload));
               result.test_enum_eq(
                  "cookie ClientHello delivered", fix.next_message().first, Handshake_Type::ClientHello);
               result.test_sz_eq("retransmission released", fix.io().pending_reassembly_bytes(), 0);
            }),

      CHECK("pending fragments are released when the handshake completes",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;

               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 40, 0, 0, make_payload(40)));
               fix.next_message();

               const std::vector<uint8_t> fragment = {0x42};
               for(uint16_t seq = 2; seq <= 4; ++seq) {
                  fix.feed(dtls_hs_record(Handshake_Type::Certificate, 1000, seq, 0, fragment));
               }
               result.test_sz_eq("future fragments are pending", fix.io().pending_reassembly_bytes(), 3000);

               const Stub_Handshake_Message sh(Handshake_Type::ServerHello, std::vector<uint8_t>(64, 0x11));
               fix.io().send(sh);
               fix.io().finalize_handshake(true);
               result.test_sz_eq("released at completion", fix.io().pending_reassembly_bytes(), 0);
            }),

      // A server cannot tell whether a ClientHello validates before checking its
      // cookie, so ones that never validate still advance the sequence numbers
      // it answers with. RFC 6347 4.2.4 (erratum 5186) has the HelloVerifyRequest
      // and the initial ServerHello carry the message_seq of the ClientHello they
      // answer, so a later ClientHello from an earlier sequence number seats the
      // exchange at itself again.
      CHECK("a ClientHello from an earlier sequence re-seats the cookie exchange",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix(
                  1000, 60000, std::nullopt, 1500, Datagram_IO_Fixture::k_max_handshake_msg_size, /*is_server=*/true);
               const Stub_Handshake_Message hvr(Handshake_Type::HelloVerifyRequest,
                                                std::vector<uint8_t>{0xFE, 0xFD, 0x00});
               const Stub_Handshake_Message server_hello(Handshake_Type::ServerHello, std::vector<uint8_t>(64, 0x11));

               // Two ClientHellos at sequences 0 and 1 that do not validate, each answered
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 48, 0, 0, make_payload(48)));
               result.test_enum_eq(
                  "ClientHello at sequence 0 delivered", fix.next_message().first, Handshake_Type::ClientHello);
               fix.io().send_under_epoch(hvr, 0);
               result.test_sz_eq("its HelloVerifyRequest carries message_seq 0", fix.last_sent_message_seq(), 0);

               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 48, 1, 0, make_payload(48)));
               result.test_enum_eq(
                  "ClientHello at sequence 1 delivered", fix.next_message().first, Handshake_Type::ClientHello);
               fix.io().send_under_epoch(hvr, 0);
               result.test_sz_eq("its HelloVerifyRequest carries message_seq 1", fix.last_sent_message_seq(), 1);

               // A handshake beginning at sequence 0 again
               const auto genuine = make_payload(60);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 60, 0, 0, genuine));
               auto [t1, b1] = fix.next_message();
               result.test_enum_eq("later ClientHello at sequence 0 delivered", t1, Handshake_Type::ClientHello);
               result.test_bin_eq("its body is intact", b1, genuine);
               fix.io().send_under_epoch(hvr, 0);
               result.test_sz_eq("its HelloVerifyRequest carries message_seq 0", fix.last_sent_message_seq(), 0);

               // Its cookie-bearing ClientHello at sequence 1 is the one expected,
               // and the ServerHello answering it carries 1
               const auto cookie_ch = make_payload(64);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 1, 0, cookie_ch));
               auto [t2, b2] = fix.next_message();
               result.test_enum_eq("cookie-bearing ClientHello delivered", t2, Handshake_Type::ClientHello);
               result.test_bin_eq("its body is intact", b2, cookie_ch);
               fix.io().send(server_hello);
               result.test_sz_eq("ServerHello carries message_seq 1", fix.last_sent_message_seq(), 1);
               result.test_sz_eq("nothing left pending", fix.io().pending_reassembly_bytes(), 0);
            }),

      CHECK("a partial earlier ClientHello does not disturb the cookie exchange",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix(
                  1000, 60000, std::nullopt, 1500, Datagram_IO_Fixture::k_max_handshake_msg_size, /*is_server=*/true);
               const Stub_Handshake_Message hvr(Handshake_Type::HelloVerifyRequest,
                                                std::vector<uint8_t>{0xFE, 0xFD, 0x00});

               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 48, 0, 0, make_payload(48)));
               fix.next_message();
               fix.io().send_under_epoch(hvr, 0);

               // The first byte of some ClientHello at sequence 0, declaring 100 bytes
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 100, 0, 0, std::vector<uint8_t>{0xAA}));
               result.test_enum_eq(
                  "nothing delivered for the partial ClientHello", fix.next_message().first, Handshake_Type::None);

               const auto cookie_ch = make_payload(64);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 1, 0, cookie_ch));
               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("cookie-bearing ClientHello delivered", type, Handshake_Type::ClientHello);
               result.test_bin_eq("its body is intact", bytes, cookie_ch);
               result.test_sz_eq("the partial ClientHello was released", fix.io().pending_reassembly_bytes(), 0);
            }),

      // A ClientHello replacing unauthenticated data in its slot is a new message
      // and has to fit the budget like any other, before anything is allocated.
      CHECK("a superseding ClientHello is admitted against the ceiling",
            [&](Test::Result& result) {
               // Per-message cap disabled: the budget is the 16 MiB overall ceiling
               Datagram_IO_Fixture fix(1000, 60000, std::nullopt, 1500, 0);
               constexpr size_t ceiling = 16 * 1024 * 1024;
               const std::vector<uint8_t> one = {0xAA};

               // A future slot holding just under half the budget, and a small
               // ClientHello fragment in the expected slot
               fix.feed(dtls_hs_record(Handshake_Type::Certificate, ceiling / 2 - 1, 1, 0, one));
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 42, 0, 0, one));
               result.test_sz_eq("both slots charged", fix.io().pending_reassembly_bytes(), ceiling / 2 - 1 + 42);

               // A ClientHello declaring the 24-bit maximum replaces the small one
               // but does not fit, so the slot is left empty
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 0xFFFFFF, 0, 0, one));
               result.test_sz_eq("oversized replacement refused and the small slot released",
                                 fix.io().pending_reassembly_bytes(),
                                 ceiling / 2 - 1);

               // One that fits is admitted and delivered
               const auto genuine = make_payload(100);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 100, 0, 0, genuine));
               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("fitting ClientHello delivered", type, Handshake_Type::ClientHello);
               result.test_bin_eq("its body is intact", bytes, genuine);
            }),

      CHECK("tiny future-seq fragments do not exhaust the reassembly budget",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;

               const std::vector<uint8_t> fragment = {0x42};

               // Saturate the reassembly window with 1-byte fragments
               // claiming max msg_len at out-of-order msg_seq values.
               for(uint16_t seq = 1; seq <= 8; ++seq) {
                  fix.feed(dtls_hs_record(
                     Handshake_Type::ClientHello, Datagram_IO_Fixture::k_max_handshake_msg_size, seq, 0, fragment));
               }
               result.test_is_true("no in-sequence delivery yet", fix.next_message().first == Handshake_Type::None);

               // The legit msg_seq=0 ClientHello must still go through.
               const std::vector<uint8_t> legit = make_payload(40);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 40, 0, 0, legit));
               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("legit msg_seq=0 delivered", type, Handshake_Type::ClientHello);
               result.test_bin_eq("legit body intact", bytes, legit);
            }),

      // A fragment at the far end of the message can arrive before the start;
      // filling the gap afterwards still completes the message.
      CHECK("reassembly tolerates fragments at high offset",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;
               const size_t big = Datagram_IO_Fixture::k_max_handshake_msg_size;
               const auto payload = make_payload(big);

               // First the trailing 1 byte at offset big-1, then the
               // leading big-1 bytes at offset 0.
               const std::vector<uint8_t> tail(payload.end() - 1, payload.end());
               const std::vector<uint8_t> head(payload.begin(), payload.end() - 1);

               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, static_cast<uint32_t>(big), 0, big - 1, tail));
               result.test_is_true("not yet complete", fix.next_message().first == Handshake_Type::None);

               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, static_cast<uint32_t>(big), 0, 0, head));
               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("delivered after gap fill", type, Handshake_Type::ClientHello);
               result.test_bin_eq("reassembled payload intact", bytes, payload);
            }),

      // Sibling check to the "tiny future-seq" test above using fully
      // delivered payloads instead of one-byte fragments; confirms the cap
      // is enforced symmetrically regardless of how much of each message
      // the attacker actually sends.
      CHECK("legitimately-large future-seq fragments are capped",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;
               const size_t big = Datagram_IO_Fixture::k_max_handshake_msg_size;

               // max_pending = min(4 * 65536, 16 MiB) = 256 KiB with half of it
               // available to future-seq slots, and each of these is charged
               // its claimed 64 KiB, so only two fit. Whichever exceeds the cap
               // must be dropped silently rather than throwing.
               for(uint16_t seq = 1; seq <= 5; ++seq) {
                  result.test_no_throw("oversize future-seq fragment dropped without exception", [&] {
                     fix.feed(dtls_hs_record(
                        Handshake_Type::ClientHello, static_cast<uint32_t>(big), seq, 0, make_payload(big)));
                  });
               }

               // The future-seq half of the budget is already full, so one-byte
               // fragments claiming yet another large message are refused
               // outright.
               const std::vector<uint8_t> one_byte = {0x42};
               for(uint32_t offset = 0; offset < 4000; offset += 2) {
                  fix.feed(
                     dtls_hs_record(Handshake_Type::Certificate, static_cast<uint32_t>(big), 6, offset, one_byte));
               }

               // Whatever those slots consumed, the message being waited on keeps
               // its own share of the budget.
               const auto expected = make_payload(16);
               result.test_no_throw("expected msg_seq=0 is still admitted",
                                    [&] { fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 16, 0, 0, expected)); });

               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("expected message delivered", type, Handshake_Type::ClientHello);
               result.test_bin_eq("its body is intact", bytes, expected);
            }),

      // A whole-message retransmission overlapping an already-buffered partial
      // copy adds nothing to the slot's charge, which its claimed length fixed
      // at the first fragment. Charging retransmitted bytes as new would drop,
      // near the budget ceiling, the one fragment able to complete the message,
      // stalling reassembly permanently.
      CHECK("overlapping retransmission is admitted near the budget ceiling",
            [&](Test::Result& result) {
               // max_pending = 4 * 512 = 2048, future-seq slots limited to half
               Datagram_IO_Fixture fix(1000, 60000, std::nullopt, 1500, 512);

               const auto msg = make_payload(512);

               // Consume most of the out-of-sequence half of the budget
               fix.feed(dtls_hs_record(Handshake_Type::Certificate, 512, 1, 0, make_payload(300)));
               fix.feed(dtls_hs_record(Handshake_Type::Certificate, 512, 2, 0, make_payload(300)));
               fix.feed(dtls_hs_record(Handshake_Type::Certificate, 512, 3, 0, make_payload(100)));

               // All but the tail of the awaited message
               fix.feed(dtls_hs_record(Handshake_Type::Certificate, 512, 0, 0, std::span(msg).first(500)));
               result.test_is_true("partial message not yet complete",
                                   fix.next_message().first == Handshake_Type::None);

               // The peer retransmits the message unfragmented. Were its bytes
               // charged as new this would exceed the ceiling; the slot's fixed
               // charge admits it.
               fix.feed(dtls_hs_record(Handshake_Type::Certificate, 512, 0, 0, msg));

               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("retransmitted message delivered", type, Handshake_Type::Certificate);
               result.test_bin_eq("its body is intact", bytes, msg);
            }),

      // Empty handshake messages (msg_len == 0, e.g. ServerHelloDone) use a
      // single record with fragment_length == 0; the zero-length filter must
      // not eat them.
      CHECK("empty handshake message is delivered",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;
               fix.feed(dtls_hs_record(Handshake_Type::ServerHelloDone, 0, 0, 0, {}));
               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("delivered ServerHelloDone", type, Handshake_Type::ServerHelloDone);
               result.test_sz_eq("no payload bytes", bytes.size(), size_t(0));
            }),

      // A bare header declaring a zero-length body, for a type that has no empty
      // encoding, must not reassemble into a "complete" message and displace the
      // genuine message that later arrives at the same message_seq. Before the
      // fix the forgery occupied the slot and was delivered in its place.
      CHECK("zero-length forgery does not displace the genuine message",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;

               // Park a bare, zero-length Finished at future message_seq=1.
               fix.feed(dtls_hs_record(Handshake_Type::Finished, 0, 1, 0, {}));

               // The genuine message at seq=0, then the genuine 12-byte Finished
               // at seq=1 (under epoch 1, as a real Finished is).
               const auto ch = make_payload(48);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 48, 0, 0, ch));

               const auto verify_data = make_payload(12);
               fix.feed(dtls_hs_record(Handshake_Type::Finished, 12, 1, 0, verify_data), 1);

               auto [t0, b0] = fix.next_message();
               result.test_enum_eq("seq=0 delivered", t0, Handshake_Type::ClientHello);
               result.test_bin_eq("seq=0 body intact", b0, ch);

               auto [t1, b1] = fix.next_message();
               result.test_enum_eq("seq=1 is the genuine Finished", t1, Handshake_Type::Finished);
               result.test_bin_eq("its verify_data is intact, not the empty forgery", b1, verify_data);
            }),

      // The complement: a message that is legitimately empty (ServerHelloDone,
      // HelloRequest) must still reassemble and be delivered.
      CHECK("legitimately empty message is still delivered",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;
               fix.feed(dtls_hs_record(Handshake_Type::ServerHelloDone, 0, 0, 0, {}));
               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("delivered ServerHelloDone", type, Handshake_Type::ServerHelloDone);
               result.test_sz_eq("no payload bytes", bytes.size(), size_t(0));
            }),

      CHECK("fragment past end of message is rejected",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;
               // msg_len=10 but fragment claims offset=0, length=20.
               result.template test_throws<Botan::Decoding_Error>("overflow rejected", [&] {
                  fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 10, 0, 0, make_payload(20)));
               });
            }),

      CHECK("inconsistent fragment metadata is rejected",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 50, 0, 0, make_payload(20)));
               result.template test_throws<Botan::Decoding_Error>("metadata mismatch rejected", [&] {
                  // Same message_seq but advertise a different msg_type.
                  fix.feed(dtls_hs_record(Handshake_Type::Certificate, 50, 0, 20, make_payload(10)));
               });
            }),

      // RFC 6347 4.2.3 permits overlapping retransmissions, and overlapping bytes
      // that disagree are a protocol error. For anything other than a
      // ClientHello that stays an error.
      CHECK("inconsistent overlapping bytes are rejected",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;
               // Partial first fragment so the slot is not yet complete; a
               // completed slot silently ignores retransmissions.
               const auto base = make_payload(50);
               const std::vector<uint8_t> first(base.begin(), base.begin() + 30);
               fix.feed(dtls_hs_record(Handshake_Type::Certificate, 50, 0, 0, first));

               auto bad = first;
               bad[10] ^= 0xFF;
               result.template test_throws<Botan::Decoding_Error>("overlap mismatch rejected", [&] {
                  fix.feed(dtls_hs_record(Handshake_Type::Certificate, 50, 0, 0, bad));
               });
            }),

      // A ClientHello is different: it begins a handshake, so nothing already in
      // its slot belongs to the same one, and at epoch zero neither candidate is
      // authenticated. Throwing would mean the ClientHello is what fails, so one
      // planted fragment could deny every later handshake attempt. The newest
      // ClientHello wins instead.
      CHECK("a conflicting ClientHello supersedes an unauthenticated slot",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;

               // A planted fragment claiming a large message, at a high offset.
               const std::vector<uint8_t> planted = {0xAA};
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 65536, 0, 65535, planted));
               result.test_is_true("planted fragment completes nothing",
                                   fix.next_message().first == Handshake_Type::None);

               // The genuine ClientHello declares a different length.
               const auto genuine = make_payload(48);
               result.test_no_throw("conflicting ClientHello is not an error",
                                    [&] { fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 48, 0, 0, genuine)); });

               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("genuine ClientHello delivered", type, Handshake_Type::ClientHello);
               result.test_bin_eq("genuine body intact", bytes, genuine);
            }),

      // A supersede changes the slot's declared length, so the reassembly-budget
      // charge has to move with it. The prior test covers large-to-small (which
      // silently leaked quota); this covers small-to-large, which subtracted an
      // uncharged length at release and underflowed the budget counter.
      CHECK("a ClientHello supersede keeps the reassembly budget consistent",
            [&](Test::Result& result) {
               // max_pending = 4 * 512 = 2048.
               Datagram_IO_Fixture fix(1000, 60000, std::nullopt, 1500, 512);

               // A small, partial ClientHello, then a larger one superseding it.
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 0, 0, make_payload(40)));
               const auto genuine = make_payload(400);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 400, 0, 0, genuine));

               std::pair<Handshake_Type, std::vector<uint8_t>> msg;
               result.test_no_throw("delivering the superseded ClientHello does not underflow the budget",
                                    [&] { msg = fix.next_message(); });
               result.test_enum_eq("superseding ClientHello delivered", msg.first, Handshake_Type::ClientHello);
               result.test_bin_eq("its body is intact", msg.second, genuine);

               // The slot is fully released: a message filling the whole budget
               // is admitted. A leaked charge would leave less than 512 free.
               fix.feed(dtls_hs_record(Handshake_Type::Certificate, 512, 1, 0, make_payload(512)));
               auto [t2, b2] = fix.next_message();
               result.test_enum_eq("full-budget message admitted after supersede", t2, Handshake_Type::Certificate);
               result.test_sz_eq("its body is intact", b2.size(), size_t(512));
            }),

      // Before a server has committed to a handshake by sending a flight, only
      // the ClientHello at the sequence it is waiting for is worth keeping.
      // Anything parked ahead of the expected slot would survive into the real
      // handshake as trailing data. (This is server-only behavior, so the
      // fixture is built as a server.)
      CHECK("a server drops future messages before committing",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix(
                  1000, 60000, std::nullopt, 1500, Datagram_IO_Fixture::k_max_handshake_msg_size, /*is_server=*/true);

               const auto with_cookie = client_hello_body(64, true);
               const auto without_cookie = client_hello_body(64, false);

               // A whole ClientHello one ahead of the expected sequence, with no
               // cookie to say that it answers a HelloVerifyRequest
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 1, 0, without_cookie));
               // One that has a cookie but arrives in two pieces
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 1, 0, std::span{with_cookie}.first(63)));
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 1, 63, std::span{with_cookie}.last(1)));
               // A whole message with the same contents that is not a ClientHello
               fix.feed(dtls_hs_record(Handshake_Type::ClientKeyExchange, 64, 1, 0, with_cookie));
               // A ClientHello with a cookie further ahead than any exchange gets
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 8, 0, with_cookie));
               // One that did not arrive in the clear
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 1, 0, with_cookie), 1);
               // One whose session ID runs past its end
               auto bad_session_id = with_cookie;
               bad_session_id[34] = 33;
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 1, 0, bad_session_id));
               // One too short to be a ClientHello
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 41, 1, 0, std::span{with_cookie}.first(41)));

               result.test_is_true("nothing is delivered", fix.next_message().first == Handshake_Type::None);
               result.test_sz_eq("and nothing is kept", fix.io().pending_reassembly_bytes(), 0);

               const auto genuine = make_payload(48);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 48, 0, 0, genuine));

               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("expected ClientHello delivered", type, Handshake_Type::ClientHello);
               result.test_bin_eq("its body is intact", bytes, genuine);

               result.test_is_false("no trailing data", fix.io().have_more_data());
               result.test_is_true("no further message", fix.next_message().first == Handshake_Type::None);
            }),

      // RFC 6347 4.2.8 has a client that lost its association start over from
      // the same address. The association it lost conducts the cookie exchange
      // and then gives way to a new server, whose first message is therefore
      // the ClientHello that carries the cookie, one or more sequences in.
      CHECK(
         "a server takes up a cookie exchange it did not conduct",
         [&](Test::Result& result) {
            for(const uint16_t seq : {uint16_t(1), uint16_t(2), uint16_t(7)}) {
               Datagram_IO_Fixture fix(1000,
                                       60000,
                                       std::nullopt,
                                       1500,
                                       Datagram_IO_Fixture::k_max_handshake_msg_size,
                                       /*is_server=*/true);
               const Stub_Handshake_Message server_hello(Handshake_Type::ServerHello, std::vector<uint8_t>(64, 0x11));

               const auto cookie_ch = client_hello_body(80, true);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 80, seq, 0, cookie_ch));

               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("cookie-bearing ClientHello delivered", type, Handshake_Type::ClientHello);
               result.test_bin_eq("its body is intact", bytes, cookie_ch);
               result.test_is_false("no trailing data", fix.io().have_more_data());

               // RFC 6347 4.2.2 with erratum 5186
               fix.io().send(server_hello);
               result.test_sz_eq("ServerHello carries the ClientHello's message_seq", fix.last_sent_message_seq(), seq);

               // The rest of the client's flight follows on from there
               const auto key_exchange = make_payload(32);
               fix.feed(dtls_hs_record(
                  Handshake_Type::ClientKeyExchange, 32, static_cast<uint16_t>(seq + 1), 0, key_exchange));
               auto [t2, b2] = fix.next_message();
               result.test_enum_eq("next message delivered", t2, Handshake_Type::ClientKeyExchange);
               result.test_bin_eq("its body is intact", b2, key_exchange);
               result.test_sz_eq("nothing left pending", fix.io().pending_reassembly_bytes(), 0);
            }
         }),

      // Taking up a ClientHello ahead of sequence zero never leaves two
      // messages queued, whatever arrived before the first delivery.
      CHECK("a server taking up a later ClientHello keeps only that one",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix(
                  1000, 60000, std::nullopt, 1500, Datagram_IO_Fixture::k_max_handshake_msg_size, /*is_server=*/true);

               // Whole ClientHellos at sequences 0, 1 and 3
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 0, 0, client_hello_body(64, false, 0xA0)));
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 1, 0, client_hello_body(64, true, 0xA1)));
               const auto latest = client_hello_body(64, true, 0xA3);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 3, 0, latest));

               result.test_sz_eq("one message is held", fix.io().pending_reassembly_bytes(), 64);

               // Then one at sequence 2, now in the past
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 2, 0, client_hello_body(64, true, 0xA2)));

               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("a ClientHello is delivered", type, Handshake_Type::ClientHello);
               result.test_bin_eq("the one furthest on", bytes, latest);

               result.test_is_false("no trailing data", fix.io().have_more_data());
               result.test_is_true("no further message", fix.next_message().first == Handshake_Type::None);
            }),

      // The client of a server which replaced another may be further into its
      // cookie exchange than this server knows: the server it replaced
      // conducted that exchange. If an old ClientHello of that client reaches
      // the new server first, the server answers it and waits for the next
      // sequence, while the client goes on retransmitting the ClientHello that
      // ended the old association. That one carries a cookie, which is what
      // moves the server on to where the client is. Whether the cookie is any
      // good is not for the IO to say: the server finds out when the ClientHello
      // is delivered, and answers one that is not with a HelloVerifyRequest.
      CHECK("a server in a cookie exchange is moved ahead by a ClientHello with a cookie",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix(
                  1000, 60000, std::nullopt, 1500, Datagram_IO_Fixture::k_max_handshake_msg_size, /*is_server=*/true);
               const Stub_Handshake_Message hvr(Handshake_Type::HelloVerifyRequest,
                                                std::vector<uint8_t>{0xFE, 0xFD, 0x00});
               const Stub_Handshake_Message server_hello(Handshake_Type::ServerHello, std::vector<uint8_t>(64, 0x11));

               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 0, 0, client_hello_body(64, false)));
               result.test_enum_eq(
                  "ClientHello at sequence 0 delivered", fix.next_message().first, Handshake_Type::ClientHello);
               fix.io().send_under_epoch(hvr, 0);
               result.test_sz_eq("its HelloVerifyRequest carries message_seq 0", fix.last_sent_message_seq(), 0);

               const auto cookie_ch = client_hello_body(80, true, 0xA2);

               // It moves nothing in pieces, without a cookie, as some other
               // message, under another epoch or too far on
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 80, 2, 0, std::span{cookie_ch}.first(79)));
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 80, 2, 79, std::span{cookie_ch}.last(1)));
               const auto without_cookie = client_hello_body(80, false, 0xA2);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 80, 2, 0, without_cookie));
               fix.feed(dtls_hs_record(Handshake_Type::ClientKeyExchange, 80, 2, 0, cookie_ch));
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 80, 2, 0, cookie_ch), 1);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 80, 8, 0, cookie_ch));

               result.test_is_true("nothing is delivered", fix.next_message().first == Handshake_Type::None);
               result.test_sz_eq("and nothing is kept", fix.io().pending_reassembly_bytes(), 0);

               // Something of the exchange so far is waiting when it arrives whole
               const auto expected_ch = client_hello_body(64, true, 0xA1);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 1, 0, std::span{expected_ch}.first(32)));
               result.test_sz_eq(
                  "part of a ClientHello at sequence 1 is held", fix.io().pending_reassembly_bytes(), 64);

               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 80, 2, 0, cookie_ch));

               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("ClientHello at sequence 2 delivered", type, Handshake_Type::ClientHello);
               result.test_bin_eq("its body is intact", bytes, cookie_ch);
               result.test_is_false("no trailing data", fix.io().have_more_data());

               fix.io().send(server_hello);
               result.test_sz_eq("ServerHello carries the ClientHello's message_seq", fix.last_sent_message_seq(), 2);

               const auto key_exchange = make_payload(32);
               fix.feed(dtls_hs_record(Handshake_Type::ClientKeyExchange, 32, 3, 0, key_exchange));
               auto [t2, b2] = fix.next_message();
               result.test_enum_eq("next message delivered", t2, Handshake_Type::ClientKeyExchange);
               result.test_bin_eq("its body is intact", b2, key_exchange);
               result.test_sz_eq("nothing left pending", fix.io().pending_reassembly_bytes(), 0);
            }),

      // Having committed to a handshake, a server is not moved by a cookie
      CHECK("a server that has sent its flight is not moved ahead by a cookie",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix(
                  1000, 60000, std::nullopt, 1500, Datagram_IO_Fixture::k_max_handshake_msg_size, /*is_server=*/true);
               const Stub_Handshake_Message server_hello(Handshake_Type::ServerHello, std::vector<uint8_t>(64, 0x11));

               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 0, 0, client_hello_body(64, false)));
               result.test_enum_eq(
                  "ClientHello at sequence 0 delivered", fix.next_message().first, Handshake_Type::ClientHello);
               fix.io().send(server_hello);

               const auto cookie_ch = client_hello_body(80, true, 0xA2);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 80, 2, 0, cookie_ch));
               result.test_is_true("ClientHello at sequence 2 is not delivered",
                                   fix.next_message().first == Handshake_Type::None);

               const auto key_exchange = make_payload(32);
               fix.feed(dtls_hs_record(Handshake_Type::ClientKeyExchange, 32, 1, 0, key_exchange));
               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("the message in sequence is", type, Handshake_Type::ClientKeyExchange);
               result.test_bin_eq("its body is intact", bytes, key_exchange);
            }),

      // A forged ClientHello can seat a new server ahead of the genuine client,
      // which costs that client nothing: its own ClientHello then arrives from
      // an earlier sequence, and seats the exchange again.
      CHECK("a server moved ahead by a forged ClientHello still serves the genuine one",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix(
                  1000, 60000, std::nullopt, 1500, Datagram_IO_Fixture::k_max_handshake_msg_size, /*is_server=*/true);
               const Stub_Handshake_Message hvr(Handshake_Type::HelloVerifyRequest,
                                                std::vector<uint8_t>{0xFE, 0xFD, 0x00});
               const Stub_Handshake_Message server_hello(Handshake_Type::ServerHello, std::vector<uint8_t>(64, 0x11));

               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 5, 0, client_hello_body(64, true, 0xF0)));
               result.test_enum_eq(
                  "forged ClientHello delivered", fix.next_message().first, Handshake_Type::ClientHello);
               fix.io().send_under_epoch(hvr, 0);
               result.test_sz_eq("its HelloVerifyRequest carries message_seq 5", fix.last_sent_message_seq(), 5);

               const auto genuine = client_hello_body(60, false);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 60, 0, 0, genuine));
               auto [t1, b1] = fix.next_message();
               result.test_enum_eq("genuine ClientHello delivered", t1, Handshake_Type::ClientHello);
               result.test_bin_eq("its body is intact", b1, genuine);
               fix.io().send_under_epoch(hvr, 0);
               result.test_sz_eq("its HelloVerifyRequest carries message_seq 0", fix.last_sent_message_seq(), 0);

               const auto cookie_ch = client_hello_body(80, true);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 80, 1, 0, cookie_ch));
               auto [t2, b2] = fix.next_message();
               result.test_enum_eq("cookie-bearing ClientHello delivered", t2, Handshake_Type::ClientHello);
               result.test_bin_eq("its body is intact", b2, cookie_ch);
               fix.io().send(server_hello);
               result.test_sz_eq("ServerHello carries message_seq 1", fix.last_sent_message_seq(), 1);
               result.test_sz_eq("nothing left pending", fix.io().pending_reassembly_bytes(), 0);
            }),

      // The same for a server with an exchange of its own under way
      CHECK(
         "a server in a cookie exchange moved ahead by a forged ClientHello still serves the genuine one",
         [&](Test::Result& result) {
            Datagram_IO_Fixture fix(
               1000, 60000, std::nullopt, 1500, Datagram_IO_Fixture::k_max_handshake_msg_size, /*is_server=*/true);
            const Stub_Handshake_Message hvr(Handshake_Type::HelloVerifyRequest,
                                             std::vector<uint8_t>{0xFE, 0xFD, 0x00});
            const Stub_Handshake_Message server_hello(Handshake_Type::ServerHello, std::vector<uint8_t>(64, 0x11));

            fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 60, 0, 0, client_hello_body(60, false)));
            result.test_enum_eq("genuine ClientHello delivered", fix.next_message().first, Handshake_Type::ClientHello);
            fix.io().send_under_epoch(hvr, 0);

            fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 5, 0, client_hello_body(64, true, 0xF0)));
            result.test_enum_eq("forged ClientHello delivered", fix.next_message().first, Handshake_Type::ClientHello);
            fix.io().send_under_epoch(hvr, 0);
            result.test_sz_eq("its HelloVerifyRequest carries message_seq 5", fix.last_sent_message_seq(), 5);

            const auto cookie_ch = client_hello_body(80, true);
            fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 80, 1, 0, cookie_ch));
            auto [type, bytes] = fix.next_message();
            result.test_enum_eq("cookie-bearing ClientHello delivered", type, Handshake_Type::ClientHello);
            result.test_bin_eq("its body is intact", bytes, cookie_ch);
            fix.io().send(server_hello);
            result.test_sz_eq("ServerHello carries message_seq 1", fix.last_sent_message_seq(), 1);
            result.test_sz_eq("nothing left pending", fix.io().pending_reassembly_bytes(), 0);
         }),

      // RFC 6347 4.2.1 has a server answer a ClientHello under the record
      // sequence number it arrived with. The IO has the server's own count
      // follow each ClientHello it takes up, so that what answers it is
      // numbered from there, and never from below anything sent before.
      CHECK(
         "a server numbers its answer after the ClientHello it answers",
         [&](Test::Result& result) {
            Datagram_IO_Fixture fix(
               1000, 60000, std::nullopt, 1500, Datagram_IO_Fixture::k_max_handshake_msg_size, /*is_server=*/true);
            const Stub_Handshake_Message hvr(Handshake_Type::HelloVerifyRequest,
                                             std::vector<uint8_t>{0xFE, 0xFD, 0x00});
            const Stub_Handshake_Message server_hello(Handshake_Type::ServerHello, std::vector<uint8_t>(64, 0x11));

            const auto first_ch = dtls_hs_record(Handshake_Type::ClientHello, 60, 0, 0, client_hello_body(60, false));

            // What the server will not take up does not count
            fix.feed_at_record_sequence(
               40, dtls_hs_record(Handshake_Type::ClientHello, 60, 3, 0, client_hello_body(60, false)));
            fix.feed_at_record_sequence(41,
                                        dtls_hs_record(Handshake_Type::ClientKeyExchange, 32, 1, 0, make_payload(32)));

            fix.feed_at_record_sequence(4, first_ch);
            result.test_enum_eq("ClientHello delivered", fix.next_message().first, Handshake_Type::ClientHello);
            fix.io().send_under_epoch(hvr, 0);
            result.test_u64_eq("answered under its record sequence", fix.take_epoch0_write_sequence(), 4);

            // The client did not get the answer and sends its ClientHello again
            fix.feed_at_record_sequence(7, first_ch);
            result.test_enum_eq("ClientHello delivered again", fix.next_message().first, Handshake_Type::ClientHello);
            fix.io().send_under_epoch(hvr, 0);
            result.test_u64_eq("answered under the record sequence of this one", fix.take_epoch0_write_sequence(), 7);

            // One that was on its way all along must not take the count back
            fix.feed_at_record_sequence(5, first_ch);
            result.test_enum_eq("earlier ClientHello delivered", fix.next_message().first, Handshake_Type::ClientHello);
            fix.io().send_under_epoch(hvr, 0);
            result.test_u64_eq("answered after everything so far", fix.take_epoch0_write_sequence(), 8);

            // The ClientHello with the cookie, in two pieces
            const auto cookie_ch = client_hello_body(80, true);
            fix.feed_at_record_sequence(
               12, dtls_hs_record(Handshake_Type::ClientHello, 80, 1, 0, std::span{cookie_ch}.first(40)));
            fix.feed_at_record_sequence(
               13, dtls_hs_record(Handshake_Type::ClientHello, 80, 1, 40, std::span{cookie_ch}.last(40)));
            result.test_enum_eq(
               "cookie-bearing ClientHello delivered", fix.next_message().first, Handshake_Type::ClientHello);
            fix.io().send(server_hello);
            result.test_u64_eq(
               "answered under the record sequence of its last piece", fix.take_epoch0_write_sequence(), 13);

            // Having sent its flight the server counts for itself
            fix.feed_at_record_sequence(30, dtls_hs_record(Handshake_Type::ClientHello, 80, 1, 0, cookie_ch));
            result.test_u64_eq("a ClientHello after the flight is not followed", fix.take_epoch0_write_sequence(), 14);
         }),

      // A client has no cookie exchange to take up
      CHECK("a client is not moved ahead by a ClientHello",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;

               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 1, 0, client_hello_body(64, true)));
               result.test_is_true("nothing is delivered out of sequence",
                                   fix.next_message().first == Handshake_Type::None);
            }),

      // The parsing a server applies to an unprotected record on an established
      // association, to see whether it is a ClientHello it can judge statelessly
      CHECK(
         "only a record holding exactly one whole ClientHello parses as one",
         [&](Test::Result& result) {
            const auto body = make_payload(64);

            const auto whole = dtls_hs_record(Handshake_Type::ClientHello, 64, 3, 0, body);
            const auto parsed = Datagram_Handshake_IO::parse_unfragmented_client_hello(whole);
            if(result.test_is_true("whole ClientHello parses", parsed.has_value())) {
               result.test_u16_eq("message_seq", parsed->message_seq, 3);
               result.test_bin_eq("body", parsed->body, body);
            }

            const auto rejected = [&](const std::string& what, std::span<const uint8_t> record) {
               result.test_is_false(what, Datagram_Handshake_IO::parse_unfragmented_client_hello(record).has_value());
            };

            rejected("empty record", {});
            rejected("truncated header", std::span{whole}.first(11));
            rejected("truncated body", std::span{whole}.first(whole.size() - 1));
            rejected("another message type", dtls_hs_record(Handshake_Type::ClientKeyExchange, 64, 0, 0, body));
            rejected("first fragment",
                     dtls_hs_record(Handshake_Type::ClientHello, 64, 0, 0, std::span{body}.first(63)));
            rejected("later fragment", dtls_hs_record(Handshake_Type::ClientHello, 64, 0, 1, std::span{body}.last(63)));
            rejected("fragment of a longer message", dtls_hs_record(Handshake_Type::ClientHello, 65, 0, 0, body));
            rejected("fragment at an offset", dtls_hs_record(Handshake_Type::ClientHello, 64, 0, 1, body));
            rejected("shorter than any ClientHello",
                     dtls_hs_record(Handshake_Type::ClientHello, 41, 0, 0, std::span{body}.first(41)));
            rejected("trailing byte", Botan::concat<std::vector<uint8_t>>(whole, std::vector<uint8_t>{0x00}));
            rejected("two messages", Botan::concat<std::vector<uint8_t>>(whole, whole));
         }),

      // Same reasoning for a byte-level conflict within a matching header.
      CHECK("a ClientHello with conflicting overlap supersedes the slot",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;
               const auto base = make_payload(50);
               const std::vector<uint8_t> first(base.begin(), base.begin() + 30);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 50, 0, 0, first));

               auto conflicting = first;
               conflicting[10] ^= 0xFF;
               result.test_no_throw("conflicting overlap is not an error", [&] {
                  fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 50, 0, 0, conflicting));
               });

               // The newest bytes are what remain, so completing from them works.
               const std::vector<uint8_t> rest(base.begin() + 30, base.end());
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 50, 0, 30, rest));

               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("delivered after restart", type, Handshake_Type::ClientHello);
               result.test_sz_eq("full length reassembled", bytes.size(), size_t(50));
               result.test_bin_eq("first 30 bytes are the newer copy",
                                  std::vector<uint8_t>(bytes.begin(), bytes.begin() + 30),
                                  conflicting);
            }),

      CHECK("consistent retransmits are tolerated",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;
               const auto p = make_payload(100);
               const std::vector<uint8_t> half1(p.begin(), p.begin() + 50);
               const std::vector<uint8_t> half2(p.begin() + 50, p.end());

               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 100, 0, 0, half1));
               // Same first half, repeated. Must not throw or alter state.
               result.test_no_throw("retransmit accepted",
                                    [&] { fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 100, 0, 0, half1)); });
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 100, 0, 50, half2));

               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("delivered after retransmit", type, Handshake_Type::ClientHello);
               result.test_bin_eq("payload unchanged by retransmit", bytes, p);
            }),

      CHECK("msg_len above policy max is rejected",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;
               result.template test_throws<TLS_Exception>("oversize msg_len rejected", [&] {
                  fix.feed(dtls_hs_record(
                     Handshake_Type::ClientHello, Datagram_IO_Fixture::k_max_handshake_msg_size + 1, 0, 0, {}));
               });
            }),

      CHECK("message_seq beyond reassembly window is dropped",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;
               // Window is 16 starting at m_in_message_seq=0, so seq=16 is
               // out of window and should be silently ignored.
               result.test_no_throw("out-of-window seq is silently dropped", [&] {
                  fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 32, 16, 0, make_payload(32)));
               });
               // The legit in-sequence message still works.
               const auto p = make_payload(20);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 20, 0, 0, p));
               auto [type, bytes] = fix.next_message();
               result.test_enum_eq("legit message delivered", type, Handshake_Type::ClientHello);
               result.test_bin_eq("payload intact", bytes, p);
            }),

      // Once the backoff saturates at m_max_timeout, the elapsed time since the
      // last write keeps growing, so a retransmit must re-anchor it. Otherwise
      // every subsequent poll fires another one. Verify that only one retransmit
      // fires per max_timeout interval once saturated.
      CHECK(
         "timeout_check does not refire on every poll once backoff saturates",
         [&](Test::Result& result) {
            // Tight initial / max so saturation happens in 3 doublings.
            constexpr uint64_t initial_timeout = 100;
            constexpr uint64_t max_timeout = 800;
            Datagram_IO_Fixture fix(initial_timeout, max_timeout);

            // Drive a send to seed m_last_write and m_next_timeout. Step
            // the clock first so m_last_write is non-zero (the IO uses
            // m_last_write == 0 as a "nothing sent yet" sentinel).
            fix.advance_clock_ms(1);
            const Stub_Handshake_Message ch(Handshake_Type::ClientHello, std::vector<uint8_t>(32, 0xAA));
            fix.io().send(ch);
            result.test_sz_eq("one record on initial send", fix.handshake_records_sent(), size_t(1));
            fix.reset_send_counter();

            // Step the timer through the back-off ladder until it saturates.
            // Each step waits for the CURRENT m_next_timeout, which doubles
            // after every fire: 100, 200, 400, 800 ms. After the 4th fire
            // m_next_timeout caps at 800.
            for(const uint64_t step :
                {initial_timeout, 2 * initial_timeout, 4 * initial_timeout, 8 * initial_timeout}) {
               fix.advance_clock_ms(step);
               result.test_is_true("timeout_check fires at scheduled tick", fix.io().timeout_check());
            }

            result.test_sz_eq("4 retransmits during backoff ladder", fix.handshake_records_sent(), size_t(4));
            fix.reset_send_counter();

            // Now we are saturated. Without the fix, calling timeout_check
            // repeatedly without advancing the clock would refire every
            // time. With the fix, m_last_write was reset on the last fire,
            // so subsequent polls within the same max_timeout window must
            // be no-ops.
            for(int i = 0; i < 10; ++i) {
               result.test_is_true("no refire while clock is stationary", !fix.io().timeout_check());
            }
            result.test_sz_eq("no extra retransmits during stationary polls", fix.handshake_records_sent(), size_t(0));

            // Advance well past max_timeout: one more retransmit should
            // fire, then polls are quiet again until the next max_timeout
            // interval elapses.
            fix.advance_clock_ms(max_timeout + 50);
            result.test_is_true("retransmit fires once after max_timeout elapses", fix.io().timeout_check());
            result.test_sz_eq("exactly one retransmit on the post-cap fire", fix.handshake_records_sent(), size_t(1));
            fix.reset_send_counter();

            for(int i = 0; i < 10; ++i) {
               result.test_is_true("post-cap refire is also quiet on stationary clock", !fix.io().timeout_check());
            }
            result.test_sz_eq("zero refires after the post-cap fire", fix.handshake_records_sent(), size_t(0));
         }),

      // With a non-zero retransmission cap, timeout_check fires the configured
      // number of retransmits and then throws to abandon the handshake (RFC
      // 6347 4.2.4.1). This is the mechanism behind BoGo's DTLS-Retransmit-
      // Timeout tests and Policy::dtls_maximum_retransmissions().
      CHECK("timeout_check abandons the handshake after the retransmit cap",
            [&](Test::Result& result) {
               constexpr uint64_t initial_timeout = 100;
               constexpr uint64_t max_timeout = 800;
               constexpr size_t max_retransmits = 3;
               Datagram_IO_Fixture fix(initial_timeout, max_timeout, max_retransmits);

               fix.advance_clock_ms(1);
               const Stub_Handshake_Message ch(Handshake_Type::ClientHello, std::vector<uint8_t>(32, 0xAA));
               fix.io().send(ch);
               fix.reset_send_counter();

               uint64_t next = initial_timeout;
               for(size_t i = 0; i < max_retransmits; ++i) {
                  fix.advance_clock_ms(next);
                  result.test_is_true("retransmit fires while under the cap", fix.io().timeout_check());
                  next = std::min<uint64_t>(2 * next, max_timeout);
               }
               result.test_sz_eq(
                  "exactly max_retransmits retransmits fired", fix.handshake_records_sent(), max_retransmits);

               // The next expiry exceeds the cap: the handshake is abandoned.
               fix.advance_clock_ms(next);
               result.test_throws("timeout_check throws once the cap is exceeded", [&] { fix.io().timeout_check(); });
            }),

      // Forward progress (sending a new flight) resets the per-flight
      // retransmission budget, so a long handshake is not penalized for
      // retransmits it needed on earlier flights.
      CHECK("sending a new flight resets the retransmit budget",
            [&](Test::Result& result) {
               constexpr uint64_t initial_timeout = 100;
               constexpr uint64_t max_timeout = 800;
               constexpr size_t max_retransmits = 3;
               Datagram_IO_Fixture fix(initial_timeout, max_timeout, max_retransmits);

               fix.advance_clock_ms(1);
               const Stub_Handshake_Message ch(Handshake_Type::ClientHello, std::vector<uint8_t>(32, 0xAA));
               fix.io().send(ch);

               // Burn two of the three allowed retransmits.
               fix.advance_clock_ms(initial_timeout);
               result.test_is_true("first retransmit", fix.io().timeout_check());
               fix.advance_clock_ms(2 * initial_timeout);
               result.test_is_true("second retransmit", fix.io().timeout_check());

               // Forward progress: send the next flight. This resets the budget
               // and re-anchors the timer at the initial timeout.
               const Stub_Handshake_Message ch2(Handshake_Type::ClientHello, std::vector<uint8_t>(32, 0xBB));
               fix.io().send(ch2);

               // A full fresh budget of max_retransmits is now available.
               uint64_t next = initial_timeout;
               for(size_t i = 0; i < max_retransmits; ++i) {
                  fix.advance_clock_ms(next);
                  result.test_is_true("retransmit fires after budget reset", fix.io().timeout_check());
                  next = std::min<uint64_t>(2 * next, max_timeout);
               }
               fix.advance_clock_ms(next);
               result.test_throws("give-up only after the reset budget is exhausted",
                                  [&] { fix.io().timeout_check(); });
            }),

      // An unset dtls_maximum_retransmissions() means "retransmit on my own
      // timer forever", which is a different proposition from "replay whenever an
      // unauthenticated packet asks me to". The peer-cued budget must stay
      // bounded whatever the timer policy says.
      CHECK("peer-cued replays stay bounded when the timer budget is unlimited",
            [&](Test::Result& result) {
               constexpr std::optional<size_t> unlimited = std::nullopt;
               Datagram_IO_Fixture fix(1000, 60000, unlimited);

               fix.advance_clock_ms(1);
               const auto real_ch = dtls_hs_record(Handshake_Type::ClientHello, 64, 0, 0, make_payload(64));
               fix.feed(real_ch);
               result.test_is_true("priming ClientHello delivered",
                                   fix.next_message().first == Handshake_Type::ClientHello);

               const Stub_Handshake_Message sh(Handshake_Type::ServerHello, std::vector<uint8_t>(64, 0x11));
               fix.io().send(sh);
               fix.reset_send_counter();

               const auto cue = dtls_hs_record(Handshake_Type::ClientHello, 42, 0, 0, std::vector<uint8_t>(42, 0x00));

               for(int i = 0; i < 200; ++i) {
                  fix.feed(cue);
               }

               // With no timer budget to spend, the replay bound falls back to the
               // policy default rather than becoming unlimited.
               const size_t fallback_budget = Botan::TLS::Policy().dtls_maximum_retransmissions().value();
               result.test_sz_eq(
                  "replays bounded despite the unlimited timer", fix.handshake_records_sent(), fallback_budget);

               // While the handshake is still pending, an out-of-window
               // protected record is not forward progress and must not restore
               // the budget: otherwise a peer could alternate one with an
               // epoch-zero cue to draw the flight without bound. Genuine
               // progress resets the count through send_under_epoch instead.
               const auto out_of_window = dtls_hs_record(Handshake_Type::Certificate, 4, 1000, 0, make_payload(4));
               fix.feed(out_of_window, 1);
               fix.reset_send_counter();

               fix.feed(cue);
               result.test_sz_eq("an out-of-window protected record does not restore the pending budget",
                                 fix.handshake_records_sent(),
                                 size_t(0));
            }),

      // message_seq is 16 bits, and no legitimate handshake delivers 65536
      // messages. Once the counter wraps all further handshake input is
      // refused: a fresh message at a wrapped sequence number must not be
      // mistaken for one of the long-delivered ones.
      CHECK("message_seq wrapping onto a delivered slot does not assert",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix;

               const std::vector<uint8_t> body(4, 0x5A);
               bool all_delivered = true;
               for(size_t i = 0; i <= 0xFFFF && all_delivered; ++i) {
                  fix.feed(dtls_hs_record(Handshake_Type::Certificate, 4, static_cast<uint16_t>(i), 0, body));
                  all_delivered = (fix.next_message().first == Handshake_Type::Certificate);
               }
               result.test_is_true("every message_seq up to the wrap was delivered", all_delivered);

               // m_in_message_seq is back at 0, but the wrap refuses the record.
               fix.feed(dtls_hs_record(Handshake_Type::Certificate, 4, 0, 0, body));

               std::pair<Handshake_Type, std::vector<uint8_t>> after;
               result.test_no_throw("wrapped slot is not mistaken for a complete message",
                                    [&] { after = fix.next_message(); });
               result.test_is_true("nothing is delivered from the released slot", after.first == Handshake_Type::None);

               // format() names the message just delivered, so its guard is
               // that one exists rather than that the counter is non-zero.
               // Those differ here, and the difference used to be a reachable
               // assertion. The subtraction wraps to 65535 of its own accord,
               // which is the right sequence number for that message.
               std::vector<uint8_t> formatted;
               result.test_no_throw("format does not assert after the wrap",
                                    [&] { formatted = fix.io().format(body, Handshake_Type::Certificate); });
               if(result.test_is_true("format produced a header", formatted.size() >= 12)) {
                  const uint16_t msg_seq = (static_cast<uint16_t>(formatted[4]) << 8) | formatted[5];
                  result.test_sz_eq("it names the wrapped sequence number", msg_seq, size_t(0xFFFF));
               }
            }),

      // RFC 6347 4.2.4 has us replay our flight when the peer retransmits
      // theirs, but the cue is unauthenticated epoch-zero data, so it must not
      // be able to draw out a flight per datagram.
      CHECK("peer-cued flight replays are bounded",
            [&](Test::Result& result) {
               constexpr uint64_t initial_timeout = 1000;
               constexpr size_t max_replays = 3;
               Datagram_IO_Fixture fix(initial_timeout, 60000, max_replays);

               fix.advance_clock_ms(1);

               // Deliver and consume a ClientHello so a msg_seq 0 record is
               // afterwards a fragment of a previous message, then send a flight.
               const auto real_ch = dtls_hs_record(Handshake_Type::ClientHello, 64, 0, 0, make_payload(64));
               fix.feed(real_ch);
               result.test_is_true("priming ClientHello delivered",
                                   fix.next_message().first == Handshake_Type::ClientHello);

               const Stub_Handshake_Message sh(Handshake_Type::ServerHello, std::vector<uint8_t>(64, 0x11));
               fix.io().send(sh);
               fix.reset_send_counter();

               // The cue: a bare ClientHello whose body is never parsed.
               const auto cue = dtls_hs_record(Handshake_Type::ClientHello, 42, 0, 0, std::vector<uint8_t>(42, 0x00));

               // A legitimate peer's retransmit is answered at once, up to the
               // per-flight budget. Past it the cues draw nothing.
               for(size_t i = 0; i < max_replays; ++i) {
                  fix.feed(cue);
               }
               result.test_sz_eq(
                  "cues within the budget each replay the flight", fix.handshake_records_sent(), max_replays);

               fix.reset_send_counter();
               for(int i = 0; i < 20; ++i) {
                  fix.feed(cue);
               }
               result.test_sz_eq("cues past the budget draw nothing", fix.handshake_records_sent(), size_t(0));

               // Forward progress restores it, as it does for the timer. The
               // flight now holds two messages, so a replay emits two records.
               const Stub_Handshake_Message next(Handshake_Type::Certificate, std::vector<uint8_t>(64, 0x33));
               fix.io().send(next);
               fix.reset_send_counter();
               fix.feed(cue);
               result.test_sz_eq("a new flight restores the replay budget", fix.handshake_records_sent(), size_t(2));
            }),

      // A peer cueing faster than the timeout must not re-anchor the timer:
      // that keeps it from ever expiring, so the handshake never gives up.
      CHECK("peer cues do not hold off the give-up timer",
            [&](Test::Result& result) {
               constexpr uint64_t initial_timeout = 1000;
               Datagram_IO_Fixture fix(initial_timeout, 60000, 3);

               fix.advance_clock_ms(1);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 0, 0, make_payload(64)));
               fix.next_message();

               const Stub_Handshake_Message sh(Handshake_Type::ServerHello, std::vector<uint8_t>(64, 0x22));
               fix.io().send(sh);

               const auto cue = dtls_hs_record(Handshake_Type::ClientHello, 42, 0, 0, std::vector<uint8_t>(42, 0x00));

               bool gave_up = false;
               for(int i = 0; i < 200 && !gave_up; ++i) {
                  fix.advance_clock_ms(initial_timeout - 100);
                  fix.feed(cue);
                  try {
                     fix.io().timeout_check();
                  } catch(const Botan::TLS::TLS_Exception&) {
                     gave_up = true;
                  }
               }
               result.test_is_true("the handshake still gives up while being cued", gave_up);
            }),

      // A finished association sends no new flights, so an authenticated record
      // is what restores its peer-cued budget. RFC 6347 4.2.4 requires answering
      // a retransmit of the peer's last flight for as long as the association
      // lasts, and a genuine retransmit carries the peer's authenticated
      // Finished, so it keeps being answered past the bare-cue budget.
      CHECK("a finished association keeps answering authenticated peer retransmits",
            [&](Test::Result& result) {
               constexpr size_t max_replays = 2;
               Datagram_IO_Fixture fix(1000, 60000, max_replays);

               fix.advance_clock_ms(1);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 0, 0, make_payload(64)));
               fix.next_message();

               const Stub_Handshake_Message sh(Handshake_Type::ServerHello, std::vector<uint8_t>(64, 0x11));
               fix.io().send(sh);
               fix.io().finalize_handshake(true);
               fix.reset_send_counter();

               // A genuine terminal-flight retransmit is a ChangeCipherSpec under
               // the old epoch plus an authenticated Finished under the new one.
               const auto finished = dtls_hs_record(Handshake_Type::Finished, 12, 0, 0, std::vector<uint8_t>(12, 0x00));

               for(int i = 0; i < 4 * static_cast<int>(max_replays); ++i) {
                  fix.reset_send_counter();
                  fix.feed_ccs_retransmitted(0);
                  fix.feed_retransmitted(finished, 1);
                  result.test_sz_eq(
                     "each authenticated retransmit is answered", fix.handshake_records_sent(), size_t(1));
               }
            }),

      // The final-flight cue pairs an unauthenticated ChangeCipherSpec with the
      // peer's authenticated Finished. A spoofed epoch-zero Finished must not be
      // able to discard a legitimately saved ChangeCipherSpec and suppress the
      // recovery the genuine Finished would otherwise complete.
      CHECK("an unauthenticated epoch-zero Finished does not clear a saved CCS",
            [&](Test::Result& result) {
               Datagram_IO_Fixture fix(1000, 60000, 12);

               fix.advance_clock_ms(1);
               fix.feed(dtls_hs_record(Handshake_Type::ClientHello, 64, 0, 0, make_payload(64)));
               fix.next_message();

               const Stub_Handshake_Message sh(Handshake_Type::ServerHello, std::vector<uint8_t>(64, 0x11));
               fix.io().send(sh);
               fix.io().finalize_handshake(true);
               fix.reset_send_counter();

               // The genuine ChangeCipherSpec of the peer's retransmit arrives.
               fix.feed_ccs_retransmitted(0);

               // A spoofed epoch-zero Finished is discarded rather than clearing
               // the saved ChangeCipherSpec.
               const auto forged = dtls_hs_record(Handshake_Type::Finished, 12, 0, 0, std::vector<uint8_t>(12, 0x00));
               fix.feed_retransmitted(forged, 0);
               result.test_sz_eq("the spoofed Finished draws nothing", fix.handshake_records_sent(), size_t(0));

               // The genuine authenticated Finished still completes the pair.
               const auto real = dtls_hs_record(Handshake_Type::Finished, 12, 0, 0, std::vector<uint8_t>(12, 0x11));
               fix.feed_retransmitted(real, 1);
               result.test_sz_eq(
                  "the authenticated Finished completes recovery", fix.handshake_records_sent(), size_t(1));
            }),

      // A caller's monotonic clock may legitimately read zero, so sending the
      // first flight at that instant must still arm the retransmission timer.
      CHECK("retransmission timer arms for a flight sent at time zero",
            [&](Test::Result& result) {
               constexpr uint64_t initial_timeout = 1000;
               Datagram_IO_Fixture fix(initial_timeout, 60000);

               result.test_sz_eq("the fixture clock starts at zero", size_t(fix.clock_ms()), size_t(0));
               result.test_is_true("no timer before anything is sent",
                                   !fix.io().next_retransmission_timeout().has_value());

               const Stub_Handshake_Message ch(Handshake_Type::ClientHello, std::vector<uint8_t>(32, 0xAA));
               fix.io().send(ch);

               const auto armed = fix.io().next_retransmission_timeout();
               result.require("timer armed by a send at time zero", armed.has_value());
               result.test_sz_eq("the full initial timeout remains", size_t(armed->count()), size_t(initial_timeout));

               fix.advance_clock_ms(initial_timeout);
               result.test_is_true("retransmit fires once the timeout elapses", fix.io().timeout_check());
               result.test_sz_eq("the flight was resent", fix.handshake_records_sent(), size_t(2));
            }),

      // RFC 6347 4.1: "implementations MUST NOT allow the epoch to wrap, but
      // instead MUST establish a new association". Reaching 0xFFFF is legal;
      // the increment past it is refused without disturbing the counter.
      CHECK("DTLS epoch counters refuse to wrap",
            [&](Test::Result& result) {
               Datagram_Sequence_Numbers seqs;

               for(size_t i = 0; i != 0xFFFF; ++i) {
                  seqs.new_write_cipher_state();
                  seqs.new_read_cipher_state();
               }
               result.test_sz_eq("write epoch reaches the maximum", seqs.current_write_epoch(), size_t(0xFFFF));
               result.test_sz_eq("read epoch reaches the maximum", seqs.current_read_epoch(), size_t(0xFFFF));

               result.test_throws("write epoch will not wrap", [&] { seqs.new_write_cipher_state(); });
               result.test_throws("read epoch will not wrap", [&] { seqs.new_read_cipher_state(); });

               // Refusing left the counters where they were, rather than
               // rolling over onto the retained epoch 0 and reusing its keys.
               result.test_sz_eq("write epoch unchanged by the refusal", seqs.current_write_epoch(), size_t(0xFFFF));
               result.test_sz_eq("read epoch unchanged by the refusal", seqs.current_read_epoch(), size_t(0xFFFF));
               result.test_is_true("the final epoch is still writable",
                                   seqs.next_write_sequence(0xFFFF) == (uint64_t(0xFFFF) << 48));
            }),

      // Epoch 0 is the unprotected initial state; a stream connection must
      // never return to it after 65535 renegotiations.
      CHECK("TLS epoch counters refuse to wrap",
            [&](Test::Result& result) {
               Stream_Sequence_Numbers seqs;

               for(size_t i = 0; i != 0xFFFF; ++i) {
                  seqs.new_write_cipher_state();
                  seqs.new_read_cipher_state();
               }

               result.test_throws("write epoch will not wrap", [&] { seqs.new_write_cipher_state(); });
               result.test_throws("read epoch will not wrap", [&] { seqs.new_read_cipher_state(); });

               result.test_sz_eq("write epoch unchanged by the refusal", seqs.current_write_epoch(), size_t(0xFFFF));
               result.test_sz_eq("read epoch unchanged by the refusal", seqs.current_read_epoch(), size_t(0xFFFF));
            }),

      // RFC 6347 4.2.1 has a server begin its epoch 0 records at the sequence
      // number of the ClientHello it answers
      CHECK("a DTLS server's epoch 0 records follow the client's",
            [&](Test::Result& result) {
               Datagram_Sequence_Numbers seqs;

               // Not as far as an unauthenticated record cares to say
               seqs.follow_client_epoch0_sequence(uint64_t(0x100000000));
               result.test_u64_eq("an implausible sequence is not followed", seqs.next_write_sequence(0), 0);

               seqs.follow_client_epoch0_sequence(5);
               result.test_u64_eq("begins where the client's record stands", seqs.next_write_sequence(0), 5);
               result.test_u64_eq("and counts on from there", seqs.next_write_sequence(0), 6);

               seqs.follow_client_epoch0_sequence(3);
               result.test_u64_eq("an earlier record takes it nowhere", seqs.next_write_sequence(0), 7);

               seqs.follow_client_epoch0_sequence(uint64_t(0xFFFFFFFF));
               result.test_u64_eq("the largest sequence followed", seqs.next_write_sequence(0), 0xFFFFFFFF);

               // Only epoch 0 is affected
               seqs.new_write_cipher_state();
               seqs.follow_client_epoch0_sequence(uint64_t(0x1FFFFFFFF));
               result.test_u64_eq("epoch 1 begins at zero", seqs.next_write_sequence(1), uint64_t(1) << 48);
               result.test_u64_eq("epoch 0 carries on", seqs.next_write_sequence(0), 0x100000000);

               Stream_Sequence_Numbers stream_seqs;
               result.test_throws<Botan::Invalid_State>("TLS has no such thing",
                                                        [&] { stream_seqs.follow_client_epoch0_sequence(5); });
            }),

      // Write sequence counters and replay windows are pruned as the
      // association rekeys, so a long-lived connection does not accumulate an
      // entry per epoch. Epoch 0 is exempt: a HelloVerifyRequest is written
      // under it at any point in the association's life.
      CHECK("stale DTLS epoch state is pruned",
            [&](Test::Result& result) {
               Datagram_Sequence_Numbers seqs;

               seqs.new_write_cipher_state();  // epoch 1
               seqs.next_write_sequence(1);
               seqs.new_write_cipher_state();  // epoch 2
               result.test_is_true("epoch 1 still writable one rekey later",
                                   seqs.next_write_sequence(1) == ((uint64_t(1) << 48) | 1));

               seqs.new_write_cipher_state();  // epoch 3
               result.test_throws("epoch 1 dropped two rekeys later", [&] { seqs.next_write_sequence(1); });
               result.test_is_true("epoch 2 retained", seqs.next_write_sequence(2) == (uint64_t(2) << 48));
               result.test_is_true("epoch 0 retained for HelloVerifyRequest", seqs.next_write_sequence(0) == 0);

               // Replay windows follow the same schedule. By the time a window
               // is released the epoch's cipher state is gone as well, so no
               // record under it can be decrypted to be replayed.
               const uint64_t epoch1_seq = (uint64_t(1) << 48) | 7;

               seqs.new_read_cipher_state();  // epoch 1
               seqs.read_accept(epoch1_seq);
               result.test_is_true("replay caught while the window is live", seqs.already_seen(epoch1_seq));

               seqs.new_read_cipher_state();  // epoch 2
               result.test_is_true("window survives one rekey", seqs.already_seen(epoch1_seq));

               seqs.new_read_cipher_state();  // epoch 3
               result.test_is_true("window released two rekeys later", !seqs.already_seen(epoch1_seq));
            }),
   };
}

BOTAN_REGISTER_TEST_FN("tls", "dtls12_handshake_io", dtls12_handshake_io_tests);

}  // namespace

}  // namespace Botan_Tests

#endif
