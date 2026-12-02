/*
* TLS Sequence Number Handling
* (C) 2012 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_TLS_SEQ_NUMBERS_H_
#define BOTAN_TLS_SEQ_NUMBERS_H_

#include <botan/assert.h>
#include <botan/exceptn.h>
#include <limits>
#include <map>

namespace Botan::TLS {

class Connection_Sequence_Numbers /* NOLINT(*-special-member-functions) */ {
   public:
      virtual ~Connection_Sequence_Numbers() = default;

      virtual void new_read_cipher_state() = 0;
      virtual void new_write_cipher_state() = 0;

      virtual uint16_t current_read_epoch() const = 0;
      virtual uint16_t current_write_epoch() const = 0;

      virtual uint64_t next_write_sequence(uint16_t) = 0;
      virtual uint64_t next_read_sequence() = 0;

      virtual bool already_seen(uint64_t seq) const = 0;
      virtual void read_accept(uint64_t seq) = 0;

      /**
      * For a DTLS server that has yet to send a flight: have its own epoch
      * zero records carry sequence numbers no lower than that of this record
      * from the client.
      */
      virtual void follow_client_epoch0_sequence(uint64_t client_record_sequence) = 0;
};

class Stream_Sequence_Numbers final : public Connection_Sequence_Numbers {
   public:
      Stream_Sequence_Numbers() : m_write_seq_no(0), m_read_seq_no(0), m_read_epoch(0), m_write_epoch(0) {}

      void new_read_cipher_state() override {
         m_read_epoch = next_epoch(m_read_epoch);
         m_read_seq_no = 0;
      }

      void new_write_cipher_state() override {
         m_write_epoch = next_epoch(m_write_epoch);
         m_write_seq_no = 0;
      }

      uint16_t current_read_epoch() const override { return m_read_epoch; }

      uint16_t current_write_epoch() const override { return m_write_epoch; }

      uint64_t next_write_sequence(uint16_t /*epoch*/) override {
         if(m_write_seq_no == std::numeric_limits<uint64_t>::max()) {
            throw Invalid_State("TLS 1.2 write sequence number overflow");
         }
         return m_write_seq_no++;
      }

      uint64_t next_read_sequence() override { return m_read_seq_no; }

      void follow_client_epoch0_sequence(uint64_t /*client_record_sequence*/) override {
         throw Invalid_State("TLS sequence numbers are implicit");
      }

      bool already_seen(uint64_t /*seq*/) const override { return false; }

      void read_accept(uint64_t /*seq*/) override {
         if(m_read_seq_no == std::numeric_limits<uint64_t>::max()) {
            throw Invalid_State("TLS 1.2 read sequence number overflow");
         }
         m_read_seq_no++;
      }

   private:
      // Epoch 0 denotes the initial, unprotected state
      static uint16_t next_epoch(uint16_t epoch) {
         if(epoch == std::numeric_limits<uint16_t>::max()) {
            throw Invalid_State("TLS epoch counter exhausted");
         }
         return static_cast<uint16_t>(epoch + 1);
      }

      uint64_t m_write_seq_no;
      uint64_t m_read_seq_no;
      uint16_t m_read_epoch;
      uint16_t m_write_epoch;
};

class Datagram_Sequence_Numbers final : public Connection_Sequence_Numbers {
   public:
      explicit Datagram_Sequence_Numbers(uint64_t initial_read_sequence_number = 0,
                                         uint64_t initial_write_sequence_number = 0) {
         const auto is_epoch0 = ((initial_read_sequence_number >> 48) + (initial_write_sequence_number >> 48)) == 0;
         BOTAN_ARG_CHECK(is_epoch0, "Initial sequence numbers must be in epoch 0");

         m_write_seqs[0] = initial_write_sequence_number;
         m_read_windows[0] = Replay_Window{};
      }

      void new_read_cipher_state() override {
         m_read_epoch = next_epoch(m_read_epoch);
         m_read_windows.try_emplace(m_read_epoch);
         prune_epochs(m_read_windows, m_read_epoch);
      }

      void new_write_cipher_state() override {
         m_write_epoch = next_epoch(m_write_epoch);
         m_write_seqs[m_write_epoch] = 0;
         prune_epochs(m_write_seqs, m_write_epoch);
      }

      uint16_t current_read_epoch() const override { return m_read_epoch; }

      uint16_t current_write_epoch() const override { return m_write_epoch; }

      uint64_t next_write_sequence(uint16_t epoch) override {
         const auto i = m_write_seqs.find(epoch);
         if(i == m_write_seqs.end()) {
            throw Invalid_State("DTLS epoch not found");
         }
         if(i->second > 0x0000FFFFFFFFFFFF) {
            throw Invalid_State("DTLS write sequence number overflow");
         }
         return (static_cast<uint64_t>(epoch) << 48) | i->second++;
      }

      uint64_t next_read_sequence() override { throw Invalid_State("DTLS uses explicit sequence numbers"); }

      /*
      RFC 6347 4.2.1: "In order to avoid sequence number duplication in case of
      multiple cookie exchanges, the server MUST use the record sequence number
      in the ClientHello as the record sequence number in its initial
      ServerHello."

      A server gets this by counting only while every ClientHello is the next
      record the client wrote, which one that is lost or sent twice is not. A
      server that takes over from an association the client abandoned (RFC
      6347 4.2.8) does not get it at all: it did not send the
      HelloVerifyRequests, which went out under the sequence numbers of the
      ClientHellos they answered. Counting from zero there could repeat one of
      those numbers, and a client that rejects replays at epoch zero would then
      discard part of the first flight. The client's own records only count
      upwards, so starting where the one being answered stands cannot collide
      with anything the client was sent in answer to an earlier one.

      Datagram_Handshake_IO calls this for each ClientHello it takes up.

      That record is unauthenticated, so an implausible value is not followed:
      no handshake comes anywhere near this many records.
      */
      void follow_client_epoch0_sequence(uint64_t client_record_sequence) override {
         constexpr uint64_t MAX_PLAUSIBLE_SEQUENCE = 0xFFFFFFFF;
         const uint64_t sequence = client_record_sequence & 0x0000FFFFFFFFFFFF;

         const auto next = m_write_seqs.find(0);

         if(next != m_write_seqs.end() && sequence <= MAX_PLAUSIBLE_SEQUENCE && sequence > next->second) {
            next->second = sequence;
         }
      }

      bool already_seen(uint64_t sequence) const override {
         const uint16_t epoch = static_cast<uint16_t>(sequence >> 48);
         const uint64_t record_sequence = sequence & 0x0000FFFFFFFFFFFF;
         const auto window = m_read_windows.find(epoch);

         if(window == m_read_windows.end()) {
            return false;
         }

         const size_t window_size = sizeof(window->second.bits) * 8;

         if(record_sequence > window->second.highest) {
            return false;
         }

         const uint64_t offset = window->second.highest - record_sequence;

         if(offset >= window_size) {
            return true;  // really old?
         }

         return (((window->second.bits >> offset) & 1) == 1);
      }

      void read_accept(uint64_t sequence) override {
         const uint16_t epoch = static_cast<uint16_t>(sequence >> 48);
         const uint64_t record_sequence = sequence & 0x0000FFFFFFFFFFFF;
         auto& window = m_read_windows[epoch];
         const size_t window_size = sizeof(window.bits) * 8;

         if(record_sequence > window.highest) {
            // We've received a later sequence which advances our window
            const uint64_t offset = record_sequence - window.highest;
            window.highest += offset;

            if(offset >= window_size) {
               window.bits = 0;
            } else {
               window.bits <<= offset;
            }

            window.bits |= 0x01;
         } else {
            const uint64_t offset = window.highest - record_sequence;

            if(offset < window_size) {
               // We've received an old sequence but still within our window
               window.bits |= (static_cast<uint64_t>(1) << offset);
            } else {
               // DTLS reconnection: recenter the window on this sequence. Bit 0
               // marks the sequence itself as seen so an immediate replay is
               // detected; the other branches above set this implicitly.
               window.highest = record_sequence;
               window.bits = 1;
            }
         }
      }

   private:
      struct Replay_Window final {
            uint64_t highest = 0;
            uint64_t bits = 0;
      };

      /*
      * RFC 6347 4.1: "Similarly, implementations MUST NOT allow the epoch to
      * wrap, but instead MUST establish a new association, terminating the old
      * association as described in Section 4.2.8."
      *
      * Throwing leaves the counters untouched; the channel turns it into a
      * fatal alert, which is the termination the requirement asks for.
      */
      static uint16_t next_epoch(uint16_t epoch) {
         if(epoch == std::numeric_limits<uint16_t>::max()) {
            throw Invalid_State("DTLS epoch counter exhausted");
         }
         return static_cast<uint16_t>(epoch + 1);
      }

      /*
      * Only the current epoch and the one it replaced can still carry traffic;
      *
      * The behavior of this function must match the value of TLS_RETAINED_CIPHERSTATES
      * in tls_channel_impl_12.cpp
      *
      * Epoch 0 is exempt: a HelloVerifyRequest is written under it
      * however many times the association has rekeyed.
      */
      template <typename T>
      static void prune_epochs(std::map<uint16_t, T>& epochs, uint16_t current) {
         for(auto i = epochs.begin(); i != epochs.end();) {
            if(i->first == 0 || i->first + 1 >= current) {
               ++i;
            } else {
               i = epochs.erase(i);
            }
         }
      }

      std::map<uint16_t, uint64_t> m_write_seqs;
      std::map<uint16_t, Replay_Window> m_read_windows;
      uint16_t m_write_epoch = 0;
      uint16_t m_read_epoch = 0;
};

}  // namespace Botan::TLS

#endif
