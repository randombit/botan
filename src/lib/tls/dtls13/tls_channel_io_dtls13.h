/*
* DTLS Channel IO - handle DTLS IO specifics
* (C) 2026 Jack Lloyd
*     2026 Amos Treiber, René Meusel - Rohde & Schwarz Networks and Cybersecurity GmbH
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_TLS_CHANNEL_IO_DTLS13_H_
#define BOTAN_TLS_CHANNEL_IO_DTLS13_H_

#include <botan/internal/tls_channel_io.h>
#include <botan/internal/tls_cipher_state.h>
#include <botan/internal/tls_handshake_layer_dtls13.h>
#include <botan/internal/tls_record_layer_dtls13.h>
#include <botan/internal/tls_timer_dtls13.h>
#include <optional>

namespace Botan::TLS {

class Channel_Impl_13;

class DTLS_Channel_IO final : public Channel_IO,
                              public std::enable_shared_from_this<DTLS_Channel_IO> {
   public:
      DTLS_Channel_IO(Connection_Side side,
                      std::shared_ptr<const Policy> policy_ptr,
                      std::shared_ptr<Callbacks> callbacks);

   public:
      void handle_key_update(const Key_Update& key_update) override;
      bool can_send_post_handshake_messages() const override;

      void notify_protocol_version_committed() override;
      void notify_protocol_version_committed_and_flight_superseded() override;
      void notify_received_complete_flight(Expected_Response expected_by_peer) override;
      void notify_closed_for_writing() override;

      std::optional<std::chrono::milliseconds> next_retransmission_timeout() const override;

   private:
      void init(const std::shared_ptr<Channel_Impl_13>& channel) override;

      void process(const Handshake_Record& record) override;
      void process(const ACK_Record& ack_record) override;
      void validate(const TransparentRecord& record) override;

      void send_flight(std::vector<Flight::Message> flight, Expected_Response expected) override;
      void send_data(Record_Type record_type, std::span<const uint8_t> payload, Cipher_State* cipher_state) override;
      void send_acknowledgements();
      void send_key_update(const Key_Update& msg) override;

      bool has_unacknowledged_key_update() const { return m_pending_key_update_record.has_value(); }

      void maybe_schedule_read_epoch_pruning(EpochNumber epoch_used_for_deprotection);
      void arm_retransmission_and_flight_timers();
      void arm_flight_timer();
      void maybe_clear_retransmission_buffer();
      void retransmit();

      void emit_outgoing_datagram();

      DTLS_Record_Layer& record_layer() override { return m_record_layer; }

      const DTLS_Record_Layer& record_layer() const override { return m_record_layer; }

      DTLS_Handshake_Layer& handshake_layer() override { return m_handshake_layer; }

      const DTLS_Handshake_Layer& handshake_layer() const override { return m_handshake_layer; }

   private:
      DTLS_Record_Layer m_record_layer;
      DTLS_Handshake_Layer m_handshake_layer;

      SingleshotTimer m_ack_timer;
      RetransmissionTimer m_retransmission_timer;

      /**
       * The response that the peer still owes us for the currently open
       * interaction (a handshake or a post-handshake message exchange): either
       * a further flight of handshake messages or nothing (in which case DTLS
       * peers acknowledge the interaction's final flight explicitly, see
       * RFC 9147 5.7).
       *
       * A server starts out expecting the client's first flight. The
       * expectation is set when sending a flight that expects a response
       * flight and cleared when the awaited flight completes (RFC 9147
       * 5.8.1). It decides whether
       * an ACK for a complete flight ends the interaction ("final ACK") or
       * merely stops the retransmissions while we keep waiting for the peer's
       * progress.
       */
      Expected_Response m_expected_from_peer;

      std::weak_ptr<Channel_Impl_13> m_channel;
      std::optional<RecordNumber> m_pending_key_update_record;

      bool m_dtls_version_committed = false;
      EpochNumber m_newest_active_epoch = EpochNumber::unprotected();

      secure_vector<uint8_t> m_outgoing_datagram;
};

}  // namespace Botan::TLS

#endif
