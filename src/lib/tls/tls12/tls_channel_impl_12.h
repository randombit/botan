/*
* TLS Channel - implementation for TLS 1.2
* (C) 2011,2012,2014,2015 Jack Lloyd
*     2016 Matthias Gierlings
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_TLS_CHANNEL_IMPL_12_H_
#define BOTAN_TLS_CHANNEL_IMPL_12_H_

#include <botan/tls_alert.h>
#include <botan/tls_session_manager.h>
#include <botan/internal/tls_channel_impl.h>
#include <botan/internal/tls_connection_state_12.h>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace Botan {

class X509_Certificate;

namespace TLS {

class Callbacks;
class Connection_Cipher_State;
class Connection_Sequence_Numbers;
class Handshake_IO;
class Handshake_State;
class Handshake_Message;
class Client_Hello_12;
class Server_Hello_12;
class Policy;

/**
* Generic interface for TLSv.12 endpoint
*/
class Channel_Impl_12 : public Channel_Impl {
   public:
      /**
      * Set up a new TLS session
      *
      * @param callbacks contains a set of callback function references
      *        required by the TLS endpoint.
      * @param session_manager manages session state
      * @param rng a random number generator
      * @param policy specifies other connection policy information
      * @param is_server whether this is a server session or not
      * @param flavor specifies the TLS flavor (TLS or DTLS)
      * @param io_buf_sz This many bytes of memory will
      *        be preallocated for the read and write buffers. Smaller
      *        values just mean reallocations and copies are more likely.
      */
      explicit Channel_Impl_12(const std::shared_ptr<Callbacks>& callbacks,
                               const std::shared_ptr<CryptoOperations>& crypto,
                               const std::shared_ptr<Session_Manager>& session_manager,
                               const std::shared_ptr<RandomNumberGenerator>& rng,
                               const std::shared_ptr<const Policy>& policy,
                               bool is_server,
                               TLS_Flavor flavor,
                               size_t io_buf_sz = TLS::Channel::IO_BUF_DEFAULT_SIZE);

      Channel_Impl_12(const Channel_Impl_12& other) = delete;
      Channel_Impl_12(Channel_Impl_12&& other) = delete;
      Channel_Impl_12& operator=(const Channel_Impl_12& other) = delete;
      Channel_Impl_12& operator=(Channel_Impl_12&& other) = delete;

      ~Channel_Impl_12() override;

      size_t from_peer(std::span<const uint8_t> data) override;
      void to_peer(std::span<const uint8_t> data) override;

      /**
      * Send a TLS alert message. If the alert is fatal, the internal
      * state (keys, etc) will be reset.
      * @param alert the Alert to send
      */
      void send_alert(const Alert& alert) override;

      /**
      * @return true iff the TLS handshake completed successfully
      */
      bool is_handshake_complete() const override;

      /**
      * @return true iff the connection is active for sending application data
      */
      bool is_active() const override;

      std::optional<std::chrono::milliseconds> next_retransmission_timeout() const override;

      /**
      * @return true iff the connection has been definitely closed
      */
      bool is_closed() const override;

      bool is_closed_for_reading() const override { return is_closed(); }

      bool is_closed_for_writing() const override { return is_closed(); }

      /**
      * @return certificate chain of the peer (may be empty)
      */
      std::vector<X509_Certificate> peer_cert_chain() const override;

      /**
      * Note: Raw public key for authentication (RFC7250) is currently not
      *       implemented for TLS 1.2.
      *
      * @return raw public key of the peer (will be empty)
      */
      std::vector<uint8_t> peer_raw_public_key_info() const override { return {}; }

      std::optional<std::string> external_psk_identity() const override;

      /**
      * Key material export (RFC 5705)
      * @param label a disambiguating label string
      * @param context a per-association context value
      * @param length the length of the desired key in bytes
      * @return key of length bytes
      */
      SymmetricKey key_material_export(std::string_view label, std::string_view context, size_t length) const override;

      /**
      * Attempt to renegotiate the session
      * @param force_full_renegotiation if true, require a full renegotiation,
      * otherwise allow session resumption
      */
      void renegotiate(bool force_full_renegotiation = false) override;

      /**
      * Attempt to update the session's traffic key material
      * Note that this is possible with a TLS 1.3 channel, only.
      *
      * @param request_peer_update if true, require a reciprocal key update
      */
      void update_traffic_keys(bool request_peer_update = false) override;

      /**
      * @return true iff the counterparty supports the secure
      * renegotiation extensions.
      */
      bool secure_renegotiation_supported() const override;

      /**
      * Perform a handshake timeout check. This does nothing unless this is a
      * DTLS channel with a handshake in progress.
      */
      bool timeout_check() override;

      std::optional<Dtls_Restart_In_Place> take_dtls_restart_in_place() override;

   protected:
      const std::optional<Active_Connection_State_12>& active_state() const { return m_active_state; }

      virtual void process_handshake_msg(Handshake_State& pending_state,
                                         Handshake_Type type,
                                         const std::vector<uint8_t>& contents) = 0;

      Handshake_State& create_handshake_state(Protocol_Version version,
                                              std::optional<uint64_t> read_sequence_number = std::nullopt,
                                              std::optional<uint64_t> write_sequence_number = std::nullopt);
      virtual std::unique_ptr<Handshake_State> new_handshake_state(std::unique_ptr<Handshake_IO> io) = 0;

      enum class TimerGeneration : bool {
         Advance,
         Keep,
      };

      /**
      * Ask the user to asynchronously and transparently invoke the time-based
      * retransmission mechanism.
      */
      void maybe_arm_dtls_retransmission_timer(TimerGeneration generation_policy = TimerGeneration::Advance);

      void inspect_handshake_message(const Handshake_Message& msg);

      void activate_session();

      void change_cipher_spec_reader(Connection_Side side);

      void change_cipher_spec_writer(Connection_Side side);

      /* secure renegotiation handling */

      void secure_renegotiation_check(const Client_Hello_12* client_hello);
      void secure_renegotiation_check(const Server_Hello_12* server_hello);

      std::vector<uint8_t> secure_renegotiation_data_for_client_hello() const;
      std::vector<uint8_t> secure_renegotiation_data_for_server_hello() const;

      RandomNumberGenerator& rng() { return *m_rng; }

      Session_Manager& session_manager() { return *m_session_manager; }

      const Policy& policy() const { return *m_policy; }

      Callbacks& callbacks() const { return *m_callbacks; }

      TLS_Flavor flavor() const { return m_flavor; }

      CryptoOperations& crypto() const final { return *m_crypto; }

      /**
      * Called with the contents of each unprotected (epoch zero) handshake
      * record that arrives while a DTLS association is established, before
      * it is considered as a retransmission from that association's own
      * handshake. Such a record is unauthenticated, so whatever is done here
      * must not let it disturb the association unless it comes with proof
      * that the peer sent it.
      *
      * @return true if the record needs no further processing
      */
      virtual bool process_dtls_epoch0_handshake_record(std::span<const uint8_t> record,
                                                        uint64_t record_sequence,
                                                        Protocol_Version record_version);

      /**
      * Write an unprotected DTLS handshake record under a sequence number of
      * the caller's choosing. Nothing about it is retained, and the
      * association's own sequence numbers are not involved.
      */
      void send_unprotected_dtls_handshake_record(uint64_t record_sequence, std::span<const uint8_t> contents);

      /**
      * RFC 6347 4.2.8: the peer has begun a new association, starting over at
      * epoch zero from the address of this one, and has shown that it can be
      * reached there. Hand the application the record holding the ClientHello,
      * which a replacement takes up from, and abandon this association unless
      * the application keeps it.
      */
      void hand_over_dtls_peer_restart(std::span<const uint8_t> record,
                                       uint64_t record_sequence,
                                       Protocol_Version record_version);

      /**
      * Record the resumption handle this connection was established or resumed
      * under, so that a fatal alert can invalidate it. The ServerHello session
      * ID does not identify a ticket-backed session.
      */
      void note_resumption_handle(std::optional<Session_Handle> handle);

      /**
      * A new channel of the same kind as this one, over the same objects.
      * Only a server has a use for one.
      *
      * TODO(Botan4) remove this, see Policy::dtls_epoch0_restart_in_place
      */
      virtual std::shared_ptr<Channel_Impl> create_dtls_restart_successor(
         const std::shared_ptr<Callbacks>& callbacks,
         const std::shared_ptr<CryptoOperations>& crypto,
         const std::shared_ptr<Session_Manager>& session_manager,
         const std::shared_ptr<const Policy>& policy,
         const std::shared_ptr<RandomNumberGenerator>& rng,
         size_t reserved_io_buffer_size) const;

      virtual void initiate_handshake(Handshake_State& state, bool force_full_renegotiation) = 0;

      /**
      * The application protocol of the handshake currently in progress, which
      * becomes the protocol of the connection once that handshake activates
      */
      virtual std::string negotiated_application_protocol() const = 0;

   private:
      void send_record(Record_Type record_type, const std::vector<uint8_t>& record);

      void send_record_under_epoch(uint16_t epoch, Record_Type record_type, const std::vector<uint8_t>& record);

      void send_record_array(uint16_t epoch, Record_Type record_type, const uint8_t input[], size_t length);

      void write_record(
         Connection_Cipher_State* cipher_state, uint16_t epoch, Record_Type type, const uint8_t input[], size_t length);

      void reset_state();

      // Collect the handles this connection's session is cached under, clearing
      // the tracked one. Separate from the removal so that the caller can
      // destroy the connection state first; see invalidate_sessions.
      std::vector<Session_Handle> take_sessions_to_invalidate();

      void invalidate_sessions(const std::vector<Session_Handle>& handles);

      Connection_Sequence_Numbers& sequence_numbers() const;

      std::shared_ptr<Connection_Cipher_State> read_cipher_state_epoch(uint16_t epoch) const;

      std::shared_ptr<Connection_Cipher_State> write_cipher_state_epoch(uint16_t epoch) const;

      const Handshake_State* pending_state() const { return m_pending_state.get(); }

      /* methods to handle incoming traffic through Channel_Impl_12::receive_data. */
      void process_handshake_ccs(const secure_vector<uint8_t>& record,
                                 uint64_t record_sequence,
                                 Record_Type record_type,
                                 Protocol_Version record_version);

      void process_application_data(uint64_t req_no, const secure_vector<uint8_t>& record);

      void process_alert(const secure_vector<uint8_t>& record, bool counts_for_useless_records);

      const bool m_is_server;
      const TLS_Flavor m_flavor;

      /* callbacks */
      std::shared_ptr<Callbacks> m_callbacks;
      std::shared_ptr<CryptoOperations> m_crypto;

      /* external state */
      std::shared_ptr<Session_Manager> m_session_manager;
      std::shared_ptr<const Policy> m_policy;
      std::shared_ptr<RandomNumberGenerator> m_rng;

      /* sequence number state */
      std::unique_ptr<Connection_Sequence_Numbers> m_sequence_numbers;

      /* pending handshake state (null when no handshake is in progress) */
      std::unique_ptr<Handshake_State> m_pending_state;
      size_t m_retransmission_timer_generation = 0;

      /* handle under which this connection's session is cached, if any */
      std::optional<Session_Handle> m_resumption_handle;

      // Epochs in force when the pending handshake began. The read epoch says
      // whether application data belongs to the old association or to the new,
      // still-unauthenticated epoch; whether either epoch has moved decides
      // whether an abandoned or refused handshake can be discarded or has to
      // take the association with it.
      struct Epochs_Before_Latest_Renegotiation final {
            uint16_t read_epoch;
            uint16_t write_epoch;
      };

      void abandon_timed_out_handshake();

      // Whether neither epoch has moved since the pending handshake began, so
      // dropping it cannot leave the channel describing two handshakes at once.
      bool pending_handshake_epochs_unmoved() const;

      // Drop the pending handshake and the epoch markers that describe it.
      void clear_pending_handshake_state();

      /*
      A read cipher state together with the point at which it stopped being the
      current epoch, in Callbacks::tls_current_monotonic_clock_ms units, if it has.
      */
      struct Retained_Read_Cipher_State final {
            std::shared_ptr<Connection_Cipher_State> state;
            std::optional<uint64_t> retired_at;
      };

      /* cipher states for each epoch */
      std::map<uint16_t, std::shared_ptr<Connection_Cipher_State>> m_write_cipher_states;
      std::map<uint16_t, Retained_Read_Cipher_State> m_read_cipher_states;

      /* I/O buffers */
      secure_vector<uint8_t> m_writebuf;
      secure_vector<uint8_t> m_readbuf;
      secure_vector<uint8_t> m_record_buf;

      bool m_has_been_closed;

      // Set when a fatal alert was sent or received, which unlike close_notify
      // destroys the connection state outright.
      bool m_had_fatal_alert = false;

      // Set when the peer sent close_notify, as opposed to us closing. Only
      // then is later data from the peer something to ignore rather than reject.
      bool m_peer_closed_connection = false;

      // Set when the association was abandoned because the peer began a new
      // one (RFC 6347 4.2.8). Whatever arrives afterwards belongs to that new
      // association, which another channel has to serve, so it is ignored.
      bool m_dtls_peer_restarted = false;

      // The ClientHello record of such a restart, held for TLS::Server to
      // continue with rather than reported to the application.
      // TODO(Botan4) remove this, see Policy::dtls_epoch0_restart_in_place
      std::optional<std::vector<uint8_t>> m_dtls_restart_in_place_record;

      std::optional<Active_Connection_State_12> m_active_state;
      // TODO(Botan4) remember to remove this when renegotiation support is dropped
      std::optional<Epochs_Before_Latest_Renegotiation> m_epochs_before_latest_renegotiation;
};

}  // namespace TLS

}  // namespace Botan

#endif
