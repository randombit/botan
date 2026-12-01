/*
* TLS Channel
* (C) 2011,2012,2014,2015 Jack Lloyd
*     2016 Matthias Gierlings
*     2021 Elektrobit Automotive GmbH
*     2022 René Meusel, Hannes Rantzsch - neXenio GmbH
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_TLS_CHANNEL_H_
#define BOTAN_TLS_CHANNEL_H_

#include <botan/symkey.h>
#include <botan/tls_alert.h>
#include <chrono>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace Botan {

class Public_Key;
class X509_Certificate;

}  // namespace Botan

namespace Botan::TLS {

/**
* Generic interface for TLS endpoint
*/
class BOTAN_PUBLIC_API(2, 0) Channel {
   public:
      static constexpr size_t IO_BUF_DEFAULT_SIZE = 10 * 1024;

      virtual ~Channel() = default;

      Channel(const Channel& other) = delete;
      Channel(Channel&& other) = default;
      Channel& operator=(const Channel& other) = delete;
      Channel& operator=(Channel&& other) = delete;

   protected:
      Channel() = default;

      virtual size_t from_peer(std::span<const uint8_t> data) = 0;
      virtual void to_peer(std::span<const uint8_t> data) = 0;

   public:
      /**
      * Inject TLS traffic received from counterparty
      * @return a hint as to how many more bytes we need to process the
      *         current record (this may be 0 if on a record boundary)
      */
      size_t received_data(std::span<const uint8_t> data) { return this->from_peer(data); }

      size_t received_data(const uint8_t buf[], size_t buf_size) { return this->from_peer(std::span(buf, buf_size)); }

      /**
      * Inject plaintext intended for counterparty
      * Throws an exception if is_active() is false
      */
      void send(std::span<const uint8_t> data) { this->to_peer(data); }

      void send(const uint8_t buf[], size_t buf_size) { this->to_peer(std::span(buf, buf_size)); }

      /**
      * Inject plaintext intended for counterparty
      * Throws an exception if is_active() is false
      */
      void send(std::string_view s) { this->send({reinterpret_cast<const uint8_t*>(s.data()), s.size()}); }

      /**
      * Inject plaintext intended for counterparty
      * Throws an exception if is_active() is false
      */

      /**
      * Send a TLS alert message. If the alert is fatal, the internal
      * state (keys, etc) will be reset.
      * @param alert the Alert to send
      */
      virtual void send_alert(const Alert& alert) = 0;

      /**
      * Send a warning alert
      */
      virtual void send_warning_alert(Alert::Type type) = 0;

      /**
      * Send a fatal alert
      */
      virtual void send_fatal_alert(Alert::Type type) = 0;

      /**
      * Send a close notification alert
      */
      virtual void close() = 0;

      /**
      * Becomes true as soon as the TLS handshake is fully complete and all
      * security assurances TLS provides can be guaranteed.
      *
      * @returns true once the TLS handshake has finished successfully
      */
      virtual bool is_handshake_complete() const = 0;

      /**
      * Check whether the connection is ready to send application data. Note
      * that a TLS 1.3 server MAY send data _before_ receiving the client's
      * Finished message. Only _after_ receiving the client's Finished, can the
      * server be sure about the client's liveness and (optional) identity.
      *
      * Consider using is_handshake_complete() if you need to wait until the
      * handshake if fully complete.
      *
      * @return true iff the connection is active for sending application data
      */
      virtual bool is_active() const = 0;

      /**
      * This accessor determines whether a DTLS association currently has some
      * timer armed (retransmissions, an ACK timer, or - for DTLS 1.3 - the
      * blanket flight timeout) and if so, how long until the earliest of them
      * is scheduled to expire.
      *
      * If you're still using the deprecated timeout_check() function and this
      * returns a non-empty value, you should call timeout_check() after the
      * specified duration has elapsed. Note that this works for DTLS 1.2 only;
      * DTLS 1.3 requires the TLS::Callbacks::tls_register_deferred_operation()
      * mechanism. If you are already using it, this function still reports the
      * correct times but is purely informational.
      *
      * @return the remaining time until the next timer expiry or std::nullopt
      *         if no timer is currently armed
      */
      virtual std::optional<std::chrono::milliseconds> next_retransmission_timeout() const = 0;

      /**
      * Note: For TLS 1.3 a connection is closed only after both peers have
      *       signaled a "close_notify". While TLS 1.2 automatically responded
      *       in suit once the peer had sent "close_notify", TLS 1.3 allows to
      *       continue transmitting data even if the peer closed their writing
      *       end.
      *
      * @return true iff the connection has been definitely closed
      */
      virtual bool is_closed() const = 0;

      /**
      * @return true iff the peer closed their channel
      *         (i.e. no more incoming data expected)
      */
      virtual bool is_closed_for_reading() const = 0;

      /**
      * @return true iff we closed our channel
      *         (i.e. no more outgoing data allowed)
      */
      virtual bool is_closed_for_writing() const = 0;

      /**
      * @return certificate chain of the peer (may be empty)
      */
      virtual std::vector<X509_Certificate> peer_cert_chain() const = 0;

      /**
      * @return raw public key of the peer (may be nullptr)
      *
      * The key is decoded from peer_raw_public_key_info() on each call.
      *
      * TODO(Botan4) remove this
      */
      BOTAN_DEPRECATED("Use peer_raw_public_key_info")
      virtual std::shared_ptr<const Public_Key> peer_raw_public_key() const = 0;

      /**
      * @return DER encoded SubjectPublicKeyInfo of the peer's raw public
      *         key, as sent by the peer (may be empty)
      */
      virtual std::vector<uint8_t> peer_raw_public_key_info() const = 0;

      /**
       * @return identity of the PSK used for this connection
       *         or std::nullopt if no PSK was used.
       */
      virtual std::optional<std::string> external_psk_identity() const = 0;

      /**
      * Key material export (RFC 5705)
      * @param label a disambiguating label string
      * @param context a per-association context value
      * @param length the length of the desired key in bytes
      * @return key of length bytes
      */
      virtual SymmetricKey key_material_export(std::string_view label,
                                               std::string_view context,
                                               size_t length) const = 0;

      /**
      * Attempt to renegotiate the session
      * @param force_full_renegotiation if true, require a full renegotiation,
      * otherwise allow session resumption
      */
      virtual void renegotiate(bool force_full_renegotiation = false) = 0;

      /**
      * Attempt to update the session's traffic key material
      * Note that this is possible with a (D)TLS 1.3 channel, only.
      *
      * @throws Invalid_Argument if called on a (D)TLS 1.2 channel
      * @throws Invalid_State if called on a DTLS 1.3 channel and another
      *         KeyUpdate is already pending (see RFC 9147 quote below).
      *
      * RFC 9147 (DTLS 1.3) Section 8 "Key Updates":
      *    [...] implementations MUST NOT send [...] a new KeyUpdate until the
      *    previous KeyUpdate has been acknowledged [...].
      *
      * @param request_peer_update if true, require a reciprocal key update
      */
      virtual void update_traffic_keys(bool request_peer_update = false) = 0;

      /**
      * @return true iff the counterparty supports the secure
      * renegotiation extensions.
      */
      virtual bool secure_renegotiation_supported() const = 0;

      /**
      * Perform a handshake timeout check.
      *
      * This function does nothing unless the channel represents a DTLS connection with
      * a handshake in progress.
      *
      * Consider using ``Callbacks::tls_register_deferred_operation`` introduced
      * in Botan 3.14.0 to handle retransmission timers transparently instead of
      * polling this function at regular intervals. Never do both, though!
      *
      * By default after a certain interval where no progress has been made in the
      * handshake (controlled by the policy values `TLS::Policy::dtls_initial_timeout`,
      * `TLS::Policy::dtls_maximum_timeout`, and `TLS::Policy::dtls_maximum_retransmissions`),
      * calling `timeout_check` will throw indicating the handshake has failed to
      * complete. If you wish to never fully timeout, this can be accomplished by
      * overriding `TLS::Policy::dtls_maximum_retransmissions` to return `std::nullopt`,
      * in which case a handshake attempt will retry indefinitely.
      *
      * @returns true if a timeout condition occurred
      */
      BOTAN_DEPRECATED("Use TLS::Callbacks::tls_register_deferred_operation instead")  //
      virtual bool timeout_check() = 0;

      virtual std::string application_protocol() const = 0;
};
}  // namespace Botan::TLS

#endif
