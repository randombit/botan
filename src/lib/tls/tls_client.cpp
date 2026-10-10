/*
* TLS Client
* (C) 2004-2011,2012,2015,2016 Jack Lloyd
*     2016 Matthias Gierlings
*     2017 Harry Reimann, Rohde & Schwarz Cybersecurity
*     2021 Elektrobit Automotive GmbH
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/tls_client.h>

#include <botan/pk_keys.h>
#include <botan/tls_crypto_operations.h>
#include <botan/tls_policy.h>
#include <botan/x509cert.h>
#include <botan/internal/tls_channel_impl.h>

#if defined(BOTAN_HAS_TLS_12)
   #include <botan/internal/tls_client_impl_12.h>
#endif

#if defined(BOTAN_HAS_TLS_13)
   #include <botan/internal/tls_client_impl_13.h>
#endif

namespace Botan::TLS {

/*
* TLS Client Constructor
*/
Client::Client(const std::shared_ptr<Callbacks>& callbacks,
               const std::shared_ptr<Session_Manager>& session_manager,
               const std::shared_ptr<Credentials_Manager>& creds,
               const std::shared_ptr<const Policy>& policy,
               const std::shared_ptr<RandomNumberGenerator>& rng,
               Server_Information info,
               Protocol_Version offer_version,
               const std::vector<std::string>& next_protocols,
               size_t io_buf_sz) :
      Client(callbacks,
             std::make_shared<DefaultCryptoOperations>(callbacks),
             session_manager,
             creds,
             policy,
             rng,
             std::move(info),
             offer_version,
             next_protocols,
             io_buf_sz) {}

Client::Client(const std::shared_ptr<Callbacks>& callbacks,
               const std::shared_ptr<CryptoOperations>& crypto,
               const std::shared_ptr<Session_Manager>& session_manager,
               const std::shared_ptr<Credentials_Manager>& creds,
               const std::shared_ptr<const Policy>& policy,
               const std::shared_ptr<RandomNumberGenerator>& rng,
               Server_Information info,
               Protocol_Version offer_version,
               const std::vector<std::string>& next_protocols,
               size_t io_buf_sz) {
   BOTAN_ARG_CHECK(policy != nullptr, "Policy must not be null");
   const auto operations = crypto ? crypto : std::make_shared<DefaultCryptoOperations>(callbacks);
   BOTAN_ARG_CHECK(policy->acceptable_protocol_version(offer_version),
                   "Policy does not allow to offer requested protocol version");

#if defined(BOTAN_HAS_TLS_13)
   if(offer_version.is_tls_13_or_later()) {
      const auto flavor = offer_version.flavor();

      if(flavor.is_datagram()) {
         // DTLS 1.3 is not yet supported.
         throw Not_Implemented("DTLS 1.3 is not yet supported");
      }

      m_impl = Client_Impl_13::create(
         callbacks, operations, session_manager, creds, policy, rng, flavor, std::move(info), next_protocols);

   #if defined(BOTAN_HAS_TLS_DOWNGRADE_SUPPORT)
      if(m_impl->expects_downgrade()) {
         m_impl->set_io_buffer_size(io_buf_sz);
      }

      if(m_impl->is_downgrading()) {
         // TLS 1.3 implementation found a resumable TLS 1.2 session and
         // requested a downgrade right away.
         downgrade();
      }
   #endif

      return;
   }
#endif

#if defined(BOTAN_HAS_TLS_12)
   // Older versions are not implemented, and would otherwise be offered as (D)TLS 1.2
   if(offer_version == Protocol_Version::TLS_V12 || offer_version == Protocol_Version::DTLS_V12) {
      m_impl = Client_Impl_12::create(callbacks,
                                      operations,
                                      session_manager,
                                      creds,
                                      policy,
                                      rng,
                                      std::move(info),
                                      offer_version.flavor(),
                                      next_protocols,
                                      io_buf_sz);
      return;
   }
#endif

   BOTAN_UNUSED(callbacks, crypto, session_manager, creds, policy, rng, info, offer_version, next_protocols, io_buf_sz);
   throw Not_Implemented("Requested TLS version to be offered is not available in this build");
}

Client::~Client() = default;

#if defined(BOTAN_HAS_TLS_DOWNGRADE_SUPPORT)

size_t Client::downgrade() {
   BOTAN_ASSERT_NOMSG(m_impl->is_downgrading());

   auto info = m_impl->extract_downgrade_info();
   m_impl = Client_Impl_12::create_for_downgrade(*info);

   if(!info->peer_transcript.empty()) {
      // replay peer data received so far
      return m_impl->from_peer(info->peer_transcript);
   } else {
      // the downgrade happened due to a resumable TLS 1.2 session
      // before any data was transferred
      return 0;
   }
}

#endif

size_t Client::from_peer(std::span<const uint8_t> data) {
   auto read = m_impl->from_peer(data);

#if defined(BOTAN_HAS_TLS_DOWNGRADE_SUPPORT)
   if(m_impl->is_downgrading()) {
      read = downgrade();
   }
#endif

   return read;
}

bool Client::is_handshake_complete() const {
   return m_impl->is_handshake_complete();
}

bool Client::is_active() const {
   return m_impl->is_active();
}

std::optional<std::chrono::milliseconds> Client::next_retransmission_timeout() const {
   return m_impl->next_retransmission_timeout();
}

bool Client::is_closed() const {
   return m_impl->is_closed();
}

bool Client::is_closed_for_reading() const {
   return m_impl->is_closed_for_reading();
}

bool Client::is_closed_for_writing() const {
   return m_impl->is_closed_for_writing();
}

std::vector<X509_Certificate> Client::peer_cert_chain() const {
   return m_impl->peer_cert_chain();
}

std::shared_ptr<const Public_Key> Client::peer_raw_public_key() const {
   const auto spki = this->peer_raw_public_key_info();
   if(spki.empty()) {
      return nullptr;
   }
   return m_impl->crypto().load_public_key(spki);
}

std::vector<uint8_t> Client::peer_raw_public_key_info() const {
   return m_impl->peer_raw_public_key_info();
}

std::optional<std::string> Client::external_psk_identity() const {
   return m_impl->external_psk_identity();
}

SymmetricKey Client::key_material_export(std::string_view label, std::string_view context, size_t length) const {
   return m_impl->key_material_export(label, context, length);
}

void Client::renegotiate(bool force_full_renegotiation) {
   m_impl->renegotiate(force_full_renegotiation);
}

void Client::update_traffic_keys(bool request_peer_update) {
   m_impl->update_traffic_keys(request_peer_update);
}

bool Client::secure_renegotiation_supported() const {
   return m_impl->secure_renegotiation_supported();
}

void Client::to_peer(std::span<const uint8_t> data) {
   m_impl->to_peer(data);
}

void Client::send_alert(const Alert& alert) {
   m_impl->send_alert(alert);
}

void Client::send_warning_alert(Alert::Type type) {
   m_impl->send_warning_alert(type);
}

void Client::send_fatal_alert(Alert::Type type) {
   m_impl->send_fatal_alert(type);
}

void Client::close() {
   m_impl->close();
}

bool Client::timeout_check() {
   return m_impl->timeout_check();
}

std::string Client::application_protocol() const {
   return m_impl->application_protocol();
}

}  // namespace Botan::TLS
