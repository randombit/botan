/*
* (C) 2014,2015,2018,2026 Jack Lloyd
*     2016 Matthias Gierlings
*     2017 René Korthaus, Rohde & Schwarz Cybersecurity
*     2017 Harry Reimann, Rohde & Schwarz Cybersecurity
*     2023 René Meusel, Rohde & Schwarz Cybersecurity
*     2026 René Meusel, Rohde & Schwarz Networks and Cybersecurity
*     2025 Lars Dürkop, CARIAD SE
*     2026 Thiesius
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#include <array>
#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#if defined(BOTAN_HAS_TLS) && defined(BOTAN_HAS_TLS_12)

   #include <botan/credentials_manager.h>
   #include <botan/rng.h>
   #include <botan/tls_callbacks.h>
   #include <botan/tls_client.h>
   #include <botan/tls_exceptn.h>
   #include <botan/tls_extensions.h>
   #include <botan/tls_policy.h>
   #include <botan/tls_server.h>
   #include <botan/tls_session_manager_memory.h>
   #include <botan/tls_session_manager_noop.h>
   #include <botan/tls_session_manager_stateless.h>
   #include <botan/internal/stl_util.h>

#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_TLS) && defined(BOTAN_HAS_TLS_12)

/*
These tests exercise the DTLS core without opening real UDP sockets. The test
callbacks collect bytes emitted by TLS::Client/TLS::Server, and deliver() feeds
those bytes into the peer's received_data(). Clearing, splitting, copying, or
delaying those buffers simulates datagram loss, retransmission, duplicates, and
partial flights while still running the real DTLS record, handshake, epoch, and
retransmission logic.
*/

class DTLS_Test_Callbacks final : public Botan::TLS::Callbacks {
   public:
      DTLS_Test_Callbacks(Test::Result& result, std::vector<uint8_t>& outbound, std::vector<uint8_t>& received) :
            m_result(result), m_outbound(outbound), m_received(received) {}

      void tls_emit_data(std::span<const uint8_t> bits) override {
         m_outbound.insert(m_outbound.end(), bits.begin(), bits.end());
      }

      void tls_record_received(uint64_t /*seq*/, std::span<const uint8_t> bits) override {
         m_received.insert(m_received.end(), bits.begin(), bits.end());
      }

      void tls_alert(Botan::TLS::Alert alert) override {
         ++m_alerts;
         m_last_alert = alert;

         if(alert.is_fatal() && !m_tolerate_fatal_alerts) {
            m_result.test_failure("unexpected fatal alert: " + alert.type_string());
         }
      }

      // A DTLS server requires a non-empty peer identity to bind the cookie to.
      std::string tls_peer_network_identity() override { return m_peer_network_identity; }

      // For a server whose application does not say who its peer is
      void set_peer_network_identity(std::string identity) { m_peer_network_identity = std::move(identity); }

      bool tls_dtls_peer_restarted(std::vector<uint8_t> client_hello_record) override {
         ++m_peer_restarts;
         m_restart_record = std::move(client_hello_record);
         return !m_keep_association_on_restart;
      }

      // As a server, keep the association when a restart is reported, leaving
      // it to the test to give it up
      void keep_association_on_restart() { m_keep_association_on_restart = true; }

      size_t peer_restarts() const { return m_peer_restarts; }

      // The record handed over by the most recent restart
      const std::vector<uint8_t>& restart_record() const { return m_restart_record; }

      void tls_session_established(const Botan::TLS::Session_Summary& session) override {
         m_session_was_resumption = session.was_resumption();
         ++m_sessions_established;
      }

      // All DTLS timers in these tests run on this synthetic clock, which
      // moves only when a test calls advance_clock_ms. Retransmission
      // behavior is therefore independent of real scheduling delays.
      uint64_t tls_current_monotonic_clock_ms() override { return m_now_ms; }

      void advance_clock_ms(uint64_t delta) { m_now_ms += delta; }

      // So does the wall clock, which is what a DTLS server dates its cookies
      // by. Every endpoint starts out at the same time.
      std::chrono::system_clock::time_point tls_current_timestamp() override { return m_wall_clock; }

      void advance_wall_clock(std::chrono::seconds delta) { m_wall_clock += delta; }

      // For endpoints a test expects to fail; without this a fatal alert marks
      // the whole result failed.
      void tolerate_fatal_alerts() { m_tolerate_fatal_alerts = true; }

      size_t sessions_established() const { return m_sessions_established; }

      size_t alerts_received() const { return m_alerts; }

      std::optional<Botan::TLS::Alert> last_alert() const { return m_last_alert; }

      std::optional<bool> session_was_resumption() const { return m_session_was_resumption; }

      // As a server, select this application protocol if the client offers it
      void set_app_protocol(std::string protocol) { m_app_protocol = std::move(protocol); }

      std::string tls_server_choose_app_protocol(const std::vector<std::string>& client_protos) override {
         if(!m_app_protocol.empty() && Botan::value_exists(client_protos, m_app_protocol)) {
            return m_app_protocol;
         }
         return "";
      }

      // As a server, behave like a peer that does not support RFC 5746
      void omit_renegotiation_info() { m_omit_renegotiation_info = true; }

      // As a client, offer these protocols also in a renegotiation ClientHello
      void reoffer_app_protocols(std::vector<std::string> protocols) { m_reoffered_protocols = std::move(protocols); }

      void tls_modify_extensions(Botan::TLS::Extensions& extn,
                                 Botan::TLS::Connection_Side side,
                                 Botan::TLS::Handshake_Type type) override {
         if(m_omit_renegotiation_info && side == Botan::TLS::Connection_Side::Server &&
            type == Botan::TLS::Handshake_Type::ServerHello) {
            extn.remove_extension(Botan::TLS::Extension_Code::SafeRenegotiation);
         }

         if(!m_reoffered_protocols.empty() && side == Botan::TLS::Connection_Side::Client &&
            type == Botan::TLS::Handshake_Type::ClientHello &&
            !extn.has<Botan::TLS::Application_Layer_Protocol_Notification>()) {
            extn.add(std::make_unique<Botan::TLS::Application_Layer_Protocol_Notification>(m_reoffered_protocols));
         }
      }

   private:
      Test::Result& m_result;
      std::vector<uint8_t>& m_outbound;
      std::vector<uint8_t>& m_received;
      std::string m_peer_network_identity = "test-peer";
      size_t m_peer_restarts = 0;
      std::vector<uint8_t> m_restart_record;
      bool m_keep_association_on_restart = false;
      size_t m_sessions_established = 0;
      size_t m_alerts = 0;
      std::optional<Botan::TLS::Alert> m_last_alert;
      std::optional<bool> m_session_was_resumption;
      uint64_t m_now_ms = 0;
      std::chrono::system_clock::time_point m_wall_clock{std::chrono::seconds(1767225600)};
      bool m_tolerate_fatal_alerts = false;
      std::string m_app_protocol;
      bool m_omit_renegotiation_info = false;
      std::vector<std::string> m_reoffered_protocols;
};

class DTLS_PSK_Credentials final : public Botan::Credentials_Manager {
   public:
      Botan::SymmetricKey psk(const std::string& type,
                              const std::string& context,
                              const std::string& /*identity*/) override {
         if(type == "tls-server" && context == "session-ticket") {
            return Botan::SymmetricKey("AABBCCDDEEFF012345678012345678");
         }

         if(type == "tls-server" && context == "dtls-cookie-secret") {
            ++m_dtls_cookie_secret_requests;
            if(m_cookie_secret_withheld) {
               return Botan::SymmetricKey();
            }
            return m_cookie_secret_rotated ? Botan::SymmetricKey("0123456789ABCDEF0123456789ABCDEF")
                                           : Botan::SymmetricKey("4AEA5EAD279CADEB537A594DA0E9DE3A");
         }

         if(context == "localhost" && (type == "tls-client" || type == "tls-server")) {
            return Botan::SymmetricKey("20B602D1475F2DF888FCB60D2AE03AFD");
         }

         throw Test_Error("No PSK set for " + type + "/" + context);
      }

      size_t dtls_cookie_secret_requests() const { return m_dtls_cookie_secret_requests; }

      void rotate_cookie_secret() { m_cookie_secret_rotated = true; }

      // From here on behave as an application that has set no cookie secret,
      // or as one that has set it again
      void withhold_cookie_secret(bool withheld = true) { m_cookie_secret_withheld = withheld; }

   private:
      size_t m_dtls_cookie_secret_requests = 0;
      bool m_cookie_secret_rotated = false;
      bool m_cookie_secret_withheld = false;
};

// Settings a test wants to differ from the shared PSK-over-DTLS baseline. The
// timeouts are measured against the synthetic clock in DTLS_Test_Callbacks;
// everything else follows Botan::TLS::Policy, which the unset optionals
// below defer to.
struct DTLS_Policy_Options final {
      std::optional<size_t> max_retransmissions;
      bool allow_epoch0_restart = true;
      // The tests are of a server that reports a restart, unless they say otherwise
      bool epoch0_restart_in_place = false;
      bool require_cookie_exchange = true;
      // If not empty, the only ciphers allowed
      std::vector<std::string> ciphers;
      bool reuse_session_tickets = false;
      bool allow_client_initiated_renegotiation = true;
      size_t initial_timeout_ms = 1;
      size_t maximum_timeout_ms = 8;
};

class DTLS12_Policy : public Botan::TLS::Policy {
   public:
      explicit DTLS12_Policy(bool with_tls12_option = false) : m_allow_tls12(with_tls12_option) {}

      bool allow_tls12() const override { return m_allow_tls12; }

      bool allow_dtls12() const override { return true; }

      bool allow_dtls13() const override { return false; }

   private:
      bool m_allow_tls12;
};

class DTLS_PSK_Policy final : public DTLS12_Policy {
   public:
      DTLS_PSK_Policy() = default;

      explicit DTLS_PSK_Policy(const DTLS_Policy_Options& opts) : m_opts(opts) {}

      std::optional<size_t> dtls_maximum_retransmissions() const override {
         // TODO(C++23) std::optional::or_else
         if(m_opts.max_retransmissions.has_value()) {
            return m_opts.max_retransmissions;
         } else {
            return Botan::TLS::Policy::dtls_maximum_retransmissions();
         }
      }

      std::vector<std::string> allowed_macs() const override { return {"AEAD"}; }

      std::vector<std::string> allowed_key_exchange_methods() const override { return {"PSK"}; }

      bool allow_dtls_epoch0_restart() const override { return m_opts.allow_epoch0_restart; }

      // For a test that changes its mind while a server is using the policy
      void set_allow_dtls_epoch0_restart(bool allow) { m_opts.allow_epoch0_restart = allow; }

      bool dtls_epoch0_restart_in_place() const override { return m_opts.epoch0_restart_in_place; }

      std::vector<std::string> allowed_ciphers() const override {
         return m_opts.ciphers.empty() ? Botan::TLS::Policy::allowed_ciphers() : m_opts.ciphers;
      }

      bool dtls_server_require_cookie_exchange() const override { return m_opts.require_cookie_exchange; }

      bool allow_server_initiated_renegotiation() const override { return true; }

      bool allow_client_initiated_renegotiation() const override { return m_opts.allow_client_initiated_renegotiation; }

      bool reuse_session_tickets() const override { return m_opts.reuse_session_tickets; }

      size_t dtls_initial_timeout() const override { return m_opts.initial_timeout_ms; }

      size_t dtls_maximum_timeout() const override { return m_opts.maximum_timeout_ms; }

   private:
      DTLS_Policy_Options m_opts;
};

// The variants the tests below need. Everything not named here follows the
// baseline above.

std::shared_ptr<DTLS_PSK_Policy> dtls_policy_with_max_retransmissions(size_t limit) {
   DTLS_Policy_Options opts;
   opts.max_retransmissions = limit;
   return std::make_shared<DTLS_PSK_Policy>(opts);
}

// allow_dtls_epoch0_restart() off, which is the Policy default and the
// configuration every DTLS client runs in.
std::shared_ptr<DTLS_PSK_Policy> dtls_policy_without_epoch0_restart() {
   DTLS_Policy_Options opts;
   opts.allow_epoch0_restart = false;
   return std::make_shared<DTLS_PSK_Policy>(opts);
}

// A server that takes up the handshake of a restarting client itself, which is
// what Botan::TLS::Policy has by default. TODO(Botan4) remove this.
std::shared_ptr<DTLS_PSK_Policy> dtls_policy_restarting_in_place(std::vector<std::string> ciphers = {}) {
   DTLS_Policy_Options opts;
   opts.epoch0_restart_in_place = true;
   opts.ciphers = std::move(ciphers);
   return std::make_shared<DTLS_PSK_Policy>(opts);
}

// Without the cookie exchange the client's flight carries the same message
// sequence numbers in the initial handshake as in a renegotiation.
std::shared_ptr<DTLS_PSK_Policy> dtls_policy_without_cookie_exchange() {
   DTLS_Policy_Options opts;
   opts.require_cookie_exchange = false;
   return std::make_shared<DTLS_PSK_Policy>(opts);
}

// So that a test's own find() call does not consume the ticket it is checking
// for.
std::shared_ptr<DTLS_PSK_Policy> dtls_policy_reusing_session_tickets() {
   DTLS_Policy_Options opts;
   opts.reuse_session_tickets = true;
   return std::make_shared<DTLS_PSK_Policy>(opts);
}

std::unique_ptr<Botan::TLS::Client> make_dtls_client(const std::shared_ptr<Botan::TLS::Callbacks>& callbacks,
                                                     const std::shared_ptr<Botan::TLS::Session_Manager>& sessions,
                                                     const std::shared_ptr<Botan::Credentials_Manager>& creds,
                                                     const std::shared_ptr<const Botan::TLS::Policy>& policy,
                                                     const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
   return std::make_unique<Botan::TLS::Client>(callbacks,
                                               sessions,
                                               creds,
                                               policy,
                                               rng,
                                               Botan::TLS::Server_Information("localhost"),
                                               Botan::TLS::Protocol_Version::DTLS_V12);
}

std::unique_ptr<Botan::TLS::Server> make_dtls_server(const std::shared_ptr<Botan::TLS::Callbacks>& callbacks,
                                                     const std::shared_ptr<Botan::TLS::Session_Manager>& sessions,
                                                     const std::shared_ptr<Botan::Credentials_Manager>& creds,
                                                     const std::shared_ptr<const Botan::TLS::Policy>& policy,
                                                     const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
   return std::make_unique<Botan::TLS::Server>(callbacks, sessions, creds, policy, rng, true /* is_datagram */);
}

void deliver(Test::Result& result,
             const std::string& label,
             std::vector<uint8_t>& outbound,
             Botan::TLS::Channel& peer) {
   if(!result.test_is_true(label + " has data", !outbound.empty())) {
      return;
   }

   std::vector<uint8_t> input;
   std::swap(input, outbound);
   result.test_no_throw(label, [&] { peer.received_data(input.data(), input.size()); });
}

void deliver_copy(Test::Result& result,
                  const std::string& label,
                  const std::vector<uint8_t>& outbound,
                  Botan::TLS::Channel& peer) {
   if(!result.test_is_true(label + " has data", !outbound.empty())) {
      return;
   }

   result.test_no_throw(label, [&] { peer.received_data(outbound.data(), outbound.size()); });
}

// Hand each waiting buffer to its peer until `done` holds or both run dry.
// Bounded so that a regression cannot hang the suite.
template <typename Predicate>
bool pump_records(std::vector<uint8_t>& c2s,
                  Botan::TLS::Channel& server,
                  std::vector<uint8_t>& s2c,
                  Botan::TLS::Channel& client,
                  Predicate done,
                  size_t max_rounds = 64) {
   for(size_t i = 0; i != max_rounds; ++i) {
      if(done()) {
         return true;
      }

      if(!c2s.empty()) {
         std::vector<uint8_t> in;
         std::swap(c2s, in);
         server.received_data(in.data(), in.size());
      } else if(!s2c.empty()) {
         std::vector<uint8_t> in;
         std::swap(s2c, in);
         client.received_data(in.data(), in.size());
      } else {
         break;
      }
   }

   return done();
}

// One client/server pair plus the buffers carrying records between them. The
// buffers are declared ahead of the callbacks that write into them.
struct DTLS_Association final {
      // NOLINTBEGIN(misc-non-private-member-variables-in-classes)
      std::vector<uint8_t> c2s;
      std::vector<uint8_t> s2c;
      std::vector<uint8_t> client_recv;
      std::vector<uint8_t> server_recv;
      std::shared_ptr<DTLS_Test_Callbacks> client_cb;
      std::shared_ptr<DTLS_Test_Callbacks> server_cb;
      std::shared_ptr<Botan::TLS::Session_Manager> client_sessions;
      std::shared_ptr<Botan::TLS::Session_Manager> server_sessions;
      std::shared_ptr<DTLS_PSK_Credentials> creds;
      // Retained so that a test can attach a further client to this server,
      // or put another server in its place.
      std::shared_ptr<const Botan::TLS::Policy> client_policy;
      std::shared_ptr<const Botan::TLS::Policy> server_policy;
      std::shared_ptr<Botan::RandomNumberGenerator> rng;
      std::unique_ptr<Botan::TLS::Server> server;
      std::unique_ptr<Botan::TLS::Client> client;

      // NOLINTEND(misc-non-private-member-variables-in-classes)

      bool both_active() const { return client->is_active() && server->is_active(); }

      // Hand one waiting buffer to its peer. Returns false when both are empty.
      bool pump_one() {
         if(!c2s.empty()) {
            std::vector<uint8_t> in;
            std::swap(c2s, in);
            server->received_data(in.data(), in.size());
            return true;
         }
         if(!s2c.empty()) {
            std::vector<uint8_t> in;
            std::swap(s2c, in);
            client->received_data(in.data(), in.size());
            return true;
         }
         return false;
      }

      template <typename Predicate>
      bool pump_until(Predicate done, size_t max_rounds = 64) {
         return pump_records(c2s, *server, s2c, *client, done, max_rounds);
      }

      bool pump(size_t max_rounds = 64) {
         return pump_until([this] { return both_active(); }, max_rounds);
      }
};

// Options for the association builder. `stateless_tickets` selects a server
// that issues session tickets rather than session IDs, which is the case the
// ServerHello session ID cannot identify.
struct DTLS_Association_Options final {
      std::shared_ptr<const Botan::TLS::Policy> policy;
      std::shared_ptr<Botan::TLS::Session_Manager> client_sessions;
      bool stateless_tickets = false;
      // For tests whose subject is a fatal alert, which otherwise fails the
      // result the moment the callbacks see it.
      bool tolerate_fatal_alerts = false;
};

std::unique_ptr<DTLS_Association> make_association(Test::Result& result,
                                                   const std::shared_ptr<Botan::RandomNumberGenerator>& rng,
                                                   DTLS_Association_Options opts = {}) {
   auto assoc = std::make_unique<DTLS_Association>();

   const auto policy = opts.policy ? opts.policy : std::make_shared<DTLS_PSK_Policy>();
   assoc->server_policy = policy;
   assoc->client_policy = policy;
   assoc->rng = rng;
   assoc->creds = std::make_shared<DTLS_PSK_Credentials>();

   if(opts.stateless_tickets) {
      assoc->server_sessions = std::make_shared<Botan::TLS::Session_Manager_Stateless>(assoc->creds, rng);
   } else {
      assoc->server_sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);
   }

   assoc->client_sessions = opts.client_sessions ? std::move(opts.client_sessions)
                                                 : std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);

   assoc->server_cb = std::make_shared<DTLS_Test_Callbacks>(result, assoc->s2c, assoc->server_recv);
   assoc->server = make_dtls_server(assoc->server_cb, assoc->server_sessions, assoc->creds, policy, rng);

   assoc->client_cb = std::make_shared<DTLS_Test_Callbacks>(result, assoc->c2s, assoc->client_recv);
   assoc->client = make_dtls_client(assoc->client_cb, assoc->client_sessions, assoc->creds, assoc->client_policy, rng);

   if(opts.tolerate_fatal_alerts) {
      assoc->server_cb->tolerate_fatal_alerts();
      assoc->client_cb->tolerate_fatal_alerts();
   }

   return assoc;
}

// Both endpoints under a policy other than the baseline, which is by far the
// most common reason to reach for the options above.
std::unique_ptr<DTLS_Association> make_association(Test::Result& result,
                                                   const std::shared_ptr<Botan::RandomNumberGenerator>& rng,
                                                   std::shared_ptr<const Botan::TLS::Policy> policy) {
   DTLS_Association_Options opts;
   opts.policy = std::move(policy);
   return make_association(result, rng, std::move(opts));
}

// The full cookie exchange and handshake, step by step, so that a failure names
// the flight it stalled on. Tests that only need an established association can
// use DTLS_Association::pump() instead.
bool complete_dtls_handshake(Test::Result& result, DTLS_Association& assoc, const std::string& prefix = "") {
   deliver(result, prefix + "client hello 1", assoc.c2s, *assoc.server);
   deliver(result, prefix + "hello verify request", assoc.s2c, *assoc.client);
   deliver(result, prefix + "client hello 2", assoc.c2s, *assoc.server);
   deliver(result, prefix + "server handshake flight", assoc.s2c, *assoc.client);
   deliver(result, prefix + "client final flight", assoc.c2s, *assoc.server);
   deliver(result, prefix + "server final flight", assoc.s2c, *assoc.client);

   return result.test_is_true(prefix + "handshake completed", assoc.both_active());
}

// A DTLS record with a plaintext body, ie one the record layer will either
// reject or (at epoch 0) hand straight to the handshake layer.
std::vector<uint8_t> unprotected_dtls_record(Botan::TLS::Record_Type type,
                                             uint64_t sequence,
                                             std::span<const uint8_t> payload) {
   std::vector<uint8_t> record;
   record.reserve(13 + payload.size());

   record.push_back(static_cast<uint8_t>(type));
   record.push_back(0xFE);
   record.push_back(0xFD);
   for(size_t i = 0; i != 8; ++i) {
      record.push_back(static_cast<uint8_t>(sequence >> (56 - 8 * i)));
   }
   record.push_back(static_cast<uint8_t>(payload.size() >> 8));
   record.push_back(static_cast<uint8_t>(payload.size()));
   record.insert(record.end(), payload.begin(), payload.end());

   return record;
}

// A 12-byte DTLS handshake header followed by `fragment`, which may be a piece
// of the message or all of it.
std::vector<uint8_t> dtls_handshake_fragment(Botan::TLS::Handshake_Type type,
                                             size_t message_length,
                                             uint16_t message_sequence,
                                             size_t fragment_offset,
                                             std::span<const uint8_t> fragment) {
   const auto push_be24 = [](std::vector<uint8_t>& out, size_t value) {
      out.push_back(static_cast<uint8_t>((value >> 16) & 0xFF));
      out.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
      out.push_back(static_cast<uint8_t>(value & 0xFF));
   };

   std::vector<uint8_t> msg;
   msg.reserve(12 + fragment.size());

   msg.push_back(static_cast<uint8_t>(type));
   push_be24(msg, message_length);
   msg.push_back(static_cast<uint8_t>(message_sequence >> 8));
   msg.push_back(static_cast<uint8_t>(message_sequence));
   push_be24(msg, fragment_offset);
   push_be24(msg, fragment.size());
   msg.insert(msg.end(), fragment.begin(), fragment.end());

   return msg;
}

// A complete, unfragmented DTLS handshake message.
std::vector<uint8_t> dtls_handshake_message(Botan::TLS::Handshake_Type type,
                                            uint16_t message_sequence,
                                            std::span<const uint8_t> body) {
   return dtls_handshake_fragment(type, body.size(), message_sequence, 0, body);
}

// A record carrying only a handshake header: it declares `message_length` bytes
// but delivers none of them.
std::vector<uint8_t> empty_dtls_handshake_fragment(Botan::TLS::Handshake_Type type,
                                                   size_t message_length,
                                                   uint16_t message_sequence) {
   return unprotected_dtls_record(
      Botan::TLS::Record_Type::Handshake, 0, dtls_handshake_fragment(type, message_length, message_sequence, 0, {}));
}

std::vector<Botan::TLS::Handshake_Type> dtls_handshake_types(const std::vector<uint8_t>& records) {
   // Lightweight test-only DTLS record inspection. This deliberately
   // looks only at unencrypted handshake records, so labels like
   // "retransmitted HelloVerifyRequest" are backed by wire data without
   // turning the test into a second DTLS implementation.
   constexpr size_t dtls_header_len = 13;
   constexpr size_t dtls_handshake_header_len = 12;

   std::vector<Botan::TLS::Handshake_Type> types;

   size_t offset = 0;
   while(offset + dtls_header_len <= records.size()) {
      const auto record_type = static_cast<Botan::TLS::Record_Type>(records[offset]);
      const size_t record_len =
         static_cast<size_t>((static_cast<uint16_t>(records[offset + 11]) << 8) | records[offset + 12]);
      const size_t record_end = offset + dtls_header_len + record_len;

      if(record_end > records.size()) {
         break;
      }

      if(record_type == Botan::TLS::Record_Type::Handshake) {
         size_t hs_offset = offset + dtls_header_len;
         while(hs_offset + dtls_handshake_header_len <= record_end) {
            const auto handshake_type = static_cast<Botan::TLS::Handshake_Type>(records[hs_offset]);
            const size_t fragment_len = (static_cast<size_t>(records[hs_offset + 9]) << 16) |
                                        (static_cast<size_t>(records[hs_offset + 10]) << 8) | records[hs_offset + 11];
            const size_t handshake_end = hs_offset + dtls_handshake_header_len + fragment_len;

            if(handshake_end > record_end) {
               break;
            }

            types.push_back(handshake_type);
            hs_offset = handshake_end;
         }
      }

      offset = record_end;
   }

   return types;
}

bool contains_dtls_handshake_type(const std::vector<uint8_t>& records, Botan::TLS::Handshake_Type expected) {
   for(const auto type : dtls_handshake_types(records)) {
      if(type == expected) {
         return true;
      }
   }

   return false;
}

// Time comes solely from the synthetic clock, so advancing it by the
// reported remaining time must expire the retransmission timer.
void fire_retransmission_timer(Test::Result& result,
                               DTLS_Test_Callbacks& cb,
                               Botan::TLS::Channel& channel,
                               const std::vector<uint8_t>& outbound) {
   const auto remaining = channel.next_retransmission_timeout();
   if(!remaining.has_value()) {
      result.test_failure("DTLS retransmission timer was not armed");
      return;
   }

   cb.advance_clock_ms(static_cast<uint64_t>(remaining->count()));

   if(!channel.timeout_check() || outbound.empty()) {
      result.test_failure("DTLS retransmit was not produced");
   }
}

/*
These tests exercise the DTLS core without opening real UDP sockets. The test
callbacks collect bytes emitted by TLS::Client/TLS::Server, and deliver() feeds
those bytes into the peer's received_data(). Clearing, splitting, copying, or
delaying those buffers simulates datagram loss, retransmission, duplicates, and
partial flights while still running the real DTLS record, handshake, epoch, and
retransmission logic.
*/
class DTLS_Core_Regression_Tests final : public Test {
   private:
      static bool split_first_dtls_record(Test::Result& result,
                                          const std::vector<uint8_t>& records,
                                          std::vector<uint8_t>& first_record,
                                          std::vector<uint8_t>& remaining_records) {
         constexpr size_t dtls_header_len = 13;

         if(!result.test_is_true("DTLS records include a complete header", records.size() >= dtls_header_len)) {
            return false;
         }

         const size_t record_len = static_cast<size_t>((static_cast<uint16_t>(records[11]) << 8) | records[12]);
         const size_t total_len = dtls_header_len + record_len;

         if(!result.test_is_true("DTLS records include a complete first record", records.size() >= total_len)) {
            return false;
         }

         first_record.assign(records.begin(), records.begin() + total_len);
         remaining_records.assign(records.begin() + total_len, records.end());
         return result.test_is_true("DTLS server flight has more than one record", !remaining_records.empty());
      }

      // Pack the handshake payloads of two DTLS records into a single record,
      // reusing the first record's header. RFC 6347 4.2.3 allows this for
      // messages "part of the same flight"; a stale duplicate is not, which is
      // the point of the test using it.
      static std::vector<uint8_t> coalesce_dtls_records(const std::vector<uint8_t>& first,
                                                        const std::vector<uint8_t>& second) {
         constexpr size_t dtls_header_len = 13;

         const size_t first_len = (static_cast<size_t>(first[11]) << 8) | first[12];
         const size_t second_len = (static_cast<size_t>(second[11]) << 8) | second[12];

         std::vector<uint8_t> record(first.begin(), first.begin() + dtls_header_len);
         record[11] = static_cast<uint8_t>((first_len + second_len) >> 8);
         record[12] = static_cast<uint8_t>(first_len + second_len);
         record.insert(record.end(), first.begin() + dtls_header_len, first.begin() + dtls_header_len + first_len);
         record.insert(record.end(), second.begin() + dtls_header_len, second.begin() + dtls_header_len + second_len);
         return record;
      }

      static std::vector<Botan::TLS::Record_Type> dtls_record_types(const std::vector<uint8_t>& records) {
         constexpr size_t dtls_header_len = 13;

         std::vector<Botan::TLS::Record_Type> types;

         size_t offset = 0;
         while(offset + dtls_header_len <= records.size()) {
            const auto record_type = static_cast<Botan::TLS::Record_Type>(records[offset]);
            const size_t record_len =
               static_cast<size_t>((static_cast<uint16_t>(records[offset + 11]) << 8) | records[offset + 12]);
            const size_t record_end = offset + dtls_header_len + record_len;

            if(record_end > records.size()) {
               break;
            }

            types.push_back(record_type);
            offset = record_end;
         }

         return types;
      }

      static bool contains_dtls_record_type(const std::vector<uint8_t>& records, Botan::TLS::Record_Type expected) {
         for(const auto type : dtls_record_types(records)) {
            if(type == expected) {
               return true;
            }
         }

         return false;
      }

      static Test::Result test_timeout_check_paces_retransmissions() {
         Test::Result result("DTLS timeout_check retransmit pacing");

         const auto rng = Test::new_shared_rng("dtls-core-timeout-pacing");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& cb = *assoc->client_cb;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         deliver(result, "client hello 1", c2s, server);
         if(!result.test_is_true("hello verify request was produced", !s2c.empty())) {
            return result;
         }
         s2c.clear();  // simulate losing the HelloVerifyRequest

         // The ClientHello went out at synthetic time 0 under a 1 ms initial timeout
         result.test_is_false("timer does not fire before the initial timeout", client.timeout_check());
         result.test_is_true("no retransmit before the initial timeout", c2s.empty());

         cb.advance_clock_ms(1);
         result.test_is_true("timer fires once the initial timeout elapses", client.timeout_check());
         const auto retransmit_size = c2s.size();
         result.test_is_true("retransmission was produced", retransmit_size > 0);

         const auto rearmed = client.next_retransmission_timeout();
         if(result.test_is_true("next retransmission timeout remains available", rearmed.has_value())) {
            // RFC 6347 4.2.4.1: "double the value at each retransmission"
            result.test_sz_eq("re-armed timeout doubles the initial timeout", size_t(rearmed->count()), 2);
         }

         result.test_is_false("immediate second timeout is suppressed", client.timeout_check());
         result.test_sz_eq("no immediate second retransmit", c2s.size(), retransmit_size);

         cb.advance_clock_ms(1);
         result.test_is_false("initial interval no longer expires the timer", client.timeout_check());
         result.test_sz_eq("still no second retransmit", c2s.size(), retransmit_size);

         cb.advance_clock_ms(1);
         result.test_is_true("timer fires once the doubled timeout elapses", client.timeout_check());
         result.test_sz_eq("second retransmit was produced", c2s.size(), 2 * retransmit_size);

         return result;
      }

      static Test::Result test_retransmitted_epoch_transition_flight_includes_ccs() {
         Test::Result result("DTLS retransmitted epoch-1 flight includes CCS");

         const auto rng = Test::new_shared_rng("dtls-core-retransmitted-ccs");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         deliver(result, "client hello 1", c2s, server);
         deliver(result, "hello verify request", s2c, client);
         deliver(result, "client hello 2", c2s, server);
         deliver(result, "server handshake flight", s2c, client);
         deliver(result, "client final flight", c2s, server);

         result.test_is_true("server became active", server.is_active());
         if(!result.test_is_true("server final flight was produced", !s2c.empty())) {
            return result;
         }
         s2c.clear();  // simulate losing the server final flight

         fire_retransmission_timer(result, *assoc->client_cb, client, c2s);
         deliver(result, "retransmitted client final flight", c2s, server);

         result.test_is_true("retransmitted final flight includes CCS",
                             contains_dtls_record_type(s2c, Botan::TLS::Record_Type::ChangeCipherSpec));
         result.test_is_true("retransmitted final flight includes Finished record",
                             contains_dtls_record_type(s2c, Botan::TLS::Record_Type::Handshake));

         deliver(result, "retransmitted server final flight", s2c, client);
         result.test_is_true("client became active", client.is_active());

         return result;
      }

      static Test::Result test_lost_hello_verify_request_retransmits() {
         Test::Result result("DTLS lost HelloVerifyRequest retransmits");

         const auto rng = Test::new_shared_rng("dtls-core-lost-hvr");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         deliver(result, "client hello 1", c2s, server);
         if(!result.test_is_true("hello verify request was produced", !s2c.empty())) {
            return result;
         }
         result.test_is_true("server response is HelloVerifyRequest",
                             contains_dtls_handshake_type(s2c, Botan::TLS::Handshake_Type::HelloVerifyRequest));
         result.test_is_false("server does not arm a HelloVerifyRequest retransmission timer",
                              server.next_retransmission_timeout().has_value());
         s2c.clear();  // simulate losing the HelloVerifyRequest

         fire_retransmission_timer(result, *assoc->client_cb, client, c2s);
         deliver(result, "client hello 1 retransmit", c2s, server);
         if(!result.test_is_true("server retransmitted hello verify request", !s2c.empty())) {
            return result;
         }
         result.test_is_true("server retransmission is HelloVerifyRequest",
                             contains_dtls_handshake_type(s2c, Botan::TLS::Handshake_Type::HelloVerifyRequest));

         deliver(result, "retransmitted hello verify request", s2c, client);
         deliver(result, "client hello 2", c2s, server);
         deliver(result, "server handshake flight", s2c, client);
         deliver(result, "client final flight", c2s, server);
         deliver(result, "server final flight", s2c, client);

         result.test_is_true("client became active", client.is_active());
         result.test_is_true("server became active", server.is_active());

         return result;
      }

      static Test::Result test_duplicate_hello_verify_request_is_tolerated() {
         Test::Result result("DTLS duplicate HelloVerifyRequest is tolerated");

         const auto rng = Test::new_shared_rng("dtls-core-duplicate-hvr");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         deliver(result, "client hello 1", c2s, server);

         const std::vector<uint8_t> hello_verify = s2c;
         if(!result.test_is_true("hello verify request was produced", !hello_verify.empty())) {
            return result;
         }
         result.test_is_true(
            "server response is HelloVerifyRequest",
            contains_dtls_handshake_type(hello_verify, Botan::TLS::Handshake_Type::HelloVerifyRequest));
         s2c.clear();

         deliver_copy(result, "hello verify request", hello_verify, client);
         if(!result.test_is_true("client hello 2 was produced", !c2s.empty())) {
            return result;
         }
         std::vector<uint8_t> client_hello_2;
         std::swap(client_hello_2, c2s);

         deliver_copy(result, "duplicate hello verify request", hello_verify, client);
         result.test_is_true("duplicate hello verify request is ignored", c2s.empty());

         deliver_copy(result, "client hello 2 after duplicate hvr", client_hello_2, server);
         deliver(result, "server handshake flight", s2c, client);
         deliver(result, "client final flight", c2s, server);
         deliver(result, "server final flight", s2c, client);

         result.test_is_true("client became active", client.is_active());
         result.test_is_true("server became active", server.is_active());

         return result;
      }

      static Test::Result test_partial_server_flight_does_not_advance_client() {
         Test::Result result("DTLS partial server flight waits for ServerHelloDone");

         const auto rng = Test::new_shared_rng("dtls-core-partial-server-flight");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         deliver(result, "client hello 1", c2s, server);
         deliver(result, "hello verify request", s2c, client);
         deliver(result, "client hello 2", c2s, server);

         std::vector<uint8_t> first_record;
         std::vector<uint8_t> remaining_records;
         if(!split_first_dtls_record(result, s2c, first_record, remaining_records)) {
            return result;
         }
         s2c.clear();

         result.test_is_true("partial server flight starts with ServerHello",
                             contains_dtls_handshake_type(first_record, Botan::TLS::Handshake_Type::ServerHello));
         result.test_is_true(
            "partial server flight remainder has ServerHelloDone",
            contains_dtls_handshake_type(remaining_records, Botan::TLS::Handshake_Type::ServerHelloDone));

         deliver_copy(result, "partial server flight first record", first_record, client);
         result.test_is_false("client waits for the rest of the server flight", client.is_active());
         result.test_is_true("client does not send final flight early", c2s.empty());

         deliver_copy(result, "partial server flight remaining records", remaining_records, client);
         if(!result.test_is_true("client final flight was produced after ServerHelloDone", !c2s.empty())) {
            return result;
         }

         deliver(result, "client final flight", c2s, server);
         deliver(result, "server final flight", s2c, client);

         result.test_is_true("client became active", client.is_active());
         result.test_is_true("server became active", server.is_active());

         return result;
      }

      static Test::Result test_lost_server_flight_retransmits() {
         Test::Result result("DTLS lost server flight retransmits");

         const auto rng = Test::new_shared_rng("dtls-core-lost-server-flight");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         deliver(result, "client hello 1", c2s, server);
         deliver(result, "hello verify request", s2c, client);
         deliver(result, "client hello 2", c2s, server);

         if(!result.test_is_true("server handshake flight was produced", !s2c.empty())) {
            return result;
         }
         s2c.clear();  // simulate losing the server flight

         fire_retransmission_timer(result, *assoc->client_cb, client, c2s);
         deliver(result, "client hello 2 retransmit", c2s, server);
         if(!result.test_is_true("server retransmitted handshake flight", !s2c.empty())) {
            return result;
         }

         deliver(result, "retransmitted server handshake flight", s2c, client);
         deliver(result, "client final flight", c2s, server);
         deliver(result, "server final flight", s2c, client);

         result.test_is_true("client became active", client.is_active());
         result.test_is_true("server became active", server.is_active());

         return result;
      }

      // RFC 5246 7.4.1.1 says a HelloRequest is ignored by a client that is
      // already negotiating. Answering with a fatal alert instead killed a
      // server whose own HelloRequest merely crossed with our renegotiation.
      static Test::Result test_hello_request_during_handshake_is_ignored() {
         Test::Result result("DTLS HelloRequest crossing a client renegotiation");

         const auto rng = Test::new_shared_rng("dtls-core-crossed-hello-request");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         if(!complete_dtls_handshake(result, *assoc)) {
            return result;
         }

         // Both sides ask to renegotiate at once. Hold the client's ClientHello
         // back so the two requests genuinely cross.
         result.test_no_throw("client starts renegotiation", [&] { client.renegotiate(true); });
         c2s.clear();

         result.test_no_throw("server sends its own HelloRequest", [&] { server.renegotiate(false); });
         result.test_is_true("server emitted a HelloRequest", !s2c.empty());

         result.test_no_throw("crossed HelloRequest is ignored", [&] {
            std::vector<uint8_t> in;
            std::swap(s2c, in);
            client.received_data(in.data(), in.size());
         });
         result.test_is_true("client produced no response to HelloRequest", c2s.empty());
         result.test_is_true("client remains active", client.is_active());
         result.test_is_false("client did not close", client.is_closed());

         return result;
      }

      // RFC 6347 4.2.1: "Note to implementors: This may result in clients
      // receiving multiple HelloVerifyRequest messages with different cookies.
      // Clients SHOULD handle this by sending a new ClientHello with a cookie
      // in response to the new HelloVerifyRequest."
      // RFC 6347 4.2.1:
      //    If a server receives a ClientHello with an invalid cookie, it SHOULD
      //    treat it the same as a ClientHello with no cookie.
      //
      // A cookie that was valid stops being so when the server changes its
      // cookie secret, and when it gets older than the policy lets it.
      static Test::Result test_stale_cookie_produces_fresh_hello_verify_request(const std::string& why) {
         Test::Result result("DTLS fresh HelloVerifyRequest for a cookie that has " + why);

         const auto rng = Test::new_shared_rng("dtls-core-stale-cookie");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         deliver(result, "client hello 1", c2s, server);
         result.test_is_true("server sent HelloVerifyRequest",
                             contains_dtls_handshake_type(s2c, Botan::TLS::Handshake_Type::HelloVerifyRequest));
         deliver(result, "hello verify request", s2c, client);

         if(why == "outlived the cookie secret") {
            // The cookie the client is about to present is now signed under a
            // secret the server no longer uses.
            assoc->creds->rotate_cookie_secret();
         } else if(why == "expired") {
            assoc->server_cb->advance_wall_clock(assoc->server_policy->dtls_cookie_lifetime().value() +
                                                 std::chrono::seconds(1));
         } else {
            throw Test_Error("Unknown reason for a cookie to be stale");
         }

         deliver(result, "client hello 2 carrying the stale cookie", c2s, server);
         result.test_is_true("server re-challenges with a fresh HelloVerifyRequest",
                             contains_dtls_handshake_type(s2c, Botan::TLS::Handshake_Type::HelloVerifyRequest));

         deliver(result, "fresh hello verify request", s2c, client);
         if(!result.test_is_true("client answers the fresh HelloVerifyRequest", !c2s.empty())) {
            return result;
         }

         deliver(result, "client hello 3 carrying the fresh cookie", c2s, server);
         deliver(result, "server handshake flight", s2c, client);
         deliver(result, "client final flight", c2s, server);
         deliver(result, "server final flight", s2c, client);

         result.test_is_true("client became active", client.is_active());
         result.test_is_true("server became active", server.is_active());

         return result;
      }

      // Refusing a renegotiation is implemented by discarding the pending
      // state, which is safe only before a ChangeCipherSpec: the association
      // still owns both epochs, so dropping the handshake leaves it as it was.
      static Test::Result test_no_renegotiation_before_ccs_is_accepted() {
         Test::Result result("DTLS no_renegotiation before ChangeCipherSpec");

         const auto rng = Test::new_shared_rng("dtls-core-no-reneg-pre-ccs");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         if(!complete_dtls_handshake(result, *assoc)) {
            return result;
         }

         client.renegotiate(true);
         c2s.clear();

         assoc->server->send_warning_alert(Botan::TLS::Alert::NoRenegotiation);
         deliver(result, "pre-CCS refusal is accepted", s2c, client);
         result.test_is_true("association survives the refusal", client.is_active());

         // The pending handshake is gone, so another can be started.
         result.test_no_throw("a further renegotiation can start", [&] { client.renegotiate(true); });
         result.test_is_true("it emitted a ClientHello", !c2s.empty());

         return result;
      }

      // Past a ChangeCipherSpec the pending state is all that keeps application
      // data under the new, un-Finished keys from being delivered, and there is
      // no rollback, so the association ends instead.
      static Test::Result test_no_renegotiation_after_ccs_ends_the_association() {
         Test::Result result("DTLS no_renegotiation after ChangeCipherSpec");

         const auto rng = Test::new_shared_rng("dtls-core-no-reneg-post-ccs");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         if(!complete_dtls_handshake(result, *assoc)) {
            return result;
         }

         client.renegotiate(true);
         deliver(result, "renegotiation client hello", c2s, server);
         deliver(result, "renegotiation server flight", s2c, client);

         // The client has now sent its own CCS and Finished.
         result.test_is_true("client produced its final flight", !c2s.empty());
         c2s.clear();
         s2c.clear();

         server.send_warning_alert(Botan::TLS::Alert::NoRenegotiation);
         result.test_throws("post-CCS refusal ends the association", [&] {
            std::vector<uint8_t> in;
            std::swap(s2c, in);
            client.received_data(in.data(), in.size());
         });
         result.test_is_false("client is no longer active", client.is_active());

         return result;
      }

      // A HelloVerifyRequest is unauthenticated and resets the retransmission
      // counter, so without a bound a forged stream of them makes a client
      // re-send its ClientHello forever.
      static Test::Result test_hello_verify_request_flood_is_bounded() {
         Test::Result result("DTLS HelloVerifyRequest flood is bounded");

         const auto rng = Test::new_shared_rng("dtls-core-hvr-flood");
         const auto policy = std::make_shared<DTLS_PSK_Policy>();
         const auto creds = std::make_shared<DTLS_PSK_Credentials>();

         std::vector<uint8_t> c2s;
         std::vector<uint8_t> client_recv;
         // This client is expected to fail, so do not fail the test on its alert.
         Test::Result ignored_alerts("ignored");
         const auto client_callbacks = std::make_shared<DTLS_Test_Callbacks>(ignored_alerts, c2s, client_recv);
         Botan::TLS::Client client(client_callbacks,
                                   std::make_shared<Botan::TLS::Session_Manager_Noop>(),
                                   creds,
                                   policy,
                                   rng,
                                   Botan::TLS::Server_Information("localhost"),
                                   Botan::TLS::Protocol_Version::DTLS_V12);

         const size_t first_client_hello = c2s.size();
         result.test_is_true("client sent an initial ClientHello", first_client_hello > 0);

         const std::optional<size_t> max_hvr = policy->dtls_maximum_hello_verify_requests();
         if(!result.test_is_true("policy bounds HelloVerifyRequests", max_hvr.has_value())) {
            return result;
         }
         const size_t limit = max_hvr.value();

         size_t answered = 0;
         size_t emitted = 0;
         for(size_t i = 0; i != limit + 20; ++i) {
            // Body of a HelloVerifyRequest: version, then a cookie.
            std::vector<uint8_t> body = {0xFE, 0xFD, 0x08};
            body.insert(body.end(), 8, static_cast<uint8_t>(i));

            const auto forged = unprotected_dtls_record(
               Botan::TLS::Record_Type::Handshake,
               1000 + i,
               dtls_handshake_message(Botan::TLS::Handshake_Type::HelloVerifyRequest, static_cast<uint16_t>(i), body));
            c2s.clear();
            try {
               client.received_data(forged.data(), forged.size());
            } catch(const Botan::TLS::TLS_Exception&) {
               break;
            }
            if(!c2s.empty()) {
               answered += 1;
               emitted += c2s.size();
            }
         }

         result.test_sz_eq("client answered at most the configured number", answered, limit);
         result.test_is_true("client abandoned the handshake", client.is_closed());
         result.test_is_true("outbound traffic stayed bounded", emitted <= limit * 2 * first_client_hello);

         return result;
      }

      // A record carrying the cookie-bearing ClientHello followed by a stale copy
      // of the original must not abort the handshake: delivering the duplicate
      // first makes the real ClientHello look like trailing data.
      static Test::Result test_coalesced_stale_client_hello_does_not_abort() {
         Test::Result result("DTLS ClientHello packed with a stale duplicate completes");

         auto rng = Test::new_shared_rng("dtls-core-coalesced-stale-client-hello");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         const std::vector<uint8_t> client_hello_1 = c2s;
         deliver(result, "client hello 1", c2s, server);
         deliver(result, "hello verify request", s2c, client);
         if(!result.test_is_true("cookie-bearing client hello was produced", !c2s.empty())) {
            return result;
         }
         const std::vector<uint8_t> client_hello_2 = c2s;
         c2s.clear();
         s2c.clear();

         const auto coalesced = coalesce_dtls_records(client_hello_2, client_hello_1);
         deliver_copy(result, "cookie client hello packed with the stale one", coalesced, server);

         if(!result.test_is_true("server answered the cookie-bearing ClientHello", !s2c.empty())) {
            return result;
         }
         result.test_is_true("server response is the handshake flight",
                             contains_dtls_handshake_type(s2c, Botan::TLS::Handshake_Type::ServerHello));
         result.test_is_false("server did not close the connection", server.is_closed());

         deliver(result, "server handshake flight", s2c, client);
         deliver(result, "client final flight", c2s, server);
         deliver(result, "server final flight", s2c, client);

         result.test_is_true("client became active", client.is_active());
         result.test_is_true("server became active", server.is_active());

         return result;
      }

      // ClientHellos that never validate must not permanently advance the pending
      // cookie exchange's handshake sequence numbers, which would make every
      // fresh handshake starting at message_seq 0 look like a stale duplicate.
      // Needs no epoch-zero restart: this is the ordinary initial handshake.
      static Test::Result test_unvalidated_client_hellos_do_not_lock_out_a_server() {
         Test::Result result("DTLS repeated unvalidated ClientHellos do not lock out a server");

         auto rng = Test::new_shared_rng("dtls-core-cookie-lockout");
         auto policy = std::make_shared<DTLS_PSK_Policy>();
         auto creds = std::make_shared<DTLS_PSK_Credentials>();
         auto server_sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);

         std::vector<uint8_t> s2c;
         std::vector<uint8_t> server_recv;
         auto server_callbacks = std::make_shared<DTLS_Test_Callbacks>(result, s2c, server_recv);
         Botan::TLS::Server server(server_callbacks, server_sessions, creds, policy, rng, true);

         std::vector<uint8_t> c2s;
         std::vector<uint8_t> client_recv;
         auto client_callbacks = std::make_shared<DTLS_Test_Callbacks>(result, c2s, client_recv);
         Botan::TLS::Client client(client_callbacks,
                                   std::make_shared<Botan::TLS::Session_Manager_Noop>(),
                                   creds,
                                   policy,
                                   rng,
                                   Botan::TLS::Server_Information("localhost"),
                                   Botan::TLS::Protocol_Version::DTLS_V12);

         // The client's initial ClientHello carries no cookie, so replaying it
         // is enough to make the server answer with a HelloVerifyRequest.
         const std::vector<uint8_t> client_hello = c2s;
         c2s.clear();

         constexpr size_t dtls_header_len = 13;
         if(!result.test_is_true("captured a ClientHello", client_hello.size() > dtls_header_len + 6)) {
            return result;
         }

         auto with_message_seq = [&](uint16_t seq) {
            auto record = client_hello;
            record[dtls_header_len + 4] = static_cast<uint8_t>(seq >> 8);
            record[dtls_header_len + 5] = static_cast<uint8_t>(seq);
            return record;
         };

         for(uint16_t seq = 0; seq != 2; ++seq) {
            s2c.clear();
            const auto spoofed = with_message_seq(seq);
            deliver_copy(result, "unvalidated client hello", spoofed, server);
            result.test_is_true("server answered with HelloVerifyRequest",
                                contains_dtls_handshake_type(s2c, Botan::TLS::Handshake_Type::HelloVerifyRequest));
         }
         s2c.clear();

         // The genuine client now handshakes on the same association.
         deliver_copy(result, "genuine client hello", client_hello, server);
         deliver(result, "hello verify request", s2c, client);
         deliver(result, "cookie-bearing client hello", c2s, server);
         deliver(result, "server handshake flight", s2c, client);
         deliver(result, "client final flight", c2s, server);
         deliver(result, "server final flight", s2c, client);

         result.test_is_true("client became active", client.is_active());
         result.test_is_true("server became active", server.is_active());

         return result;
      }

      // A bare 12-byte header claiming a zero-length ClientHello is not a
      // ClientHello and must not touch a pending cookie exchange.
      static Test::Result test_short_client_hello_does_not_discard_cookie_state() {
         Test::Result result("DTLS undersized ClientHello header during cookie exchange");

         auto rng = Test::new_shared_rng("dtls-core-short-ch-cookie-state");
         auto policy = std::make_shared<DTLS_PSK_Policy>();
         auto creds = std::make_shared<DTLS_PSK_Credentials>();

         std::vector<uint8_t> c2s;
         std::vector<uint8_t> s2c;
         std::vector<uint8_t> client_recv;
         std::vector<uint8_t> server_recv;

         auto server_callbacks = std::make_shared<DTLS_Test_Callbacks>(result, s2c, server_recv);
         auto client_callbacks = std::make_shared<DTLS_Test_Callbacks>(result, c2s, client_recv);

         Botan::TLS::Server server(
            server_callbacks, std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng), creds, policy, rng, true);
         Botan::TLS::Client client(client_callbacks,
                                   std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng),
                                   creds,
                                   policy,
                                   rng,
                                   Botan::TLS::Server_Information("localhost"),
                                   Botan::TLS::Protocol_Version::DTLS_V12);

         // Drive the server into a cookie exchange: it has answered with a
         // HelloVerifyRequest and is waiting for the cookie to come back.
         deliver(result, "client hello 1", c2s, server);
         deliver(result, "hello verify request", s2c, client);

         // A bare header at message_seq 0, declaring length 0.
         std::array<uint8_t, 12> header = {};
         header[0] = static_cast<uint8_t>(Botan::TLS::Handshake_Type::ClientHello);
         const auto forged = unprotected_dtls_record(Botan::TLS::Record_Type::Handshake, 9, header);
         result.test_no_throw("undersized ClientHello header is ignored",
                              [&] { server.received_data(forged.data(), forged.size()); });

         // If it had discarded the cookie state, the cookie-bearing ClientHello
         // at message_seq 1 would be out of sequence for a fresh one and the
         // handshake would stall here.
         deliver(result, "client hello 2", c2s, server);
         deliver(result, "server handshake flight", s2c, client);
         deliver(result, "client final flight", c2s, server);
         deliver(result, "server final flight", s2c, client);
         result.test_is_true("handshake still completed", client.is_active() && server.is_active());

         return result;
      }

      // Poll the retransmission timer forward until the handshake gives up.
      static bool run_out_the_clock(DTLS_Test_Callbacks& cb, Botan::TLS::Channel& channel) {
         for(int i = 0; i < 200; ++i) {
            cb.advance_clock_ms(50);
            try {
               channel.timeout_check();
            } catch(const Botan::TLS::TLS_Exception&) {
               return true;
            }
         }
         return false;
      }

      // Reaching the retransmission limit left the expired timer and its IO
      // installed, so every later timeout check threw again from unchanged
      // state and renegotiate() could never start another attempt.
      static Test::Result test_timed_out_initial_handshake_closes_the_channel() {
         Test::Result result("DTLS unanswered handshake closes the channel");

         const auto rng = Test::new_shared_rng("dtls-core-timeout-abandon");
         auto assoc = make_association(result, rng, dtls_policy_with_max_retransmissions(2));
         auto& client = *assoc->client;

         // Nothing is ever delivered to the server, so the client retransmits
         // until its budget is spent.
         result.test_is_true("initial handshake gave up", run_out_the_clock(*assoc->client_cb, client));
         result.test_is_true("channel is closed", client.is_closed());
         result.test_no_throw("later polls are quiet", [&] { client.timeout_check(); });

         return result;
      }

      // A renegotiation that dies before any ChangeCipherSpec leaves the
      // established association intact, and another attempt can be made.
      static Test::Result test_timed_out_renegotiation_keeps_the_association() {
         Test::Result result("DTLS timed out renegotiation keeps the association");

         const auto rng = Test::new_shared_rng("dtls-core-timeout-abandon-reneg");
         auto assoc = make_association(result, rng, dtls_policy_with_max_retransmissions(2));
         auto& client = *assoc->client;
         auto& c2s = assoc->c2s;

         if(!complete_dtls_handshake(result, *assoc)) {
            return result;
         }

         client.renegotiate(true);
         c2s.clear();  // the renegotiation ClientHello never arrives

         result.test_is_true("renegotiation gave up", run_out_the_clock(*assoc->client_cb, client));
         result.test_is_true("association survived", client.is_active());
         result.test_is_false("channel not closed", client.is_closed());

         result.test_no_throw("another renegotiation can start", [&] { client.renegotiate(true); });
         result.test_is_true("it emitted a ClientHello", !c2s.empty());

         return result;
      }

      // A bare handshake header declaring a zero-length message reassembles
      // completely, so it is not rejected by add_record; it fails later, when
      // the message is parsed or offered to the state machine. That route
      // reached the same teardown until the guard was widened to cover
      // delivery. The client is the exposed side: its pending IO has received
      // nothing, so the stale-epoch check cannot help it.
      static Test::Result test_forged_epoch0_message_during_renegotiation() {
         Test::Result result("DTLS forged epoch-zero message during renegotiation");

         const auto rng = Test::new_shared_rng("dtls-core-forged-epoch0-message");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         const auto& server_recv = assoc->server_recv;

         if(!complete_dtls_handshake(result, *assoc)) {
            return result;
         }

         result.test_no_throw("client starts renegotiation", [&] { client.renegotiate(true); });

         // Drop the ClientHello. The client's pending IO has now received
         // nothing at all, which is the state it spends the renegotiation in.
         c2s.clear();

         // ServerHello and Certificate: the first fails in the message parser,
         // the second in the state machine. Each carries the message_seq the
         // pending IO is waiting for, so each reaches dispatch.
         const std::array<uint8_t, 2> forged_types = {0x02, 0x0B};

         for(size_t i = 0; i != forged_types.size(); ++i) {
            std::array<uint8_t, 12> header = {};
            header[0] = forged_types[i];          // msg_type
            header[5] = static_cast<uint8_t>(i);  // message_seq, in sequence
                                                  // msg_len, fragment_offset, fragment_length all zero
            const auto forged = unprotected_dtls_record(Botan::TLS::Record_Type::Handshake, 9 + i, header);

            result.test_no_throw("forged epoch-zero message is absorbed",
                                 [&] { client.received_data(forged.data(), forged.size()); });
            result.test_is_true("client remains active", client.is_active());
            result.test_is_false("client did not close", client.is_closed());
            result.test_is_true("client said nothing in reply", c2s.empty());
         }

         // The association still carries data under the established epoch. The
         // pending renegotiation may not survive being desynchronized this way,
         // but nothing unauthenticated may destroy what is already running.
         client.send("still alive");
         result.test_is_true("client can still write", !c2s.empty());
         deliver(result, "application data after the forgery", c2s, server);
         result.test_is_true("server received it", server_recv.size() == 11);

         return result;
      }

      // Plaintext epoch-zero application data is dropped before the pending
      // handshake application data gate ever sees it, on either side of a
      // renegotiation. Regression test for a review claim that it could reach
      // the gate and fatally close the association.
      static Test::Result test_forged_epoch0_appdata_during_renegotiation() {
         Test::Result result("DTLS forged epoch-zero application data during renegotiation");

         const auto rng = Test::new_shared_rng("dtls-core-forged-epoch0-appdata");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;
         const auto& client_recv = assoc->client_recv;
         const auto& server_recv = assoc->server_recv;

         if(!complete_dtls_handshake(result, *assoc)) {
            return result;
         }

         // Both sides sit mid-renegotiation: the server has the ClientHello,
         // the client's pending IO has received nothing at all.
         result.test_no_throw("client starts renegotiation", [&] { client.renegotiate(true); });
         deliver(result, "renegotiation client hello", c2s, server);
         s2c.clear();  // hold back the server's renegotiation flight

         const std::vector<uint8_t> payload = {0xDE, 0xAD, 0xBE, 0xEF};
         const auto forged = unprotected_dtls_record(Botan::TLS::Record_Type::ApplicationData, 50, payload);

         result.test_no_throw("client absorbs the forged record",
                              [&] { client.received_data(forged.data(), forged.size()); });
         result.test_is_true("client remains active", client.is_active());
         result.test_is_true("client said nothing in reply", c2s.empty());
         result.test_is_true("client delivered nothing to the application", client_recv.empty());

         result.test_no_throw("server absorbs the forged record",
                              [&] { server.received_data(forged.data(), forged.size()); });
         result.test_is_true("server remains active", server.is_active());
         result.test_is_true("server said nothing in reply", s2c.empty());
         result.test_is_true("server delivered nothing to the application", server_recv.empty());

         // The association still carries data under the established epoch.
         client.send("still alive");
         result.test_is_true("client can still write", !c2s.empty());
         deliver(result, "application data after the forgery", c2s, server);
         result.test_is_true("server received it", server_recv.size() == 11);

         return result;
      }

      // A single forged epoch-zero record must not tear down an established
      // association while a handshake is pending, whether it is malformed at the
      // record layer or only once the new handshake IO reassembles it.
      static Test::Result test_forged_epoch0_record_during_renegotiation() {
         Test::Result result("DTLS forged epoch-zero record during renegotiation");

         const auto rng = Test::new_shared_rng("dtls-core-forged-epoch0-reneg");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         if(!complete_dtls_handshake(result, *assoc)) {
            return result;
         }

         result.test_no_throw("client starts renegotiation", [&] { client.renegotiate(true); });
         deliver(result, "renegotiation client hello", c2s, server);

         // Hold the server's renegotiation flight back so that anything it emits
         // in response to the forged records below is visible on its own.
         std::vector<uint8_t> renegotiation_flight;
         std::swap(renegotiation_flight, s2c);
         result.test_is_true("server produced a renegotiation flight", !renegotiation_flight.empty());

         // A ChangeCipherSpec payload must be 0x01, so this one is malformed.
         const std::vector<uint8_t> bad_ccs_body = {0x02};
         const auto bad_ccs = unprotected_dtls_record(Botan::TLS::Record_Type::ChangeCipherSpec, 7, bad_ccs_body);
         result.test_no_throw("forged epoch-zero CCS is ignored",
                              [&] { server.received_data(bad_ccs.data(), bad_ccs.size()); });
         result.test_is_true("server remains active", server.is_active());
         result.test_is_false("server did not close", server.is_closed());
         result.test_is_true("server said nothing in reply", s2c.empty());

         // A malformed handshake fragment must be equally harmless.
         std::array<uint8_t, 12> bogus_handshake = {};
         bogus_handshake[0] = 0xFF;
         const auto forged_handshake = unprotected_dtls_record(Botan::TLS::Record_Type::Handshake, 8, bogus_handshake);
         result.test_no_throw("forged epoch-zero handshake record is ignored",
                              [&] { server.received_data(forged_handshake.data(), forged_handshake.size()); });
         result.test_is_true("server still active", server.is_active());

         // The renegotiation itself survived and can still complete.
         deliver_copy(result, "renegotiation server flight", renegotiation_flight, client);
         deliver(result, "renegotiation client final flight", c2s, server);
         deliver(result, "renegotiation server final flight", s2c, client);
         result.test_is_true("client active after renegotiation", client.is_active());
         result.test_is_true("server active after renegotiation", server.is_active());

         return result;
      }

      // RFC 6347 4.2.4: "Implementations MUST either discard or buffer all
      // application data packets for the new epoch until they have received the
      // Finished message for that epoch." Ordinary reordering produces exactly
      // that whenever a peer writes immediately after activating, so it must not
      // be fatal either.
      static Test::Result test_app_data_reordered_before_finished_is_discarded() {
         Test::Result result("DTLS application data ahead of Finished is discarded");

         const auto rng = Test::new_shared_rng("dtls-core-appdata-before-finished");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;
         auto& client_recv = assoc->client_recv;

         deliver(result, "client hello 1", c2s, server);
         deliver(result, "hello verify request", s2c, client);
         deliver(result, "client hello 2", c2s, server);
         deliver(result, "server handshake flight", s2c, client);
         deliver(result, "client final flight", c2s, server);
         result.test_is_true("server became active", server.is_active());
         result.test_is_false("client is still waiting for Finished", client.is_active());

         // The server writes as soon as it activates, which is ordinary practice
         // from tls_session_activated().
         const std::vector<uint8_t> app_data = {0xAA, 0xBB, 0xCC};
         result.test_no_throw("server sends application data", [&] { server.send(app_data); });

         // Reorder so the application data overtakes the Finished.
         std::vector<uint8_t> ccs;
         std::vector<uint8_t> finished;
         std::vector<uint8_t> application;
         if(!split_first_dtls_record(result, s2c, ccs, finished)) {
            return result;
         }
         std::vector<uint8_t> remainder;
         if(!split_first_dtls_record(result, finished, remainder, application)) {
            return result;
         }
         finished = std::move(remainder);
         s2c.clear();

         deliver_copy(result, "change cipher spec", ccs, client);
         result.test_no_throw("application data ahead of Finished is not fatal",
                              [&] { client.received_data(application.data(), application.size()); });
         result.test_is_false("client did not close", client.is_closed());
         result.test_is_true("nothing was delivered to the application", client_recv.empty());

         // The handshake still completes, and traffic flows afterwards.
         deliver_copy(result, "finished", finished, client);
         result.test_is_true("client became active", client.is_active());

         client_recv.clear();
         result.test_no_throw("server sends again", [&] { server.send(app_data); });
         deliver(result, "application data after activation", s2c, client);
         result.test_bin_eq("delivered once the handshake completed", client_recv, app_data);

         return result;
      }

      // RFC 6347 4.1 keeps the previous epoch usable, so a peer that keeps
      // writing during a renegotiation must still be heard.
      static Test::Result test_old_epoch_app_data_during_renegotiation() {
         Test::Result result("DTLS old-epoch application data during renegotiation");

         const auto rng = Test::new_shared_rng("dtls-core-appdata-old-epoch");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         const auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;
         auto& client_recv = assoc->client_recv;

         if(!complete_dtls_handshake(result, *assoc)) {
            return result;
         }

         // Server writes under the established epoch, held back.
         s2c.clear();
         const std::vector<uint8_t> app_data = {0x44, 0x55};
         result.test_no_throw("server sends application data", [&] { server.send(app_data); });
         std::vector<uint8_t> old_epoch_data;
         std::swap(old_epoch_data, s2c);

         // The client opens a renegotiation, so it has a pending handshake.
         result.test_no_throw("client starts renegotiation", [&] { client.renegotiate(true); });
         result.test_is_true("client emitted a renegotiation ClientHello", !c2s.empty());

         client_recv.clear();
         result.test_no_throw("old-epoch application data is accepted",
                              [&] { client.received_data(old_epoch_data.data(), old_epoch_data.size()); });
         result.test_bin_eq("delivered to the application", client_recv, app_data);
         result.test_is_true("client remains active", client.is_active());
         result.test_is_false("client did not close", client.is_closed());

         return result;
      }

      static Test::Result test_duplicate_server_flight_defers_to_timer() {
         Test::Result result("DTLS duplicate server flight defers replay to timer");

         const auto rng = Test::new_shared_rng("dtls-core-retransmitted-server-flight");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         deliver(result, "client hello 1", c2s, server);
         deliver(result, "hello verify request", s2c, client);
         deliver(result, "client hello 2", c2s, server);
         deliver(result, "server handshake flight", s2c, client);
         if(!result.test_is_true("client final flight was produced", !c2s.empty())) {
            return result;
         }
         c2s.clear();  // simulate losing the client's response flight

         fire_retransmission_timer(result, *assoc->server_cb, server, s2c);

         std::vector<uint8_t> first_server_record;
         std::vector<uint8_t> remaining_server_records;
         if(!split_first_dtls_record(result, s2c, first_server_record, remaining_server_records)) {
            return result;
         }
         s2c.clear();

         result.test_is_true(
            "first retransmitted server record is ServerHello",
            contains_dtls_handshake_type(first_server_record, Botan::TLS::Handshake_Type::ServerHello));
         result.test_is_true(
            "remaining retransmitted records include ServerHelloDone",
            contains_dtls_handshake_type(remaining_server_records, Botan::TLS::Handshake_Type::ServerHelloDone));

         deliver_copy(result, "retransmitted ServerHello record", first_server_record, client);
         result.test_is_true("non-terminal record does not replay client flight", c2s.empty());

         deliver_copy(result, "rest of retransmitted server flight", remaining_server_records, client);
         result.test_is_true("duplicated server flight does not immediately replay client flight", c2s.empty());

         // A pending handshake deliberately does not take RFC 6347 4.2.4's
         // "read retransmit" exit; see process_previous_handshake_fragment for
         // why reordering makes that unsafe. The flight is still recoverable
         // from the local timer.
         fire_retransmission_timer(result, *assoc->client_cb, client, c2s);
         result.test_is_true("client timer replays the lost response flight", !c2s.empty());

         return result;
      }

      // A forged pre-cookie fragment must not poison the reassembly slot the
      // genuine ClientHello needs, which would close the channel before any
      // cookie was ever validated.
      static Test::Result test_partial_client_hello_during_cookie_exchange() {
         Test::Result result("DTLS partial ClientHello during cookie exchange");

         auto rng = Test::new_shared_rng("dtls-core-partial-ch-cookie-state");
         auto policy = std::make_shared<DTLS_PSK_Policy>();
         auto creds = std::make_shared<DTLS_PSK_Credentials>();

         std::vector<uint8_t> c2s;
         std::vector<uint8_t> s2c;
         std::vector<uint8_t> client_recv;
         std::vector<uint8_t> server_recv;

         auto server_callbacks = std::make_shared<DTLS_Test_Callbacks>(result, s2c, server_recv);
         auto client_callbacks = std::make_shared<DTLS_Test_Callbacks>(result, c2s, client_recv);

         Botan::TLS::Server server(
            server_callbacks, std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng), creds, policy, rng, true);
         Botan::TLS::Client client(client_callbacks,
                                   std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng),
                                   creds,
                                   policy,
                                   rng,
                                   Botan::TLS::Server_Information("localhost"),
                                   Botan::TLS::Protocol_Version::DTLS_V12);

         // The server has answered with a HelloVerifyRequest and is waiting for
         // the cookie-bearing ClientHello at message_seq 1.
         deliver(result, "client hello 1", c2s, server);
         deliver(result, "hello verify request", s2c, client);

         // The first byte of some ClientHello at message_seq 0, declaring 100 bytes.
         const std::vector<uint8_t> partial = {static_cast<uint8_t>(Botan::TLS::Handshake_Type::ClientHello),
                                               0x00,
                                               0x00,
                                               0x64,  // msg_len 100
                                               0x00,
                                               0x00,  // message_seq 0
                                               0x00,
                                               0x00,
                                               0x00,  // fragment_offset 0
                                               0x00,
                                               0x00,
                                               0x01,  // fragment_length 1
                                               0xAA};
         const auto forged = unprotected_dtls_record(Botan::TLS::Record_Type::Handshake, 9, partial);
         result.test_no_throw("partial ClientHello is accepted quietly",
                              [&] { server.received_data(forged.data(), forged.size()); });
         result.test_is_true("no reply to the partial ClientHello", s2c.empty());

         // The exchange in progress is unaffected by it.
         deliver(result, "client hello 2", c2s, server);
         deliver(result, "server handshake flight", s2c, client);
         deliver(result, "client final flight", c2s, server);
         deliver(result, "server final flight", s2c, client);
         result.test_is_true("handshake still completed", client.is_active() && server.is_active());

         return result;
      }

      static Test::Result test_pre_cookie_fragment_does_not_poison_a_handshake() {
         Test::Result result("DTLS pre-cookie fragment does not poison a handshake");

         auto rng = Test::new_shared_rng("dtls-core-pre-cookie-poison");
         auto policy = std::make_shared<DTLS_PSK_Policy>();
         auto creds = std::make_shared<DTLS_PSK_Credentials>();
         auto server_sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);

         std::vector<uint8_t> s2c;
         std::vector<uint8_t> server_recv;
         auto server_callbacks = std::make_shared<DTLS_Test_Callbacks>(result, s2c, server_recv);
         Botan::TLS::Server server(server_callbacks, server_sessions, creds, policy, rng, true);

         std::vector<uint8_t> c2s;
         std::vector<uint8_t> client_recv;
         auto client_callbacks = std::make_shared<DTLS_Test_Callbacks>(result, c2s, client_recv);
         Botan::TLS::Client client(client_callbacks,
                                   std::make_shared<Botan::TLS::Session_Manager_Noop>(),
                                   creds,
                                   policy,
                                   rng,
                                   Botan::TLS::Server_Information("localhost"),
                                   Botan::TLS::Protocol_Version::DTLS_V12);

         // One byte at a high offset of a ClientHello declaring 64 KiB, so the
         // declared length conflicts with any real ClientHello.
         std::vector<uint8_t> poison = {static_cast<uint8_t>(Botan::TLS::Handshake_Type::ClientHello),
                                        0x01,
                                        0x00,
                                        0x00,  // msg_len 65536
                                        0x00,
                                        0x00,  // message_seq 0
                                        0x00,
                                        0xFF,
                                        0xFF,  // fragment_offset 65535
                                        0x00,
                                        0x00,
                                        0x01,  // fragment_length 1
                                        0xAA};
         const auto poison_record = unprotected_dtls_record(Botan::TLS::Record_Type::Handshake, 1, poison);

         result.test_no_throw("poison fragment is accepted quietly",
                              [&] { server.received_data(poison_record.data(), poison_record.size()); });
         result.test_is_true("no reply to the poison fragment", s2c.empty());

         // The genuine handshake must still complete.
         deliver(result, "client hello 1", c2s, server);
         result.test_is_false("server did not close", server.is_closed());
         result.test_is_true("server answered with HelloVerifyRequest",
                             contains_dtls_handshake_type(s2c, Botan::TLS::Handshake_Type::HelloVerifyRequest));

         deliver(result, "hello verify request", s2c, client);
         deliver(result, "client hello 2", c2s, server);
         deliver(result, "server handshake flight", s2c, client);
         deliver(result, "client final flight", c2s, server);
         deliver(result, "server final flight", s2c, client);

         result.test_is_true("client became active", client.is_active());
         result.test_is_true("server became active", server.is_active());

         return result;
      }

      static Test::Result test_lost_server_final_flight_retransmits() {
         Test::Result result("DTLS lost server final flight retransmits");

         const auto rng = Test::new_shared_rng("dtls-core-lost-server-final");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         deliver(result, "client hello 1", c2s, server);
         deliver(result, "hello verify request", s2c, client);
         deliver(result, "client hello 2", c2s, server);
         deliver(result, "server handshake flight", s2c, client);
         deliver(result, "client final flight", c2s, server);

         result.test_is_true("server became active", server.is_active());
         result.test_is_false("client is waiting for server final flight", client.is_active());
         if(!result.test_is_true("server final flight was produced", !s2c.empty())) {
            return result;
         }

         std::vector<uint8_t> delayed_ccs;
         std::vector<uint8_t> delayed_finished;
         if(!split_first_dtls_record(result, s2c, delayed_ccs, delayed_finished)) {
            return result;
         }
         s2c.clear();  // simulate delaying the original server final flight

         result.test_is_false("finished server has no proactive retransmission timer",
                              server.next_retransmission_timeout().has_value());
         fire_retransmission_timer(result, *assoc->client_cb, client, c2s);
         deliver(result, "retransmitted client final flight", c2s, server);
         deliver(result, "retransmitted server final flight", s2c, client);

         result.test_is_true("client became active", client.is_active());
         result.test_is_false("active client has no retransmission timer",
                              client.next_retransmission_timeout().has_value());

         // The original Finished may arrive after the retransmitted flight
         // activated the client. It has an unseen DTLS record sequence number
         // but an old handshake message_seq and must be discarded silently.
         deliver(result, "delayed original server Finished", delayed_finished, client);
         result.test_is_true("client remains active after delayed Finished", client.is_active());
         result.test_is_true("client does not respond to delayed Finished", c2s.empty());

         return result;
      }

      static Test::Result test_stale_client_hello_does_not_replace_active_handshake() {
         Test::Result result("DTLS stale ClientHello after server activation");

         const auto rng = Test::new_shared_rng("dtls-core-stale-client-hello");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         deliver(result, "client hello 1", c2s, server);
         deliver(result, "hello verify request", s2c, client);
         const auto cookie_client_hello = c2s;
         deliver(result, "client hello 2", c2s, server);
         deliver(result, "server handshake flight", s2c, client);
         deliver(result, "client final flight", c2s, server);

         result.test_is_true("server became active", server.is_active());
         result.test_is_false("client is waiting for server final flight", client.is_active());
         s2c.clear();  // simulate losing the server final flight

         // A delayed retransmission of the cookie-bearing ClientHello belongs
         // to the completed handshake. Its cookie is as valid as ever, but it
         // was not issued on this association, which is the only kind the
         // server takes for a client that lost the association and is starting
         // over (RFC 6347 4.2.8).
         //
         // It is answered like any ClientHello that arrives on an association,
         // with a HelloVerifyRequest, and not with the final flight. Once the
         // server has completed, the peer's last flight is the one ending in
         // its Finished, so a peer still retransmitting a ClientHello cannot be
         // asking for the final flight. Answering with that would also let a
         // replayed epoch-zero record pull a flight out of the server without
         // limit.
         deliver_copy(result, "stale client hello 2", cookie_client_hello, server);
         result.test_is_true("server remains active", server.is_active());
         result.test_sz_eq("stale ClientHello is not a restart", assoc->server_cb->peer_restarts(), 0);
         result.test_is_true("stale ClientHello draws a HelloVerifyRequest and nothing else",
                             dtls_handshake_types(s2c) == std::vector<Botan::TLS::Handshake_Type>{
                                                             Botan::TLS::Handshake_Type::HelloVerifyRequest});

         // Which means nothing to a client that far into its handshake
         deliver(result, "HelloVerifyRequest for the stale ClientHello", s2c, client);
         result.test_is_true("client sends nothing in return", c2s.empty());

         // Recovery still works: the client's own retransmitted final flight is
         // what asks for the server's final flight, and it is authenticated.
         fire_retransmission_timer(result, *assoc->client_cb, client, c2s);
         deliver(result, "retransmitted client final flight", c2s, server);
         result.test_is_true("client final flight still receives a response", !s2c.empty());
         deliver(result, "server final flight", s2c, client);
         result.test_is_true("client became active", client.is_active());

         return result;
      }

      static Test::Result test_cookie_lifetime_in_a_text_policy() {
         Test::Result result("DTLS cookie lifetime in a text policy");

         using std::chrono::seconds;

         const auto lifetime_under = [](std::string_view text) {
            return Botan::TLS::Text_Policy(text).dtls_cookie_lifetime();
         };

         result.test_is_true("the default when not set", lifetime_under("") == seconds(60));
         result.test_is_true("given in seconds", lifetime_under("dtls_cookie_lifetime = 5") == seconds(5));
         result.test_is_true("zero is a lifetime too", lifetime_under("dtls_cookie_lifetime = 0") == seconds(0));
         result.test_is_false("none for no expiry", lifetime_under("dtls_cookie_lifetime = none").has_value());

         return result;
      }

      static Test::Result test_retransmitted_final_flight_then_application_data(bool expect_resumption) {
         Test::Result result(expect_resumption ? "DTLS resumed handshake accepts app data"
                                               : "DTLS final flight retransmit before app data");

         const auto rng = Test::new_shared_rng(expect_resumption ? "dtls-core-resumption" : "dtls-core-full");
         const auto policy = std::make_shared<DTLS_PSK_Policy>();
         const auto creds = std::make_shared<DTLS_PSK_Credentials>();
         const auto client_sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);
         const auto server_sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);

         if(expect_resumption) {
            run_handshake(result, rng, policy, creds, client_sessions, server_sessions, false);
         }

         return run_handshake(result, rng, policy, creds, client_sessions, server_sessions, expect_resumption);
      }

      static Test::Result test_resumed_client_final_flight_retransmits_after_activation() {
         Test::Result result("DTLS resumed client final flight retransmits after activation");

         const auto rng = Test::new_shared_rng("dtls-core-resumed-client-active");
         const auto policy = std::make_shared<DTLS_PSK_Policy>();
         const auto creds = std::make_shared<DTLS_PSK_Credentials>();
         const auto client_sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);
         const auto server_sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);

         run_handshake(result, rng, policy, creds, client_sessions, server_sessions, false);

         std::vector<uint8_t> c2s;
         std::vector<uint8_t> s2c;
         std::vector<uint8_t> client_recv;
         std::vector<uint8_t> server_recv;

         const auto server_callbacks = std::make_shared<DTLS_Test_Callbacks>(result, s2c, server_recv);
         const auto client_callbacks = std::make_shared<DTLS_Test_Callbacks>(result, c2s, client_recv);

         Botan::TLS::Server server(server_callbacks, server_sessions, creds, policy, rng, true);
         Botan::TLS::Client client(client_callbacks,
                                   client_sessions,
                                   creds,
                                   policy,
                                   rng,
                                   Botan::TLS::Server_Information("localhost"),
                                   Botan::TLS::Protocol_Version::DTLS_V12);

         deliver(result, "resumed client hello 1", c2s, server);
         deliver(result, "resumed hello verify request", s2c, client);
         deliver(result, "resumed client hello 2", c2s, server);
         deliver(result, "resumed server handshake flight", s2c, client);

         result.test_is_true("client is active after resumed server flight", client.is_active());
         result.test_is_false("server is still waiting for client final flight", server.is_active());
         if(!result.test_is_true("client final flight was produced", !c2s.empty())) {
            return result;
         }

         std::vector<uint8_t> discarded_ccs;
         std::vector<uint8_t> delayed_finished;
         if(!split_first_dtls_record(result, c2s, discarded_ccs, delayed_finished)) {
            return result;
         }
         c2s.clear();  // simulate delaying the original client final flight

         result.test_is_false("finished client has no proactive retransmission timer",
                              client.next_retransmission_timeout().has_value());
         fire_retransmission_timer(result, *server_callbacks, server, s2c);
         deliver(result, "retransmitted resumed server flight", s2c, client);
         deliver(result, "retransmitted resumed client final flight", c2s, server);

         result.test_is_true("server became active from retransmitted client final flight", server.is_active());

         // As in the full handshake, a delayed copy of the original terminal
         // Finished must not turn normal DTLS reordering into a fatal alert.
         deliver(result, "delayed original client Finished", delayed_finished, server);
         result.test_is_true("server remains active after delayed Finished", server.is_active());
         result.test_is_true("server does not respond to delayed Finished", s2c.empty());

         const std::vector<uint8_t> app_data = {0xB0, 0x7A, 0x11};
         result.test_no_throw("server sends application data after completing resumed handshake",
                              [&] { server.send(app_data); });
         deliver(result, "server application data", s2c, client);
         result.test_bin_eq("client received server application data", client_recv, app_data);

         return result;
      }

      static Test::Result test_reordered_retransmitted_final_flight() {
         Test::Result result("DTLS reordered retransmitted final flight");

         const auto rng = Test::new_shared_rng("dtls-core-reordered-retransmitted-final");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         deliver(result, "client hello 1", c2s, server);
         deliver(result, "hello verify request", s2c, client);
         deliver(result, "client hello 2", c2s, server);
         deliver(result, "server handshake flight", s2c, client);
         deliver(result, "client final flight", c2s, server);

         result.test_is_true("server became active", server.is_active());
         result.test_is_false("client is waiting for server final flight", client.is_active());
         s2c.clear();  // simulate losing the server's last flight

         fire_retransmission_timer(result, *assoc->client_cb, client, c2s);

         std::vector<uint8_t> client_key_exchange;
         std::vector<uint8_t> ccs_and_finished;
         if(!split_first_dtls_record(result, c2s, client_key_exchange, ccs_and_finished)) {
            return result;
         }

         std::vector<uint8_t> ccs;
         std::vector<uint8_t> finished;
         if(!split_first_dtls_record(result, ccs_and_finished, ccs, finished)) {
            return result;
         }
         c2s.clear();

         result.test_is_true(
            "first retransmitted record is ClientKeyExchange",
            contains_dtls_handshake_type(client_key_exchange, Botan::TLS::Handshake_Type::ClientKeyExchange));
         result.test_is_true("second retransmitted record is CCS",
                             contains_dtls_record_type(ccs, Botan::TLS::Record_Type::ChangeCipherSpec));
         result.test_is_true("third retransmitted record is Finished",
                             contains_dtls_record_type(finished, Botan::TLS::Record_Type::Handshake));

         deliver_copy(result, "retransmitted ClientKeyExchange", client_key_exchange, server);
         result.test_is_true("non-terminal retransmitted record produces no response", s2c.empty());

         deliver_copy(result, "retransmitted Finished before CCS", finished, server);
         result.test_is_true("partial retransmitted flight produces no response", s2c.empty());

         deliver_copy(result, "retransmitted CCS after Finished", ccs, server);
         result.test_is_true("complete reordered flight retransmits server flight", !s2c.empty());

         return result;
      }

      static Test::Result test_renegotiation(bool server_initiated) {
         Test::Result result(server_initiated ? "DTLS server-initiated renegotiation"
                                              : "DTLS client-initiated renegotiation");

         const auto rng = Test::new_shared_rng(server_initiated ? "dtls-core-server-renegotiation"
                                                                : "dtls-core-client-renegotiation");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         complete_dtls_handshake(result, *assoc);

         if(server_initiated) {
            result.test_no_throw("server requests renegotiation", [&] { server.renegotiate(true); });
            deliver(result, "hello request", s2c, client);
         } else {
            result.test_no_throw("client requests renegotiation", [&] { client.renegotiate(true); });
         }

         // A renegotiation ClientHello is already protected under the active
         // epoch. Replaying it must not infer a preceding CCS merely because
         // the cached handshake message has a non-zero epoch.
         c2s.clear();  // simulate losing the renegotiation ClientHello
         fire_retransmission_timer(result, *assoc->client_cb, client, c2s);
         result.test_is_false("retransmitted renegotiation ClientHello does not include CCS",
                              contains_dtls_record_type(c2s, Botan::TLS::Record_Type::ChangeCipherSpec));
         deliver(result, "renegotiation client hello", c2s, server);
         deliver(result, "renegotiation server handshake flight", s2c, client);
         deliver(result, "renegotiation client final flight", c2s, server);
         deliver(result, "renegotiation server final flight", s2c, client);

         result.test_is_true("client remains active after renegotiation", client.is_active());
         result.test_is_true("server remains active after renegotiation", server.is_active());
         result.test_is_false("finished client has no proactive retransmission timer",
                              client.next_retransmission_timeout().has_value());
         result.test_is_false("finished server has no proactive retransmission timer",
                              server.next_retransmission_timeout().has_value());

         return result;
      }

      static Test::Result test_empty_old_handshake_fragment_does_not_retransmit() {
         Test::Result result("DTLS empty old handshake fragment does not retransmit");

         const auto rng = Test::new_shared_rng("dtls-core-empty-old-fragment");
         auto assoc = make_association(result, rng);
         const auto& client = *assoc->client;
         auto& server = *assoc->server;
         const auto& s2c = assoc->s2c;

         complete_dtls_handshake(result, *assoc);

         result.test_is_true("client became active", client.is_active());
         result.test_is_true("server became active", server.is_active());

         const auto empty_fragment = empty_dtls_handshake_fragment(Botan::TLS::Handshake_Type::Finished, 12, 0);

         result.test_no_throw("empty old fragment is ignored",
                              [&] { server.received_data(empty_fragment.data(), empty_fragment.size()); });
         result.test_is_true("server did not retransmit final flight", s2c.empty());

         return result;
      }

      static Test::Result test_spoofed_epoch0_records_do_not_abort_or_poison_retransmission() {
         Test::Result result("DTLS spoofed epoch 0 records do not abort or poison retransmission");

         const auto rng = Test::new_shared_rng("dtls-core-spoofed-epoch0");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         deliver(result, "client hello 1", c2s, server);
         deliver(result, "hello verify request", s2c, client);
         deliver(result, "client hello 2", c2s, server);
         deliver(result, "server handshake flight", s2c, client);
         deliver(result, "client final flight", c2s, server);

         result.test_is_true("server became active", server.is_active());
         result.test_is_false("client is waiting for server final flight", client.is_active());
         s2c.clear();  // simulate losing the server's final flight

         const std::array<uint8_t, 2> fatal_alert = {2, 40};
         const auto spoofed_alert =
            unprotected_dtls_record(Botan::TLS::Record_Type::Alert, 0x0000FFFFFFFFFFFF, fatal_alert);
         result.test_no_throw("spoofed epoch 0 fatal alert is ignored",
                              [&] { server.received_data(spoofed_alert.data(), spoofed_alert.size()); });
         result.test_is_true("server remains active after spoofed alert", server.is_active());
         result.test_is_true("server does not respond to spoofed alert", s2c.empty());

         std::array<uint8_t, 12> invalid_handshake = {};
         invalid_handshake[0] = 0xFF;
         const auto spoofed_handshake =
            unprotected_dtls_record(Botan::TLS::Record_Type::Handshake, 0x0000FFFFFFFFFFFE, invalid_handshake);
         result.test_no_throw("invalid epoch 0 handshake is ignored",
                              [&] { server.received_data(spoofed_handshake.data(), spoofed_handshake.size()); });
         result.test_is_true("server remains active after invalid handshake", server.is_active());
         result.test_is_true("server does not respond to invalid handshake", s2c.empty());

         fire_retransmission_timer(result, *assoc->client_cb, client, c2s);
         deliver(result, "genuine client final flight retransmit", c2s, server);
         result.test_is_true("server retransmits final flight", !s2c.empty());
         deliver(result, "retransmitted server final flight", s2c, client);

         result.test_is_true("client became active", client.is_active());
         result.test_is_true("server remains active", server.is_active());

         return result;
      }

      // A forged epoch-0 partial Finished fragment, planted at the peer's
      // Finished message_seq, parks in the retransmission reassembly slot. When
      // the peer later retransmits its genuine, authenticated (epoch 1) final
      // flight, the buffered forgery must not turn the header mismatch into a
      // teardown of the established association: the higher, unforgeable epoch
      // supersedes the planted fragment instead of throwing.
      static Test::Result test_forged_epoch0_partial_finished_does_not_destroy_association() {
         Test::Result result("DTLS forged epoch 0 partial Finished does not destroy an active association");

         auto rng = Test::new_shared_rng("dtls-core-epoch0-partial-finished");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         deliver(result, "client hello 1", c2s, server);
         deliver(result, "hello verify request", s2c, client);
         deliver(result, "client hello 2", c2s, server);
         deliver(result, "server handshake flight", s2c, client);
         deliver(result, "client final flight", c2s, server);

         result.test_is_true("server became active", server.is_active());
         s2c.clear();  // simulate losing the server's final flight

         // The client's Finished is its fourth handshake message, at message_seq
         // 3 (ClientHello, cookie ClientHello, ClientKeyExchange, Finished). Plant
         // a one-byte epoch-0 fragment of a 12-byte Finished in that slot. Being
         // epoch 0 it is unauthenticated and does not advance the replay window,
         // so it cannot be more than a forgery.
         const std::array<uint8_t, 1> partial_finished = {0x00};
         const auto forged = unprotected_dtls_record(
            Botan::TLS::Record_Type::Handshake,
            0x0000FFFFFFFFFFFE,
            dtls_handshake_fragment(Botan::TLS::Handshake_Type::Finished, 12, 3, 0, partial_finished));
         result.test_no_throw("epoch 0 partial Finished is absorbed",
                              [&] { server.received_data(forged.data(), forged.size()); });
         result.test_is_true("server remains active after the forgery", server.is_active());

         // The genuine client retransmits its final flight, its Finished under
         // epoch 1. Before the fix this collided with the planted fragment and
         // the resulting throw, keyed to the authenticated record, was not
         // absorbed and tore the association down.
         fire_retransmission_timer(result, *assoc->client_cb, client, c2s);
         result.test_no_throw("genuine retransmitted final flight is accepted", [&] {
            std::vector<uint8_t> in;
            std::swap(c2s, in);
            server.received_data(in.data(), in.size());
         });
         result.test_is_true("server survives the retransmission", server.is_active());
         result.test_is_false("server did not close", server.is_closed());

         deliver(result, "retransmitted server final flight", s2c, client);
         result.test_is_true("client became active", client.is_active());
         result.test_is_true("server remains active", server.is_active());

         return result;
      }

      // A bare 12-byte header declaring a zero-length body is not a real message
      // of a type that has no empty encoding. Parked at a future message_seq of
      // a handshake past the cookie exchange, it must not reassemble into a
      // "complete" message that is never replaced and so silently displaces the
      // genuine message that later arrives at that slot. (A wrong message at the
      // sequence actually expected is a different matter: that is a protocol
      // error and is correctly rejected, as BoGo's WrongMessageType tests check.)
      static Test::Result test_forged_zero_length_message_does_not_displace_genuine() {
         Test::Result result("DTLS forged zero-length handshake message does not displace the genuine one");

         auto rng = Test::new_shared_rng("dtls-core-zero-length-forgery");
         auto assoc = make_association(result, rng);
         auto& client = *assoc->client;
         auto& server = *assoc->server;
         auto& c2s = assoc->c2s;
         auto& s2c = assoc->s2c;

         deliver(result, "client hello 1", c2s, server);
         deliver(result, "hello verify request", s2c, client);
         deliver(result, "client hello 2", c2s, server);
         deliver(result, "server handshake flight", s2c, client);

         // The server has committed to the handshake and is waiting for the
         // client's ClientKeyExchange at message_seq 2, with its Finished to
         // follow at message_seq 3. Capture the client's genuine final flight.
         if(!result.test_is_true("client produced its final flight", !c2s.empty())) {
            return result;
         }
         const std::vector<uint8_t> client_final_flight = c2s;
         c2s.clear();

         // Park a zero-length forgery in the future Finished slot. Before the fix
         // it reassembled as a "complete" Finished, and the genuine Finished
         // arriving there was then discarded as a duplicate of a complete slot.
         const auto forged =
            unprotected_dtls_record(Botan::TLS::Record_Type::Handshake,
                                    0x0000FFFFFFFFFFFE,
                                    dtls_handshake_fragment(Botan::TLS::Handshake_Type::Finished, 0, 3, 0, {}));
         result.test_no_throw("zero-length Finished forgery is accepted quietly",
                              [&] { server.received_data(forged.data(), forged.size()); });
         result.test_is_false("server did not close on the forgery", server.is_closed());

         // The genuine client final flight must still complete the handshake:
         // epoch-0 forgeries do not advance the replay window, so its records are
         // not shut out, and the forged slot must not have displaced its Finished.
         deliver_copy(result, "genuine client final flight", client_final_flight, server);
         deliver(result, "server final flight", s2c, client);
         result.test_is_true("handshake completed", client.is_active() && server.is_active());

         return result;
      }

      static Test::Result test_resumed_final_flight_and_app_data_in_one_receive() {
         Test::Result result("DTLS resumed final flight and app data in one receive");

         const auto rng = Test::new_shared_rng("dtls-core-resumed-final-and-app-data");
         const auto policy = std::make_shared<DTLS_PSK_Policy>();
         const auto creds = std::make_shared<DTLS_PSK_Credentials>();
         const auto client_sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);
         const auto server_sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);

         run_handshake(result, rng, policy, creds, client_sessions, server_sessions, false);

         std::vector<uint8_t> c2s;
         std::vector<uint8_t> s2c;
         std::vector<uint8_t> client_recv;
         std::vector<uint8_t> server_recv;

         const auto server_callbacks = std::make_shared<DTLS_Test_Callbacks>(result, s2c, server_recv);
         const auto client_callbacks = std::make_shared<DTLS_Test_Callbacks>(result, c2s, client_recv);

         Botan::TLS::Server server(server_callbacks, server_sessions, creds, policy, rng, true);
         Botan::TLS::Client client(client_callbacks,
                                   client_sessions,
                                   creds,
                                   policy,
                                   rng,
                                   Botan::TLS::Server_Information("localhost"),
                                   Botan::TLS::Protocol_Version::DTLS_V12);

         deliver(result, "resumed client hello 1", c2s, server);
         deliver(result, "resumed hello verify request", s2c, client);
         deliver(result, "resumed client hello 2", c2s, server);
         deliver(result, "resumed server handshake flight", s2c, client);

         result.test_is_true("client is active after resumed server flight", client.is_active());
         result.test_is_false("server is still waiting for client final flight", server.is_active());
         if(!result.test_is_true("client final flight was produced", !c2s.empty())) {
            return result;
         }

         const std::vector<uint8_t> app_data = {0x47, 0x82, 0x01};
         result.test_no_throw("client sends application data before server processes final flight",
                              [&] { client.send(app_data); });

         deliver(result, "resumed client final flight and application data", c2s, server);

         result.test_is_true("server became active", server.is_active());
         result.test_bin_eq("server received client application data", server_recv, app_data);

         return result;
      }

      // GH #4782: a resuming client that writes as soon as it activates can have
      // its final flight reordered on the wire, so that the server sees
      // Finished, application data, ChangeCipherSpec, application data. The
      // records ahead of the ChangeCipherSpec cannot be decrypted yet and are
      // dropped (RFC 6347 4.1 permits discarding), the application data behind
      // it must not be fatal (RFC 6347 4.2.4), and the handshake completes once
      // the server's retransmitted flight prompts the client to replay its own.
      static Test::Result test_resumed_final_flight_reordered_around_app_data() {
         Test::Result result("DTLS resumed final flight reordered around application data");

         const auto rng = Test::new_shared_rng("dtls-core-resumed-reordered-final-flight");
         const auto policy = std::make_shared<DTLS_PSK_Policy>();
         const auto creds = std::make_shared<DTLS_PSK_Credentials>();
         const auto client_sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);
         const auto server_sessions = std::make_shared<Botan::TLS::Session_Manager_In_Memory>(rng);

         run_handshake(result, rng, policy, creds, client_sessions, server_sessions, false);

         std::vector<uint8_t> c2s;
         std::vector<uint8_t> s2c;
         std::vector<uint8_t> client_recv;
         std::vector<uint8_t> server_recv;

         const auto server_callbacks = std::make_shared<DTLS_Test_Callbacks>(result, s2c, server_recv);
         const auto client_callbacks = std::make_shared<DTLS_Test_Callbacks>(result, c2s, client_recv);

         Botan::TLS::Server server(server_callbacks, server_sessions, creds, policy, rng, true);
         Botan::TLS::Client client(client_callbacks,
                                   client_sessions,
                                   creds,
                                   policy,
                                   rng,
                                   Botan::TLS::Server_Information("localhost"),
                                   Botan::TLS::Protocol_Version::DTLS_V12);

         deliver(result, "resumed client hello 1", c2s, server);
         deliver(result, "resumed hello verify request", s2c, client);
         deliver(result, "resumed client hello 2", c2s, server);
         deliver(result, "resumed server handshake flight", s2c, client);

         result.test_is_true("client is active after resumed server flight", client.is_active());
         result.test_is_false("server is still waiting for client final flight", server.is_active());
         if(!result.test_is_true("client final flight was produced", !c2s.empty())) {
            return result;
         }

         // Two writes straight after activation, as from tls_session_activated()
         const std::vector<uint8_t> early_data = {0x47, 0x82, 0x01};
         result.test_no_throw("client sends application data before the server has its final flight", [&] {
            client.send(early_data);
            client.send(early_data);
         });

         std::vector<uint8_t> ccs;
         std::vector<uint8_t> finished;
         std::vector<uint8_t> first_app_data;
         std::vector<uint8_t> second_app_data;
         std::vector<uint8_t> after_ccs;
         std::vector<uint8_t> after_finished;
         if(!split_first_dtls_record(result, c2s, ccs, after_ccs) ||
            !split_first_dtls_record(result, after_ccs, finished, after_finished) ||
            !split_first_dtls_record(result, after_finished, first_app_data, second_app_data)) {
            return result;
         }
         c2s.clear();

         result.test_is_true("first record is ChangeCipherSpec",
                             contains_dtls_record_type(ccs, Botan::TLS::Record_Type::ChangeCipherSpec));
         result.test_is_true("second record is Finished",
                             contains_dtls_record_type(finished, Botan::TLS::Record_Type::Handshake));
         result.test_is_true("third record is application data",
                             contains_dtls_record_type(first_app_data, Botan::TLS::Record_Type::ApplicationData));
         result.test_sz_eq("fourth record is the last", dtls_record_types(second_app_data).size(), 1);
         result.test_is_true("fourth record is application data",
                             contains_dtls_record_type(second_app_data, Botan::TLS::Record_Type::ApplicationData));

         // The order the server observed in the report
         deliver_copy(result, "Finished ahead of ChangeCipherSpec", finished, server);
         result.test_is_false("server cannot complete on a Finished it has no keys for", server.is_active());
         deliver_copy(result, "application data ahead of ChangeCipherSpec", first_app_data, server);
         deliver_copy(result, "ChangeCipherSpec", ccs, server);
         deliver_copy(result, "application data between ChangeCipherSpec and Finished", second_app_data, server);

         result.test_is_false("server did not close", server.is_closed());
         result.test_is_false("server is still waiting for Finished", server.is_active());
         result.test_is_true("server sent nothing in response", s2c.empty());
         result.test_is_true("nothing reached the server application", server_recv.empty());

         // The server's timer retransmits its flight, which prompts the already
         // active client to replay its final flight.
         fire_retransmission_timer(result, *server_callbacks, server, s2c);
         deliver(result, "retransmitted resumed server flight", s2c, client);
         result.test_is_true("client replayed ChangeCipherSpec",
                             contains_dtls_record_type(c2s, Botan::TLS::Record_Type::ChangeCipherSpec));
         result.test_is_true("client replayed Finished",
                             contains_dtls_record_type(c2s, Botan::TLS::Record_Type::Handshake));
         deliver(result, "replayed client final flight", c2s, server);

         result.test_is_true("server became active", server.is_active());
         result.test_is_true("server completed a resumption",
                             server_callbacks->session_was_resumption().value_or(false));
         result.test_is_true("discarded application data stayed discarded", server_recv.empty());

         const std::vector<uint8_t> app_data = {0x47, 0x82, 0x02};
         result.test_no_throw("client sends application data after recovery", [&] { client.send(app_data); });
         deliver(result, "client application data after recovery", c2s, server);
         result.test_bin_eq("server received only the post-recovery write", server_recv, app_data);

         result.test_no_throw("server sends application data", [&] { server.send(app_data); });
         deliver(result, "server application data", s2c, client);
         result.test_bin_eq("client received server application data", client_recv, app_data);

         return result;
      }

      static Test::Result run_handshake(Test::Result& result,
                                        const std::shared_ptr<Botan::RandomNumberGenerator>& rng,
                                        const std::shared_ptr<Botan::TLS::Policy>& policy,
                                        const std::shared_ptr<Botan::Credentials_Manager>& creds,
                                        const std::shared_ptr<Botan::TLS::Session_Manager>& client_sessions,
                                        const std::shared_ptr<Botan::TLS::Session_Manager>& server_sessions,
                                        bool expect_resumption) {
         std::vector<uint8_t> c2s;
         std::vector<uint8_t> s2c;
         std::vector<uint8_t> client_recv;
         std::vector<uint8_t> server_recv;

         const auto server_callbacks = std::make_shared<DTLS_Test_Callbacks>(result, s2c, server_recv);
         const auto client_callbacks = std::make_shared<DTLS_Test_Callbacks>(result, c2s, client_recv);

         Botan::TLS::Server server(server_callbacks, server_sessions, creds, policy, rng, true);
         Botan::TLS::Client client(client_callbacks,
                                   client_sessions,
                                   creds,
                                   policy,
                                   rng,
                                   Botan::TLS::Server_Information("localhost"),
                                   Botan::TLS::Protocol_Version::DTLS_V12);

         deliver(result, "client hello 1", c2s, server);
         deliver(result, "hello verify request", s2c, client);
         deliver(result, "client hello 2", c2s, server);
         deliver(result, "server handshake flight", s2c, client);

         // For a full handshake this is the client's final flight. The server's
         // response is intentionally withheld to make the client retransmit it with
         // fresh DTLS record sequence numbers, matching the scenario in #2498.
         deliver(result, "client final flight", c2s, server);
         result.test_is_true("server became active", server.is_active());

         if(expect_resumption) {
            result.test_is_true("client became active during resumed handshake", client.is_active());
         } else {
            if(!result.test_is_true("server final flight is pending", !s2c.empty())) {
               return result;
            }

            fire_retransmission_timer(result, *client_callbacks, client, c2s);
            deliver(result, "client final flight retransmit", c2s, server);

            deliver(result, "server final flight", s2c, client);
         }

         result.test_is_true("client became active", client.is_active());

         if(client_callbacks->session_was_resumption().has_value()) {
            result.test_bool_eq(
               "client resumption state", client_callbacks->session_was_resumption().value(), expect_resumption);
         }
         if(server_callbacks->session_was_resumption().has_value()) {
            result.test_bool_eq(
               "server resumption state", server_callbacks->session_was_resumption().value(), expect_resumption);
         }

         const std::vector<uint8_t> app_data = {0xD7, 0x15, 0xA9};
         result.test_no_throw("client sends application data after retransmitted final flight",
                              [&] { client.send(app_data); });
         deliver(result, "application data", c2s, server);
         result.test_bin_eq("server received application data", server_recv, app_data);

         return result;
      }

   public:
      std::vector<Test::Result> run() override {
         return {test_timeout_check_paces_retransmissions(),
                 test_retransmitted_epoch_transition_flight_includes_ccs(),
                 test_lost_hello_verify_request_retransmits(),
                 test_duplicate_hello_verify_request_is_tolerated(),
                 test_stale_cookie_produces_fresh_hello_verify_request("outlived the cookie secret"),
                 test_stale_cookie_produces_fresh_hello_verify_request("expired"),
                 test_partial_server_flight_does_not_advance_client(),
                 test_lost_server_flight_retransmits(),
                 test_duplicate_server_flight_defers_to_timer(),
                 test_hello_request_during_handshake_is_ignored(),
                 test_coalesced_stale_client_hello_does_not_abort(),
                 test_unvalidated_client_hellos_do_not_lock_out_a_server(),
                 test_short_client_hello_does_not_discard_cookie_state(),
                 test_partial_client_hello_during_cookie_exchange(),
                 test_forged_epoch0_record_during_renegotiation(),
                 test_forged_epoch0_message_during_renegotiation(),
                 test_forged_epoch0_appdata_during_renegotiation(),
                 test_no_renegotiation_before_ccs_is_accepted(),
                 test_no_renegotiation_after_ccs_ends_the_association(),
                 test_hello_verify_request_flood_is_bounded(),
                 test_timed_out_initial_handshake_closes_the_channel(),
                 test_timed_out_renegotiation_keeps_the_association(),
                 test_pre_cookie_fragment_does_not_poison_a_handshake(),
                 test_app_data_reordered_before_finished_is_discarded(),
                 test_old_epoch_app_data_during_renegotiation(),
                 test_lost_server_final_flight_retransmits(),
                 test_stale_client_hello_does_not_replace_active_handshake(),
                 test_cookie_lifetime_in_a_text_policy(),
                 test_reordered_retransmitted_final_flight(),
                 test_empty_old_handshake_fragment_does_not_retransmit(),
                 test_spoofed_epoch0_records_do_not_abort_or_poison_retransmission(),
                 test_forged_epoch0_partial_finished_does_not_destroy_association(),
                 test_forged_zero_length_message_does_not_displace_genuine(),
                 test_retransmitted_final_flight_then_application_data(false),
                 test_retransmitted_final_flight_then_application_data(true),
                 test_resumed_client_final_flight_retransmits_after_activation(),
                 test_resumed_final_flight_and_app_data_in_one_receive(),
                 test_resumed_final_flight_reordered_around_app_data(),
                 test_renegotiation(false),
                 test_renegotiation(true)};
      }
};

BOTAN_REGISTER_TEST("tls", "tls_dtls_core_regressions", DTLS_Core_Regression_Tests);

// Records that are invalid for any reason are silently discarded without
// affecting the rest of the datagram (RFC 6347 4.1.2.7)
class DTLS_Record_Validation_Test final : public Test {
   private:
      static Test::Result server_hello_lacks_downgrade_sentinel(
         const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         Test::Result result("DTLS 1.2 ServerHello random has no TLS 1.3 downgrade sentinel");

         auto assoc = make_association(result, rng);
         deliver(result, "client hello 1", assoc->c2s, *assoc->server);
         deliver(result, "hello verify request", assoc->s2c, *assoc->client);
         deliver(result, "client hello 2", assoc->c2s, *assoc->server);

         // record header (13) || handshake header (12) || version (2) || random (32)
         const size_t random_end = 13 + 12 + 2 + 32;
         if(result.test_sz_gte("server flight size", assoc->s2c.size(), random_end)) {
            result.test_sz_eq("first record is a ServerHello", assoc->s2c[13], 2);
            const std::vector<uint8_t> downgrade_tls12 = {0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01};
            const std::vector<uint8_t> random_tail(assoc->s2c.begin() + random_end - 8,
                                                   assoc->s2c.begin() + random_end);
            result.test_bin_ne("random does not end with DOWNGRADE_TLS12", random_tail, downgrade_tls12);
         }

         return result;
      }

      static Test::Result unknown_record_type_is_ignored(const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         Test::Result result("DTLS record of unknown type is ignored during the handshake");

         auto assoc = make_association(result, rng);
         deliver(result, "client hello 1", assoc->c2s, *assoc->server);
         deliver(result, "hello verify request", assoc->s2c, *assoc->client);

         const std::vector<uint8_t> garbage = {0x01, 0x02, 0x03};
         // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
         const auto record = unprotected_dtls_record(static_cast<Botan::TLS::Record_Type>(0xFF), 1000, garbage);
         result.test_no_throw("unknown record type", [&] { assoc->server->received_data(record); });
         result.test_is_true("nothing sent in response", assoc->s2c.empty());

         result.test_is_true("handshake completes", assoc->pump());
         return result;
      }

      static Test::Result empty_protected_record_is_ignored(const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         Test::Result result("DTLS empty record at a protected epoch is ignored");

         auto assoc = make_association(result, rng);
         if(!result.test_is_true("handshake", assoc->pump())) {
            return result;
         }

         const uint64_t epoch1_sequence = (uint64_t(1) << 48) | 1000;
         const auto record = unprotected_dtls_record(Botan::TLS::Record_Type::ApplicationData, epoch1_sequence, {});
         result.test_no_throw("empty record", [&] { assoc->server->received_data(record); });
         result.test_is_true("server still active", assoc->server->is_active());

         const std::vector<uint8_t> ping = {0x50, 0x49, 0x4E, 0x47};
         assoc->client->send(ping);
         deliver(result, "application data", assoc->c2s, *assoc->server);
         result.test_bin_eq("application data received", assoc->server_recv, ping);
         return result;
      }

      static Test::Result valid_record_after_invalid_record(const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         Test::Result result("DTLS valid record after an invalid one in the same datagram");

         auto assoc = make_association(result, rng);
         if(!result.test_is_true("handshake", assoc->pump())) {
            return result;
         }

         const std::vector<uint8_t> ping = {0x50, 0x49, 0x4E, 0x47};
         assoc->client->send(ping);

         // A copy of the record with a corrupted tag precedes the real one
         std::vector<uint8_t> datagram = assoc->c2s;
         datagram.back() ^= 0x01;
         datagram.insert(datagram.end(), assoc->c2s.begin(), assoc->c2s.end());
         assoc->c2s.clear();

         result.test_no_throw("datagram", [&] { assoc->server->received_data(datagram); });
         result.test_bin_eq("application data received", assoc->server_recv, ping);
         result.test_is_true("server still active", assoc->server->is_active());
         return result;
      }

   public:
      std::vector<Test::Result> run() override {
         const auto rng = Test::new_shared_rng(this->test_name());

         return {server_hello_lacks_downgrade_sentinel(rng),
                 unknown_record_type_is_ignored(rng),
                 empty_protected_record_is_ignored(rng),
                 valid_record_after_invalid_record(rng)};
      }
};

BOTAN_REGISTER_TEST("tls", "tls_dtls_record_validation", DTLS_Record_Validation_Test);

/*
RFC 6347 4.2.8: a client that has lost an association begins a new handshake
from the same address and port. Where the policy allows, the server answers the
ClientHello with a cookie exchange conducted without disturbing the
association. Once the client completes it the server reports that through
Callbacks::tls_dtls_peer_restarted, handing over the record with the
ClientHello, and abandons the association unless the callback keeps it. The
application carries on with a new server.

Which ClientHellos end an association, how the records of the exchange are
numbered and what the new server makes of the one handed to it are tested with
plzn, in src/tests/data/plzn/dtls12_peer_restart.plzn. The tests here are of
what the application sees of the server it replaced, of a restart whose
prerequisites come and go while the association is up, and of exchanges that
plzn has no way to put together.
*/

// The sequence number, epoch included, of the first DTLS record in a buffer
uint64_t dtls_record_sequence(std::span<const uint8_t> records) {
   if(records.size() < 13) {
      throw Test_Error("Not a DTLS record");
   }

   uint64_t sequence = 0;
   for(size_t i = 0; i != 8; ++i) {
      sequence = (sequence << 8) | records[3 + i];
   }
   return sequence;
}

// message_seq of the handshake message the first DTLS record in a buffer
// begins with
uint16_t dtls_message_sequence(std::span<const uint8_t> records) {
   if(records.size() < 13 + 12 ||
      static_cast<Botan::TLS::Record_Type>(records[0]) != Botan::TLS::Record_Type::Handshake) {
      throw Test_Error("Not a DTLS handshake record");
   }

   return static_cast<uint16_t>((static_cast<uint16_t>(records[13 + 4]) << 8) | records[13 + 5]);
}

// The peer of an association after it lost its state: another client for the
// same server, with the buffers it writes into.
struct DTLS_Restarted_Client final {
      // NOLINTBEGIN(misc-non-private-member-variables-in-classes)
      std::vector<uint8_t> c2s;
      std::vector<uint8_t> recv;
      std::shared_ptr<DTLS_Test_Callbacks> cb;
      std::unique_ptr<Botan::TLS::Client> client;
      // NOLINTEND(misc-non-private-member-variables-in-classes)
};

// By default the client keeps no sessions, so that it begins a full handshake.
std::unique_ptr<DTLS_Restarted_Client> make_restarted_client(
   Test::Result& result,
   const DTLS_Association& assoc,
   std::shared_ptr<Botan::TLS::Session_Manager> sessions = nullptr) {
   auto again = std::make_unique<DTLS_Restarted_Client>();

   if(!sessions) {
      sessions = std::make_shared<Botan::TLS::Session_Manager_Noop>();
   }

   again->cb = std::make_shared<DTLS_Test_Callbacks>(result, again->c2s, again->recv);
   again->client = make_dtls_client(again->cb, sessions, assoc.creds, assoc.client_policy, assoc.rng);

   return again;
}

// What an application does once received_data() has returned on a server that
// reported a restart: put a new server in its place and hand that the record.
// A test can withhold the record to see the client's retransmission do the job
// instead. Returns the server that was replaced.
std::unique_ptr<Botan::TLS::Server> replace_restarted_server(Test::Result& result,
                                                             DTLS_Association& assoc,
                                                             bool hand_over_client_hello = true) {
   auto replaced = std::move(assoc.server);

   assoc.server = make_dtls_server(assoc.server_cb, assoc.server_sessions, assoc.creds, assoc.server_policy, assoc.rng);

   if(hand_over_client_hello) {
      const auto record = assoc.server_cb->restart_record();
      result.test_no_throw("replacement server takes up the ClientHello", [&] { assoc.server->received_data(record); });
   }

   return replaced;
}

// Take a restarting client through the cookie exchange with the server of an
// established association, up to the point where that server gives up the
// association.
bool restart_association(Test::Result& result, DTLS_Association& assoc, DTLS_Restarted_Client& again) {
   const size_t restarts_before = assoc.server_cb->peer_restarts();

   assoc.s2c.clear();
   deliver(result, "restart ClientHello", again.c2s, *assoc.server);
   deliver(result, "restart HelloVerifyRequest", assoc.s2c, *again.client);
   deliver(result, "restart ClientHello with cookie", again.c2s, *assoc.server);

   return result.test_sz_eq("server reported the restart", assoc.server_cb->peer_restarts(), restarts_before + 1) &&
          result.test_is_true("server closed", assoc.server->is_closed());
}

bool complete_restarted_handshake(DTLS_Association& assoc, DTLS_Restarted_Client& again) {
   return pump_records(again.c2s, *assoc.server, assoc.s2c, *again.client, [&] {
      return again.client->is_active() && assoc.server->is_active();
   });
}

// A record holding a whole ClientHello, with one bit of the MAC in its cookie
// changed
std::vector<uint8_t> with_damaged_cookie(std::vector<uint8_t> record) {
   constexpr size_t session_id_length_at = 13 + 12 + 2 + 32;

   if(record.size() <= session_id_length_at) {
      throw Test_Error("Not a ClientHello record");
   }

   const size_t cookie_length_at = session_id_length_at + 1 + record[session_id_length_at];

   if(record.size() <= cookie_length_at || record[cookie_length_at] == 0 ||
      record.size() <= cookie_length_at + record[cookie_length_at]) {
      throw Test_Error("ClientHello carries no cookie");
   }

   record[cookie_length_at + record[cookie_length_at]] ^= 0x01;
   return record;
}

// Whether a buffer of DTLS 1.2 records holds an unprotected one, which is what
// an application keeping an association through a restart routes by
bool has_unprotected_dtls_record(std::span<const uint8_t> records) {
   while(records.size() >= 13) {
      if(records[3] == 0 && records[4] == 0) {
         return true;
      }
      const size_t length = (static_cast<size_t>(records[11]) << 8) | records[12];
      records = records.subspan(std::min(records.size(), 13 + length));
   }
   return false;
}

// The credentials of a client that is not the peer: a PSK the server does not
// have
class DTLS_Other_PSK_Credentials final : public Botan::Credentials_Manager {
   public:
      Botan::SymmetricKey psk(const std::string& type,
                              const std::string& context,
                              const std::string& /*identity*/) override {
         if(type == "tls-client" && context == "localhost") {
            return Botan::SymmetricKey("0F0E0D0C0B0A09080706050403020100");
         }

         throw Test_Error("No PSK set for " + type + "/" + context);
      }
};

// A server put beside one whose association outlasted a restart, with buffers
// of its own so that a test can tell which of the two did what
struct DTLS_Successor_Server final {
      // NOLINTBEGIN(misc-non-private-member-variables-in-classes)
      std::vector<uint8_t> s2c;
      std::vector<uint8_t> recv;
      std::shared_ptr<DTLS_Test_Callbacks> cb;
      std::unique_ptr<Botan::TLS::Server> server;
      // NOLINTEND(misc-non-private-member-variables-in-classes)
};

std::unique_ptr<DTLS_Successor_Server> make_successor_server(Test::Result& result, const DTLS_Association& assoc) {
   auto successor = std::make_unique<DTLS_Successor_Server>();
   successor->cb = std::make_shared<DTLS_Test_Callbacks>(result, successor->s2c, successor->recv);
   successor->server =
      make_dtls_server(successor->cb, assoc.server_sessions, assoc.creds, assoc.server_policy, assoc.rng);
   return successor;
}

// What arrives from the peer's address while there are two servers for it,
// divided as an application might: anything with an unprotected record in it
// goes to the new server alone, the rest to both
void route_to_both_servers(Test::Result& result,
                           const std::string& label,
                           std::vector<uint8_t>& from_peer,
                           Botan::TLS::Server& old_server,
                           Botan::TLS::Server& new_server) {
   if(!result.test_is_true(label + " has data", !from_peer.empty())) {
      return;
   }

   std::vector<uint8_t> input;
   std::swap(input, from_peer);

   if(!has_unprotected_dtls_record(input)) {
      result.test_no_throw(label + " to the old server", [&] { old_server.received_data(input); });
   }
   result.test_no_throw(label + " to the new server", [&] { new_server.received_data(input); });
}

// Or given whole to both, leaving the servers to sort it out
void send_to_both_servers(Test::Result& result,
                          const std::string& label,
                          std::vector<uint8_t>& from_peer,
                          Botan::TLS::Server& old_server,
                          Botan::TLS::Server& new_server) {
   if(!result.test_is_true(label + " has data", !from_peer.empty())) {
      return;
   }

   std::vector<uint8_t> input;
   std::swap(input, from_peer);

   result.test_no_throw(label + " to the old server", [&] { old_server.received_data(input); });
   result.test_no_throw(label + " to the new server", [&] { new_server.received_data(input); });
}

class DTLS_Peer_Restart_Tests final : public Test {
   private:
      static Test::Result test_restart_replaces_the_association() {
         Test::Result result("DTLS peer restart replaces the association");

         const auto rng = Test::new_shared_rng("dtls-peer-restart");
         auto assoc = make_association(result, rng);

         if(!result.test_is_true("first association established", assoc->pump())) {
            return result;
         }

         auto again = make_restarted_client(result, *assoc);
         const auto client_hello_1 = again->c2s;

         // A ClientHello without a cookie is answered and otherwise changes nothing
         assoc->s2c.clear();
         deliver(result, "restart ClientHello", again->c2s, *assoc->server);
         result.test_is_true("association is still active", assoc->both_active());
         result.test_sz_eq("no restart reported yet", assoc->server_cb->peer_restarts(), 0);

         // The ClientHello with the cookie ends the association
         deliver(result, "restart HelloVerifyRequest", assoc->s2c, *again->client);
         const auto client_hello_2 = again->c2s;
         deliver(result, "restart ClientHello with cookie", again->c2s, *assoc->server);

         result.test_sz_eq("restart reported", assoc->server_cb->peer_restarts(), 1);
         result.test_bin_eq("with the record holding the ClientHello as it arrived",
                            assoc->server_cb->restart_record(),
                            client_hello_2);
         result.test_is_true("server is closed", assoc->server->is_closed());
         result.test_is_false("server is no longer active", assoc->server->is_active());
         result.test_is_false("server kept nothing of the association", assoc->server->is_handshake_complete());
         result.test_is_true("server sent nothing in giving up the association", assoc->s2c.empty());
         result.test_sz_eq("no alert was reported", assoc->server_cb->alerts_received(), 0);

         auto replaced = replace_restarted_server(result, *assoc);

         result.test_is_true("new association established", complete_restarted_handshake(*assoc, *again));
         result.test_sz_eq("the server side established two sessions", assoc->server_cb->sessions_established(), 2);

         const std::vector<uint8_t> to_server(16, 0xC2);
         const std::vector<uint8_t> to_client(16, 0x66);
         again->client->send(to_server);
         assoc->server->send(to_client);
         result.test_is_true("application data flows on the new association",
                             pump_records(again->c2s, *assoc->server, assoc->s2c, *again->client, [&] {
                                return assoc->server_recv == to_server && again->recv == to_client;
                             }));
         assoc->server_recv.clear();

         // The original client does not know any of this happened. What it
         // sends means nothing to either server.
         const std::vector<uint8_t> ping(16, 0xC1);
         assoc->client->send(ping);
         const auto stale = assoc->c2s;
         assoc->c2s.clear();

         result.test_no_throw("replaced server ignores stale traffic", [&] { replaced->received_data(stale); });
         result.test_no_throw("replaced server ignores a further ClientHello",
                              [&] { replaced->received_data(client_hello_1); });
         result.test_is_true("replaced server stays silent", assoc->s2c.empty());
         result.test_throws<Botan::Invalid_State>("replaced server cannot send", [&] { replaced->send(ping); });
         result.test_throws<Botan::Invalid_State>("replaced server exports no key material",
                                                  [&] { replaced->key_material_export("test label", "", 32); });

         result.test_no_throw("new server ignores stale traffic", [&] { assoc->server->received_data(stale); });
         result.test_is_true("new server delivers none of it", assoc->server_recv.empty());
         result.test_is_true("new association is unaffected", assoc->server->is_active());

         return result;
      }

      // Off unless the policy says otherwise, and off without the means to
      // conduct a cookie exchange. In each case a ClientHello is ignored, even
      // one returning a cookie the association would be given up on.
      static Test::Result test_restart_unavailable(const std::string& why) {
         Test::Result result("DTLS peer restart unavailable: " + why);

         const auto rng = Test::new_shared_rng("dtls-peer-restart-unavailable-" + why);

         const bool by_policy = (why == "policy");
         const bool no_identity = (why == "no peer identity");
         const bool no_secret = (why == "no cookie secret");

         if(!by_policy && !no_identity && !no_secret) {
            throw Test_Error("Unknown reason for a restart to be unavailable");
         }

         const auto policy = std::make_shared<DTLS_PSK_Policy>();
         auto assoc = make_association(result, rng, policy);

         if(!result.test_is_true("association established", assoc->pump())) {
            return result;
         }

         // A cookie exchange with a client starting over, as far as the
         // ClientHello that would end the association
         const auto again = make_restarted_client(result, *assoc);
         const auto client_hello = again->c2s;

         assoc->s2c.clear();
         deliver(result, "restart ClientHello", again->c2s, *assoc->server);
         deliver(result, "restart HelloVerifyRequest", assoc->s2c, *again->client);
         const auto client_hello_with_cookie = again->c2s;

         // Then one of the things a restart depends on is taken away
         const auto make_available = [&](bool available) {
            if(by_policy) {
               policy->set_allow_dtls_epoch0_restart(available);
            } else if(no_identity) {
               assoc->server_cb->set_peer_network_identity(available ? "test-peer" : "");
            } else {
               assoc->creds->withhold_cookie_secret(!available);
            }
         };

         make_available(false);

         result.test_no_throw("ClientHello without cookie does not throw",
                              [&] { assoc->server->received_data(client_hello); });
         result.test_is_true("ClientHello without cookie draws no response", assoc->s2c.empty());

         result.test_no_throw("ClientHello with cookie does not throw",
                              [&] { assoc->server->received_data(client_hello_with_cookie); });
         result.test_is_true("ClientHello with cookie draws no response", assoc->s2c.empty());

         result.test_sz_eq("no restart reported", assoc->server_cb->peer_restarts(), 0);
         result.test_is_true("association is still active", assoc->both_active());

         // With that back in place the same ClientHello is a restart
         make_available(true);

         deliver_copy(result, "ClientHello with cookie", client_hello_with_cookie, *assoc->server);
         result.test_sz_eq("restart reported once it is available", assoc->server_cb->peer_restarts(), 1);

         return result;
      }

      // A client that needed two rounds of the cookie exchange is two sequences
      // on when it ends the association. If the application leaves the
      // ClientHello to the client's retransmission, an earlier ClientHello of
      // that client, held up in the network, may reach the replacement first.
      // The replacement answers it and waits for the sequence after it, which
      // the client is long past. The cookie in the retransmission is what
      // brings the two together.
      static Test::Result test_handover_after_a_delayed_client_hello() {
         Test::Result result("DTLS peer restart with an earlier ClientHello arriving at the handover");

         const auto rng = Test::new_shared_rng("dtls-peer-restart-delayed-client-hello");
         auto assoc = make_association(result, rng);

         if(!result.test_is_true("first association established", assoc->pump())) {
            return result;
         }

         auto again = make_restarted_client(result, *assoc);
         const auto client_hello_1 = again->c2s;

         assoc->s2c.clear();
         deliver(result, "restart ClientHello", again->c2s, *assoc->server);
         deliver(result, "restart HelloVerifyRequest", assoc->s2c, *again->client);

         assoc->creds->rotate_cookie_secret();

         deliver(result, "ClientHello with the old cookie", again->c2s, *assoc->server);
         result.test_sz_eq("an old cookie does not restart", assoc->server_cb->peer_restarts(), 0);
         result.test_is_true("association is still active", assoc->both_active());

         deliver(result, "second HelloVerifyRequest", assoc->s2c, *again->client);
         deliver(result, "ClientHello with the new cookie", again->c2s, *assoc->server);

         if(!result.test_sz_eq("server reported the restart", assoc->server_cb->peer_restarts(), 1)) {
            return result;
         }

         replace_restarted_server(result, *assoc, false /* application drops the record */);

         deliver_copy(result, "delayed first ClientHello", client_hello_1, *assoc->server);

         if(!result.test_is_true(
               "replacement answers it with a HelloVerifyRequest",
               dtls_handshake_types(assoc->s2c) ==
                  std::vector<Botan::TLS::Handshake_Type>{Botan::TLS::Handshake_Type::HelloVerifyRequest})) {
            return result;
         }
         result.test_u16_eq("numbered after that ClientHello", dtls_message_sequence(assoc->s2c), 0);

         // The client had its answer to that one long ago
         deliver(result, "HelloVerifyRequest for the delayed ClientHello", assoc->s2c, *again->client);
         result.test_is_true("client sends nothing in return", again->c2s.empty());

         fire_retransmission_timer(result, *again->cb, *again->client, again->c2s);
         const auto client_hello_3 = again->c2s;
         result.test_u16_eq(
            "client retransmits its ClientHello with message_seq 2", dtls_message_sequence(client_hello_3), 2);

         deliver(result, "retransmitted ClientHello with cookie", again->c2s, *assoc->server);

         if(!result.test_is_true("replacement answers with a ServerHello",
                                 contains_dtls_handshake_type(assoc->s2c, Botan::TLS::Handshake_Type::ServerHello))) {
            return result;
         }
         result.test_is_false("replacement asks for no further cookie",
                              contains_dtls_handshake_type(assoc->s2c, Botan::TLS::Handshake_Type::HelloVerifyRequest));
         result.test_u16_eq("ServerHello carries the ClientHello's message_seq",
                            dtls_message_sequence(assoc->s2c),
                            dtls_message_sequence(client_hello_3));

         // Past everything the server before it sent under a ClientHello's
         // record sequence number
         result.test_u64_eq("ServerHello carries the retransmission's record sequence",
                            dtls_record_sequence(assoc->s2c),
                            dtls_record_sequence(client_hello_3));

         result.test_is_true("new association established", complete_restarted_handshake(*assoc, *again));

         return result;
      }

      // The first ClientHello of the client starting over is held up in the
      // network, and it is the retransmission of it that the old server
      // answers, under that retransmission's record sequence number. With the
      // ClientHello that ended the association left to the client to send
      // again, the delayed one reaches the replacement first, which answers
      // it and from there counts its own records. The ClientHello that
      // follows is the one the replacement is waiting for, so nothing has to
      // be seated anew, and still its answer must not go out under a record
      // sequence number the old server used.
      static Test::Result test_handover_record_sequence_after_a_delayed_client_hello() {
         Test::Result result("DTLS peer restart with the first ClientHello arriving at the handover");

         const auto rng = Test::new_shared_rng("dtls-peer-restart-delayed-first-client-hello");
         auto assoc = make_association(result, rng);

         if(!result.test_is_true("first association established", assoc->pump())) {
            return result;
         }

         auto again = make_restarted_client(result, *assoc);

         std::vector<uint8_t> delayed_client_hello;
         std::swap(delayed_client_hello, again->c2s);

         fire_retransmission_timer(result, *again->cb, *again->client, again->c2s);
         result.test_u64_eq("retransmitted ClientHello has record sequence 1", dtls_record_sequence(again->c2s), 1);

         assoc->s2c.clear();
         deliver(result, "retransmitted ClientHello", again->c2s, *assoc->server);
         const uint64_t old_servers_record = dtls_record_sequence(assoc->s2c);
         result.test_u64_eq("old server answers under that record sequence", old_servers_record, 1);

         deliver(result, "HelloVerifyRequest", assoc->s2c, *again->client);
         deliver(result, "ClientHello with cookie", again->c2s, *assoc->server);

         if(!result.test_sz_eq("server reported the restart", assoc->server_cb->peer_restarts(), 1)) {
            return result;
         }

         replace_restarted_server(result, *assoc, false /* application drops the record */);

         deliver_copy(result, "delayed first ClientHello", delayed_client_hello, *assoc->server);

         if(!result.test_is_true(
               "replacement answers it with a HelloVerifyRequest",
               dtls_handshake_types(assoc->s2c) ==
                  std::vector<Botan::TLS::Handshake_Type>{Botan::TLS::Handshake_Type::HelloVerifyRequest})) {
            return result;
         }
         result.test_u64_eq("under the record sequence it arrived with", dtls_record_sequence(assoc->s2c), 0);

         deliver(result, "HelloVerifyRequest for the delayed ClientHello", assoc->s2c, *again->client);
         result.test_is_true("client sends nothing in return", again->c2s.empty());

         fire_retransmission_timer(result, *again->cb, *again->client, again->c2s);
         const auto client_hello_with_cookie = again->c2s;
         result.test_u16_eq("client retransmits its ClientHello with message_seq 1",
                            dtls_message_sequence(client_hello_with_cookie),
                            1);

         deliver(result, "retransmitted ClientHello with cookie", again->c2s, *assoc->server);

         if(!result.test_is_true("replacement answers with a ServerHello",
                                 contains_dtls_handshake_type(assoc->s2c, Botan::TLS::Handshake_Type::ServerHello))) {
            return result;
         }
         result.test_is_true("under a record sequence the old server did not use",
                             dtls_record_sequence(assoc->s2c) != old_servers_record);
         result.test_u64_eq("ServerHello carries the retransmission's record sequence",
                            dtls_record_sequence(assoc->s2c),
                            dtls_record_sequence(client_hello_with_cookie));

         result.test_is_true("new association established", complete_restarted_handshake(*assoc, *again));

         return result;
      }

      // As in test_handover_after_a_delayed_client_hello the replacement has
      // answered a delayed ClientHello and waits for the sequence after it,
      // while the client is further on. This time the cookie in what arrives
      // from further on is no good: the client's own has expired on the way,
      // or the ClientHello is that of the client with a cookie someone made
      // up. Being further on is then worth a HelloVerifyRequest and no more.
      // A client whose cookie expired has to be given that much, or it is
      // left to retransmit a ClientHello that nothing will ever answer.
      static Test::Result test_handover_with_a_bad_cookie_after_a_delayed_client_hello(const std::string& what) {
         Test::Result result("DTLS peer restart with an earlier ClientHello arriving at the handover and a cookie " +
                             what);

         const bool expired = (what == "expired");
         const bool forged = (what == "forged");

         if(!expired && !forged) {
            throw Test_Error("Unknown way for a cookie to be bad");
         }

         const auto rng = Test::new_shared_rng("dtls-peer-restart-delayed-client-hello-cookie-" + what);
         auto assoc = make_association(result, rng);

         if(!result.test_is_true("first association established", assoc->pump())) {
            return result;
         }

         auto again = make_restarted_client(result, *assoc);
         const auto client_hello_1 = again->c2s;

         assoc->s2c.clear();
         deliver(result, "restart ClientHello", again->c2s, *assoc->server);
         deliver(result, "restart HelloVerifyRequest", assoc->s2c, *again->client);

         assoc->creds->rotate_cookie_secret();

         deliver(result, "ClientHello with the old cookie", again->c2s, *assoc->server);
         deliver(result, "second HelloVerifyRequest", assoc->s2c, *again->client);
         deliver(result, "ClientHello with the new cookie", again->c2s, *assoc->server);

         if(!result.test_sz_eq("server reported the restart", assoc->server_cb->peer_restarts(), 1)) {
            return result;
         }

         replace_restarted_server(result, *assoc, false /* application drops the record */);

         deliver_copy(result, "delayed first ClientHello", client_hello_1, *assoc->server);
         deliver(result, "HelloVerifyRequest for the delayed ClientHello", assoc->s2c, *again->client);
         result.test_is_true("client sends nothing in return", again->c2s.empty());

         fire_retransmission_timer(result, *again->cb, *again->client, again->c2s);
         const auto client_hello_3 = again->c2s;
         result.test_u16_eq(
            "client retransmits its ClientHello with message_seq 2", dtls_message_sequence(client_hello_3), 2);

         if(expired) {
            // Policy::dtls_cookie_lifetime() is a minute by default
            assoc->server_cb->advance_wall_clock(std::chrono::seconds(61));
            deliver(result, "retransmitted ClientHello with the expired cookie", again->c2s, *assoc->server);
         } else {
            // The retransmission is lost, and this arrives in its place
            again->c2s.clear();
            deliver_copy(
               result, "ClientHello with a forged cookie", with_damaged_cookie(client_hello_3), *assoc->server);
         }

         if(!result.test_is_true(
               "replacement answers it with a HelloVerifyRequest",
               dtls_handshake_types(assoc->s2c) ==
                  std::vector<Botan::TLS::Handshake_Type>{Botan::TLS::Handshake_Type::HelloVerifyRequest})) {
            return result;
         }
         result.test_u16_eq("numbered after that ClientHello",
                            dtls_message_sequence(assoc->s2c),
                            dtls_message_sequence(client_hello_3));
         result.test_u64_eq("under the record sequence it arrived with",
                            dtls_record_sequence(assoc->s2c),
                            dtls_record_sequence(client_hello_3));

         deliver(result, "third HelloVerifyRequest", assoc->s2c, *again->client);
         const auto client_hello_4 = again->c2s;
         deliver(result, "ClientHello with a cookie of the replacement", again->c2s, *assoc->server);

         if(!result.test_is_true("replacement answers with a ServerHello",
                                 contains_dtls_handshake_type(assoc->s2c, Botan::TLS::Handshake_Type::ServerHello))) {
            return result;
         }
         result.test_u16_eq("ServerHello carries the ClientHello's message_seq",
                            dtls_message_sequence(assoc->s2c),
                            dtls_message_sequence(client_hello_4));
         result.test_u64_eq("ServerHello carries the ClientHello's record sequence",
                            dtls_record_sequence(assoc->s2c),
                            dtls_record_sequence(client_hello_4));

         result.test_is_true("new association established", complete_restarted_handshake(*assoc, *again));

         return result;
      }

      // Giving up the association is not a failure of it, so the session
      // survives for a client that kept its own
      static Test::Result test_restart_with_resumption() {
         Test::Result result("DTLS peer restart resuming the session");

         const auto rng = Test::new_shared_rng("dtls-peer-restart-resumption");
         auto assoc = make_association(result, rng);

         if(!result.test_is_true("first association established", assoc->pump())) {
            return result;
         }
         result.test_is_true("first handshake was a full one",
                             assoc->server_cb->session_was_resumption() == std::optional<bool>(false));

         auto again = make_restarted_client(result, *assoc, assoc->client_sessions);

         if(!restart_association(result, *assoc, *again)) {
            return result;
         }

         replace_restarted_server(result, *assoc);
         result.test_is_true("new association established", complete_restarted_handshake(*assoc, *again));
         result.test_is_true("by resuming the session",
                             assoc->server_cb->session_was_resumption() == std::optional<bool>(true));

         return result;
      }

      // Application data from a client, routed as from the peer's address,
      // and back again from the server it is meant for. True if that server
      // and no other delivered it.
      static bool exchange_beside_a_successor(Test::Result& result,
                                              const std::string& label,
                                              std::vector<uint8_t>& c2s,
                                              Botan::TLS::Client& client,
                                              const std::vector<uint8_t>& client_recv,
                                              Botan::TLS::Server& server,
                                              std::vector<uint8_t>& s2c,
                                              std::vector<uint8_t>& server_recv,
                                              DTLS_Association& assoc,
                                              DTLS_Successor_Server& successor) {
         assoc.server_recv.clear();
         successor.recv.clear();

         const std::vector<uint8_t> ping(16, 0xC3);
         const std::vector<uint8_t> pong(16, 0x3C);

         client.send(ping);
         route_to_both_servers(result, label + " application data", c2s, *assoc.server, *successor.server);

         const bool delivered = server_recv == ping && (assoc.server_recv.empty() || successor.recv.empty());
         result.test_is_true(label + ": the server it is meant for delivers it, and only that one", delivered);

         server.send(pong);
         deliver(result, label + " reply", s2c, client);
         return result.test_bin_eq(label + ": the reply arrives", client_recv, pong) && delivered;
      }

      // The application keeps the association when the restart is reported
      // and puts a new server beside the old one, until the new handshake has
      // completed. Each server ignores the other's traffic all along.
      static Test::Result test_restart_keeping_the_association() {
         Test::Result result("DTLS peer restart keeping the association until the new one is up");

         const auto rng = Test::new_shared_rng("dtls-peer-restart-keeping-the-association");
         auto assoc = make_association(result, rng);

         if(!result.test_is_true("first association established", assoc->pump())) {
            return result;
         }

         assoc->server_cb->keep_association_on_restart();

         auto again = make_restarted_client(result, *assoc);

         assoc->s2c.clear();
         deliver(result, "restart ClientHello", again->c2s, *assoc->server);
         deliver(result, "restart HelloVerifyRequest", assoc->s2c, *again->client);
         const auto client_hello_with_cookie = again->c2s;
         deliver(result, "restart ClientHello with cookie", again->c2s, *assoc->server);

         result.test_sz_eq("restart reported", assoc->server_cb->peer_restarts(), 1);
         result.test_is_false("server is not closed", assoc->server->is_closed());
         result.test_is_true("association is still active", assoc->both_active());
         result.test_is_true("server sent nothing", assoc->s2c.empty());

         deliver_copy(result, "same ClientHello again", client_hello_with_cookie, *assoc->server);
         result.test_sz_eq("not reported again", assoc->server_cb->peer_restarts(), 1);
         result.test_is_true("server sent nothing for it", assoc->s2c.empty());

         auto successor = make_successor_server(result, *assoc);
         deliver_copy(
            result, "new server takes up the ClientHello", assoc->server_cb->restart_record(), *successor->server);
         deliver(result, "new server's flight", successor->s2c, *again->client);
         route_to_both_servers(
            result, "restarted client's final flight", again->c2s, *assoc->server, *successor->server);

         // The new server reads under the new keys, the client is waiting for
         // its Finished, and the old association works as before
         result.test_is_true("new server is active", successor->server->is_active());
         result.test_is_false("restarted client is not yet", again->client->is_active());
         exchange_beside_a_successor(result,
                                     "old association",
                                     assoc->c2s,
                                     *assoc->client,
                                     assoc->client_recv,
                                     *assoc->server,
                                     assoc->s2c,
                                     assoc->server_recv,
                                     *assoc,
                                     *successor);

         deliver(result, "new server's final flight", successor->s2c, *again->client);
         result.test_is_true("new association established", again->client->is_active());

         // The old server is still writing to the peer's address
         assoc->server->send(std::vector<uint8_t>(16, 0x77));
         deliver(result, "old server's data to the restarted client", assoc->s2c, *again->client);
         result.test_is_true("restarted client ignores it", again->recv.empty() && again->client->is_active());

         exchange_beside_a_successor(result,
                                     "new association",
                                     again->c2s,
                                     *again->client,
                                     again->recv,
                                     *successor->server,
                                     successor->s2c,
                                     successor->recv,
                                     *assoc,
                                     *successor);

         result.test_is_true("old association is still active", assoc->both_active());
         result.test_sz_eq("no further restart reported", assoc->server_cb->peer_restarts(), 1);

         // Only a client starting over yet again is
         auto third = make_restarted_client(result, *assoc);
         assoc->s2c.clear();
         deliver(result, "another restart ClientHello", third->c2s, *assoc->server);
         deliver(result, "another restart HelloVerifyRequest", assoc->s2c, *third->client);
         deliver(result, "another restart ClientHello with cookie", third->c2s, *assoc->server);
         result.test_sz_eq("another restart reported", assoc->server_cb->peer_restarts(), 2);

         return result;
      }

      // What keeping the association is for: a client that receives at the
      // peer's address, and so completes the cookie exchange, but cannot
      // authenticate. Its handshake with the new server goes nowhere, and the
      // association it would otherwise have ended carries on.
      static Test::Result test_restart_kept_from_a_client_that_cannot_authenticate() {
         Test::Result result("DTLS peer restart kept from a client that cannot authenticate");

         const auto rng = Test::new_shared_rng("dtls-peer-restart-kept-unauthenticated");
         auto assoc = make_association(result, rng);

         if(!result.test_is_true("first association established", assoc->pump())) {
            return result;
         }

         assoc->server_cb->keep_association_on_restart();

         auto impostor = std::make_unique<DTLS_Restarted_Client>();
         impostor->cb = std::make_shared<DTLS_Test_Callbacks>(result, impostor->c2s, impostor->recv);
         impostor->client = make_dtls_client(impostor->cb,
                                             std::make_shared<Botan::TLS::Session_Manager_Noop>(),
                                             std::make_shared<DTLS_Other_PSK_Credentials>(),
                                             assoc->client_policy,
                                             assoc->rng);

         assoc->s2c.clear();
         deliver(result, "impostor's ClientHello", impostor->c2s, *assoc->server);
         deliver(result, "HelloVerifyRequest", assoc->s2c, *impostor->client);
         deliver(result, "impostor's ClientHello with cookie", impostor->c2s, *assoc->server);

         result.test_sz_eq("restart reported", assoc->server_cb->peer_restarts(), 1);
         result.test_is_false("server is not closed", assoc->server->is_closed());

         auto successor = make_successor_server(result, *assoc);
         deliver_copy(
            result, "new server takes up the ClientHello", assoc->server_cb->restart_record(), *successor->server);

         // The real client is at the same address
         deliver_copy(result, "new server's flight to the real client", successor->s2c, *assoc->client);
         deliver(result, "new server's flight to the impostor", successor->s2c, *impostor->client);
         route_to_both_servers(result, "impostor's final flight", impostor->c2s, *assoc->server, *successor->server);

         result.test_is_false("new server does not complete the handshake", successor->server->is_active());
         result.test_is_true("new server sends nothing further", successor->s2c.empty());
         result.test_is_true("association is still active", assoc->both_active());

         exchange_beside_a_successor(result,
                                     "old association",
                                     assoc->c2s,
                                     *assoc->client,
                                     assoc->client_recv,
                                     *assoc->server,
                                     assoc->s2c,
                                     assoc->server_recv,
                                     *assoc,
                                     *successor);

         return result;
      }

      // An application need not sort what arrives between the two servers,
      // since each discards what is not for it. The ClientHello the new server
      // took up is reported once, however often it reaches the old one.
      static Test::Result test_restart_kept_with_everything_to_both_servers() {
         Test::Result result("DTLS peer restart kept with everything going to both servers");

         const auto rng = Test::new_shared_rng("dtls-peer-restart-everything-to-both");
         auto assoc = make_association(result, rng);

         if(!result.test_is_true("first association established", assoc->pump())) {
            return result;
         }

         assoc->server_cb->keep_association_on_restart();

         auto again = make_restarted_client(result, *assoc);

         assoc->s2c.clear();
         deliver(result, "restart ClientHello", again->c2s, *assoc->server);
         deliver(result, "restart HelloVerifyRequest", assoc->s2c, *again->client);
         deliver(result, "restart ClientHello with cookie", again->c2s, *assoc->server);

         if(!result.test_sz_eq("restart reported", assoc->server_cb->peer_restarts(), 1)) {
            return result;
         }

         auto successor = make_successor_server(result, *assoc);
         deliver_copy(
            result, "new server takes up the ClientHello", assoc->server_cb->restart_record(), *successor->server);

         // The new server's flight is lost, so the client sends its ClientHello again
         successor->s2c.clear();
         fire_retransmission_timer(result, *again->cb, *again->client, again->c2s);
         send_to_both_servers(result, "retransmitted ClientHello", again->c2s, *assoc->server, *successor->server);

         result.test_sz_eq("not reported again", assoc->server_cb->peer_restarts(), 1);
         result.test_is_true("old server sends nothing", assoc->s2c.empty());

         deliver(result, "new server's flight", successor->s2c, *again->client);
         send_to_both_servers(
            result, "restarted client's final flight", again->c2s, *assoc->server, *successor->server);

         result.test_is_true("new server is active", successor->server->is_active());
         result.test_is_true("old server sends nothing in reply", assoc->s2c.empty());

         deliver(result, "new server's final flight", successor->s2c, *again->client);
         result.test_is_true("new association established", again->client->is_active());

         exchange_beside_a_successor(result,
                                     "new association",
                                     again->c2s,
                                     *again->client,
                                     again->recv,
                                     *successor->server,
                                     successor->s2c,
                                     successor->recv,
                                     *assoc,
                                     *successor);

         result.test_is_true("old association is still active", assoc->both_active());
         result.test_sz_eq("no further restart reported", assoc->server_cb->peer_restarts(), 1);

         return result;
      }

      /*
      TODO(Botan4) remove the tests from here on, along with
      Policy::dtls_epoch0_restart_in_place

      Under that policy the server that held the association takes up the new
      handshake itself. It does so by doing internally what the tests above do
      with a server that reported the restart, so these are only of what an
      application sees differently.
      */

      // The cookie exchange of a restarting client with a server that will
      // carry on itself, up to the ClientHello it gives up the association on.
      // Returns the record holding that ClientHello.
      static std::vector<uint8_t> restart_association_in_place(Test::Result& result,
                                                               DTLS_Association& assoc,
                                                               DTLS_Restarted_Client& again) {
         assoc.s2c.clear();
         deliver(result, "restart ClientHello", again.c2s, *assoc.server);
         result.test_is_true("association is still active", assoc.both_active());
         result.test_is_true("server answers with a HelloVerifyRequest and nothing else",
                             dtls_handshake_types(assoc.s2c) == std::vector<Botan::TLS::Handshake_Type>{
                                                                   Botan::TLS::Handshake_Type::HelloVerifyRequest});

         deliver(result, "restart HelloVerifyRequest", assoc.s2c, *again.client);
         return again.c2s;
      }

      static Test::Result test_restart_in_place() {
         Test::Result result("DTLS peer restart within the same server");

         const auto rng = Test::new_shared_rng("dtls-peer-restart-in-place");
         auto assoc = make_association(result, rng, dtls_policy_restarting_in_place());

         if(!result.test_is_true("first association established", assoc->pump())) {
            return result;
         }

         const auto exported_before = assoc->server->key_material_export("test label", "", 32);

         auto again = make_restarted_client(result, *assoc);
         const auto client_hello_2 = restart_association_in_place(result, *assoc, *again);

         deliver(result, "restart ClientHello with cookie", again->c2s, *assoc->server);

         result.test_sz_eq("no restart is reported", assoc->server_cb->peer_restarts(), 0);
         result.test_is_false("server is not closed", assoc->server->is_closed());
         result.test_is_false("server gave up the association", assoc->server->is_handshake_complete());
         result.test_sz_eq("no alert was reported", assoc->server_cb->alerts_received(), 0);

         if(!result.test_is_true("server answers with a ServerHello",
                                 contains_dtls_handshake_type(assoc->s2c, Botan::TLS::Handshake_Type::ServerHello))) {
            return result;
         }
         result.test_is_false("and asks for no further cookie",
                              contains_dtls_handshake_type(assoc->s2c, Botan::TLS::Handshake_Type::HelloVerifyRequest));
         result.test_u16_eq("ServerHello carries the ClientHello's message_seq",
                            dtls_message_sequence(assoc->s2c),
                            dtls_message_sequence(client_hello_2));
         result.test_u64_eq("ServerHello carries the ClientHello's record sequence",
                            dtls_record_sequence(assoc->s2c),
                            dtls_record_sequence(client_hello_2));
         result.test_is_true("server has a flight to retransmit",
                             assoc->server->next_retransmission_timeout().has_value());

         result.test_is_true("new association established", complete_restarted_handshake(*assoc, *again));
         result.test_sz_eq("the server side established two sessions", assoc->server_cb->sessions_established(), 2);
         result.test_is_false("server has nothing left to retransmit",
                              assoc->server->next_retransmission_timeout().has_value());
         result.test_is_true("the new association has keys of its own",
                             assoc->server->key_material_export("test label", "", 32) != exported_before);

         const std::vector<uint8_t> to_server(16, 0xC2);
         const std::vector<uint8_t> to_client(16, 0x66);
         again->client->send(to_server);
         assoc->server->send(to_client);
         result.test_is_true("application data flows on the new association",
                             pump_records(again->c2s, *assoc->server, assoc->s2c, *again->client, [&] {
                                return assoc->server_recv == to_server && again->recv == to_client;
                             }));
         assoc->server_recv.clear();

         // The original client does not know any of this happened
         const std::vector<uint8_t> ping(16, 0xC1);
         assoc->client->send(ping);
         const auto stale = assoc->c2s;
         assoc->c2s.clear();

         result.test_no_throw("server ignores stale traffic", [&] { assoc->server->received_data(stale); });
         result.test_is_true("server delivers none of it", assoc->server_recv.empty());
         result.test_is_true("new association is unaffected", assoc->server->is_active());

         // And the server can be restarted again
         auto once_more = make_restarted_client(result, *assoc);
         restart_association_in_place(result, *assoc, *once_more);
         deliver(result, "second restart ClientHello with cookie", once_more->c2s, *assoc->server);
         result.test_is_true("third association established", complete_restarted_handshake(*assoc, *once_more));
         result.test_sz_eq("the server side established three sessions", assoc->server_cb->sessions_established(), 3);
         result.test_sz_eq("still no restart is reported", assoc->server_cb->peer_restarts(), 0);

         return result;
      }

      // The association is given up on the cookie, in place as otherwise. A
      // ClientHello the server then refuses is the first of a handshake that
      // fails, and the server closes as it does on any such.
      static Test::Result test_restart_in_place_refused() {
         Test::Result result("DTLS peer restart within the same server, with a ClientHello it refuses");

         const auto rng = Test::new_shared_rng("dtls-peer-restart-in-place-refused");
         auto assoc = make_association(result, rng, dtls_policy_restarting_in_place({"AES-128/GCM"}));

         if(!result.test_is_true("first association established", assoc->pump())) {
            return result;
         }

         auto again = std::make_unique<DTLS_Restarted_Client>();
         again->cb = std::make_shared<DTLS_Test_Callbacks>(result, again->c2s, again->recv);
         again->cb->tolerate_fatal_alerts();
         again->client = make_dtls_client(again->cb,
                                          std::make_shared<Botan::TLS::Session_Manager_Noop>(),
                                          assoc->creds,
                                          dtls_policy_restarting_in_place({"AES-256/GCM"}),
                                          assoc->rng);

         restart_association_in_place(result, *assoc, *again);

         std::vector<uint8_t> client_hello_with_cookie;
         std::swap(client_hello_with_cookie, again->c2s);

         result.test_throws<Botan::TLS::TLS_Exception>("the new handshake fails",
                                                       [&] { assoc->server->received_data(client_hello_with_cookie); });
         result.test_is_true("server is closed", assoc->server->is_closed());
         result.test_is_false("server kept nothing of the association", assoc->server->is_handshake_complete());
         result.test_sz_eq("no restart is reported", assoc->server_cb->peer_restarts(), 0);

         deliver(result, "alert", assoc->s2c, *again->client);
         result.test_is_true("restarting client is told with handshake_failure",
                             again->cb->last_alert().has_value() &&
                                again->cb->last_alert()->type() == Botan::TLS::Alert::HandshakeFailure);

         return result;
      }

      static Test::Result test_restart_in_place_with_resumption() {
         Test::Result result("DTLS peer restart within the same server, resuming the session");

         const auto rng = Test::new_shared_rng("dtls-peer-restart-in-place-resumption");
         auto assoc = make_association(result, rng, dtls_policy_restarting_in_place());

         if(!result.test_is_true("first association established", assoc->pump())) {
            return result;
         }
         result.test_is_true("first handshake was a full one",
                             assoc->server_cb->session_was_resumption() == std::optional<bool>(false));

         auto again = make_restarted_client(result, *assoc, assoc->client_sessions);
         restart_association_in_place(result, *assoc, *again);
         deliver(result, "restart ClientHello with cookie", again->c2s, *assoc->server);

         result.test_is_true("new association established", complete_restarted_handshake(*assoc, *again));
         result.test_is_true("by resuming the session",
                             assoc->server_cb->session_was_resumption() == std::optional<bool>(true));

         return result;
      }

      // A renegotiation the server had begun goes with the association,
      // together with the flight it was waiting to retransmit
      static Test::Result test_restart_in_place_during_renegotiation() {
         Test::Result result("DTLS peer restart within the same server, during a renegotiation");

         const auto rng = Test::new_shared_rng("dtls-peer-restart-in-place-renegotiation");
         auto assoc = make_association(result, rng, dtls_policy_restarting_in_place());

         if(!result.test_is_true("first association established", assoc->pump())) {
            return result;
         }

         assoc->s2c.clear();
         assoc->server->renegotiate();
         result.test_is_true("server sent a HelloRequest", !assoc->s2c.empty());
         result.test_is_true("and waits to retransmit it", assoc->server->next_retransmission_timeout().has_value());

         auto again = make_restarted_client(result, *assoc);
         restart_association_in_place(result, *assoc, *again);
         deliver(result, "restart ClientHello with cookie", again->c2s, *assoc->server);

         result.test_is_true("new association established", complete_restarted_handshake(*assoc, *again));
         result.test_is_false("server has nothing left to retransmit",
                              assoc->server->next_retransmission_timeout().has_value());

         assoc->s2c.clear();
         assoc->server_cb->advance_clock_ms(1000);
         result.test_is_false("no retransmission is due", assoc->server->timeout_check());
         result.test_is_true("and nothing is sent", assoc->s2c.empty());
         result.test_is_true("new association is active", assoc->server->is_active());

         return result;
      }

   public:
      std::vector<Test::Result> run() override {
         return {
            test_restart_replaces_the_association(),
            test_restart_unavailable("policy"),
            test_restart_unavailable("no peer identity"),
            test_restart_unavailable("no cookie secret"),
            test_handover_after_a_delayed_client_hello(),
            test_handover_record_sequence_after_a_delayed_client_hello(),
            test_handover_with_a_bad_cookie_after_a_delayed_client_hello("expired"),
            test_handover_with_a_bad_cookie_after_a_delayed_client_hello("forged"),
            test_restart_with_resumption(),
            test_restart_keeping_the_association(),
            test_restart_kept_from_a_client_that_cannot_authenticate(),
            test_restart_kept_with_everything_to_both_servers(),
            test_restart_in_place(),
            test_restart_in_place_refused(),
            test_restart_in_place_with_resumption(),
            test_restart_in_place_during_renegotiation(),
         };
      }
};

BOTAN_REGISTER_TEST("tls", "tls_dtls_peer_restart", DTLS_Peer_Restart_Tests);

// End-to-end coverage for DTLS 1.2 renegotiation in both directions. RFC 6347
// 4.2.2 restarts msg_seq at 0 for each handshake, so the message that opens a
// renegotiation looks like a stray retransmit to a naive sequence check.
//
// BoGo does not exercise DTLS renegotiation at all (BoringSSL itself does not
// support it), so this test is the only regression coverage.
class DTLS_Renegotiation_Test : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;
         results.push_back(run_one("client-initiated", false));
         results.push_back(run_one("server-initiated", true));
         return results;
      }

   private:
      Test::Result run_one(const std::string& subtest, bool server_initiates) {
         Test::Result result("DTLS renegotiation: " + subtest);

         const auto rng = Test::new_shared_rng(this->test_name() + "/" + subtest);
         auto assoc = make_association(result, rng);

         const auto sessions_established = [&](size_t n) {
            return assoc->client_cb->sessions_established() == n && assoc->server_cb->sessions_established() == n &&
                   assoc->both_active();
         };

         result.test_is_true("initial DTLS handshake completed",
                             assoc->pump_until([&] { return sessions_established(1); }));

         // App data must flow before and after the renegotiation, under each
         // set of keys in turn.
         const std::vector<uint8_t> ping(8, 0xAA);
         const std::vector<uint8_t> pong(8, 0x55);

         const auto exchange_app_data = [&](const std::string& label) {
            assoc->server_recv.clear();
            assoc->client_recv.clear();
            assoc->client->send(ping);
            assoc->server->send(pong);
            result.test_is_true(
               label, assoc->pump_until([&] { return assoc->server_recv == ping && assoc->client_recv == pong; }));
         };

         exchange_app_data("app data exchanged before renegotiation");

         // If the receiver drops the initiator because msg_seq is below the
         // active handshake's, this pump exhausts its rounds with one session.
         if(server_initiates) {
            assoc->server->renegotiate();
         } else {
            assoc->client->renegotiate();
         }
         result.test_is_true("renegotiation completed", assoc->pump_until([&] { return sessions_established(2); }));

         exchange_app_data("app data exchanged after renegotiation");

         return result;
      }
};

BOTAN_REGISTER_TEST("tls", "tls_dtls_renegotiate", DTLS_Renegotiation_Test);

// Renegotiation corner cases that are shared by TLS and DTLS 1.2
class DTLS_Renegotiation_Policy_Test : public Test {
   public:
      std::vector<Test::Result> run() override {
         return {server_initiated_without_client_initiated(),
                 alpn_survives_renegotiation(),
                 alpn_declined_in_renegotiation(),
                 insecure_renegotiation_refused()};
      }

   private:
      static bool sessions_established(const DTLS_Association& assoc, size_t n) {
         return assoc.client_cb->sessions_established() == n && assoc.server_cb->sessions_established() == n &&
                assoc.both_active();
      }

      // A renegotiation requested by the server's HelloRequest is not a
      // client-initiated renegotiation
      Test::Result server_initiated_without_client_initiated() {
         Test::Result result("DTLS server-initiated renegotiation with client-initiated renegotiation disabled");

         const auto rng = Test::new_shared_rng(this->test_name() + "/server-initiated");
         DTLS_Policy_Options opts;
         opts.allow_client_initiated_renegotiation = false;
         auto assoc = make_association(result, rng, std::make_shared<DTLS_PSK_Policy>(opts));

         result.test_is_true("initial handshake", assoc->pump_until([&] { return sessions_established(*assoc, 1); }));

         assoc->server->renegotiate();
         result.test_is_true("renegotiation completed",
                             assoc->pump_until([&] { return sessions_established(*assoc, 2); }));
         result.test_sz_eq("no alerts were sent", assoc->client_cb->alerts_received(), 0);

         return result;
      }

      // ALPN is not renegotiated, so the protocol of the connection is kept
      Test::Result alpn_survives_renegotiation() {
         Test::Result result("DTLS application protocol is kept across renegotiation");

         const auto rng = Test::new_shared_rng(this->test_name() + "/alpn");
         auto assoc = make_association(result, rng);
         assoc->server_cb->set_app_protocol("h2");
         assoc->client = std::make_unique<Botan::TLS::Client>(assoc->client_cb,
                                                              assoc->client_sessions,
                                                              assoc->creds,
                                                              assoc->client_policy,
                                                              rng,
                                                              Botan::TLS::Server_Information("localhost"),
                                                              Botan::TLS::Protocol_Version::DTLS_V12,
                                                              std::vector<std::string>{"http/1.1", "h2"});

         result.test_is_true("initial handshake", assoc->pump_until([&] { return sessions_established(*assoc, 1); }));
         result.test_str_eq("client protocol", assoc->client->application_protocol(), "h2");
         result.test_str_eq("server protocol", assoc->server->application_protocol(), "h2");

         // The renegotiation ClientHello (which does not offer ALPN) reaches the server
         assoc->client->renegotiate();
         assoc->pump_one();
         result.test_str_eq("server protocol during renegotiation", assoc->server->application_protocol(), "h2");

         result.test_is_true("renegotiation completed",
                             assoc->pump_until([&] { return sessions_established(*assoc, 2); }));
         result.test_str_eq("client protocol after renegotiation", assoc->client->application_protocol(), "h2");
         result.test_str_eq("server protocol after renegotiation", assoc->server->application_protocol(), "h2");

         return result;
      }

      // A renegotiation that offers ALPN but where the server selects no protocol
      // clears the protocol on both sides
      Test::Result alpn_declined_in_renegotiation() {
         Test::Result result("DTLS application protocol is cleared when renegotiated ALPN is declined");

         const auto rng = Test::new_shared_rng(this->test_name() + "/alpn-declined");
         auto assoc = make_association(result, rng);
         assoc->server_cb->set_app_protocol("h2");
         assoc->client = std::make_unique<Botan::TLS::Client>(assoc->client_cb,
                                                              assoc->client_sessions,
                                                              assoc->creds,
                                                              assoc->client_policy,
                                                              rng,
                                                              Botan::TLS::Server_Information("localhost"),
                                                              Botan::TLS::Protocol_Version::DTLS_V12,
                                                              std::vector<std::string>{"http/1.1", "h2"});

         result.test_is_true("initial handshake", assoc->pump_until([&] { return sessions_established(*assoc, 1); }));
         result.test_str_eq("client protocol", assoc->client->application_protocol(), "h2");
         result.test_str_eq("server protocol", assoc->server->application_protocol(), "h2");

         assoc->client_cb->reoffer_app_protocols({"http/1.1", "h2"});
         assoc->server_cb->set_app_protocol("");
         assoc->client->renegotiate();
         result.test_is_true("renegotiation completed",
                             assoc->pump_until([&] { return sessions_established(*assoc, 2); }));
         result.test_str_eq("client protocol after renegotiation", assoc->client->application_protocol(), "");
         result.test_str_eq("server protocol after renegotiation", assoc->server->application_protocol(), "");

         return result;
      }

      // Policy::allow_insecure_renegotiation also applies to a renegotiation we initiate
      Test::Result insecure_renegotiation_refused() {
         Test::Result result("DTLS client does not initiate an insecure renegotiation");

         const auto rng = Test::new_shared_rng(this->test_name() + "/insecure");
         auto assoc = make_association(result, rng);
         assoc->server_cb->omit_renegotiation_info();

         result.test_is_true("initial handshake", assoc->pump_until([&] { return sessions_established(*assoc, 1); }));
         result.test_is_true("server does not support secure renegotiation",
                             !assoc->client->secure_renegotiation_supported());

         result.test_throws<Botan::Invalid_State>("renegotiation is refused", [&] { assoc->client->renegotiate(); });
         result.test_is_true("no ClientHello was sent", assoc->c2s.empty());

         return result;
      }
};

BOTAN_REGISTER_TEST("tls", "tls_dtls_renegotiate_policy", DTLS_Renegotiation_Policy_Test);

// A delayed datagram carrying the previous handshake's client Finished must
// not stall a renegotiation. Without the reassembly floor that rejects it, the
// old Finished would occupy the slot the renegotiation's real Finished needs.
class DTLS_Renegotiation_Delayed_Finished_Test : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("DTLS renegotiation with delayed Finished from previous handshake");

         const auto rng = Test::new_shared_rng(this->test_name());

         // Without the cookie exchange, both handshakes number the client's
         // messages identically: ClientHello 0, ClientKeyExchange 1,
         // Finished 2. The delayed Finished then lands exactly on the slot
         // the renegotiation's own Finished needs.
         auto assoc = make_association(result, rng, dtls_policy_without_cookie_exchange());

         deliver(result, "client hello", assoc->c2s, *assoc->server);
         deliver(result, "server handshake flight", assoc->s2c, *assoc->client);
         deliver(result, "client final flight", assoc->c2s, *assoc->server);

         if(!result.test_is_true("server is active", assoc->server->is_active())) {
            return {result};
         }

         // Withhold the server's final flight so the client retransmits its
         // own final flight (ClientKeyExchange, CCS, Finished) under fresh
         // record sequence numbers. Held aside, the retransmission is a
         // genuinely delayed datagram the replay window has never seen.
         const auto timeout = assoc->client->next_retransmission_timeout();
         if(!result.test_is_true("client retransmission timer is armed", timeout.has_value())) {
            return {result};
         }
         assoc->client_cb->advance_clock_ms(static_cast<uint64_t>(timeout->count()));
         result.test_is_true("client retransmitted its final flight", assoc->client->timeout_check());

         std::vector<uint8_t> delayed_flight;
         std::swap(delayed_flight, assoc->c2s);
         if(!result.test_is_true("delayed flight captured", !delayed_flight.empty())) {
            return {result};
         }

         deliver(result, "server final flight", assoc->s2c, *assoc->client);
         result.test_is_true("initial handshake completed", assoc->both_active());

         // Full renegotiation, so that the client's flight repeats the
         // initial handshake's numbering; an abbreviated one has no
         // ClientKeyExchange and numbers its Finished differently. The
         // delayed flight has to arrive after the server has created its
         // pending handshake, which is what sets the reassembly floor.
         assoc->client->renegotiate(true /* force full renegotiation */);
         deliver(result, "renegotiation client hello", assoc->c2s, *assoc->server);

         deliver_copy(result, "delayed flight mid-renegotiation", delayed_flight, *assoc->server);

         const auto sessions_established = [&](size_t n) {
            return assoc->client_cb->sessions_established() == n && assoc->server_cb->sessions_established() == n &&
                   assoc->both_active();
         };
         result.test_is_true("renegotiation completed", assoc->pump_until([&] { return sessions_established(2); }));
         result.test_is_true("renegotiation was a full handshake",
                             assoc->server_cb->session_was_resumption() == std::optional<bool>(false));

         const std::vector<uint8_t> ping(8, 0xAA);
         assoc->client->send(ping);
         result.test_is_true("app data flows after renegotiation",
                             assoc->pump_until([&] { return assoc->server_recv == ping; }));

         return {result};
      }
};

BOTAN_REGISTER_TEST("tls", "tls_dtls_renegotiate_delayed_finished", DTLS_Renegotiation_Delayed_Finished_Test);

// One unauthenticated epoch-0 record, from anyone able to target the
// connection's 5-tuple, must not be able to end an established association.
class DTLS_Epoch0_Inject_Test : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;
         results.push_back(run_one("server target", true));
         results.push_back(run_one("client target", false));
         return results;
      }

   private:
      Test::Result run_one(const std::string& subtest, bool target_server) {
         Test::Result result("DTLS epoch-0 inject: " + subtest);

         const auto rng = Test::new_shared_rng(this->test_name() + "/" + subtest);

         // allow_dtls_epoch0_restart() is off, which is the vulnerable
         // configuration and the default for every DTLS endpoint.
         auto assoc = make_association(result, rng, dtls_policy_without_epoch0_restart());

         result.test_is_true("DTLS handshake completed", assoc->pump());

         // The sequence number is chosen so that, immediately after handshake
         // completion, the bit at (m_window_highest - sequence) is unset and
         // already_seen() returns false. With m_window_highest = 2^48 and
         // m_window_bits = 0b1, sequence = 2^48 - 1 lands at offset 1 in the
         // window, where the bit is zero.
         const std::vector<uint8_t> body = {0xAA};
         const auto attack = unprotected_dtls_record(Botan::TLS::Record_Type::Handshake, (uint64_t(1) << 48) - 1, body);

         auto& target = target_server ? static_cast<Botan::TLS::Channel&>(*assoc->server)
                                      : static_cast<Botan::TLS::Channel&>(*assoc->client);
         result.test_no_throw("epoch-0 inject does not throw",
                              [&] { target.received_data(attack.data(), attack.size()); });

         result.test_is_true("target still active after inject", target.is_active());
         result.test_is_false("target not closed after inject", target.is_closed());

         // App data must still flow on the live keys.
         const std::vector<uint8_t> ping(8, 0xAA);
         const std::vector<uint8_t> pong(8, 0x55);
         assoc->server_recv.clear();
         assoc->client_recv.clear();
         assoc->client->send(ping);
         assoc->server->send(pong);
         result.test_is_true("app data still flows after inject", assoc->pump_until([&] {
            return assoc->server_recv == ping && assoc->client_recv == pong;
         }));

         return result;
      }
};

BOTAN_REGISTER_TEST("tls", "tls_dtls_epoch0_inject", DTLS_Epoch0_Inject_Test);

// A spoofed epoch-0 record at the top of the 48-bit sequence space must not
// advance the read replay window past anything the legitimate peer can still
// reach, which would silently drop every later record of its handshake.
class DTLS_Epoch0_Window_Tampering_Test : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("DTLS epoch-0 window tampering");

         const auto rng = Test::new_shared_rng(this->test_name());
         auto assoc = make_association(result, rng, dtls_policy_without_epoch0_restart());

         // One round-trip so the server has processed the first ClientHello and
         // its sequence numbers exist with the window highest at 0.
         result.test_is_true("client produced initial CH", !assoc->c2s.empty());
         assoc->pump_one();

         // Recentering the replay window here would drop every later
         // ClientHello and key exchange from the legitimate client.
         const std::vector<uint8_t> body = {0xAA};
         const auto attack = unprotected_dtls_record(Botan::TLS::Record_Type::Handshake, (uint64_t(1) << 48) - 1, body);
         result.test_no_throw("epoch-0 inject does not throw",
                              [&] { assoc->server->received_data(attack.data(), attack.size()); });

         result.test_is_true("handshake completed despite epoch-0 inject", assoc->pump());

         const std::vector<uint8_t> ping(8, 0xAA);
         const std::vector<uint8_t> pong(8, 0x55);
         assoc->server_recv.clear();
         assoc->client_recv.clear();
         assoc->client->send(ping);
         assoc->server->send(pong);
         result.test_is_true("app data flows after recovery", assoc->pump_until([&] {
            return assoc->server_recv == ping && assoc->client_recv == pong;
         }));

         return {result};
      }
};

BOTAN_REGISTER_TEST("tls", "tls_dtls_epoch0_window_tamper", DTLS_Epoch0_Window_Tampering_Test);

/*
* A DTLS server must have a cookie secret, but a stream server has no use for
* one. Looking it up regardless meant a credentials manager that reports an
* unsupported context by throwing could no longer construct a TLS 1.2 server.
*/
class TLS_Stream_Server_Cookie_Lookup_Test : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("stream TLS server construction ignores the DTLS cookie secret");

         auto rng = Test::new_shared_rng(this->test_name());
         auto creds = std::make_shared<Strict_Credentials>();
         auto policy = std::make_shared<DTLS12_Policy>(true /* allow TLS 1.2 as well */);
         auto callbacks = std::make_shared<Quiet_Callbacks>();

         result.test_no_throw("stream server constructs", [&] {
            Botan::TLS::Server(
               callbacks, std::make_shared<Botan::TLS::Session_Manager_Noop>(), creds, policy, rng, false);
         });

         result.test_throws("datagram server still reports the missing secret", [&] {
            Botan::TLS::Server(
               callbacks, std::make_shared<Botan::TLS::Session_Manager_Noop>(), creds, policy, rng, true);
         });

         return {result};
      }

   private:
      // Rejects every context it does not know, which is what a strict
      // application-supplied manager does.
      class Strict_Credentials final : public Botan::Credentials_Manager {
         public:
            Botan::SymmetricKey psk(const std::string& type,
                                    const std::string& context,
                                    const std::string& identity) override {
               throw Botan::Invalid_Argument("no PSK for " + type + "/" + context + "/" + identity);
            }
      };

      class Quiet_Callbacks final : public Botan::TLS::Callbacks {
         public:
            void tls_emit_data(std::span<const uint8_t> /*data*/) override {}

            void tls_record_received(uint64_t /*seq_no*/, std::span<const uint8_t> /*data*/) override {}

            void tls_alert(Botan::TLS::Alert /*alert*/) override {}

            std::string tls_peer_network_identity() override { return "test-peer"; }
      };
};

BOTAN_REGISTER_TEST("tls", "tls_stream_server_cookie_lookup", TLS_Stream_Server_Cookie_Lookup_Test);

/*
* RFC 5246 7.2.2 requires a fatally terminated connection to forget its keys and
* to become unresumable, and 7.2.1 says data arriving after a closure alert is
* ignored. These check the receive side of both, which previously only tore down
* on locally generated alerts.
*/
class TLS_Closure_Teardown_Test : public Test {
   private:
      // Session_Manager::remove() reaches application storage and is not
      // noexcept. A failure there must not be able to abort a fatal-alert
      // teardown partway through.
      class Throwing_Session_Manager final : public Botan::TLS::Session_Manager {
         public:
            explicit Throwing_Session_Manager(const std::shared_ptr<Botan::RandomNumberGenerator>& rng) :
                  Session_Manager(rng) {}

            void store(const Botan::TLS::Session& /*session*/, const Botan::TLS::Session_Handle& /*handle*/) override {}

            size_t remove(const Botan::TLS::Session_Handle& /*handle*/) override {
               throw Botan::Invalid_State("session storage is unavailable");
            }

            size_t remove_all() override { return 0; }

         protected:
            std::optional<Botan::TLS::Session> retrieve_one(const Botan::TLS::Session_Handle& /*handle*/) override {
               return std::nullopt;
            }

            std::vector<Botan::TLS::Session_with_Handle> find_some(const Botan::TLS::Server_Information& /*info*/,
                                                                   size_t /*max_sessions_hint*/) override {
               return {};
            }
      };

      Test::Result fatal_alert_teardown(const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         Test::Result result("received fatal alert destroys connection state");

         DTLS_Association_Options opts;
         opts.tolerate_fatal_alerts = true;
         auto assoc = make_association(result, rng, opts);
         if(!result.test_is_true("handshake completed", assoc->pump())) {
            return result;
         }

         result.test_no_throw("exporter works while active",
                              [&] { assoc->client->key_material_export("test label", "", 32); });

         assoc->server->send_fatal_alert(Botan::TLS::Alert::InternalError);
         result.test_is_true("server emitted the alert", !assoc->s2c.empty());

         std::vector<uint8_t> alert;
         std::swap(assoc->s2c, alert);
         result.test_no_throw("client accepts the alert record",
                              [&] { assoc->client->received_data(alert.data(), alert.size()); });

         result.test_sz_eq("the application saw the alert", assoc->client_cb->alerts_received(), size_t(1));
         result.test_is_true("client is closed", assoc->client->is_closed());
         result.test_is_true("client is no longer active", !assoc->client->is_active());
         result.test_is_true("handshake state is gone", !assoc->client->is_handshake_complete());

         result.test_throws("exporter is refused after a fatal alert",
                            [&] { assoc->client->key_material_export("test label", "", 32); });

         return result;
      }

      // RFC 5246 7.2.2 makes a fatally terminated connection's secrets unusable,
      // but a clean close_notify does not, and TLS 1.3 keeps its exporter
      // working across one. Keying the refusal on is_closed() broke both.
      Test::Result exporter_after_clean_close(const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         Test::Result result("exporter survives close_notify but not a fatal alert");

         DTLS_Association_Options opts;
         opts.tolerate_fatal_alerts = true;
         auto assoc = make_association(result, rng, opts);
         if(!result.test_is_true("handshake completed", assoc->pump())) {
            return result;
         }

         assoc->client->close();
         result.test_is_true("client is closed", assoc->client->is_closed());
         result.test_no_throw("exporter still works after close_notify",
                              [&] { assoc->client->key_material_export("test label", "", 32); });

         // A fatal alert is different: the teardown clears the active state, so
         // the exporter refuses on that ground too.
         auto fatal = make_association(result, rng, opts);
         if(!result.test_is_true("second handshake completed", fatal->pump())) {
            return result;
         }
         fatal->server->send_fatal_alert(Botan::TLS::Alert::InternalError);
         std::vector<uint8_t> alert;
         std::swap(fatal->s2c, alert);
         fatal->client->received_data(alert.data(), alert.size());
         result.test_throws("exporter refuses after a fatal alert",
                            [&] { fatal->client->key_material_export("test label", "", 32); });

         return result;
      }

      // The teardown touches application storage. If that throws before the
      // keys are destroyed, the channel is left half closed: inbound records
      // dropped, but is_active() still true and the write side still usable.
      Test::Result teardown_survives_a_throwing_session_manager(
         const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         Test::Result result("fatal teardown completes despite a throwing session manager");

         DTLS_Association_Options opts;
         opts.client_sessions = std::make_shared<Throwing_Session_Manager>(rng);
         opts.tolerate_fatal_alerts = true;
         auto assoc = make_association(result, rng, opts);
         if(!result.test_is_true("handshake completed", assoc->pump())) {
            return result;
         }

         // Locally generated fatal alert, which invalidates cached sessions
         // before the channel state is torn down.
         result.test_no_throw("local fatal alert does not surface the storage failure",
                              [&] { assoc->client->send_fatal_alert(Botan::TLS::Alert::InternalError); });

         result.test_is_true("client is closed", assoc->client->is_closed());
         result.test_is_true("client is not active", !assoc->client->is_active());
         result.test_is_true("connection state is gone", !assoc->client->is_handshake_complete());
         result.test_throws("writes are refused", [&] { assoc->client->send("nope"); });
         result.test_throws("exporter is refused", [&] { assoc->client->key_material_export("test label", "", 32); });

         // And the receive side, where the callback also runs before teardown.
         DTLS_Association_Options received_opts;
         received_opts.client_sessions = std::make_shared<Throwing_Session_Manager>(rng);
         received_opts.tolerate_fatal_alerts = true;
         auto received = make_association(result, rng, received_opts);
         if(!result.test_is_true("second handshake completed", received->pump())) {
            return result;
         }
         received->server->send_fatal_alert(Botan::TLS::Alert::InternalError);
         std::vector<uint8_t> alert;
         std::swap(received->s2c, alert);
         result.test_no_throw("received fatal alert does not surface the storage failure",
                              [&] { received->client->received_data(alert.data(), alert.size()); });
         result.test_is_true("client is closed", received->client->is_closed());
         result.test_is_true("connection state is gone", !received->client->is_handshake_complete());

         return result;
      }

      Test::Result ticket_invalidated(const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         Test::Result result("received fatal alert invalidates a ticket-backed session");

         DTLS_Association_Options opts;
         opts.policy = dtls_policy_reusing_session_tickets();
         opts.stateless_tickets = true;
         opts.tolerate_fatal_alerts = true;
         auto assoc = make_association(result, rng, opts);
         if(!result.test_is_true("handshake completed", assoc->pump())) {
            return result;
         }

         // Without reuse allowed, find() itself consumes the ticket and the
         // final check below would pass vacuously.
         const auto policy = dtls_policy_reusing_session_tickets();
         const auto cached =
            assoc->client_sessions->find(Botan::TLS::Server_Information("localhost"), *assoc->client_cb, *policy);
         if(!result.test_is_true("client cached a resumable session", !cached.empty())) {
            return result;
         }
         // The ServerHello session ID, which is all the channel used to track,
         // does not identify this session.
         result.test_is_true("the session is ticket-backed, not ID-backed", cached[0].handle.is_ticket());

         const auto recheck =
            assoc->client_sessions->find(Botan::TLS::Server_Information("localhost"), *assoc->client_cb, *policy);
         result.test_is_true("find() did not consume the ticket", !recheck.empty());

         assoc->server->send_fatal_alert(Botan::TLS::Alert::InternalError);
         std::vector<uint8_t> alert;
         std::swap(assoc->s2c, alert);
         assoc->client->received_data(alert.data(), alert.size());

         const auto after =
            assoc->client_sessions->find(Botan::TLS::Server_Information("localhost"), *assoc->client_cb, *policy);
         result.test_is_true("the ticket was removed from the client cache", after.empty());

         return result;
      }

      Test::Result data_after_close_notify(const std::shared_ptr<Botan::RandomNumberGenerator>& rng) {
         Test::Result result("data reordered behind a close_notify is ignored");

         DTLS_Association_Options opts;
         opts.tolerate_fatal_alerts = true;
         auto assoc = make_association(result, rng, opts);
         if(!result.test_is_true("handshake completed", assoc->pump())) {
            return result;
         }

         // Send application data and then close, but hand the client the
         // close_notify first. Reordering is ordinary for DTLS, and it must not
         // turn a clean shutdown into a fatal error.
         const std::string payload = "reordered";
         assoc->server->send(payload);
         std::vector<uint8_t> app_data;
         std::swap(assoc->s2c, app_data);
         result.test_is_true("app data record captured", !app_data.empty());

         assoc->server->close();
         std::vector<uint8_t> close_notify;
         std::swap(assoc->s2c, close_notify);
         result.test_is_true("close_notify record captured", !close_notify.empty());

         result.test_no_throw("client accepts the close_notify",
                              [&] { assoc->client->received_data(close_notify.data(), close_notify.size()); });
         result.test_is_true("client is closed", assoc->client->is_closed());

         result.test_no_throw("late application data is ignored, not rejected",
                              [&] { assoc->client->received_data(app_data.data(), app_data.size()); });
         result.test_is_true("the ignored data was not delivered", assoc->client_recv.empty());

         return result;
      }

   public:
      std::vector<Test::Result> run() override {
         const auto rng = Test::new_shared_rng(this->test_name());

         return {fatal_alert_teardown(rng),
                 ticket_invalidated(rng),
                 data_after_close_notify(rng),
                 exporter_after_clean_close(rng),
                 teardown_survives_a_throwing_session_manager(rng)};
      }
};

BOTAN_REGISTER_TEST("tls", "tls_closure_teardown", TLS_Closure_Teardown_Test);

#endif

}  // namespace

}  // namespace Botan_Tests
