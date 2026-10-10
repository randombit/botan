/*
* TLS transcript hash implementation for TLS 1.3
* (C) 2022 Jack Lloyd
*     2022 Hannes Rantzsch, René Meusel - neXenio GmbH
*     2026 René Meusel - Rohde & Schwarz Networks and Cybersecurity GmbH
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/tls_transcript_hash_13.h>

#include <botan/hash.h>
#include <botan/tls_ciphersuite.h>
#include <botan/tls_exceptn.h>
#include <botan/tls_extensions.h>
#include <botan/tls_messages_13.h>
#include <botan/internal/stl_util.h>
#include <botan/internal/tls_handshake_layer_13.h>
#include <botan/internal/tls_reader.h>

#include <utility>

namespace Botan::TLS {

Transcript_Hash_State::Transcript_Hash_State(TLS_Flavor flavor, std::shared_ptr<CryptoOperations> crypto) :
      m_flavor(flavor), m_crypto(std::move(crypto)) {}

Transcript_Hash_State::Transcript_Hash_State(TLS_Flavor flavor,
                                             std::string_view algo_spec,
                                             std::shared_ptr<CryptoOperations> crypto) :
      Transcript_Hash_State(flavor, std::move(crypto)) {
   set_algorithm(algo_spec);
}

Transcript_Hash_State::~Transcript_Hash_State() = default;

Transcript_Hash_State::Transcript_Hash_State(Transcript_Hash_State&& other) noexcept = default;
Transcript_Hash_State& Transcript_Hash_State::operator=(Transcript_Hash_State&& other) noexcept = default;

Transcript_Hash_State::Transcript_Hash_State(const Transcript_Hash_State& other) :
      m_flavor(other.m_flavor),
      m_crypto(other.m_crypto),
      m_hash((other.m_hash != nullptr) ? other.m_hash->copy_state() : nullptr),
      m_unprocessed_transcript(other.m_unprocessed_transcript),
      m_current(other.m_current),
      m_previous(other.m_previous),
      m_truncated(other.m_truncated) {}

namespace {

// TODO: This is a massive code duplication of the client hello parsing code,
//       as well as basic parsing of extensions. We should resolve this.
//
// Ad-hoc idea: When parsing the production objects, we could keep markers into
//              the original buffer. E.g. the PSK extensions would keep its off-
//              set into the entire client hello buffer. Using that offset we
//              could quickly identify the offset of the binders list slice the
//              buffer without re-parsing it.
//
// Finds the truncation offset in a serialization of Client Hello as defined in
// RFC 8446 4.2.11.2 used for the calculation of PSK binder MACs.
std::optional<size_t> find_client_hello_truncation_mark(std::span<const uint8_t> client_hello, TLS_Flavor flavor) {
   TLS_Data_Reader reader("Client Hello Truncation", client_hello);

   // legacy version
   reader.discard_next(2);

   // random
   reader.discard_next(32);

   // session ID
   const auto session_id_length = reader.get_byte();
   reader.discard_next(session_id_length);

   // Cookie (only for DTLS)
   if(flavor.is_datagram()) {
      // RFC 9147 5.3
      //    A DTLS 1.3-only client MUST set the legacy_cookie field to zero
      //    length. If a DTLS 1.3 ClientHello is received with any other value
      //    in this field, the server MUST abort the handshake with an
      //    "illegal_parameter" alert.
      const auto cookie_length = reader.get_byte();
      if(cookie_length != 0) {
         throw TLS_Exception(Alert::IllegalParameter, "DTLS 1.3 Client Hello has non-empty cookie");
      }
   }

   // cipher suites
   const auto ciphersuites_length = reader.get_uint16_t();
   reader.discard_next(ciphersuites_length);

   // compression methods
   const auto compression_methods_length = reader.get_byte();
   reader.discard_next(compression_methods_length);

   // extensions
   const auto extensions_length = reader.get_uint16_t();
   const auto extensions_offset = reader.read_so_far();
   while(reader.has_remaining() && reader.read_so_far() - extensions_offset < extensions_length) {
      const auto ext_type = static_cast<Extension_Code>(reader.get_uint16_t());
      const auto ext_length = reader.get_uint16_t();

      // skip over all extensions, finding the PSK extension to be truncated
      if(ext_type != Extension_Code::PresharedKey) {
         reader.discard_next(ext_length);
         continue;
      }

      // PSK identities list
      const auto identities_length = reader.get_uint16_t();
      reader.discard_next(identities_length);

      // check that only the binders are left in the buffer...
      const auto binders_length = reader.peek_uint16_t();
      if(binders_length != reader.remaining_bytes() - 2 /* binders_length */) {
         throw TLS_Exception(Alert::IllegalParameter,
                             "Failed to truncate Client Hello that doesn't end on the PSK binders list");
      }

      // the reader now points to the truncation point
      return reader.read_so_far();
   }

   // if no PSK extension was found, no truncation is necessary
   return std::nullopt;
}

std::vector<uint8_t> read_hash_state(std::unique_ptr<HashFunction>& hash) {
   // Botan does not support finalizing a HashFunction without resetting
   // the internal state of the hash. Hence we first copy the internal
   // state and then finalize the transient HashFunction.
   return hash->copy_state()->final_stdvec();
}

}  // namespace

void Transcript_Hash_State::update(HandshakeProtocolHeader tls_message_header,
                                   StrongSpan<const SerializedHandshakeMessage> serialized_message_s) {
   if(m_hash != nullptr) {
      m_hash->update(tls_message_header);

      // Check whether we should generate a truncated hash for supporting PSK
      // binder calculation or verification. See RFC 9846 4.3.11.2.
      const auto message_type = static_cast<Handshake_Type>(tls_message_header[0]);
      if(message_type == Handshake_Type::ClientHello) {
         const auto truncation_mark = find_client_hello_truncation_mark(serialized_message_s, m_flavor);
         if(truncation_mark.has_value()) {
            m_hash->update(serialized_message_s.get().first(*truncation_mark));
            m_truncated = read_hash_state(m_hash);
            m_hash->update(serialized_message_s.get().subspan(*truncation_mark));
         } else {
            m_truncated.clear();
            m_hash->update(serialized_message_s);
         }
      } else {
         m_truncated.clear();
         m_hash->update(serialized_message_s);
      }

      m_previous = std::exchange(m_current, read_hash_state(m_hash));
   } else {
      m_unprocessed_transcript.emplace_back(tls_message_header, serialized_message_s);
   }
}

void Transcript_Hash_State::respawn_after_hello_retry_request(
   const Hello_Retry_Request& hello_retry_request, std::optional<std::span<const uint8_t>> initial_client_hello_hash) {
   BOTAN_STATE_CHECK(m_unprocessed_transcript.empty());

   auto cipher = Ciphersuite::by_id(hello_retry_request.ciphersuite());
   BOTAN_ARG_CHECK(cipher.has_value(), "Unknown ciphersuite in HelloRetryRequest");
   initialize_hash(cipher->prf_algo());

   const auto ch1_hash = [&] {
      if(initial_client_hello_hash.has_value()) {
         return StrongSpan<const SerializedHandshakeMessage>(*initial_client_hello_hash);
      } else if(hello_retry_request.initial_client_hello_hash().has_value()) {
         return StrongSpan<const SerializedHandshakeMessage>(*hello_retry_request.initial_client_hello_hash());
      } else {
         throw Invalid_State("No initial ClientHello hash provided for transcript hash respawn");
      }
   }();

   // RFC 9846 4.1
   //    [...], when the server responds to a ClientHello with a HelloRetryRequest,
   //    the value of ClientHello1 is replaced with a special synthetic handshake
   //    message of handshake type "message_hash" [...]:
   update(TLS_Handshake_Layer::prepare_header(Handshake_Type::MessageHash, ch1_hash.size()), ch1_hash);

   const auto serialized_hrr = Handshake_Layer::serialize(hello_retry_request);
   update(TLS_Handshake_Layer::prepare_header(hello_retry_request.wire_type(), serialized_hrr.size()), serialized_hrr);
}

const Transcript_Hash& Transcript_Hash_State::current() const {
   BOTAN_STATE_CHECK(!m_current.empty());
   return m_current;
}

const Transcript_Hash& Transcript_Hash_State::previous() const {
   BOTAN_STATE_CHECK(!m_previous.empty());
   return m_previous;
}

const Transcript_Hash& Transcript_Hash_State::truncated() const {
   BOTAN_STATE_CHECK(!m_truncated.empty());
   return m_truncated;
}

void Transcript_Hash_State::set_algorithm(std::string_view algo_spec) {
   BOTAN_STATE_CHECK(m_hash == nullptr || m_hash->name() == algo_spec);
   if(m_hash != nullptr) {
      return;
   }

   initialize_hash(algo_spec);
}

void Transcript_Hash_State::initialize_hash(std::string_view algo_spec) {
   m_hash = m_crypto->create_hash(algo_spec, CryptoOperations::Hash_Usage::TranscriptHash);
   for(const auto& [header, msg] : m_unprocessed_transcript) {
      update(header, msg);
   }
   m_unprocessed_transcript.clear();
}

Transcript_Hash_State Transcript_Hash_State::clone() const {
   return *this;
}

}  // namespace Botan::TLS
