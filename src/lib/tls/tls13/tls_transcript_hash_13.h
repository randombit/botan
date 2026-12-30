/*
* TLS transcript hash implementation for TLS 1.3
* (C) 2022 Jack Lloyd
*     2022 Hannes Rantzsch, René Meusel - neXenio GmbH
*     2026 René Meusel - Rohde & Schwarz Networks and Cybersecurity GmbH
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_TLS_TRANSCRIPT_HASH_13_H_
#define BOTAN_TLS_TRANSCRIPT_HASH_13_H_

#include <botan/tls_crypto_operations.h>
#include <botan/tls_magic.h>
#include <botan/tls_version.h>
#include <botan/internal/tls_types_13.h>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace Botan {

class HashFunction;

}  // namespace Botan

namespace Botan::TLS {

class Hello_Retry_Request;

/**
 * Wraps the behaviour of the TLS 1.3 transcript hash as described in
 * RFC 8446 4.4.1. Particularly, it hides the complexity that the
 * utilized hash algorithm might become evident only after receiving
 * a server hello message.
 */
class BOTAN_TEST_API Transcript_Hash_State {
   public:
      explicit Transcript_Hash_State(TLS_Flavor flavor,
                                     std::shared_ptr<CryptoOperations> crypto = std::make_shared<CryptoOperations>());
      Transcript_Hash_State(TLS_Flavor flavor,
                            std::string_view algo_spec,
                            std::shared_ptr<CryptoOperations> crypto = std::make_shared<CryptoOperations>());
      ~Transcript_Hash_State();

      Transcript_Hash_State& operator=(const Transcript_Hash_State&) = delete;

      Transcript_Hash_State(Transcript_Hash_State&& other) noexcept;
      Transcript_Hash_State& operator=(Transcript_Hash_State&& other) noexcept;

      /**
       * Updates the transcript hash with a new handshake message where
       * @p tls_message_header is the 4-byte handshake message header and
       * @p serialized_message_s is the serialized handshake message.
       */
      void update(HandshakeProtocolHeader tls_message_header,
                  StrongSpan<const SerializedHandshakeMessage> serialized_message);

      /**
       * Reset the Transcript_Hash_State after issuing/receiving a
       * HelloRetryRequest. Note that on the server-side @p hello_retry_request
       * objects always carry the initial ClientHello hash, and the optional
       * @p initial_client_hello_hash parameter can therefore be omitted.
       */
      void respawn_after_hello_retry_request(const Hello_Retry_Request& hello_retry_request,
                                             std::optional<std::span<const uint8_t>> initial_client_hello_hash = {});

      /**
       * returns the latest transcript hash
       * (given an algorithm was already specified and some data was provided to `update`)
       */
      const Transcript_Hash& current() const;

      /**
       * returns the second-latest transcript hash
       * throws if no 'current' was ever replaced by a call to `update`
       */
      const Transcript_Hash& previous() const;

      /**
       * returns a truncated transcript hash (see RFC 8446 4.2.11.2)
       *
       * This is useful for implementing PSK binders in the PSK extension of
       * client hello. It is a transcript over a partially marshalled client
       * hello message. This hash is available only if the last processed
       * message was a client hello with a PSK extension.
       *
       * throws if no 'truncated' hash is available
       */
      const Transcript_Hash& truncated() const;

      void set_algorithm(std::string_view algo_spec);

      Transcript_Hash_State clone() const;

   private:
      // called by clone
      Transcript_Hash_State(const Transcript_Hash_State& other);

      void initialize_hash(std::string_view algo_spec);

   private:
      TLS_Flavor m_flavor;
      std::shared_ptr<CryptoOperations> m_crypto;
      std::unique_ptr<HashFunction> m_hash;

      // This buffer is filled with the data that is passed into
      // `update()` before `set_algorithm()` was called.
      std::vector<std::pair<HandshakeProtocolHeader, SerializedHandshakeMessage>> m_unprocessed_transcript;

      Transcript_Hash m_current;
      Transcript_Hash m_previous;
      Transcript_Hash m_truncated;
};

}  // namespace Botan::TLS

#endif  // BOTAN_TLS_TRANSCRIPT_HASH_13_H_
