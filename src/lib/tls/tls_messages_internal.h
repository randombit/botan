/*
* TLS Client/Server Hello Internal Data Containers
* (C) 2004-2026 Jack Lloyd
*     2021 Elektrobit Automotive GmbH
*     2022 René Meusel, Hannes Rantzsch - neXenio GmbH
*     2026 René Meusel - Rohde & Schwarz Cybersecurity GmbH
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_TLS_MESSAGES_INTERNAL_H_
#define BOTAN_TLS_MESSAGES_INTERNAL_H_

#include <botan/tls_crypto_operations.h>

#include <botan/tls_extensions.h>
#include <botan/tls_session.h>
#include <botan/tls_version.h>
#include <botan/internal/hex_array.h>
#include <chrono>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace Botan {
class RandomNumberGenerator;

namespace TLS {
class Callbacks;
class Policy;
}  // namespace TLS

}  // namespace Botan

namespace Botan::TLS {

/**
 * RFC 8446 4.1.3:
 *   For reasons of backward compatibility with middleboxes, the
 *   HelloRetryRequest message uses the same structure as the ServerHello, but
 *   with Random set to the special value of the SHA-256 of "HelloRetryRequest":
 */
constexpr auto HELLO_RETRY_REQUEST_MARKER =
   hex_decode_array("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C");

/**
 * Generate a (client) hello random value.
 *
 * Depending on the policy, the RNG output may be hashed and if TLS 1.2 is
 * offered, the random value may contain a timestamp.
 */
std::vector<uint8_t> make_hello_random(RandomNumberGenerator& rng,
                                       Callbacks& cb,
                                       const Policy& policy,
                                       const CryptoOperations& crypto);

/**
 * Generate a server hello random value for the given protocol version.
 *
 * Depending on the protocol version, the random value is generated differently.
 * For instance, TLS 1.2 requested a timestamp in the random value. Also, when
 * downgrading to TLS 1.2 from a peer that could also negotiate TLS 1.3, the
 * random value must be slightly modified to signal the downgrade.
 */
std::vector<uint8_t> make_server_hello_random(RandomNumberGenerator& rng,
                                              Protocol_Version offered_version,
                                              Callbacks& cb,
                                              const Policy& policy,
                                              TLS_Flavor flavor,
                                              const CryptoOperations& crypto);

/**
 * The Brainpool group code points of RFC 7027 are only defined up to TLS 1.2,
 * those of RFC 8734 and all KEM groups only for TLS 1.3.
 */
bool group_usable_in_version(Group_Params group, Protocol_Version version);

/**
 * Filter @p groups by group_usable_in_version()
 */
std::vector<Group_Params> groups_usable_in_version(std::span<const Group_Params> groups, Protocol_Version version);

/**
 * The policy's key_exchange_groups(), less the elliptic curve groups smaller
 * than its minimum_ecdh_group_size() and the finite field groups smaller than
 * its minimum_dh_group_size(). The classical part of a hybrid group is not
 * counted.
 */
std::vector<Group_Params> acceptable_key_exchange_groups(const Policy& policy);

/**
 * Return true if @p group is an elliptic curve group, or an unknown group outside
 * the FFDHE range which the application may implement as a curve via the callbacks
 */
bool group_may_be_ecc(Group_Params group);

/**
 * Create the cookie a DTLS server answers a ClientHello with. Used by both the
 * DTLS 1.2 HelloVerifyRequest and the DTLS 1.3 HelloRetryRequest cookie
 * extension.
 *
 * The cookie holds the time @p now and a MAC under @p cookie_secret over that
 * time, the ClientHello and the client's identity. A server can therefore
 * check it, with verify_dtls_cookie(), without having kept anything.
 *
 * A server answering a ClientHello that arrived on an association it holds
 * (RFC 6347 4.2.8) passes as @p association a value which that association
 * alone has. The cookie then names the association, for
 * verify_dtls_cookie_for_association() to check. Otherwise @p association is
 * empty.
 */
BOTAN_TEST_API std::vector<uint8_t> calculate_cookie(std::span<const uint8_t> client_hello_bits,
                                                     std::string_view client_identity,
                                                     std::span<const uint8_t> cookie_secret,
                                                     std::chrono::system_clock::time_point now,
                                                     const CryptoOperations& crypto,
                                                     std::span<const uint8_t> association = {});

/**
 * Check a cookie returned in a ClientHello against what calculate_cookie()
 * issues for that ClientHello, identity and secret.
 *
 * The cookie must also have been issued no more than @p lifetime away from
 * @p now. Without a @p lifetime a cookie of any age is accepted.
 *
 * Which association the cookie names, if any, makes no difference here: it
 * shows the client reachable all the same.
 */
BOTAN_TEST_API bool verify_dtls_cookie(std::span<const uint8_t> cookie,
                                       std::span<const uint8_t> client_hello_bits,
                                       std::string_view client_identity,
                                       std::span<const uint8_t> cookie_secret,
                                       std::chrono::system_clock::time_point now,
                                       std::optional<std::chrono::seconds> lifetime,
                                       const CryptoOperations& crypto);

/**
 * As verify_dtls_cookie(), and the cookie must also be one that
 * calculate_cookie() issued for @p association, which cannot be empty.
 */
BOTAN_TEST_API bool verify_dtls_cookie_for_association(std::span<const uint8_t> cookie,
                                                       std::span<const uint8_t> client_hello_bits,
                                                       std::string_view client_identity,
                                                       std::span<const uint8_t> cookie_secret,
                                                       std::chrono::system_clock::time_point now,
                                                       std::optional<std::chrono::seconds> lifetime,
                                                       const CryptoOperations& crypto,
                                                       std::span<const uint8_t> association);

/**
 * Name of the TLS 1.2 PRF, as passed to CryptoOperations::create_kdf(), for
 * a ciphersuite's prf_algo()
 */
std::string tls12_prf_name(std::string_view prf_algo);

/**
 * Parse a "status_request" extension. In a ClientHello, a request for any
 * status_type other than "ocsp" is not supported and is treated as an unknown
 * extension.
 */
std::unique_ptr<Extension> make_certificate_status_request(TLS_Data_Reader& reader,
                                                           uint16_t extension_size,
                                                           Handshake_Type message_type,
                                                           Connection_Side from);

/**
 * Version-agnostic internal client hello data container that allows
 * parsing Client_Hello messages without prior knowledge of the contained
 * protocol version.
 */
class Client_Hello_Internal {
   public:
      Client_Hello_Internal() : m_comp_methods({0}) {}

      explicit Client_Hello_Internal(std::span<const uint8_t> buf,
                                     TLS_Flavor flavor,
                                     const CryptoOperations& crypto = CryptoOperations());

      /**
       * This distinguishes between a TLS 1.3 compliant Client Hello (containing
       * the "supported_version" extension) and legacy Client Hello messages.
       *
       * @return TLS 1.3 if the Client Hello contains "supported_versions", or
       *         the content of the "legacy_version" version field if it
       *         indicates (D)TLS 1.2 or older, or
       *         (D)TLS 1.2 if the "legacy_version" was some other odd value.
       */
      Protocol_Version version() const;

      Protocol_Version legacy_version() const { return m_legacy_version; }

      const Session_ID& session_id() const { return m_session_id; }

      const std::vector<uint8_t>& random() const { return m_random; }

      const std::vector<uint16_t>& ciphersuites() const { return m_suites; }

      const std::vector<uint8_t>& comp_methods() const { return m_comp_methods; }

      const std::vector<uint8_t>& hello_cookie() const { return m_hello_cookie; }

      const std::vector<uint8_t>& hello_cookie_input_bits() const { return m_cookie_input_bits; }

      const Extensions& extensions() const { return m_extensions; }

      Extensions& extensions() { return m_extensions; }

   public:
      Protocol_Version m_legacy_version;    // NOLINT(*-non-private-member-variable*)
      Session_ID m_session_id;              // NOLINT(*-non-private-member-variable*)
      std::vector<uint8_t> m_random;        // NOLINT(*-non-private-member-variable*)
      std::vector<uint16_t> m_suites;       // NOLINT(*-non-private-member-variable*)
      std::vector<uint8_t> m_comp_methods;  // NOLINT(*-non-private-member-variable*)
      Extensions m_extensions;              // NOLINT(*-non-private-member-variable*)

      // These fields are only for DTLS:
      std::vector<uint8_t> m_hello_cookie;       // NOLINT(*-non-private-member-variable*)
      std::vector<uint8_t> m_cookie_input_bits;  // NOLINT(*-non-private-member-variable*)
};

/**
* Version-agnostic internal server hello data container that allows
* parsing Server_Hello messages without prior knowledge of the contained
* protocol version.
*/
class Server_Hello_Internal final {
   public:
      /**
       * Deserialize a Server Hello message
       */
      explicit Server_Hello_Internal(std::span<const uint8_t> buf, TLS_Flavor flavor);

      Server_Hello_Internal(Protocol_Version lv,
                            Session_ID sid,
                            std::vector<uint8_t> r,
                            const uint16_t cs,
                            const uint8_t cm,
                            bool is_hrr = false) :
            m_legacy_version(lv),
            m_session_id(std::move(sid)),
            m_random(std::move(r)),
            m_is_hello_retry_request(is_hrr),
            m_ciphersuite(cs),
            m_comp_method(cm) {}

      Protocol_Version version() const;

      Protocol_Version legacy_version() const { return m_legacy_version; }

      const Session_ID& session_id() const { return m_session_id; }

      const std::vector<uint8_t>& random() const { return m_random; }

      uint16_t ciphersuite() const { return m_ciphersuite; }

      uint8_t comp_method() const { return m_comp_method; }

      bool is_hello_retry_request() const { return m_is_hello_retry_request; }

      const Extensions& extensions() const { return m_extensions; }

      Extensions& extensions() { return m_extensions; }

   private:
      Protocol_Version m_legacy_version;
      Session_ID m_session_id;
      std::vector<uint8_t> m_random;
      bool m_is_hello_retry_request;
      uint16_t m_ciphersuite;
      uint8_t m_comp_method;

      Extensions m_extensions;
};

}  // namespace Botan::TLS

#endif
