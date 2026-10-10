/*
* TLS Client Hello Messages
* (C) 2004-2011,2015,2016 Jack Lloyd
*     2016 Matthias Gierlings
*     2017 Harry Reimann, Rohde & Schwarz Cybersecurity
*     2021 Elektrobit Automotive GmbH
*     2022 René Meusel, Hannes Rantzsch - neXenio GmbH
*     2026 René Meusel - Rohde & Schwarz Cybersecurity GmbH
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/tls_messages.h>
#include <botan/internal/tls_messages_internal.h>

#include <botan/hash.h>
#include <botan/mac.h>
#include <botan/mem_ops.h>
#include <botan/rng.h>
#include <botan/tls_callbacks.h>
#include <botan/tls_policy.h>
#include <botan/internal/concat_util.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/loadstor.h>
#include <botan/internal/tls_reader.h>
#include <algorithm>
#include <array>
#include <utility>

namespace Botan::TLS {

std::vector<uint8_t> make_hello_random(RandomNumberGenerator& rng,
                                       Callbacks& cb,
                                       const Policy& policy,
                                       const CryptoOperations& crypto) {
   auto buf = rng.random_vec<std::vector<uint8_t>>(32);

   if(policy.hash_hello_random()) {
      auto sha256 = crypto.create_hash("SHA-256", CryptoOperations::Hash_Usage::HelloRandom);
      sha256->update(buf);
      sha256->final(buf);
   }

   // TLS 1.3 does not require the insertion of a timestamp in the client hello
   // random. When offering both TLS 1.2 and 1.3 we nevertheless comply with the
   // legacy specification.
   if(policy.include_time_in_hello_random() && (policy.allow_tls12() || policy.allow_dtls12())) {
      const uint32_t time32 = static_cast<uint32_t>(std::chrono::system_clock::to_time_t(cb.tls_current_timestamp()));

      store_be(time32, buf.data());
   }

   return buf;
}

namespace {

/*
* A DTLS cookie is the time it was issued at, in seconds, then a tag naming the
* association it was issued on, then a MAC over those two, the ClientHello and
* the client's identity.
*
* RFC 6347 4.2.1 says
*
*    This specification increases the cookie size limit to 255 bytes for greater
*    future flexibility. The limit remains 32 for previous versions of DTLS.
*
* However some DTLS 1.2 clients, including the latest versions of NSS and GnuTLS,
* still reject a cookie larger than 32 bytes. So we truncate the MAC to 16 bytes
* to stay within the DTLS 1.0 limit.
*/
constexpr size_t DTLS_COOKIE_TIMESTAMP_BYTES = 8;
constexpr size_t DTLS_COOKIE_ASSOCIATION_BYTES = 8;
constexpr size_t DTLS_COOKIE_MAC_BYTES = 16;
constexpr size_t DTLS_COOKIE_BYTES =
   DTLS_COOKIE_TIMESTAMP_BYTES + DTLS_COOKIE_ASSOCIATION_BYTES + DTLS_COOKIE_MAC_BYTES;
static_assert(DTLS_COOKIE_BYTES <= 32);

using CookieAssociationTag = std::array<uint8_t, DTLS_COOKIE_ASSOCIATION_BYTES>;
using CookieMacBytes = std::array<uint8_t, DTLS_COOKIE_MAC_BYTES>;

uint64_t dtls_cookie_timestamp(std::chrono::system_clock::time_point when) {
   return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(when.time_since_epoch()).count());
}

CookieAssociationTag dtls_cookie_association_tag(std::span<const uint8_t> association,
                                                 std::span<const uint8_t> cookie_secret,
                                                 const CryptoOperations& crypto) {
   /* If there is no association info just use an all-zero tag */
   if(association.empty()) {
      return CookieAssociationTag{};
   }

   BOTAN_ARG_CHECK(!cookie_secret.empty(), "DTLS cookie secret must not be empty");

   auto hmac = crypto.create_mac("HMAC(SHA-256)", CryptoOperations::MAC_Usage::DtlsCookie);
   hmac->set_key(cookie_secret);

   /*
   * Here we are using the same secret as used to generate the cookie MAC. Not
   * strictly ideal with regards to domain separation, but the only time this
   * could conflict is when the clock is exactly
   *
   * $ python -c 'print(int.from_bytes([ord(c) for c in "DTLS coo"]))'
   * 4923644212532178799
   *
   * Following the Unix timestamp scheme, that will be in about 156 billion
   * years. Someone should clean this up before then.
   */
   hmac->update("DTLS cookie association");
   hmac->update(association);

   const auto mac = hmac->final_stdvec();
   return typecast_copy<CookieAssociationTag>(std::span{mac}.first<DTLS_COOKIE_ASSOCIATION_BYTES>());
}

CookieMacBytes dtls_cookie_mac(uint64_t timestamp,
                               std::span<const uint8_t, DTLS_COOKIE_ASSOCIATION_BYTES> association_tag,
                               std::span<const uint8_t> client_hello_bits,
                               std::string_view client_identity,
                               std::span<const uint8_t> cookie_secret,
                               const CryptoOperations& crypto) {
   BOTAN_ARG_CHECK(!cookie_secret.empty(), "DTLS cookie secret must not be empty");

   BOTAN_ARG_CHECK(!client_identity.empty(), "DTLS cookie calculation requires the peer identity be set");

   auto hmac = crypto.create_mac("HMAC(SHA-256)", CryptoOperations::MAC_Usage::DtlsCookie);
   hmac->set_key(cookie_secret);

   hmac->update_be(timestamp);
   hmac->update(association_tag);
   hmac->update_be(static_cast<uint64_t>(client_hello_bits.size()));
   hmac->update(client_hello_bits);
   hmac->update_be(static_cast<uint64_t>(client_identity.size()));
   hmac->update(client_identity);

   const auto mac = hmac->final_stdvec();
   return typecast_copy<CookieMacBytes>(std::span{mac}.first<DTLS_COOKIE_MAC_BYTES>());
}

}  // namespace

std::vector<uint8_t> calculate_cookie(std::span<const uint8_t> client_hello_bits,
                                      std::string_view client_identity,
                                      std::span<const uint8_t> cookie_secret,
                                      std::chrono::system_clock::time_point now,
                                      const CryptoOperations& crypto,
                                      std::span<const uint8_t> association) {
   const uint64_t timestamp = dtls_cookie_timestamp(now);
   const auto association_tag = dtls_cookie_association_tag(association, cookie_secret, crypto);
   const auto cookie =
      dtls_cookie_mac(timestamp, association_tag, client_hello_bits, client_identity, cookie_secret, crypto);
   return concat<std::vector<uint8_t>>(store_be(timestamp), association_tag, cookie);
}

bool verify_dtls_cookie(std::span<const uint8_t> cookie,
                        std::span<const uint8_t> client_hello_bits,
                        std::string_view client_identity,
                        std::span<const uint8_t> cookie_secret,
                        std::chrono::system_clock::time_point now,
                        std::optional<std::chrono::seconds> lifetime,
                        const CryptoOperations& crypto) {
   // Either an unexpected cookie size or a CH without a cookie set; either way
   // reject without wasting time on the MAC
   if(cookie.size() != DTLS_COOKIE_BYTES) {
      return false;
   }

   const uint64_t issued = load_be(cookie.first<DTLS_COOKIE_TIMESTAMP_BYTES>());

   if(lifetime.has_value()) {
      /*
      We accept cookies even from the future with respect to our clock
      since the cookie may have been issued by another server with the
      same cookie secret whose clock is ahead of ours.
      */

      const uint64_t current = dtls_cookie_timestamp(now);
      const uint64_t distance = (current >= issued) ? (current - issued) : (issued - current);

      if(!std::cmp_less_equal(distance, lifetime->count())) {
         return false;
      }
   }

   const auto association_tag = cookie.subspan<DTLS_COOKIE_TIMESTAMP_BYTES, DTLS_COOKIE_ASSOCIATION_BYTES>();
   const auto mac = dtls_cookie_mac(issued, association_tag, client_hello_bits, client_identity, cookie_secret, crypto);
   return CT::is_equal<uint8_t>(cookie.last(DTLS_COOKIE_MAC_BYTES), mac).as_bool();
}

bool verify_dtls_cookie_for_association(std::span<const uint8_t> cookie,
                                        std::span<const uint8_t> client_hello_bits,
                                        std::string_view client_identity,
                                        std::span<const uint8_t> cookie_secret,
                                        std::chrono::system_clock::time_point now,
                                        std::optional<std::chrono::seconds> lifetime,
                                        const CryptoOperations& crypto,
                                        std::span<const uint8_t> association) {
   // Else the tag asked for would be the one of a cookie naming no association
   BOTAN_ARG_CHECK(!association.empty(), "DTLS association must be identified");

   if(!verify_dtls_cookie(cookie, client_hello_bits, client_identity, cookie_secret, now, lifetime, crypto)) {
      return false;
   }

   const auto cookie_assoc = cookie.subspan(DTLS_COOKIE_TIMESTAMP_BYTES, DTLS_COOKIE_ASSOCIATION_BYTES);
   const auto association_tag = dtls_cookie_association_tag(association, cookie_secret, crypto);

   return CT::is_equal<uint8_t>(cookie_assoc, association_tag).as_bool();
}

Client_Hello_Internal::Client_Hello_Internal(std::span<const uint8_t> buf,
                                             TLS_Flavor flavor,
                                             const CryptoOperations& crypto) {
   /*
   Minimum possible client hello

   version: 2 bytes
   random: 32 bytes
   session_id len: 1 byte
   ciphersuite_len: 2
   ciphersuite (single): 2
   compression_len: 1
   compression (single): 1
   */

   constexpr size_t MinimumClientHelloBytes = 2 + 32 + 1 + 2 + 2 + 1 + 1;
   if(buf.size() < MinimumClientHelloBytes) {
      throw Decoding_Error("Client_Hello: Packet corrupted");
   }

   TLS_Data_Reader reader("ClientHello", buf);

   const uint8_t major_version = reader.get_byte();
   const uint8_t minor_version = reader.get_byte();

   m_legacy_version = Protocol_Version(major_version, minor_version);

   // The DTLS ClientHello is not byte-compatible with the TLS ClientHello.
   // Hence, if the legacy version disagrees with the expected transport
   // flavor, we emit a decoding error alert.
   if(m_legacy_version.is_datagram_protocol() != flavor.is_datagram()) {
      throw Decoding_Error("Client_Hello: Received an unexpected protocol flavor");
   }

   // DTLS has an additional 1 byte cookie length field
   if(m_legacy_version.is_datagram_protocol() && buf.size() < MinimumClientHelloBytes + 1) {
      throw Decoding_Error("Client_Hello: DTLS packet corrupted");
   }

   m_random = reader.get_fixed<uint8_t>(32);
   m_session_id = Session_ID(reader.get_range<uint8_t>(1, 0, 32));

   if(m_legacy_version.is_datagram_protocol()) {
      auto sha256 = crypto.create_hash("SHA-256", CryptoOperations::Hash_Usage::DtlsCookie);
      sha256->update(reader.get_data_read_so_far());

      m_hello_cookie = reader.get_range<uint8_t>(1, 0, 255);

      sha256->update(reader.get_remaining());
      m_cookie_input_bits = sha256->final_stdvec();
   }

   m_suites = reader.get_range_vector<uint16_t>(2, 1, 32767);
   m_comp_methods = reader.get_range_vector<uint8_t>(1, 1, 255);

   m_extensions.deserialize(reader, Connection_Side::Client, Handshake_Type::ClientHello);
}

Protocol_Version Client_Hello_Internal::version() const {
   // RFC 8446 4.2.1
   //    If [the "supported_versions"] extension is not present, servers
   //    which are compliant with this specification and which also support
   //    TLS 1.2 MUST negotiate TLS 1.2 or prior as specified in [RFC5246],
   //    even if ClientHello.legacy_version is 0x0304 or later.
   //
   // RFC 8446 4.2.1
   //    Servers MUST be prepared to receive ClientHellos that include
   //    [the supported_versions] extension but do not include 0x0304 in
   //    the list of versions.
   //
   // RFC 8446 4.1.2
   //    TLS 1.3 ClientHellos are identified as having a legacy_version of
   //    0x0303 and a supported_versions extension present with 0x0304 as
   //    the highest version indicated therein.
   const bool is_dtls = m_legacy_version.is_datagram_protocol();
   const auto protocol_version_13 = is_dtls ? Protocol_Version::DTLS_V13 : Protocol_Version::TLS_V13;
   if(!extensions().has<Supported_Versions>() ||
      !extensions().get<Supported_Versions>()->supports(protocol_version_13)) {
      return is_dtls ? Protocol_Version::DTLS_V12 : Protocol_Version::TLS_V12;
   }

   // Note: The Client_Hello_13 class will make sure that legacy_version
   //       is exactly 0x0303 (aka ossified TLS 1.2)
   return protocol_version_13;
}

Client_Hello::Client_Hello(Client_Hello&&) noexcept = default;
Client_Hello& Client_Hello::operator=(Client_Hello&&) noexcept = default;

Client_Hello::~Client_Hello() = default;

Client_Hello::Client_Hello() : m_data(std::make_unique<Client_Hello_Internal>()) {}

/*
* Read a counterparty client hello
*/
Client_Hello::Client_Hello(std::unique_ptr<Client_Hello_Internal> data) : m_data(std::move(data)) {
   BOTAN_ASSERT_NONNULL(m_data);
}

Handshake_Type Client_Hello::type() const {
   return Handshake_Type::ClientHello;
}

Protocol_Version Client_Hello::legacy_version() const {
   return m_data->legacy_version();
}

const std::vector<uint8_t>& Client_Hello::random() const {
   return m_data->random();
}

const Session_ID& Client_Hello::session_id() const {
   return m_data->session_id();
}

const std::vector<uint8_t>& Client_Hello::compression_methods() const {
   return m_data->comp_methods();
}

const std::vector<uint16_t>& Client_Hello::ciphersuites() const {
   return m_data->ciphersuites();
}

std::set<Extension_Code> Client_Hello::extension_types() const {
   return m_data->extensions().extension_types();
}

const Extensions& Client_Hello::extensions() const {
   return m_data->extensions();
}

/*
* Serialize a Client Hello message
*/
std::vector<uint8_t> Client_Hello::serialize() const {
   std::vector<uint8_t> buf;
   buf.reserve(1024);  // working around GCC warning

   buf.push_back(m_data->legacy_version().major_version());
   buf.push_back(m_data->legacy_version().minor_version());
   buf += m_data->random();

   append_tls_length_value(buf, m_data->session_id().get(), 1);

   if(m_data->legacy_version().is_datagram_protocol()) {
      append_tls_length_value(buf, m_data->hello_cookie(), 1);
   }

   append_tls_length_value(buf, m_data->ciphersuites(), 2);
   append_tls_length_value(buf, m_data->comp_methods(), 1);

   /*
   * May not want to send extensions at all in some cases. If so,
   * should include SCSV value (if reneg info is empty, if not we are
   * renegotiating with a modern server)
   */

   buf += m_data->extensions().serialize(Connection_Side::Client);

   return buf;
}

std::vector<uint8_t> Client_Hello::cookie_input_data() const {
   BOTAN_STATE_CHECK(!m_data->hello_cookie_input_bits().empty());

   return m_data->hello_cookie_input_bits();
}

/*
* Check if we offered this ciphersuite
*/
bool Client_Hello::offered_suite(uint16_t ciphersuite) const {
   return std::find(m_data->ciphersuites().cbegin(), m_data->ciphersuites().cend(), ciphersuite) !=
          m_data->ciphersuites().cend();
}

std::vector<Signature_Scheme> Client_Hello::signature_schemes() const {
   if(const Signature_Algorithms* sigs = m_data->extensions().get<Signature_Algorithms>()) {
      return sigs->supported_schemes();
   }
   return {};
}

std::vector<Signature_Scheme> Client_Hello::certificate_signature_schemes() const {
   // RFC 8446 4.2.3
   //   If no "signature_algorithms_cert" extension is present, then the
   //   "signature_algorithms" extension also applies to signatures appearing
   //   in certificates.
   if(const Signature_Algorithms_Cert* sigs = m_data->extensions().get<Signature_Algorithms_Cert>()) {
      return sigs->supported_schemes();
   } else {
      return signature_schemes();
   }
}

std::vector<Group_Params> Client_Hello::supported_ecc_curves() const {
   if(const Supported_Groups* groups = m_data->extensions().get<Supported_Groups>()) {
      return groups->ec_groups();
   }
   return {};
}

std::vector<Group_Params> Client_Hello::supported_dh_groups() const {
   if(const Supported_Groups* groups = m_data->extensions().get<Supported_Groups>()) {
      return groups->dh_groups();
   }
   return std::vector<Group_Params>();
}

std::string Client_Hello::sni_hostname() const {
   if(const Server_Name_Indicator* sni = m_data->extensions().get<Server_Name_Indicator>()) {
      return sni->host_name();
   }
   return "";
}

bool Client_Hello::offered_tls13() const {
   return m_data->version().is_tls_13_or_later();
}

std::vector<Protocol_Version> Client_Hello::supported_versions() const {
   if(const Supported_Versions* versions = m_data->extensions().get<Supported_Versions>()) {
      return versions->versions();
   }
   return {};
}

bool Client_Hello::supports_alpn() const {
   return m_data->extensions().has<Application_Layer_Protocol_Notification>();
}

bool Client_Hello::sent_signature_algorithms() const {
   return m_data->extensions().has<Signature_Algorithms>();
}

std::vector<std::string> Client_Hello::next_protocols() const {
   if(const auto* alpn = m_data->extensions().get<Application_Layer_Protocol_Notification>()) {
      return alpn->protocols();
   }
   return {};
}

std::vector<uint16_t> Client_Hello::srtp_profiles() const {
   if(const SRTP_Protection_Profiles* srtp = m_data->extensions().get<SRTP_Protection_Profiles>()) {
      return srtp->profiles();
   }
   return {};
}

const std::vector<uint8_t>& Client_Hello::cookie() const {
   return m_data->hello_cookie();
}

Client_Hello_12_Shim::Client_Hello_12_Shim(std::unique_ptr<Client_Hello_Internal> data) :
      Client_Hello(std::move(data)) {}

Client_Hello_12_Shim::Client_Hello_12_Shim(std::span<const uint8_t> buf, TLS_Flavor flavor) :
      Client_Hello_12_Shim(std::make_unique<Client_Hello_Internal>(buf, flavor)) {}

}  // namespace Botan::TLS
