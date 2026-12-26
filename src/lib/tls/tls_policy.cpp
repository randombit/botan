/*
* Policies for TLS
* (C) 2004-2010,2012,2015,2016 Jack Lloyd
*     2016 Christian Mainka
*     2017 Harry Reimann, Rohde & Schwarz Cybersecurity
*     2022 René Meusel, Hannes Rantzsch - neXenio GmbH
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/tls_policy.h>

#include <botan/pk_keys.h>
#include <botan/tls_algos.h>
#include <botan/tls_ciphersuite.h>
#include <botan/tls_exceptn.h>
#include <botan/tls_signature_scheme.h>
#include <botan/internal/int_utils.h>
#include <botan/internal/stl_util.h>
#include <botan/internal/tls_messages_internal.h>
#include <algorithm>
#include <chrono>
#include <limits>
#include <optional>
#include <sstream>

namespace Botan::TLS {

bool Policy::allow_ssl_key_log_file() const {
   return false;
}

std::vector<Signature_Scheme> Policy::allowed_signature_schemes() const {
   std::vector<Signature_Scheme> schemes;

   for(const Signature_Scheme scheme : Signature_Scheme::all_available_schemes()) {
      const bool sig_allowed = allowed_signature_method(scheme.algorithm_name());

      const std::string hash_used = scheme.hash_function_name();
      const bool hash_allowed = hash_used.empty() || allowed_signature_hash(hash_used);

      if(sig_allowed && hash_allowed) {
         schemes.push_back(scheme);
      }
   }

   return schemes;
}

std::vector<Signature_Scheme> Policy::acceptable_signature_schemes() const {
   return this->allowed_signature_schemes();
}

std::optional<std::vector<Signature_Scheme>> Policy::acceptable_certificate_signature_schemes() const {
   // advertise only acceptable_signature_schemes(), and don't check certificate signatures
   return std::nullopt;
}

std::vector<std::string> Policy::allowed_ciphers() const {
   return {
      //"AES-256/OCB(12)",
      "AES-256/GCM",
      "AES-128/GCM",
      "ChaCha20Poly1305",
      //"AES-256/CCM",
      //"AES-128/CCM",
      //"AES-256/CCM(8)",
      //"AES-128/CCM(8)",
      //"Camellia-256/GCM",
      //"Camellia-128/GCM",
      //"ARIA-256/GCM",
      //"ARIA-128/GCM",
      //"AES-256",
      //"AES-128",
      //"3DES",
   };
}

std::vector<std::string> Policy::allowed_signature_hashes() const {
   return {
      "SHA-512",
      "SHA-384",
      "SHA-256",
   };
}

std::vector<std::string> Policy::allowed_macs() const {
   /*
   SHA-256 is preferred because the Lucky13 countermeasure works
   somewhat better for SHA-256 vs SHA-384:
   https://github.com/randombit/botan/pull/675
   */
   return {
      "AEAD",
      "SHA-256",
      "SHA-384",
      "SHA-1",
   };
}

std::vector<std::string> Policy::allowed_key_exchange_methods() const {
   return {
      //"ECDHE_PSK",
      //"PSK",
      "ECDH",
      //"DH",
      //"RSA",
   };
}

std::vector<std::string> Policy::allowed_signature_methods() const {
   return {
      "ML-DSA", "ECDSA", "RSA",
      //"IMPLICIT",
   };
}

bool Policy::allowed_signature_method(std::string_view sig_method) const {
   return value_exists(allowed_signature_methods(), sig_method);
}

bool Policy::allowed_signature_hash(std::string_view sig_hash) const {
   return value_exists(allowed_signature_hashes(), sig_hash);
}

bool Policy::use_ecc_point_compression() const {
   return false;
}

namespace {

std::optional<size_t> ecdh_group_bits(Group_Params group) {
   switch(group.code()) {
      case Group_Params_Code::X25519:
         return 255;
      case Group_Params_Code::SECP256R1:
      case Group_Params_Code::BRAINPOOL256R1:
      case Group_Params_Code::BRAINPOOL256R1TLS13:
         return 256;
      case Group_Params_Code::SECP384R1:
      case Group_Params_Code::BRAINPOOL384R1:
      case Group_Params_Code::BRAINPOOL384R1TLS13:
         return 384;
      case Group_Params_Code::X448:
         return 448;
      case Group_Params_Code::BRAINPOOL512R1:
      case Group_Params_Code::BRAINPOOL512R1TLS13:
         return 512;
      case Group_Params_Code::SECP521R1:
         return 521;
      default:
         // Hybrids, pure PQ, FFDHE, and groups the application implements
         return std::nullopt;
   }
}

std::optional<size_t> dh_group_bits(Group_Params group) {
   switch(group.code()) {
      case Group_Params_Code::FFDHE_2048:
         return 2048;
      case Group_Params_Code::FFDHE_3072:
         return 3072;
      case Group_Params_Code::FFDHE_4096:
         return 4096;
      case Group_Params_Code::FFDHE_6144:
         return 6144;
      case Group_Params_Code::FFDHE_8192:
         return 8192;
      default:
         return std::nullopt;
   }
}

}  // namespace

std::vector<Group_Params> acceptable_key_exchange_groups(const Policy& policy) {
   auto groups = policy.key_exchange_groups();
   const size_t min_ecdh_bits = policy.minimum_ecdh_group_size();
   const size_t min_dh_bits = policy.minimum_dh_group_size();

   std::erase_if(groups, [&](Group_Params group) {
      if(const auto bits = ecdh_group_bits(group)) {
         return bits.value() < min_ecdh_bits;
      }
      if(const auto bits = dh_group_bits(group)) {
         return bits.value() < min_dh_bits;
      }
      return false;
   });

   return groups;
}

Group_Params Policy::choose_key_exchange_group(const std::vector<Group_Params>& supported_by_peer,
                                               const std::vector<Group_Params>& offered_by_peer) const {
   if(supported_by_peer.empty()) {
      return Group_Params::NONE;
   }

   const auto our_groups = acceptable_key_exchange_groups(*this);

   // First check if the peer sent a PQ share of a group we also support
   for(auto share : offered_by_peer) {
      if(share.is_post_quantum() && value_exists(our_groups, share)) {
         return share;
      }
   }

   // Then check if the peer offered a PQ algo we also support
   for(auto share : supported_by_peer) {
      if(share.is_post_quantum() && value_exists(our_groups, share)) {
         return share;
      }
   }

   // Prefer groups that were offered by the peer for the sake of saving
   // an additional round trip. For TLS 1.2, this won't be used.
   for(auto g : offered_by_peer) {
      if(value_exists(our_groups, g)) {
         return g;
      }
   }

   // If no pre-offered groups fit our supported set, we prioritize our
   // own preference.
   for(auto g : our_groups) {
      if(value_exists(supported_by_peer, g)) {
         return g;
      }
   }

   return Group_Params::NONE;
}

Group_Params Policy::default_dh_group() const {
   /*
   * Return the first listed or just default to the smallest large enough group
   */
   for(auto g : acceptable_key_exchange_groups(*this)) {
      if(g.is_dh_named_group()) {
         return g;
      }
   }

   for(const Group_Params g : {Group_Params::FFDHE_2048,
                               Group_Params::FFDHE_3072,
                               Group_Params::FFDHE_4096,
                               Group_Params::FFDHE_6144,
                               Group_Params::FFDHE_8192}) {
      if(dh_group_bits(g).value() >= minimum_dh_group_size()) {
         return g;
      }
   }

   return Group_Params::NONE;
}

std::vector<Group_Params> Policy::key_exchange_groups() const {
   // Post-quantum hybrids first, then classical groups with larger
   // groups preferred over the 256-bit ones
   std::vector<Group_Params> groups = {
      Group_Params_Code::HYBRID_X25519_ML_KEM_768,
      Group_Params_Code::HYBRID_SECP384R1_ML_KEM_1024,
      Group_Params_Code::HYBRID_SECP256R1_ML_KEM_768,

      Group_Params::X448,
      Group_Params::SECP384R1,
      Group_Params::SECP521R1,

      Group_Params::BRAINPOOL384R1,
      Group_Params::BRAINPOOL384R1TLS13,
      Group_Params::BRAINPOOL512R1,
      Group_Params::BRAINPOOL512R1TLS13,

      Group_Params::X25519,
      Group_Params::SECP256R1,
   };

   // Some groups may have been disabled in the build
   std::erase_if(groups, [](Group_Params group) { return !group.is_available(); });

   return groups;
}

std::vector<Group_Params> Policy::key_exchange_groups_to_offer() const {
   BOTAN_ASSERT(!key_exchange_groups().empty(), "Policy allows at least one key exchange group");

   // Key shares are only sent in TLS 1.3
   const auto supported_groups =
      groups_usable_in_version(acceptable_key_exchange_groups(*this), Protocol_Version::TLS_V13);

   std::vector<Group_Params> groups_to_offer;

   // Our most preferred post-quantum group
   const auto pq = std::find_if(
      supported_groups.begin(), supported_groups.end(), [](Group_Params g) { return g.is_post_quantum(); });
   if(pq != supported_groups.end()) {
      groups_to_offer.push_back(*pq);
   }

   // Plus P-384 for peers without PQ support, or failing that our most
   // preferred ECC group
   if(value_exists(supported_groups, Group_Params(Group_Params::SECP384R1))) {
      groups_to_offer.push_back(Group_Params::SECP384R1);
   } else {
      const auto ecc = std::find_if(
         supported_groups.begin(), supported_groups.end(), [](Group_Params g) { return g.is_pure_ecc_group(); });
      if(ecc != supported_groups.end()) {
         groups_to_offer.push_back(*ecc);
      }
   }

   // If for some reason neither is enabled then simply send a share of
   // whatever the policy's top preference is.
   if(groups_to_offer.empty() && !supported_groups.empty()) {
      groups_to_offer.push_back(supported_groups.front());
   }

   return groups_to_offer;
}

size_t Policy::minimum_dh_group_size() const {
   return 2048;
}

size_t Policy::maximum_dh_group_size() const {
   return 8192;
}

size_t Policy::minimum_ecdsa_group_size() const {
   // Here we are at the mercy of whatever the CA signed, but most certs should be 256 bit by now
   return 256;
}

size_t Policy::minimum_ecdh_group_size() const {
   // x25519 is smallest curve currently supported for TLS key exchange
   return 255;
}

size_t Policy::minimum_signature_strength() const {
   return 110;
}

bool Policy::require_cert_revocation_info() const {
   return true;
}

size_t Policy::minimum_rsa_bits() const {
   /* Default assumption is all end-entity certificates should
      be at least 2048 bits these days.

      If you are connecting to arbitrary servers on the Internet
      (ie as a web browser or SMTP client) you'll probably have to reduce this
      to 1024 bits, or perhaps even lower.
   */
   return 2048;
}

void Policy::check_peer_key_acceptable(const Public_Key& public_key) const {
   const std::string algo_name = public_key.algo_name();

   const size_t keylength = public_key.key_length();
   size_t expected_keylength = 0;

   if(algo_name == "RSA") {
      expected_keylength = minimum_rsa_bits();
   } else if(algo_name == "DH") {
      expected_keylength = minimum_dh_group_size();
   } else if(algo_name == "ECDH" || algo_name == "X25519" || algo_name == "X448") {
      expected_keylength = minimum_ecdh_group_size();
   } else if(algo_name == "ECDSA") {
      expected_keylength = minimum_ecdsa_group_size();
   }
   // else some other algo, so leave expected_keylength as zero and the check is a no-op

   if(keylength < expected_keylength) {
      throw TLS_Exception(Alert::InsufficientSecurity,
                          "Peer sent " + std::to_string(keylength) + " bit " + algo_name +
                             " key"
                             ", policy requires at least " +
                             std::to_string(expected_keylength));
   }
}

size_t Policy::maximum_session_tickets_per_client_hello() const {
   return 1;
}

std::chrono::seconds Policy::session_ticket_lifetime() const {
   return std::chrono::days(1);
}

bool Policy::reuse_session_tickets() const {
   return false;
}

size_t Policy::new_session_tickets_upon_handshake_success() const {
   return 1;
}

bool Policy::acceptable_protocol_version(Protocol_Version version) const {
#if defined(BOTAN_HAS_TLS_13)
   if(version == Protocol_Version::TLS_V13 && allow_tls13()) {
      return true;
   }
#endif

#if defined(BOTAN_HAS_DTLS_13)
   if(version == Protocol_Version::DTLS_V13 && allow_dtls13()) {
      return true;
   }
#endif

#if defined(BOTAN_HAS_TLS_12)
   if(version == Protocol_Version::TLS_V12 && allow_tls12()) {
      return true;
   }

   if(version == Protocol_Version::DTLS_V12 && allow_dtls12()) {
      return true;
   }
#endif

   BOTAN_UNUSED(version);
   return false;
}

Protocol_Version Policy::latest_supported_version(bool datagram) const {
   if(datagram) {
      if(acceptable_protocol_version(Protocol_Version::DTLS_V13)) {
         return Protocol_Version::DTLS_V13;
      }
      if(acceptable_protocol_version(Protocol_Version::DTLS_V12)) {
         return Protocol_Version::DTLS_V12;
      }
   } else {
      if(acceptable_protocol_version(Protocol_Version::TLS_V13)) {
         return Protocol_Version::TLS_V13;
      }
      if(acceptable_protocol_version(Protocol_Version::TLS_V12)) {
         return Protocol_Version::TLS_V12;
      }
   }

   throw Invalid_State("Policy forbids all available TLS version");
}

bool Policy::acceptable_ciphersuite(const Ciphersuite& ciphersuite) const {
   return value_exists(allowed_ciphers(), ciphersuite.cipher_algo()) &&
          value_exists(allowed_macs(), ciphersuite.mac_algo());
}

bool Policy::allow_client_initiated_renegotiation() const {
   return false;
}

bool Policy::allow_server_initiated_renegotiation() const {
   return false;
}

bool Policy::allow_insecure_renegotiation() const {
   return false;
}

bool Policy::allow_tls12() const {
#if defined(BOTAN_HAS_TLS_12)
   return true;
#else
   return false;
#endif
}

bool Policy::allow_tls13() const {
#if defined(BOTAN_HAS_TLS_13)
   return true;
#else
   return false;
#endif
}

bool Policy::allow_dtls12() const {
#if defined(BOTAN_HAS_TLS_12)
   return true;
#else
   return false;
#endif
}

bool Policy::allow_dtls13() const {
#if defined(BOTAN_HAS_DTLS_13)
   return true;
#else
   return false;
#endif
}

bool Policy::include_time_in_hello_random() const {
   return true;
}

bool Policy::hide_unknown_users() const {
   return false;
}

bool Policy::server_uses_own_ciphersuite_preferences() const {
   return true;
}

bool Policy::negotiate_encrypt_then_mac() const {
   return true;
}

bool Policy::require_extended_master_secret() const {
   return true;
}

std::optional<uint16_t> Policy::record_size_limit() const {
   return std::nullopt;
}

size_t Policy::record_padding_bytes(size_t plaintext_bytes) const {
   BOTAN_UNUSED(plaintext_bytes);
   return 0;
}

bool Policy::support_cert_status_message() const {
   return true;
}

bool Policy::allow_resumption_for_renegotiation() const {
   return true;
}

bool Policy::tls_13_middlebox_compatibility_mode() const {
   return true;
}

bool Policy::hash_hello_random() const {
   return true;
}

bool Policy::only_resume_with_exact_version() const {
   return true;
}

bool Policy::require_client_certificate_authentication() const {
   return false;
}

bool Policy::request_client_certificate_authentication() const {
   return require_client_certificate_authentication();
}

bool Policy::abort_connection_on_undesired_renegotiation() const {
   return false;
}

std::vector<Certificate_Type> Policy::accepted_client_certificate_types() const {
   return {Certificate_Type::X509};
}

std::vector<Certificate_Type> Policy::accepted_server_certificate_types() const {
   return {Certificate_Type::X509};
}

bool Policy::allow_dtls_epoch0_restart() const {
   return false;
}

bool Policy::dtls_epoch0_restart_in_place() const {
   // TODO(Botan4) remove this
   return true;
}

std::optional<std::chrono::seconds> Policy::dtls_cookie_lifetime() const {
   // A client returns its cookie as soon as it gets it, so this only has to
   // cover a round trip and a few retransmissions.
   return std::chrono::seconds(60);
}

bool Policy::dtls_server_require_cookie_exchange() const {
   /*
   RFC 9147 Section 11 "Security Considerations":

      The primary additional security consideration raised by DTLS is that of
      denial of service by excessive resource consumption. DTLS includes a
      cookie exchange designed to protect against denial of service. [...]
      In particular, DTLS servers that do not use the cookie exchange may be
      used as attack amplifiers even if they themselves are not experiencing
      DoS. Therefore, DTLS servers SHOULD use the cookie exchange unless there
      is good reason to believe that amplification is not a threat in their
      environment.
   */
   return true;
}

size_t Policy::maximum_handshake_message_size() const {
   return 65536;
}

size_t Policy::maximum_certificate_chain_size() const {
   return 65536;
}

uint64_t Policy::minimum_key_update_interval_ms() const {
   return 1000;
}

uint64_t Policy::records_per_traffic_key() const {
   /* RFC 8446 Section 5.5
   *   For AES-GCM, up to 2^24.5 full-size records (about 24 million) may be encrypted on
   *   a given connection while keeping a safety margin of approximately 2^-57 for
   *   Authenticated Encryption (AE) security.
   *
   * However RFC 9001 (QUIC) Section 6.6
   *    For [GCM suites], the confidentiality limit is 2^23 encrypted packets [...]
   *
   * Here we take the lower value as the default.
   */
   return uint64_t(1) << 23;
}

size_t Policy::maximum_session_tickets_per_connection() const {
   return 10;
}

// 1 second initial timeout, 60 second max - see RFC 6347 sec 4.2.4.1
size_t Policy::dtls_initial_timeout() const {
   return 1 * 1000;
}

size_t Policy::dtls_maximum_timeout() const {
   return 60 * 1000;
}

std::optional<size_t> Policy::dtls_flight_timeout() const {
   const auto max_retransmissions = dtls_maximum_retransmissions();
   if(!max_retransmissions.has_value()) {
      return std::nullopt;
   }

   // The DTLS retransmission timer waits once after the initial flight and once
   // after each retransmission. The wait starts at dtls_initial_timeout() and
   // doubles with every retransmission until it reaches dtls_maximum_timeout().
   size_t timeout = dtls_initial_timeout();

   // Technically, a user could configure a 0ms initial timer, which renders the
   // calculations below meaningless. We disable the flight timer in this case.
   if(timeout == 0) {
      return std::nullopt;
   }

   const size_t max_timeout = dtls_maximum_timeout();

   const auto saturating_add = [](std::optional<size_t> a, size_t b) -> std::optional<size_t> {
      // We want to make sure that the overall timeout stays representable as
      // a std::chrono::milliseconds which uses a signed type internally.
      constexpr auto max = static_cast<size_t>(std::chrono::milliseconds::max().count());

      // TODO(C++23): use std::optional::transform
      if(!a.has_value()) {
         return std::nullopt;
      }

      auto result = checked_add(a.value(), b);
      if(!result.has_value() || result > max) {
         return std::nullopt;
      }

      return result;
   };

   const auto next_timeout = [&](size_t current_timeout) {
      return (current_timeout > max_timeout / 2) ? max_timeout : 2 * current_timeout;
   };

   std::optional<size_t> total = timeout;
   size_t retransmissions = 0;

   // Exponential backoff until the timeout hits the cap
   while(retransmissions < *max_retransmissions && timeout < max_timeout) {
      timeout = next_timeout(timeout);
      total = saturating_add(total, timeout);
      ++retransmissions;
   }

   // All remaining retransmissions wait for the capped timeout
   const size_t remaining = *max_retransmissions - retransmissions;
   const size_t tail = checked_mul(remaining, max_timeout).value_or(std::numeric_limits<size_t>::max());
   total = saturating_add(total, tail);

   // The retransmission timer re-arms itself relative to when each expiry was
   // actually handled, so scheduling latency accumulates over the schedule and
   // it ends later than the sum above. Add one more interval as a margin, so
   // that the retransmission timer reliably expires before the flight timer.
   const size_t margin = next_timeout(timeout);
   return saturating_add(total, margin);
}

size_t Policy::dtls_acknowledgement_delay() const {
   return std::max<size_t>(dtls_initial_timeout() / 4, 25);
}

// Generous next to the one or two a legitimate cookie-secret rotation can
// produce, while still bounding a forged stream.
std::optional<size_t> Policy::dtls_maximum_hello_verify_requests() const {
   return 4;
}

std::optional<size_t> Policy::max_useless_records() const {
   // Matches the limit of OpenSSL and BoringSSL on consecutive empty records
   return 32;
}

std::optional<size_t> Policy::dtls_maximum_retransmissions() const {
   // Matches BoringSSL's DTLS1_MAX_TIMEOUTS.
   //
   // With the default schedule of a 1 second initial timeout and 60
   // second maximum, this gives up after roughly 8 minutes
   // (1+2+4+8+16+32+7*60 s).

   return 12;
}

size_t Policy::dtls_default_mtu() const {
   // default MTU is IPv6 min MTU minus UDP/IP headers
   return 1280 - 40 - 8;
}

size_t Policy::dtls_maximum_queued_acknowledgements() const {
   // Matches BoringSSL's DTLS_MAX_ACK_BUFFER.
   // Considering any reasonable DTLS configuration, there should be plenty of
   // leeway for the expected amount of exchanged handshake records.
   return 32;
}

size_t Policy::dtls_maximum_deprotection_failures() const {
   // RFC 9147 4.5.3
   //    For AEAD_AES_128_GCM, AEAD_AES_256_GCM, and AEAD_CHACHA20_POLY1305, the
   //    limit on the number of records that fail authentication is 2^36. [...]
   //    For AEAD_AES_128_CCM, the limit on the number of records that fail
   //    authentication is 2^23.5 [...].
   //    The AEAD_AES_128_CCM_8 AEAD, [...], does not have a limit on the number
   //    of records that fail authentication that both limits the probability of
   //    forgery by the same amount and does not expose implementations to the
   //    risk of denial of service [...]. Therefore, TLS_AES_128_CCM_8_SHA256
   //    MUST NOT be used in DTLS without additional safeguards against forgery.
   //
   // We take the lowest of these limits, and assume that the CCM_8 AEAD is not
   // used by anyone who would want to use this default policy.
   return 1 << 23;
}

std::vector<uint16_t> Policy::srtp_profiles() const {
   return std::vector<uint16_t>();
}

namespace {

class Ciphersuite_Preference_Ordering final {
   public:
      Ciphersuite_Preference_Ordering(const std::vector<std::string>& ciphers,
                                      const std::vector<std::string>& macs,
                                      const std::vector<std::string>& kex,
                                      const std::vector<std::string>& sigs) :
            m_ciphers(ciphers), m_macs(macs), m_kex(kex), m_sigs(sigs) {}

      bool operator()(const Ciphersuite& a, const Ciphersuite& b) const {
         if(a.kex_method() != b.kex_method()) {
            for(const auto& i : m_kex) {
               if(a.kex_algo() == i) {
                  return true;
               }
               if(b.kex_algo() == i) {
                  return false;
               }
            }
         }

         if(a.cipher_algo() != b.cipher_algo()) {
            for(const auto& m_cipher : m_ciphers) {
               if(a.cipher_algo() == m_cipher) {
                  return true;
               }
               if(b.cipher_algo() == m_cipher) {
                  return false;
               }
            }
         }

         if(a.cipher_keylen() != b.cipher_keylen()) {
            if(a.cipher_keylen() < b.cipher_keylen()) {
               return false;
            }
            if(a.cipher_keylen() > b.cipher_keylen()) {
               return true;
            }
         }

         if(a.auth_method() != b.auth_method()) {
            for(const auto& m_sig : m_sigs) {
               if(a.sig_algo() == m_sig) {
                  return true;
               }
               if(b.sig_algo() == m_sig) {
                  return false;
               }
            }
         }

         if(a.mac_algo() != b.mac_algo()) {
            for(const auto& m_mac : m_macs) {
               if(a.mac_algo() == m_mac) {
                  return true;
               }
               if(b.mac_algo() == m_mac) {
                  return false;
               }
            }
         }

         return false;  // equal (?!?)
      }

   private:
      std::vector<std::string> m_ciphers, m_macs, m_kex, m_sigs;
};

}  // namespace

std::vector<uint16_t> Policy::ciphersuite_list(Protocol_Version version) const {
   const std::vector<std::string> ciphers = allowed_ciphers();
   const std::vector<std::string> macs = allowed_macs();
   const std::vector<std::string> kex = allowed_key_exchange_methods();
   const std::vector<std::string> sigs = allowed_signature_methods();

   std::vector<Ciphersuite> ciphersuites;

   for(auto&& suite : Ciphersuite::all_known_ciphersuites()) {
      // Can we use it?
      if(!suite.valid()) {
         continue;
      }

      // Can we use it in this version?
      if(!suite.usable_in_version(version)) {
         continue;
      }

      // Is it acceptable to the policy?
      if(!this->acceptable_ciphersuite(suite)) {
         continue;
      }

      if(!value_exists(ciphers, suite.cipher_algo())) {
         continue;  // unsupported cipher
      }

      // Our non EtM TLS-CBC decryption step still has a residual Lucky13 timing
      // channel. The leak is minor but for DTLS, which allows repeated
      // observations, that is likely more than enough to allow plaintext
      // recovery. Refuse CBC suites in DTLS.
      if(version.is_datagram_protocol() && suite.cbc_ciphersuite()) {
         continue;
      }

      // In DTLS, prohibit any potentially brute-forceable MACs
      //
      // DTLS allows repeated attempts without a connection teardown, and we
      // don't currently offer any facility for an application to respond to
      // a flood of invalid packets.
      if(version.is_datagram_protocol() && suite.uses_short_authentication_tag()) {
         continue;
      }

      // these checks are irrelevant for TLS 1.3
      // TODO: consider making a method for this logic
      if(version.is_pre_tls_13()) {
         if(!value_exists(kex, suite.kex_algo())) {
            continue;  // unsupported key exchange
         }

         if(!value_exists(macs, suite.mac_algo())) {
            continue;  // unsupported MAC algo
         }

         if(!value_exists(sigs, suite.sig_algo())) {
            // allow if it's an empty sig algo and we want to use PSK
            if(suite.auth_method() != Auth_Method::IMPLICIT || !suite.psk_ciphersuite()) {
               continue;
            }
         }
      }

      // OK, consider it
      ciphersuites.push_back(suite);
   }

   if(ciphersuites.empty()) {
      throw Invalid_State("Policy does not allow any available cipher suite");
   }

   const Ciphersuite_Preference_Ordering order(ciphers, macs, kex, sigs);
   std::sort(ciphersuites.begin(), ciphersuites.end(), order);

   std::vector<uint16_t> ciphersuite_codes;
   ciphersuite_codes.reserve(ciphersuites.size());
   for(const auto& i : ciphersuites) {
      ciphersuite_codes.push_back(i.ciphersuite_code());
   }
   return ciphersuite_codes;
}

namespace {

void print_vec(std::ostream& o, const char* key, const std::vector<std::string>& v) {
   o << key << " = ";
   for(size_t i = 0; i != v.size(); ++i) {
      o << v[i];
      if(i != v.size() - 1) {
         o << ' ';
      }
   }
   o << '\n';
}

void print_vec(std::ostream& o, const char* key, const std::vector<Group_Params>& params) {
   // first filter out any groups we don't have a name for:
   std::vector<std::string> names;
   for(const auto p : params) {
      if(auto name = p.to_string()) {
         names.push_back(name.value());
      }
   }

   o << key << " = ";

   for(size_t i = 0; i != names.size(); ++i) {
      o << names[i];
      if(i != names.size() - 1) {
         o << " ";
      }
   }
   o << "\n";
}

void print_vec(std::ostream& o, const char* key, const std::vector<Certificate_Type>& types) {
   o << key << " = ";
   for(size_t i = 0; i != types.size(); ++i) {
      o << certificate_type_to_string(types[i]);
      if(i != types.size() - 1) {
         o << ' ';
      }
   }
   o << '\n';
}

void print_vec(std::ostream& o, const char* key, const std::vector<Signature_Scheme>& schemes) {
   o << key << " = ";
   for(size_t i = 0; i != schemes.size(); ++i) {
      o << schemes[i].to_string();
      if(i != schemes.size() - 1) {
         o << ' ';
      }
   }
   o << '\n';
}

void print_bool(std::ostream& o, const char* key, bool b) {
   o << key << " = " << (b ? "true" : "false") << '\n';
}

}  // namespace

void Policy::print(std::ostream& o) const {
   print_bool(o, "allow_tls12", allow_tls12());
   print_bool(o, "allow_tls13", allow_tls13());
   print_bool(o, "allow_dtls12", allow_dtls12());
   print_bool(o, "allow_dtls13", allow_dtls13());
   print_bool(o, "allow_ssl_key_log_file", allow_ssl_key_log_file());
   print_vec(o, "ciphers", allowed_ciphers());
   print_vec(o, "macs", allowed_macs());
   print_vec(o, "signature_hashes", allowed_signature_hashes());
   print_vec(o, "signature_methods", allowed_signature_methods());
   print_vec(o, "signature_schemes", allowed_signature_schemes());
   print_vec(o, "acceptable_signature_schemes", acceptable_signature_schemes());
   print_vec(o, "key_exchange_methods", allowed_key_exchange_methods());
   print_vec(o, "key_exchange_groups", key_exchange_groups());
   const auto groups_to_offer = key_exchange_groups_to_offer();
   if(groups_to_offer.empty()) {
      print_vec(o, "key_exchange_groups_to_offer", {std::string("none")});
   } else {
      print_vec(o, "key_exchange_groups_to_offer", groups_to_offer);
   }
   print_bool(o, "allow_insecure_renegotiation", allow_insecure_renegotiation());
   print_bool(o, "include_time_in_hello_random", include_time_in_hello_random());
   print_bool(o, "allow_server_initiated_renegotiation", allow_server_initiated_renegotiation());
   print_bool(o, "hide_unknown_users", hide_unknown_users());
   print_bool(o, "server_uses_own_ciphersuite_preferences", server_uses_own_ciphersuite_preferences());
   print_bool(o, "negotiate_encrypt_then_mac", negotiate_encrypt_then_mac());
   print_bool(o, "require_extended_master_secret", require_extended_master_secret());
   print_bool(o, "support_cert_status_message", support_cert_status_message());
   print_bool(o, "tls_13_middlebox_compatibility_mode", tls_13_middlebox_compatibility_mode());
   print_vec(o, "accepted_client_certificate_types", accepted_client_certificate_types());
   print_vec(o, "accepted_server_certificate_types", accepted_server_certificate_types());
   print_bool(o, "hash_hello_random", hash_hello_random());
   if(record_size_limit().has_value()) {
      o << "record_size_limit = " << record_size_limit().value() << '\n';
   }
   o << "maximum_session_tickets_per_client_hello = " << maximum_session_tickets_per_client_hello() << '\n';
   o << "session_ticket_lifetime = " << session_ticket_lifetime().count() << '\n';
   print_bool(o, "reuse_session_tickets", reuse_session_tickets());
   o << "new_session_tickets_upon_handshake_success = " << new_session_tickets_upon_handshake_success() << '\n';
   o << "minimum_dh_group_size = " << minimum_dh_group_size() << '\n';
   o << "minimum_ecdh_group_size = " << minimum_ecdh_group_size() << '\n';
   o << "minimum_rsa_bits = " << minimum_rsa_bits() << '\n';
   o << "minimum_signature_strength = " << minimum_signature_strength() << '\n';
}

std::string Policy::to_string() const {
   std::ostringstream oss;
   this->print(oss);
   return oss.str();
}

std::vector<std::string> Strict_Policy::allowed_ciphers() const {
   return {"AES-256/GCM", "AES-128/GCM", "ChaCha20Poly1305"};
}

std::vector<std::string> Strict_Policy::allowed_signature_hashes() const {
   return {"SHA-512", "SHA-384"};
}

std::vector<std::string> Strict_Policy::allowed_macs() const {
   return {"AEAD"};
}

std::vector<std::string> Strict_Policy::allowed_key_exchange_methods() const {
   return {"ECDH"};
}

}  // namespace Botan::TLS
