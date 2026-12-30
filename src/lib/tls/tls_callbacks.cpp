/*
* TLS Callbacks
* (C) 2016 Jack Lloyd
*     2017 Harry Reimann, Rohde & Schwarz Cybersecurity
*     2022 René Meusel, Hannes Rantzsch - neXenio GmbH
*     2023 René Meusel - Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/tls_callbacks.h>
#include <botan/tls_crypto_operations.h>

#include <botan/assert.h>
#include <botan/dl_group.h>
#include <botan/kdf.h>
#include <botan/ocsp.h>
#include <botan/pk_keys.h>
#include <botan/pss_params.h>
#include <botan/tls_exceptn.h>
#include <botan/tls_policy.h>
#include <botan/tls_session.h>
#include <botan/tls_signature_scheme.h>
#include <botan/x509path.h>
#include <botan/internal/tls_messages_internal.h>
#include <algorithm>
#include <tuple>
#include <variant>

namespace Botan {

namespace {

// The callbacks' key agreement interfaces predate CryptoOperations
std::unique_ptr<PK_Key_Agreement_Key> to_key_agreement_key(std::unique_ptr<Private_Key> key) {
   auto* key_agreement_key = dynamic_cast<PK_Key_Agreement_Key*>(key.get());
   if(key_agreement_key == nullptr) {
      throw Invalid_Argument("generated ephemeral key is not a PK_Key_Agreement_Key");
   }
   std::ignore = key.release();
   return std::unique_ptr<PK_Key_Agreement_Key>(key_agreement_key);
}

}  // namespace

void TLS::Callbacks::tls_inspect_handshake_msg(const Handshake_Message& /*unused*/) {
   // default is no op
}

std::string TLS::Callbacks::tls_server_choose_app_protocol(const std::vector<std::string>& /*unused*/) {
   return "";
}

bool TLS::Callbacks::tls_dtls_peer_restarted(std::vector<uint8_t> /*unused*/) {  // NOLINT(*-unnecessary-value-param)
   return true;
}

std::string TLS::Callbacks::tls_peer_network_identity() {
   return "";
}

std::chrono::system_clock::time_point TLS::Callbacks::tls_current_timestamp() {
   return std::chrono::system_clock::now();
}

uint64_t TLS::Callbacks::tls_current_monotonic_clock_ms() {
   const auto now = std::chrono::steady_clock::now().time_since_epoch();
   return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

void TLS::Callbacks::tls_register_deferred_operation(uint64_t monotonic_delay_ms,
                                                     std::function<void()> op /* NOLINT(*-value-param) */) {
   BOTAN_UNUSED(monotonic_delay_ms, op);  // no-op
}

void TLS::Callbacks::tls_modify_extensions(Extensions& /*unused*/,
                                           Connection_Side /*unused*/,
                                           Handshake_Type /*unused*/) {}

void TLS::Callbacks::tls_examine_extensions(const Extensions& /*unused*/,
                                            Connection_Side /*unused*/,
                                            Handshake_Type /*unused*/) {}

bool TLS::Callbacks::tls_should_persist_resumption_information(const Session& session) {
   // RFC 5077 3.3
   //    The ticket_lifetime_hint field contains a hint from the server about
   //    how long the ticket should be stored. A value of zero is reserved to
   //    indicate that the lifetime of the ticket is unspecified.
   //
   // RFC 8446 4.6.1
   //    [A ticket_lifetime] of zero indicates that the ticket should be discarded
   //    immediately.
   //
   // By default we opt to keep all sessions, except for TLS 1.3 with a lifetime
   // hint of zero.
   return session.lifetime_hint().count() > 0 || session.version().is_pre_tls_13();
}

namespace {

/*
* ECDSA schemes are matched by hash only, as the curve of an ECDSA scheme is
* not constrained in TLS 1.2
*/
bool signature_matches_scheme(const AlgorithmIdentifier& signature_algorithm, TLS::Signature_Scheme scheme) {
   const auto scheme_algorithm = scheme.algorithm_identifier();

   if(scheme_algorithm.oid().empty() || scheme_algorithm.oid() != signature_algorithm.oid()) {
      return false;
   }

   if(scheme_algorithm.oid() != OID::from_string("RSA/PSS")) {
      return true;
   }

   try {
      const PSS_Params expected(scheme_algorithm.parameters());
      const PSS_Params params(signature_algorithm.parameters());
      return params.hash_algid().oid() == expected.hash_algid().oid() &&
             params.mgf_hash_algid().oid() == expected.mgf_hash_algid().oid() &&
             params.salt_length() == expected.salt_length();
   } catch(const Decoding_Error&) {
      return false;
   }
}

/*
* The path validation policy which follows from a TLS policy
*/
class Cert_Chain_Validation_Policy final : public Path_Validation_Policy {
   public:
      explicit Cert_Chain_Validation_Policy(const TLS::Policy& policy) : m_policy(policy) {}

      bool key_is_acceptable(const Public_Key& key) const override {
         const std::string algo_name = key.algo_name();

         if(algo_name != "RSA" && algo_name != "ECDSA" && algo_name != "ML-DSA") {
            return false;
         }

         if(!m_policy.allowed_signature_method(algo_name)) {
            return false;
         }

         if(key.estimated_strength() < m_policy.minimum_signature_strength()) {
            return false;
         }

         if(algo_name == "RSA") {
            return key.key_length() >= m_policy.minimum_rsa_bits();
         } else if(algo_name == "ECDSA") {
            return key.key_length() >= m_policy.minimum_ecdsa_group_size();
         } else {
            return true;
         }
      }

      bool certificate_signature_is_acceptable(const AlgorithmIdentifier& signature_algorithm,
                                               const Public_Key& /*issuer_key*/) const override {
         const auto schemes = m_policy.acceptable_certificate_signature_schemes();

         // Restricting acceptable_signature_schemes() alone constrains only the handshake
         if(!schemes.has_value()) {
            return true;
         }

         return std::ranges::any_of(schemes.value(), [&](TLS::Signature_Scheme scheme) {
            return signature_matches_scheme(signature_algorithm, scheme);
         });
      }

      bool require_revocation_information() const override { return m_policy.require_cert_revocation_info(); }

   private:
      const TLS::Policy& m_policy;
};

}  // namespace

void TLS::Callbacks::tls_verify_cert_chain(const std::vector<X509_Certificate>& cert_chain,
                                           const std::vector<std::optional<OCSP::Response>>& ocsp_responses,
                                           const std::vector<Certificate_Store*>& trusted_roots,
                                           Usage_Type usage,
                                           std::string_view hostname,
                                           const TLS::Policy& policy) {
   if(cert_chain.empty()) {
      throw Invalid_Argument("Certificate chain was empty");
   }

   const Cert_Chain_Validation_Policy restrictions(policy);

   /*
   Hostname is always provided in order to allow host-specific logic if required,
   but it should not be passed to x509_path_validate unless we are verifying
   the server.
   */
   const std::string_view name_to_match = (usage == Usage_Type::TLS_CLIENT_AUTH) ? std::string_view{} : hostname;

   const Path_Validation_Result result = x509_path_validate(cert_chain,
                                                            restrictions,
                                                            trusted_roots,
                                                            name_to_match,
                                                            usage,
                                                            tls_current_timestamp(),
                                                            tls_verify_cert_chain_ocsp_timeout(),
                                                            ocsp_responses);

   if(!result.successful_validation()) {
      throw TLS_Exception(Alert::BadCertificate, "Certificate validation failure: " + result.result_string());
   }
}

void TLS::Callbacks::tls_verify_raw_public_key(std::span<const uint8_t> raw_public_key_info,
                                               Usage_Type usage,
                                               std::string_view hostname,
                                               const TLS::Policy& policy) {
   const auto raw_public_key = Public_Key::parse_der(raw_public_key_info);
   tls_verify_raw_public_key(*raw_public_key, usage, hostname, policy);
}

void TLS::Callbacks::tls_verify_raw_public_key(const Public_Key& raw_public_key,
                                               Usage_Type usage,
                                               std::string_view hostname,
                                               const TLS::Policy& policy) {
   BOTAN_UNUSED(raw_public_key, usage, hostname, policy);
   // There is no good default implementation for authenticating raw public key.
   // Applications that wish to use them for authentication, must override this.
   throw TLS_Exception(Alert::CertificateUnknown, "Application did not provide a means to validate the raw public key");
}

std::optional<OCSP::Response> TLS::Callbacks::tls_parse_ocsp_response(const std::vector<uint8_t>& raw_response) {
   try {
      return OCSP::Response(raw_response);
   } catch(const Decoding_Error&) {
      // ignore parsing errors and just ignore the broken OCSP response
      return std::nullopt;
   }
}

std::vector<std::vector<uint8_t>> TLS::Callbacks::tls_provide_cert_chain_status(
   const std::vector<X509_Certificate>& chain, const Certificate_Status_Request& csr) {
   std::vector<std::vector<uint8_t>> result(chain.size());
   if(!chain.empty()) {
      result[0] = tls_provide_cert_status(chain, csr);
   }
   return result;
}

std::vector<uint8_t> TLS::Callbacks::tls_sign_message(const Private_Key& key,
                                                      RandomNumberGenerator& rng,
                                                      std::string_view padding,
                                                      Signature_Format format,
                                                      const std::vector<uint8_t>& msg) {
   PK_Signer signer(key, rng, padding, format);

   return signer.sign_message(msg, rng);
}

bool TLS::Callbacks::tls_verify_message(const Public_Key& key,
                                        std::string_view padding,
                                        Signature_Format format,
                                        const std::vector<uint8_t>& msg,
                                        const std::vector<uint8_t>& sig) {
   PK_Verifier verifier(key, padding, format);

   return verifier.verify_message(msg, sig);
}

std::unique_ptr<Public_Key> TLS::Callbacks::tls_deserialize_peer_public_key(
   const std::variant<TLS::Group_Params, DL_Group>& group, std::span<const uint8_t> key_bits) {
   TLS::DefaultCryptoOperations crypto(*this);
   if(const auto* dl_group = std::get_if<DL_Group>(&group)) {
      return crypto.CryptoOperations::tls12_deserialize_peer_dh_public_key(*dl_group, key_bits);
   }
   return crypto.CryptoOperations::deserialize_peer_public_key(std::get<TLS::Group_Params>(group), key_bits);
}

std::unique_ptr<Private_Key> TLS::Callbacks::tls_kem_generate_key(TLS::Group_Params group, RandomNumberGenerator& rng) {
   if(group.is_kem()) {
      return TLS::DefaultCryptoOperations(*this).CryptoOperations::generate_ephemeral_key(group, rng);
   }
   return tls_generate_ephemeral_key(group, rng);
}

KEM_Encapsulation TLS::Callbacks::tls_kem_encapsulate(TLS::Group_Params group,
                                                      const std::vector<uint8_t>& encoded_public_key,
                                                      RandomNumberGenerator& rng,
                                                      const Policy& policy) {
   return TLS::DefaultCryptoOperations(*this).CryptoOperations::kem_encapsulate(group, encoded_public_key, rng, policy);
}

secure_vector<uint8_t> TLS::Callbacks::tls_kem_decapsulate(TLS::Group_Params group,
                                                           const Private_Key& private_key,
                                                           const std::vector<uint8_t>& encapsulated_bytes,
                                                           RandomNumberGenerator& rng,
                                                           const Policy& policy) {
   return TLS::DefaultCryptoOperations(*this).CryptoOperations::kem_decapsulate(
      group, private_key, encapsulated_bytes, rng, policy);
}

std::unique_ptr<PK_Key_Agreement_Key> TLS::Callbacks::tls_generate_ephemeral_key(
   const std::variant<TLS::Group_Params, DL_Group>& group, RandomNumberGenerator& rng) {
   TLS::DefaultCryptoOperations crypto(*this);
   if(const auto* dl_group = std::get_if<DL_Group>(&group)) {
      return to_key_agreement_key(crypto.CryptoOperations::tls12_generate_ephemeral_dh_key(*dl_group, rng));
   }

   const auto group_params = std::get<TLS::Group_Params>(group);
   if(group_params.is_kem()) {
      throw TLS_Exception(Alert::IllegalParameter, "cannot generate an ephemeral KEX key for a KEM");
   }
   return to_key_agreement_key(crypto.CryptoOperations::generate_ephemeral_key(group_params, rng));
}

std::unique_ptr<PK_Key_Agreement_Key> TLS::Callbacks::tls12_generate_ephemeral_ecdh_key(
   TLS::Group_Params group, RandomNumberGenerator& rng, EC_Point_Format tls12_ecc_pubkey_encoding_format) {
   return to_key_agreement_key(TLS::DefaultCryptoOperations(*this).CryptoOperations::tls12_generate_ephemeral_ecdh_key(
      group, rng, tls12_ecc_pubkey_encoding_format));
}

secure_vector<uint8_t> TLS::Callbacks::tls_ephemeral_key_agreement(
   const std::variant<TLS::Group_Params, DL_Group>& group,
   const PK_Key_Agreement_Key& private_key,
   const std::vector<uint8_t>& public_value,
   RandomNumberGenerator& rng,
   const Policy& policy) {
   TLS::DefaultCryptoOperations crypto(*this);
   if(const auto* dl_group = std::get_if<DL_Group>(&group)) {
      return crypto.CryptoOperations::tls12_ephemeral_dh_key_agreement(
         *dl_group, private_key, public_value, rng, policy);
   }
   return crypto.CryptoOperations::ephemeral_key_agreement(
      std::get<TLS::Group_Params>(group), private_key, public_value, rng, policy);
}

std::unique_ptr<KDF> TLS::Callbacks::tls12_protocol_specific_kdf(std::string_view prf_algo) const {
   return TLS::CryptoOperations().create_kdf(tls12_prf_name(prf_algo), CryptoOperations::KDF_Usage::KeySchedule);
}

void TLS::Callbacks::tls_session_established(const Session_Summary& session) {
   BOTAN_UNUSED(session);
}

std::vector<uint8_t> TLS::Callbacks::tls_provide_cert_status(const std::vector<X509_Certificate>& chain,
                                                             const Certificate_Status_Request& csr) {
   BOTAN_UNUSED(chain, csr);
   return std::vector<uint8_t>();
}

void TLS::Callbacks::tls_log_error(const char* err) {
   BOTAN_UNUSED(err);
}

void TLS::Callbacks::tls_log_debug(const char* what) {
   BOTAN_UNUSED(what);
}

void TLS::Callbacks::tls_log_debug_bin(const char* descr, const uint8_t val[], size_t val_len) {
   BOTAN_UNUSED(descr, val, val_len);
}

void TLS::Callbacks::tls_ssl_key_log_data(std::string_view label,
                                          std::span<const uint8_t> client_random,
                                          std::span<const uint8_t> secret) const {
   BOTAN_UNUSED(label, client_random, secret);
}

}  // namespace Botan
