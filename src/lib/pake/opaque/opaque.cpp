/*
* OPAQUE-3DH augmented password authenticated key exchange (RFC 9807)
* (C) 2026 CB Farrell
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/opaque.h>

#include <botan/assert.h>
#include <botan/exceptn.h>
#include <botan/hash.h>
#include <botan/kdf.h>
#include <botan/mac.h>
#include <botan/pwdhash.h>
#include <botan/rng.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/fmt.h>
#include <botan/internal/opaque_internal.h>

namespace Botan::OPAQUE {

namespace {

std::vector<uint8_t> to_bytes(std::string_view s) {
   return std::vector<uint8_t>(s.begin(), s.end());
}

template <typename T>
void append(T& out, std::span<const uint8_t> bytes) {
   out.insert(out.end(), bytes.begin(), bytes.end());
}

std::vector<uint8_t> concat(std::span<const uint8_t> a, std::span<const uint8_t> b) {
   std::vector<uint8_t> out(a.begin(), a.end());
   append(out, b);
   return out;
}

}  // namespace

// KSF

KSF::KSF(std::string name, size_t p1, size_t p2, size_t p3) : m_name(std::move(name)), m_p1(p1), m_p2(p2), m_p3(p3) {}

KSF KSF::identity() {
   return KSF("Identity", 0, 0, 0);
}

KSF KSF::argon2id(size_t memory_kib, size_t iterations, size_t parallelism) {
   BOTAN_ARG_CHECK(memory_kib > 0 && iterations > 0 && parallelism > 0, "Argon2id parameters must be positive");
   return KSF("Argon2id", memory_kib, iterations, parallelism);
}

KSF KSF::scrypt(size_t n, size_t r, size_t p) {
   BOTAN_ARG_CHECK(n > 1 && r > 0 && p > 0, "scrypt parameters out of range");
   return KSF("Scrypt", n, r, p);
}

secure_vector<uint8_t> KSF::stretch(std::span<const uint8_t> input, size_t output_len) const {
   if(m_name == "Identity") {
      return secure_vector<uint8_t>(input.begin(), input.end());
   }

   // RFC 9807 section 7: a zero salt of 16 bytes for both Argon2id and scrypt
   const std::vector<uint8_t> salt(16, 0);
   auto family = PasswordHashFamily::create_or_throw(m_name);
   auto pwdhash = family->from_params(m_p1, m_p2, m_p3);

   secure_vector<uint8_t> out(output_len);
   pwdhash->derive_key(out.data(),
                       out.size(),
                       reinterpret_cast<const char*>(input.data()),
                       input.size(),
                       salt.data(),
                       salt.size());
   return out;
}

// Configuration

Configuration::Configuration(OPRF::Ciphersuite oprf, KSF ksf) : m_oprf(std::move(oprf)), m_ksf(std::move(ksf)) {}

Configuration Configuration::rfc9807_p256_sha256() {
   return Configuration(OPRF::Ciphersuite::rfc9497_p256_sha256(), KSF::identity());
}

Configuration Configuration::with_ksf(const KSF& ksf) const {
   return Configuration(m_oprf, ksf);
}

// Suite (internal)

Suite::Suite(const Configuration& config) : m_config(config), m_oprf(config.oprf(), OPRF::Mode::OPRF) {}

secure_vector<uint8_t> Suite::extract(std::span<const uint8_t> salt, std::span<const uint8_t> ikm) const {
   auto kdf = KDF::create_or_throw(fmt("HKDF-Extract({})", m_config.hash_function()));
   return kdf->derive_key(m_config.extract_size(), ikm, salt, std::span<const uint8_t>{});
}

secure_vector<uint8_t> Suite::expand(std::span<const uint8_t> prk, std::span<const uint8_t> info, size_t length) const {
   auto kdf = KDF::create_or_throw(fmt("HKDF-Expand({})", m_config.hash_function()));
   return kdf->derive_key(length, prk, std::span<const uint8_t>{}, info);
}

secure_vector<uint8_t> Suite::expand_label(std::span<const uint8_t> secret,
                                           std::string_view label,
                                           std::span<const uint8_t> context,
                                           size_t length) const {
   // RFC 9807 section 6.4.2.1: uint16 length, opaque label<8..255> = "OPAQUE-" + Label, uint8 context<0..255>
   auto full_label = to_bytes("OPAQUE-");
   append(full_label, to_bytes(label));
   BOTAN_ARG_CHECK(full_label.size() <= 255 && context.size() <= 255 && length <= 65535, "Expand-Label argument too long");

   std::vector<uint8_t> custom_label;
   custom_label.push_back(static_cast<uint8_t>(length >> 8));
   custom_label.push_back(static_cast<uint8_t>(length & 0xFF));
   custom_label.push_back(static_cast<uint8_t>(full_label.size()));
   append(custom_label, full_label);
   custom_label.push_back(static_cast<uint8_t>(context.size()));
   append(custom_label, context);

   return expand(secret, custom_label, length);
}

secure_vector<uint8_t> Suite::derive_secret(std::span<const uint8_t> secret,
                                            std::string_view label,
                                            std::span<const uint8_t> transcript_hash) const {
   return expand_label(secret, label, transcript_hash, m_config.extract_size());
}

secure_vector<uint8_t> Suite::mac(std::span<const uint8_t> key, std::span<const uint8_t> message) const {
   auto hmac = MessageAuthenticationCode::create_or_throw(fmt("HMAC({})", m_config.hash_function()));
   hmac->set_key(key);
   hmac->update(message);
   return hmac->final();
}

std::vector<uint8_t> Suite::hash(std::span<const uint8_t> input) const {
   auto hash = HashFunction::create_or_throw(m_config.hash_function());
   const auto digest = hash->process(input);
   return std::vector<uint8_t>(digest.begin(), digest.end());
}

std::pair<EC_Scalar, std::vector<uint8_t>> Suite::derive_dh_keypair(std::span<const uint8_t> seed, RandomNumberGenerator& rng) const {
   // DeriveKeyPair(seed, "OPAQUE-DeriveDiffieHellmanKeyPair") of RFC 9497 section 3.2, in the OPRF context of mode OPRF
   std::vector<uint8_t> derive_input(seed.begin(), seed.end());
   OPRF::append_length_prefixed(derive_input, to_bytes("OPAQUE-DeriveDiffieHellmanKeyPair"));
   for(size_t counter = 0; counter != 256; ++counter) {
      auto k = m_oprf.derive_scalar(derive_input, static_cast<uint8_t>(counter));
      if(!k.is_zero()) {
         auto pk = EC_AffinePoint::g_mul(k, rng).serialize_compressed();
         return {std::move(k), std::move(pk)};
      }
   }
   throw Invalid_Argument("OPAQUE DeriveDiffieHellmanKeyPair failed to find a nonzero key");
}

std::vector<uint8_t> Suite::dh(const EC_Scalar& k, std::span<const uint8_t> public_key, RandomNumberGenerator& rng) const {
   const auto point = OPRF::deserialize_element(m_config.oprf(), public_key);
   return point.mul(k, rng).serialize_compressed();
}

EC_Scalar Suite::oprf_key(std::span<const uint8_t> oprf_seed, std::span<const uint8_t> credential_identifier) const {
   const auto info = concat(credential_identifier, to_bytes("OprfKey"));
   const auto seed = expand(oprf_seed, info, m_config.oprf_key_size());
   return OPRF::PrivateKey::derive(m_config.oprf(), OPRF::Mode::OPRF, seed, to_bytes("OPAQUE-DeriveKeyPair")).scalar();
}

secure_vector<uint8_t> Suite::oprf_output(std::span<const uint8_t> password,
                                          const EC_Scalar& blind,
                                          std::span<const uint8_t> evaluated_element,
                                          RandomNumberGenerator& rng) const {
   const auto element = OPRF::deserialize_element(m_config.oprf(), evaluated_element);
   const auto unblinded = element.mul(blind.invert(), rng).serialize_compressed();
   return OPRF::finalize_hash(m_oprf, password, std::nullopt, unblinded);
}

secure_vector<uint8_t> Suite::randomized_password(std::span<const uint8_t> oprf_output) const {
   const auto stretched = m_config.ksf().stretch(oprf_output, oprf_output.size());
   secure_vector<uint8_t> ikm(oprf_output.begin(), oprf_output.end());
   append(ikm, stretched);
   return extract(std::span<const uint8_t>{}, ikm);
}

std::vector<uint8_t> Suite::cleartext_credentials(std::span<const uint8_t> server_public_key,
                                                  std::span<const uint8_t> client_public_key,
                                                  std::span<const uint8_t> server_identity,
                                                  std::span<const uint8_t> client_identity) const {
   std::vector<uint8_t> out(server_public_key.begin(), server_public_key.end());
   OPRF::append_length_prefixed(out, server_identity.empty() ? server_public_key : server_identity);
   OPRF::append_length_prefixed(out, client_identity.empty() ? client_public_key : client_identity);
   return out;
}

std::vector<uint8_t> Suite::preamble(std::span<const uint8_t> context,
                                     std::span<const uint8_t> client_identity,
                                     std::span<const uint8_t> ke1,
                                     std::span<const uint8_t> server_identity,
                                     std::span<const uint8_t> credential_response,
                                     std::span<const uint8_t> server_nonce,
                                     std::span<const uint8_t> server_public_keyshare) const {
   std::vector<uint8_t> out = to_bytes("OPAQUEv1-");
   OPRF::append_length_prefixed(out, context);
   OPRF::append_length_prefixed(out, client_identity);
   append(out, ke1);
   OPRF::append_length_prefixed(out, server_identity);
   append(out, credential_response);
   append(out, server_nonce);
   append(out, server_public_keyshare);
   return out;
}

Suite::Keys Suite::derive_keys(std::span<const uint8_t> ikm, std::span<const uint8_t> preamble) const {
   const auto prk = extract(std::span<const uint8_t>{}, ikm);
   const auto preamble_hash = hash(preamble);
   Keys keys;
   const auto handshake_secret = derive_secret(prk, "HandshakeSecret", preamble_hash);
   keys.session_key = derive_secret(prk, "SessionKey", preamble_hash);
   keys.km2 = derive_secret(handshake_secret, "ServerMAC", std::span<const uint8_t>{});
   keys.km3 = derive_secret(handshake_secret, "ClientMAC", std::span<const uint8_t>{});
   return keys;
}

EC_Scalar draw_scalar(const EC_Group& group, RandomNumberGenerator& rng) {
   auto scalar = EC_Scalar::random(group, rng);
   while(scalar.is_zero()) {
      scalar = EC_Scalar::random(group, rng);
   }
   return scalar;
}

bool same_bytes(std::span<const uint8_t> a, std::span<const uint8_t> b) {
   if(a.size() != b.size()) {
      return false;
   }
   return CT::is_equal(a.data(), b.data(), a.size()).as_bool();
}

// ServerSetup

ServerSetup::ServerSetup(Configuration config, EC_Scalar private_key, std::vector<uint8_t> public_key, secure_vector<uint8_t> oprf_seed) :
      m_config(std::move(config)),
      m_private_key(std::move(private_key)),
      m_public_key(std::move(public_key)),
      m_oprf_seed(std::move(oprf_seed)) {}

ServerSetup ServerSetup::generate(const Configuration& config, RandomNumberGenerator& rng) {
   auto sk = draw_scalar(config.oprf().group(), rng);
   auto seed = rng.random_vec(config.hash_size());
   auto pk = EC_AffinePoint::g_mul(sk, rng).serialize_compressed();
   return ServerSetup(config, std::move(sk), std::move(pk), std::move(seed));
}

ServerSetup ServerSetup::from_parts(const Configuration& config,
                                    std::span<const uint8_t> server_private_key,
                                    std::span<const uint8_t> oprf_seed,
                                    RandomNumberGenerator& rng) {
   if(oprf_seed.size() != config.hash_size()) {
      throw Decoding_Error(fmt("OPAQUE OPRF seed must be {} bytes", config.hash_size()));
   }
   auto sk = OPRF::deserialize_scalar(config.oprf(), server_private_key);
   if(sk.is_zero()) {
      throw Decoding_Error("OPAQUE server private key is zero");
   }
   auto pk = EC_AffinePoint::g_mul(sk, rng).serialize_compressed();
   return ServerSetup(config, std::move(sk), std::move(pk), secure_vector<uint8_t>(oprf_seed.begin(), oprf_seed.end()));
}

ServerSetup ServerSetup::deserialize(const Configuration& config, std::span<const uint8_t> bytes) {
   const size_t nsk = config.private_key_size();
   const size_t npk = config.public_key_size();
   const size_t nh = config.hash_size();
   if(bytes.size() != nsk + npk + nh) {
      throw Decoding_Error(fmt("OPAQUE server setup must be {} bytes", nsk + npk + nh));
   }
   auto sk = OPRF::deserialize_scalar(config.oprf(), bytes.first(nsk));
   const auto pk_point = OPRF::deserialize_element(config.oprf(), bytes.subspan(nsk, npk));
   auto pk = pk_point.serialize_compressed();
   return ServerSetup(config, std::move(sk), std::move(pk), secure_vector<uint8_t>(bytes.begin() + nsk + npk, bytes.end()));
}

secure_vector<uint8_t> ServerSetup::serialize() const {
   auto out = m_private_key.serialize<secure_vector<uint8_t>>();
   append(out, m_public_key);
   append(out, m_oprf_seed);
   return out;
}

// RegistrationRecord

RegistrationRecord::RegistrationRecord(std::vector<uint8_t> client_public_key, secure_vector<uint8_t> masking_key, std::vector<uint8_t> envelope) :
      m_client_public_key(std::move(client_public_key)), m_masking_key(std::move(masking_key)), m_envelope(std::move(envelope)) {}

RegistrationRecord RegistrationRecord::deserialize(const Configuration& config, std::span<const uint8_t> bytes) {
   const size_t npk = config.public_key_size();
   const size_t nh = config.hash_size();
   const size_t ne = config.envelope_size();
   if(bytes.size() != npk + nh + ne) {
      throw Decoding_Error(fmt("OPAQUE registration record must be {} bytes", npk + nh + ne));
   }
   // The public key must be a valid point (the fake record's random key is one too)
   const auto pk_point = OPRF::deserialize_element(config.oprf(), bytes.first(npk));
   return RegistrationRecord(pk_point.serialize_compressed(),
                             secure_vector<uint8_t>(bytes.begin() + npk, bytes.begin() + npk + nh),
                             std::vector<uint8_t>(bytes.begin() + npk + nh, bytes.end()));
}

RegistrationRecord RegistrationRecord::fake(const Configuration& config, RandomNumberGenerator& rng) {
   const auto k = draw_scalar(config.oprf().group(), rng);
   auto pk = EC_AffinePoint::g_mul(k, rng).serialize_compressed();
   auto masking_key = rng.random_vec(config.hash_size());
   return RegistrationRecord(std::move(pk), std::move(masking_key), std::vector<uint8_t>(config.envelope_size(), 0));
}

std::vector<uint8_t> RegistrationRecord::serialize() const {
   std::vector<uint8_t> out = m_client_public_key;
   append(out, m_masking_key);
   append(out, m_envelope);
   return out;
}

// RegistrationClient

RegistrationClient::RegistrationClient(const Configuration& config) : m_config(config) {}

std::vector<uint8_t> RegistrationClient::create_request(std::span<const uint8_t> password, RandomNumberGenerator& rng) {
   const Suite suite(m_config);
   // The blind is the first value drawn from the RNG
   auto blind = draw_scalar(suite.group(), rng);
   const auto element = suite.oprf().hash_to_group(password);
   auto blinded = element.mul(blind, rng).serialize_compressed();
   m_password.assign(password.begin(), password.end());
   m_blind = std::move(blind);
   return blinded;
}

RegistrationClient::Result RegistrationClient::finalize(std::span<const uint8_t> response,
                                                        std::span<const uint8_t> server_identity,
                                                        std::span<const uint8_t> client_identity,
                                                        RandomNumberGenerator& rng) {
   BOTAN_STATE_CHECK(m_blind.has_value());
   const Suite suite(m_config);
   const size_t noe = m_config.element_size();
   const size_t npk = m_config.public_key_size();
   if(response.size() != noe + npk) {
      throw Decoding_Error(fmt("OPAQUE registration response must be {} bytes", noe + npk));
   }
   const auto evaluated_element = response.first(noe);
   const auto server_public_key = response.subspan(noe, npk);

   // The envelope nonce is the first value drawn from the RNG (RFC 9807 section 4.1.2)
   const auto envelope_nonce = rng.random_vec<std::vector<uint8_t>>(m_config.nonce_size());

   const auto oprf_output = suite.oprf_output(m_password, *m_blind, evaluated_element, rng);
   const auto rp = suite.randomized_password(oprf_output);

   // Store
   auto masking_key = suite.expand(rp, to_bytes("MaskingKey"), m_config.hash_size());
   const auto auth_key = suite.expand(rp, concat(envelope_nonce, to_bytes("AuthKey")), m_config.hash_size());
   auto export_key = suite.expand(rp, concat(envelope_nonce, to_bytes("ExportKey")), m_config.hash_size());
   const auto seed = suite.expand(rp, concat(envelope_nonce, to_bytes("PrivateKey")), m_config.seed_size());
   auto [client_private_key, client_public_key] = suite.derive_dh_keypair(seed, rng);
   const auto credentials = suite.cleartext_credentials(server_public_key, client_public_key, server_identity, client_identity);
   const auto auth_tag = suite.mac(auth_key, concat(envelope_nonce, credentials));

   std::vector<uint8_t> envelope = envelope_nonce;
   append(envelope, auth_tag);

   m_blind.reset();
   m_password.clear();

   return Result{RegistrationRecord(std::move(client_public_key), std::move(masking_key), std::move(envelope)), std::move(export_key)};
}

// RegistrationServer

RegistrationServer::RegistrationServer(const Configuration& config, const ServerSetup& setup) : m_config(config), m_setup(setup) {}

std::vector<uint8_t> RegistrationServer::create_response(std::span<const uint8_t> request,
                                                         std::span<const uint8_t> credential_identifier,
                                                         RandomNumberGenerator& rng) const {
   const Suite suite(m_config);
   const auto oprf_key = suite.oprf_key(m_setup.oprf_seed(), credential_identifier);
   const auto blinded = OPRF::deserialize_element(m_config.oprf(), request);
   auto response = blinded.mul(oprf_key, rng).serialize_compressed();
   append(response, m_setup.server_public_key());
   return response;
}

}  // namespace Botan::OPAQUE
