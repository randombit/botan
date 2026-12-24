/*
* OPAQUE-3DH (RFC 9807): the online authenticated key exchange
* (C) 2026 CB Farrell
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/opaque.h>

#include <botan/assert.h>
#include <botan/exceptn.h>
#include <botan/rng.h>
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

std::vector<uint8_t> xor_bytes(std::span<const uint8_t> a, std::span<const uint8_t> b) {
   BOTAN_ASSERT_NOMSG(a.size() == b.size());
   std::vector<uint8_t> out(a.size());
   for(size_t i = 0; i != a.size(); ++i) {
      out[i] = a[i] ^ b[i];
   }
   return out;
}

}  // namespace

// ClientContext

ClientContext::ClientContext(const Configuration& config, std::span<const uint8_t> context) :
      m_config(config), m_context(context.begin(), context.end()) {}

std::vector<uint8_t> ClientContext::generate_ke1(std::span<const uint8_t> password, RandomNumberGenerator& rng) {
   BOTAN_STATE_CHECK(!m_blind.has_value());
   const Suite suite(m_config);

   // All random values first, in the RFC's order: the blind, the client nonce, the client keyshare seed
   auto blind = draw_scalar(suite.group(), rng);
   const auto client_nonce = rng.random_vec<std::vector<uint8_t>>(m_config.nonce_size());
   const auto keyshare_seed = rng.random_vec<secure_vector<uint8_t>>(m_config.seed_size());

   // CreateCredentialRequest
   const auto element = suite.oprf().hash_to_group(password);
   const auto blinded_message = element.mul(blind, rng).serialize_compressed();

   // AuthClientStart
   auto [client_secret, client_public_keyshare] = suite.derive_dh_keypair(keyshare_seed, rng);

   std::vector<uint8_t> ke1 = blinded_message;
   append(ke1, client_nonce);
   append(ke1, client_public_keyshare);

   m_password.assign(password.begin(), password.end());
   m_blind = std::move(blind);
   m_client_secret = std::move(client_secret);
   m_ke1 = ke1;
   return ke1;
}

ClientContext::Finished ClientContext::generate_ke3(std::span<const uint8_t> ke2,
                                                    std::span<const uint8_t> client_identity,
                                                    std::span<const uint8_t> server_identity,
                                                    RandomNumberGenerator& rng) {
   BOTAN_STATE_CHECK(m_blind.has_value() && m_client_secret.has_value());
   const Suite suite(m_config);

   const size_t noe = m_config.element_size();
   const size_t nn = m_config.nonce_size();
   const size_t npk = m_config.public_key_size();
   const size_t nm = m_config.mac_size();
   const size_t ne = m_config.envelope_size();
   const size_t credential_response_size = noe + nn + npk + ne;
   if(ke2.size() != credential_response_size + nn + npk + nm) {
      throw Decoding_Error(fmt("OPAQUE KE2 must be {} bytes", credential_response_size + nn + npk + nm));
   }

   const auto credential_response = ke2.first(credential_response_size);
   const auto evaluated_message = ke2.first(noe);
   const auto masking_nonce = ke2.subspan(noe, nn);
   const auto masked_response = ke2.subspan(noe + nn, npk + ne);
   const auto server_nonce = ke2.subspan(credential_response_size, nn);
   const auto server_public_keyshare = ke2.subspan(credential_response_size + nn, npk);
   const auto server_mac = ke2.subspan(credential_response_size + nn + npk, nm);

   // RecoverCredentials
   const auto oprf_output = suite.oprf_output(m_password, *m_blind, evaluated_message, rng);
   const auto rp = suite.randomized_password(oprf_output);
   const auto masking_key = suite.expand(rp, to_bytes("MaskingKey"), m_config.hash_size());
   const auto pad = suite.expand(masking_key, concat(masking_nonce, to_bytes("CredentialResponsePad")), npk + ne);
   const auto unmasked = xor_bytes(pad, masked_response);
   const auto server_public_key = std::span<const uint8_t>(unmasked).first(npk);
   const auto envelope = std::span<const uint8_t>(unmasked).subspan(npk, ne);
   const auto envelope_nonce = envelope.first(nn);
   const auto auth_tag = envelope.subspan(nn, nm);

   // Recover
   const auto auth_key = suite.expand(rp, concat(envelope_nonce, to_bytes("AuthKey")), m_config.hash_size());
   auto export_key = suite.expand(rp, concat(envelope_nonce, to_bytes("ExportKey")), m_config.hash_size());
   const auto seed = suite.expand(rp, concat(envelope_nonce, to_bytes("PrivateKey")), m_config.seed_size());
   const auto [client_private_key, client_public_key] = suite.derive_dh_keypair(seed, rng);
   const auto credentials = suite.cleartext_credentials(server_public_key, client_public_key, server_identity, client_identity);
   const auto expected_tag = suite.mac(auth_key, concat(envelope_nonce, credentials));
   if(!same_bytes(expected_tag, auth_tag)) {
      m_blind.reset();
      m_client_secret.reset();
      m_password.clear();
      throw Invalid_Authentication_Tag("OPAQUE envelope recovery failed");
   }

   // AuthClientFinalize
   const auto effective_server_identity = server_identity.empty() ? server_public_key : server_identity;
   const auto effective_client_identity = client_identity.empty() ? std::span<const uint8_t>(client_public_key) : client_identity;

   secure_vector<uint8_t> ikm;
   append(ikm, suite.dh(*m_client_secret, server_public_keyshare, rng));
   append(ikm, suite.dh(*m_client_secret, server_public_key, rng));
   append(ikm, suite.dh(client_private_key, server_public_keyshare, rng));

   const auto preamble = suite.preamble(
      m_context, effective_client_identity, m_ke1, effective_server_identity, credential_response, server_nonce, server_public_keyshare);
   const auto keys = suite.derive_keys(ikm, preamble);
   const auto preamble_hash = suite.hash(preamble);

   const auto expected_server_mac = suite.mac(keys.km2, preamble_hash);
   if(!same_bytes(expected_server_mac, server_mac)) {
      m_blind.reset();
      m_client_secret.reset();
      m_password.clear();
      throw Invalid_Authentication_Tag("OPAQUE server authentication failed");
   }

   const auto client_mac = suite.mac(keys.km3, suite.hash(concat(preamble, expected_server_mac)));

   m_blind.reset();
   m_client_secret.reset();
   m_password.clear();
   m_ke1.clear();

   return Finished{std::vector<uint8_t>(client_mac.begin(), client_mac.end()), keys.session_key, std::move(export_key)};
}

// ServerContext

ServerContext::ServerContext(const Configuration& config, const ServerSetup& setup, std::span<const uint8_t> context) :
      m_config(config), m_setup(setup), m_context(context.begin(), context.end()) {}

std::vector<uint8_t> ServerContext::generate_ke2(std::span<const uint8_t> ke1,
                                                 const RegistrationRecord& record,
                                                 std::span<const uint8_t> credential_identifier,
                                                 std::span<const uint8_t> client_identity,
                                                 std::span<const uint8_t> server_identity,
                                                 RandomNumberGenerator& rng) {
   BOTAN_STATE_CHECK(!m_expected_client_mac.has_value());
   const Suite suite(m_config);

   const size_t noe = m_config.element_size();
   const size_t nn = m_config.nonce_size();
   const size_t npk = m_config.public_key_size();
   const size_t ne = m_config.envelope_size();
   if(ke1.size() != noe + nn + npk) {
      throw Decoding_Error(fmt("OPAQUE KE1 must be {} bytes", noe + nn + npk));
   }
   if(record.envelope().size() != ne || record.masking_key().size() != m_config.hash_size()) {
      throw Decoding_Error("OPAQUE registration record has the wrong shape");
   }

   const auto blinded_message = ke1.first(noe);
   const auto client_public_keyshare = ke1.subspan(noe + nn, npk);

   // All random values first, in the RFC's order: the masking nonce, the server nonce, the server keyshare seed
   const auto masking_nonce = rng.random_vec<std::vector<uint8_t>>(nn);
   const auto server_nonce = rng.random_vec<std::vector<uint8_t>>(nn);
   const auto keyshare_seed = rng.random_vec<secure_vector<uint8_t>>(m_config.seed_size());

   // CreateCredentialResponse
   const auto oprf_key = suite.oprf_key(m_setup.oprf_seed(), credential_identifier);
   const auto blinded = OPRF::deserialize_element(m_config.oprf(), blinded_message);
   const auto evaluated_message = blinded.mul(oprf_key, rng).serialize_compressed();
   const auto pad = suite.expand(record.masking_key(), concat(masking_nonce, to_bytes("CredentialResponsePad")), npk + ne);
   const auto masked_response = xor_bytes(pad, concat(m_setup.server_public_key(), record.envelope()));

   std::vector<uint8_t> credential_response = evaluated_message;
   append(credential_response, masking_nonce);
   append(credential_response, masked_response);

   // AuthServerRespond
   const auto [server_private_keyshare, server_public_keyshare] = suite.derive_dh_keypair(keyshare_seed, rng);
   const auto server_public_key = m_setup.server_public_key();
   const auto effective_server_identity = server_identity.empty() ? std::span<const uint8_t>(server_public_key) : server_identity;
   const auto effective_client_identity = client_identity.empty() ? std::span<const uint8_t>(record.client_public_key()) : client_identity;

   const auto preamble = suite.preamble(
      m_context, effective_client_identity, ke1, effective_server_identity, credential_response, server_nonce, server_public_keyshare);

   secure_vector<uint8_t> ikm;
   append(ikm, suite.dh(server_private_keyshare, client_public_keyshare, rng));
   append(ikm, suite.dh(m_setup.private_scalar(), client_public_keyshare, rng));
   append(ikm, suite.dh(server_private_keyshare, record.client_public_key(), rng));

   const auto keys = suite.derive_keys(ikm, preamble);
   const auto preamble_hash = suite.hash(preamble);
   const auto server_mac = suite.mac(keys.km2, preamble_hash);

   m_expected_client_mac = suite.mac(keys.km3, suite.hash(concat(preamble, server_mac)));
   m_session_key = keys.session_key;

   std::vector<uint8_t> ke2 = credential_response;
   append(ke2, server_nonce);
   append(ke2, server_public_keyshare);
   append(ke2, server_mac);
   return ke2;
}

secure_vector<uint8_t> ServerContext::server_finish(std::span<const uint8_t> ke3) {
   BOTAN_STATE_CHECK(m_expected_client_mac.has_value());
   const bool ok = same_bytes(*m_expected_client_mac, ke3);
   m_expected_client_mac.reset();
   if(!ok) {
      m_session_key.clear();
      throw Invalid_Authentication_Tag("OPAQUE client authentication failed");
   }
   auto session_key = std::move(m_session_key);
   m_session_key.clear();
   return session_key;
}

}  // namespace Botan::OPAQUE
