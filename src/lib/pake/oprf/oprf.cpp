/*
* Oblivious Pseudorandom Functions (RFC 9497)
* (C) 2026 CB Farrell
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/oprf.h>

#include <botan/assert.h>
#include <botan/exceptn.h>
#include <botan/hash.h>
#include <botan/rng.h>
#include <botan/internal/fmt.h>
#include <botan/internal/oprf_internal.h>

namespace Botan::OPRF {

namespace {

std::vector<uint8_t> to_bytes(std::string_view s) {
   return std::vector<uint8_t>(s.begin(), s.end());
}

void append(std::vector<uint8_t>& out, std::span<const uint8_t> bytes) {
   out.insert(out.end(), bytes.begin(), bytes.end());
}

std::vector<EC_AffinePoint> deserialize_elements(const Ciphersuite& suite, std::span<const std::vector<uint8_t>> elements) {
   std::vector<EC_AffinePoint> out;
   out.reserve(elements.size());
   for(const auto& element : elements) {
      out.push_back(deserialize_element(suite, element));
   }
   return out;
}

/// RandomScalar for a key, a blind or a proof scalar: nonzero, and the first thing drawn from the RNG by the caller
EC_Scalar draw_scalar(const EC_Group& group, RandomNumberGenerator& rng) {
   auto scalar = EC_Scalar::random(group, rng);
   while(scalar.is_zero()) {
      scalar = EC_Scalar::random(group, rng);
   }
   return scalar;
}

/// POPRF: m = HashToScalar("Info" || I2OSP(len(info), 2) || info)
EC_Scalar info_tweak(const Context& ctx, std::span<const uint8_t> info) {
   std::vector<uint8_t> framed = to_bytes("Info");
   append_length_prefixed(framed, info);
   return ctx.hash_to_scalar(framed);
}

}  // namespace

// Context

Context::Context(const Ciphersuite& suite, Mode mode) : m_suite(suite), m_mode(mode) {
   m_context = to_bytes("OPRFV1-");
   m_context.push_back(static_cast<uint8_t>(mode));
   m_context.push_back('-');
   append(m_context, to_bytes(suite.identifier()));

   m_group_dst = to_bytes("HashToGroup-");
   append(m_group_dst, m_context);
   m_scalar_dst = to_bytes("HashToScalar-");
   append(m_scalar_dst, m_context);
   m_derive_dst = to_bytes("DeriveKeyPair");
   append(m_derive_dst, m_context);
   m_seed_dst = to_bytes("Seed-");
   append(m_seed_dst, m_context);
}

EC_AffinePoint Context::hash_to_group(std::span<const uint8_t> input) const {
   auto point = EC_AffinePoint::hash_to_curve_ro(m_suite.group(), m_suite.hash_function(), input, m_group_dst);
   if(point.is_identity()) {
      throw Invalid_Argument("OPRF input hashes to the identity element");
   }
   return point;
}

EC_Scalar Context::hash_to_scalar(std::span<const uint8_t> input) const {
   return EC_Scalar::hash(m_suite.group(), m_suite.hash_function(), input, m_scalar_dst);
}

EC_Scalar Context::derive_scalar(std::span<const uint8_t> derive_input, uint8_t counter) const {
   std::vector<uint8_t> input(derive_input.begin(), derive_input.end());
   input.push_back(counter);
   return EC_Scalar::hash(m_suite.group(), m_suite.hash_function(), input, m_derive_dst);
}

std::vector<uint8_t> Context::hash(std::span<const uint8_t> input) const {
   auto hash = HashFunction::create_or_throw(m_suite.hash_function());
   const auto digest = hash->process(input);
   return std::vector<uint8_t>(digest.begin(), digest.end());
}

// Helpers

EC_AffinePoint deserialize_element(const Ciphersuite& suite, std::span<const uint8_t> bytes) {
   if(bytes.size() != suite.element_size()) {
      throw Decoding_Error(fmt("OPRF element must be {} bytes, not {}", suite.element_size(), bytes.size()));
   }
   auto point = EC_AffinePoint::deserialize_compressed(suite.group(), bytes);
   if(!point || point->is_identity()) {
      throw Decoding_Error("OPRF element is not a valid point on the curve");
   }
   return *point;
}

EC_Scalar deserialize_scalar(const Ciphersuite& suite, std::span<const uint8_t> bytes) {
   if(bytes.size() != suite.scalar_size()) {
      throw Decoding_Error(fmt("OPRF scalar must be {} bytes, not {}", suite.scalar_size(), bytes.size()));
   }
   auto scalar = EC_Scalar::deserialize(suite.group(), bytes);
   if(!scalar) {
      throw Decoding_Error("OPRF scalar is not in range");
   }
   return *scalar;
}

void append_length_prefixed(std::vector<uint8_t>& out, std::span<const uint8_t> bytes) {
   BOTAN_ARG_CHECK(bytes.size() < 65536, "OPRF input too long for a two byte length prefix");
   out.push_back(static_cast<uint8_t>(bytes.size() >> 8));
   out.push_back(static_cast<uint8_t>(bytes.size() & 0xFF));
   append(out, bytes);
}

secure_vector<uint8_t> finalize_hash(const Context& ctx,
                                     std::span<const uint8_t> input,
                                     std::optional<std::span<const uint8_t>> info,
                                     std::span<const uint8_t> unblinded_element) {
   std::vector<uint8_t> hash_input;
   append_length_prefixed(hash_input, input);
   if(info) {
      append_length_prefixed(hash_input, *info);
   }
   append_length_prefixed(hash_input, unblinded_element);
   append(hash_input, to_bytes("Finalize"));

   auto hash = HashFunction::create_or_throw(ctx.suite().hash_function());
   return hash->process(hash_input);
}

// Ciphersuite

Ciphersuite::Ciphersuite(EC_Group group, std::string_view hash, std::string_view identifier) :
      m_group(std::move(group)), m_hash(hash), m_identifier(identifier) {}

Ciphersuite Ciphersuite::rfc9497_p256_sha256() {
   return Ciphersuite(EC_Group::from_name("secp256r1"), "SHA-256", "P256-SHA256");
}

Ciphersuite Ciphersuite::rfc9497_p384_sha384() {
   return Ciphersuite(EC_Group::from_name("secp384r1"), "SHA-384", "P384-SHA384");
}

Ciphersuite Ciphersuite::rfc9497_p521_sha512() {
   return Ciphersuite(EC_Group::from_name("secp521r1"), "SHA-512", "P521-SHA512");
}

size_t Ciphersuite::element_size() const {
   return 1 + m_group.get_p_bytes();
}

size_t Ciphersuite::scalar_size() const {
   return m_group.get_order_bytes();
}

size_t Ciphersuite::hash_size() const {
   return HashFunction::create_or_throw(m_hash)->output_length();
}

// PublicKey

PublicKey::PublicKey(Ciphersuite suite, EC_AffinePoint point) : m_suite(std::move(suite)), m_point(std::move(point)) {}

PublicKey PublicKey::deserialize(const Ciphersuite& suite, std::span<const uint8_t> bytes) {
   return PublicKey(suite, deserialize_element(suite, bytes));
}

std::vector<uint8_t> PublicKey::serialize() const {
   return m_point.serialize_compressed();
}

// PrivateKey

PrivateKey::PrivateKey(Ciphersuite suite, Mode mode, EC_Scalar k) : m_suite(std::move(suite)), m_mode(mode), m_k(std::move(k)) {}

PrivateKey PrivateKey::generate(const Ciphersuite& suite, Mode mode, RandomNumberGenerator& rng) {
   return PrivateKey(suite, mode, draw_scalar(suite.group(), rng));
}

PrivateKey PrivateKey::derive(const Ciphersuite& suite, Mode mode, std::span<const uint8_t> seed, std::span<const uint8_t> info) {
   const Context ctx(suite, mode);

   std::vector<uint8_t> derive_input(seed.begin(), seed.end());
   append_length_prefixed(derive_input, info);

   for(size_t counter = 0; counter != 256; ++counter) {
      auto k = ctx.derive_scalar(derive_input, static_cast<uint8_t>(counter));
      if(!k.is_zero()) {
         return PrivateKey(suite, mode, std::move(k));
      }
   }

   throw Invalid_Argument("OPRF DeriveKeyPair failed to find a nonzero key");
}

PrivateKey PrivateKey::deserialize(const Ciphersuite& suite, Mode mode, std::span<const uint8_t> bytes) {
   return PrivateKey(suite, mode, deserialize_scalar(suite, bytes));
}

secure_vector<uint8_t> PrivateKey::serialize() const {
   return m_k.serialize<secure_vector<uint8_t>>();
}

PublicKey PrivateKey::public_key(RandomNumberGenerator& rng) const {
   return PublicKey(m_suite, EC_AffinePoint::g_mul(m_k, rng));
}

// Client

Client::Client(const Ciphersuite& suite, Mode mode) : m_suite(suite), m_mode(mode) {
   BOTAN_ARG_CHECK(mode == Mode::OPRF, "A VOPRF or POPRF client needs the server public key");
}

Client::Client(const Ciphersuite& suite, Mode mode, const PublicKey& server_key) :
      m_suite(suite), m_mode(mode), m_server_key(server_key) {
   BOTAN_ARG_CHECK(mode != Mode::OPRF, "An OPRF client takes no server public key");
}

Blinded Client::blind(std::span<const uint8_t> input, RandomNumberGenerator& rng) const {
   BOTAN_ARG_CHECK(m_mode != Mode::POPRF, "A POPRF client blinds with info");
   const Context ctx(m_suite, m_mode);
   // The blind is the first value drawn from the RNG
   const auto blind = draw_scalar(m_suite.group(), rng);
   const auto element = ctx.hash_to_group(input);
   auto blinded_element = element.mul(blind, rng).serialize_compressed();
   return Blinded{std::move(blinded_element), blind};
}

Blinded Client::blind(std::span<const uint8_t> input, std::span<const uint8_t> info, RandomNumberGenerator& rng) const {
   BOTAN_ARG_CHECK(m_mode == Mode::POPRF, "Only a POPRF client blinds with info");
   BOTAN_STATE_CHECK(m_server_key.has_value());
   const Context ctx(m_suite, m_mode);
   // The blind is the first value drawn from the RNG; the multiplications below draw after it
   const auto blind = draw_scalar(m_suite.group(), rng);
   // RFC 9497 section 3.3.3: the tweaked key is computed here so that an invalid tweak is caught early
   const auto m = info_tweak(ctx, info);
   const auto tweaked = EC_AffinePoint::g_mul(m, rng).add(m_server_key->point());
   if(tweaked.is_identity()) {
      throw Invalid_Argument("POPRF info yields an invalid tweaked key");
   }
   const auto element = ctx.hash_to_group(input);
   auto blinded_element = element.mul(blind, rng).serialize_compressed();
   return Blinded{std::move(blinded_element), blind};
}

secure_vector<uint8_t> Client::finalize(std::span<const uint8_t> input,
                                        const Blinded& blinded,
                                        std::span<const uint8_t> evaluated_element,
                                        RandomNumberGenerator& rng) const {
   BOTAN_STATE_CHECK(m_mode == Mode::OPRF);
   const Context ctx(m_suite, m_mode);
   const auto element = deserialize_element(m_suite, evaluated_element);
   const auto unblinded = element.mul(blinded.blind.invert(), rng).serialize_compressed();
   return finalize_hash(ctx, input, std::nullopt, unblinded);
}

std::vector<secure_vector<uint8_t>> Client::finalize_batch(std::span<const std::vector<uint8_t>> inputs,
                                                           std::span<const Blinded> blinded,
                                                           std::span<const std::vector<uint8_t>> evaluated_elements,
                                                           std::span<const uint8_t> proof,
                                                           RandomNumberGenerator& rng) const {
   BOTAN_STATE_CHECK(m_mode == Mode::VOPRF && m_server_key.has_value());
   BOTAN_ARG_CHECK(inputs.size() == blinded.size() && inputs.size() == evaluated_elements.size(), "OPRF batch sizes differ");
   BOTAN_ARG_CHECK(!inputs.empty(), "OPRF batch is empty");

   const Context ctx(m_suite, m_mode);

   std::vector<EC_AffinePoint> blinded_points;
   blinded_points.reserve(blinded.size());
   for(const auto& b : blinded) {
      blinded_points.push_back(deserialize_element(m_suite, b.blinded_element));
   }
   const auto evaluated_points = deserialize_elements(m_suite, evaluated_elements);

   if(!verify_proof(ctx, EC_AffinePoint::generator(m_suite.group()), m_server_key->point(), blinded_points, evaluated_points, proof, rng)) {
      throw Invalid_Argument("VOPRF proof verification failed");
   }

   std::vector<secure_vector<uint8_t>> outputs;
   outputs.reserve(inputs.size());
   for(size_t i = 0; i != inputs.size(); ++i) {
      const auto unblinded = evaluated_points[i].mul(blinded[i].blind.invert(), rng).serialize_compressed();
      outputs.push_back(finalize_hash(ctx, inputs[i], std::nullopt, unblinded));
   }
   return outputs;
}

std::vector<secure_vector<uint8_t>> Client::finalize_batch(std::span<const std::vector<uint8_t>> inputs,
                                                           std::span<const uint8_t> info,
                                                           std::span<const Blinded> blinded,
                                                           std::span<const std::vector<uint8_t>> evaluated_elements,
                                                           std::span<const uint8_t> proof,
                                                           RandomNumberGenerator& rng) const {
   BOTAN_STATE_CHECK(m_mode == Mode::POPRF && m_server_key.has_value());
   BOTAN_ARG_CHECK(inputs.size() == blinded.size() && inputs.size() == evaluated_elements.size(), "OPRF batch sizes differ");
   BOTAN_ARG_CHECK(!inputs.empty(), "OPRF batch is empty");

   const Context ctx(m_suite, m_mode);

   std::vector<EC_AffinePoint> blinded_points;
   blinded_points.reserve(blinded.size());
   for(const auto& b : blinded) {
      blinded_points.push_back(deserialize_element(m_suite, b.blinded_element));
   }
   const auto evaluated_points = deserialize_elements(m_suite, evaluated_elements);

   // The proof is over the tweaked key, with the evaluated elements as C and the blinded elements as D
   const auto m = info_tweak(ctx, info);
   const auto tweaked = EC_AffinePoint::g_mul(m, rng).add(m_server_key->point());
   if(tweaked.is_identity()) {
      throw Invalid_Argument("POPRF info yields an invalid tweaked key");
   }
   if(!verify_proof(ctx, EC_AffinePoint::generator(m_suite.group()), tweaked, evaluated_points, blinded_points, proof, rng)) {
      throw Invalid_Argument("POPRF proof verification failed");
   }

   std::vector<secure_vector<uint8_t>> outputs;
   outputs.reserve(inputs.size());
   for(size_t i = 0; i != inputs.size(); ++i) {
      const auto unblinded = evaluated_points[i].mul(blinded[i].blind.invert(), rng).serialize_compressed();
      outputs.push_back(finalize_hash(ctx, inputs[i], info, unblinded));
   }
   return outputs;
}

// Server

Server::Server(PrivateKey key) : m_key(std::move(key)) {}

std::vector<uint8_t> Server::blind_evaluate(std::span<const uint8_t> blinded_element, RandomNumberGenerator& rng) const {
   BOTAN_STATE_CHECK(m_key.mode() == Mode::OPRF);
   const auto element = deserialize_element(m_key.ciphersuite(), blinded_element);
   return element.mul(m_key.scalar(), rng).serialize_compressed();
}

Server::Evaluation Server::blind_evaluate(std::span<const std::vector<uint8_t>> blinded_elements, RandomNumberGenerator& rng) const {
   BOTAN_STATE_CHECK(m_key.mode() == Mode::VOPRF);
   BOTAN_ARG_CHECK(!blinded_elements.empty(), "OPRF batch is empty");

   const Context ctx(m_key.ciphersuite(), m_key.mode());
   const auto& group = m_key.ciphersuite().group();

   // The proof's random scalar is the first value drawn from the RNG
   const auto r = draw_scalar(group, rng);

   const auto blinded_points = deserialize_elements(m_key.ciphersuite(), blinded_elements);
   std::vector<EC_AffinePoint> evaluated_points;
   evaluated_points.reserve(blinded_points.size());
   for(const auto& point : blinded_points) {
      evaluated_points.push_back(point.mul(m_key.scalar(), rng));
   }

   const auto public_point = EC_AffinePoint::g_mul(m_key.scalar(), rng);

   Evaluation evaluation;
   evaluation.proof = generate_proof(
      ctx, m_key.scalar(), EC_AffinePoint::generator(group), public_point, blinded_points, evaluated_points, r, rng);
   for(const auto& point : evaluated_points) {
      evaluation.evaluated_elements.push_back(point.serialize_compressed());
   }
   return evaluation;
}

Server::Evaluation Server::blind_evaluate(std::span<const std::vector<uint8_t>> blinded_elements,
                                          std::span<const uint8_t> info,
                                          RandomNumberGenerator& rng) const {
   BOTAN_STATE_CHECK(m_key.mode() == Mode::POPRF);
   BOTAN_ARG_CHECK(!blinded_elements.empty(), "OPRF batch is empty");

   const Context ctx(m_key.ciphersuite(), m_key.mode());
   const auto& group = m_key.ciphersuite().group();

   // The proof's random scalar is the first value drawn from the RNG
   const auto r = draw_scalar(group, rng);

   // RFC 9497 section 3.3.3: the tweaked key t = skS + m; the evaluation is by t^-1
   const auto t = m_key.scalar() + info_tweak(ctx, info);
   if(t.is_zero()) {
      throw Invalid_Argument("POPRF info yields a zero evaluation key");
   }
   const auto t_inv = t.invert();

   const auto blinded_points = deserialize_elements(m_key.ciphersuite(), blinded_elements);
   std::vector<EC_AffinePoint> evaluated_points;
   evaluated_points.reserve(blinded_points.size());
   for(const auto& point : blinded_points) {
      evaluated_points.push_back(point.mul(t_inv, rng));
   }

   const auto tweaked_key = EC_AffinePoint::g_mul(t, rng);

   // The proof is over the tweaked key, with the evaluated elements as C and the blinded elements as D
   Evaluation evaluation;
   evaluation.proof =
      generate_proof(ctx, t, EC_AffinePoint::generator(group), tweaked_key, evaluated_points, blinded_points, r, rng);
   for(const auto& point : evaluated_points) {
      evaluation.evaluated_elements.push_back(point.serialize_compressed());
   }
   return evaluation;
}

secure_vector<uint8_t> Server::evaluate(std::span<const uint8_t> input, RandomNumberGenerator& rng) const {
   BOTAN_STATE_CHECK(m_key.mode() != Mode::POPRF);
   const Context ctx(m_key.ciphersuite(), m_key.mode());
   const auto element = ctx.hash_to_group(input);
   const auto evaluated = element.mul(m_key.scalar(), rng).serialize_compressed();
   return finalize_hash(ctx, input, std::nullopt, evaluated);
}

secure_vector<uint8_t> Server::evaluate(std::span<const uint8_t> input, std::span<const uint8_t> info, RandomNumberGenerator& rng) const {
   BOTAN_STATE_CHECK(m_key.mode() == Mode::POPRF);
   const Context ctx(m_key.ciphersuite(), m_key.mode());
   const auto t = m_key.scalar() + info_tweak(ctx, info);
   if(t.is_zero()) {
      throw Invalid_Argument("POPRF info yields a zero evaluation key");
   }
   const auto element = ctx.hash_to_group(input);
   const auto evaluated = element.mul(t.invert(), rng).serialize_compressed();
   return finalize_hash(ctx, input, info, evaluated);
}

}  // namespace Botan::OPRF
