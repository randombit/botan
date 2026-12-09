/*
 * Module Lattice Key Encapsulation Mechanism (ML-KEM)
 * Based on the public domain reference implementation by the
 * designers (https://github.com/pq-crystals/kyber)
 *
 * Further changes
 * (C) 2021-2024 Jack Lloyd
 * (C) 2021-2022 Manuel Glaser and Michael Boric, Rohde & Schwarz Cybersecurity
 * (C) 2021-2022 René Meusel and Hannes Rantzsch, neXenio GmbH
 * (C) 2024      René Meusel, Fabian Albert, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#include <botan/ml_kem.h>

#include <botan/assert.h>
#include <botan/pubkey.h>
#include <botan/rng.h>
#include <botan/secmem.h>
#include <botan/internal/fmt.h>
#include <botan/internal/ml_kem_algos.h>
#include <botan/internal/ml_kem_constants.h>
#include <botan/internal/ml_kem_impl.h>
#include <botan/internal/ml_kem_keys.h>
#include <botan/internal/ml_kem_types.h>
#include <botan/internal/pk_options_impl.h>

// TODO(Botan4) remove this when Kyber R3 is dropped
#if defined(BOTAN_HAS_KYBER) || defined(BOTAN_HAS_KYBER_90S)
   #include <botan/internal/kyber_round3_impl.h>
#endif

#include <memory>
#include <vector>

namespace Botan {

namespace {

ML_KEM_Mode::Mode ml_kem_mode_from_string(std::string_view str) {
   // TODO(Botan4) remove the Kyber names when Kyber R3 is dropped
   if(str == "Kyber-512-90s-r3") {
      return ML_KEM_Mode::Kyber512_90s;
   }
   if(str == "Kyber-768-90s-r3") {
      return ML_KEM_Mode::Kyber768_90s;
   }
   if(str == "Kyber-1024-90s-r3") {
      return ML_KEM_Mode::Kyber1024_90s;
   }
   if(str == "Kyber-512-r3") {
      return ML_KEM_Mode::Kyber512_R3;
   }
   if(str == "Kyber-768-r3") {
      return ML_KEM_Mode::Kyber768_R3;
   }
   if(str == "Kyber-1024-r3") {
      return ML_KEM_Mode::Kyber1024_R3;
   }
   if(str == "ML-KEM-512") {
      return ML_KEM_Mode::ML_KEM_512;
   }
   if(str == "ML-KEM-768") {
      return ML_KEM_Mode::ML_KEM_768;
   }
   if(str == "ML-KEM-1024") {
      return ML_KEM_Mode::ML_KEM_1024;
   }

   throw Invalid_Argument(fmt("'{}' is not a valid Kyber mode name", str));
}

ML_KEM_Mode::Mode ml_kem_mode_from_oid(const OID& oid) {
   if(const auto name = oid.registered_name()) {
      return ml_kem_mode_from_string(*name);
   }

   throw Invalid_Argument(fmt("OID '{}' is not registered as a Kyber/ML-KEM mode", oid));
}

}  // namespace

ML_KEM_Mode::ML_KEM_Mode(Mode mode) : m_mode(mode) {}

ML_KEM_Mode::ML_KEM_Mode(const OID& oid) : m_mode(ml_kem_mode_from_oid(oid)) {}

ML_KEM_Mode::ML_KEM_Mode(std::string_view str) : m_mode(ml_kem_mode_from_string(str)) {}

OID ML_KEM_Mode::object_identifier() const {
   return OID::from_string(to_string());
}

std::string ML_KEM_Mode::to_string() const {
   switch(m_mode) {
      // TODO(Botan4) remove the Kyber cases when Kyber R3 is dropped
      case Kyber512_90s:
         return "Kyber-512-90s-r3";
      case Kyber768_90s:
         return "Kyber-768-90s-r3";
      case Kyber1024_90s:
         return "Kyber-1024-90s-r3";
      case Kyber512_R3:
         return "Kyber-512-r3";
      case Kyber768_R3:
         return "Kyber-768-r3";
      case Kyber1024_R3:
         return "Kyber-1024-r3";
      case ML_KEM_512:
         return "ML-KEM-512";
      case ML_KEM_768:
         return "ML-KEM-768";
      case ML_KEM_1024:
         return "ML-KEM-1024";
   }

   BOTAN_ASSERT_UNREACHABLE();
}

// TODO(Botan4) remove is_90s and is_modern when Kyber R3 is dropped
bool ML_KEM_Mode::is_90s() const {
   return m_mode == Kyber512_90s || m_mode == Kyber768_90s || m_mode == Kyber1024_90s;
}

bool ML_KEM_Mode::is_modern() const {
   return !is_90s();
}

bool ML_KEM_Mode::is_ml_kem() const {
   return m_mode == ML_KEM_Mode::ML_KEM_512 || m_mode == ML_KEM_Mode::ML_KEM_768 || m_mode == ML_KEM_Mode::ML_KEM_1024;
}

// TODO(Botan4) remove this when Kyber R3 is dropped
bool ML_KEM_Mode::is_kyber_round3() const {
   return m_mode == ML_KEM_Mode::Kyber512_R3 || m_mode == ML_KEM_Mode::Kyber768_R3 ||
          m_mode == ML_KEM_Mode::Kyber1024_R3 || m_mode == ML_KEM_Mode::Kyber512_90s ||
          m_mode == ML_KEM_Mode::Kyber768_90s || m_mode == ML_KEM_Mode::Kyber1024_90s;
}

bool ML_KEM_Mode::is_available() const {
   // TODO(Botan4) remove the Kyber checks when Kyber R3 is dropped
#if defined(BOTAN_HAS_KYBER)
   if(is_kyber_round3() && is_modern()) {
      return true;
   }
#endif

#if defined(BOTAN_HAS_KYBER_90S)
   if(is_kyber_round3() && is_90s()) {
      return true;
   }
#endif

   if(is_ml_kem()) {
      return true;
   }

   return false;
}

ML_KEM_Mode ML_KEM_PublicKey::mode() const {
   return m_public->mode().mode();
}

std::string ML_KEM_PublicKey::algo_name() const {
   // TODO(Botan4) always return "ML-KEM" when Kyber R3 is dropped
   return mode().is_ml_kem() ? "ML-KEM" : "Kyber";
}

AlgorithmIdentifier ML_KEM_PublicKey::algorithm_identifier() const {
   // draft-ietf-lamps-kyber-certificates-latest (22 July 2024) The
   //    AlgorithmIdentifier for a ML-KEM public key MUST use one of the
   //    id-alg-ml-kem object identifiers [...]. The parameters field of the
   //    AlgorithmIdentifier for the ML-KEM public key MUST be absent.
   return AlgorithmIdentifier(mode().object_identifier(), AlgorithmIdentifier::USE_EMPTY_PARAM);
}

OID ML_KEM_PublicKey::object_identifier() const {
   return mode().object_identifier();
}

size_t ML_KEM_PublicKey::estimated_strength() const {
   return m_public->mode().estimated_strength();
}

ML_KEM_PublicKey::ML_KEM_PublicKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits) :
      ML_KEM_PublicKey(key_bits, ML_KEM_Mode(alg_id.oid())) {
   // The parameter set is identified by the OID; no parameters are defined.
   if(!alg_id.parameters_are_empty()) {
      throw Decoding_Error("Unexpected parameters for ML-KEM/Kyber public key");
   }
}

ML_KEM_PublicKey::ML_KEM_PublicKey(std::span<const uint8_t> pub_key, ML_KEM_Mode mode) {
   m_public = std::make_shared<ML_KEM_PublicKeyInternal>(mode, MlKemSerializedPublicKey(pub_key));
}

ML_KEM_PublicKey::ML_KEM_PublicKey(const ML_KEM_PublicKey& other) :
      m_public(std::make_shared<ML_KEM_PublicKeyInternal>(other.m_public->mode(),
                                                          other.m_public->t().clone(),
                                                          other.m_public->rho(),
                                                          other.m_public->precomputed_matrix_At())) {}

std::vector<uint8_t> ML_KEM_PublicKey::raw_public_key_bits() const {
   return m_public->public_key_bits_raw().get();
}

std::vector<uint8_t> ML_KEM_PublicKey::public_key_bits() const {
   // Currently, there isn't a finalized definition of an ASN.1 structure for
   // Kyber aka ML-KEM public keys. Therefore, we return the raw public key bits.
   return raw_public_key_bits();
}

size_t ML_KEM_PublicKey::key_length() const {
   return m_public->mode().canonical_parameter_set_identifier();
}

bool ML_KEM_PublicKey::check_key(RandomNumberGenerator& /*rng*/, bool /*strong*/) const {
   // Every possible check (length, coefficient range of t) is already performed
   // when the key is decoded; see ML_KEM_PublicKeyInternal.
   return true;
}

std::unique_ptr<Private_Key> ML_KEM_PublicKey::generate_another(RandomNumberGenerator& rng) const {
   return std::make_unique<ML_KEM_PrivateKey>(rng, mode());
}

/**
 * NIST FIPS 203, Algorithms 19 (ML-KEM.KeyGen)
 */
// TODO(Botan4) always default to MlPrivateKeyFormat::Seed when Kyber R3 is dropped
ML_KEM_PrivateKey::ML_KEM_PrivateKey(RandomNumberGenerator& rng, ML_KEM_Mode mode) :
      m_private_key_format(mode.is_ml_kem() ? MlPrivateKeyFormat::Seed : MlPrivateKeyFormat::Expanded) {
   std::tie(m_public, m_private) =
      ML_KEM_Algos::expand_keypair({rng.random_vec<MlKemSeedRandomness>(MlKemConstants::SEED_BYTES),
                                    rng.random_vec<MlKemImplicitRejectionValue>(MlKemConstants::SEED_BYTES)},
                                   mode);
}

ML_KEM_PrivateKey::ML_KEM_PrivateKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits) :
      ML_KEM_PrivateKey(key_bits, ML_KEM_Mode(alg_id.oid())) {
   // The parameter set is identified by the OID; no parameters are defined.
   if(!alg_id.parameters_are_empty()) {
      throw Decoding_Error("Unexpected parameters for ML-KEM/Kyber private key");
   }
}

ML_KEM_PrivateKey::ML_KEM_PrivateKey(std::span<const uint8_t> sk, ML_KEM_Mode m) :
      m_private_key_format(MlPrivateKeyFormat::Expanded) {
   MlKemConstants mode(m);

   // TODO(Botan4) keep only the ML-KEM branch when Kyber R3 is dropped
   if(mode.mode().is_ml_kem()) {
      auto decoded = decode_ml_kem_private_key(sk, std::move(mode));
      m_public = std::move(decoded.keypair.first);
      m_private = std::move(decoded.keypair.second);
      m_private_key_format = decoded.format;
   } else if(sk.size() == mode.expanded_private_key_bytes()) {
      std::tie(m_public, m_private) = Expanded_Keypair_Codec().decode_keypair(sk, std::move(mode));
   } else if(sk.size() == mode.seed_private_key_bytes()) {
      throw Decoding_Error("Kyber round 3 private keys do not support the seed format");
   } else {
      throw Decoding_Error("Private key does not have the correct byte count");
   }
}

std::unique_ptr<Public_Key> ML_KEM_PrivateKey::public_key() const {
   return std::make_unique<ML_KEM_PublicKey>(*this);
}

bool ML_KEM_PrivateKey::check_key(RandomNumberGenerator& rng, bool strong) const {
   // The expanded encoding embeds ek and H(ek); their lengths, the coefficient
   // ranges and the hash are all verified when the key is decoded. Both ML-KEM
   // and Kyber round 3 also perform a pairwise consistency check during decoding.
   // The strong check below performs an additional encaps/decaps round trip.

   if(!ML_KEM_PublicKey::check_key(rng, strong)) {
      return false;
   }

   if(!strong) {
      return true;
   }

   PK_KEM_Encryptor enc(*this, "Raw");
   PK_KEM_Decryptor dec(*this, rng, "Raw");

   const auto [c, K] = KEM_Encapsulation::destructure(enc.encrypt(rng));
   const auto K_prime = dec.decrypt(c);

   return K == K_prime;
}

std::unique_ptr<PK_Ops::KEM_Encryption> ML_KEM_PublicKey::_create_kem_encryption_op(
   const PK_KEM_Options_Reader& options) const {
   require_software_provider(options, algo_name());

   // TODO(Botan4) remove this when Kyber R3 is dropped
#if defined(BOTAN_HAS_KYBER) || defined(BOTAN_HAS_KYBER_90S)
   if(mode().is_kyber_round3()) {
      return std::make_unique<Kyber_KEM_Encryptor>(m_public, options);
   }
#endif

   if(mode().is_ml_kem()) {
      return std::make_unique<ML_KEM_Encryptor>(m_public, options);
   }

   BOTAN_ASSERT_UNREACHABLE();
}

std::unique_ptr<PK_Ops::KEM_Decryption> ML_KEM_PrivateKey::_create_kem_decryption_op(
   RandomNumberGenerator& rng, const PK_KEM_Options_Reader& options) const {
   BOTAN_UNUSED(rng);
   require_software_provider(options, algo_name());

   // TODO(Botan4) remove this when Kyber R3 is dropped
#if defined(BOTAN_HAS_KYBER) || defined(BOTAN_HAS_KYBER_90S)
   if(mode().is_kyber_round3()) {
      return std::make_unique<Kyber_KEM_Decryptor>(m_private, m_public, options);
   }
#endif

   if(mode().is_ml_kem()) {
      return std::make_unique<ML_KEM_Decryptor>(m_private, m_public, options);
   }

   BOTAN_ASSERT_UNREACHABLE();
}

MlPrivateKeyFormat ML_KEM_PrivateKey::private_key_format() const {
   return m_private_key_format;
}

secure_vector<uint8_t> ML_KEM_PrivateKey::formatted_raw_private_key_bits(MlPrivateKeyFormat format) const {
   switch(format) {
      case MlPrivateKeyFormat::Seed:
         // TODO(Botan4) remove this check when Kyber R3 is dropped
         if(mode().is_kyber_round3()) {
            throw Encoding_Error("Kyber round 3 private keys only support the expanded format");
         }
         if(!m_private->seed().d.has_value()) {
            throw Encoding_Error("Expanded private keys do not support the seed format");
         }
         return Seed_Expanding_Keypair_Codec().encode_keypair({m_public, m_private});
      case MlPrivateKeyFormat::Expanded:
         return Expanded_Keypair_Codec().encode_keypair({m_public, m_private});
      case MlPrivateKeyFormat::Both:
         throw Encoding_Error(
            "there is no raw encoding of an ML-KEM private key containing both seed and expanded key");
   }
   BOTAN_ASSERT_UNREACHABLE();
}

secure_vector<uint8_t> ML_KEM_PrivateKey::formatted_private_key_bits(MlPrivateKeyFormat format) const {
   if(mode().is_ml_kem()) {
      return encode_ml_kem_private_key({m_public, m_private}, format);
   }
   // Kyber round 3 has no ASN.1 wrapping, the raw expanded key is the PKCS#8 content
   // TODO(Botan4) remove this when Kyber R3 is dropped
   if(format != MlPrivateKeyFormat::Expanded) {
      throw Encoding_Error("Kyber round 3 private keys only support the expanded format");
   }
   return formatted_raw_private_key_bits(format);
}

}  // namespace Botan
