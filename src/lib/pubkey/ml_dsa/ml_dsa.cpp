/*
* Module-Lattice-Based Digital Signature Standard (ML-DSA)
* Based on the public domain reference implementation by the
* designers (https://github.com/pq-crystals/dilithium)
*
* Further changes
* (C) 2021-2023 Jack Lloyd
* (C) 2021-2022 Manuel Glaser - Rohde & Schwarz Cybersecurity
* (C) 2021-2023 Michael Boric, René Meusel - Rohde & Schwarz Cybersecurity
* (C) 2024      René Meusel - Rohde & Schwarz Cybersecurity
* (C) 2026      Falko Strenzke – MTG AG
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/ml_dsa.h>

#include <botan/exceptn.h>
#include <botan/pk_options_readers.h>
#include <botan/rng.h>
#include <botan/internal/fmt.h>
#include <botan/internal/keypair.h>
#include <botan/internal/ml_dsa_algos.h>
#include <botan/internal/ml_dsa_keys.h>
#include <botan/internal/ml_dsa_symmetric_primitives.h>
#include <botan/internal/ml_dsa_types.h>
#include <botan/internal/pk_ops_impl.h>
#include <botan/internal/pk_options_impl.h>
#include <botan/internal/stl_util.h>

#include <string_view>

namespace Botan {
namespace {

ML_DSA_Mode::Mode ml_dsa_mode_from_string(std::string_view str) {
   // TODO(Botan4) remove the Dilithium names when Dilithium R3 is dropped
   if(str == "Dilithium-4x4-r3") {
      return ML_DSA_Mode::Dilithium4x4;
   }
   if(str == "Dilithium-4x4-AES-r3") {
      return ML_DSA_Mode::Dilithium4x4_AES;
   }
   if(str == "Dilithium-6x5-r3") {
      return ML_DSA_Mode::Dilithium6x5;
   }
   if(str == "Dilithium-6x5-AES-r3") {
      return ML_DSA_Mode::Dilithium6x5_AES;
   }
   if(str == "Dilithium-8x7-r3") {
      return ML_DSA_Mode::Dilithium8x7;
   }
   if(str == "Dilithium-8x7-AES-r3") {
      return ML_DSA_Mode::Dilithium8x7_AES;
   }
   if(str == "ML-DSA-4x4") {
      return ML_DSA_Mode::ML_DSA_4x4;
   }
   if(str == "ML-DSA-6x5") {
      return ML_DSA_Mode::ML_DSA_6x5;
   }
   if(str == "ML-DSA-8x7") {
      return ML_DSA_Mode::ML_DSA_8x7;
   }

   throw Invalid_Argument(fmt("'{}' is not a valid Dilithium mode name", str));
}

ML_DSA_Mode::Mode ml_dsa_mode_from_oid(const OID& oid) {
   if(const auto name = oid.registered_name()) {
      return ml_dsa_mode_from_string(*name);
   }

   throw Invalid_Argument(fmt("OID '{}' is not registered as a Dilithium/ML-DSA mode", oid));
}

}  // namespace

ML_DSA_Mode::ML_DSA_Mode(const OID& oid) : m_mode(ml_dsa_mode_from_oid(oid)) {}

ML_DSA_Mode::ML_DSA_Mode(std::string_view str) : m_mode(ml_dsa_mode_from_string(str)) {}

OID ML_DSA_Mode::object_identifier() const {
   return OID::from_string(to_string());
}

std::string ML_DSA_Mode::to_string() const {
   switch(m_mode) {
      // TODO(Botan4) remove the Dilithium cases when Dilithium R3 is dropped
      case ML_DSA_Mode::Dilithium4x4:
         return "Dilithium-4x4-r3";
      case ML_DSA_Mode::Dilithium4x4_AES:
         return "Dilithium-4x4-AES-r3";
      case ML_DSA_Mode::Dilithium6x5:
         return "Dilithium-6x5-r3";
      case ML_DSA_Mode::Dilithium6x5_AES:
         return "Dilithium-6x5-AES-r3";
      case ML_DSA_Mode::Dilithium8x7:
         return "Dilithium-8x7-r3";
      case ML_DSA_Mode::Dilithium8x7_AES:
         return "Dilithium-8x7-AES-r3";
      case ML_DSA_Mode::ML_DSA_4x4:
         return "ML-DSA-4x4";
      case ML_DSA_Mode::ML_DSA_6x5:
         return "ML-DSA-6x5";
      case ML_DSA_Mode::ML_DSA_8x7:
         return "ML-DSA-8x7";
   }

   BOTAN_ASSERT_UNREACHABLE();
}

// TODO(Botan4) remove is_aes and is_modern when Dilithium R3 is dropped
bool ML_DSA_Mode::is_aes() const {
   return m_mode == Dilithium4x4_AES || m_mode == Dilithium6x5_AES || m_mode == Dilithium8x7_AES;
}

bool ML_DSA_Mode::is_modern() const {
   return !is_aes();
}

bool ML_DSA_Mode::is_ml_dsa() const {
   return m_mode == ML_DSA_4x4 || m_mode == ML_DSA_6x5 || m_mode == ML_DSA_8x7;
}

bool ML_DSA_Mode::is_available() const {
   // TODO(Botan4) remove the Dilithium checks when Dilithium R3 is dropped
#if defined(BOTAN_HAS_DILITHIUM_AES)
   if(is_dilithium_round3() && is_aes()) {
      return true;
   }
#endif
#if defined(BOTAN_HAS_DILITHIUM)
   if(is_dilithium_round3() && is_modern()) {
      return true;
   }
#endif
   return is_ml_dsa();
}

namespace {

void validate_ml_dsa_options(const PK_Signature_Options_Reader& options, const ML_DSA_Mode& mode) {
   /*
   * The "salt" is the randomness drawn during hedged signing. Its size is fixed
   * by the scheme, so the option is accepted only if it names that size:
   * ML-DSA hashes a 32 byte rnd (FIPS 204, Algorithm 2), while randomized
   * Dilithium round 3 samples the entire 64 byte rho' (Figure 4, line 12).
   */
   if(options.using_salt_size()) {
      BOTAN_ARG_CHECK(!options.using_deterministic_signature(),
                      "Dilithium cannot support a salt while also being deterministic");

      // TODO(Botan4) always use OPTIONAL_RANDOMNESS_BYTES when Dilithium R3 is dropped
      const size_t randomness_bytes =
         mode.is_ml_dsa() ? MlDsaConstants::OPTIONAL_RANDOMNESS_BYTES : MlDsaConstants::SEED_RHOPRIME_BYTES;

      if(options.salt_size().value() != randomness_bytes) {
         throw Invalid_Argument(fmt("{} can only be used with a {} byte salt", mode.to_string(), randomness_bytes));
      }
   }

   /*
   * FIPS 204 (Algorithm 2 line 10, Algorithm 3 line 5) binds an application
   * context string of at most 255 bytes into the message representative.
   * Dilithium round 3 has no such feature.
   */
   if(const auto& ctx = options.context()) {
      // TODO(Botan4) remove this check when Dilithium R3 is dropped
      BOTAN_ARG_CHECK(mode.is_ml_dsa(), "Dilithium round 3 does not support a signature context");
      BOTAN_ARG_CHECK(ctx->size() <= 255, "ML-DSA context must not exceed 255 bytes");
   }
}

}  // namespace

// The signature and verification operations should be in an anonymous namespace
// as well, but cannot due to an apparent bug in MSVC

class ML_DSA_Signature_Operation final : public PK_Ops::Signature {
   public:
      ML_DSA_Signature_Operation(MlDsaInternalKeypair keypair, const PK_Signature_Options_Reader& options) :
            m_keypair(std::move(keypair)),

            // FIPS 204, Section 3.4
            //   By default, this standard specifies the signing algorithm to use both
            //   types of randomness [fresh from the RNG and a value in the private key].
            //   This is referred to as the "hedged" variant of the signing procedure.
            m_randomized(!options.using_deterministic_signature()),
            m_h(m_keypair.second->mode().symmetric_primitives().get_message_hash(
               m_keypair.first->tr(), options.context().value_or(std::vector<uint8_t>{}))),
            m_s1(ntt(m_keypair.second->s1().clone())),
            m_s2(ntt(m_keypair.second->s2().clone())),
            m_t0(ntt(m_keypair.second->t0().clone())),
            m_A(ML_DSA_Algos::expand_A(m_keypair.first->rho(), m_keypair.second->mode())) {
         validate_ml_dsa_options(options, m_keypair.second->mode().mode());
      }

      void update(std::span<const uint8_t> input) override { m_h->update(input); }

      /**
       * NIST FIPS 204, Algorithm 2 (ML-DSA.Sign) and Algorithm 7 (ML-DSA.Sign_internal)
       *
       * Note that the private key decoding is done ahead of time. Also, the
       * matrix expansion of A from 'rho' along with the NTT-transforms of s1,
       * s2 and t0 are done in the constructor of this class, as a 'signature
       * operation' may be used to sign multiple messages.
       *
       * TODO: Implement support for the specified 'ctx' context string which is
       *       application defined and "empty" by default and <= 255 bytes long.
       */
      std::vector<uint8_t> sign(RandomNumberGenerator& rng) override {
         const auto scope = CT::scoped_poison(*m_keypair.second);

         const auto mu = m_h->final();
         const auto& mode = m_keypair.second->mode();
         const auto& sympri = mode.symmetric_primitives();

         const auto rhoprime = sympri.H_maybe_randomized(m_keypair.second->signing_seed(), mu, maybe(rng));
         CT::poison(rhoprime);

         ML_DSA_Algos::Mask_Expander y_xof(rhoprime, mode);

         // The largest values which pass the respective infinity norm checks
         const auto z_max = static_cast<int32_t>(to_underlying(mode.gamma1()) - mode.beta() - 1);
         const auto r0_max = static_cast<int32_t>(to_underlying(mode.gamma2()) - mode.beta() - 1);
         const auto ct0_max = static_cast<int32_t>(to_underlying(mode.gamma2()) - 1);

         for(uint16_t nonce = 0, n = 0; n <= MlDsaConstants::SIGNING_LOOP_BOUND; ++n, nonce += mode.l()) {
            const auto y = y_xof.expand_mask(nonce, mode);

            auto w_ntt = m_A * ntt(y.clone());
            w_ntt.reduce();
            auto w = inverse_ntt(std::move(w_ntt));
            w.conditional_add_q();

            auto [w1, w0] = ML_DSA_Algos::decompose(w, mode);
            const auto ch = CT::driveby_unpoison(sympri.H(mu, ML_DSA_Algos::encode_commitment(w1, mode)));

            const auto c = ntt(ML_DSA_Algos::sample_in_ball(ch, mode));
            const auto cs1 = inverse_ntt(c * m_s1);
            auto z = y + cs1;
            z.reduce();

            // We validate the infinity norm of z before proceeding to calculate cs2
            if(!ML_DSA_Algos::infinity_norm_within_bound(z, to_underlying(mode.gamma1()) - mode.beta())) {
               continue;
            }
            CT::unpoison(z);  // part of the signature
            z.declare_range(-z_max, z_max);

            const auto cs2 = inverse_ntt(c * m_s2);

            // Note: w0 is used as a scratch space for calculation. We're aliasing
            //       the results to const&'s merely to communicate which value the
            //       intermediate results represent in the specification.
            w0 -= cs2;
            w0.reduce();
            const auto& r0 = w0;
            if(!ML_DSA_Algos::infinity_norm_within_bound(r0, to_underlying(mode.gamma2()) - mode.beta())) {
               continue;
            }

            w0.declare_range(-r0_max, r0_max);

            auto ct0 = inverse_ntt(c * m_t0);
            ct0.reduce();
            // We validate the infinity norm of ct0 before proceeding to calculate the hint.
            if(!ML_DSA_Algos::infinity_norm_within_bound(ct0, mode.gamma2())) {
               continue;
            }

            ct0.declare_range(-ct0_max, ct0_max);

            w0 += ct0;
            w0.conditional_add_q();
            const auto& w0cs2ct0 = w0;

            const auto hint = ML_DSA_Algos::make_hint(w0cs2ct0, w1, mode);
            if(CT::driveby_unpoison(hint.hamming_weight()) > mode.omega()) {
               continue;
            }
            CT::unpoison(hint);  // part of the signature

            return ML_DSA_Algos::encode_signature(ch, z, hint, mode).get();
         }

         throw Internal_Error("ML-DSA/Dilithium signature loop did not terminate");
      }

      size_t signature_length() const override { return m_keypair.second->mode().signature_bytes(); }

      AlgorithmIdentifier algorithm_identifier() const override {
         return AlgorithmIdentifier(m_keypair.second->mode().mode().object_identifier(),
                                    AlgorithmIdentifier::USE_EMPTY_PARAM);
      }

      std::string hash_function() const override { return m_h->name(); }

   private:
      std::optional<std::reference_wrapper<RandomNumberGenerator>> maybe(RandomNumberGenerator& rng) const {
         if(m_randomized) {
            return rng;
         } else {
            return std::nullopt;
         }
      }

   private:
      MlDsaInternalKeypair m_keypair;
      bool m_randomized;
      std::unique_ptr<ML_DSA_MessageHash_Base> m_h;

      const MlDsaPolyVecNTT m_s1;
      const MlDsaPolyVecNTT m_s2;
      const MlDsaPolyVecNTT m_t0;
      const MlDsaPolyMatNTT m_A;
};

class ML_DSA_Verification_Operation final : public PK_Ops::Verification {
   public:
      ML_DSA_Verification_Operation(std::shared_ptr<const ML_DSA_PublicKeyInternal> pubkey,
                                    const PK_Signature_Options_Reader& options) :
            m_pub_key(std::move(pubkey)),
            m_A(ML_DSA_Algos::expand_A(m_pub_key->rho(), m_pub_key->mode())),
            m_t1_ntt_shifted(ntt(m_pub_key->t1() << MlDsaConstants::D)),
            m_h(m_pub_key->mode().symmetric_primitives().get_message_hash(
               m_pub_key->tr(), options.context().value_or(std::vector<uint8_t>{}))) {}

      void update(std::span<const uint8_t> input) override { m_h->update(input); }

      /**
       * NIST FIPS 204, Algorithm 3 (ML-DSA.Verify) and 8 (ML-DSA.Verify_internal)
       *
       * Note that the public key decoding is done ahead of time. Also, the
       * matrix A is expanded from 'rho' in the constructor of this class, as
       * a 'verification operation' may be used to verify multiple signatures.
       *
       * TODO: Implement support for the specified 'ctx' context string which is
       *       application defined and "empty" by default and <= 255 bytes long.
       */
      bool is_valid_signature(std::span<const uint8_t> sig) override {
         const auto& mode = m_pub_key->mode();
         const auto& sympri = mode.symmetric_primitives();
         const StrongSpan<const MlDsaSerializedSignature> sig_bytes(sig);

         const auto mu = m_h->final();

         if(sig_bytes.size() != mode.signature_bytes()) {
            return false;
         }

         auto signature = ML_DSA_Algos::decode_signature(sig_bytes, mode);
         if(!signature.has_value()) {
            return false;
         }
         auto [ch, z, h] = std::move(signature.value());

         // This check was removed from the final version of ML-DSA
         // TODO(Botan4) remove this when Dilithium R3 is dropped
         if(!mode.is_ml_dsa() && h.hamming_weight() > mode.omega()) {
            return false;
         }

         if(!ML_DSA_Algos::infinity_norm_within_bound(z, to_underlying(mode.gamma1()) - mode.beta())) {
            return false;
         }

         const auto c_hat = ntt(ML_DSA_Algos::sample_in_ball(ch, mode));
         auto w_approx = m_A * ntt(std::move(z));
         w_approx -= c_hat * m_t1_ntt_shifted;
         w_approx.reduce();
         auto w1 = inverse_ntt(std::move(w_approx));
         w1.conditional_add_q();
         ML_DSA_Algos::use_hint(w1, h, mode);

         const auto chprime = sympri.H(mu, ML_DSA_Algos::encode_commitment(w1, mode));

         BOTAN_ASSERT_NOMSG(ch.size() == chprime.size());
         return std::equal(ch.begin(), ch.end(), chprime.begin());
      }

      std::string hash_function() const override { return m_h->name(); }

   private:
      std::shared_ptr<const ML_DSA_PublicKeyInternal> m_pub_key;
      MlDsaPolyMatNTT m_A;
      MlDsaPolyVecNTT m_t1_ntt_shifted;
      std::unique_ptr<ML_DSA_MessageHash_Base> m_h;
};

ML_DSA_PublicKey::ML_DSA_PublicKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> pk) :
      ML_DSA_PublicKey(pk, ML_DSA_Mode(alg_id.oid())) {
   // The parameter set is identified by the OID; no parameters are defined.
   if(!alg_id.parameters_are_empty()) {
      throw Decoding_Error("Unexpected parameters for ML-DSA/Dilithium public key");
   }
}

ML_DSA_PublicKey::ML_DSA_PublicKey(std::span<const uint8_t> pk, ML_DSA_Mode m) {
   MlDsaConstants mode(m);
   BOTAN_ARG_CHECK(mode.mode().is_available(), "Dilithium/ML-DSA mode is not available in this build");

   m_public = ML_DSA_PublicKeyInternal::decode(std::move(mode), StrongSpan<const MlDsaSerializedPublicKey>(pk));
}

std::string ML_DSA_PublicKey::algo_name() const {
   // Note: For Dilithium we made the blunder to return the OID's human readable
   //       name, e.g. "Dilithium-4x4-AES". This is inconsistent with the other
   //       public key algorithms which return the generic name only.
   //
   // TODO(Botan4) always return "ML-DSA" when Dilithium R3 is dropped, and
   //              remove the code locations that identify Dilithium by
   //              std::string::starts_with("Dilithium-")
   return (m_public->mode().is_ml_dsa()) ? std::string("ML-DSA") : m_public->mode().mode().to_string();
}

AlgorithmIdentifier ML_DSA_PublicKey::algorithm_identifier() const {
   return AlgorithmIdentifier(object_identifier(), AlgorithmIdentifier::USE_EMPTY_PARAM);
}

OID ML_DSA_PublicKey::object_identifier() const {
   return m_public->mode().mode().object_identifier();
}

size_t ML_DSA_PublicKey::key_length() const {
   return m_public->mode().canonical_parameter_set_identifier();
}

size_t ML_DSA_PublicKey::estimated_strength() const {
   return m_public->mode().lambda();
}

std::vector<uint8_t> ML_DSA_PublicKey::raw_public_key_bits() const {
   return m_public->raw_pk().get();
}

std::vector<uint8_t> ML_DSA_PublicKey::public_key_bits() const {
   // Currently, there isn't a finalized definition of an ASN.1 structure for
   // Dilithium aka ML-DSA public keys. Therefore, we return the raw public key bits.
   return raw_public_key_bits();
}

bool ML_DSA_PublicKey::check_key(RandomNumberGenerator& /*rng*/, bool /*strong*/) const {
   // The public key consists of (rho, t1). Length validation is performed in
   // the constructor, and t1 coefficients are decoded via SimpleBitUnpack
   // (FIPS 204 Algorithm 18) into a power-of-2 range that exactly covers all
   // valid values, so no out-of-range coefficients are possible. For the
   // private key, s1/s2 coefficient ranges are validated and t is recomputed
   // from (A, s1, s2) and verified against the stored hash during decoding.
   return true;
}

std::unique_ptr<Private_Key> ML_DSA_PublicKey::generate_another(RandomNumberGenerator& rng) const {
   return std::make_unique<ML_DSA_PrivateKey>(rng, m_public->mode().mode());
}

std::unique_ptr<PK_Ops::Verification> ML_DSA_PublicKey::_create_verification_op(
   const PK_Signature_Options_Reader& options) const {
   validate_ml_dsa_options(options, m_public->mode().mode());

   require_software_provider(options, algo_name());

   return std::make_unique<ML_DSA_Verification_Operation>(m_public, options);
}

std::unique_ptr<PK_Ops::Verification> ML_DSA_PublicKey::create_x509_verification_op(const AlgorithmIdentifier& alg_id,
                                                                                    std::string_view provider) const {
   if(provider.empty() || provider == "base") {
      if(alg_id != this->algorithm_identifier()) {
         throw Decoding_Error("Unexpected AlgorithmIdentifier for Dilithium X.509 signature");
      }
      return std::make_unique<ML_DSA_Verification_Operation>(
         m_public, PK_Options_Reader_Access::for_verification(PK_Signature_Options()));
   }
   throw Provider_Not_Found(algo_name(), provider);
}

/**
 * NIST FIPS 204, Algorithm 1 (ML-DSA.KeyGen), and 6 (ML-DSA.KeyGen_internal)
 *
 * This integrates the seed generation and the actual key generation into one
 * function. After generation, the relevant components of the key are kept in
 * memory; the key encoding is deferred until explicitly requested.
 *
 * The calculation of (t1, t0) is done in a separate function, as it is also
 * needed for the decoding of a private key.
 */
ML_DSA_PrivateKey::ML_DSA_PrivateKey(RandomNumberGenerator& rng, ML_DSA_Mode m) {
   MlDsaConstants mode(m);
   BOTAN_ARG_CHECK(mode.mode().is_available(), "Dilithium/ML-DSA mode is not available in this build");
   // TODO(Botan4) always default to MlPrivateKeyFormat::Seed when Dilithium R3 is dropped
   m_private_key_format = mode.is_ml_dsa() ? MlPrivateKeyFormat::Seed : MlPrivateKeyFormat::Expanded;
   std::tie(m_public, m_private) = ML_DSA_Algos::expand_keypair(
      rng.random_vec<MlDsaSeedRandomness>(MlDsaConstants::SEED_RANDOMNESS_BYTES), std::move(mode));
}

ML_DSA_PrivateKey::ML_DSA_PrivateKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> sk) :
      ML_DSA_PrivateKey(sk, ML_DSA_Mode(alg_id.oid())) {
   // The parameter set is identified by the OID; no parameters are defined.
   if(!alg_id.parameters_are_empty()) {
      throw Decoding_Error("Unexpected parameters for ML-DSA/Dilithium private key");
   }
}

ML_DSA_PrivateKey::ML_DSA_PrivateKey(std::span<const uint8_t> sk, ML_DSA_Mode m) {
   MlDsaConstants mode(m);
   const auto& codec = mode.keypair_codec();
   auto decoded = codec.decode_keypair(sk, std::move(mode));
   m_public = std::move(decoded.keypair.first);
   m_private = std::move(decoded.keypair.second);
   m_private_key_format = decoded.format;
}

MlPrivateKeyFormat ML_DSA_PrivateKey::private_key_format() const {
   return m_private_key_format;
}

secure_vector<uint8_t> ML_DSA_PrivateKey::formatted_raw_private_key_bits(MlPrivateKeyFormat format) const {
   switch(format) {
      case MlPrivateKeyFormat::Seed: {
         // TODO(Botan4) remove this check when Dilithium R3 is dropped
         if(is_dilithium_round3()) {
            throw Encoding_Error("Dilithium round 3 private keys only support the expanded format");
         }
         const auto& seed = m_private->seed();
         if(!seed.has_value()) {
            throw Encoding_Error("ML-DSA private key does not contain the seed, cannot encode it in the seed format");
         }
         return seed->get();
      }
      case MlPrivateKeyFormat::Expanded:
         return ML_DSA_Algos::encode_keypair({m_public, m_private}).get();
      case MlPrivateKeyFormat::Both:
         throw Encoding_Error(
            "there is no raw encoding of an ML-DSA private key containing both seed and expanded key");
   }
   BOTAN_ASSERT_UNREACHABLE();
}

secure_vector<uint8_t> ML_DSA_PrivateKey::formatted_private_key_bits(MlPrivateKeyFormat format) const {
   return m_private->mode().keypair_codec().encode_keypair({m_public, m_private}, format);
}

bool ML_DSA_PrivateKey::is_ml_dsa() const {
   return m_private->mode().is_ml_dsa();
}

// TODO(Botan4) remove this when Dilithium R3 is dropped
bool ML_DSA_PrivateKey::is_dilithium_round3() const {
   return !m_private->mode().is_ml_dsa();
}

std::unique_ptr<PK_Ops::Signature> ML_DSA_PrivateKey::_create_signature_op(
   RandomNumberGenerator& rng, const PK_Signature_Options_Reader& options) const {
   BOTAN_UNUSED(rng);

   require_software_provider(options, algo_name());

   return std::make_unique<ML_DSA_Signature_Operation>(MlDsaInternalKeypair{m_public, m_private}, options);
}

bool ML_DSA_PrivateKey::check_key(RandomNumberGenerator& rng, bool strong) const {
   if(!ML_DSA_PublicKey::check_key(rng, strong)) {
      return false;
   }

   if(strong) {
      return KeyPair::signature_consistency_check(rng, *this, "");
   }

   return true;
}

std::unique_ptr<Public_Key> ML_DSA_PrivateKey::public_key() const {
   return std::make_unique<ML_DSA_PublicKey>(*this);
}
}  // namespace Botan
