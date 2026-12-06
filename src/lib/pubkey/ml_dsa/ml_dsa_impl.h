/*
* Asymmetric primitives for ML-DSA
* (C) 2024 Jack Lloyd
* (C) 2024 Fabian Albert, René Meusel - Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_ML_DSA_IMPL_H_
#define BOTAN_ML_DSA_IMPL_H_

#include <botan/internal/ml_dsa_symmetric_primitives.h>

#include <botan/rng.h>
#include <botan/internal/int_utils.h>
#include <botan/internal/ml_dsa_keys.h>
#include <botan/internal/ml_dsa_shake_xof.h>

namespace Botan {

class ML_DSA_Expanding_Keypair_Codec final : public ML_DSA_Keypair_Codec {
   public:
      /**
       * Encodes the private key as one of the three CHOICE alternatives of the
       * ML-DSA-PrivateKey structure specified in RFC 9881, Section 6.
       */
      secure_vector<uint8_t> encode_keypair(const MlDsaInternalKeypair& keypair,
                                            MlPrivateKeyFormat format) const override;

      /**
       * Decodes any of the three RFC 9881 CHOICE alternatives. For backwards
       * compatibility, also the raw 32-byte seed and the raw expanded key of
       * FIPS 204 (without any ASN.1 wrapping) are accepted.
       */
      MlDsaDecodedKeypair decode_keypair(std::span<const uint8_t> private_key, MlDsaConstants mode) const override;
};

class ML_DSA_MessageHash final : public ML_DSA_MessageHash_Base {
   public:
      using ML_DSA_MessageHash_Base::ML_DSA_MessageHash_Base;

      bool is_valid_user_context(std::span<const uint8_t> user_context) const final {
         return user_context.size() <= 255;
      }

      void start(std::span<const uint8_t> user_context) final {
         // ML-DSA introduced an application-specific context string that is
         // empty by default and can be set by the application.
         //
         // In HashML-DSA, there's an additional domain information, namely
         // the serialized OID of the hash function used to hash the message.
         //
         // See FIPS 204, Algorithm 2, line 10 and Algorithm 7, line 6, and
         // FIPS 204, Section 5.4

         ML_DSA_MessageHash_Base::start(user_context);
         constexpr uint8_t domain_separator = 0x00;  // HashML-DSA would use 0x01
         const uint8_t context_length = checked_cast_to<uint8_t>(user_context.size());
         update(std::array{domain_separator, context_length});
         update(user_context);
      }
};

class ML_DSA_Symmetric_Primitives final : public ML_DSA_Symmetric_Primitives_Base {
   private:
      /// Rho prime computation for ML-DSA
      MlDsaSeedRhoPrime H(StrongSpan<const MlDsaSigningSeedK> k,
                          StrongSpan<const MlDsaOptionalRandomness> rnd,
                          StrongSpan<const MlDsaMessageRepresentative> mu) const {
         return H_256<MlDsaSeedRhoPrime>(MlDsaConstants::SEED_RHOPRIME_BYTES, k, rnd, mu);
      }

   public:
      explicit ML_DSA_Symmetric_Primitives(const MlDsaConstants& mode) :
            ML_DSA_Symmetric_Primitives_Base(mode, std::make_unique<MlDsaShakeXOF>()),
            m_seed_expansion_domain_separator({mode.k(), mode.l()}) {}

      MlDsaSeedRhoPrime H_maybe_randomized(
         StrongSpan<const MlDsaSigningSeedK> k,
         StrongSpan<const MlDsaMessageRepresentative> mu,
         std::optional<std::reference_wrapper<RandomNumberGenerator>> rng) const override {
         // NIST FIPS 204, Algorithm 2 (ML-DSA.Sign), line 5-8:
         const auto rnd = [&] {
            MlDsaOptionalRandomness optional_randomness(MlDsaConstants::OPTIONAL_RANDOMNESS_BYTES);
            if(rng.has_value()) {
               rng->get().randomize(optional_randomness);
            }
            return optional_randomness;
         }();
         return H(k, rnd, mu);
      }

      StrongSpan<const MlDsaCommitmentHash> truncate_commitment_hash(
         StrongSpan<const MlDsaCommitmentHash> seed) const override {
         return seed;
      }

      std::unique_ptr<ML_DSA_MessageHash_Base> get_message_hash(MlDsaHashedPublicKey tr,
                                                                std::span<const uint8_t> user_context) const override {
         return std::make_unique<ML_DSA_MessageHash>(std::move(tr), user_context);
      }

      std::optional<std::array<uint8_t, 2>> seed_expansion_domain_separator() const override {
         return m_seed_expansion_domain_separator;
      }

   private:
      std::array<uint8_t, 2> m_seed_expansion_domain_separator;
};

}  // namespace Botan

#endif
