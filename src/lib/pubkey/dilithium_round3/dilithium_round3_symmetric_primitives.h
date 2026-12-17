/*
* Asymmetric primitives for Dilithium round 3
* (C) 2022 Jack Lloyd
*     2022 Manuel Glaser, Michael Boric, René Meusel - Rohde & Schwarz Cybersecurity
*     2024 René Meusel - Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_DILITHIUM_ROUND3_SYM_PRIMITIVES_H_
#define BOTAN_DILITHIUM_ROUND3_SYM_PRIMITIVES_H_

#include <botan/internal/ml_dsa_keys.h>
#include <botan/internal/ml_dsa_symmetric_primitives.h>

#include <botan/rng.h>

namespace Botan {

class Dilithium_Expanded_Keypair_Codec final : public ML_DSA_Keypair_Codec {
   public:
      secure_vector<uint8_t> encode_keypair(const MlDsaInternalKeypair& keypair,
                                            MlPrivateKeyFormat format) const override;
      MlDsaDecodedKeypair decode_keypair(std::span<const uint8_t> private_key, MlDsaConstants mode) const override;
};

class Dilithium_Round3_Symmetric_Primitives : public ML_DSA_Symmetric_Primitives_Base {
   private:
      /// Rho prime (deterministic) computation for Dilithium R3 instances
      MlDsaSeedRhoPrime H(StrongSpan<const MlDsaSigningSeedK> k,
                          StrongSpan<const MlDsaMessageRepresentative> mu) const {
         return H_256<MlDsaSeedRhoPrime>(MlDsaConstants::SEED_RHOPRIME_BYTES, k, mu);
      }

   public:
      using ML_DSA_Symmetric_Primitives_Base::ML_DSA_Symmetric_Primitives_Base;

      MlDsaSeedRhoPrime H_maybe_randomized(
         StrongSpan<const MlDsaSigningSeedK> k,
         StrongSpan<const MlDsaMessageRepresentative> mu,
         std::optional<std::reference_wrapper<RandomNumberGenerator>> rng) const final {
         // Dilitihium R3, Figure 4, l. 12:
         //   p' in {0, 1}^512 := H(K || mu) (or p' <- {0, 1}^512 for randomized signing)
         return (rng.has_value()) ? rng->get().random_vec<MlDsaSeedRhoPrime>(MlDsaConstants::SEED_RHOPRIME_BYTES)
                                  : H(k, mu);
      }

      StrongSpan<const MlDsaCommitmentHash> truncate_commitment_hash(
         StrongSpan<const MlDsaCommitmentHash> seed) const final {
         return StrongSpan<const MlDsaCommitmentHash>(seed.get().first(MlDsaConstants::COMMITMENT_HASH_C1_BYTES));
      }

      std::optional<std::array<uint8_t, 2>> seed_expansion_domain_separator() const final {
         // Dilithium does not require domain separation when expanding its
         // seeds from the input randomness.
         return std::nullopt;
      }
};

}  // namespace Botan

#endif
