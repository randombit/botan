/*
 * ML-DSA Internal Algorithms
 *
 * (C) 2021-2024 Jack Lloyd
 * (C) 2021-2022 Manuel Glaser and Michael Boric, Rohde & Schwarz Cybersecurity
 * (C) 2021-2022 René Meusel and Hannes Rantzsch, neXenio GmbH
 * (C) 2024 René Meusel, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_ML_DSA_ALGOS_H_
#define BOTAN_ML_DSA_ALGOS_H_

#include <botan/internal/ml_dsa_types.h>

#include <memory>

namespace Botan {

class MlDsaBatchXOF;

}

namespace Botan::ML_DSA_Algos {

MlDsaInternalKeypair expand_keypair(MlDsaSeedRandomness xi, MlDsaConstants mode);

MlDsaPolyMatNTT expand_A(StrongSpan<const MlDsaSeedRho> rho, const MlDsaConstants& mode);

std::pair<MlDsaPolyVec, MlDsaPolyVec> expand_s(StrongSpan<const MlDsaSeedRhoPrime> rhoprime,
                                               const MlDsaConstants& mode);

/**
 * NIST FIPS 204, Algorithm 34 (ExpandMask)
 *
 * Bound to @p rhoprime on construction; created once per signing
 * operation, with the batched XOF and the scratch buffers reused
 * across the rejection loop's iterations.
 */
class Mask_Expander final {
   public:
      Mask_Expander(StrongSpan<const MlDsaSeedRhoPrime> rhoprime, const MlDsaConstants& mode);
      ~Mask_Expander();

      Mask_Expander(const Mask_Expander&) = delete;
      Mask_Expander& operator=(const Mask_Expander&) = delete;
      Mask_Expander(Mask_Expander&&) = delete;
      Mask_Expander& operator=(Mask_Expander&&) = delete;

      MlDsaPolyVec expand_mask(uint16_t nonce, const MlDsaConstants& mode);

   private:
      std::unique_ptr<MlDsaBatchXOF> m_xof;
      secure_vector<uint8_t> m_buffer;
      std::vector<uint16_t> m_nonces;
      std::vector<std::span<uint8_t>> m_outputs;
};

MlDsaSerializedCommitment encode_commitment(const MlDsaPolyVec& w1, const MlDsaConstants& mode);

MlDsaPoly sample_in_ball(StrongSpan<const MlDsaCommitmentHash> seed, const MlDsaConstants& mode);

std::optional<std::tuple<MlDsaCommitmentHash, MlDsaPolyVec, MlDsaPolyVec>> decode_signature(
   StrongSpan<const MlDsaSerializedSignature> sig, const MlDsaConstants& mode);

MlDsaSerializedSignature encode_signature(StrongSpan<const MlDsaCommitmentHash> c,
                                          const MlDsaPolyVec& response,
                                          const MlDsaPolyVec& hint,
                                          const MlDsaConstants& mode);

MlDsaSerializedPublicKey encode_public_key(StrongSpan<const MlDsaSeedRho> rho,
                                           const MlDsaPolyVec& t1,
                                           const MlDsaConstants& mode);

std::pair<MlDsaSeedRho, MlDsaPolyVec> decode_public_key(StrongSpan<const MlDsaSerializedPublicKey> pk,
                                                        const MlDsaConstants& mode);
MlDsaSerializedPrivateKey encode_keypair(const MlDsaInternalKeypair& keypair);

MlDsaInternalKeypair decode_keypair(StrongSpan<const MlDsaSerializedPrivateKey> sk, MlDsaConstants mode);

std::pair<MlDsaPolyVec, MlDsaPolyVec> power2round(const MlDsaPolyVec& vec);

std::pair<MlDsaPolyVec, MlDsaPolyVec> decompose(const MlDsaPolyVec& vec, const MlDsaConstants& mode);

MlDsaPolyVec make_hint(const MlDsaPolyVec& z, const MlDsaPolyVec& r, const MlDsaConstants& mode);

void use_hint(MlDsaPolyVec& vec, const MlDsaPolyVec& hints, const MlDsaConstants& mode);

bool infinity_norm_within_bound(const MlDsaPolyVec& vec, size_t bound);

}  // namespace Botan::ML_DSA_Algos

#endif
