/*
 * Strong Type definitions used throughout the ML-DSA implementation
 *
 * (C) 2024 Jack Lloyd
 * (C) 2024 René Meusel, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_ML_DSA_TYPES_H_
#define BOTAN_ML_DSA_TYPES_H_

#include <botan/secmem.h>
#include <botan/strong_type.h>
#include <botan/internal/ml_dsa_polynomial.h>

namespace Botan {

class ML_DSA_PublicKeyInternal;
class ML_DSA_PrivateKeyInternal;

using MlDsaPolyNTT = Botan::CRYSTALS::Polynomial<MlDsaPolyTraits, Botan::CRYSTALS::Domain::NTT>;
using MlDsaPolyVecNTT = Botan::CRYSTALS::PolynomialVector<MlDsaPolyTraits, Botan::CRYSTALS::Domain::NTT>;
using MlDsaPolyMatNTT = Botan::CRYSTALS::PolynomialMatrix<MlDsaPolyTraits>;

using MlDsaPoly = Botan::CRYSTALS::Polynomial<MlDsaPolyTraits, Botan::CRYSTALS::Domain::Normal>;
using MlDsaPolyVec = Botan::CRYSTALS::PolynomialVector<MlDsaPolyTraits, Botan::CRYSTALS::Domain::Normal>;

/// Principal seed used to generate ML-DSA key pairs
using MlDsaSeedRandomness = Strong<secure_vector<uint8_t>, struct MlDsaSeedRandomness_>;

/// Public seed to sample the polynomial matrix A from
using MlDsaSeedRho = Strong<std::vector<uint8_t>, struct MlDsaPublicSeed_>;

/// Private seed to sample the polynomial vectors s1 and s2 from
using MlDsaSeedRhoPrime = Strong<secure_vector<uint8_t>, struct MlDsaSeedRhoPrime_>;

/// Optional randomness 'rnd' used for rho prime computation in ML-DSA
using MlDsaOptionalRandomness = Strong<secure_vector<uint8_t>, struct MlDsaOptionalRandomness_>;

/// Private seed K used during signing
using MlDsaSigningSeedK = Strong<secure_vector<uint8_t>, struct MlDsaSeedK_>;

/// Serialized private key data
using MlDsaSerializedPrivateKey = Strong<secure_vector<uint8_t>, struct MlDsaSerializedPrivateKey_>;

/// Serialized public key data (result of pkEncode(pk))
using MlDsaSerializedPublicKey = Strong<std::vector<uint8_t>, struct MlDsaSerializedPublicKey_>;

/// Hash value of the serialized public key data
/// (result of H(BytesToBits(pkEncode(pk)), also referred to as 'tr')
using MlDsaHashedPublicKey = Strong<std::vector<uint8_t>, struct MlDsaHashedPublicKey_>;

/// Representation of the message to be signed
using MlDsaMessageRepresentative = Strong<std::vector<uint8_t>, struct MlDsaMessageRepresentative_>;

/// Serialized signature data
using MlDsaSerializedSignature = Strong<std::vector<uint8_t>, struct MlDsaSerializedSignature_>;

/// Serialized representation of a commitment w1
using MlDsaSerializedCommitment = Strong<std::vector<uint8_t>, struct MlDsaSerializedCommitment_>;

/// Hash of the message representative and the signer's commitment
using MlDsaCommitmentHash = Strong<std::vector<uint8_t>, struct MlDsaCommitmentHash_>;

/// Internal representation of an ML-DSA key pair
using MlDsaInternalKeypair =
   std::pair<std::shared_ptr<const ML_DSA_PublicKeyInternal>, std::shared_ptr<const ML_DSA_PrivateKeyInternal>>;

}  // namespace Botan

#endif
