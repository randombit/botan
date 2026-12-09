/*
 * ML-KEM Internal Types
 *
 * Strong Type definitions used throughout the Kyber implementation
 *
 * (C) 2024 Jack Lloyd
 * (C) 2024 René Meusel, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_ML_KEM_TYPES_H_
#define BOTAN_ML_KEM_TYPES_H_

#include <botan/secmem.h>
#include <botan/strong_type.h>
#include <botan/internal/ml_kem_polynomial.h>
#include <botan/internal/pqcrystals.h>

#include <variant>
#include <vector>

namespace Botan {

using MlKemPolyNTT = Botan::CRYSTALS::Polynomial<MlKemPolyTraits, Botan::CRYSTALS::Domain::NTT>;
using MlKemPolyVecNTT = Botan::CRYSTALS::PolynomialVector<MlKemPolyTraits, Botan::CRYSTALS::Domain::NTT>;
using MlKemPolyMat = Botan::CRYSTALS::PolynomialMatrix<MlKemPolyTraits>;

using MlKemPoly = Botan::CRYSTALS::Polynomial<MlKemPolyTraits, Botan::CRYSTALS::Domain::Normal>;
using MlKemPolyVec = Botan::CRYSTALS::PolynomialVector<MlKemPolyTraits, Botan::CRYSTALS::Domain::Normal>;

/// Principal seed used to generate Kyber key pairs
using MlKemSeedRandomness = Strong<secure_vector<uint8_t>, struct MlKemSeedRandomness_>;

/// Public seed value to generate the Kyber matrix A
using MlKemSeedRho = Strong<std::vector<uint8_t>, struct MlKemSeedRho_>;

/// Private seed used to generate polynomial vectors s and e during key generation
using MlKemSeedSigma = Strong<secure_vector<uint8_t>, struct MlKemSeedSigma_>;

/// Secret random value (called Z in the spec), used for implicit rejection in the decapsulation
using MlKemImplicitRejectionValue = Strong<secure_vector<uint8_t>, struct MlKemImplicitRejectionValue_>;

/// Random message value to be encrypted by the CPA-secure Kyber encryption scheme
using MlKemMessage = Strong<secure_vector<uint8_t>, struct MlKemMessage_>;

/// Random value used to generate the Kyber ciphertext
using MlKemEncryptionRandomness = Strong<secure_vector<uint8_t>, struct MlKemEncryptionRandomness_>;

/// PRF value used for sampling of error polynomials
using MlKemSamplingRandomness = Strong<secure_vector<uint8_t>, struct MlKemSamplingRandomness_>;

/// Shared secret value generated during encapsulation and recovered during decapsulation
using MlKemSharedSecret = Strong<secure_vector<uint8_t>, struct MlKemSharedSecret_>;

/// Public key in serialized form (t || rho)
using MlKemSerializedPublicKey = Strong<std::vector<uint8_t>, struct MlKemSerializedPublicKey_>;

/// Hash value of the serialized public key
using MlKemHashedPublicKey = Strong<std::vector<uint8_t>, struct MlKemHashedPublicKey_>;

/// Compressed and serialized ciphertext value
using MlKemCompressedCiphertext = Strong<std::vector<uint8_t>, struct MlKemCompressedCiphertext_>;

/// Hash of the compressed and serialized ciphertext value
/// TODO(Botan4) remove this when Kyber R3 is dropped
using KyberHashedCiphertext = Strong<std::vector<uint8_t>, struct KyberHashedCiphertext_>;

/// Variant value of either a MlKemSeedSigma or a MlKemEncryptionRandomness
using MlKemSigmaOrEncryptionRandomness =
   std::variant<StrongSpan<const MlKemSeedSigma>, StrongSpan<const MlKemEncryptionRandomness>>;

using MlKemInternalKeypair =
   std::pair<std::shared_ptr<const ML_KEM_PublicKeyInternal>, std::shared_ptr<const ML_KEM_PrivateKeyInternal>>;

/// NIST FIPS 203, Section 3
///   The seed (d,z) generated in steps 1 and 2 of ML-KEM.KeyGen can be stored
///   for later expansion using ML-KEM.KeyGen_internal.
struct MlKemPrivateKeySeed {
      std::optional<MlKemSeedRandomness> d;
      MlKemImplicitRejectionValue z;
};

}  // namespace Botan

#endif
