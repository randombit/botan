/*
 * ML-KEM Internal Key Types
 *
 * (C) 2021-2024 Jack Lloyd
 * (C) 2021-2022 Manuel Glaser and Michael Boric, Rohde & Schwarz Cybersecurity
 * (C) 2021-2022 René Meusel and Hannes Rantzsch, neXenio GmbH
 * (C) 2024 René Meusel, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_ML_KEM_KEYS_H_
#define BOTAN_ML_KEM_KEYS_H_

#include <botan/module_lattice_keys.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/ml_kem_algos.h>
#include <botan/internal/ml_kem_constants.h>
#include <botan/internal/ml_kem_types.h>
#include <memory>

namespace Botan {

class ML_KEM_Keypair_Codec /* NOLINT(*-special-member-functions) */ {
   public:
      virtual ~ML_KEM_Keypair_Codec() = default;
      virtual secure_vector<uint8_t> encode_keypair(MlKemInternalKeypair keypair) const = 0;
      virtual MlKemInternalKeypair decode_keypair(std::span<const uint8_t> private_key, MlKemConstants mode) const = 0;
};

/// Codec for expanded private keys (as specified in FIPS 203)
class Expanded_Keypair_Codec final : public ML_KEM_Keypair_Codec {
   public:
      MlKemInternalKeypair decode_keypair(std::span<const uint8_t> buffer, MlKemConstants mode) const override;
      secure_vector<uint8_t> encode_keypair(MlKemInternalKeypair private_key) const override;
};

/// Codec for private keys as 64-byte seeds: d || z
class Seed_Expanding_Keypair_Codec final : public ML_KEM_Keypair_Codec {
   public:
      MlKemInternalKeypair decode_keypair(std::span<const uint8_t> buffer, MlKemConstants mode) const override;
      secure_vector<uint8_t> encode_keypair(MlKemInternalKeypair keypair) const override;
};

/// A decoded private key together with the encoding format it was found in
struct MlKemDecodedKeypair {
      MlKemInternalKeypair keypair;
      MlPrivateKeyFormat format;
};

/**
 * Decodes an ML-KEM private key from any of the three CHOICE alternatives of
 * the ML-KEM-PrivateKey structure specified in RFC 9935, Section 6. For
 * backwards compatibility, also the raw 64-byte seed and the raw expanded key
 * of FIPS 203 (without any ASN.1 wrapping) are accepted.
 */
MlKemDecodedKeypair decode_ml_kem_private_key(std::span<const uint8_t> private_key, MlKemConstants mode);

/**
 * Encodes an ML-KEM private key as the CHOICE alternative of the
 * ML-KEM-PrivateKey structure of RFC 9935 selected by @p format.
 * @throws Encoding_Error if @p format requires the seed but the key pair does not contain it
 */
secure_vector<uint8_t> encode_ml_kem_private_key(const MlKemInternalKeypair& keypair, MlPrivateKeyFormat format);

class ML_KEM_PublicKeyInternal final {
   public:
      /**
      * @param At the transposed matrix A of this key, if the caller already has it
      */
      ML_KEM_PublicKeyInternal(MlKemConstants mode,
                               MlKemSerializedPublicKey public_key,
                               std::shared_ptr<const MlKemPolyMat> At = {});

      /**
      * @param At the transposed matrix A of this key, if the caller already has it
      */
      ML_KEM_PublicKeyInternal(MlKemConstants mode,
                               MlKemPolyVecNTT polynomials,
                               MlKemSeedRho seed,
                               std::shared_ptr<const MlKemPolyMat> At = {});

      void indcpa_encrypt(StrongSpan<MlKemCompressedCiphertext> out_ct,
                          StrongSpan<const MlKemMessage> m,
                          StrongSpan<const MlKemEncryptionRandomness> r,
                          const MlKemPolyMat& At,
                          const MlKemConstants& mode) const;

      MlKemCompressedCiphertext indcpa_encrypt(const MlKemMessage& m,
                                               const MlKemEncryptionRandomness& r,
                                               const MlKemPolyMat& At,
                                               const MlKemConstants& mode) const {
         MlKemCompressedCiphertext ct(m_mode.ciphertext_bytes());
         indcpa_encrypt(ct, m, r, At, mode);
         return ct;
      }

      const MlKemPolyVecNTT& t() const { return m_t; }

      const MlKemSeedRho& rho() const { return m_rho; }

      const MlKemConstants& mode() const { return m_mode; }

      const MlKemSerializedPublicKey& public_key_bits_raw() const { return m_public_key_bits_raw; }

      const MlKemHashedPublicKey& H_public_key_bits_raw() const { return m_H_public_key_bits_raw; }

      /// The transposed matrix A, or null if it was not available when the key was created
      const std::shared_ptr<const MlKemPolyMat>& precomputed_matrix_At() const { return m_At; }

      ML_KEM_PublicKeyInternal() = delete;

   private:
      const MlKemConstants m_mode;
      const MlKemSerializedPublicKey m_public_key_bits_raw;
      const MlKemHashedPublicKey m_H_public_key_bits_raw;
      MlKemPolyVecNTT m_t;
      const MlKemSeedRho m_rho;
      // Kept when key generation or decoding computes it anyway, so that
      // creating the KEM operations does not need to sample it again
      const std::shared_ptr<const MlKemPolyMat> m_At;
};

class ML_KEM_PrivateKeyInternal final {
   public:
      ML_KEM_PrivateKeyInternal(MlKemConstants mode, MlKemPolyVecNTT s, MlKemPrivateKeySeed seed) :
            m_mode(std::move(mode)), m_s(std::move(s)), m_seed(std::move(seed)) {}

      MlKemMessage indcpa_decrypt(StrongSpan<const MlKemCompressedCiphertext> ct) const;

      const MlKemPolyVecNTT& s() const { return m_s; }

      const MlKemPrivateKeySeed& seed() const { return m_seed; }

      const MlKemImplicitRejectionValue& z() const { return m_seed.z; }

      const MlKemConstants& mode() const { return m_mode; }

      ML_KEM_PrivateKeyInternal() = delete;

      void _const_time_poison() const { CT::poison_all(m_s, m_seed.d, m_seed.z); }

      void _const_time_unpoison() const { CT::unpoison_all(m_s, m_seed.d, m_seed.z); }

   private:
      MlKemConstants m_mode;
      MlKemPolyVecNTT m_s;
      MlKemPrivateKeySeed m_seed;
};

}  // namespace Botan

#endif
