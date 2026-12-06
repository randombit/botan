/*
 * Crystals Kyber Internal Key Types
 *
 * (C) 2021-2024 Jack Lloyd
 * (C) 2021-2022 Manuel Glaser and Michael Boric, Rohde & Schwarz Cybersecurity
 * (C) 2021-2022 René Meusel and Hannes Rantzsch, neXenio GmbH
 * (C) 2024 René Meusel, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_KYBER_INTERNAL_KEYS_H_
#define BOTAN_KYBER_INTERNAL_KEYS_H_

#include <botan/module_lattice_keys.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/ml_kem_algos.h>
#include <botan/internal/ml_kem_constants.h>
#include <botan/internal/ml_kem_types.h>
#include <memory>

namespace Botan {

class Kyber_Keypair_Codec /* NOLINT(*-special-member-functions) */ {
   public:
      virtual ~Kyber_Keypair_Codec() = default;
      virtual secure_vector<uint8_t> encode_keypair(KyberInternalKeypair keypair) const = 0;
      virtual KyberInternalKeypair decode_keypair(std::span<const uint8_t> private_key, KyberConstants mode) const = 0;
};

/// Codec for expanded private keys (as specified in FIPS 203)
class Expanded_Keypair_Codec final : public Kyber_Keypair_Codec {
   public:
      KyberInternalKeypair decode_keypair(std::span<const uint8_t> buffer, KyberConstants mode) const override;
      secure_vector<uint8_t> encode_keypair(KyberInternalKeypair private_key) const override;
};

/// Codec for private keys as 64-byte seeds: d || z
class Seed_Expanding_Keypair_Codec final : public Kyber_Keypair_Codec {
   public:
      KyberInternalKeypair decode_keypair(std::span<const uint8_t> buffer, KyberConstants mode) const override;
      secure_vector<uint8_t> encode_keypair(KyberInternalKeypair keypair) const override;
};

/// A decoded private key together with the encoding format it was found in
struct KyberDecodedKeypair {
      KyberInternalKeypair keypair;
      MlPrivateKeyFormat format;
};

/**
 * Decodes an ML-KEM private key from any of the three CHOICE alternatives of
 * the ML-KEM-PrivateKey structure specified in RFC 9935, Section 6. For
 * backwards compatibility, also the raw 64-byte seed and the raw expanded key
 * of FIPS 203 (without any ASN.1 wrapping) are accepted.
 */
KyberDecodedKeypair decode_ml_kem_private_key(std::span<const uint8_t> private_key, KyberConstants mode);

/**
 * Encodes an ML-KEM private key as the CHOICE alternative of the
 * ML-KEM-PrivateKey structure of RFC 9935 selected by @p format.
 * @throws Encoding_Error if @p format requires the seed but the key pair does not contain it
 */
secure_vector<uint8_t> encode_ml_kem_private_key(const KyberInternalKeypair& keypair, MlPrivateKeyFormat format);

class Kyber_PublicKeyInternal final {
   public:
      /**
      * @param At the transposed matrix A of this key, if the caller already has it
      */
      Kyber_PublicKeyInternal(KyberConstants mode,
                              KyberSerializedPublicKey public_key,
                              std::shared_ptr<const KyberPolyMat> At = {});

      /**
      * @param At the transposed matrix A of this key, if the caller already has it
      */
      Kyber_PublicKeyInternal(KyberConstants mode,
                              KyberPolyVecNTT polynomials,
                              KyberSeedRho seed,
                              std::shared_ptr<const KyberPolyMat> At = {});

      void indcpa_encrypt(StrongSpan<KyberCompressedCiphertext> out_ct,
                          StrongSpan<const KyberMessage> m,
                          StrongSpan<const KyberEncryptionRandomness> r,
                          const KyberPolyMat& At,
                          const KyberConstants& mode) const;

      KyberCompressedCiphertext indcpa_encrypt(const KyberMessage& m,
                                               const KyberEncryptionRandomness& r,
                                               const KyberPolyMat& At,
                                               const KyberConstants& mode) const {
         KyberCompressedCiphertext ct(m_mode.ciphertext_bytes());
         indcpa_encrypt(ct, m, r, At, mode);
         return ct;
      }

      const KyberPolyVecNTT& t() const { return m_t; }

      const KyberSeedRho& rho() const { return m_rho; }

      const KyberConstants& mode() const { return m_mode; }

      const KyberSerializedPublicKey& public_key_bits_raw() const { return m_public_key_bits_raw; }

      const KyberHashedPublicKey& H_public_key_bits_raw() const { return m_H_public_key_bits_raw; }

      /// The transposed matrix A, or null if it was not available when the key was created
      const std::shared_ptr<const KyberPolyMat>& precomputed_matrix_At() const { return m_At; }

      Kyber_PublicKeyInternal() = delete;

   private:
      const KyberConstants m_mode;
      const KyberSerializedPublicKey m_public_key_bits_raw;
      const KyberHashedPublicKey m_H_public_key_bits_raw;
      KyberPolyVecNTT m_t;
      const KyberSeedRho m_rho;
      // Kept when key generation or decoding computes it anyway, so that
      // creating the KEM operations does not need to sample it again
      const std::shared_ptr<const KyberPolyMat> m_At;
};

class Kyber_PrivateKeyInternal final {
   public:
      Kyber_PrivateKeyInternal(KyberConstants mode, KyberPolyVecNTT s, KyberPrivateKeySeed seed) :
            m_mode(std::move(mode)), m_s(std::move(s)), m_seed(std::move(seed)) {}

      KyberMessage indcpa_decrypt(StrongSpan<const KyberCompressedCiphertext> ct) const;

      const KyberPolyVecNTT& s() const { return m_s; }

      const KyberPrivateKeySeed& seed() const { return m_seed; }

      const KyberImplicitRejectionValue& z() const { return m_seed.z; }

      const KyberConstants& mode() const { return m_mode; }

      Kyber_PrivateKeyInternal() = delete;

      void _const_time_poison() const { CT::poison_all(m_s, m_seed.d, m_seed.z); }

      void _const_time_unpoison() const { CT::unpoison_all(m_s, m_seed.d, m_seed.z); }

   private:
      KyberConstants m_mode;
      KyberPolyVecNTT m_s;
      KyberPrivateKeySeed m_seed;
};

}  // namespace Botan

#endif
