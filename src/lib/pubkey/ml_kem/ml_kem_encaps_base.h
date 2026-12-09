/*
 * Key encapsulation base operations for ML-KEM
 * (C) 2024 Jack Lloyd
 * (C) 2024 René Meusel, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_ML_KEM_ENCAPS_BASE_H_
#define BOTAN_ML_KEM_ENCAPS_BASE_H_

#include <botan/internal/ml_kem_constants.h>
#include <botan/internal/ml_kem_keys.h>
#include <botan/internal/pk_ops_impl.h>
#include <memory>

namespace Botan {

class ML_KEM_Operation_Base {
   protected:
      explicit ML_KEM_Operation_Base(const ML_KEM_PublicKeyInternal& pk) :
            m_mode(pk.mode()), m_At(pk.precomputed_matrix_At()) {
         if(!m_At) {
            m_At = std::make_shared<const MlKemPolyMat>(
               ML_KEM_Algos::sample_matrix(pk.rho(), true /* transposed */, m_mode));
         }
      }

      const MlKemConstants& mode() const { return m_mode; }

      const MlKemPolyMat& precomputed_matrix_At() const { return *m_At; }

   private:
      const MlKemConstants& m_mode;

      // The public key's matrix is pre-computed to avoid redundant work when
      // encapsulating multiple keys. This matrix is needed for encapsulation as
      // well as for the Fujisaki-Okamoto transform in the decapsulation. If the
      // public key already has it (eg from key generation) it is shared.
      std::shared_ptr<const MlKemPolyMat> m_At;
};

// TODO(Botan4) fold ML_KEM_Encryptor_Base and ML_KEM_Decryptor_Base into
// ML_KEM_Encryptor and ML_KEM_Decryptor when Kyber R3 is dropped
class ML_KEM_Encryptor_Base : public PK_Ops::KEM_Encryption_with_KDF,
                              protected ML_KEM_Operation_Base {
   public:
      size_t raw_kem_shared_key_length() const override { return mode().shared_key_bytes(); }

      size_t encapsulated_key_length() const override { return mode().ciphertext_bytes(); }

      void raw_kem_encrypt(std::span<uint8_t> out_encapsulated_key,
                           std::span<uint8_t> out_shared_key,
                           RandomNumberGenerator& rng) final {
         encapsulate(StrongSpan<MlKemCompressedCiphertext>(out_encapsulated_key),
                     StrongSpan<MlKemSharedSecret>(out_shared_key),
                     rng);
      }

   protected:
      // The shared secret is a uniform value produced by hashing (Kyber) or is a
      // pseudorandom key derived from the encapsulation seed (ML-KEM), so it can
      // be used directly without a KDF
      ML_KEM_Encryptor_Base(const PK_KEM_Options_Reader& options, const ML_KEM_PublicKeyInternal& pk) :
            PK_Ops::KEM_Encryption_with_KDF(options, PK_Ops::KemSharedKeyQuality::IsUniform),
            ML_KEM_Operation_Base(pk) {}

      virtual void encapsulate(StrongSpan<MlKemCompressedCiphertext> out_encapsulated_key,
                               StrongSpan<MlKemSharedSecret> out_shared_key,
                               RandomNumberGenerator& rng) = 0;
};

class ML_KEM_Decryptor_Base : public PK_Ops::KEM_Decryption_with_KDF,
                              protected ML_KEM_Operation_Base {
   public:
      size_t raw_kem_shared_key_length() const override { return mode().shared_key_bytes(); }

      size_t encapsulated_key_length() const override { return mode().ciphertext_bytes(); }

      void raw_kem_decrypt(std::span<uint8_t> out_shared_key, std::span<const uint8_t> encapsulated_key) final {
         decapsulate(StrongSpan<MlKemSharedSecret>(out_shared_key),
                     StrongSpan<const MlKemCompressedCiphertext>(encapsulated_key));
      }

   protected:
      ML_KEM_Decryptor_Base(const PK_KEM_Options_Reader& options, const ML_KEM_PublicKeyInternal& pk) :
            PK_Ops::KEM_Decryption_with_KDF(options, PK_Ops::KemSharedKeyQuality::IsUniform),
            ML_KEM_Operation_Base(pk) {}

      virtual void decapsulate(StrongSpan<MlKemSharedSecret> out_shared_key,
                               StrongSpan<const MlKemCompressedCiphertext> encapsulated_key) = 0;
};

}  // namespace Botan

#endif
