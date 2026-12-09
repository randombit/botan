/*
 * Crystals Kyber key encapsulation mechanism and key codec
 *
 * (C) 2024 Jack Lloyd
 * (C) 2024 René Meusel, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_KYBER_R3_ENCAPSULATION_H_
#define BOTAN_KYBER_R3_ENCAPSULATION_H_

#include <botan/rng.h>

#include <botan/internal/ml_kem_encaps_base.h>
#include <botan/internal/ml_kem_keys.h>

namespace Botan {

class Kyber_KEM_Encryptor final : public ML_KEM_Encryptor_Base {
   public:
      Kyber_KEM_Encryptor(std::shared_ptr<const ML_KEM_PublicKeyInternal> key, const PK_KEM_Options_Reader& options) :
            ML_KEM_Encryptor_Base(options, *key), m_public_key(std::move(key)) {}

   protected:
      void encapsulate(StrongSpan<MlKemCompressedCiphertext> out_encapsulated_key,
                       StrongSpan<MlKemSharedSecret> out_shared_key,
                       RandomNumberGenerator& rng) override;

   private:
      std::shared_ptr<const ML_KEM_PublicKeyInternal> m_public_key;
};

class Kyber_KEM_Decryptor final : public ML_KEM_Decryptor_Base {
   public:
      Kyber_KEM_Decryptor(std::shared_ptr<const ML_KEM_PrivateKeyInternal> private_key,
                          std::shared_ptr<const ML_KEM_PublicKeyInternal> public_key,
                          const PK_KEM_Options_Reader& options) :
            ML_KEM_Decryptor_Base(options, *public_key),
            m_public_key(std::move(public_key)),
            m_private_key(std::move(private_key)) {}

   protected:
      void decapsulate(StrongSpan<MlKemSharedSecret> out_shared_key,
                       StrongSpan<const MlKemCompressedCiphertext> encapsulated_key) override;

   private:
      std::shared_ptr<const ML_KEM_PublicKeyInternal> m_public_key;
      std::shared_ptr<const ML_KEM_PrivateKeyInternal> m_private_key;
};

}  // namespace Botan

#endif
