/*
 * ML-KEM Constants
 *
 * (C) 2021-2024 Jack Lloyd
 * (C) 2021-2022 Manuel Glaser and Michael Boric, Rohde & Schwarz Cybersecurity
 * (C) 2021-2022 René Meusel and Hannes Rantzsch, neXenio GmbH
 * (C) 2024 René Meusel, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_ML_KEM_CONSTANTS_H_
#define BOTAN_ML_KEM_CONSTANTS_H_

#include <botan/ml_kem.h>

namespace Botan {

class ML_KEM_Symmetric_Primitives_Base;

class MlKemConstants final {
   public:
      /// base data type for most calculations
      using T = int16_t;

      /// number of coefficients in a polynomial
      static constexpr T N = 256;

      /// modulus
      static constexpr T Q = 3329;

      /// as specified in FIPS 203 (see Algorithm 10 (NTT^-1), f = 128^-1 mod Q)
      static constexpr T F = 3303;

      /// the primitive 256-th root of unity modulo Q (see FIPS 203 Section 4.3)
      static constexpr T ROOT_OF_UNITY = 17;

      /// degree of the NTT polynomials
      static constexpr size_t NTT_Degree = 128;

   public:
      static constexpr size_t SEED_BYTES = 32;
      static constexpr size_t PUBLIC_KEY_HASH_BYTES = 32;
      static constexpr size_t SHARED_KEY_BYTES = 32;

      /// sampling limit for SampleNTT (in bytes), see FIPS 204, Apx B
      static constexpr uint16_t SAMPLE_NTT_POLY_FROM_XOF_BOUND = 280 * 3 /* XOF bytes per while iteration */;

   public:
      // NOLINTBEGIN(*-use-enum-class)

      enum MlKemEta : uint8_t { _2 = 2, _3 = 3 };

      enum MlKemDu : uint8_t { _10 = 10, _11 = 11 };

      enum MlKemDv : uint8_t { _4 = 4, _5 = 5 };

      enum MlKemStrength : uint16_t { _128 = 128, _192 = 192, _256 = 256 };

      // NOLINTEND(*-use-enum-class)

   public:
      /* NOLINT(*-explicit-conversions,*-explicit-constructor) */ MlKemConstants(ML_KEM_Mode mode);

      ~MlKemConstants();

      MlKemConstants(const MlKemConstants& other) : MlKemConstants(other.m_mode) {}

      MlKemConstants(MlKemConstants&& other) = default;
      MlKemConstants& operator=(const MlKemConstants& other) = delete;
      MlKemConstants& operator=(MlKemConstants&& other) = default;

      ML_KEM_Mode mode() const { return m_mode; }

      /// @returns one of {512, 768, 1024}
      size_t canonical_parameter_set_identifier() const { return k() * N; }

      /// \name Foundational constants
      /// @{

      uint8_t k() const { return m_k; }

      MlKemEta eta1() const { return m_eta1; }

      constexpr MlKemEta eta2() const { return MlKemEta::_2; }

      MlKemDu d_u() const { return m_du; }

      MlKemDv d_v() const { return m_dv; }

      MlKemStrength estimated_strength() const { return m_nist_strength; }

      /// @}

      /// \name Sizes of encoded data structures
      /// @{

      /// byte length of an encoded polynomial vector
      size_t polynomial_vector_bytes() const { return m_polynomial_vector_bytes; }

      /// byte length of an encoded compressed polynomial vector
      size_t polynomial_vector_compressed_bytes() const { return m_polynomial_vector_compressed_bytes; }

      /// byte length of an encoded compressed polynomial
      size_t polynomial_compressed_bytes() const { return m_polynomial_compressed_bytes; }

      /// byte length of an encoded ciphertext
      size_t ciphertext_bytes() const { return polynomial_vector_compressed_bytes() + polynomial_compressed_bytes(); }

      /// byte length of the shared key
      constexpr size_t shared_key_bytes() const { return SHARED_KEY_BYTES; }

      /// byte length of an encoded public key
      size_t public_key_bytes() const { return polynomial_vector_bytes() + SEED_BYTES; }

      /// byte length of a private key with expanded encoding as defined
      //  in FIPS 203
      size_t expanded_private_key_bytes() const { return m_expanded_private_key_bytes; }

      /// byte length of an private key encoded as the seed: d || z
      size_t seed_private_key_bytes() const { return m_seed_private_key_bytes; }

      /// @}

      ML_KEM_Symmetric_Primitives_Base& symmetric_primitives() const { return *m_symmetric_primitives; }

   private:
      ML_KEM_Mode m_mode;

      MlKemStrength m_nist_strength;
      MlKemEta m_eta1;
      MlKemDu m_du;
      MlKemDv m_dv;
      uint8_t m_k;

      uint32_t m_polynomial_vector_bytes;
      uint32_t m_polynomial_vector_compressed_bytes;
      uint32_t m_polynomial_compressed_bytes;

      uint32_t m_expanded_private_key_bytes;
      uint32_t m_seed_private_key_bytes;

      std::unique_ptr<ML_KEM_Symmetric_Primitives_Base> m_symmetric_primitives;
};

}  // namespace Botan

#endif
