/*
 * ML-DSA Constants
 *
 * (C) 2022-2023 Jack Lloyd
 * (C) 2022      Manuel Glaser - Rohde & Schwarz Cybersecurity
 * (C) 2022-2023 Michael Boric, René Meusel - Rohde & Schwarz Cybersecurity
 * (C) 2024 René Meusel, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_ML_DSA_CONSTANTS_H_
#define BOTAN_ML_DSA_CONSTANTS_H_

#include <botan/ml_dsa.h>

namespace Botan {

class ML_DSA_Symmetric_Primitives_Base;
class ML_DSA_Keypair_Codec;

/**
 * Algorithm constants and parameter-set dependent values
 */
class MlDsaConstants final {
   public:
      /// base data type for most calculations
      using T = int32_t;

      /// number of coefficients in a polynomial
      static constexpr T N = 256;

      /// modulus
      static constexpr T Q = 8380417;

      /// number of dropped bits from t (see FIPS 204 Section 5)
      static constexpr T D = 13;

      /// as specified in FIPS 204 (see Algorithm 36 (NTT^-1), f = 256^-1 mod Q)
      static constexpr T F = 8347681;

      /// the 512-th root of unity modulo Q (see FIPS 204 Section 8.5)
      static constexpr T ROOT_OF_UNITY = 1753;

      /// degree of the NTT polynomials
      static constexpr size_t NTT_Degree = 256;

   public:
      /// \name Byte length's of various hash outputs and seeds
      /// @{

      static constexpr size_t SEED_RANDOMNESS_BYTES = 32;
      static constexpr size_t SEED_RHO_BYTES = 32;
      static constexpr size_t SEED_RHOPRIME_BYTES = 64;
      static constexpr size_t OPTIONAL_RANDOMNESS_BYTES = 32;
      static constexpr size_t SEED_SIGNING_KEY_BYTES = 32;
      static constexpr size_t MESSAGE_HASH_BYTES = 64;
      static constexpr size_t COMMITMENT_HASH_C1_BYTES = 32;

      /// @}

      /// \name Loop bounds for various rejection sampling loops (FIPS 204, Apx C)
      /// @{

      static constexpr uint16_t SIGNING_LOOP_BOUND = 814;
      static constexpr uint16_t SAMPLE_POLY_FROM_XOF_BOUND = 481;
      static constexpr uint16_t SAMPLE_NTT_POLY_FROM_XOF_BOUND = 894;
      static constexpr uint16_t SAMPLE_IN_BALL_XOF_BOUND = 221;

      /// @}

   public:
      // NOLINTBEGIN(*-use-enum-class)

      enum MlDsaTau : uint8_t { _39 = 39, _49 = 49, _60 = 60 };

      enum MlDsaLambda : uint16_t { _128 = 128, _192 = 192, _256 = 256 };

      enum MlDsaGamma1 : uint32_t { ToThe17th = (1 << 17), ToThe19th = (1 << 19) };

      enum MlDsaGamma2 : uint32_t { Qminus1DividedBy88 = (Q - 1) / 88, Qminus1DividedBy32 = (Q - 1) / 32 };

      enum MlDsaEta : uint8_t { _2 = 2, _4 = 4 };

      enum MlDsaBeta : uint8_t { _78 = 78, _196 = 196, _120 = 120 };

      enum MlDsaOmega : uint8_t { _80 = 80, _55 = 55, _75 = 75 };

      // NOLINTEND(*-use-enum-class)

      explicit MlDsaConstants(ML_DSA_Mode dimension);
      ~MlDsaConstants();

      MlDsaConstants(const MlDsaConstants& other) : MlDsaConstants(other.m_mode) {}

      MlDsaConstants(MlDsaConstants&& other) = default;
      MlDsaConstants& operator=(const MlDsaConstants& other) = delete;
      MlDsaConstants& operator=(MlDsaConstants&& other) = default;

      // TODO(Botan4) remove is_modern and is_aes when Dilithium R3 is dropped
      bool is_modern() const { return m_mode.is_modern(); }

      bool is_aes() const { return m_mode.is_aes(); }

      bool is_ml_dsa() const { return m_mode.is_ml_dsa(); }

   public:
      /// \name Foundational constants
      /// @{

      /// hamming weight of the polynomial 'c' sampled from the commitment's hash
      MlDsaTau tau() const { return m_tau; }

      /// collision strength of the commitment hash function
      MlDsaLambda lambda() const { return m_lambda; }

      /// coefficient range of the randomly sampled mask 'y'
      MlDsaGamma1 gamma1() const { return m_gamma1; }

      /// low-order rounding range for decomposing the commitment from polynomial vector 'w'
      MlDsaGamma2 gamma2() const { return m_gamma2; }

      /// dimensions of the expanded matrix A
      uint8_t k() const { return m_k; }

      /// dimensions of the expanded matrix A
      uint8_t l() const { return m_l; }

      /// coefficient range of the private key's polynomial vectors 's1' and 's2'
      MlDsaEta eta() const { return m_eta; }

      /// tau * eta
      MlDsaBeta beta() const { return m_beta; }

      /// maximal hamming weight of the hint polynomial vector 'h'
      MlDsaOmega omega() const { return m_omega; }

      /// length of the public key hash 'tr' in bytes (differs between R3 and ML-DSA)
      // TODO(Botan4) this is always 64 when Dilithium R3 is dropped
      size_t public_key_hash_bytes() const { return m_public_key_hash_bytes; }

      /// length of the entire commitment hash 'c~' in bytes (differs between R3 and ML-DSA)
      // TODO(Botan4) this is always lambda/4 when Dilithium R3 is dropped
      size_t commitment_hash_full_bytes() const { return m_commitment_hash_full_bytes; }

      /// @}

      /// \name Sizes of encoded data structures
      /// @{

      /// byte length of the encoded signature
      size_t signature_bytes() const { return m_signature_bytes; }

      /// byte length of the encoded public key
      size_t public_key_bytes() const { return m_public_key_bytes; }

      /// byte length of the encoded private key
      size_t private_key_bytes() const { return m_private_key_bytes; }

      /// byte length of the packed commitment polynomial vector 'w1'
      size_t serialized_commitment_bytes() const { return m_serialized_commitment_bytes; }

      /// @}

      ML_DSA_Mode mode() const { return m_mode; }

      /// @returns one of {44, 65, 87}
      size_t canonical_parameter_set_identifier() const { return k() * 10 + l(); }

      ML_DSA_Symmetric_Primitives_Base& symmetric_primitives() const { return *m_symmetric_primitives; }

      ML_DSA_Keypair_Codec& keypair_codec() const { return *m_keypair_codec; }

   private:
      ML_DSA_Mode m_mode;

      MlDsaTau m_tau;
      MlDsaLambda m_lambda;
      MlDsaGamma1 m_gamma1;
      MlDsaGamma2 m_gamma2;
      uint8_t m_k;
      uint8_t m_l;
      MlDsaEta m_eta;
      MlDsaBeta m_beta;
      MlDsaOmega m_omega;
      uint32_t m_public_key_hash_bytes;
      uint32_t m_commitment_hash_full_bytes;

      uint32_t m_private_key_bytes;
      uint32_t m_public_key_bytes;
      uint32_t m_signature_bytes;
      uint32_t m_serialized_commitment_bytes;

      // Mode dependent primitives
      // TODO(Botan4) these need not be polymorphic when Dilithium R3 is dropped
      std::unique_ptr<ML_DSA_Symmetric_Primitives_Base> m_symmetric_primitives;
      std::unique_ptr<ML_DSA_Keypair_Codec> m_keypair_codec;
};

}  // namespace Botan

#endif
