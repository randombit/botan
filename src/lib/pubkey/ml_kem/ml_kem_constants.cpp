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

#include <botan/internal/ml_kem_constants.h>

#include <botan/internal/ml_kem_impl.h>
#include <botan/internal/pqcrystals_helpers.h>

// TODO(Botan4) remove these when Kyber R3 is dropped
#if defined(BOTAN_HAS_KYBER)
   #include <botan/internal/kyber_modern.h>
#endif

#if defined(BOTAN_HAS_KYBER_90S)
   #include <botan/internal/kyber_90s.h>
#endif

namespace Botan {

MlKemConstants::MlKemConstants(ML_KEM_Mode mode) : m_mode(mode) {
   // TODO(Botan4) remove the Kyber cases when Kyber R3 is dropped
   switch(mode.mode()) {
      case ML_KEM_Mode::Kyber512_R3:
      case ML_KEM_Mode::Kyber512_90s:
      case ML_KEM_Mode::ML_KEM_512:
         m_nist_strength = MlKemStrength::_128;
         m_k = 2;
         m_eta1 = MlKemEta::_3;
         m_du = MlKemDu::_10;
         m_dv = MlKemDv::_4;
         break;

      case ML_KEM_Mode::Kyber768_R3:
      case ML_KEM_Mode::Kyber768_90s:
      case ML_KEM_Mode::ML_KEM_768:
         m_nist_strength = MlKemStrength::_192;
         m_k = 3;
         m_eta1 = MlKemEta::_2;
         m_du = MlKemDu::_10;
         m_dv = MlKemDv::_4;
         break;

      case ML_KEM_Mode::Kyber1024_R3:
      case ML_KEM_Mode::Kyber1024_90s:
      case ML_KEM_Mode::ML_KEM_1024:
         m_nist_strength = MlKemStrength::_256;
         m_k = 4;
         m_eta1 = MlKemEta::_2;
         m_du = MlKemDu::_11;
         m_dv = MlKemDv::_5;
         break;

      default:
         BOTAN_ASSERT_UNREACHABLE();
   }

      // TODO(Botan4) remove these when Kyber R3 is dropped
#ifdef BOTAN_HAS_KYBER_90S
   if(mode.is_kyber_round3() && mode.is_90s()) {
      m_symmetric_primitives = std::make_unique<Kyber_90s_Symmetric_Primitives>();
   }
#endif

#ifdef BOTAN_HAS_KYBER
   if(mode.is_kyber_round3() && mode.is_modern()) {
      m_symmetric_primitives = std::make_unique<Kyber_Modern_Symmetric_Primitives>();
   }
#endif

   if(mode.is_ml_kem()) {
      m_symmetric_primitives = std::make_unique<ML_KEM_Symmetric_Primitives>();
   }

   static_assert(N % 8 == 0);
   m_polynomial_vector_bytes = (bitlen(Q) * (N / 8)) * k();
   m_polynomial_vector_compressed_bytes = d_u() * k() * (N / 8);
   m_polynomial_compressed_bytes = d_v() * (N / 8);
   m_expanded_private_key_bytes =
      static_cast<uint32_t>(m_polynomial_vector_bytes + public_key_bytes() + PUBLIC_KEY_HASH_BYTES + SEED_BYTES);
   m_seed_private_key_bytes = 2 * SEED_BYTES;

   // TODO(Botan4) remove this check when Kyber R3 is dropped
   if(!m_symmetric_primitives) {
      throw Not_Implemented("requested Kyber mode is not enabled in this build");
   }
}

MlKemConstants::~MlKemConstants() = default;

}  // namespace Botan
