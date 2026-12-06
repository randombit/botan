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

#include <botan/internal/ml_dsa_constants.h>

#include <botan/internal/ml_dsa_keys.h>
#include <botan/internal/ml_dsa_symmetric_primitives.h>

namespace Botan {

namespace {
// TODO(Botan4) remove this when Dilithium R3 is dropped
uint32_t public_key_hash_size(ML_DSA_Mode mode) {
   switch(mode.mode()) {
      case ML_DSA_Mode::ML_DSA_4x4:
      case ML_DSA_Mode::ML_DSA_6x5:
      case ML_DSA_Mode::ML_DSA_8x7:
         return 64;
      case ML_DSA_Mode::Dilithium4x4:
      case ML_DSA_Mode::Dilithium4x4_AES:
      case ML_DSA_Mode::Dilithium6x5:
      case ML_DSA_Mode::Dilithium6x5_AES:
      case ML_DSA_Mode::Dilithium8x7:
      case ML_DSA_Mode::Dilithium8x7_AES:
         return 32;
   }
   BOTAN_ASSERT_UNREACHABLE();
}

uint32_t commitment_hash_full_size(ML_DSA_Mode mode) {
   // TODO(Botan4) remove the Dilithium cases when Dilithium R3 is dropped
   switch(mode.mode()) {
      case ML_DSA_Mode::Dilithium4x4:
      case ML_DSA_Mode::Dilithium4x4_AES:
      case ML_DSA_Mode::Dilithium6x5:
      case ML_DSA_Mode::Dilithium6x5_AES:
      case ML_DSA_Mode::Dilithium8x7:
      case ML_DSA_Mode::Dilithium8x7_AES:
      case ML_DSA_Mode::ML_DSA_4x4:
         return 32;
      case ML_DSA_Mode::ML_DSA_6x5:
         return 48;
      case ML_DSA_Mode::ML_DSA_8x7:
         return 64;
   }
   BOTAN_ASSERT_UNREACHABLE();
}

}  // namespace

MlDsaConstants::~MlDsaConstants() = default;

MlDsaConstants::MlDsaConstants(ML_DSA_Mode mode) :
      m_mode(mode),
      m_public_key_hash_bytes(public_key_hash_size(m_mode)),
      m_commitment_hash_full_bytes(commitment_hash_full_size(m_mode)) {
   // TODO(Botan4) remove the Dilithium cases when Dilithium R3 is dropped
   switch(m_mode.mode()) {
      case Botan::ML_DSA_Mode::Dilithium4x4:
      case Botan::ML_DSA_Mode::Dilithium4x4_AES:
      case Botan::ML_DSA_Mode::ML_DSA_4x4:
         m_tau = MlDsaTau::_39;
         m_lambda = MlDsaLambda::_128;
         m_gamma1 = MlDsaGamma1::ToThe17th;
         m_gamma2 = MlDsaGamma2::Qminus1DividedBy88;
         m_k = 4;
         m_l = 4;
         m_eta = MlDsaEta::_2;
         m_beta = MlDsaBeta::_78;
         m_omega = MlDsaOmega::_80;
         break;
      case Botan::ML_DSA_Mode::Dilithium6x5:
      case Botan::ML_DSA_Mode::Dilithium6x5_AES:
      case Botan::ML_DSA_Mode::ML_DSA_6x5:
         m_tau = MlDsaTau::_49;
         m_lambda = MlDsaLambda::_192;
         m_gamma1 = MlDsaGamma1::ToThe19th;
         m_gamma2 = MlDsaGamma2::Qminus1DividedBy32;
         m_k = 6;
         m_l = 5;
         m_eta = MlDsaEta::_4;
         m_beta = MlDsaBeta::_196;
         m_omega = MlDsaOmega::_55;
         break;
      case Botan::ML_DSA_Mode::Dilithium8x7:
      case Botan::ML_DSA_Mode::Dilithium8x7_AES:
      case Botan::ML_DSA_Mode::ML_DSA_8x7:
         m_tau = MlDsaTau::_60;
         m_lambda = MlDsaLambda::_256;
         m_gamma1 = MlDsaGamma1::ToThe19th;
         m_gamma2 = MlDsaGamma2::Qminus1DividedBy32;
         m_k = 8;
         m_l = 7;
         m_eta = MlDsaEta::_2;
         m_beta = MlDsaBeta::_120;
         m_omega = MlDsaOmega::_75;
         break;
      default:
         BOTAN_ASSERT_UNREACHABLE();
   }

   const auto s1_bytes = 32 * m_l * bitlen(2 * m_eta);
   const auto s2_bytes = 32 * m_k * bitlen(2 * m_eta);
   const auto t0_bytes = 32 * m_k * D;
   const auto t1_bytes = 32 * m_k * (bitlen(static_cast<uint32_t>(Q) - 1) - D);
   const auto z_bytes = 32 * m_l * (1 + bitlen(m_gamma1 - 1));
   const auto hint_bytes = m_omega + m_k;

   m_private_key_bytes =
      SEED_RHO_BYTES + SEED_SIGNING_KEY_BYTES + m_public_key_hash_bytes + s1_bytes + s2_bytes + t0_bytes;
   m_public_key_bytes = SEED_RHO_BYTES + t1_bytes;
   m_signature_bytes = m_commitment_hash_full_bytes + z_bytes + hint_bytes;
   m_serialized_commitment_bytes = 32 * m_k * bitlen(((Q - 1) / (2 * m_gamma2)) - 1);

   m_symmetric_primitives = ML_DSA_Symmetric_Primitives_Base::create(*this);
   m_keypair_codec = ML_DSA_Keypair_Codec::create(mode);
}

}  // namespace Botan
