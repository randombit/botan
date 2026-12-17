/*
 * ML-DSA Internal Key Types
 *
 * (C) 2024 Jack Lloyd
 *     2024 René Meusel - Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#include <botan/internal/ml_dsa_keys.h>

#include <botan/internal/ml_dsa_impl.h>

// TODO(Botan4) remove this when Dilithium R3 is dropped
#if defined(BOTAN_HAS_DILITHIUM) || defined(BOTAN_HAS_DILITHIUM_AES)
   #include <botan/internal/dilithium_round3_symmetric_primitives.h>
#endif

namespace Botan {

std::unique_ptr<ML_DSA_Keypair_Codec> ML_DSA_Keypair_Codec::create(ML_DSA_Mode mode) {
   if(mode.is_ml_dsa()) {
      return std::make_unique<ML_DSA_Expanding_Keypair_Codec>();
   }

   // TODO(Botan4) remove the rest of this function when Dilithium R3 is dropped
#if defined(BOTAN_HAS_DILITHIUM) || defined(BOTAN_HAS_DILITHIUM_AES)
   if(mode.is_dilithium_round3()) {
      return std::make_unique<Dilithium_Expanded_Keypair_Codec>();
   }
#endif

   throw Not_Implemented("requested ML-DSA/Dilithium mode is not implemented in this build");
}

}  // namespace Botan
