/*
 * Crystals Kyber key encapsulation mechanism
 *
 * (C) 2021-2024 Jack Lloyd
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_KYBER_H_
#define BOTAN_KYBER_H_

#include <botan/ml_kem.h>

// TODO(Botan4) remove this header when Kyber R3 is dropped
BOTAN_DEPRECATED_HEADER("kyber.h")

namespace Botan {

BOTAN_DEPRECATED("Use ML_KEM_Mode") typedef ML_KEM_Mode KyberMode;
BOTAN_DEPRECATED("Use ML_KEM_PublicKey") typedef ML_KEM_PublicKey Kyber_PublicKey;
BOTAN_DEPRECATED("Use ML_KEM_PrivateKey") typedef ML_KEM_PrivateKey Kyber_PrivateKey;

}  // namespace Botan

#endif
