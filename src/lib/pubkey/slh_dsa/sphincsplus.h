/*
 * SLH-DSA - Stateless Hash-Based Digital Signature Standard - FIPS 205
 *
 * (C) 2023 Jack Lloyd
 *     2023 Fabian Albert, René Meusel, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#ifndef BOTAN_SPHINCS_PLUS_H_
#define BOTAN_SPHINCS_PLUS_H_

#include <botan/slh_dsa.h>
#include <botan/sp_parameters.h>

// TODO(Botan4) remove this header when SPHINCS+ is dropped
BOTAN_DEPRECATED_HEADER("sphincsplus.h")

namespace Botan {

BOTAN_DEPRECATED("Use SLH_DSA_PublicKey") typedef SLH_DSA_PublicKey SphincsPlus_PublicKey;
BOTAN_DEPRECATED("Use SLH_DSA_PrivateKey") typedef SLH_DSA_PrivateKey SphincsPlus_PrivateKey;

}  // namespace Botan

#endif
