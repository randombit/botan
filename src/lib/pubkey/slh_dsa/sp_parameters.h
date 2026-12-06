/*
 * SLH-DSA Parameters
 * (C) 2023 Jack Lloyd
 *     2023 Fabian Albert, René Meusel, Amos Treiber - Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_SP_PARAMS_H_
#define BOTAN_SP_PARAMS_H_

#include <botan/slh_dsa.h>

// TODO(Botan4) remove this header when SPHINCS+ is dropped
BOTAN_DEPRECATED_HEADER("sp_parameters.h")

namespace Botan {

BOTAN_DEPRECATED("Use SLH_DSA_Hash_Type") typedef SLH_DSA_Hash_Type Sphincs_Hash_Type;
BOTAN_DEPRECATED("Use SLH_DSA_Parameter_Set") typedef SLH_DSA_Parameter_Set Sphincs_Parameter_Set;
BOTAN_DEPRECATED("Use SLH_DSA_Parameters") typedef SLH_DSA_Parameters Sphincs_Parameters;

}  // namespace Botan

#endif
