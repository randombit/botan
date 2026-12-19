/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_PCURVES_AVX2_H_
#define BOTAN_PCURVES_AVX2_H_

#include <botan/types.h>
#include <botan/internal/isa_extn.h>

namespace Botan {

/**
* The sizes, in words, of the points that pcurves_ct_select_avx2 supports
*/
template <size_t Words>
concept PCurvesAvx2PointSize = (Words == 6 || Words == 8 || Words == 12 || Words == 16 || Words == 18);

/**
* Constant time table lookup
*
* Set out to table[idx], where each element of the table is a point of Words
* 64-bit words. If idx is out of range, then out is set to all zeros.
*
* The caller must check that AVX2 is available
*
* The ISA annotation must be on this declaration; if it is only on the definition
* then GCC ignores it, and emits a function call for each vector operation.
*/
template <size_t Words>
   requires PCurvesAvx2PointSize<Words>
void BOTAN_FN_ISA_AVX2 pcurves_ct_select_avx2(void* out, const void* table, size_t entries, size_t idx);

}  // namespace Botan

#endif
