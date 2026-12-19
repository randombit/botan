/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_PCURVES_SIMD32_H_
#define BOTAN_PCURVES_SIMD32_H_

#include <botan/types.h>
#include <botan/internal/isa_extn.h>

namespace Botan {

/**
* The sizes, in bytes, of the points that pcurves_ct_select_simd32 supports
*
* 56 and 136 are secp224r1 and secp521r1 with 32-bit words
*/
template <size_t Bytes>
concept PCurvesSimd32PointSize =
   (Bytes == 48 || Bytes == 56 || Bytes == 64 || Bytes == 96 || Bytes == 128 || Bytes == 136 || Bytes == 144);

/**
* Constant time table lookup
*
* Set out to table[idx], where each element of the table is a point of Bytes
* bytes. If idx is out of range, then out is set to all zeros.
*
* The caller must check that SIMD_4X32 is available
*
* The ISA annotation must be on this declaration and on the explicit instantiations.
* Otherwise GCC can ignore it, and emit a function call for each vector operation.
*/
template <size_t Bytes>
   requires PCurvesSimd32PointSize<Bytes>
void BOTAN_FN_ISA_SIMD_4X32 pcurves_ct_select_simd32(void* out, const void* table, size_t entries, size_t idx);

}  // namespace Botan

#endif
