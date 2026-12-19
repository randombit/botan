/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/pcurves_simd32.h>

#include <botan/internal/ct_utils.h>
#include <botan/internal/isa_extn.h>
#include <botan/internal/simd_4x32.h>
#include <algorithm>
#include <array>

namespace Botan {

template <size_t Bytes>
   requires PCurvesSimd32PointSize<Bytes>
void BOTAN_FN_ISA_SIMD_4X32 pcurves_ct_select_simd32(void* out, const void* table, size_t entries, size_t idx) {
   constexpr size_t Vectors = (Bytes + 15) / 16;

   // If the point is not a multiple of 16 bytes then the last two vectors overlap
   constexpr auto offset = [](size_t j) { return std::min<size_t>(16 * j, Bytes - 16); };

   const uint8_t* entry = static_cast<const uint8_t*>(table);

   // The counter starts at 1, so if idx is out of range then nothing matches
   const auto in_range = CT::Mask<size_t>::is_lt(idx, entries);
   const auto target = SIMD_4x32::splat(static_cast<uint32_t>(in_range.if_set_return(idx + 1)));
   const auto one = SIMD_4x32::splat(1);

   SIMD_4x32 ctr = one;
   std::array<SIMD_4x32, Vectors> acc;

   for(size_t i = 0; i != entries; ++i) {
      const auto mask = ctr.lanes_eq(target);

      // At most one entry is selected, so there is nothing to mask out of acc
      for(size_t j = 0; j != Vectors; ++j) {
         acc[j] |= SIMD_4x32::load_native(entry + offset(j)) & mask;
      }

      ctr += one;
      entry += Bytes;
   }

   for(size_t j = 0; j != Vectors; ++j) {
      acc[j].store_native(static_cast<uint8_t*>(out) + offset(j));
   }
}

/*
* The ISA annotation is repeated here because if a template is declared (in the
* header) before tmmintrin.h is included, then on x86-32 without SSE in the
* baseline GCC drops the annotation from an explicit instantiation that lacks it.
*/
template void BOTAN_FN_ISA_SIMD_4X32 pcurves_ct_select_simd32<48>(void*, const void*, size_t, size_t);
template void BOTAN_FN_ISA_SIMD_4X32 pcurves_ct_select_simd32<56>(void*, const void*, size_t, size_t);
template void BOTAN_FN_ISA_SIMD_4X32 pcurves_ct_select_simd32<64>(void*, const void*, size_t, size_t);
template void BOTAN_FN_ISA_SIMD_4X32 pcurves_ct_select_simd32<96>(void*, const void*, size_t, size_t);
template void BOTAN_FN_ISA_SIMD_4X32 pcurves_ct_select_simd32<128>(void*, const void*, size_t, size_t);
template void BOTAN_FN_ISA_SIMD_4X32 pcurves_ct_select_simd32<136>(void*, const void*, size_t, size_t);
template void BOTAN_FN_ISA_SIMD_4X32 pcurves_ct_select_simd32<144>(void*, const void*, size_t, size_t);

}  // namespace Botan
