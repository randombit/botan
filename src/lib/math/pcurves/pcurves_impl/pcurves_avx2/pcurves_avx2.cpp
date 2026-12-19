/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/pcurves_avx2.h>

#include <botan/internal/isa_extn.h>
#include <botan/internal/simd_4x64.h>
#include <botan/internal/value_barrier.h>
#include <algorithm>
#include <array>

namespace Botan {

template <size_t Words>
   requires PCurvesAvx2PointSize<Words>
void BOTAN_FN_ISA_AVX2 pcurves_ct_select_avx2(void* out, const void* table, size_t entries, size_t idx) {
   constexpr size_t Bytes = Words * sizeof(uint64_t);
   constexpr size_t Vectors = (Bytes + 31) / 32;

   // If the point is not a multiple of 32 bytes then the last two vectors overlap
   constexpr auto offset = [](size_t j) { return std::min<size_t>(32 * j, Bytes - 32); };

   const uint8_t* entry = static_cast<const uint8_t*>(table);

   const auto target = SIMD_4x64::splat(CT::value_barrier<uint64_t>(idx));
   const auto one = SIMD_4x64::splat(1);

   SIMD_4x64 ctr;
   std::array<SIMD_4x64, Vectors> acc;

   for(size_t i = 0; i != entries; ++i) {
      const auto mask = ctr.lanes_eq(target);

      // At most one entry is selected, so there is nothing to mask out of acc
      for(size_t j = 0; j != Vectors; ++j) {
         acc[j] |= SIMD_4x64::load_le(entry + offset(j)) & mask;
      }

      ctr += one;
      entry += Bytes;
   }

   for(size_t j = 0; j != Vectors; ++j) {
      acc[j].store_le(static_cast<uint8_t*>(out) + offset(j));
   }
}

template void pcurves_ct_select_avx2<6>(void*, const void*, size_t, size_t);
template void pcurves_ct_select_avx2<8>(void*, const void*, size_t, size_t);
template void pcurves_ct_select_avx2<12>(void*, const void*, size_t, size_t);
template void pcurves_ct_select_avx2<16>(void*, const void*, size_t, size_t);
template void pcurves_ct_select_avx2<18>(void*, const void*, size_t, size_t);

}  // namespace Botan
