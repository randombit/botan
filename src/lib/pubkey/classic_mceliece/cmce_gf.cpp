/*
* Classic McEliece GF arithmetic
* Based on the public domain reference implementation by the designers
* (https://classic.mceliece.org/impl.html - released in Oct 2022 for NISTPQC-R4)
*
* (C) 2023 Jack Lloyd
*     2023,2024 Fabian Albert, Amos Treiber - Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
**/

#include <botan/internal/cmce_gf.h>

namespace Botan {

namespace {
// Only for moduli 0b0010000000011011 and 0b0001000000001001
inline CmceGfElem internal_reduce(uint32_t x, CmceGfMod mod) {
   // Optimization for the specific moduli used in Classic McEliece
   // Taken from the reference implementation
   if(mod == 0b0010000000011011) {
      uint32_t t = x & 0x1FF0000;
      x ^= (t >> 9) ^ (t >> 10) ^ (t >> 12) ^ (t >> 13);

      t = x & 0x000E000;
      x ^= (t >> 9) ^ (t >> 10) ^ (t >> 12) ^ (t >> 13);

      return CmceGfElem(x & 0x1fff);
   } else if(mod == 0b0001000000001001) {
      uint32_t t = x & 0x7FC000;
      x ^= t >> 9;
      x ^= t >> 12;

      t = x & 0x3000;
      x ^= t >> 9;
      x ^= t >> 12;

      x &= 0xfff;

      return CmceGfElem(static_cast<uint16_t>(x & 0xfff));
   }
   BOTAN_ASSERT_UNREACHABLE();
}

}  // namespace

Classic_McEliece_GF Classic_McEliece_GF::operator*(Classic_McEliece_GF other) const {
   BOTAN_ASSERT_NOMSG(m_modulus == other.m_modulus);

   const uint32_t a = m_elem.get();
   const uint32_t b = other.m_elem.get();

   uint32_t acc = a * (b & CT::value_barrier<uint32_t>(1));

   for(size_t i = 1; i < log_q(); i++) {
      acc ^= (a * (b & (1 << i)));
   }

   return Classic_McEliece_GF(internal_reduce(acc, m_modulus), m_modulus);
}

Classic_McEliece_GF Classic_McEliece_GF::square() const {
   // Squaring in GF(2)[z] interleaves zero bits between coefficients:
   // (sum a_i z^i)^2 = sum a_i z^(2i). m_elem fits in 13 bits.
   uint32_t x = m_elem.get();
   x = (x | (x << 8)) & 0x00FF00FF;
   x = (x | (x << 4)) & 0x0F0F0F0F;
   x = (x | (x << 2)) & 0x33333333;
   x = (x | (x << 1)) & 0x55555555;
   return Classic_McEliece_GF(internal_reduce(x, m_modulus), m_modulus);
}

Classic_McEliece_GF Classic_McEliece_GF::inv() const {
   // Constant-time Itoh-Tsujii inversion computing a^(2^m - 2)
   const auto square_n = [](Classic_McEliece_GF x, size_t n) {
      for(size_t i = 0; i < n; ++i) {
         x = x.square();
      }
      return x;
   };

   const size_t m = log_q();
   if(m == 12) {
      const auto a2 = this->square();
      const auto a3 = a2 * (*this);                 // a^(2^2 - 1)
      const auto a15 = square_n(a3, 2) * a3;        // a^(2^4 - 1)
      const auto a31 = a15.square() * (*this);      // a^(2^5 - 1)
      const auto a1023 = square_n(a31, 5) * a31;    // a^(2^10 - 1)
      const auto a2047 = a1023.square() * (*this);  // a^(2^11 - 1)
      return a2047.square();                        // a^(2^12 - 2)
   } else if(m == 13) {
      const auto a2 = this->square();
      const auto a3 = a2 * (*this);               // a^(2^2 - 1)
      const auto a7 = a3.square() * (*this);      // a^(2^3 - 1)
      const auto a63 = square_n(a7, 3) * a7;      // a^(2^6 - 1)
      const auto a4095 = square_n(a63, 6) * a63;  // a^(2^12 - 1)
      return a4095.square();                      // a^(2^13 - 2)
   }

   BOTAN_ASSERT_UNREACHABLE();
}

}  // namespace Botan
