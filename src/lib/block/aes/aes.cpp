/*
* (C) 1999-2010,2015,2017,2018,2020,2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/aes.h>

#include <botan/internal/bit_ops.h>
#include <botan/internal/bswap.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/loadstor.h>
#include <botan/internal/rotate.h>
#include <concepts>

#if defined(BOTAN_HAS_CPUID)
   #include <botan/internal/cpuid.h>
#endif

namespace Botan {

/*
* One of three AES implementation strategies are used to get a constant time
* implementation which is immune to common cache/timing based side channels:
*
* - If AES hardware support is available (AES-NI, POWER8, Aarch64) use that
*
* - If 128-bit SIMD with byte shuffles are available (SSSE3, NEON, or Altivec),
*   use the vperm technique published by Mike Hamburg at CHES 2009.
*
* - If no hardware or SIMD support, fall back to a constant time bitsliced
*   implementation. This uses the native word size: 32-bit words process 2
*   blocks in parallel, 64-bit words process 4 blocks. Each 64-bit word is
*   treated as two independent 32-bit halves (one pair of blocks each), so
*   the bitsliced layout within each half is identical to the 32-bit case.
*
* Useful references
*
* - "Accelerating AES with Vector Permute Instructions" Mike Hamburg
*   https://www.shiftleft.org/papers/vector_aes/vector_aes.pdf
*
* - "Faster and Timing-Attack Resistant AES-GCM" Käsper and Schwabe
*   https://eprint.iacr.org/2009/129.pdf
*
* - "A new combinational logic minimization technique with applications to cryptology."
*   Boyar and Peralta https://eprint.iacr.org/2009/191.pdf
*
* - "A depth-16 circuit for the AES S-box" Boyar and Peralta
*    https://eprint.iacr.org/2011/332.pdf
*
* - "A Very Compact S-box for AES" Canright
*   https://www.iacr.org/archive/ches2005/032.pdf
*   https://core.ac.uk/download/pdf/36694529.pdf (extended)
*/

namespace {

/*
* The word type used for bitsliced AES operations.
*
* On 64-bit platforms each word holds two independent 32-bit halves,
* each encoding one pair of AES blocks, for 4 blocks total.
* On 32-bit platforms each word encodes one pair of blocks (2 total).
*/
using aes_bs_word = word;
static_assert(std::same_as<aes_bs_word, uint32_t> || std::same_as<aes_bs_word, uint64_t>);

constexpr size_t AES_BITSLICED_BLOCKS = 8 * sizeof(aes_bs_word) / 16;

/**
* Replicate a 32-bit pattern into each 32-bit half of a wider word
*/
template <std::unsigned_integral W>
constexpr inline W rep32(uint32_t x) {
   if constexpr(std::same_as<W, uint32_t>) {
      return x;
   } else {
      return (static_cast<W>(x) << 32) | x;
   }
}

/**
* Rotate right within each 32-bit half of a word.
*
* For 32-bit words this is a plain rotation. For 64-bit words each
* 32-bit half is rotated independently, which preserves the invariant
* that the two halves represent separate block-pairs.
*/
template <size_t N, std::unsigned_integral W>
BOTAN_FORCE_INLINE constexpr W column_rotr(W x) {
   if constexpr(std::same_as<W, uint32_t>) {
      return rotr<N>(x);
   } else {
      static_assert(N > 0 && N < 32);
      constexpr W mask = rep32<W>(0xFFFFFFFFU >> N);
      return ((x >> N) & mask) | ((x << (32 - N)) & ~mask);
   }
}

/*
This is an AES sbox circuit running bitsliced across a 32 or 64 bit word.

The circuit is aes-sbox-a32-ad7-g103-gd32-xx71-10 from the NIST circuit complexity team
https://csrc.nist.gov/projects/circuit-complexity
https://github.com/usnistgov/Circuits/

This circuit has size 103 (counting XNOR as a single gate) and depth 32. In
software a small circuit is preferable to the lower depth circuits designed for
hardware (where circuit depth is the critical constraint), because unlike in
hardware, on common CPUs we can only execute - at best - 3 or 4 logic operations
per cycle.
*/
template <std::unsigned_integral W>
void AES_SBOX(W V[8]) {
   const W x0 = V[0];
   const W x1 = V[1];
   const W x2 = V[2];
   const W x3 = V[3];
   const W x4 = V[4];
   const W x5 = V[5];
   const W x6 = V[6];
   const W x7 = V[7];

   const W t1 = x1 ^ x4;
   const W t2 = x0 ^ x5;
   const W t3 = x2 ^ x3;
   const W t4 = x1 ^ x2;
   const W t5 = x3 ^ x5;
   const W t6 = x5 ^ t1;
   const W t7 = t3 ^ t2;
   const W t8 = x7 ^ t7;
   const W t9 = x6 ^ t6;
   const W a1 = x7 & t6;
   const W t10 = t1 ^ t8;
   const W t11 = t4 ^ t8;
   const W t12 = t9 ^ t5;
   const W t13 = a1 ^ t2;
   const W t14 = t3 ^ t10;
   const W t15 = t9 ^ t11;
   const W t16 = x0 ^ t12;
   const W t17 = t3 ^ t12;
   const W a2 = t9 & t10;
   const W a3 = t4 & t12;
   const W a4 = t3 & t11;
   const W t18 = t10 ^ t16;
   const W t19 = x7 ^ t15;
   const W t20 = a4 ^ t5;
   const W a5 = t14 & t15;
   const W a6 = x2 & t16;
   const W a7 = t17 & t8;
   const W t21 = a6 ^ x4;
   const W t22 = t13 ^ a5;
   const W a8 = t7 & t18;
   const W a9 = x0 & t19;
   const W t23 = a9 ^ t15;
   const W t24 = a8 ^ t6;
   const W t25 = a3 ^ t22;
   const W t26 = t21 ^ t22;
   const W t27 = t20 ^ t25;
   const W t28 = a2 ^ t24;
   const W t29 = t23 ^ a5;
   const W t30 = t24 ^ t26;
   const W t31 = a7 ^ t25;
   const W t32 = t27 ^ t28;
   const W t33 = t27 ^ t29;
   const W a10 = t30 & t31;
   const W t34 = t32 ^ a10;
   const W t35 = ~(t30 ^ t34);
   const W a11 = t33 & t34;
   const W t36 = t31 ^ a11;
   const W t37 = ~(a10 ^ a11);
   const W t38 = ~(t36 ^ t35);
   const W a12 = t35 & t37;
   const W a13 = t36 & t16;
   const W a14 = t36 & x2;
   const W t39 = ~(t33 ^ a12);
   const W a15 = t39 & t38;
   const W a16 = t39 & t8;
   const W a17 = t39 & t17;
   const W t40 = t30 ^ a15;
   const W t41 = t36 ^ t40;
   const W t42 = t39 ^ t40;
   const W a18 = t36 & t40;
   const W a19 = t40 & t12;
   const W a20 = t40 & t4;
   const W t43 = ~(t35 ^ a18);
   const W a21 = t41 & x0;
   const W a22 = t41 & t19;
   const W a23 = t42 & t11;
   const W a24 = t42 & t3;
   const W t44 = t39 ^ t43;
   const W t45 = t41 ^ t43;
   const W a25 = t43 & x7;
   const W a26 = t43 & t6;
   const W t46 = t42 ^ t45;
   const W t47 = a25 ^ a13;
   const W a27 = t45 & t15;
   const W a28 = t45 & t14;
   const W a29 = t44 & t7;
   const W a30 = t44 & t18;
   const W t48 = a27 ^ a16;
   const W t49 = a27 ^ a29;
   const W a31 = t46 & t10;
   const W a32 = t46 & t9;
   const W t50 = a23 ^ t48;
   const W t51 = a31 ^ a21;
   const W t52 = a31 ^ a24;
   const W t53 = a20 ^ t48;
   const W t54 = a32 ^ t49;
   const W t55 = a14 ^ t49;
   const W t56 = a19 ^ t52;
   const W t57 = a17 ^ t52;
   const W t58 = t47 ^ t55;
   const W t59 = t56 ^ t53;
   const W y6 = ~(a13 ^ t56);
   const W y7 = ~(t47 ^ t59);
   const W t60 = a26 ^ t59;
   const W t61 = ~(y7 ^ t57);
   const W t62 = a28 ^ t61;
   const W y2 = ~(a30 ^ t61);
   const W y3 = t51 ^ t62;
   const W y5 = t60 ^ t62;
   const W t63 = y3 ^ t54;
   const W y0 = t50 ^ t63;
   const W y4 = a22 ^ t63;
   const W y1 = ~(y0 ^ t58);

   V[0] = y0;
   V[1] = y1;
   V[2] = y2;
   V[3] = y3;
   V[4] = y4;
   V[5] = y5;
   V[6] = y6;
   V[7] = y7;
}

/*
A circuit for inverse AES Sbox of size 105 and depth 27. This is
aes-invsbox-a32-ad7-g105-gd27-xx73-14 from the same source as above.
*/
template <std::unsigned_integral W>
void AES_INV_SBOX(W V[8]) {
   const W x0 = V[0];
   const W x1 = V[1];
   const W x2 = V[2];
   const W x3 = V[3];
   const W x4 = V[4];
   const W x5 = V[5];
   const W x6 = V[6];
   const W x7 = V[7];

   const W t1 = ~(x2 ^ x3);
   const W t2 = x1 ^ x6;
   const W t3 = ~(x5 ^ x6);
   const W t4 = ~(x3 ^ x7);
   const W t5 = x3 ^ t2;
   const W t6 = ~(x0 ^ t3);
   const W t7 = x5 ^ t4;
   const W t8 = t3 ^ t4;
   const W t9 = ~(t1 ^ t6);
   const W t10 = t1 ^ t7;
   const W t11 = x4 ^ t8;
   const W a1 = t5 & t1;
   const W t12 = t5 ^ t9;
   const W t13 = t2 ^ t11;
   const W t14 = t2 ^ t10;
   const W t15 = a1 ^ x7;
   const W a2 = t11 & t10;
   const W a3 = t9 & x0;
   const W t16 = t12 ^ t14;
   const W t17 = t9 ^ t13;
   const W t18 = x4 ^ t14;
   const W t19 = a2 ^ x1;
   const W a4 = t3 & t12;
   const W a5 = t8 & t14;
   const W t20 = t16 ^ t17;
   const W t21 = a4 ^ t10;
   const W a6 = t13 & t18;
   const W a7 = t4 & t16;
   const W a8 = x5 & t17;
   const W t22 = a8 ^ t6;
   const W t23 = a7 ^ t9;
   const W t24 = a5 ^ t21;
   const W t25 = a3 ^ a6;
   const W a9 = t7 & t20;
   const W t26 = a9 ^ t24;
   const W t27 = a6 ^ t24;
   const W t28 = t23 ^ t21;
   const W t29 = t15 ^ t26;
   const W t30 = ~(t22 ^ t27);
   const W t31 = ~(t19 ^ t26);
   const W t32 = ~(t29 ^ t25);
   const W t33 = ~(t29 ^ t28);
   const W a10 = t30 & t31;
   const W t34 = t32 ^ a10;
   const W t35 = ~(t30 ^ t34);
   const W a11 = t33 & t34;
   const W t36 = t31 ^ a11;
   const W t37 = ~(a10 ^ a11);
   const W t38 = ~(t36 ^ t35);
   const W a12 = t35 & t37;
   const W a13 = t36 & x5;
   const W a14 = t36 & t17;
   const W t39 = ~(t33 ^ a12);
   const W a15 = t39 & t38;
   const W a16 = t39 & t11;
   const W a17 = t39 & t10;
   const W t40 = t30 ^ a15;
   const W t41 = t36 ^ t40;
   const W t42 = t39 ^ t40;
   const W a18 = t36 & t40;
   const W a19 = t40 & t7;
   const W a20 = t40 & t20;
   const W t43 = ~(t35 ^ a18);
   const W t44 = a13 ^ a19;
   const W t45 = a16 ^ a20;
   const W a21 = t41 & t4;
   const W a22 = t41 & t16;
   const W a23 = t42 & t5;
   const W a24 = t42 & t1;
   const W t46 = t39 ^ t43;
   const W t47 = t41 ^ t43;
   const W t48 = a16 ^ a23;
   const W a25 = t43 & t8;
   const W a26 = t43 & t14;
   const W t49 = t42 ^ t47;
   const W t50 = a25 ^ a19;
   const W t51 = a17 ^ t48;
   const W a27 = t46 & t13;
   const W a28 = t46 & t18;
   const W a29 = t47 & t3;
   const W a30 = t47 & t12;
   const W t52 = a28 ^ t48;
   const W t53 = a26 ^ a30;
   const W t54 = a29 ^ t50;
   const W t55 = a30 ^ a22;
   const W t56 = a21 ^ t50;
   const W a31 = t49 & t9;
   const W a32 = t49 & x0;
   const W t57 = t52 ^ t44;
   const W t58 = a14 ^ t53;
   const W t59 = a32 ^ t52;
   const W t60 = t53 ^ t45;
   const W y4 = t55 ^ t51;
   const W t61 = a31 ^ t57;
   const W t62 = a27 ^ t58;
   const W t63 = a24 ^ t59;
   const W t64 = t57 ^ t55;
   const W y3 = t59 ^ t56;
   const W t65 = t61 ^ t54;
   const W y0 = t61 ^ t63;
   const W y1 = t58 ^ t64;
   const W y6 = t62 ^ t63;
   const W y7 = t65 ^ t60;
   const W y2 = a17 ^ t65;
   const W y5 = y7 ^ t62;

   V[0] = y0;
   V[1] = y1;
   V[2] = y2;
   V[3] = y3;
   V[4] = y4;
   V[5] = y5;
   V[6] = y6;
   V[7] = y7;
}

template <std::unsigned_integral W>
inline void bit_transpose(W B[8]) {
   swap_bits<W>(B[1], B[0], rep32<W>(0x55555555), 1);
   swap_bits<W>(B[3], B[2], rep32<W>(0x55555555), 1);
   swap_bits<W>(B[5], B[4], rep32<W>(0x55555555), 1);
   swap_bits<W>(B[7], B[6], rep32<W>(0x55555555), 1);

   swap_bits<W>(B[2], B[0], rep32<W>(0x33333333), 2);
   swap_bits<W>(B[3], B[1], rep32<W>(0x33333333), 2);
   swap_bits<W>(B[6], B[4], rep32<W>(0x33333333), 2);
   swap_bits<W>(B[7], B[5], rep32<W>(0x33333333), 2);

   swap_bits<W>(B[4], B[0], rep32<W>(0x0F0F0F0F), 4);
   swap_bits<W>(B[5], B[1], rep32<W>(0x0F0F0F0F), 4);
   swap_bits<W>(B[6], B[2], rep32<W>(0x0F0F0F0F), 4);
   swap_bits<W>(B[7], B[3], rep32<W>(0x0F0F0F0F), 4);
}

template <std::unsigned_integral W>
inline void ks_expand(W B[8], const uint32_t K[], size_t r) {
   /*
   This is bit_transpose of K[r..r+4] || K[r..r+4], we can save some computation
   due to knowing the first and second halves are the same data.

   For 64-bit words each key word is replicated into both 32-bit halves
   so that the same round key applies to all block-pairs.
   */
   for(size_t i = 0; i != 4; ++i) {
      B[i] = rep32<W>(K[r + i]);
   }

   swap_bits<W>(B[1], B[0], rep32<W>(0x55555555), 1);
   swap_bits<W>(B[3], B[2], rep32<W>(0x55555555), 1);

   swap_bits<W>(B[2], B[0], rep32<W>(0x33333333), 2);
   swap_bits<W>(B[3], B[1], rep32<W>(0x33333333), 2);

   B[4] = B[0];
   B[5] = B[1];
   B[6] = B[2];
   B[7] = B[3];

   swap_bits<W>(B[4], B[0], rep32<W>(0x0F0F0F0F), 4);
   swap_bits<W>(B[5], B[1], rep32<W>(0x0F0F0F0F), 4);
   swap_bits<W>(B[6], B[2], rep32<W>(0x0F0F0F0F), 4);
   swap_bits<W>(B[7], B[3], rep32<W>(0x0F0F0F0F), 4);
}

template <std::unsigned_integral W>
inline void shift_rows(W B[8]) {
   // 3 0 1 2 7 4 5 6 10 11 8 9 14 15 12 13 17 18 19 16 21 22 23 20 24 25 26 27 28 29 30 31
   //
   // For 64-bit words the replicated masks operate on each 32-bit half independently
   for(size_t i = 0; i != 8; ++i) {
      B[i] = bit_permute_step<W>(B[i], rep32<W>(0x00223311), 2);
      B[i] = bit_permute_step<W>(B[i], rep32<W>(0x00550055), 1);
   }
}

template <std::unsigned_integral W>
inline void inv_shift_rows(W B[8]) {
   for(size_t i = 0; i != 8; ++i) {
      B[i] = bit_permute_step<W>(B[i], rep32<W>(0x00550055), 1);
      B[i] = bit_permute_step<W>(B[i], rep32<W>(0x00223311), 2);
   }
}

template <std::unsigned_integral W>
inline void mix_columns(W B[8]) {
   // carry high bits in B[0] to positions in 0x1b == 0b11011
   const W X2[8] = {
      B[1],
      B[2],
      B[3],
      B[4] ^ B[0],
      B[5] ^ B[0],
      B[6],
      B[7] ^ B[0],
      B[0],
   };

   for(size_t i = 0; i != 8; i++) {
      const W X3 = B[i] ^ X2[i];
      B[i] = X2[i] ^ column_rotr<8>(B[i]) ^ column_rotr<16>(B[i]) ^ column_rotr<24>(X3);
   }
}

template <std::unsigned_integral W>
void inv_mix_columns(W B[8]) {
   /*
   OpenSSL's bsaes implementation credits Jussi Kivilinna with the lovely
   matrix decomposition

   | 0e 0b 0d 09 |   | 02 03 01 01 |   | 05 00 04 00 |
   | 09 0e 0b 0d | = | 01 02 03 01 | x | 00 05 00 04 |
   | 0d 09 0e 0b |   | 01 01 02 03 |   | 04 00 05 00 |
   | 0b 0d 09 0e |   | 03 01 01 02 |   | 00 04 00 05 |

   Notice the first component is simply the MixColumns matrix. So we can
   multiply first by (05,00,04,00) then perform MixColumns to get the equivalent
   of InvMixColumn.
   */
   const W X4[8] = {
      B[2],
      B[3],
      B[4] ^ B[0],
      B[5] ^ B[0] ^ B[1],
      B[6] ^ B[1],
      B[7] ^ B[0],
      B[0] ^ B[1],
      B[1],
   };

   for(size_t i = 0; i != 8; i++) {
      const W X5 = X4[i] ^ B[i];
      B[i] = X5 ^ column_rotr<16>(X4[i]);
   }

   mix_columns(B);
}

/*
* Load up to AES_BITSLICED_BLOCKS blocks from in[] into the bitsliced state B[8].
*
* For 32-bit W this is a direct load.  For 64-bit W the data is loaded
* as uint32_t words and then packed so that each 64-bit word holds two
* independent 32-bit halves (one from each block-pair).
*/
template <std::unsigned_integral W>
inline void bs_load(W B[8], const uint8_t in[], size_t n_blocks) {
   if constexpr(std::same_as<W, uint32_t>) {
      load_be(B, in, n_blocks * 4);
   } else {
      uint32_t T[16] = {0};
      load_be(T, in, n_blocks * 4);
      for(size_t i = 0; i != 8; ++i) {
         B[i] = (static_cast<W>(T[i]) << 32) | T[i + 8];
      }
   }
}

/*
* Store the bitsliced state B[8] to out[], reversing the packing done by bs_load.
*/
template <std::unsigned_integral W>
inline void bs_store(uint8_t out[], const W B[8], size_t n_blocks) {
   if constexpr(std::same_as<W, uint32_t>) {
      copy_out_be(std::span(out, n_blocks * 16), std::span(B, 8));
   } else {
      uint32_t T[16];
      for(size_t i = 0; i != 8; ++i) {
         T[i] = static_cast<uint32_t>(B[i] >> 32);
         T[i + 8] = static_cast<uint32_t>(B[i]);
      }
      copy_out_be(std::span(out, n_blocks * 16), T);
   }
}

/*
* AES Encryption
*/
void aes_encrypt_n(const uint8_t in[], uint8_t out[], size_t blocks, const secure_vector<uint32_t>& EK) {
   BOTAN_ASSERT(EK.size() == 44 || EK.size() == 52 || EK.size() == 60, "Key was set");

   const size_t rounds = (EK.size() - 4) / 4;

   using W = aes_bs_word;

   W KS[13 * 8] = {0};  // actual maximum is (rounds - 1) * 8
   for(size_t i = 0; i < rounds - 1; i += 1) {
      ks_expand(&KS[8 * i], EK.data(), 4 * i + 4);
   }

   while(blocks > 0) {
      const size_t this_loop = std::min(blocks, AES_BITSLICED_BLOCKS);

      W B[8] = {0};

      bs_load(B, in, this_loop);

      CT::poison(B, 8);

      for(size_t i = 0; i != 8; ++i) {
         B[i] ^= rep32<W>(EK[i % 4]);
      }

      bit_transpose(B);

      for(size_t r = 0; r != rounds - 1; ++r) {
         AES_SBOX(B);
         shift_rows(B);
         mix_columns(B);

         for(size_t i = 0; i != 8; ++i) {
            B[i] ^= KS[8 * r + i];
         }
      }

      // Final round:
      AES_SBOX(B);
      shift_rows(B);
      bit_transpose(B);

      for(size_t i = 0; i != 8; ++i) {
         B[i] ^= rep32<W>(EK[4 * rounds + i % 4]);
      }

      CT::unpoison(B, 8);

      bs_store(out, B, this_loop);

      in += this_loop * 16;
      out += this_loop * 16;
      blocks -= this_loop;
   }
}

/*
* AES Decryption
*/
void aes_decrypt_n(const uint8_t in[], uint8_t out[], size_t blocks, const secure_vector<uint32_t>& DK) {
   BOTAN_ASSERT(DK.size() == 44 || DK.size() == 52 || DK.size() == 60, "Key was set");

   const size_t rounds = (DK.size() - 4) / 4;

   using W = aes_bs_word;

   W KS[13 * 8] = {0};  // actual maximum is (rounds - 1) * 8
   for(size_t i = 0; i < rounds - 1; i += 1) {
      ks_expand(&KS[8 * i], DK.data(), 4 * i + 4);
   }

   while(blocks > 0) {
      const size_t this_loop = std::min(blocks, AES_BITSLICED_BLOCKS);

      W B[8] = {0};

      bs_load(B, in, this_loop);

      CT::poison(B, 8);

      for(size_t i = 0; i != 8; ++i) {
         B[i] ^= rep32<W>(DK[i % 4]);
      }

      bit_transpose(B);

      for(size_t r = 0; r != rounds - 1; ++r) {
         AES_INV_SBOX(B);
         inv_shift_rows(B);
         inv_mix_columns(B);

         for(size_t i = 0; i != 8; ++i) {
            B[i] ^= KS[8 * r + i];
         }
      }

      // Final round:
      AES_INV_SBOX(B);
      inv_shift_rows(B);
      bit_transpose(B);

      for(size_t i = 0; i != 8; ++i) {
         B[i] ^= rep32<W>(DK[4 * rounds + i % 4]);
      }

      CT::unpoison(B, 8);

      bs_store(out, B, this_loop);

      in += this_loop * 16;
      out += this_loop * 16;
      blocks -= this_loop;
   }
}

inline uint32_t xtime32(uint32_t s) {
   const uint32_t lo_bit = 0x01010101;
   const uint32_t mask = 0x7F7F7F7F;
   const uint32_t poly = 0x1B;

   return ((s & mask) << 1) ^ (((s >> 7) & lo_bit) * poly);
}

inline uint32_t InvMixColumn(uint32_t s1) {
   const uint32_t s2 = xtime32(s1);
   const uint32_t s4 = xtime32(s2);
   const uint32_t s8 = xtime32(s4);
   const uint32_t s9 = s8 ^ s1;
   const uint32_t s11 = s9 ^ s2;
   const uint32_t s13 = s9 ^ s4;
   const uint32_t s14 = s8 ^ s4 ^ s2;

   return s14 ^ rotr<8>(s9) ^ rotr<16>(s13) ^ rotr<24>(s11);
}

void InvMixColumn_x4(uint32_t x[4]) {
   x[0] = InvMixColumn(x[0]);
   x[1] = InvMixColumn(x[1]);
   x[2] = InvMixColumn(x[2]);
   x[3] = InvMixColumn(x[3]);
}

uint32_t SE_word(uint32_t x) {
   aes_bs_word I[8] = {0};

   for(size_t i = 0; i != 8; ++i) {
      I[i] = (x >> (7 - i)) & 0x01010101;
   }

   AES_SBOX(I);

   x = 0;

   for(size_t i = 0; i != 8; ++i) {
      x |= static_cast<uint32_t>((I[i] & 0x01010101) << (7 - i));
   }

   return x;
}

void aes_key_schedule(const uint8_t key[], size_t length, secure_vector<uint32_t>& EK, secure_vector<uint32_t>& DK) {
   static const uint32_t RC[10] = {0x01000000,
                                   0x02000000,
                                   0x04000000,
                                   0x08000000,
                                   0x10000000,
                                   0x20000000,
                                   0x40000000,
                                   0x80000000,
                                   0x1B000000,
                                   0x36000000};

   const size_t X = length / 4;

   // Can't happen, but make static analyzers happy
   BOTAN_ASSERT_NOMSG(X == 4 || X == 6 || X == 8);

   const size_t rounds = (length / 4) + 6;

   // Help the optimizer
   BOTAN_ASSERT_NOMSG(rounds == 10 || rounds == 12 || rounds == 14);

   CT::poison(key, length);

   const size_t KS_len = length + 28;
   EK.resize(KS_len);
   DK.resize(KS_len);

   for(size_t i = 0; i != X; ++i) {
      EK[i] = load_be<uint32_t>(key, i);
   }

   for(size_t i = X; i < 4 * (rounds + 1); i += X) {
      EK[i] = EK[i - X] ^ RC[(i - X) / X] ^ rotl<8>(SE_word(EK[i - 1]));

      for(size_t j = 1; j != X && (i + j) < EK.size(); ++j) {
         EK[i + j] = EK[i + j - X];

         if(X == 8 && j == 4) {
            EK[i + j] ^= SE_word(EK[i + j - 1]);
         } else {
            EK[i + j] ^= EK[i + j - 1];
         }
      }
   }

   for(size_t i = 0; i != 4 * (rounds + 1); i += 4) {
      DK[i] = EK[4 * rounds - i];
      DK[i + 1] = EK[4 * rounds - i + 1];
      DK[i + 2] = EK[4 * rounds - i + 2];
      DK[i + 3] = EK[4 * rounds - i + 3];
   }

   for(size_t i = 4; i != 4 * rounds; i += 4) {
      InvMixColumn_x4(&DK[i]);
   }

   CT::unpoison(EK.data(), EK.size());
   CT::unpoison(DK.data(), DK.size());
   CT::unpoison(key, length);
}

size_t aes_parallelism() {
#if defined(BOTAN_HAS_AES_VAES)
   if(CPUID::has(CPUID::Feature::AVX2_AES)) {
      return 8;  // pipelined
   }
#endif

#if defined(BOTAN_HAS_AES_HWAES)
   if(CPUID::has(CPUID::Feature::HW_AES)) {
      return 4;  // pipelined
   }
#endif

#if defined(BOTAN_HAS_AES_VPERM)
   if(CPUID::has(CPUID::Feature::SIMD_4X32)) {
      return 2;  // pipelined
   }
#endif

   // bitsliced:
   return AES_BITSLICED_BLOCKS;
}

std::string aes_provider() {
#if defined(BOTAN_HAS_AES_VAES)
   if(auto feat = CPUID::check(CPUID::Feature::AVX2_AES)) {
      return *feat;
   }
#endif

#if defined(BOTAN_HAS_AES_HWAES)
   if(auto feat = CPUID::check(CPUID::Feature::HW_AES)) {
      return *feat;
   }
#endif

#if defined(BOTAN_HAS_AES_VPERM)
   if(auto feat = CPUID::check(CPUID::Feature::SIMD_4X32)) {
      return *feat;
   }
#endif

   return "base";
}

}  // namespace

std::string AES_128::provider() const {
   return aes_provider();
}

std::string AES_192::provider() const {
   return aes_provider();
}

std::string AES_256::provider() const {
   return aes_provider();
}

size_t AES_128::parallelism() const {
   return aes_parallelism();
}

size_t AES_192::parallelism() const {
   return aes_parallelism();
}

size_t AES_256::parallelism() const {
   return aes_parallelism();
}

bool AES_128::has_keying_material() const {
   return !m_EK.empty();
}

bool AES_192::has_keying_material() const {
   return !m_EK.empty();
}

bool AES_256::has_keying_material() const {
   return !m_EK.empty();
}

void AES_128::encrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const {
   assert_key_material_set();

#if defined(BOTAN_HAS_AES_VAES)
   if(CPUID::has(CPUID::Feature::AVX2_AES)) {
      return x86_vaes_encrypt_n(in, out, blocks);
   }
#endif

#if defined(BOTAN_HAS_AES_HWAES)
   if(CPUID::has(CPUID::Feature::HW_AES)) {
      return hw_aes_encrypt_n(in, out, blocks);
   }
#endif

#if defined(BOTAN_HAS_AES_VPERM)
   if(CPUID::has(CPUID::Feature::SIMD_4X32)) {
      return vperm_encrypt_n(in, out, blocks);
   }
#endif

   aes_encrypt_n(in, out, blocks, m_EK);
}

void AES_128::decrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const {
   assert_key_material_set();

#if defined(BOTAN_HAS_AES_VAES)
   if(CPUID::has(CPUID::Feature::AVX2_AES)) {
      return x86_vaes_decrypt_n(in, out, blocks);
   }
#endif

#if defined(BOTAN_HAS_AES_HWAES)
   if(CPUID::has(CPUID::Feature::HW_AES)) {
      return hw_aes_decrypt_n(in, out, blocks);
   }
#endif

#if defined(BOTAN_HAS_AES_VPERM)
   if(CPUID::has(CPUID::Feature::SIMD_4X32)) {
      return vperm_decrypt_n(in, out, blocks);
   }
#endif

   aes_decrypt_n(in, out, blocks, m_DK);
}

void AES_128::key_schedule(std::span<const uint8_t> key) {
#if defined(BOTAN_HAS_AES_HWAES)
   if(CPUID::has(CPUID::Feature::HW_AES)) {
      return hw_aes_key_schedule(key);
   }
#endif

#if defined(BOTAN_HAS_AES_VPERM)
   if(CPUID::has(CPUID::Feature::SIMD_4X32)) {
      return vperm_key_schedule(key.data(), key.size());
   }
#endif

   aes_key_schedule(key.data(), key.size(), m_EK, m_DK);
}

void AES_128::clear() {
   zap(m_EK);
   zap(m_DK);
}

void AES_192::encrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const {
   assert_key_material_set();

#if defined(BOTAN_HAS_AES_VAES)
   if(CPUID::has(CPUID::Feature::AVX2_AES)) {
      return x86_vaes_encrypt_n(in, out, blocks);
   }
#endif

#if defined(BOTAN_HAS_AES_HWAES)
   if(CPUID::has(CPUID::Feature::HW_AES)) {
      return hw_aes_encrypt_n(in, out, blocks);
   }
#endif

#if defined(BOTAN_HAS_AES_VPERM)
   if(CPUID::has(CPUID::Feature::SIMD_4X32)) {
      return vperm_encrypt_n(in, out, blocks);
   }
#endif

   aes_encrypt_n(in, out, blocks, m_EK);
}

void AES_192::decrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const {
   assert_key_material_set();

#if defined(BOTAN_HAS_AES_VAES)
   if(CPUID::has(CPUID::Feature::AVX2_AES)) {
      return x86_vaes_decrypt_n(in, out, blocks);
   }
#endif

#if defined(BOTAN_HAS_AES_HWAES)
   if(CPUID::has(CPUID::Feature::HW_AES)) {
      return hw_aes_decrypt_n(in, out, blocks);
   }
#endif

#if defined(BOTAN_HAS_AES_VPERM)
   if(CPUID::has(CPUID::Feature::SIMD_4X32)) {
      return vperm_decrypt_n(in, out, blocks);
   }
#endif

   aes_decrypt_n(in, out, blocks, m_DK);
}

void AES_192::key_schedule(std::span<const uint8_t> key) {
#if defined(BOTAN_HAS_AES_HWAES)
   if(CPUID::has(CPUID::Feature::HW_AES)) {
      return hw_aes_key_schedule(key);
   }
#endif

#if defined(BOTAN_HAS_AES_VPERM)
   if(CPUID::has(CPUID::Feature::SIMD_4X32)) {
      return vperm_key_schedule(key.data(), key.size());
   }
#endif

   aes_key_schedule(key.data(), key.size(), m_EK, m_DK);
}

void AES_192::clear() {
   zap(m_EK);
   zap(m_DK);
}

void AES_256::encrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const {
   assert_key_material_set();

#if defined(BOTAN_HAS_AES_VAES)
   if(CPUID::has(CPUID::Feature::AVX2_AES)) {
      return x86_vaes_encrypt_n(in, out, blocks);
   }
#endif

#if defined(BOTAN_HAS_AES_HWAES)
   if(CPUID::has(CPUID::Feature::HW_AES)) {
      return hw_aes_encrypt_n(in, out, blocks);
   }
#endif

#if defined(BOTAN_HAS_AES_VPERM)
   if(CPUID::has(CPUID::Feature::SIMD_4X32)) {
      return vperm_encrypt_n(in, out, blocks);
   }
#endif

   aes_encrypt_n(in, out, blocks, m_EK);
}

void AES_256::decrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const {
   assert_key_material_set();

#if defined(BOTAN_HAS_AES_VAES)
   if(CPUID::has(CPUID::Feature::AVX2_AES)) {
      return x86_vaes_decrypt_n(in, out, blocks);
   }
#endif

#if defined(BOTAN_HAS_AES_HWAES)
   if(CPUID::has(CPUID::Feature::HW_AES)) {
      return hw_aes_decrypt_n(in, out, blocks);
   }
#endif

#if defined(BOTAN_HAS_AES_VPERM)
   if(CPUID::has(CPUID::Feature::SIMD_4X32)) {
      return vperm_decrypt_n(in, out, blocks);
   }
#endif

   aes_decrypt_n(in, out, blocks, m_DK);
}

void AES_256::key_schedule(std::span<const uint8_t> key) {
#if defined(BOTAN_HAS_AES_HWAES)
   if(CPUID::has(CPUID::Feature::HW_AES)) {
      return hw_aes_key_schedule(key);
   }
#endif

#if defined(BOTAN_HAS_AES_VPERM)
   if(CPUID::has(CPUID::Feature::SIMD_4X32)) {
      return vperm_key_schedule(key.data(), key.size());
   }
#endif

   aes_key_schedule(key.data(), key.size(), m_EK, m_DK);
}

void AES_256::clear() {
   zap(m_EK);
   zap(m_DK);
}

}  // namespace Botan
