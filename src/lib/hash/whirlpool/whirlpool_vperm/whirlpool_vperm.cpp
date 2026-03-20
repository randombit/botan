/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/whirlpool.h>

#include <botan/compiler.h>
#include <botan/internal/bit_ops.h>
#include <botan/internal/isa_extn.h>
#include <botan/internal/loadstor.h>
#include <botan/internal/simd_4x32.h>
#include <botan/internal/whirlpool_consts.h>
#include <array>
#include <bit>

namespace Botan {

namespace {

/*
* The Whirlpool state is an 8x8 byte matrix. Here it is held column-major:
* register i holds column 2*i in its low 8 bytes and column 2*i+1 in its
* high 8 bytes, with byte k of each column being row k.
*
* In this layout ShiftColumns is a byte rotation within each column, and the
* column rotations required by MixRows are either register renames (even
* offsets) or a single alignr (odd offsets). The message block and the digest
* are transposed on load and store.
*/

// The 4-bit mini-boxes the Whirlpool S-box is built from
constexpr std::array<uint8_t, 16> WHIRL_EBOX = {1, 11, 9, 12, 13, 6, 15, 3, 14, 8, 7, 4, 10, 2, 5, 0};
constexpr std::array<uint8_t, 16> WHIRL_RBOX = {7, 12, 11, 13, 14, 4, 9, 15, 6, 3, 8, 10, 2, 5, 1, 0};

consteval std::array<uint8_t, 16> whirl_ebox_inv() {
   std::array<uint8_t, 16> inv = {};
   for(size_t i = 0; i != 16; ++i) {
      inv[WHIRL_EBOX[i]] = static_cast<uint8_t>(i);
   }
   return inv;
}

constexpr std::array<uint8_t, 16> WHIRL_EIBOX = whirl_ebox_inv();

/*
* Round constants are from the first 64 elements of the sbox, and are added to
* row 0 of the state, which is byte 0 of each column.
*/
consteval std::array<std::array<std::array<uint8_t, 16>, 4>, 10> whirl_rc_vectors() {
   constexpr auto whirl_s = whirlpool_sbox();
   std::array<std::array<std::array<uint8_t, 16>, 4>, 10> rc = {};
   for(size_t r = 0; r != 10; ++r) {
      for(size_t i = 0; i != 4; ++i) {
         rc[r][i][0] = whirl_s[static_cast<uint8_t>(8 * r + 2 * i)];
         rc[r][i][8] = whirl_s[static_cast<uint8_t>(8 * r + 2 * i + 1)];
      }
   }
   return rc;
}

alignas(16) constexpr auto WHIRL_RC_VEC = whirl_rc_vectors();

// Pack 16 bytes into words such that byte j of the vector is b[j]
constexpr std::array<uint32_t, 4> pack(const std::array<uint8_t, 16>& b) {
   return {load_le<uint32_t>(b.data(), 0),
           load_le<uint32_t>(b.data(), 1),
           load_le<uint32_t>(b.data(), 2),
           load_le<uint32_t>(b.data(), 3)};
}

/*
* The S-box output is (Ebox[a] << 4) | Eibox[b] for nibble indices a and b
* derived from the input. Since multiplication in GF(2^8) is linear,
* c*S(x) = HI_c[a] ^ LO_c[b] for 16 byte tables HI_c and LO_c.
*/
consteval std::array<uint32_t, 4> sbox_hi_table(uint8_t c) {
   std::array<uint8_t, 16> t = {};
   for(size_t i = 0; i != 16; ++i) {
      t[i] = poly_mul<0x1D>(static_cast<uint8_t>(WHIRL_EBOX[i] << 4), c);
   }
   return pack(t);
}

consteval std::array<uint32_t, 4> sbox_lo_table(uint8_t c) {
   std::array<uint8_t, 16> t = {};
   for(size_t i = 0; i != 16; ++i) {
      t[i] = poly_mul<0x1D>(WHIRL_EIBOX[i], c);
   }
   return pack(t);
}

constexpr std::array<uint32_t, 4> EBOX = pack(WHIRL_EBOX);
constexpr std::array<uint32_t, 4> EIBOX = pack(WHIRL_EIBOX);
constexpr std::array<uint32_t, 4> RBOX = pack(WHIRL_RBOX);

// Reverse the bytes of each 64-bit half
constexpr std::array<uint32_t, 4> REV64 = pack({7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8});

// ShiftColumns rotates column c down by c rows
consteval std::array<uint32_t, 4> shift_columns_idx(size_t i) {
   std::array<uint8_t, 16> idx = {};
   for(size_t r = 0; r != 8; ++r) {
      idx[r] = static_cast<uint8_t>((r + 8 - 2 * i) % 8);
      idx[8 + r] = static_cast<uint8_t>(8 + (r + 8 - (2 * i + 1)) % 8);
   }
   return pack(idx);
}

constexpr std::array<std::array<uint32_t, 4>, 4> SHIFT_COLUMNS = {
   shift_columns_idx(0), shift_columns_idx(1), shift_columns_idx(2), shift_columns_idx(3)};

/*
* Shuffle moving rows 2s and 2s+1 of columns 2i and 2i+1 from row-major
* register s into column-major register i. The same shuffles also perform the
* inverse transposition.
*/
consteval std::array<uint32_t, 4> transpose_idx(size_t i, size_t s) {
   std::array<uint8_t, 16> idx = {};
   idx.fill(0x80);
   idx[2 * s] = static_cast<uint8_t>(2 * i);
   idx[2 * s + 1] = static_cast<uint8_t>(8 + 2 * i);
   idx[8 + 2 * s] = static_cast<uint8_t>(2 * i + 1);
   idx[9 + 2 * s] = static_cast<uint8_t>(9 + 2 * i);
   return pack(idx);
}

// Indexed by [output register][source register]
constexpr std::array<std::array<std::array<uint32_t, 4>, 4>, 4> TRANSPOSE = {{
   {transpose_idx(0, 0), transpose_idx(0, 1), transpose_idx(0, 2), transpose_idx(0, 3)},
   {transpose_idx(1, 0), transpose_idx(1, 1), transpose_idx(1, 2), transpose_idx(1, 3)},
   {transpose_idx(2, 0), transpose_idx(2, 1), transpose_idx(2, 2), transpose_idx(2, 3)},
   {transpose_idx(3, 0), transpose_idx(3, 1), transpose_idx(3, 2), transpose_idx(3, 3)},
}};

BOTAN_FORCE_INLINE SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 constant(const std::array<uint32_t, 4>& w) {
   return SIMD_4x32(w[0], w[1], w[2], w[3]);
}

// Load two big-endian 64-bit words so that byte j of the vector is the j-th byte
inline SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 load_be_u64x2(const uint64_t* in) {
   const auto v = SIMD_4x32::load_le(in);
   if constexpr(std::endian::native == std::endian::little) {
      return SIMD_4x32::byte_shuffle(v, constant(REV64));
   } else {
      return v;
   }
}

inline void BOTAN_FN_ISA_SIMD_4X32 store_be_u64x2(SIMD_4x32 v, uint64_t* out) {
   if constexpr(std::endian::native == std::endian::little) {
      v = SIMD_4x32::byte_shuffle(v, constant(REV64));
   }
   v.store_le(reinterpret_cast<uint8_t*>(out));
}

// Compute the nibble indices (a, b) such that S(x) = (Ebox[a] << 4) | Eibox[b]
BOTAN_FORCE_INLINE BOTAN_FN_ISA_SIMD_4X32 void sbox_indices(SIMD_4x32 x, SIMD_4x32& a, SIMD_4x32& b) {
   const auto lo_mask = SIMD_4x32::splat_u8(0x0F);
   const auto lo = x & lo_mask;
   const auto hi = x.shr<4>() & lo_mask;

   const auto L = SIMD_4x32::byte_shuffle(constant(EBOX), hi);
   const auto R = SIMD_4x32::byte_shuffle(constant(EIBOX), lo);
   const auto T = SIMD_4x32::byte_shuffle(constant(RBOX), L ^ R);

   a = L ^ T;
   b = R ^ T;
}

// Compute C * S(x) from the nibble indices of x
template <uint8_t C>
BOTAN_FORCE_INLINE BOTAN_FN_ISA_SIMD_4X32 SIMD_4x32 sbox_mul(SIMD_4x32 a, SIMD_4x32 b) {
   constexpr std::array<uint32_t, 4> HI = sbox_hi_table(C);
   constexpr std::array<uint32_t, 4> LO = sbox_lo_table(C);

   return SIMD_4x32::byte_shuffle(constant(HI), a) ^ SIMD_4x32::byte_shuffle(constant(LO), b);
}

class WhirlpoolState final {
   public:
      BOTAN_FN_ISA_SIMD_4X32
      static WhirlpoolState load_bytes(const uint8_t src[64]) {
         return WhirlpoolState(SIMD_4x32::load_le(src),
                               SIMD_4x32::load_le(src + 16),
                               SIMD_4x32::load_le(src + 32),
                               SIMD_4x32::load_le(src + 48));
      }

      BOTAN_FN_ISA_SIMD_4X32
      static WhirlpoolState load_be(const uint64_t src[8]) {
         return WhirlpoolState(
            load_be_u64x2(src), load_be_u64x2(src + 2), load_be_u64x2(src + 4), load_be_u64x2(src + 6));
      }

      BOTAN_FN_ISA_SIMD_4X32
      void store_be(uint64_t dst[8]) const {
         auto r0 = m_c0;
         auto r1 = m_c1;
         auto r2 = m_c2;
         auto r3 = m_c3;
         transpose(r0, r1, r2, r3);
         store_be_u64x2(r0, dst);
         store_be_u64x2(r1, dst + 2);
         store_be_u64x2(r2, dst + 4);
         store_be_u64x2(r3, dst + 6);
      }

      BOTAN_FN_ISA_SIMD_4X32
      inline WhirlpoolState& operator^=(const WhirlpoolState& other) {
         m_c0 ^= other.m_c0;
         m_c1 ^= other.m_c1;
         m_c2 ^= other.m_c2;
         m_c3 ^= other.m_c3;
         return *this;
      }

      BOTAN_FN_ISA_SIMD_4X32
      inline void add_round_constant(size_t r) {
         m_c0 ^= SIMD_4x32::load_le(WHIRL_RC_VEC[r][0].data());
         m_c1 ^= SIMD_4x32::load_le(WHIRL_RC_VEC[r][1].data());
         m_c2 ^= SIMD_4x32::load_le(WHIRL_RC_VEC[r][2].data());
         m_c3 ^= SIMD_4x32::load_le(WHIRL_RC_VEC[r][3].data());
      }

      /*
      * Whirlpool round: SubBytes -> ShiftColumns -> MixRows
      *
      * Since SubBytes is bytewise, ShiftColumns can be applied first.
      */
      BOTAN_FN_ISA_SIMD_4X32
      BOTAN_FORCE_INLINE void round() {
         const auto s0 = SIMD_4x32::byte_shuffle(m_c0, constant(SHIFT_COLUMNS[0]));
         const auto s1 = SIMD_4x32::byte_shuffle(m_c1, constant(SHIFT_COLUMNS[1]));
         const auto s2 = SIMD_4x32::byte_shuffle(m_c2, constant(SHIFT_COLUMNS[2]));
         const auto s3 = SIMD_4x32::byte_shuffle(m_c3, constant(SHIFT_COLUMNS[3]));

         SIMD_4x32 a0;
         SIMD_4x32 b0;
         SIMD_4x32 a1;
         SIMD_4x32 b1;
         SIMD_4x32 a2;
         SIMD_4x32 b2;
         SIMD_4x32 a3;
         SIMD_4x32 b3;
         sbox_indices(s0, a0, b0);
         sbox_indices(s1, a1, b1);
         sbox_indices(s2, a2, b2);
         sbox_indices(s3, a3, b3);

         /*
         * MixRows multiplies each row by the circulant matrix with first row
         * [1, 1, 4, 1, 8, 5, 2, 9], so output column j is
         *
         *   sum over k of c_k * S(column j-k)
         *
         * Write Yc for c*S(state) and rot_k for shifting the columns by k.
         * Splitting into even and odd k, and using 5 = 4+1 and 9 = 8+1:
         *
         *   even = Y1 + rot2(Y4 + rot2(Y8) + rot4(Y2))
         *   odd  = rot1(Y1 + rot2(Y1) + rot4(Y1) + rot6(Y1) + rot4(Y4 + rot2(Y8)))
         *
         * The Y1 sum in odd is the same for every register: the low half is
         * the sum of the even columns and the high half the sum of the odd ones.
         */

         const auto y8_0 = sbox_mul<8>(a0, b0);
         const auto y8_1 = sbox_mul<8>(a1, b1);
         const auto y8_2 = sbox_mul<8>(a2, b2);
         const auto y8_3 = sbox_mul<8>(a3, b3);

         // U = Y4 + rot2(Y8)
         const auto u0 = sbox_mul<4>(a0, b0) ^ y8_3;
         const auto u1 = sbox_mul<4>(a1, b1) ^ y8_0;
         const auto u2 = sbox_mul<4>(a2, b2) ^ y8_1;
         const auto u3 = sbox_mul<4>(a3, b3) ^ y8_2;

         const auto y2_0 = sbox_mul<2>(a0, b0);
         const auto y2_1 = sbox_mul<2>(a1, b1);
         const auto y2_2 = sbox_mul<2>(a2, b2);
         const auto y2_3 = sbox_mul<2>(a3, b3);

         // W = U + rot4(Y2)
         const auto w0 = u0 ^ y2_2;
         const auto w1 = u1 ^ y2_3;
         const auto w2 = u2 ^ y2_0;
         const auto w3 = u3 ^ y2_1;

         const auto y1_0 = sbox_mul<1>(a0, b0);
         const auto y1_1 = sbox_mul<1>(a1, b1);
         const auto y1_2 = sbox_mul<1>(a2, b2);
         const auto y1_3 = sbox_mul<1>(a3, b3);

         // E = Y1 + rot2(W)
         const auto e0 = y1_0 ^ w3;
         const auto e1 = y1_1 ^ w0;
         const auto e2 = y1_2 ^ w1;
         const auto e3 = y1_3 ^ w2;

         // O = (Y1 + rot2(Y1) + rot4(Y1) + rot6(Y1)) + rot4(U)
         const auto v = (y1_0 ^ y1_1) ^ (y1_2 ^ y1_3);
         const auto o0 = v ^ u2;
         const auto o1 = v ^ u3;
         const auto o2 = v ^ u0;
         const auto o3 = v ^ u1;

         // out = E + rot1(O)
         m_c0 = e0 ^ SIMD_4x32::alignr8(o0, o3);
         m_c1 = e1 ^ SIMD_4x32::alignr8(o1, o0);
         m_c2 = e2 ^ SIMD_4x32::alignr8(o2, o1);
         m_c3 = e3 ^ SIMD_4x32::alignr8(o3, o2);
      }

   private:
      // Construct from row-major registers, as loaded from memory
      BOTAN_FN_ISA_SIMD_4X32
      WhirlpoolState(SIMD_4x32 r0, SIMD_4x32 r1, SIMD_4x32 r2, SIMD_4x32 r3) : m_c0(r0), m_c1(r1), m_c2(r2), m_c3(r3) {
         transpose(m_c0, m_c1, m_c2, m_c3);
      }

      // Transpose the 8x8 byte matrix between row-major and column-major
      BOTAN_FN_ISA_SIMD_4X32
      static void transpose(SIMD_4x32& r0, SIMD_4x32& r1, SIMD_4x32& r2, SIMD_4x32& r3) {
         const auto t0 = SIMD_4x32::masked_byte_shuffle(r0, constant(TRANSPOSE[0][0])) |
                         SIMD_4x32::masked_byte_shuffle(r1, constant(TRANSPOSE[0][1])) |
                         SIMD_4x32::masked_byte_shuffle(r2, constant(TRANSPOSE[0][2])) |
                         SIMD_4x32::masked_byte_shuffle(r3, constant(TRANSPOSE[0][3]));
         const auto t1 = SIMD_4x32::masked_byte_shuffle(r0, constant(TRANSPOSE[1][0])) |
                         SIMD_4x32::masked_byte_shuffle(r1, constant(TRANSPOSE[1][1])) |
                         SIMD_4x32::masked_byte_shuffle(r2, constant(TRANSPOSE[1][2])) |
                         SIMD_4x32::masked_byte_shuffle(r3, constant(TRANSPOSE[1][3]));
         const auto t2 = SIMD_4x32::masked_byte_shuffle(r0, constant(TRANSPOSE[2][0])) |
                         SIMD_4x32::masked_byte_shuffle(r1, constant(TRANSPOSE[2][1])) |
                         SIMD_4x32::masked_byte_shuffle(r2, constant(TRANSPOSE[2][2])) |
                         SIMD_4x32::masked_byte_shuffle(r3, constant(TRANSPOSE[2][3]));
         const auto t3 = SIMD_4x32::masked_byte_shuffle(r0, constant(TRANSPOSE[3][0])) |
                         SIMD_4x32::masked_byte_shuffle(r1, constant(TRANSPOSE[3][1])) |
                         SIMD_4x32::masked_byte_shuffle(r2, constant(TRANSPOSE[3][2])) |
                         SIMD_4x32::masked_byte_shuffle(r3, constant(TRANSPOSE[3][3]));
         r0 = t0;
         r1 = t1;
         r2 = t2;
         r3 = t3;
      }

      SIMD_4x32 m_c0;
      SIMD_4x32 m_c1;
      SIMD_4x32 m_c2;
      SIMD_4x32 m_c3;
};

}  // namespace

BOTAN_FN_ISA_SIMD_4X32
void Whirlpool::compress_n_vperm(digest_type& digest, std::span<const uint8_t> input, size_t blocks) {
   auto H = WhirlpoolState::load_be(digest.data());

   for(size_t i = 0; i != blocks; ++i) {
      const auto M = WhirlpoolState::load_bytes(input.data() + i * 64);

      auto K = H;
      H ^= M;
      auto B = H;  // B = M ^ K

      /*
      * Not unrolled: the round body is large, and with the two operand SSE
      * encoding every table lookup needs a register copy, so a fully unrolled
      * block does not fit in the uop cache.
      */
      for(size_t r = 0; r != 10; ++r) {
         K.round();
         K.add_round_constant(r);
         B.round();
         B ^= K;
      }

      H ^= B;
   }

   H.store_be(digest.data());
}

}  // namespace Botan
