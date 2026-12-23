/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/twofish.h>

#include <botan/mem_ops.h>
#include <botan/internal/simd_4x32.h>
#include <arm_neon.h>
#include <array>

namespace Botan {

namespace {

namespace Twofish_NEON {

// A 256 byte table is looked up 64 bytes at a time. TBL returns zero for any
// index of 64 or more, so if each chunk is given an index which is below 64
// only for the bytes which fall in that chunk, the four results can be ORed
// together. Using idx, idx ^ 64, (idx ^ 64) + 64 and idx + 64 as the indices
// for the four chunks requires just one constant.
BOTAN_FORCE_INLINE uint8x16_t
lookup_table(uint8x16_t idx, uint8x16x4_t t0, uint8x16x4_t t1, uint8x16x4_t t2, uint8x16x4_t t3) {
   const auto k = vdupq_n_u8(64);
   const auto idx1 = veorq_u8(idx, k);
   const auto r01 = vorrq_u8(vqtbl4q_u8(t0, idx), vqtbl4q_u8(t1, idx1));
   const auto r23 = vorrq_u8(vqtbl4q_u8(t2, vaddq_u8(idx1, k)), vqtbl4q_u8(t3, vaddq_u8(idx, k)));
   return vorrq_u8(r01, r23);
}

BOTAN_FORCE_INLINE uint8x16_t lookup_sbox(const uint8_t* T, uint8x16_t idx) {
   return lookup_table(idx, vld1q_u8_x4(T), vld1q_u8_x4(T + 64), vld1q_u8_x4(T + 128), vld1q_u8_x4(T + 192));
}

// For sixteen blocks we can reuse each 64-byte chunk of the S-box for
// both g functions before loading the next one. The chunks are visited in
// the order 0, 3, 1, 2 so that each index is computed just before its use
// and the original index is dead after the second chunk.
BOTAN_FORCE_INLINE void lookup_pair(const uint8_t* T, uint8x16_t& x, uint8x16_t& y) {
   const auto k = vdupq_n_u8(64);
   auto a = x;
   auto b = y;

   const auto t0 = vld1q_u8_x4(T);
   x = vqtbl4q_u8(t0, a);
   y = vqtbl4q_u8(t0, b);

   const auto lookup_chunk = [&](size_t chunk, uint8x16_t ia, uint8x16_t ib) {
      const auto t = vld1q_u8_x4(T + 64 * chunk);
      x = vorrq_u8(x, vqtbl4q_u8(t, ia));
      y = vorrq_u8(y, vqtbl4q_u8(t, ib));
   };

   lookup_chunk(3, vaddq_u8(a, k), vaddq_u8(b, k));
   a = veorq_u8(a, k);
   b = veorq_u8(b, k);
   lookup_chunk(1, a, b);
   lookup_chunk(2, vaddq_u8(a, k), vaddq_u8(b, k));
}

// Returns t + u/x + v/x^2 in the MDS field
//
// Dividing by x shifts right by one bit, then XORs in 0xB4 if the bit shifted
// out was set (see twofish.cpp). So with a = u + (v >> 1), which is u + v/x
// without v's correction, the result is t + (a >> 1), plus 0xB4 if a is odd,
// plus 0xB4/x = 0x5A if v is odd. Both corrections come from one small
// table indexed by the two low bits.
BOTAN_FORCE_INLINE uint8x16_t mds_row(uint8x16_t t, uint8x16_t u, uint8x16_t v) {
   alignas(16) static const uint8_t MDS_REDC[16] = {0x00, 0x5A, 0xB4, 0xEE};

   const auto a = veorq_u8(u, vshrq_n_u8(v, 1));
   const auto low_bits = vandq_u8(vsliq_n_u8(v, a, 1), vdupq_n_u8(3));
   return veorq_u8(veorq_u8(t, vshrq_n_u8(a, 1)), vqtbl1q_u8(vld1q_u8(MDS_REDC), low_bits));
}

template <size_t N>
using Words = std::array<SIMD_4x32, N>;
using Bytes = std::array<uint8x16_t, 4>;

BOTAN_FORCE_INLINE Words<4> apply_mds(uint8x16_t q0, uint8x16_t q1, uint8x16_t q2, uint8x16_t q3) {
   // The MDS coefficients are 1, 5B = 1 + 1/x^2 and EF = 1 + 1/x + 1/x^2.
   // So each output byte is the sum of all four inputs, plus one or two of
   // them divided by x, plus all but one of them divided by x^2.
   const auto t = veorq_u8(veorq_u8(q0, q1), veorq_u8(q2, q3));
   const auto r0 = mds_row(t, q1, veorq_u8(t, q0));
   const auto r1 = mds_row(t, veorq_u8(q1, q2), veorq_u8(t, q3));
   const auto r2 = mds_row(t, veorq_u8(q0, q3), veorq_u8(t, q2));
   const auto r3 = mds_row(t, veorq_u8(q0, q2), veorq_u8(t, q1));

   // Reverse the byte transpose to get back 32-bit words for the PHT.
   const auto even = vzipq_u8(r0, r2);
   const auto odd = vzipq_u8(r1, r3);
   const auto lo = vzipq_u8(even.val[0], odd.val[0]);
   const auto hi = vzipq_u8(even.val[1], odd.val[1]);
   return {SIMD_4x32(vreinterpretq_u32_u8(lo.val[0])),
           SIMD_4x32(vreinterpretq_u32_u8(lo.val[1])),
           SIMD_4x32(vreinterpretq_u32_u8(hi.val[0])),
           SIMD_4x32(vreinterpretq_u32_u8(hi.val[1]))};
}

BOTAN_FORCE_INLINE Bytes unzip(const Words<4>& A) {
   const auto lo = vuzpq_u8(vreinterpretq_u8_u32(A[0].raw()), vreinterpretq_u8_u32(A[1].raw()));
   const auto hi = vuzpq_u8(vreinterpretq_u8_u32(A[2].raw()), vreinterpretq_u8_u32(A[3].raw()));
   return {vuzp1q_u8(lo.val[0], hi.val[0]),
           vuzp1q_u8(lo.val[1], hi.val[1]),
           vuzp2q_u8(lo.val[0], hi.val[0]),
           vuzp2q_u8(lo.val[1], hi.val[1])};
}

template <bool ENC, size_t N>
BOTAN_FORCE_INLINE void twofish_round(
   const Words<N>& A, const Words<N>& B, Words<N>& C, Words<N>& D, const uint32_t* RK, const uint8_t* QS) {
   Words<N> Xv;
   Words<N> Yv;
   if constexpr(N == 4) {
      // Each byte position occupies a full vector. Fold rotl<8>(B) into
      // the order in which we pass its bytes to the S-boxes.
      auto a = unzip(A);
      auto b = unzip(B);
      lookup_pair(QS, a[0], b[3]);
      lookup_pair(QS + 256, a[1], b[0]);
      lookup_pair(QS + 512, a[2], b[1]);
      lookup_pair(QS + 768, a[3], b[2]);

      Xv = apply_mds(a[0], a[1], a[2], a[3]);
      Yv = apply_mds(b[3], b[0], b[1], b[2]);
   } else {
      // For eight blocks, pack both g functions into a single lookup.
      const auto idx = unzip({A[0], A[1], B[0].template rotl<8>(), B[1].template rotl<8>()});
      const auto q0 = lookup_sbox(QS, idx[0]);
      const auto q1 = lookup_sbox(QS + 256, idx[1]);
      const auto q2 = lookup_sbox(QS + 512, idx[2]);
      const auto q3 = lookup_sbox(QS + 768, idx[3]);
      const auto g = apply_mds(q0, q1, q2, q3);
      Xv = {g[0], g[1]};
      Yv = {g[2], g[3]};
   }

   for(size_t i = 0; i != N; ++i) {
      auto X = Xv[i];
      auto Y = Yv[i];

      X += Y;
      Y += X;
      X += SIMD_4x32::splat(RK[0]);
      Y += SIMD_4x32::splat(RK[1]);

      if constexpr(ENC) {
         C[i] = (C[i] ^ X).template rotr<1>();
         D[i] = D[i].template rotl<1>() ^ Y;
      } else {
         C[i] = C[i].template rotl<1>() ^ X;
         D[i] = (D[i] ^ Y).template rotr<1>();
      }
   }
}

template <bool ENC, size_t Blocks>
void crypt_blocks(const uint8_t in[], uint8_t out[], const uint32_t* RK, const uint8_t* QS) {
   static_assert(Blocks == 8 || Blocks == 16);
   constexpr size_t N = Blocks / 4;
   Words<N> A;
   Words<N> B;
   Words<N> C;
   Words<N> D;

   // Use byte loads and stores since the input and output may be unaligned.
   const auto in_key = SIMD_4x32::load_native(RK + (ENC ? 0 : 4));
   const auto load = [&](const uint8_t* p) { return SIMD_4x32(vreinterpretq_u32_u8(vld1q_u8(p))) ^ in_key; };
   for(size_t i = 0; i != N; ++i) {
      A[i] = load(in + 64 * i);
      B[i] = load(in + 64 * i + 16);
      C[i] = load(in + 64 * i + 32);
      D[i] = load(in + 64 * i + 48);
      SIMD_4x32::transpose(A[i], B[i], C[i], D[i]);
   }

   const auto round_keys = [&](size_t i) { return RK + 8 + 2 * (ENC ? i : 15 - i); };
   for(size_t r = 0; r != 16; r += 2) {
      twofish_round<ENC>(A, B, C, D, round_keys(r), QS);
      twofish_round<ENC>(C, D, A, B, round_keys(r + 1), QS);
   }

   const auto out_key = SIMD_4x32::load_native(RK + (ENC ? 4 : 0));
   const auto store = [&](uint8_t* p, SIMD_4x32 v) { vst1q_u8(p, vreinterpretq_u8_u32((v ^ out_key).raw())); };
   for(size_t i = 0; i != N; ++i) {
      SIMD_4x32::transpose(C[i], D[i], A[i], B[i]);
      store(out + 64 * i, C[i]);
      store(out + 64 * i + 16, D[i]);
      store(out + 64 * i + 32, A[i]);
      store(out + 64 * i + 48, B[i]);
   }
}

template <bool ENC>
void crypt(const uint8_t in[], uint8_t out[], size_t blocks, const uint32_t* RK, const uint8_t* QS) {
   while(blocks >= 16) {
      crypt_blocks<ENC, 16>(in, out, RK, QS);
      in += 16 * Twofish::BLOCK_SIZE;
      out += 16 * Twofish::BLOCK_SIZE;
      blocks -= 16;
   }

   if(blocks >= 8) {
      crypt_blocks<ENC, 8>(in, out, RK, QS);
      in += 8 * Twofish::BLOCK_SIZE;
      out += 8 * Twofish::BLOCK_SIZE;
      blocks -= 8;
   }

   if(blocks > 0) {
      uint8_t buf[8 * Twofish::BLOCK_SIZE] = {0};
      copy_mem(buf, in, blocks * Twofish::BLOCK_SIZE);
      crypt_blocks<ENC, 8>(buf, buf, RK, QS);
      copy_mem(out, buf, blocks * Twofish::BLOCK_SIZE);
   }
}

}  // namespace Twofish_NEON

}  // namespace

void Twofish::neon_qperm_xor(std::span<uint8_t> x, std::span<const uint8_t, 256> Q, uint8_t k) {
   // The key schedule passes either 20 or 256 bytes. Load the last vector
   // first so it can overlap the previous one without applying Q twice.
   BOTAN_ASSERT_NOMSG(x.size() >= 16);
   const auto K = vdupq_n_u8(k);
   const auto t0 = vld1q_u8_x4(Q.data());
   const auto t1 = vld1q_u8_x4(Q.data() + 64);
   const auto t2 = vld1q_u8_x4(Q.data() + 128);
   const auto t3 = vld1q_u8_x4(Q.data() + 192);

   const size_t last = x.size() - 16;
   const auto tail = vld1q_u8(x.data() + last);
   for(size_t i = 0; i < last; i += 16) {
      const auto q = Twofish_NEON::lookup_table(vld1q_u8(x.data() + i), t0, t1, t2, t3);
      vst1q_u8(x.data() + i, veorq_u8(q, K));
   }
   vst1q_u8(x.data() + last, veorq_u8(Twofish_NEON::lookup_table(tail, t0, t1, t2, t3), K));
}

void Twofish::neon_encrypt(const uint8_t in[], uint8_t out[], size_t blocks) const {
   Twofish_NEON::crypt<true>(in, out, blocks, m_RK.data(), m_QS.data());
}

void Twofish::neon_decrypt(const uint8_t in[], uint8_t out[], size_t blocks) const {
   Twofish_NEON::crypt<false>(in, out, blocks, m_RK.data(), m_QS.data());
}

}  // namespace Botan
