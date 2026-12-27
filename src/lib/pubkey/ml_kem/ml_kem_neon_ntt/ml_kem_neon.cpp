/*
 * (C) 2026 Neal Kettler, Akrigen
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#include <botan/internal/ml_kem_neon.h>

#include <botan/compiler.h>
#include <botan/internal/ml_kem_polynomial.h>
#include <arm_neon.h>
#include <array>

namespace Botan::ML_KEM_NEON {

namespace {

// NOLINTBEGIN(portability-simd-intrinsics)

/**
 * SIMD type of 8 signed 16-bit elements
 */
class SIMD_8x16 final {
   public:
      using native_type = int16x8_t;

      SIMD_8x16(const SIMD_8x16&) = default;
      SIMD_8x16& operator=(const SIMD_8x16&) = default;
      SIMD_8x16(SIMD_8x16&&) = default;
      SIMD_8x16& operator=(SIMD_8x16&&) = default;
      ~SIMD_8x16() = default;

      explicit SIMD_8x16(native_type x) : m_simd(x) {}

      static SIMD_8x16 splat(int16_t v) { return SIMD_8x16(vdupq_n_s16(v)); }

      static SIMD_8x16 load(const int16_t in[]) { return SIMD_8x16(vld1q_s16(in)); }

      void store(int16_t out[]) const { vst1q_s16(out, m_simd); }

      /// Interleaved store of 8 (even, odd) pairs
      static void store_pair(int16_t out[], SIMD_8x16 even, SIMD_8x16 odd) {
         const int16x8x2_t pair = {{even.m_simd, odd.m_simd}};
         vst2q_s16(out, pair);
      }

      /// Raw deinterleaved load of 8 (even, odd) pairs
      static int16x8x2_t load_raw_pair(const int16_t in[]) { return vld2q_s16(in); }

      SIMD_8x16 operator+(const SIMD_8x16& o) const { return SIMD_8x16(vaddq_s16(m_simd, o.m_simd)); }

      SIMD_8x16 operator-(const SIMD_8x16& o) const { return SIMD_8x16(vsubq_s16(m_simd, o.m_simd)); }

      /// Signed Barrett-style multiplication: x * w - round(x * z / 2^15) * q
      SIMD_8x16 mul_const(const SIMD_8x16& w, const SIMD_8x16& z, uint16_t q) const {
         const int16x8_t t = vqrdmulhq_s16(m_simd, z.m_simd);
         const uint16x8_t prod = vmulq_u16(vreinterpretq_u16_s16(m_simd), vreinterpretq_u16_s16(w.m_simd));
         return SIMD_8x16(vreinterpretq_s16_u16(vmlsq_u16(prod, vreinterpretq_u16_s16(t), vdupq_n_u16(q))));
      }

      /// Maps signed residues in (-q, q) into canonical [0, q)
      SIMD_8x16 canonicalize(uint16_t q) const {
         const uint16x8_t u = vreinterpretq_u16_s16(m_simd);
         return SIMD_8x16(vreinterpretq_s16_u16(vminq_u16(u, vaddq_u16(u, vdupq_n_u16(q)))));
      }

      /// Widened two-term Montgomery dot product: (x*u + y*v) * 2^-16 mod q in (-q, q)
      static SIMD_8x16 mont_dot(SIMD_8x16 x, SIMD_8x16 y, SIMD_8x16 u, SIMD_8x16 v, int16_t qinv, int16_t q) {
         int32x4_t lo = vmull_s16(vget_low_s16(x.m_simd), vget_low_s16(u.m_simd));
         int32x4_t hi = vmull_high_s16(x.m_simd, u.m_simd);
         lo = vmlal_s16(lo, vget_low_s16(y.m_simd), vget_low_s16(v.m_simd));
         hi = vmlal_high_s16(hi, y.m_simd, v.m_simd);
         const int16x8_t sum_lo = vuzp1q_s16(vreinterpretq_s16_s32(lo), vreinterpretq_s16_s32(hi));
         const int16x8_t m =
            vreinterpretq_s16_u16(vmulq_u16(vreinterpretq_u16_s16(sum_lo), vdupq_n_u16(static_cast<uint16_t>(qinv))));
         lo = vmlsl_n_s16(lo, vget_low_s16(m), q);
         hi = vmlsl_high_n_s16(hi, m, q);
         return SIMD_8x16(vuzp2q_s16(vreinterpretq_s16_s32(lo), vreinterpretq_s16_s32(hi)));
      }

      /// Deinterleave 64-bit halves (distance 8 -> 4): {0..7}, {8..15} -> {0..3, 8..11}, {4..7, 12..15}
      static void unpair_64(SIMD_8x16& a, SIMD_8x16& b) {
         const int64x2_t x = vreinterpretq_s64_s16(a.m_simd);
         const int64x2_t y = vreinterpretq_s64_s16(b.m_simd);
         a = SIMD_8x16(vreinterpretq_s16_s64(vuzp1q_s64(x, y)));
         b = SIMD_8x16(vreinterpretq_s16_s64(vuzp2q_s64(x, y)));
      }

      /// Reinterleave 64-bit halves (distance 4 -> 8): {0..3, 8..11}, {4..7, 12..15} -> {0..7}, {8..15}
      static void pair_64(SIMD_8x16& a, SIMD_8x16& b) {
         const int64x2_t x = vreinterpretq_s64_s16(a.m_simd);
         const int64x2_t y = vreinterpretq_s64_s16(b.m_simd);
         a = SIMD_8x16(vreinterpretq_s16_s64(vzip1q_s64(x, y)));
         b = SIMD_8x16(vreinterpretq_s16_s64(vzip2q_s64(x, y)));
      }

      /// Deinterleave 32-bit pairs (contiguous distance 8 -> 2):
      /// {0..7}, {8..15} -> {0,1, 4,5, 8,9, 12,13}, {2,3, 6,7, 10,11, 14,15}
      static void unpair_32(SIMD_8x16& a, SIMD_8x16& b) {
         const int32x4_t x = vreinterpretq_s32_s16(a.m_simd);
         const int32x4_t y = vreinterpretq_s32_s16(b.m_simd);
         a = SIMD_8x16(vreinterpretq_s16_s32(vuzp1q_s32(x, y)));
         b = SIMD_8x16(vreinterpretq_s16_s32(vuzp2q_s32(x, y)));
      }

      /// Reinterleave 32-bit pairs (distance 2 -> contiguous distance 8):
      /// {0,1, 4,5, 8,9, 12,13}, {2,3, 6,7, 10,11, 14,15} -> {0..7}, {8..15}
      static void pair_32(SIMD_8x16& a, SIMD_8x16& b) {
         const int32x4_t x = vreinterpretq_s32_s16(a.m_simd);
         const int32x4_t y = vreinterpretq_s32_s16(b.m_simd);
         a = SIMD_8x16(vreinterpretq_s16_s32(vzip1q_s32(x, y)));
         b = SIMD_8x16(vreinterpretq_s16_s32(vzip2q_s32(x, y)));
      }

      /// Transpose 32-bit pairs between registers (distance 4 <-> 2):
      /// {0..3, 8..11}, {4..7, 12..15} <-> {0,1, 4,5, 8,9, 12,13}, {2,3, 6,7, 10,11, 14,15}
      static void transpose_32(SIMD_8x16& a, SIMD_8x16& b) {
         const int32x4_t x = vreinterpretq_s32_s16(a.m_simd);
         const int32x4_t y = vreinterpretq_s32_s16(b.m_simd);
         a = SIMD_8x16(vreinterpretq_s16_s32(vtrn1q_s32(x, y)));
         b = SIMD_8x16(vreinterpretq_s16_s32(vtrn2q_s32(x, y)));
      }

   private:
      native_type m_simd;
};

// NOLINTEND(portability-simd-intrinsics)

struct EvenOdd {
      SIMD_8x16 even;
      SIMD_8x16 odd;
};

BOTAN_FORCE_INLINE EvenOdd load_even_odd(const int16_t in[]) {
   const auto pair = SIMD_8x16::load_raw_pair(in);
   return {SIMD_8x16(pair.val[0]), SIMD_8x16(pair.val[1])};
}

/// A centered multiplier w in [-q/2, q/2] together with round(w * 2^15 / q)
struct Twiddle {
      SIMD_8x16 w;
      SIMD_8x16 z;
};

struct ScalarTwiddle {
      int16_t w = 0;
      int16_t z = 0;
};

using Lanes = std::array<int16_t, 8>;

/**
 * Precomputed centered twiddles and 15-bit Barrett reciprocals in the exact
 * lane orders consumed by the NEON kernels.
 *
 * Unlike MlKemPolyTraits::zeta_table() (which carries a Montgomery factor R),
 * mul_const() multiplies directly by a centered w in (-q/2, q/2) using
 * vqrdmulhq_s16 with z = round(w * 2^15 / q), leaving the residual in (-q, q).
 */
class Tables final {
   public:
      static consteval Tables create() {
         constexpr int32_t q = MlKemConstants::Q;

         const auto center = [](int32_t x) -> int16_t {
            int32_t r = x % q;
            if(r < 0) {
               r += q;
            }
            if(r > q / 2) {
               r -= q;
            }
            return static_cast<int16_t>(r);
         };

         const auto make_tw = [&](int32_t x) -> ScalarTwiddle {
            const int16_t w = center(x);
            const int32_t num = static_cast<int32_t>(w) * 32768;
            const int32_t z = (num >= 0) ? ((num + q / 2) / q) : -((-num + q / 2) / q);
            return {w, static_cast<int16_t>(z)};
         };

         // Strip the Montgomery factor R = 2^16 mod q from MlKemPolyTraits::zeta_table()
         const auto from_mont = [](int16_t a) -> int32_t {
            const uint32_t u = static_cast<uint32_t>(a) * static_cast<uint32_t>(MlKemPolyTraits::q_inverse());
            const int16_t u16 = static_cast<int16_t>(static_cast<uint16_t>(u));
            return (static_cast<int32_t>(a) - static_cast<int32_t>(u16) * q) >> 16;
         };

         Tables t;
         const auto& zetas = MlKemPolyTraits::zeta_table();

         for(size_t i = 0; i < 127; ++i) {
            t.m_fwd[i] = make_tw(from_mont(zetas[i + 1]));
         }

         // Inverse table reads each level block backwards and negated to match (a - b) * (-zeta)
         size_t pos = 0;
         for(size_t level = 0; level < 7; ++level) {
            const size_t g = size_t(1) << level;
            for(size_t j = 0; j < g; ++j) {
               const ScalarTwiddle fw = t.m_fwd[(2 * g - 2) - j];
               t.m_inv[pos++] = {static_cast<int16_t>(-fw.w), static_cast<int16_t>(-fw.z)};
            }
         }

         // Expanded vector tables for the short-stride bottom layers (h = 4 and h = 2)
         for(size_t blk = 0; blk < 16; ++blk) {
            for(size_t l = 0; l < 8; ++l) {
               const size_t k = 8 * blk + l;
               t.m_f4_w[blk][l] = t.m_fwd[31 + k / 4].w;
               t.m_f4_z[blk][l] = t.m_fwd[31 + k / 4].z;
               t.m_f2_w[blk][l] = t.m_fwd[63 + k / 2].w;
               t.m_f2_z[blk][l] = t.m_fwd[63 + k / 2].z;

               t.m_i4_w[blk][l] = t.m_inv[31 + k / 4].w;
               t.m_i4_z[blk][l] = t.m_inv[31 + k / 4].z;
               t.m_i2_w[blk][l] = t.m_inv[63 + k / 2].w;
               t.m_i2_z[blk][l] = t.m_inv[63 + k / 2].z;
            }
         }

         // Alternating +/-zeta^(2*brv(i)+1) for the 128 quadratic basemul pairs
         for(size_t blk = 0; blk < 16; ++blk) {
            for(size_t l = 0; l < 8; ++l) {
               const size_t pair = 8 * blk + l;
               const ScalarTwiddle base = t.m_fwd[63 + pair / 2];
               const bool neg = (pair % 2 != 0);
               t.m_bm_w[blk][l] = neg ? static_cast<int16_t>(-base.w) : base.w;
               t.m_bm_z[blk][l] = neg ? static_cast<int16_t>(-base.z) : base.z;
            }
         }

         t.m_barrett = make_tw(1);
         // Inverse scaling f * R mod q = 128^-1 * 2^16 mod 3329 = 512
         t.m_scale = make_tw((static_cast<int32_t>(MlKemConstants::F) * 65536) % q);

         return t;
      }

      Twiddle fwd(size_t idx) const { return splat(m_fwd[idx]); }

      Twiddle inv(size_t idx) const { return splat(m_inv[idx]); }

      Twiddle fwd_4(size_t blk) const { return lanes(m_f4_w[blk], m_f4_z[blk]); }

      Twiddle fwd_2(size_t blk) const { return lanes(m_f2_w[blk], m_f2_z[blk]); }

      Twiddle inv_4(size_t blk) const { return lanes(m_i4_w[blk], m_i4_z[blk]); }

      Twiddle inv_2(size_t blk) const { return lanes(m_i2_w[blk], m_i2_z[blk]); }

      Twiddle basemul(size_t blk) const { return lanes(m_bm_w[blk], m_bm_z[blk]); }

      Twiddle barrett() const { return splat(m_barrett); }

      Twiddle scale() const { return splat(m_scale); }

      // Public for MSVC constexpr compatibility, use ::create
      constexpr Tables() = default;

   private:
      static Twiddle splat(ScalarTwiddle t) { return {SIMD_8x16::splat(t.w), SIMD_8x16::splat(t.z)}; }

      static Twiddle lanes(const Lanes& w, const Lanes& z) {
         return {SIMD_8x16::load(w.data()), SIMD_8x16::load(z.data())};
      }

      std::array<ScalarTwiddle, 127> m_fwd{};
      std::array<ScalarTwiddle, 127> m_inv{};
      std::array<Lanes, 16> m_f4_w{};
      std::array<Lanes, 16> m_f4_z{};
      std::array<Lanes, 16> m_f2_w{};
      std::array<Lanes, 16> m_f2_z{};
      std::array<Lanes, 16> m_i4_w{};
      std::array<Lanes, 16> m_i4_z{};
      std::array<Lanes, 16> m_i2_w{};
      std::array<Lanes, 16> m_i2_z{};
      std::array<Lanes, 16> m_bm_w{};
      std::array<Lanes, 16> m_bm_z{};
      ScalarTwiddle m_barrett{};
      ScalarTwiddle m_scale{};
};

constexpr Tables TABLES = Tables::create();

constexpr uint16_t Q_U16 = static_cast<uint16_t>(MlKemConstants::Q);

BOTAN_FORCE_INLINE SIMD_8x16 reduce(SIMD_8x16 a) {
   const Twiddle bar = TABLES.barrett();
   return a.mul_const(bar.w, bar.z, Q_U16);
}

BOTAN_FORCE_INLINE void ct_butterfly(SIMD_8x16& a, SIMD_8x16& b, const Twiddle& tw) {
   const auto t = b.mul_const(tw.w, tw.z, Q_U16);
   b = a - t;
   a = a + t;
}

BOTAN_FORCE_INLINE void gs_butterfly(SIMD_8x16& a, SIMD_8x16& b, const Twiddle& tw) {
   const auto hi = a - b;
   a = a + b;
   b = hi.mul_const(tw.w, tw.z, Q_U16);
}

/// Fuse two wide forward Cooley-Tukey layers (strides h and h/2) in a 4-register tile
template <size_t H>
BOTAN_FORCE_INLINE void forward_pair(int16_t* c) {
   constexpr size_t g = 256 / (2 * H);
   constexpr size_t base = g - 1;

   for(size_t j = 0; j < g; ++j) {
      const Twiddle tw_hi = TABLES.fwd(base + j);
      const Twiddle tw_lo0 = TABLES.fwd(base + g + 2 * j);
      const Twiddle tw_lo1 = TABLES.fwd(base + g + 2 * j + 1);

      for(size_t k = 0; k < H / 2; k += 8) {
         int16_t* a = c + j * (2 * H) + k;
         auto x = SIMD_8x16::load(a);
         auto y = SIMD_8x16::load(a + H / 2);
         auto u = SIMD_8x16::load(a + H);
         auto v = SIMD_8x16::load(a + H + H / 2);

         ct_butterfly(x, u, tw_hi);
         ct_butterfly(y, v, tw_hi);
         ct_butterfly(x, y, tw_lo0);
         ct_butterfly(u, v, tw_lo1);

         x.store(a);
         y.store(a + H / 2);
         u.store(a + H);
         v.store(a + H + H / 2);
      }
   }
}

/// Fuse two wide inverse Gentleman-Sande layers (strides H/2 and H) in a 4-register tile
template <size_t H>
BOTAN_FORCE_INLINE void inverse_pair(int16_t* c) {
   constexpr size_t g = 256 / (2 * H);
   constexpr size_t base = g - 1;
   constexpr bool fold_lo_right = (H == 32);
   constexpr bool fold_hi_both = (H == 32);
   constexpr bool final_scale = (H == 128);
   const Twiddle scale = TABLES.scale();

   for(size_t j = 0; j < g; ++j) {
      const Twiddle tw_lo0 = TABLES.inv(base + g + 2 * j);
      const Twiddle tw_lo1 = TABLES.inv(base + g + 2 * j + 1);
      const Twiddle tw_hi = TABLES.inv(base + j);

      for(size_t k = 0; k < H / 2; k += 8) {
         int16_t* a = c + j * (2 * H) + k;
         auto x = SIMD_8x16::load(a);
         auto y = SIMD_8x16::load(a + H / 2);
         auto u = SIMD_8x16::load(a + H);
         auto v = SIMD_8x16::load(a + H + H / 2);

         if constexpr(fold_lo_right) {
            y = reduce(y);
            v = reduce(v);
         }
         gs_butterfly(x, y, tw_lo0);
         gs_butterfly(u, v, tw_lo1);

         if constexpr(fold_hi_both) {
            x = reduce(x);
            y = reduce(y);
            u = reduce(u);
            v = reduce(v);
         }
         gs_butterfly(x, u, tw_hi);
         gs_butterfly(y, v, tw_hi);

         if constexpr(final_scale) {
            x = x.mul_const(scale.w, scale.z, Q_U16).canonicalize(Q_U16);
            y = y.mul_const(scale.w, scale.z, Q_U16).canonicalize(Q_U16);
            u = u.mul_const(scale.w, scale.z, Q_U16).canonicalize(Q_U16);
            v = v.mul_const(scale.w, scale.z, Q_U16).canonicalize(Q_U16);
         }

         x.store(a);
         y.store(a + H / 2);
         u.store(a + H);
         v.store(a + H + H / 2);
      }
   }
}

}  // namespace

/*
 * Forward FIPS 203 NTT in standard bit-reversed order.
 *
 * Starting from inputs in (-q, q), each Cooley-Tukey layer adds at most q in
 * magnitude because mul_const() reduces the right arm into (-q, q). All seven
 * layers therefore stay strictly below 8q < 2^15 with no intermediate folds,
 * followed by one Barrett fold and canonicalization into [0, q).
 */
void ntt(std::span<int16_t, 256> p) {
   int16_t* c = p.data();

   forward_pair<128>(c);
   forward_pair<32>(c);

   // Bottom three layers (strides 8, 4, 2) stay in two vector registers per 16-element block
   for(size_t blk = 0; blk < 16; ++blk) {
      int16_t* cb = c + 16 * blk;
      auto x = SIMD_8x16::load(cb);
      auto y = SIMD_8x16::load(cb + 8);

      ct_butterfly(x, y, TABLES.fwd(15 + blk));
      SIMD_8x16::unpair_64(x, y);
      ct_butterfly(x, y, TABLES.fwd_4(blk));
      SIMD_8x16::transpose_32(x, y);
      ct_butterfly(x, y, TABLES.fwd_2(blk));

      x = reduce(x).canonicalize(Q_U16);
      y = reduce(y).canonicalize(Q_U16);

      SIMD_8x16::pair_32(x, y);
      x.store(cb);
      y.store(cb + 8);
   }
}

/*
 * Inverse FIPS 203 NTT in standard bit-reversed order, leaving outputs in
 * [0, q) scaled by R = 2^16 mod q.
 *
 * Range invariant starting from inputs in (-q, q): each Gentleman-Sande layer
 * adds its two inputs on the left arm and reduces the difference on the right
 * arm back into (-q, q) via mul_const().
 * - Strides 2, 4, 8 grow worst-case magnitudes to < 2q, < 4q, < 8q (26,632 < 2^15).
 * - Stride 16 folds only its right input into (-q, q), keeping both sum and
 *   difference below 8q + q = 9q (29,961 < 2^15) instead of 16q.
 * - Stride 32 folds both inputs into (-q, q), resetting the layer peak to < 2q.
 * - Strides 64 and 128 grow to < 4q and < 8q (< 2^15), and the final scaling
 *   by 128^-1 * R mod q and canonicalization into [0, q) are folded into stride 128.
 */
void inverse_ntt(std::span<int16_t, 256> p) {
   int16_t* c = p.data();

   // Bottom three layers (strides 2, 4, 8) stay in two vector registers per 16-element block
   for(size_t blk = 0; blk < 16; ++blk) {
      int16_t* cb = c + 16 * blk;
      auto x = SIMD_8x16::load(cb);
      auto y = SIMD_8x16::load(cb + 8);

      SIMD_8x16::unpair_32(x, y);
      gs_butterfly(x, y, TABLES.inv_2(blk));
      SIMD_8x16::transpose_32(x, y);
      gs_butterfly(x, y, TABLES.inv_4(blk));
      SIMD_8x16::pair_64(x, y);
      gs_butterfly(x, y, TABLES.inv(15 + blk));

      x.store(cb);
      y.store(cb + 8);
   }

   inverse_pair<32>(c);
   inverse_pair<128>(c);
}

/*
 * FIPS 203 BaseCaseMultiply across 128 quadratic bins:
 *   r0 = (a0 * b0 + a1 * b1 * gamma) * R^-1 mod q
 *   r1 = (a0 * b1 + a1 * b0) * R^-1 mod q
 *
 * Deinterleaves 8 pairs with vld2q_s16, pre-multiplies a1 by gamma with
 * mul_const(), and computes each 2-term sum in a single widened 32-bit
 * Montgomery reduction before canonicalizing into [0, q) and storing with
 * vst2q_s16.
 */
void poly_pointwise_montgomery(std::span<int16_t, 256> result,
                               std::span<const int16_t, 256> lhs,
                               std::span<const int16_t, 256> rhs) {
   constexpr int16_t q = MlKemConstants::Q;
   constexpr int16_t qinv = MlKemPolyTraits::q_inverse();

   for(size_t blk = 0; blk < 16; ++blk) {
      const auto [xe, xo] = load_even_odd(lhs.data() + 16 * blk);
      const auto [ye, yo] = load_even_odd(rhs.data() + 16 * blk);

      const Twiddle gamma = TABLES.basemul(blk);
      const auto high = xo.mul_const(gamma.w, gamma.z, Q_U16);

      const auto even = SIMD_8x16::mont_dot(xe, high, ye, yo, qinv, q).canonicalize(Q_U16);
      const auto odd = SIMD_8x16::mont_dot(xe, xo, yo, ye, qinv, q).canonicalize(Q_U16);

      SIMD_8x16::store_pair(result.data() + 16 * blk, even, odd);
   }
}

}  // namespace Botan::ML_KEM_NEON
