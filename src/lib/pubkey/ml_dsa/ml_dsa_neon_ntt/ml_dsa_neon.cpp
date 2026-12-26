/*
 * (C) 2026 Neal Kettler, Akrigen
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#include <botan/internal/ml_dsa_neon.h>

#include <botan/compiler.h>
#include <botan/internal/ml_dsa_polynomial.h>
#include <arm_neon.h>
#include <array>

namespace Botan::ML_DSA_NEON {

namespace {

// NOLINTBEGIN(portability-simd-intrinsics)

/**
 * Local signed 4x32-bit NEON wrapper for ML-DSA polynomial arithmetic.
 * Separate from Botan::SIMD_4x32 (which models unsigned lanes) because the
 * NTT and Montgomery kernels rely on signed rounding-high multiply
 * (vqrdmulhq_s32), signed halving subtract (vhsubq_s32), and lane permutes.
 */
class SIMD_4x32 final {
   public:
      using native_type = int32x4_t;

      SIMD_4x32(const SIMD_4x32&) = default;
      SIMD_4x32& operator=(const SIMD_4x32&) = default;
      SIMD_4x32(SIMD_4x32&&) = default;
      SIMD_4x32& operator=(SIMD_4x32&&) = default;
      ~SIMD_4x32() = default;

      explicit SIMD_4x32(native_type x) : m_simd(x) {}

      static SIMD_4x32 splat(int32_t v) { return SIMD_4x32(vdupq_n_s32(v)); }

      static SIMD_4x32 load(const int32_t in[]) { return SIMD_4x32(vld1q_s32(in)); }

      void store(int32_t out[]) const { vst1q_s32(out, m_simd); }

      SIMD_4x32 operator+(const SIMD_4x32& o) const { return SIMD_4x32(vaddq_s32(m_simd, o.m_simd)); }

      SIMD_4x32 operator-(const SIMD_4x32& o) const { return SIMD_4x32(vsubq_s32(m_simd, o.m_simd)); }

      /// Signed Barrett-style multiplication: x * w - round(x * z / 2^31) * q
      SIMD_4x32 mul_const(const SIMD_4x32& w, const SIMD_4x32& z, uint32_t q) const {
         const int32x4_t t = vqrdmulhq_s32(m_simd, z.m_simd);
         const uint32x4_t prod = vmulq_u32(vreinterpretq_u32_s32(m_simd), vreinterpretq_u32_s32(w.m_simd));
         return SIMD_4x32(vreinterpretq_s32_u32(vmlsq_u32(prod, vreinterpretq_u32_s32(t), vdupq_n_u32(q))));
      }

      /// Maps signed residues in (-q, q) into canonical [0, q)
      SIMD_4x32 canonicalize(uint32_t q) const {
         const uint32x4_t u = vreinterpretq_u32_s32(m_simd);
         return SIMD_4x32(vreinterpretq_s32_u32(vminq_u32(u, vaddq_u32(u, vdupq_n_u32(q)))));
      }

      /// Signed Montgomery multiplication: x * y * 2^-32 mod q in (-q, q)
      static SIMD_4x32 mont_mul(SIMD_4x32 x, SIMD_4x32 y, uint32_t qinv, int32_t q) {
         const uint32x4_t xy = vmulq_u32(vreinterpretq_u32_s32(x.m_simd), vreinterpretq_u32_s32(y.m_simd));
         const int32x4_t m = vreinterpretq_s32_u32(vmulq_u32(xy, vdupq_n_u32(qinv)));
         return SIMD_4x32(vhsubq_s32(vqrdmulhq_s32(x.m_simd, y.m_simd), vqrdmulhq_s32(m, vdupq_n_s32(q))));
      }

      /// Deinterleave 64-bit halves (distance 4 -> 2): {0..3}, {4..7} -> {0,1, 4,5}, {2,3, 6,7}
      static void unpair_64(SIMD_4x32& a, SIMD_4x32& b) {
         const int64x2_t x = vreinterpretq_s64_s32(a.m_simd);
         const int64x2_t y = vreinterpretq_s64_s32(b.m_simd);
         a = SIMD_4x32(vreinterpretq_s32_s64(vuzp1q_s64(x, y)));
         b = SIMD_4x32(vreinterpretq_s32_s64(vuzp2q_s64(x, y)));
      }

      /// Reinterleave 64-bit halves (distance 2 -> 4): {0,1, 4,5}, {2,3, 6,7} -> {0..3}, {4..7}
      static void pair_64(SIMD_4x32& a, SIMD_4x32& b) {
         const int64x2_t x = vreinterpretq_s64_s32(a.m_simd);
         const int64x2_t y = vreinterpretq_s64_s32(b.m_simd);
         a = SIMD_4x32(vreinterpretq_s32_s64(vzip1q_s64(x, y)));
         b = SIMD_4x32(vreinterpretq_s32_s64(vzip2q_s64(x, y)));
      }

      /// Deinterleave 32-bit lanes (contiguous distance 4 -> 1): {0..3}, {4..7} -> {0,2, 4,6}, {1,3, 5,7}
      static void unpair_32(SIMD_4x32& a, SIMD_4x32& b) {
         const int32x4_t x = a.m_simd;
         const int32x4_t y = b.m_simd;
         a = SIMD_4x32(vuzp1q_s32(x, y));
         b = SIMD_4x32(vuzp2q_s32(x, y));
      }

      /// Reinterleave 32-bit lanes (distance 1 -> contiguous distance 4): {0,2, 4,6}, {1,3, 5,7} -> {0..3}, {4..7}
      static void pair_32(SIMD_4x32& a, SIMD_4x32& b) {
         const int32x4_t x = a.m_simd;
         const int32x4_t y = b.m_simd;
         a = SIMD_4x32(vzip1q_s32(x, y));
         b = SIMD_4x32(vzip2q_s32(x, y));
      }

      /// Transpose 32-bit lanes between registers (distance 2 <-> 1):
      /// {0,1, 4,5}, {2,3, 6,7} <-> {0,2, 4,6}, {1,3, 5,7}
      static void transpose_32(SIMD_4x32& a, SIMD_4x32& b) {
         const int32x4_t x = a.m_simd;
         const int32x4_t y = b.m_simd;
         a = SIMD_4x32(vtrn1q_s32(x, y));
         b = SIMD_4x32(vtrn2q_s32(x, y));
      }

   private:
      native_type m_simd;
};

// NOLINTEND(portability-simd-intrinsics)

/// A centered multiplier w in [-q/2, q/2] together with round(w * 2^31 / q)
struct Twiddle {
      SIMD_4x32 w;
      SIMD_4x32 z;
};

struct ScalarTwiddle {
      int32_t w = 0;
      int32_t z = 0;
};

using Lanes = std::array<int32_t, 4>;

/**
 * Precomputed centered twiddles and 31-bit Barrett reciprocals in the exact
 * lane orders consumed by the NEON kernels.
 *
 * Unlike MlDsaPolyTraits::zeta_table() (which carries a Montgomery factor R),
 * mul_const() multiplies directly by a centered w in (-q/2, q/2) using
 * vqrdmulhq_s32 with z = round(w * 2^31 / q), leaving the residual in (-q, q).
 */
class Tables final {
   public:
      static consteval Tables create() {
         constexpr int64_t q = MlDsaConstants::Q;

         const auto center = [](int64_t x) -> int32_t {
            int64_t r = x % q;
            if(r < 0) {
               r += q;
            }
            if(r > q / 2) {
               r -= q;
            }
            return static_cast<int32_t>(r);
         };

         const auto make_tw = [&](int64_t x) -> ScalarTwiddle {
            const int32_t w = center(x);
            const int64_t num = static_cast<int64_t>(w) * (int64_t(1) << 31);
            const int64_t z = (num >= 0) ? ((num + q / 2) / q) : -((-num + q / 2) / q);
            return {w, static_cast<int32_t>(z)};
         };

         // Strip the Montgomery factor R = 2^32 mod q from MlDsaPolyTraits::zeta_table()
         const auto from_mont = [](int32_t a) -> int64_t {
            const uint32_t u = static_cast<uint32_t>(a) * static_cast<uint32_t>(MlDsaPolyTraits::q_inverse());
            const int32_t u32 = static_cast<int32_t>(u);
            return (static_cast<int64_t>(a) - static_cast<int64_t>(u32) * q) >> 32;
         };

         Tables t;
         const auto& zetas = MlDsaPolyTraits::zeta_table();

         for(size_t i = 0; i < 255; ++i) {
            t.m_fwd[i] = make_tw(from_mont(zetas[i + 1]));
         }

         // Inverse table reads each level block backwards and negated to match (a - b) * (-zeta)
         size_t pos = 0;
         for(size_t level = 0; level < 8; ++level) {
            const size_t g = size_t(1) << level;
            for(size_t j = 0; j < g; ++j) {
               const ScalarTwiddle fw = t.m_fwd[(2 * g - 2) - j];
               t.m_inv[pos++] = {-fw.w, -fw.z};
            }
         }

         // Expanded vector tables for the short-stride bottom layers (h = 2 and h = 1)
         for(size_t blk = 0; blk < 32; ++blk) {
            for(size_t l = 0; l < 4; ++l) {
               const size_t k = 4 * blk + l;
               t.m_f2_w[blk][l] = t.m_fwd[63 + k / 2].w;
               t.m_f2_z[blk][l] = t.m_fwd[63 + k / 2].z;
               t.m_f1_w[blk][l] = t.m_fwd[127 + k].w;
               t.m_f1_z[blk][l] = t.m_fwd[127 + k].z;

               t.m_i2_w[blk][l] = t.m_inv[63 + k / 2].w;
               t.m_i2_z[blk][l] = t.m_inv[63 + k / 2].z;
               t.m_i1_w[blk][l] = t.m_inv[127 + k].w;
               t.m_i1_z[blk][l] = t.m_inv[127 + k].z;
            }
         }

         t.m_barrett = make_tw(1);
         // Inverse scaling f * R mod q = 256^-1 * 2^32 mod 8380417 = 16382
         t.m_scale = make_tw((static_cast<int64_t>(MlDsaConstants::F) * (int64_t(1) << 32)) % q);

         return t;
      }

      Twiddle fwd(size_t idx) const { return splat(m_fwd[idx]); }

      Twiddle inv(size_t idx) const { return splat(m_inv[idx]); }

      Twiddle fwd_2(size_t blk) const { return lanes(m_f2_w[blk], m_f2_z[blk]); }

      Twiddle fwd_1(size_t blk) const { return lanes(m_f1_w[blk], m_f1_z[blk]); }

      Twiddle inv_2(size_t blk) const { return lanes(m_i2_w[blk], m_i2_z[blk]); }

      Twiddle inv_1(size_t blk) const { return lanes(m_i1_w[blk], m_i1_z[blk]); }

      Twiddle barrett() const { return splat(m_barrett); }

      Twiddle scale() const { return splat(m_scale); }

      // Public for MSVC constexpr compatibility, use ::create
      constexpr Tables() = default;

   private:
      static Twiddle splat(ScalarTwiddle t) { return {SIMD_4x32::splat(t.w), SIMD_4x32::splat(t.z)}; }

      static Twiddle lanes(const Lanes& w, const Lanes& z) {
         return {SIMD_4x32::load(w.data()), SIMD_4x32::load(z.data())};
      }

      std::array<ScalarTwiddle, 255> m_fwd{};
      std::array<ScalarTwiddle, 255> m_inv{};
      std::array<Lanes, 32> m_f2_w{};
      std::array<Lanes, 32> m_f2_z{};
      std::array<Lanes, 32> m_f1_w{};
      std::array<Lanes, 32> m_f1_z{};
      std::array<Lanes, 32> m_i2_w{};
      std::array<Lanes, 32> m_i2_z{};
      std::array<Lanes, 32> m_i1_w{};
      std::array<Lanes, 32> m_i1_z{};
      ScalarTwiddle m_barrett{};
      ScalarTwiddle m_scale{};
};

constexpr Tables TABLES = Tables::create();

constexpr uint32_t Q_U32 = static_cast<uint32_t>(MlDsaConstants::Q);

BOTAN_FORCE_INLINE SIMD_4x32 reduce(SIMD_4x32 a) {
   const Twiddle bar = TABLES.barrett();
   return a.mul_const(bar.w, bar.z, Q_U32);
}

BOTAN_FORCE_INLINE void ct_butterfly(SIMD_4x32& a, SIMD_4x32& b, const Twiddle& tw) {
   const auto t = b.mul_const(tw.w, tw.z, Q_U32);
   b = a - t;
   a = a + t;
}

BOTAN_FORCE_INLINE void gs_butterfly(SIMD_4x32& a, SIMD_4x32& b, const Twiddle& tw) {
   const auto hi = a - b;
   a = a + b;
   b = hi.mul_const(tw.w, tw.z, Q_U32);
}

/// Fuse two wide forward Cooley-Tukey layers (strides H and H/2) in a 4-register tile
template <size_t H>
BOTAN_FORCE_INLINE void forward_pair(int32_t* c) {
   constexpr size_t g = 256 / (2 * H);
   constexpr size_t base = g - 1;

   for(size_t j = 0; j < g; ++j) {
      const Twiddle tw_hi = TABLES.fwd(base + j);
      const Twiddle tw_lo0 = TABLES.fwd(base + g + 2 * j);
      const Twiddle tw_lo1 = TABLES.fwd(base + g + 2 * j + 1);

      for(size_t k = 0; k < H / 2; k += 4) {
         int32_t* a = c + j * (2 * H) + k;
         auto x = SIMD_4x32::load(a);
         auto y = SIMD_4x32::load(a + H / 2);
         auto u = SIMD_4x32::load(a + H);
         auto v = SIMD_4x32::load(a + H + H / 2);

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
BOTAN_FORCE_INLINE void inverse_pair(int32_t* c) {
   constexpr size_t g = 256 / (2 * H);
   constexpr size_t base = g - 1;

   for(size_t j = 0; j < g; ++j) {
      const Twiddle tw_lo0 = TABLES.inv(base + g + 2 * j);
      const Twiddle tw_lo1 = TABLES.inv(base + g + 2 * j + 1);
      const Twiddle tw_hi = TABLES.inv(base + j);

      for(size_t k = 0; k < H / 2; k += 4) {
         int32_t* a = c + j * (2 * H) + k;
         auto x = SIMD_4x32::load(a);
         auto y = SIMD_4x32::load(a + H / 2);
         auto u = SIMD_4x32::load(a + H);
         auto v = SIMD_4x32::load(a + H + H / 2);

         gs_butterfly(x, y, tw_lo0);
         gs_butterfly(u, v, tw_lo1);
         gs_butterfly(x, u, tw_hi);
         gs_butterfly(y, v, tw_hi);

         x.store(a);
         y.store(a + H / 2);
         u.store(a + H);
         v.store(a + H + H / 2);
      }
   }
}

}  // namespace

/*
 * Forward FIPS 204 NTT in standard bit-reversed order, leaving outputs in (-q, q).
 *
 * Starting from inputs in (-q, q), each Cooley-Tukey layer adds at most q in
 * magnitude because mul_const() reduces the right arm into (-q, q). All eight
 * layers therefore stay strictly below 9q = 75,423,753 << 2^31 with zero
 * intermediate reductions, followed by one final Barrett fold into (-q, q).
 */
void ntt(std::span<int32_t, 256> p) {
   int32_t* c = p.data();

   // Top layer (stride 128)
   const Twiddle tw_top = TABLES.fwd(0);
   for(size_t k = 0; k < 128; k += 4) {
      auto x = SIMD_4x32::load(c + k);
      auto y = SIMD_4x32::load(c + k + 128);
      ct_butterfly(x, y, tw_top);
      x.store(c + k);
      y.store(c + k + 128);
   }

   forward_pair<64>(c);
   forward_pair<16>(c);

   // Bottom three layers (strides 4, 2, 1) stay in two vector registers per 8-element block
   for(size_t blk = 0; blk < 32; ++blk) {
      int32_t* cb = c + 8 * blk;
      auto x = SIMD_4x32::load(cb);
      auto y = SIMD_4x32::load(cb + 4);

      ct_butterfly(x, y, TABLES.fwd(31 + blk));
      SIMD_4x32::unpair_64(x, y);
      ct_butterfly(x, y, TABLES.fwd_2(blk));
      SIMD_4x32::transpose_32(x, y);
      ct_butterfly(x, y, TABLES.fwd_1(blk));

      x = reduce(x);
      y = reduce(y);

      SIMD_4x32::pair_32(x, y);
      x.store(cb);
      y.store(cb + 4);
   }
}

/*
 * Inverse FIPS 204 NTT in standard bit-reversed order, leaving outputs in
 * [0, q) scaled by R = 2^32 mod q.
 *
 * Range invariant starting from inputs in (-q, q): each Gentleman-Sande layer
 * adds its two inputs on the left arm and reduces the difference on the right
 * arm back into (-q, q) via mul_const(). Worst-case magnitudes at most double
 * per layer across all eight layers:
 *   < 2q, < 4q, < 8q, < 16q, < 32q, < 64q, < 128q, < 256q.
 * Since 256q = 2,145,386,752 < 2^31 = 2,147,483,648, all eight layers fit in
 * signed int32_t with zero intermediate reductions. The final scaling by
 * 256^-1 * R mod q and canonicalization into [0, q) are folded into stride 128.
 */
void inverse_ntt(std::span<int32_t, 256> p) {
   int32_t* c = p.data();

   // Bottom three layers (strides 1, 2, 4) stay in two vector registers per 8-element block
   for(size_t blk = 0; blk < 32; ++blk) {
      int32_t* cb = c + 8 * blk;
      auto x = SIMD_4x32::load(cb);
      auto y = SIMD_4x32::load(cb + 4);

      SIMD_4x32::unpair_32(x, y);
      gs_butterfly(x, y, TABLES.inv_1(blk));
      SIMD_4x32::transpose_32(x, y);
      gs_butterfly(x, y, TABLES.inv_2(blk));
      SIMD_4x32::pair_64(x, y);
      gs_butterfly(x, y, TABLES.inv(31 + blk));

      x.store(cb);
      y.store(cb + 4);
   }

   inverse_pair<16>(c);
   inverse_pair<64>(c);

   // Top layer (stride 128) with fused inverse scaling and canonicalization into [0, q)
   const Twiddle tw_top = TABLES.inv(0);
   const Twiddle scale = TABLES.scale();
   for(size_t k = 0; k < 128; k += 4) {
      auto x = SIMD_4x32::load(c + k);
      auto y = SIMD_4x32::load(c + k + 128);
      gs_butterfly(x, y, tw_top);
      x = x.mul_const(scale.w, scale.z, Q_U32).canonicalize(Q_U32);
      y = y.mul_const(scale.w, scale.z, Q_U32).canonicalize(Q_U32);
      x.store(c + k);
      y.store(c + k + 128);
   }
}

/*
 * Pointwise Montgomery multiplication in NTT domain:
 *   result[i] = lhs[i] * rhs[i] * R^-1 mod q in (-q, q)
 */
void poly_pointwise_montgomery(std::span<int32_t, 256> result,
                               std::span<const int32_t, 256> lhs,
                               std::span<const int32_t, 256> rhs) {
   constexpr int32_t q = MlDsaConstants::Q;
   constexpr uint32_t qinv = static_cast<uint32_t>(MlDsaPolyTraits::q_inverse());

   int32_t* out = result.data();
   const int32_t* a = lhs.data();
   const int32_t* b = rhs.data();

   for(size_t i = 0; i < 256; i += 16) {
      const auto r0 = SIMD_4x32::mont_mul(SIMD_4x32::load(a + i), SIMD_4x32::load(b + i), qinv, q);
      const auto r1 = SIMD_4x32::mont_mul(SIMD_4x32::load(a + i + 4), SIMD_4x32::load(b + i + 4), qinv, q);
      const auto r2 = SIMD_4x32::mont_mul(SIMD_4x32::load(a + i + 8), SIMD_4x32::load(b + i + 8), qinv, q);
      const auto r3 = SIMD_4x32::mont_mul(SIMD_4x32::load(a + i + 12), SIMD_4x32::load(b + i + 12), qinv, q);
      r0.store(out + i);
      r1.store(out + i + 4);
      r2.store(out + i + 8);
      r3.store(out + i + 12);
   }
}

}  // namespace Botan::ML_DSA_NEON
