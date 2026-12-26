/*
 * ML-KEM polynomial arithmetic using AArch64 NEON
 * (C) 2026 Neal Kettler
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#include <botan/internal/ml_kem_neon.h>

// clang-format off
// NOLINTBEGIN(portability-simd-intrinsics,modernize-*,cppcoreguidelines-*,readability-*,bugprone-*,hicpp-*)
/* ccalc signed NTT primitives v1 {"checksum":"3af1b516e073235feaf48a7f25b66fd4f9ee0c89d0141f06a8c3329cb47422f0","linkage":"static inline","names":["mlkem_ntt","mlkem_inv_ntt","mlkem_pointwise"],"prefix":"mlkem","simd":"intrinsics"}
 * 256 signed coefficients, q=3329. Transforms are in-place on (-q,q).
 * Forward in bit-reversed order returns [0,q). Inverse returns [0,q)
 * scaled by R, where R = 2^16. Pointwise accepts (-q,q] and
 * writes a disjoint result in [0,q) scaled by 1/R.
 * No input-dependent addresses or control flow. */
#include <stdint.h>
typedef int16_t mlkem_cc_s;
typedef int32_t mlkem_cc_d;
typedef struct { mlkem_cc_s w, z; } mlkem_cc_tw;
static const mlkem_cc_tw mlkem_cc_forward[] = {
    {-1600, -15749},
    {-749, -7373},
    {-40, -394},
    {-687, -6762},
    {630, 6201},
    {-1432, -14095},
    {848, 8347},
    {1062, 10453},
    {-1410, -13879},
    {193, 1900},
    {797, 7845},
    {-543, -5345},
    {-69, -679},
    {569, 5601},
    {-1583, -15582},
    {296, 2914},
    {-882, -8682},
    {1339, 13180},
    {1476, 14529},
    {-283, -2786},
    {56, 551},
    {-1089, -10719},
    {1333, 13121},
    {1426, 14036},
    {-1235, -12156},
    {535, 5266},
    {-447, -4400},
    {-936, -9213},
    {-450, -4429},
    {-1355, -13338},
    {821, 8081},
    {289, 2845},
    {331, 3258},
    {-76, -748},
    {-1573, -15483},
    {1197, 11782},
    {-1025, -10089},
    {-1052, -10355},
    {-1274, -12540},
    {650, 6398},
    {-1352, -13308},
    {-816, -8032},
    {632, 6221},
    {-464, -4567},
    {33, 325},
    {1320, 12993},
    {-1414, -13918},
    {-1010, -9942},
    {1435, 14125},
    {807, 7943},
    {452, 4449},
    {1438, 14155},
    {-461, -4538},
    {1534, 15099},
    {-927, -9125},
    {-682, -6713},
    {-712, -7008},
    {1481, 14578},
    {648, 6378},
    {-855, -8416},
    {-219, -2156},
    {1227, 12078},
    {910, 8957},
    {17, 167},
    {-568, -5591},
    {583, 5739},
    {-680, -6693},
    {1637, 16113},
    {723, 7117},
    {-1041, -10247},
    {1100, 10828},
    {1409, 13869},
    {-667, -6565},
    {-48, -472},
    {233, 2293},
    {756, 7441},
    {-1173, -11546},
    {-314, -3091},
    {-279, -2746},
    {-1626, -16005},
    {1651, 16251},
    {-540, -5315},
    {-1540, -15159},
    {-1482, -14588},
    {952, 9371},
    {1461, 14381},
    {-642, -6319},
    {939, 9243},
    {-1021, -10050},
    {-892, -8780},
    {-941, -9262},
    {733, 7215},
    {-992, -9764},
    {268, 2638},
    {641, 6309},
    {1584, 15592},
    {-1031, -10148},
    {-1292, -12717},
    {-109, -1073},
    {375, 3691},
    {-780, -7678},
    {-1239, -12196},
    {1645, 16192},
    {1063, 10463},
    {319, 3140},
    {-556, -5473},
    {757, 7451},
    {-1230, -12107},
    {561, 5522},
    {-863, -8495},
    {-735, -7235},
    {-525, -5168},
    {1092, 10749},
    {403, 3967},
    {1026, 10099},
    {1143, 11251},
    {-1179, -11605},
    {-554, -5453},
    {886, 8721},
    {-1607, -15818},
    {1212, 11930},
    {-1455, -14322},
    {1029, 10129},
    {-1219, -11999},
    {-394, -3878},
    {885, 8711},
    {-1175, -11566}
};
static const mlkem_cc_tw mlkem_cc_inverse[] = {
    {1600, 15749},
    {40, 394},
    {749, 7373},
    {-848, -8347},
    {1432, 14095},
    {-630, -6201},
    {687, 6762},
    {1583, 15582},
    {-569, -5601},
    {69, 679},
    {543, 5345},
    {-797, -7845},
    {-193, -1900},
    {1410, 13879},
    {-1062, -10453},
    {-821, -8081},
    {1355, 13338},
    {450, 4429},
    {936, 9213},
    {447, 4400},
    {-535, -5266},
    {1235, 12156},
    {-1426, -14036},
    {-1333, -13121},
    {1089, 10719},
    {-56, -551},
    {283, 2786},
    {-1476, -14529},
    {-1339, -13180},
    {882, 8682},
    {-296, -2914},
    {-910, -8957},
    {-1227, -12078},
    {219, 2156},
    {855, 8416},
    {-648, -6378},
    {-1481, -14578},
    {712, 7008},
    {682, 6713},
    {927, 9125},
    {-1534, -15099},
    {461, 4538},
    {-1438, -14155},
    {-452, -4449},
    {-807, -7943},
    {-1435, -14125},
    {1010, 9942},
    {1414, 13918},
    {-1320, -12993},
    {-33, -325},
    {464, 4567},
    {-632, -6221},
    {816, 8032},
    {1352, 13308},
    {-650, -6398},
    {1274, 12540},
    {1052, 10355},
    {1025, 10089},
    {-1197, -11782},
    {1573, 15483},
    {76, 748},
    {-331, -3258},
    {-289, -2845},
    {1175, 11566},
    {-885, -8711},
    {394, 3878},
    {1219, 11999},
    {-1029, -10129},
    {1455, 14322},
    {-1212, -11930},
    {1607, 15818},
    {-886, -8721},
    {554, 5453},
    {1179, 11605},
    {-1143, -11251},
    {-1026, -10099},
    {-403, -3967},
    {-1092, -10749},
    {525, 5168},
    {735, 7235},
    {863, 8495},
    {-561, -5522},
    {1230, 12107},
    {-757, -7451},
    {556, 5473},
    {-319, -3140},
    {-1063, -10463},
    {-1645, -16192},
    {1239, 12196},
    {780, 7678},
    {-375, -3691},
    {109, 1073},
    {1292, 12717},
    {1031, 10148},
    {-1584, -15592},
    {-641, -6309},
    {-268, -2638},
    {992, 9764},
    {-733, -7215},
    {941, 9262},
    {892, 8780},
    {1021, 10050},
    {-939, -9243},
    {642, 6319},
    {-1461, -14381},
    {-952, -9371},
    {1482, 14588},
    {1540, 15159},
    {540, 5315},
    {-1651, -16251},
    {1626, 16005},
    {279, 2746},
    {314, 3091},
    {1173, 11546},
    {-756, -7441},
    {-233, -2293},
    {48, 472},
    {667, 6565},
    {-1409, -13869},
    {-1100, -10828},
    {1041, 10247},
    {-723, -7117},
    {-1637, -16113},
    {680, 6693},
    {-583, -5739},
    {568, 5591},
    {-17, -167}
};
#if 2 == 2
static const mlkem_cc_s mlkem_cc_gamma_w[] = { 17, -17, -568, 568, 583, -583, -680, 680, 1637, -1637, 723, -723, -1041, 1041, 1100, -1100, 1409, -1409, -667, 667, -48, 48, 233, -233, 756, -756, -1173, 1173, -314, 314, -279, 279, -1626, 1626, 1651, -1651, -540, 540, -1540, 1540, -1482, 1482, 952, -952, 1461, -1461, -642, 642, 939, -939, -1021, 1021, -892, 892, -941, 941, 733, -733, -992, 992, 268, -268, 641, -641, 1584, -1584, -1031, 1031, -1292, 1292, -109, 109, 375, -375, -780, 780, -1239, 1239, 1645, -1645, 1063, -1063, 319, -319, -556, 556, 757, -757, -1230, 1230, 561, -561, -863, 863, -735, 735, -525, 525, 1092, -1092, 403, -403, 1026, -1026, 1143, -1143, -1179, 1179, -554, 554, 886, -886, -1607, 1607, 1212, -1212, -1455, 1455, 1029, -1029, -1219, 1219, -394, 394, 885, -885, -1175, 1175 };
static const mlkem_cc_s mlkem_cc_gamma_z[] = { 167, -167, -5591, 5591, 5739, -5739, -6693, 6693, 16113, -16113, 7117, -7117, -10247, 10247, 10828, -10828, 13869, -13869, -6565, 6565, -472, 472, 2293, -2293, 7441, -7441, -11546, 11546, -3091, 3091, -2746, 2746, -16005, 16005, 16251, -16251, -5315, 5315, -15159, 15159, -14588, 14588, 9371, -9371, 14381, -14381, -6319, 6319, 9243, -9243, -10050, 10050, -8780, 8780, -9262, 9262, 7215, -7215, -9764, 9764, 2638, -2638, 6309, -6309, 15592, -15592, -10148, 10148, -12717, 12717, -1073, 1073, 3691, -3691, -7678, 7678, -12196, 12196, 16192, -16192, 10463, -10463, 3140, -3140, -5473, 5473, 7451, -7451, -12107, 12107, 5522, -5522, -8495, 8495, -7235, 7235, -5168, 5168, 10749, -10749, 3967, -3967, 10099, -10099, 11251, -11251, -11605, 11605, -5453, 5453, 8721, -8721, -15818, 15818, 11930, -11930, -14322, 14322, 10129, -10129, -11999, 11999, -3878, 3878, 8711, -8711, -11566, 11566 };
#endif
static const mlkem_cc_tw mlkem_cc_bar = {1, 10};
static const mlkem_cc_tw mlkem_cc_scale = {512, 5040};
#if 1 && defined(__ARM_NEON) && defined(__aarch64__) && !defined(CC_NO_INTRINSICS)
#define mlkem_cc_NEON 1
#include <arm_neon.h>
typedef int16x8_t mlkem_cc_v;
static inline mlkem_cc_v mlkem_cc_load(const mlkem_cc_s *p) { return vld1q_s16(p); }
static inline void mlkem_cc_store(mlkem_cc_s *p, mlkem_cc_v v) { vst1q_s16(p,v); }
static inline mlkem_cc_v mlkem_cc_dup(mlkem_cc_s v) { return vdupq_n_s16(v); }
static inline mlkem_cc_v mlkem_cc_add(mlkem_cc_v x, mlkem_cc_v y) { return vaddq_s16(x,y); }
static inline mlkem_cc_v mlkem_cc_sub(mlkem_cc_v x, mlkem_cc_v y) { return vsubq_s16(x,y); }
static inline mlkem_cc_v mlkem_cc_fix(mlkem_cc_v x) {
    const uint16x8_t u=vreinterpretq_u16_s16(x);
    return vreinterpretq_s16_u16(vminq_u16(u,vaddq_u16(u,vdupq_n_u16(3329))));
}
static inline mlkem_cc_v mlkem_cc_low(mlkem_cc_v x, mlkem_cc_v y) {
    return vreinterpretq_s16_u16(vmulq_u16(vreinterpretq_u16_s16(x),vreinterpretq_u16_s16(y)));
}
static inline mlkem_cc_v mlkem_cc_twist(mlkem_cc_v x, mlkem_cc_v w, mlkem_cc_v z) {
    mlkem_cc_v t = vqrdmulhq_s16(x,z);
    return vreinterpretq_s16_u16(vmlsq_u16(vreinterpretq_u16_s16(mlkem_cc_low(x,w)),
        vreinterpretq_u16_s16(t), vdupq_n_u16(3329)));
}
#if 2 == 2
/* One Montgomery correction for a complete two-term dot product. */
static inline mlkem_cc_v mlkem_cc_dot(mlkem_cc_v x, mlkem_cc_v y, mlkem_cc_v u, mlkem_cc_v v) {
    int32x4_t lo=vmull_s16(vget_low_s16(x),vget_low_s16(u));
    int32x4_t hi=vmull_high_s16(x,u);
    lo=vmlal_s16(lo,vget_low_s16(y),vget_low_s16(v));
    hi=vmlal_high_s16(hi,y,v);
    const mlkem_cc_v m=mlkem_cc_low(vuzp1q_s16(vreinterpretq_s16_s32(lo),
                                      vreinterpretq_s16_s32(hi)),mlkem_cc_dup(-3327));
    lo=vmlsl_n_s16(lo,vget_low_s16(m),3329);
    hi=vmlsl_high_n_s16(hi,m,3329);
    return vuzp2q_s16(vreinterpretq_s16_s32(lo),vreinterpretq_s16_s32(hi));
}
#else
static inline mlkem_cc_v mlkem_cc_mul(mlkem_cc_v x, mlkem_cc_v y) {
    mlkem_cc_v m = mlkem_cc_low(mlkem_cc_low(x,y),mlkem_cc_dup(-3327));
    return vhsubq_s16(vqrdmulhq_s16(x,y),vqrdmulhq_s16(m,mlkem_cc_dup(3329)));
}
#endif
#else
#define mlkem_cc_NEON 0
#ifdef __cplusplus
#define mlkem_cc_cast(T,x) static_cast<T>(x)
#else
#define mlkem_cc_cast(T,x) ((T)(x))
#endif
typedef struct { mlkem_cc_s a[8]; } mlkem_cc_v;
static inline mlkem_cc_v mlkem_cc_load(const mlkem_cc_s *p) {
    mlkem_cc_v r;
    for (unsigned j=0; j<8; ++j) r.a[j]=p[j];
    return r;
}
static inline void mlkem_cc_store(mlkem_cc_s *p, mlkem_cc_v v) {
    for (unsigned j=0; j<8; ++j) p[j]=v.a[j];
}
static inline mlkem_cc_v mlkem_cc_dup(mlkem_cc_s v) {
    mlkem_cc_v r;
    for (unsigned j=0; j<8; ++j) r.a[j]=v;
    return r;
}
static inline mlkem_cc_v mlkem_cc_add(mlkem_cc_v x, mlkem_cc_v y) {
    for (unsigned j=0; j<8; ++j) x.a[j]=mlkem_cc_cast(mlkem_cc_s,x.a[j]+y.a[j]);
    return x;
}
static inline mlkem_cc_v mlkem_cc_sub(mlkem_cc_v x, mlkem_cc_v y) {
    for (unsigned j=0; j<8; ++j) x.a[j]=mlkem_cc_cast(mlkem_cc_s,x.a[j]-y.a[j]);
    return x;
}
static inline mlkem_cc_v mlkem_cc_fix(mlkem_cc_v x) {
    for (unsigned j=0; j<8; ++j)
        x.a[j]=mlkem_cc_cast(mlkem_cc_s,x.a[j]+mlkem_cc_cast(mlkem_cc_d,mlkem_cc_cast(uint16_t,x.a[j]) >> 15)*3329);
    return x;
}
static inline mlkem_cc_s mlkem_cc_round(mlkem_cc_s x, mlkem_cc_s y) {
    const mlkem_cc_d half = INT64_C(32768);
    return mlkem_cc_cast(mlkem_cc_s,(mlkem_cc_cast(mlkem_cc_d,x)*y + half/2 + half*half)/half - half);
}
static inline mlkem_cc_v mlkem_cc_twist(mlkem_cc_v x, mlkem_cc_v w, mlkem_cc_v z) {
    for (unsigned j=0; j<8; ++j)
        x.a[j]=mlkem_cc_cast(mlkem_cc_s,mlkem_cc_cast(mlkem_cc_d,x.a[j])*w.a[j] - mlkem_cc_cast(mlkem_cc_d,mlkem_cc_round(x.a[j],z.a[j]))*3329);
    return x;
}
#if 2 == 2
static inline mlkem_cc_v mlkem_cc_dot(mlkem_cc_v x, mlkem_cc_v y, mlkem_cc_v u, mlkem_cc_v v) {
    const mlkem_cc_d radix=INT64_C(32768)*2;
    for (unsigned j=0; j<8; ++j) {
        const mlkem_cc_d t=mlkem_cc_cast(mlkem_cc_d,x.a[j])*u.a[j]+mlkem_cc_cast(mlkem_cc_d,y.a[j])*v.a[j];
        const uint16_t low=mlkem_cc_cast(uint16_t,mlkem_cc_cast(mlkem_cc_d,mlkem_cc_cast(uint16_t,t))*(-3327));
        const mlkem_cc_d m=mlkem_cc_cast(mlkem_cc_d,low)-mlkem_cc_cast(mlkem_cc_d,low >> 15)*radix;
        x.a[j]=mlkem_cc_cast(mlkem_cc_s,(t-m*3329)/radix);
    }
    return x;
}
#else
static inline mlkem_cc_v mlkem_cc_mul(mlkem_cc_v x, mlkem_cc_v y) {
    for (unsigned j=0; j<8; ++j) {
        const uint16_t t=mlkem_cc_cast(uint16_t,mlkem_cc_cast(mlkem_cc_d,x.a[j])*y.a[j]);
        const uint16_t u=mlkem_cc_cast(uint16_t,mlkem_cc_cast(mlkem_cc_d,t) * (-3327));
        const mlkem_cc_s m=mlkem_cc_cast(mlkem_cc_s,mlkem_cc_cast(mlkem_cc_d,u) - mlkem_cc_cast(mlkem_cc_d,(u >> 15))*INT64_C(32768)*2);
        x.a[j]=mlkem_cc_cast(mlkem_cc_s,(mlkem_cc_cast(mlkem_cc_d,mlkem_cc_round(x.a[j],y.a[j]))-mlkem_cc_round(m,3329))/2);
    }
    return x;
}
#endif
#endif

static inline mlkem_cc_v mlkem_cc_apply(mlkem_cc_v x, mlkem_cc_tw w) {
    return mlkem_cc_twist(x,mlkem_cc_dup(w.w),mlkem_cc_dup(w.z));
}
static inline mlkem_cc_v mlkem_cc_exit(mlkem_cc_v x) { return 1 ? mlkem_cc_fix(x) : x; }

/* Flags specialize at each call. A butterfly reads both arms before writing. */
static inline void mlkem_cc_edge(mlkem_cc_v *a, mlkem_cc_v *b, mlkem_cc_v w, mlkem_cc_v z, unsigned rev, unsigned flags) {
    mlkem_cc_v x=*a,y=*b;
    if (flags&1U) x=mlkem_cc_apply(x,mlkem_cc_bar);
    if (flags&2U) y=mlkem_cc_apply(y,mlkem_cc_bar);
    if (!rev) y=mlkem_cc_twist(y,w,z);
    mlkem_cc_v hi=mlkem_cc_sub(x,y);
    mlkem_cc_v lo=mlkem_cc_add(x,y);
    if (rev) hi=mlkem_cc_twist(hi,w,z);
    if (flags&8U) {
        if (rev || (flags&4U)) {
            const mlkem_cc_tw f=rev ? mlkem_cc_scale : mlkem_cc_bar;
            lo=mlkem_cc_apply(lo,f); hi=mlkem_cc_apply(hi,f);
        }
        if (rev || 1) { lo=mlkem_cc_fix(lo); hi=mlkem_cc_fix(hi); }
    }
    *a=lo; *b=hi;
}
static inline void mlkem_cc_wide(mlkem_cc_v *a,mlkem_cc_v *b,mlkem_cc_tw t,unsigned rev,unsigned flags) {
    mlkem_cc_edge(a,b,mlkem_cc_dup(t.w),mlkem_cc_dup(t.z),rev,flags);
}

/* For short strides deinterleave h-limb chunks and undo exactly that permutation. */
#if mlkem_cc_NEON
#define mlkem_cc_split(T,op,a,b) vreinterpretq_s16_s##T(op##q_s##T( \
    vreinterpretq_s##T##_s16(a),vreinterpretq_s##T##_s16(b)))
#endif
static inline void mlkem_cc_perm(mlkem_cc_v *a, mlkem_cc_v *b, unsigned h, unsigned zip) {
    const mlkem_cc_v x=*a,y=*b;
#if mlkem_cc_NEON
    if (h==8/2) {
        *a=zip ? mlkem_cc_split(64,vzip1,x,y) : mlkem_cc_split(64,vuzp1,x,y);
        *b=zip ? mlkem_cc_split(64,vzip2,x,y) : mlkem_cc_split(64,vuzp2,x,y);
#if 16 == 16
    } else if (h==2) {
        *a=zip ? mlkem_cc_split(32,vzip1,x,y) : mlkem_cc_split(32,vuzp1,x,y);
        *b=zip ? mlkem_cc_split(32,vzip2,x,y) : mlkem_cc_split(32,vuzp2,x,y);
#endif
    } else {
        *a=zip ? vzip1q_s16(x,y) : vuzp1q_s16(x,y);
        *b=zip ? vzip2q_s16(x,y) : vuzp2q_s16(x,y);
    }
#else
    for (unsigned j=0; j<8; ++j) {
        unsigned u=j/h*(2*h)+j%h;
        if (zip) {
            (u<8 ? a : b)->a[u%8]=x.a[j];
            (u<8 ? a : b)->a[u%8+h]=y.a[j];
        } else {
            a->a[j]=(u<8 ? x : y).a[u%8];
            b->a[j]=(u<8 ? x : y).a[u%8+h];
        }
    }
#endif
}
#undef mlkem_cc_split
static const mlkem_cc_s mlkem_cc_fw[] = { 17, 17, -568, -568, 583, 583, -680, -680, 1637, 1637, 723, 723, -1041, -1041, 1100, 1100, 1409, 1409, -667, -667, -48, -48, 233, 233, 756, 756, -1173, -1173, -314, -314, -279, -279, -1626, -1626, 1651, 1651, -540, -540, -1540, -1540, -1482, -1482, 952, 952, 1461, 1461, -642, -642, 939, 939, -1021, -1021, -892, -892, -941, -941, 733, 733, -992, -992, 268, 268, 641, 641, 1584, 1584, -1031, -1031, -1292, -1292, -109, -109, 375, 375, -780, -780, -1239, -1239, 1645, 1645, 1063, 1063, 319, 319, -556, -556, 757, 757, -1230, -1230, 561, 561, -863, -863, -735, -735, -525, -525, 1092, 1092, 403, 403, 1026, 1026, 1143, 1143, -1179, -1179, -554, -554, 886, 886, -1607, -1607, 1212, 1212, -1455, -1455, 1029, 1029, -1219, -1219, -394, -394, 885, 885, -1175, -1175, 289, 289, 289, 289, 331, 331, 331, 331, -76, -76, -76, -76, -1573, -1573, -1573, -1573, 1197, 1197, 1197, 1197, -1025, -1025, -1025, -1025, -1052, -1052, -1052, -1052, -1274, -1274, -1274, -1274, 650, 650, 650, 650, -1352, -1352, -1352, -1352, -816, -816, -816, -816, 632, 632, 632, 632, -464, -464, -464, -464, 33, 33, 33, 33, 1320, 1320, 1320, 1320, -1414, -1414, -1414, -1414, -1010, -1010, -1010, -1010, 1435, 1435, 1435, 1435, 807, 807, 807, 807, 452, 452, 452, 452, 1438, 1438, 1438, 1438, -461, -461, -461, -461, 1534, 1534, 1534, 1534, -927, -927, -927, -927, -682, -682, -682, -682, -712, -712, -712, -712, 1481, 1481, 1481, 1481, 648, 648, 648, 648, -855, -855, -855, -855, -219, -219, -219, -219, 1227, 1227, 1227, 1227, 910, 910, 910, 910 };
static const mlkem_cc_s mlkem_cc_fz[] = { 167, 167, -5591, -5591, 5739, 5739, -6693, -6693, 16113, 16113, 7117, 7117, -10247, -10247, 10828, 10828, 13869, 13869, -6565, -6565, -472, -472, 2293, 2293, 7441, 7441, -11546, -11546, -3091, -3091, -2746, -2746, -16005, -16005, 16251, 16251, -5315, -5315, -15159, -15159, -14588, -14588, 9371, 9371, 14381, 14381, -6319, -6319, 9243, 9243, -10050, -10050, -8780, -8780, -9262, -9262, 7215, 7215, -9764, -9764, 2638, 2638, 6309, 6309, 15592, 15592, -10148, -10148, -12717, -12717, -1073, -1073, 3691, 3691, -7678, -7678, -12196, -12196, 16192, 16192, 10463, 10463, 3140, 3140, -5473, -5473, 7451, 7451, -12107, -12107, 5522, 5522, -8495, -8495, -7235, -7235, -5168, -5168, 10749, 10749, 3967, 3967, 10099, 10099, 11251, 11251, -11605, -11605, -5453, -5453, 8721, 8721, -15818, -15818, 11930, 11930, -14322, -14322, 10129, 10129, -11999, -11999, -3878, -3878, 8711, 8711, -11566, -11566, 2845, 2845, 2845, 2845, 3258, 3258, 3258, 3258, -748, -748, -748, -748, -15483, -15483, -15483, -15483, 11782, 11782, 11782, 11782, -10089, -10089, -10089, -10089, -10355, -10355, -10355, -10355, -12540, -12540, -12540, -12540, 6398, 6398, 6398, 6398, -13308, -13308, -13308, -13308, -8032, -8032, -8032, -8032, 6221, 6221, 6221, 6221, -4567, -4567, -4567, -4567, 325, 325, 325, 325, 12993, 12993, 12993, 12993, -13918, -13918, -13918, -13918, -9942, -9942, -9942, -9942, 14125, 14125, 14125, 14125, 7943, 7943, 7943, 7943, 4449, 4449, 4449, 4449, 14155, 14155, 14155, 14155, -4538, -4538, -4538, -4538, 15099, 15099, 15099, 15099, -9125, -9125, -9125, -9125, -6713, -6713, -6713, -6713, -7008, -7008, -7008, -7008, 14578, 14578, 14578, 14578, 6378, 6378, 6378, 6378, -8416, -8416, -8416, -8416, -2156, -2156, -2156, -2156, 12078, 12078, 12078, 12078, 8957, 8957, 8957, 8957 };
static const mlkem_cc_s mlkem_cc_iw[] = { 1175, 1175, -885, -885, 394, 394, 1219, 1219, -1029, -1029, 1455, 1455, -1212, -1212, 1607, 1607, -886, -886, 554, 554, 1179, 1179, -1143, -1143, -1026, -1026, -403, -403, -1092, -1092, 525, 525, 735, 735, 863, 863, -561, -561, 1230, 1230, -757, -757, 556, 556, -319, -319, -1063, -1063, -1645, -1645, 1239, 1239, 780, 780, -375, -375, 109, 109, 1292, 1292, 1031, 1031, -1584, -1584, -641, -641, -268, -268, 992, 992, -733, -733, 941, 941, 892, 892, 1021, 1021, -939, -939, 642, 642, -1461, -1461, -952, -952, 1482, 1482, 1540, 1540, 540, 540, -1651, -1651, 1626, 1626, 279, 279, 314, 314, 1173, 1173, -756, -756, -233, -233, 48, 48, 667, 667, -1409, -1409, -1100, -1100, 1041, 1041, -723, -723, -1637, -1637, 680, 680, -583, -583, 568, 568, -17, -17, -910, -910, -910, -910, -1227, -1227, -1227, -1227, 219, 219, 219, 219, 855, 855, 855, 855, -648, -648, -648, -648, -1481, -1481, -1481, -1481, 712, 712, 712, 712, 682, 682, 682, 682, 927, 927, 927, 927, -1534, -1534, -1534, -1534, 461, 461, 461, 461, -1438, -1438, -1438, -1438, -452, -452, -452, -452, -807, -807, -807, -807, -1435, -1435, -1435, -1435, 1010, 1010, 1010, 1010, 1414, 1414, 1414, 1414, -1320, -1320, -1320, -1320, -33, -33, -33, -33, 464, 464, 464, 464, -632, -632, -632, -632, 816, 816, 816, 816, 1352, 1352, 1352, 1352, -650, -650, -650, -650, 1274, 1274, 1274, 1274, 1052, 1052, 1052, 1052, 1025, 1025, 1025, 1025, -1197, -1197, -1197, -1197, 1573, 1573, 1573, 1573, 76, 76, 76, 76, -331, -331, -331, -331, -289, -289, -289, -289 };
static const mlkem_cc_s mlkem_cc_iz[] = { 11566, 11566, -8711, -8711, 3878, 3878, 11999, 11999, -10129, -10129, 14322, 14322, -11930, -11930, 15818, 15818, -8721, -8721, 5453, 5453, 11605, 11605, -11251, -11251, -10099, -10099, -3967, -3967, -10749, -10749, 5168, 5168, 7235, 7235, 8495, 8495, -5522, -5522, 12107, 12107, -7451, -7451, 5473, 5473, -3140, -3140, -10463, -10463, -16192, -16192, 12196, 12196, 7678, 7678, -3691, -3691, 1073, 1073, 12717, 12717, 10148, 10148, -15592, -15592, -6309, -6309, -2638, -2638, 9764, 9764, -7215, -7215, 9262, 9262, 8780, 8780, 10050, 10050, -9243, -9243, 6319, 6319, -14381, -14381, -9371, -9371, 14588, 14588, 15159, 15159, 5315, 5315, -16251, -16251, 16005, 16005, 2746, 2746, 3091, 3091, 11546, 11546, -7441, -7441, -2293, -2293, 472, 472, 6565, 6565, -13869, -13869, -10828, -10828, 10247, 10247, -7117, -7117, -16113, -16113, 6693, 6693, -5739, -5739, 5591, 5591, -167, -167, -8957, -8957, -8957, -8957, -12078, -12078, -12078, -12078, 2156, 2156, 2156, 2156, 8416, 8416, 8416, 8416, -6378, -6378, -6378, -6378, -14578, -14578, -14578, -14578, 7008, 7008, 7008, 7008, 6713, 6713, 6713, 6713, 9125, 9125, 9125, 9125, -15099, -15099, -15099, -15099, 4538, 4538, 4538, 4538, -14155, -14155, -14155, -14155, -4449, -4449, -4449, -4449, -7943, -7943, -7943, -7943, -14125, -14125, -14125, -14125, 9942, 9942, 9942, 9942, 13918, 13918, 13918, 13918, -12993, -12993, -12993, -12993, -325, -325, -325, -325, 4567, 4567, 4567, 4567, -6221, -6221, -6221, -6221, 8032, 8032, 8032, 8032, 13308, 13308, 13308, 13308, -6398, -6398, -6398, -6398, 12540, 12540, 12540, 12540, 10355, 10355, 10355, 10355, 10089, 10089, 10089, 10089, -11782, -11782, -11782, -11782, 15483, 15483, 15483, 15483, 748, 748, 748, 748, -3258, -3258, -3258, -3258, -2845, -2845, -2845, -2845 };

static inline void mlkem_cc_short(mlkem_cc_v *x,mlkem_cc_v *y,unsigned h,unsigned k,unsigned rev,unsigned flags) {
    const unsigned off=k+(h==2 ? 0U : (h==2*2 ? 1U : 2U))*(256/2);
    mlkem_cc_perm(x,y,h,0);
    mlkem_cc_edge(x,y,mlkem_cc_load((rev ? mlkem_cc_iw : mlkem_cc_fw)+off),mlkem_cc_load((rev ? mlkem_cc_iz : mlkem_cc_fz)+off),rev,flags);
    mlkem_cc_perm(x,y,h,1);
}

static inline void mlkem_cc_stage(mlkem_cc_s *p,unsigned h,unsigned rev,unsigned flags) {
    const mlkem_cc_tw *table = (rev ? mlkem_cc_inverse : mlkem_cc_forward) + (256/(2*h)-1);
    for (unsigned base=0; base<256/2; base+=(h>=8 ? h : 8))
    for (unsigned k=base; k<base+(h>=8 ? h : 8); k+=8) {
        const unsigned i=base+k;
        const unsigned gap=h>=8 ? h : 8;
        mlkem_cc_v x=mlkem_cc_load(p+i),y=mlkem_cc_load(p+i+gap);
        if (h>=8) mlkem_cc_wide(&x,&y,table[k/h],rev,flags);
        else mlkem_cc_short(&x,&y,h,k,rev,flags);
        mlkem_cc_store(p+i,x); mlkem_cc_store(p+i+gap,y);
    }
}

/* Fuse two wide layers in a four-register tile. */
static inline void mlkem_cc_pair(mlkem_cc_s *p,unsigned h,unsigned rev,unsigned f0,unsigned f1) {
    const unsigned g=256/(2*h);
    const mlkem_cc_tw *t=(rev ? mlkem_cc_inverse : mlkem_cc_forward)+(g-1);
    for (unsigned j=0; j<g; ++j)
    for (unsigned k=0; k<h/2; k+=8) {
        mlkem_cc_s *a=p+j*(2*h)+k;
        mlkem_cc_v x=mlkem_cc_load(a),y=mlkem_cc_load(a+h/2),u=mlkem_cc_load(a+h),v=mlkem_cc_load(a+h+h/2);
        if (rev) {
            mlkem_cc_wide(&x,&y,t[g+2*j],rev,f0); mlkem_cc_wide(&u,&v,t[g+2*j+1],rev,f0);
            mlkem_cc_wide(&x,&u,t[j],rev,f1); mlkem_cc_wide(&y,&v,t[j],rev,f1);
        } else {
            mlkem_cc_wide(&x,&u,t[j],rev,f0); mlkem_cc_wide(&y,&v,t[j],rev,f0);
            mlkem_cc_wide(&x,&y,t[g+2*j],rev,f1); mlkem_cc_wide(&u,&v,t[g+2*j+1],rev,f1);
        }
        mlkem_cc_store(a,x); mlkem_cc_store(a+h/2,y); mlkem_cc_store(a+h,u); mlkem_cc_store(a+h+h/2,v);
    }
}

#if 8 == 4*2
/* Bottom three layers stay in a pair of vector registers. */
static inline void mlkem_cc_bottom(mlkem_cc_s *p,unsigned rev,unsigned f0,unsigned f1,unsigned f2) {
    const mlkem_cc_tw *table = (rev ? mlkem_cc_inverse : mlkem_cc_forward) + (256/(2*8)-1);
    for (unsigned k=0;k<256/2;k+=8) {
        mlkem_cc_v x=mlkem_cc_load(p+2*k),y=mlkem_cc_load(p+2*k+8);
#if mlkem_cc_NEON
        const mlkem_cc_s *w=(rev ? mlkem_cc_iw : mlkem_cc_fw)+k, *z=(rev ? mlkem_cc_iz : mlkem_cc_fz)+k;
        if (rev) mlkem_cc_perm(&x,&y,2,0);
        else mlkem_cc_wide(&x,&y,table[k/8],rev,f0);
        if (rev) mlkem_cc_edge(&x,&y,mlkem_cc_load(w),mlkem_cc_load(z),rev,f0);
        else mlkem_cc_perm(&x,&y,8/2,0);
        if (!rev) mlkem_cc_edge(&x,&y,mlkem_cc_load(w+256/2),mlkem_cc_load(z+256/2),rev,f1);
        const int32x4_t a=vreinterpretq_s32_s16(x),b=vreinterpretq_s32_s16(y);
        x=vreinterpretq_s16_s32(vtrn1q_s32(a,b)); y=vreinterpretq_s16_s32(vtrn2q_s32(a,b));
        if (rev) mlkem_cc_edge(&x,&y,mlkem_cc_load(w+256/2),mlkem_cc_load(z+256/2),rev,f1);
        else mlkem_cc_edge(&x,&y,mlkem_cc_load(w),mlkem_cc_load(z),rev,f2);
        mlkem_cc_perm(&x,&y,rev ? 8/2 : 2,1);
        if (rev) mlkem_cc_wide(&x,&y,table[k/8],rev,f2);
#else
        if (rev) mlkem_cc_short(&x,&y,2,k,rev,f0);
        else mlkem_cc_wide(&x,&y,table[k/8],rev,f0);
        mlkem_cc_short(&x,&y,8/2,k,rev,f1);
        if (rev) mlkem_cc_wide(&x,&y,table[k/8],rev,f2);
        else mlkem_cc_short(&x,&y,2,k,rev,f2);
#endif
        mlkem_cc_store(p+2*k,x); mlkem_cc_store(p+2*k+8,y);
    }
}
#endif
#ifdef __cplusplus
extern "C" {
#endif
static inline void mlkem_ntt(int16_t *p);
static inline void mlkem_inv_ntt(int16_t *p);
static inline void mlkem_pointwise(int16_t *r, const int16_t *a, const int16_t *b);

static inline void mlkem_ntt(int16_t *p) {
    mlkem_cc_pair(p, 128, 0, 0, 0);
    mlkem_cc_pair(p, 32, 0, 0, 0);
    mlkem_cc_bottom(p, 0, 0, 0, 12);
}
static inline void mlkem_inv_ntt(int16_t *p) {
    mlkem_cc_bottom(p, 1, 0, 0, 0);
    mlkem_cc_pair(p, 32, 1, 2, 3);
    mlkem_cc_pair(p, 128, 1, 0, 8);
}
static inline void mlkem_pointwise(int16_t *r, const int16_t *a, const int16_t *b) {
#if 2 == 1 && defined(__GNUC__) && !defined(__clang__)
#pragma GCC unroll 4
#endif
    for (unsigned i=0; i<256/2; i+=8) {
#if 2 == 2
        mlkem_cc_v xe,xo,ye,yo;
#if mlkem_cc_NEON
        const int16x8x2_t left=vld2q_s16(a+2*i), right=vld2q_s16(b+2*i);
        xe=left.val[0]; xo=left.val[1]; ye=right.val[0]; yo=right.val[1];
#else
        for (unsigned j=0; j<8; ++j) {
            unsigned t=2*(i+j);
            xe.a[j]=a[t]; xo.a[j]=a[t+1]; ye.a[j]=b[t]; yo.a[j]=b[t+1];
        }
#endif
        const mlkem_cc_v high=mlkem_cc_twist(xo,mlkem_cc_load(mlkem_cc_gamma_w+i),mlkem_cc_load(mlkem_cc_gamma_z+i));
        const mlkem_cc_v even=mlkem_cc_exit(mlkem_cc_dot(xe,high,ye,yo));
        const mlkem_cc_v odd=mlkem_cc_exit(mlkem_cc_dot(xe,xo,yo,ye));
#if mlkem_cc_NEON
        const int16x8x2_t pair={{even,odd}};
        vst2q_s16(r+2*i,pair);
#else
        for (unsigned j=0; j<8; ++j) {
            r[2*(i+j)]=even.a[j]; r[2*(i+j)+1]=odd.a[j];
        }
#endif
#else
        mlkem_cc_store(r+i,mlkem_cc_exit(mlkem_cc_mul(mlkem_cc_load(a+i),mlkem_cc_load(b+i))));
#endif
    }
}
#ifdef __cplusplus
}
#endif
#undef mlkem_cc_NEON
#undef mlkem_cc_cast
// NOLINTEND(portability-simd-intrinsics,modernize-*,cppcoreguidelines-*,readability-*,bugprone-*,hicpp-*)
// clang-format on

namespace Botan::ML_KEM_NEON {

void ntt(std::span<int16_t, 256> p) {
   mlkem_ntt(p.data());
}

void inverse_ntt(std::span<int16_t, 256> p) {
   mlkem_inv_ntt(p.data());
}

void poly_pointwise_montgomery(std::span<int16_t, 256> result,
                               std::span<const int16_t, 256> lhs,
                               std::span<const int16_t, 256> rhs) {
   mlkem_pointwise(result.data(), lhs.data(), rhs.data());
}

}  // namespace Botan::ML_KEM_NEON
