/*
* (C) 2024,2025,2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_PCURVES_IMPL_H_
#define BOTAN_PCURVES_IMPL_H_

#include <botan/rng.h>
#include <botan/internal/buffer_stuffer.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/loadstor.h>
#include <botan/internal/mem_utils.h>
#include <botan/internal/pcurves_algos.h>
#include <botan/internal/pcurves_mul.h>
#include <botan/internal/pcurves_util.h>
#include <botan/internal/stl_util.h>
#include <botan/internal/target_info.h>
#include <concepts>
#include <type_traits>
#include <utility>
#include <vector>

#if defined(BOTAN_HAS_CPUID)
   #include <botan/internal/cpuid.h>
#endif

#if defined(BOTAN_HAS_PCURVES_AVX2)
   #include <botan/internal/pcurves_avx2.h>
#endif

#if defined(BOTAN_HAS_PCURVES_SIMD32)
   #include <botan/internal/pcurves_simd32.h>
#endif

namespace Botan {

/*
This file implements a system for compile-time instantiation of elliptic curve arithmetic.

All computations including point multiplication are implemented to be constant time,
with the exception of any function which includes "vartime" or equivalent in its
name. Randomization techniques (scalar blinding, point rerandomization) are also
used, largely to guard against situations where a compiler inserts a conditional jump
where not expected.

A specific elliptic curve is created by creating a set of EllipticCurveParameters,
which are templatized over the relevant constants (p, a, b, etc) and then
passing that set of parameters to an EllipticCurve template.

For a simple example of how these are used see pcurves_brainpool256r1.cpp

The system also includes various hooks which allow for specialized representations of
field elements (for curves where a modular reduction technique faster than Montgomery
is available) and to provide pre-computed addition chains for field and scalar
inversions. See pcurves_secp256r1.cpp or pcurves_secp256k1.cpp for examples with all
the bells and whistles.
*/

/**
* Montomgomery Representation of Integers
*
* Integers modulo a prime (IntMod, see below) use some representation that
* allows for fast arithmetic.
*
* The default representation used is Montgomery arithmetic. Curves with
* specialized fields (eg Mersenne primes, Solinas primes, or Crandall primes)
* provide a different type as the FieldRep parameter to the EllipticCurve
* template.
*
* Since the curve parameters are public and known at compile time, we can
* similarly compute the Montgomery parameters at compile time.
*/
template <typename Params>
class MontgomeryRep final {
   public:
      using Self = MontgomeryRep<Params>;

      static constexpr auto P = Params::P;
      static constexpr size_t N = Params::N;
      typedef typename Params::W W;

      static_assert(N > 0 && (Params::P[0] & 1) == 1, "Invalid Montgomery modulus");

      static constexpr auto P_dash = monty_inverse(P[0]);

      static constexpr auto R1 = montygomery_r(P);
      static constexpr auto R2 = mul_mod(R1, R1, P);
      static constexpr auto R3 = mul_mod(R1, R2, P);

      /**
      * Return the constant one, pre-converted into Montgomery form
      */
      constexpr static std::array<W, N> one() { return R1; }

      /**
      * Modular reduction
      */
      constexpr static std::array<W, N> redc(const std::array<W, 2 * N>& z) {
         if constexpr(P_dash == 1) {
            return monty_redc_pdash1(z, P);
         } else {
            return monty_redc(z, P, P_dash);
         }
      }

      /**
      * Convert an integer into Montgomery representation
      */
      constexpr static std::array<W, N> to_rep(const std::array<W, N>& x) {
         std::array<W, 2 * N> z;  // NOLINT(*-member-init)
         comba_mul<N>(z.data(), x.data(), R2.data());
         return Self::redc(z);
      }

      /**
      * Wide reduction modulo the prime
      *
      * Modular reduces an input of up to twice the length of the modulus, and
      * converts it into Montgomery form.
      */
      constexpr static std::array<W, N> wide_to_rep(const std::array<W, 2 * N>& x) {
         auto redc_x = Self::redc(x);
         std::array<W, 2 * N> z;  // NOLINT(*-member-init)
         comba_mul<N>(z.data(), redc_x.data(), R3.data());
         return Self::redc(z);
      }

      /**
      * Convert an integer out of Montgomery representation
      */
      constexpr static std::array<W, N> from_rep(const std::array<W, N>& z) {
         std::array<W, 2 * N> ze = {};
         copy_mem(std::span{ze}.template first<N>(), z);
         return Self::redc(ze);
      }
};

/**
* Integers Modulo (a Prime)
*
* This is used to store and manipulate integers modulo the field (for the affine
* x/y or Jacobian x/y/z coordinates) and group order (for scalar arithmetic).
*
* This class is parameterized by Rep which handles the modular reduction step,
* as well (if required) any conversions into or out of the inner
* representation. This is primarily for Montgomery arithmetic; specialized
* reduction methods instead keep the integer in the "standard" form.
*
* _Most_ of the code in this class does work for arbitrary moduli. However
* at least div2 and invert make assumptions that the modulus is prime.
*
* Any function that does not contain "vartime" or equivalent in the name is
* written such that it does not leak information about its arguments via control
* flow or memory access patterns.
*/
template <typename Rep>
class IntMod final {
   private:
      static constexpr auto P = Rep::P;
      static constexpr size_t N = Rep::N;
      typedef typename Rep::W W;

      static constexpr auto P_MINUS_2 = p_minus<2>(P);

   public:
      static constexpr size_t BITS = count_bits(P);
      static constexpr size_t BYTES = (BITS + 7) / 8;

      static constexpr auto P_MOD_4 = P[0] % 4;

      using Self = IntMod<Rep>;

      // Default value is zero
      constexpr IntMod() : m_val({}) {}

      IntMod(const Self& other) = default;
      IntMod(Self&& other) = default;
      IntMod& operator=(const Self& other) = default;
      IntMod& operator=(Self&& other) = default;
      ~IntMod() = default;

      /**
      * Return integer zero
      *
      * Note this assumes that the representation of zero is an all zero
      * sequence of words. This is true for both Montgomery and standard
      * representations.
      */
      static constexpr Self zero() { return Self(std::array<W, N>{0}); }

      /**
      * Return integer one
      */
      static constexpr Self one() { return Self(Rep::one()); }

      /**
      * Consume an array of words and convert it to an IntMod
      *
      * This handles the Montgomery conversion, if required.
      *
      * Note that this function assumes that `w` represents an integer that is
      * less than the modulus.
      */
      template <size_t L>
      static constexpr Self from_words(std::array<W, L> w) {
         if constexpr(L == N) {
            return Self(Rep::to_rep(w));
         } else {
            static_assert(L < N);
            std::array<W, N> ew = {};
            copy_mem(std::span{ew}.template first<L>(), w);
            return Self(Rep::to_rep(ew));
         }
      }

      /**
      * Check in constant time if this is equal to zero
      */
      constexpr CT::Choice is_zero() const { return CT::all_zeros(m_val.data(), m_val.size()).as_choice(); }

      /**
      * Check in constant time if this not equal to zero
      */
      constexpr CT::Choice is_nonzero() const { return !is_zero(); }

      /**
      * Check in constant time if this equal to one
      */
      constexpr CT::Choice is_one() const { return (*this == Self::one()); }

      /**
      * Check in constant time if this is an even integer
      */
      constexpr CT::Choice is_even() const {
         auto v = Rep::from_rep(m_val);
         return !CT::Choice::from_int(v[0] & 0x01);
      }

      /**
      * Return either this or -this depending on which is even
      */
      constexpr Self correct_sign(CT::Choice even) const {
         const auto flip = (even != this->is_even());
         return Self::choose(flip, this->negate(), *this);
      }

      /**
      * Return x or y depending on if choice is set or not
      */
      static constexpr Self choose(CT::Choice choice, const Self& x, const Self& y) {
         auto r = y;
         r.conditional_assign(choice, x);
         return r;
      }

      /**
      * Modular addition; return c = a + b
      */
      friend constexpr BOTAN_FORCE_INLINE Self operator+(const Self& a, const Self& b) {
         std::array<W, N> t;  // NOLINT(*-member-init)

         W carry = 0;
         for(size_t i = 0; i != N; ++i) {
            t[i] = word_add(a.m_val[i], b.m_val[i], &carry);
         }

         std::array<W, N> r;  // NOLINT(*-member-init)
         bigint_monty_maybe_sub_wordwise<N>(r.data(), carry, t.data(), P.data());
         return Self(r);
      }

      /**
      * Modular subtraction; return c = a - b
      */
      friend constexpr BOTAN_FORCE_INLINE Self operator-(const Self& a, const Self& b) {
         std::array<W, N> r;  // NOLINT(*-member-init)
         W carry = 0;
         for(size_t i = 0; i != N; ++i) {
            r[i] = word_sub(a.m_val[i], b.m_val[i], &carry);
         }

         const auto mask = CT::Mask<W>::expand_zero_or_one(carry).value();

         carry = 0;

         for(size_t i = 0; i != N; ++i) {
            r[i] = word_add(r[i], P[i] & mask, &carry);
         }

         return Self(r);
      }

      /**
      * Return the value of this divided by 2
      */
      Self div2() const {
         // The inverse of 2 modulo P is (P/2)+1; this avoids a constexpr time
         // general inversion, which some compilers can't handle
         constexpr auto INV_2 = p_div_2_plus_1(Rep::P);

         // We could multiply by INV_2 but there is a better way ...

         std::array<W, N> t = value();
         const W borrow = shift_right<1>(t);

         // If value was odd, add (P/2)+1
         const auto mask = CT::Mask<W>::expand(borrow).value();

         W carry = 0;

         for(size_t i = 0; i != N; ++i) {
            t[i] = word_add(t[i], INV_2[i] & mask, &carry);
         }

         return Self(t);
      }

      /// Return (*this) multiplied by 2
      constexpr BOTAN_FORCE_INLINE Self mul2() const {
         std::array<W, N> t;  // NOLINT(*-member-init)

         // Computed as x + x since GCC vectorizes a one bit left shift, and
         // the 16 byte loads of the input then prevent store forwarding
         W carry = 0;
         for(size_t i = 0; i != N; ++i) {
            t[i] = word_add(m_val[i], m_val[i], &carry);
         }

         std::array<W, N> r;  // NOLINT(*-member-init)
         bigint_monty_maybe_sub_wordwise<N>(r.data(), carry, t.data(), P.data());
         return Self(r);
      }

      /// Return (*this) multiplied by 3
      constexpr inline Self mul3() const { return mul2() + (*this); }

      /// Return (*this) multiplied by 4
      constexpr inline Self mul4() const { return mul2().mul2(); }

      /// Return (*this) multiplied by 8
      constexpr inline Self mul8() const { return mul2().mul2().mul2(); }

      /**
      * Modular multiplication; return c = a * b
      */
      friend constexpr BOTAN_FORCE_INLINE Self operator*(const Self& a, const Self& b) {
         std::array<W, 2 * N> z;  // NOLINT(*-member-init)
         comba_mul<N>(z.data(), a.data(), b.data());
         return Self(Reduce{}, z);
      }

      /**
      * Modular multiplication; set this to this * other
      */
      constexpr BOTAN_FORCE_INLINE Self& operator*=(const Self& other) {
         std::array<W, 2 * N> z;  // NOLINT(*-member-init)
         comba_mul<N>(z.data(), data(), other.data());
         m_val = Rep::redc(z);
         return (*this);
      }

      /**
      * Conditional assignment
      *
      * If `cond` is true, sets *this to `nx`
      */
      constexpr void conditional_assign(CT::Choice cond, const Self& nx) {
         const W mask = cond.into_bitmask<W>();

         for(size_t i = 0; i != N; ++i) {
            m_val[i] = Botan::choose(mask, nx.m_val[i], m_val[i]);
         }
      }

      /**
      * Conditional assignment
      *
      * If `cond` is true, sets `x` to `nx` and `y` to `ny`
      */
      static constexpr void conditional_assign(Self& x, Self& y, CT::Choice cond, const Self& nx, const Self& ny) {
         const W mask = cond.into_bitmask<W>();

         for(size_t i = 0; i != N; ++i) {
            x.m_val[i] = Botan::choose(mask, nx.m_val[i], x.m_val[i]);
            y.m_val[i] = Botan::choose(mask, ny.m_val[i], y.m_val[i]);
         }
      }

      /**
      * Masked accumulation
      *
      * If `cond` is true, ORs `nx` into `x` and `ny` into `y`.
      *
      * This is used for table lookups, where x and y start as zero and at
      * most one of the entries is selected. It is cheaper than a sequence of
      * conditional assignments since nothing has to be masked out.
      */
      static constexpr void conditional_or(Self& x, Self& y, CT::Choice cond, const Self& nx, const Self& ny) {
         const W mask = cond.into_bitmask<W>();

         for(size_t i = 0; i != N; ++i) {
            x.m_val[i] |= nx.m_val[i] & mask;
            y.m_val[i] |= ny.m_val[i] & mask;
         }
      }

      /**
      * Conditional assignment
      *
      * If `cond` is true, sets `x` to `nx`, `y` to `ny`, and `z` to `nz`
      */
      static constexpr void conditional_assign(
         Self& x, Self& y, Self& z, CT::Choice cond, const Self& nx, const Self& ny, const Self& nz) {
         const W mask = cond.into_bitmask<W>();

         for(size_t i = 0; i != N; ++i) {
            x.m_val[i] = Botan::choose(mask, nx.m_val[i], x.m_val[i]);
            y.m_val[i] = Botan::choose(mask, ny.m_val[i], y.m_val[i]);
            z.m_val[i] = Botan::choose(mask, nz.m_val[i], z.m_val[i]);
         }
      }

      /**
      * Conditional swap
      *
      * If `cond` is true, swaps the values of `x` and `y`
      */
      static constexpr void conditional_swap(CT::Choice cond, Self& x, Self& y) {
         const W mask = cond.into_bitmask<W>();

         for(size_t i = 0; i != N; ++i) {
            const auto nx = Botan::choose(mask, y.m_val[i], x.m_val[i]);
            const auto ny = Botan::choose(mask, x.m_val[i], y.m_val[i]);
            x.m_val[i] = nx;
            y.m_val[i] = ny;
         }
      }

      /**
      * Modular squaring
      *
      * Returns the square of this after modular reduction
      */
      constexpr BOTAN_FORCE_INLINE Self square() const {
         std::array<W, 2 * N> z;  // NOLINT(*-member-init)
         comba_sqr<N>(z.data(), this->data());
         return Self(Reduce{}, z);
      }

      /**
      * Repeated modular squaring
      *
      * Returns the nth square of this
      *
      * (Alternate view, returns this raised to the 2^nth power)
      */
      constexpr void square_n(size_t n) {
         // Conditional ok: n is public
         if(n == 0) {
            return;
         }

         /*
         * The intermediate values are each a new variable, rather than
         * assigning to m_val each time, since if redc is not inlined then the
         * assignment is a copy out of the returned temporary, which the
         * compiler implements using 16 byte loads of a value that was just
         * written using 8 byte stores. This prevents store forwarding and
         * costs about 20 cycles for each squaring.
         */
         std::array<W, 2 * N> z;  // NOLINT(*-member-init)
         comba_sqr<N>(z.data(), this->data());
         for(size_t i = 1; i != n; ++i) {
            const std::array<W, N> t = Rep::redc(z);
            comba_sqr<N>(z.data(), t.data());
         }
         m_val = Rep::redc(z);
      }

      /**
      * Modular negation
      *
      * Returns the additive inverse of (*this)
      */
      constexpr Self negate() const {
         const W x_is_zero = ~CT::all_zeros(this->data(), N).value();

         std::array<W, N> r;  // NOLINT(*-member-init)
         W carry = 0;
         for(size_t i = 0; i != N; ++i) {
            r[i] = word_sub(P[i] & x_is_zero, m_val[i], &carry);
         }

         return Self(r);
      }

      /**
      * Modular Exponentiation (Variable Time)
      *
      * This function is variable time with respect to the exponent. It should
      * only be used when exp is not secret. In the current code, `exp` is
      * always a compile-time constant.
      *
      * This function should not leak any information about *this, since the
      * value being operated on may be a secret.
      *
      * TODO: this interface should be changed so that the exponent is always a
      * compile-time constant; this should allow some interesting optimizations.
      */
      constexpr Self pow_vartime(const std::array<W, N>& exp) const {
         constexpr size_t WindowBits = (Self::BITS <= 256) ? 4 : 5;
         constexpr size_t WindowElements = (1 << WindowBits) - 1;

         constexpr size_t Windows = (Self::BITS + WindowBits - 1) / WindowBits;

         /*
         A simple fixed width window modular multiplication.

         TODO: investigate using sliding window here
         */

         std::array<Self, WindowElements> tbl;

         tbl[0] = (*this);

         for(size_t i = 1; i != WindowElements; ++i) {
            // Conditional ok: table indexes are public here
            if(i % 2 == 1) {
               tbl[i] = tbl[i / 2].square();
            } else {
               tbl[i] = tbl[i - 1] * tbl[0];
            }
         }

         auto r = Self::one();

         const size_t w0 = read_window_bits<WindowBits>(std::span{exp}, (Windows - 1) * WindowBits);

         // Conditional ok: this function is variable time
         if(w0 > 0) {
            r = tbl[w0 - 1];
         }

         for(size_t i = 1; i != Windows; ++i) {
            r.square_n(WindowBits);

            const size_t w = read_window_bits<WindowBits>(std::span{exp}, (Windows - i - 1) * WindowBits);

            // Conditional ok: this function is variable time
            if(w > 0) {
               r *= tbl[w - 1];
            }
         }

         return r;
      }

      /**
      * Returns the modular inverse, or 0 if no modular inverse exists.
      *
      * If the modulus is prime the only value that has no modular inverse is 0.
      *
      * This uses Fermat's little theorem, and so assumes that p is prime
      *
      * Since P is public, P-2 is as well, thus using a variable time modular
      * exponentiation routine is safe.
      *
      * This function is only used if the curve does not provide an addition
      * chain for specific inversions (see for example pcurves_secp256r1.cpp)
      */
      constexpr Self invert() const { return pow_vartime(Self::P_MINUS_2); }

      /**
      * Helper for variable time BEEA
      *
      * Note this function assumes that its arguments are in the standard
      * domain, not the Montgomery domain. invert_vartime converts its argument
      * out of Montgomery, and then back to Montgomery when returning the result.
      */
      static constexpr void _invert_vartime_div2_helper(Self& a, Self& x) {
         constexpr auto INV_2 = p_div_2_plus_1(Rep::P);

         // Conditional ok: this function is variable time
         while((a.m_val[0] & 1) != 1) {
            shift_right<1>(a.m_val);

            const W borrow = shift_right<1>(x.m_val);

            // Conditional ok: this function is variable time
            if(borrow) {
               bigint_add2(x.m_val.data(), N, INV_2.data(), N);
            }
         }
      }

      /**
      * Returns the modular inverse, or 0 if no modular inverse exists.
      *
      * This function assumes that the modulus is prime
      *
      * This function does something a bit nasty and converts from the normal
      * representation (for scalars, Montgomery) into the "standard"
      * representation. This relies on the fact that we aren't doing any
      * multiplications within this function, just additions, subtractions,
      * division by 2, and comparisons.
      *
      * The reason is there is no good way to compare integers in the Montgomery
      * domain; we could convert out for each comparison but this is slower than
      * just doing a constant-time inversion.
      *
      * This is loosely based on the algorithm BoringSSL uses in
      * BN_mod_inverse_odd, which is a variant of the Binary Extended Euclidean
      * algorithm. It is optimized somewhat by taking advantage of a couple of
      * observations.
      *
      * In the first two iterations, the control flow is known because `a` is
      * less than the modulus and not zero, and we know that the modulus is
      * odd. So we peel out those iterations. This also avoids having to
      * initialize `a` with the modulus, because we instead set it directly to
      * what the first loop iteration would have updated it to. This ensures
      * that all values are always less than or equal to the modulus.
      *
      * Then we take advantage of the fact that in each iteration of the loop,
      * at the end we update either b/x or a/y, but never both.  In the next
      * iteration of the loop, we attempt to modify b/x or a/y depending on the
      * low zero bits of b or a. But if a or b were not updated in the previous
      * iteration than they will still be odd, and nothing will happen. Instead
      * update just the pair we need to update, right after writing to b/x or
      * a/y resp.
      */
      constexpr Self invert_vartime() const {
         // Conditional ok: this function is variable time
         if(this->is_zero().as_bool()) {
            return Self::zero();
         }

         auto x = Self(std::array<W, N>{1});  // 1 in standard domain
         auto b = Self(this->to_words());     // *this in standard domain

         // First loop iteration
         Self::_invert_vartime_div2_helper(b, x);

         auto a = b.negate();
         // y += x but y is zero at the outset
         auto y = x;

         // First half of second loop iteration
         Self::_invert_vartime_div2_helper(a, y);

         for(;;) {
            // Conditional ok: this function is variable time
            if(a.m_val == b.m_val) {
               // At this point it should be that a == b == 1
               auto r = y.negate();

               // Convert back to Montgomery if required
               r.m_val = Rep::to_rep(r.m_val);
               return r;
            }

            const auto nx = x + y;

            /*
            * Otherwise either b > a or a > b
            *
            * If b > a we want to set b to b - a
            * Otherwise we want to set a to a - b
            *
            * Compute r = b - a and check if it underflowed
            * If it did not then we are in the b > a path
            */
            std::array<W, N> r;  // NOLINT(*-member-init)
            const word carry = bigint_sub3(r.data(), b.data(), N, a.data(), N);

            // Conditional ok: this function is variable time
            if(carry == 0) {
               // b > a
               b.m_val = r;
               x = nx;
               Self::_invert_vartime_div2_helper(b, x);
            } else {
               // We know this can't underflow because a > b
               bigint_sub3(r.data(), a.data(), N, b.data(), N);
               a.m_val = r;
               y = nx;
               Self::_invert_vartime_div2_helper(a, y);
            }
         }
      }

      /**
      * Return this raised to the power (p+1)/4, which requires p == 3 (mod 4)
      *
      * If this is a quadratic residue then the result is a square root of
      * it. Otherwise the result is a square root of its negation.
      */
      constexpr Self pow_p_plus_1_over_4() const
         requires(Self::P_MOD_4 == 3)
      {
         constexpr auto P_PLUS_1_OVER_4 = p_plus_1_over_4(P);
         return pow_vartime(P_PLUS_1_OVER_4);
      }

      /**
      * Return the modular square root if it exists
      *
      * The CT::Option will be unset if the square root does not exist
      */
      constexpr CT::Option<Self> sqrt() const {
         if constexpr(Self::P_MOD_4 == 3) {
            // The easy case for square root is when p == 3 (mod 4)
            auto z = this->pow_p_plus_1_over_4();

            // Zero out the return value if it would otherwise be incorrect
            const CT::Choice correct = (z.square() == *this);
            z.conditional_assign(!correct, Self::zero());
            return CT::Option<Self>(z, correct);
         } else {
            // Shanks-Tonelli, following I.4 in RFC 9380

            /*
            Constants:
            1. c1, the largest integer such that 2^c1 divides q - 1.
            2. c2 = (q - 1) / (2^c1)        # Integer arithmetic
            3. c3 = (c2 - 1) / 2            # Integer arithmetic
            4. c4, a non-square value in F
            5. c5 = c4^c2 in F
            */
            constexpr auto C1_C2 = shanks_tonelli_c1c2(Self::P);
            constexpr std::array<W, N> C3 = shanks_tonelli_c3(C1_C2.second);
            constexpr std::array<W, N> P_MINUS_1_OVER_2 = p_minus_1_over_2(Self::P);
            constexpr Self C4 = shanks_tonelli_c4<Self>(P_MINUS_1_OVER_2);
            constexpr Self C5 = C4.pow_vartime(C1_C2.second);

            const Self& x = (*this);

            auto z = x.pow_vartime(C3);
            auto t = z.square();
            t *= x;
            z *= x;
            auto b = t;
            auto c = C5;

            for(size_t i = C1_C2.first; i >= 2; i--) {
               b.square_n(i - 2);
               const CT::Choice e = b.is_one();
               z.conditional_assign(!e, z * c);
               c.square_n(1);
               t.conditional_assign(!e, t * c);
               b = t;
            }

            // Zero out the return value if it would otherwise be incorrect
            const CT::Choice correct = (z.square() == *this);
            z.conditional_assign(!correct, Self::zero());
            return CT::Option<Self>(z, correct);
         }
      }

      /**
      * Constant time integer equality test
      *
      * Since both this and other are in Montgomery representation (if applicable),
      * we can always compare the words directly, without having to convert out.
      */
      constexpr CT::Choice operator==(const Self& other) const {
         return CT::is_equal(this->data(), other.data(), N).as_choice();
      }

      /**
      * Constant time integer inequality test
      */
      constexpr CT::Choice operator!=(const Self& other) const { return !(*this == other); }

      /**
      * Convert the integer to standard representation and return the sequence of words
      */
      constexpr std::array<W, Self::N> to_words() const { return Rep::from_rep(m_val); }

      /**
      * Serialize the integer to a bytestring
      */
      constexpr void serialize_to(std::span<uint8_t, Self::BYTES> bytes) const {
         auto v = Rep::from_rep(m_val);
         std::reverse(v.begin(), v.end());

         if constexpr(Self::BYTES == N * WordInfo<W>::bytes) {
            store_be(bytes, v);
         } else {
            // Remove leading zero bytes
            const auto padded_bytes = store_be(v);
            constexpr size_t extra = N * WordInfo<W>::bytes - Self::BYTES;
            copy_mem(bytes, std::span{padded_bytes}.template subspan<extra, Self::BYTES>());
         }
      }

      /**
      * Store the raw words to an array
      *
      * See pcurves_wrap.h for why/where this is used
      */
      template <size_t L>
      std::array<W, L> stash_value() const {
         static_assert(L >= N);
         std::array<W, L> stash = {};
         for(size_t i = 0; i != N; ++i) {
            stash[i] = m_val[i];
         }
         return stash;
      }

      /**
      * Restore the value previously stashed
      *
      * See pcurves_wrap.h for why/where this is used
      */
      template <size_t L>
      static Self from_stash(const std::array<W, L>& stash) {
         static_assert(L >= N);
         std::array<W, N> val = {};
         for(size_t i = 0; i != N; ++i) {
            val[i] = stash[i];
         }
         return Self(val);
      }

      /**
      * Deserialize an integer from a bytestring
      *
      * Returns nullopt if the input is an encoding greater than or equal P
      *
      * This function also requires that the bytestring be exactly of the expected
      * length; short bytestrings, or a long bytestring with leading zero bytes, are
      * also rejected.
      */
      static std::optional<Self> deserialize(std::span<const uint8_t> bytes) {
         // Conditional ok: input length is public
         if(bytes.size() != Self::BYTES) {
            return {};
         }

         const auto words = bytes_to_words<W, N, BYTES>(bytes.first<Self::BYTES>());

         // Conditional acceptable: std::optional is implicitly not constant time
         if(!bigint_ct_is_lt(words.data(), N, P.data(), N).as_bool()) {
            return {};
         }

         // Safe because we checked above that words is an integer < P
         return Self::from_words(words);
      }

      /**
      * Modular reduce a larger input
      *
      * This takes a bytestring that is at most twice the length of the modulus, and
      * modular reduces it.
      */
      template <size_t L>
      static constexpr Self from_wide_bytes(std::span<const uint8_t, L> bytes) {
         static_assert(8 * L <= 2 * Self::BITS);
         std::array<uint8_t, 2 * BYTES> padded_bytes = {};
         copy_mem(std::span{padded_bytes}.template last<L>(), bytes);
         return Self(Rep::wide_to_rep(bytes_to_words<W, 2 * N, 2 * BYTES>(std::span{padded_bytes})));
      }

      /**
      * Modular reduce a larger input
      *
      * This takes a bytestring that is at most twice the length of the modulus, and
      * modular reduces it.
      */
      static constexpr std::optional<Self> from_wide_bytes_varlen(std::span<const uint8_t> bytes) {
         // Conditional ok: input length is public
         if(bytes.size() > 2 * Self::BYTES) {
            return {};
         }

         std::array<uint8_t, 2 * Self::BYTES> padded_bytes = {};
         copy_mem(std::span{padded_bytes}.last(bytes.size()), bytes);
         return Self(Rep::wide_to_rep(bytes_to_words<W, 2 * N, 2 * BYTES>(std::span{padded_bytes})));
      }

      /**
      * Return a random integer value in [1,p)
      *
      * This uses rejection sampling. This could have alternatively been implemented
      * by oversampling the random number generator and then performing a wide
      * reduction. The main reason that approach is avoided here is because it makes
      * testing ECDSA-style known answer tests more difficult.
      *
      * This function avoids returning zero since in almost all contexts where a
      * random integer is desired we want a random integer in Z_p*
      */
      static Self random(RandomNumberGenerator& rng) {
         constexpr size_t MAX_ATTEMPTS = 1000;

         std::array<uint8_t, Self::BYTES> buf{};

         for(size_t i = 0; i != MAX_ATTEMPTS; ++i) {
            rng.randomize(buf);

            // Zero off high bits that if set would certainly cause us
            // to be out of range
            if constexpr(Self::BITS % 8 != 0) {
               constexpr uint8_t mask = 0xFF >> (8 - (Self::BITS % 8));
               buf[0] &= mask;
            }

            // Conditionals ok: rejection sampling reveals only values we didn't use
            if(auto s = Self::deserialize(buf)) {
               if(s.value().is_nonzero().as_bool()) {
                  return s.value();
               }
            }
         }

         throw Internal_Error("Failed to generate random Scalar within bounded number of attempts");
      }

      /**
      * Create a small compile time constant
      *
      * Notice this function is consteval, and so can only be called at compile time
      */
      static consteval Self constant(int8_t x) {
         std::array<W, 1> v{};
         v[0] = (x >= 0) ? x : -x;
         const auto s = Self::from_words(v);
         return (x >= 0) ? s : s.negate();
      }

      constexpr void _const_time_poison() const { CT::poison(m_val); }

      constexpr void _const_time_unpoison() const { CT::unpoison(m_val); }

   private:
      constexpr const std::array<W, N>& value() const { return m_val; }

      constexpr const W* data() const { return m_val.data(); }

#if defined(BOTAN_BUILD_COMPILER_IS_GCC)
      // Initialized word by word since GCC copies arrays using 16 byte loads,
      // which stall when v was just written by 8 byte stores
      explicit constexpr IntMod(const std::array<W, N>& v) : IntMod(v, std::make_index_sequence<N>{}) {}

      template <size_t... I>
      constexpr IntMod(const std::array<W, N>& v, std::index_sequence<I...> /*unused*/) : m_val{v[I]...} {}
#else
      explicit constexpr IntMod(std::array<W, N> v) : m_val(v) {}
#endif

      /**
      * Construct by reducing a double width product
      *
      * Here the result of the reduction initializes m_val directly. Using
      * the constructors above instead would copy it out of the temporary that
      * redc returned, and unless redc was inlined, compilers perform that copy
      * using 16 byte loads of a value that was just written using 8 byte
      * stores, which stalls.
      */
      struct Reduce {};

      constexpr BOTAN_FORCE_INLINE IntMod(Reduce /*tag*/, const std::array<W, 2 * N>& z) : m_val(Rep::redc(z)) {}

      std::array<W, N> m_val;
};

/**
* Affine Curve Point
*
* This contains a pair of integers (x,y) which satisfy the curve equation
*/
template <typename FieldElement>
class AffineCurvePoint final {
   public:
      static constexpr size_t BYTES = 1 + 2 * FieldElement::BYTES;

      using Self = AffineCurvePoint<FieldElement>;

      // Note this constructor does not check the validity of the x/y pair
      // This must be verified prior to this constructor being called
      constexpr AffineCurvePoint(const FieldElement& x, const FieldElement& y) : m_x(x), m_y(y) {}

      constexpr AffineCurvePoint() : m_x(FieldElement::zero()), m_y(FieldElement::zero()) {}

      static constexpr Self identity() { return Self(FieldElement::zero(), FieldElement::zero()); }

      // Helper for ct_select of pcurves_generic
      static constexpr Self identity(const Self& /*unused*/) {
         return Self(FieldElement::zero(), FieldElement::zero());
      }

      constexpr CT::Choice is_identity() const { return x().is_zero() && y().is_zero(); }

      AffineCurvePoint(const Self& other) = default;
      AffineCurvePoint(Self&& other) = default;
      AffineCurvePoint& operator=(const Self& other) = default;
      AffineCurvePoint& operator=(Self&& other) = default;
      ~AffineCurvePoint() = default;

      constexpr Self negate() const { return Self(x(), y().negate()); }

      /**
      * Serialize the point in uncompressed format
      */
      constexpr void serialize_to(std::span<uint8_t, Self::BYTES> bytes) const {
         BOTAN_STATE_CHECK(this->is_identity().as_bool() == false);
         BufferStuffer pack(bytes);
         pack.append(0x04);
         x().serialize_to(pack.next<FieldElement::BYTES>());
         y().serialize_to(pack.next<FieldElement::BYTES>());
         BOTAN_DEBUG_ASSERT(pack.full());
      }

      /**
      * If idx is zero then return the identity element. Otherwise return pts[idx - 1]
      *
      * Returns the identity element also if idx is out of range
      */
      static constexpr auto ct_select(std::span<const Self> pts, size_t idx) {
         auto result = Self::identity(pts[0]);

         // Intentionally wrapping; set to maximum size_t if idx == 0
         const size_t idx1 = idx - 1;

#if defined(BOTAN_HAS_PCURVES_AVX2)
         if(!std::is_constant_evaluated() && CPUID::has(CPUID::Feature::AVX2)) {
            static_assert(std::is_trivially_copyable_v<Self> && std::is_standard_layout_v<Self>);
            static_assert(sizeof(Self) % sizeof(uint64_t) == 0);

            pcurves_ct_select_avx2<sizeof(Self) / sizeof(uint64_t)>(&result, pts.data(), pts.size(), idx1);
            return result;
         }
#endif

#if defined(BOTAN_HAS_PCURVES_SIMD32)
         if(!std::is_constant_evaluated() && CPUID::has(CPUID::Feature::SIMD_4X32)) {
            static_assert(std::is_trivially_copyable_v<Self> && std::is_standard_layout_v<Self>);

            pcurves_ct_select_simd32<sizeof(Self)>(&result, pts.data(), pts.size(), idx1);
            return result;
         }
#endif

         for(size_t i = 0; i != pts.size(); ++i) {
            const auto found = CT::Mask<size_t>::is_equal(idx1, i).as_choice();
            // The result starts as all zeros, and at most one entry is selected
            FieldElement::conditional_or(result.m_x, result.m_y, found, pts[i].m_x, pts[i].m_y);
         }

         return result;
      }

      /**
      * Return the affine x coordinate
      */
      constexpr const FieldElement& x() const { return m_x; }

      /**
      * Return the affine y coordinate
      */
      constexpr const FieldElement& y() const { return m_y; }

      /**
      * Conditional assignment of an affine point
      */
      constexpr void conditional_assign(CT::Choice cond, const Self& pt) {
         FieldElement::conditional_assign(m_x, m_y, cond, pt.x(), pt.y());
      }

      constexpr void _const_time_poison() const { CT::poison_all(m_x, m_y); }

      constexpr void _const_time_unpoison() const { CT::unpoison_all(m_x, m_y); }

   private:
      FieldElement m_x;
      FieldElement m_y;
};

/**
* Projective curve point
*
* This uses Jacobian coordinates
*/
template <typename FieldElement, typename Params>
class ProjectiveCurvePoint final {
   public:
      // We can't pass a FieldElement directly because FieldElement is
      // not "structural" due to having private members, so instead
      // recreate it here from the words.
      static constexpr FieldElement A = FieldElement::from_words(Params::AW);

      static constexpr bool A_is_zero = A.is_zero().as_bool();
      static constexpr bool A_is_minus_3 = (A == FieldElement::constant(-3)).as_bool();

      using Self = ProjectiveCurvePoint<FieldElement, Params>;
      using AffinePoint = AffineCurvePoint<FieldElement>;

      /**
      * Convert a point from affine to projective form
      */
      static constexpr Self from_affine(const AffinePoint& pt) {
         /*
         * If the point is the identity element (x=0, y=0) then instead of
         * creating (x, y, 1) = (0, 0, 1) we want our projective identity
         * encoding of (0, 1, 0)
         *
         * Which we can achieve by a conditional swap of y and z if the
         * affine point is the identity.
         */

         const auto x = pt.x();
         auto y = pt.y();
         auto z = FieldElement::one();

         FieldElement::conditional_swap(pt.is_identity(), y, z);

         return ProjectiveCurvePoint(x, y, z);
      }

      /**
      * Return the identity element
      */
      static constexpr Self identity() { return Self(FieldElement::zero(), FieldElement::one(), FieldElement::zero()); }

      /**
      * Default constructor: the identity element
      */
      constexpr ProjectiveCurvePoint() :
            m_x(FieldElement::zero()), m_y(FieldElement::one()), m_z(FieldElement::zero()) {}

      /**
      * Affine constructor: take x/y coordinates
      */
      constexpr ProjectiveCurvePoint(const FieldElement& x, const FieldElement& y) :
            m_x(x), m_y(y), m_z(FieldElement::one()) {}

      /**
      * Projective constructor: take x/y/z coordinates
      */
      constexpr ProjectiveCurvePoint(const FieldElement& x, const FieldElement& y, const FieldElement& z) :
            m_x(x), m_y(y), m_z(z) {}

      ProjectiveCurvePoint(const Self& other) = default;
      ProjectiveCurvePoint(Self&& other) = default;
      ProjectiveCurvePoint& operator=(const Self& other) = default;
      ProjectiveCurvePoint& operator=(Self&& other) = default;
      ~ProjectiveCurvePoint() = default;

      friend constexpr Self operator+(const Self& a, const Self& b) { return Self::add(a, b); }

      friend constexpr Self operator+(const Self& a, const AffinePoint& b) { return Self::add_mixed(a, b); }

      friend constexpr Self operator+(const AffinePoint& a, const Self& b) { return Self::add_mixed(b, a); }

      constexpr Self& operator+=(const Self& other) {
         (*this) = (*this) + other;
         return (*this);
      }

      constexpr Self& operator+=(const AffinePoint& other) {
         (*this) = (*this) + other;
         return (*this);
      }

      friend constexpr Self operator-(const Self& a, const Self& b) { return a + b.negate(); }

      constexpr CT::Choice is_identity() const { return z().is_zero(); }

      constexpr void conditional_assign(CT::Choice cond, const Self& pt) {
         FieldElement::conditional_assign(m_x, m_y, m_z, cond, pt.x(), pt.y(), pt.z());
      }

      /**
      * Mixed (projective + affine) point addition
      */
      constexpr static Self add_mixed(const Self& a, const AffinePoint& b) {
         return point_add_mixed<Self, AffinePoint, FieldElement>(a, b, FieldElement::one(), A);
      }

      /**
      * Mixed point addition on an isomorphic curve with the given a coefficient
      */
      constexpr static Self add_mixed_iso(const Self& a, const AffinePoint& b, const FieldElement& curve_a) {
         return point_add_mixed<Self, AffinePoint, FieldElement>(a, b, FieldElement::one(), curve_a);
      }

      /**
      * Mixed point addition, additionally returning H (the sum has Z = a.z * H)
      */
      constexpr static std::pair<Self, FieldElement> add_mixed_h(const Self& a, const AffinePoint& b) {
         return point_add_mixed_h<Self, AffinePoint, FieldElement>(a, b, FieldElement::one(), A);
      }

      // Either add or subtract based on the CT::Choice
      constexpr static Self add_or_sub(const Self& a, const AffinePoint& b, CT::Choice sub) {
         return point_add_or_sub_mixed<Self, AffinePoint, FieldElement>(a, b, sub, FieldElement::one(), A);
      }

      /**
      * Either add or subtract, on an isomorphic curve with the given a coefficient
      */
      constexpr static Self add_or_sub_iso(const Self& a,
                                           const AffinePoint& b,
                                           CT::Choice sub,
                                           const FieldElement& curve_a) {
         return point_add_or_sub_mixed<Self, AffinePoint, FieldElement>(a, b, sub, FieldElement::one(), curve_a);
      }

      /**
      * Projective point addition
      */
      constexpr static Self add(const Self& a, const Self& b) { return point_add<Self, FieldElement>(a, b); }

      /**
      * Iterated point doubling
      */
      constexpr Self dbl_n(size_t n) const {
         if constexpr(Self::A_is_minus_3) {
            return dbl_n_a_minus_3(*this, n);
         } else if constexpr(Self::A_is_zero) {
            return dbl_n_a_zero(*this, n);
         } else {
            return dbl_n_generic(*this, A, n);
         }
      }

      /**
      * Iterated point doubling on an isomorphic curve with the given a coefficient
      *
      * If a is zero on this curve it is zero on any isomorphic curve, so the
      * argument is ignored in that case.
      */
      constexpr Self dbl_n_iso(const FieldElement& a, size_t n) const {
         if constexpr(Self::A_is_zero) {
            return dbl_n_a_zero(*this, n);
         } else {
            return dbl_n_generic(*this, a, n);
         }
      }

      /**
      * Point doubling on an isomorphic curve with the given a coefficient
      */
      constexpr Self dbl_iso(const FieldElement& a) const {
         if constexpr(Self::A_is_zero) {
            return dbl_a_zero(*this);
         } else {
            return dbl_generic(*this, a);
         }
      }

      /**
      * Point doubling
      */
      constexpr Self dbl() const {
         if constexpr(Self::A_is_minus_3) {
            return dbl_a_minus_3(*this);
         } else if constexpr(Self::A_is_zero) {
            return dbl_a_zero(*this);
         } else {
            return dbl_generic(*this, A);
         }
      }

      /**
      * Point negation
      */
      constexpr Self negate() const { return Self(x(), y().negate(), z()); }

      /**
      * Randomize the point representation
      *
      * Projective coordinates are redundant; if (x,y,z) is a projective
      * point then so is (x*r^2,y*r^3,z*r) for any non-zero r.
      */
      void randomize_rep(const FieldElement& r) {
         const auto r2 = r.square();
         const auto r3 = r2 * r;

         m_x *= r2;
         m_y *= r3;
         m_z *= r;
      }

      /**
      * Return the projective x coordinate
      */
      constexpr const FieldElement& x() const { return m_x; }

      /**
      * Return the projective y coordinate
      */
      constexpr const FieldElement& y() const { return m_y; }

      /**
      * Return the projective z coordinate
      */
      constexpr const FieldElement& z() const { return m_z; }

      constexpr void _const_time_poison() const { CT::poison_all(m_x, m_y, m_z); }

      constexpr void _const_time_unpoison() const { CT::unpoison_all(m_x, m_y, m_z); }

   private:
      FieldElement m_x;
      FieldElement m_y;
      FieldElement m_z;
};

/**
* Elliptic Curve Parameters
*
* These are constructed using compile time strings which contain the relevant values
* (P, A, B, the group order, and the group generator x/y coordinates)
*/
template <StringLiteral PS,
          StringLiteral AS,
          StringLiteral BS,
          StringLiteral NS,
          StringLiteral GXS,
          StringLiteral GYS,
          int8_t ZI = 0>
class EllipticCurveParameters {
   public:
      typedef word W;

      static constexpr auto PW = hex_to_words<W>(PS.value);
      static constexpr auto NW = hex_to_words<W>(NS.value);
      static constexpr auto AW = hex_to_words<W>(AS.value);
      static constexpr auto BW = hex_to_words<W>(BS.value);
      static constexpr auto GXW = hex_to_words<W>(GXS.value);
      static constexpr auto GYW = hex_to_words<W>(GYS.value);

      static constexpr int8_t Z = ZI;
};

/**
* This exists solely as a hack which somewhat reduces symbol lengths
*/
template <WordType WI, size_t NI, std::array<WI, NI> PI>
struct IntParams {
   public:
      typedef WI W;
      static constexpr size_t N = NI;
      static constexpr auto P = PI;
};

/**
* Elliptic Curve
*
* Takes as input a set of parameters, and instantiates the elliptic curve
*/
template <typename Params, template <typename FieldParamsT> typename FieldRep = MontgomeryRep>
class EllipticCurve {
   public:
      typedef typename Params::W W;

      typedef W WordType;

      static constexpr auto PW = Params::PW;
      static constexpr auto NW = Params::NW;
      static constexpr auto AW = Params::AW;

      // Simplifying assumption
      static_assert(PW.size() == NW.size());

      static constexpr size_t Words = PW.size();

      class ScalarParams final : public IntParams<W, Words, NW> {};

      using Scalar = IntMod<MontgomeryRep<ScalarParams>>;

      class FieldParams final : public IntParams<W, Words, PW> {};

      using FieldElement = IntMod<FieldRep<FieldParams>>;

      using AffinePoint = AffineCurvePoint<FieldElement>;
      using ProjectivePoint = ProjectiveCurvePoint<FieldElement, Params>;

      static constexpr size_t OrderBits = Scalar::BITS;
      static constexpr size_t PrimeFieldBits = FieldElement::BITS;

      static constexpr FieldElement A = FieldElement::from_words(Params::AW);
      static constexpr FieldElement B = FieldElement::from_words(Params::BW);

      static_assert(B.is_nonzero().as_bool(), "B must be non-zero");

      static constexpr AffinePoint G =
         AffinePoint(FieldElement::from_words(Params::GXW), FieldElement::from_words(Params::GYW));

      static constexpr FieldElement SSWU_Z = FieldElement::constant(Params::Z);

      static constexpr bool ValidForSswuHash =
         (Params::Z != 0 && A.is_nonzero().as_bool() && B.is_nonzero().as_bool() && FieldElement::P_MOD_4 == 3);

      static constexpr bool OrderIsLessThanField = bigint_cmp(NW.data(), Words, PW.data(), Words) == -1;

      /**
      * Return (x^3 + A*x + B) mod p
      */
      static constexpr FieldElement x3_ax_b(const FieldElement& x) { return (x.square() + A) * x + B; }
};

/**
* Blinded Scalar
*
* This randomizes the scalar representation by computing s + n*k,
* where n is the group order and k is a random value
*
* Note that the field arithmetic and point multiplication algorithms
* implemented in this file are already constant time; blinding is used here as
* an additional precaution to guard against compilers introducing conditional
* jumps where not expected.
*
* If the provided RNG is not seeded, blinding is skipped and the scalar
* is used directly. This allows blinding to be disabled at runtime.
*/
template <typename C, size_t WindowBits>
class BlindedScalarBits final {
   private:
      typedef typename C::W W;

      static constexpr size_t BlindingBits = scalar_blinding_bits(C::OrderBits);

      static_assert(BlindingBits < C::Scalar::BITS);

   public:
      // Maximum number of bits (used for table sizing)
      static constexpr size_t Bits = C::Scalar::BITS + BlindingBits;

      static constexpr size_t MaskWords = (BlindingBits + WordInfo<W>::bits - 1) / WordInfo<W>::bits;
      static constexpr size_t MaskBytes = MaskWords * WordInfo<W>::bytes;

      size_t bits() const { return m_bits; }

      /**
      * Blind the scalar using the idx'th mask of the provided BlindingRandomness
      */
      template <typename Randomness>
      BlindedScalarBits(const typename C::Scalar& scalar, const Randomness& randomness, size_t idx = 0) {
         // Conditional ok: caller's RNG state (seeded vs not) is presumed public
         if(BlindingBits > 0 && randomness.seeded()) {
            constexpr size_t n_words = C::Words;

            W mask[n_words] = {0};
            load_le(mask, randomness.mask(idx).data(), MaskWords);

            // Mask to exactly BlindingBits
            constexpr size_t ExcessBits = MaskWords * WordInfo<W>::bits - BlindingBits;
            if constexpr(ExcessBits > 0) {
               constexpr W ExcessMask = (static_cast<W>(1) << (WordInfo<W>::bits - ExcessBits)) - 1;
               mask[MaskWords - 1] &= ExcessMask;
            }

            // Set top and bottom bits of mask
            constexpr size_t TopMaskBit = (BlindingBits - 1) % WordInfo<W>::bits;
            mask[(BlindingBits - 1) / WordInfo<W>::bits] |= static_cast<W>(1) << TopMaskBit;
            mask[0] |= 1;

            W mask_n[2 * n_words] = {0};

            const auto sw = scalar.to_words();

            // Compute masked scalar s + k*n
            comba_mul<n_words>(mask_n, mask, C::NW.data());
            bigint_add2(mask_n, 2 * n_words, sw.data(), sw.size());

            std::reverse(mask_n, mask_n + 2 * n_words);
            m_bytes = store_be<std::vector<uint8_t>>(mask_n);
            m_bits = C::Scalar::BITS + BlindingBits;
         } else {
            // No RNG available, skip blinding
            m_bytes.resize(C::Scalar::BYTES);
            scalar.serialize_to(std::span{m_bytes}.template first<C::Scalar::BYTES>());
            m_bits = C::Scalar::BITS;
         }
      }

      size_t get_window(size_t offset) const {
         // Extract a WindowBits sized window out of s, depending on offset.
         return read_window_bits<WindowBits>(std::span{m_bytes}, offset);
      }

      ~BlindedScalarBits() { secure_zeroize_buffer(m_bytes.data(), m_bytes.size()); }

      BlindedScalarBits(const BlindedScalarBits& other) = delete;
      BlindedScalarBits(BlindedScalarBits&& other) = delete;
      BlindedScalarBits& operator=(const BlindedScalarBits& other) = delete;
      BlindedScalarBits& operator=(BlindedScalarBits&& other) = delete;

   private:
      std::vector<uint8_t> m_bytes;
      size_t m_bits;
};

/**
* The randomness consumed by one blinded scalar multiplication
*
* The scalar masks, the projective re-randomizations, and the random curve
* isomorphism of the point table are drawn from the RNG with a single request,
* since each request has a fixed cost that dominates for small outputs.
*
* If the provided RNG is not seeded, no randomness is drawn and blinding is
* skipped; the isomorphism parameter is then one.
*/
template <typename C, size_t Scalars = 1>
class BlindingRandomness final {
   public:
      /// Each multiplication re-randomizes the accumulator this many times
      static constexpr size_t Rerandomizations = 4;

   private:
      using FieldElement = typename C::FieldElement;

      // The length of the mask does not depend on the window size
      static constexpr size_t MaskBytes = BlindedScalarBits<C, 1>::MaskBytes;

      // Reducing 64 extra bits mod p leaves a negligible bias
      static constexpr size_t WideBytes = FieldElement::BYTES + 8;

      // Total number of bytes consumed from the RNG
      static constexpr size_t RandomBytes = Scalars * MaskBytes + (Rerandomizations + 1) * WideBytes;

   public:
      explicit BlindingRandomness(RandomNumberGenerator& rng) {
         // Conditional ok: caller's RNG state (seeded vs not) is presumed public
         if(rng.is_seeded()) {
            std::array<uint8_t, RandomBytes> buf{};
            rng.randomize(buf);
            this->load(buf);
         }
      }

      /**
      * Create the randomness for two separate multiplications using a single RNG request
      */
      static std::pair<BlindingRandomness, BlindingRandomness> create_pair(RandomNumberGenerator& rng) {
         std::pair<BlindingRandomness, BlindingRandomness> r{BlindingRandomness(), BlindingRandomness()};

         // Conditional ok: caller's RNG state (seeded vs not) is presumed public
         if(rng.is_seeded()) {
            std::array<uint8_t, 2 * RandomBytes> buf{};
            rng.randomize(buf);

            const std::span<const uint8_t, 2 * RandomBytes> bytes(buf);
            r.first.load(bytes.template first<RandomBytes>());
            r.second.load(bytes.template last<RandomBytes>());
         }

         return r;
      }

      bool seeded() const { return m_seeded; }

      std::span<const uint8_t, MaskBytes> mask(size_t idx) const {
         BOTAN_ASSERT_NOMSG(idx < Scalars);
         return std::span{m_masks}.subspan(idx * MaskBytes).template first<MaskBytes>();
      }

      /**
      * Randomize the projective representation of pt using the idx'th element
      */
      void randomize_rep(typename C::ProjectivePoint& pt, size_t idx) const {
         BOTAN_ASSERT_NOMSG(idx < Rerandomizations);
         // Conditional ok: caller's RNG state (seeded vs not) is presumed public
         if(m_seeded) {
            pt.randomize_rep(m_rerandomizers[idx]);
         }
      }

      /**
      * Return the random curve isomorphism parameter for the point table
      */
      const FieldElement& isomorphism() const { return m_isomorphism; }

   private:
      // Create an unseeded object
      BlindingRandomness() = default;

      void load(std::span<const uint8_t, RandomBytes> buf) {
         const std::span<const uint8_t> bytes(buf);

         copy_mem(m_masks, bytes.first<Scalars * MaskBytes>());

         for(size_t i = 0; i != Rerandomizations; ++i) {
            const auto wide = bytes.subspan(Scalars * MaskBytes + i * WideBytes).first<WideBytes>();
            m_rerandomizers[i] = FieldElement::from_wide_bytes(wide);
         }

         const auto iso = bytes.subspan(Scalars * MaskBytes + Rerandomizations * WideBytes).first<WideBytes>();
         m_isomorphism = FieldElement::from_wide_bytes(iso);
         m_isomorphism.conditional_assign(m_isomorphism.is_zero(), FieldElement::one());

         m_seeded = true;
      }

      bool m_seeded = false;
      std::array<uint8_t, Scalars * MaskBytes> m_masks{};
      std::array<FieldElement, Rerandomizations> m_rerandomizers{};
      FieldElement m_isomorphism = FieldElement::one();
};

template <typename C, size_t WindowBits>
class UnblindedScalarBits final {
   public:
      static constexpr size_t Bits = C::Scalar::BITS;

      explicit UnblindedScalarBits(const typename C::Scalar& scalar) { scalar.serialize_to(std::span{m_bytes}); }

      size_t bits() const { return Bits; }

      size_t get_window(size_t offset) const {
         // Extract a WindowBits sized window out of s, depending on offset.
         return read_window_bits<WindowBits>(std::span{m_bytes}, offset);
      }

   private:
      std::array<uint8_t, C::Scalar::BYTES> m_bytes;
};

/**
* Width W non-adjacent form of a public scalar
*
* Each digit is either zero or an odd integer with absolute value less
* than 2^(W-1). The recoding is variable time and the digits are stored
* in plain memory, so this is only usable when the scalar is public.
*/
template <typename C, size_t W>
class WnafScalar final {
   public:
      static_assert(W >= 2 && W <= 7);

      // A wNAF has at most one more digit than the scalar has bits
      static constexpr size_t MaxDigits = C::Scalar::BITS + 1;

      explicit WnafScalar(const typename C::Scalar& scalar) : m_digits{}, m_len(0) {
         using Word = typename C::W;
         constexpr size_t WordBits = WordInfo<Word>::bits;
         constexpr Word WindowMask = (static_cast<Word>(1) << W) - 1;
         constexpr Word HalfWindow = static_cast<Word>(1) << (W - 1);

         // One extra word so that subtracting a negative digit cannot overflow
         std::array<Word, C::Words + 1> k = {};
         const auto sw = scalar.to_words();
         std::copy(sw.begin(), sw.end(), k.begin());

         // Conditionals ok: this function is variable time
         size_t i = 0;
         for(;;) {
            bool k_is_zero = true;
            for(const auto w : k) {
               k_is_zero = k_is_zero && (w == 0);
            }
            if(k_is_zero) {
               break;
            }

            size_t shift = 1;

            if((k[0] & 1) == 1) {
               BOTAN_DEBUG_ASSERT(i < MaxDigits);

               const Word d = k[0] & WindowMask;

               if(d >= HalfWindow) {
                  // Negative digit (d - 2^W); subtracting it adds 2^W - d to k
                  m_digits[i] = static_cast<int8_t>(static_cast<int>(d) - (1 << W));
                  Word carry = (static_cast<Word>(1) << W) - d;
                  for(size_t j = 0; j != k.size() && carry > 0; ++j) {
                     const Word t = k[j] + carry;
                     carry = (t < k[j]) ? 1 : 0;
                     k[j] = t;
                  }
               } else {
                  m_digits[i] = static_cast<int8_t>(d);
                  Word borrow = d;
                  for(size_t j = 0; j != k.size() && borrow > 0; ++j) {
                     const Word t = k[j] - borrow;
                     borrow = (k[j] < borrow) ? 1 : 0;
                     k[j] = t;
                  }
               }

               m_len = i + 1;

               // k is now a multiple of 2^W, so the next W-1 digits are zero
               shift = W;
            }

            for(size_t j = 0; j != k.size(); ++j) {
               k[j] >>= shift;
               if(j + 1 != k.size()) {
                  k[j] |= k[j + 1] << (WordBits - shift);
               }
            }

            i += shift;
         }
      }

      /// Return the number of digits, ie one more than the index of the top nonzero digit
      size_t length() const { return m_len; }

      int8_t digit(size_t i) const { return m_digits[i]; }

   private:
      std::array<int8_t, MaxDigits> m_digits;
      size_t m_len;
};

template <typename C, size_t W>
class PrecomputedBaseMulTable final {
   public:
      typedef typename C::Scalar Scalar;
      typedef typename C::AffinePoint AffinePoint;
      typedef typename C::ProjectivePoint ProjectivePoint;

      static constexpr size_t WindowBits = W;
      static_assert(WindowBits >= 1 && WindowBits <= 8);

      // W+1 bit extraction windows for Booth recoding overlap
      using BlindedScalar = BlindedScalarBits<C, WindowBits + 1>;

      // +1 for Booth carry: if the top window's sign bit is set, the
      // carry propagates into an extra window
      explicit PrecomputedBaseMulTable(const AffinePoint& p) :
            m_table(basemul_booth_setup<C, WindowBits>(p, BlindedScalar::Bits + 1)) {}

      ProjectivePoint mul(const Scalar& s, RandomNumberGenerator& rng) const {
         return this->mul(s, BlindingRandomness<C>(rng));
      }

      ProjectivePoint mul(const Scalar& s, const BlindingRandomness<C>& blinding) const {
         const BlindedScalar scalar(s, blinding);
         return basemul_booth_exec<C, WindowBits>(m_table, scalar, blinding);
      }

      /**
      * Variable time multiplication, returning accum + s*P
      *
      * Only for use with public scalars, eg during signature verification
      */
      ProjectivePoint mul_vartime(const Scalar& s, const ProjectivePoint& accum) const {
         const UnblindedScalarBits<C, WindowBits + 1> scalar(s);
         return basemul_booth_exec_vartime<C, WindowBits>(m_table, scalar, accum);
      }

   private:
      std::vector<AffinePoint> m_table;
};

/**
* Multiplication by a fixed point which is not the generator
*
* The W bit windows of the scalar are handled using one table for every S windows.
* See fixedpoint_booth_setup for details. The point itself is assumed to be public.
*/
template <typename C, size_t W, size_t S>
class PrecomputedFixedPointMulTable final {
   public:
      using Scalar = typename C::Scalar;
      using AffinePoint = typename C::AffinePoint;
      using ProjectivePoint = typename C::ProjectivePoint;

      // W+1 bit extraction windows for Booth recoding overlap
      using BlindedScalar = BlindedScalarBits<C, W + 1>;

      // +1 for the Booth carry out of the top window
      explicit PrecomputedFixedPointMulTable(const AffinePoint& p) :
            m_table(fixedpoint_booth_setup<C, W, S>(p, BlindedScalar::Bits + 1)) {}

      /**
      * Constant time multiplication, returning s*P
      */
      ProjectivePoint mul(const Scalar& s, const BlindingRandomness<C>& blinding) const {
         const BlindedScalar scalar(s, blinding);
         return fixedpoint_booth_exec<C, W, S>(m_table, scalar, blinding);
      }

      /**
      * Variable time multiplication, returning s*P
      */
      ProjectivePoint mul_vartime(const Scalar& s) const {
         const UnblindedScalarBits<C, W + 1> scalar(s);
         return fixedpoint_booth_exec_vartime<C, W, S>(m_table, scalar);
      }

   private:
      std::vector<AffinePoint> m_table;
};

// Number of full windows in a scalar of sb bits, and the size of the leading partial window
constexpr size_t booth_full_windows(size_t sb, size_t wb) {
   if(sb % wb == 0) {
      return (sb - 1) / wb;
   } else {
      return sb / wb;
   }
}

constexpr size_t booth_initial_shift(size_t sb, size_t wb) {
   if(sb % wb == 0) {
      return wb;
   } else {
      return sb - (sb / wb) * wb;
   }
}

/**
* Variable point multiplication
*
* This is a fixed window multiplication with Booth recoding, using a table
* [1*P, 2*P, ..., 2^W*P] with a shared Z coordinate. The scalar blinding,
* the accumulator re-randomizations, and the random curve isomorphism of
* the table all come from a single RNG request.
*/
template <typename C, size_t W>
typename C::ProjectivePoint varpoint_mul(const typename C::AffinePoint& p,
                                         const typename C::Scalar& s,
                                         const BlindingRandomness<C>& blinding) {
   using ProjectivePoint = typename C::ProjectivePoint;

   constexpr size_t TableBits = W;
   static_assert(TableBits >= 1 && TableBits <= 7);

   constexpr size_t WindowBits = TableBits + 1;

   using BlindedScalar = BlindedScalarBits<C, WindowBits + 1>;

   // 2^W elements [1*P, 2*P, ..., 2^W*P]
   constexpr size_t TableSize = 1 << TableBits;

   const SharedZPointTable<C> table(p, TableSize, C::A, blinding.isomorphism());
   const BlindedScalar bits(s, blinding);

   const size_t scalar_bits = bits.bits();
   const size_t full_windows = booth_full_windows(scalar_bits + 1, WindowBits);
   const size_t initial_shift = booth_initial_shift(scalar_bits + 1, WindowBits);

   BOTAN_DEBUG_ASSERT(full_windows * WindowBits + initial_shift == scalar_bits + 1);
   BOTAN_DEBUG_ASSERT(initial_shift > 0);

   auto accum = ProjectivePoint::identity();

   for(size_t i = 0; i != full_windows; ++i) {
      const size_t idx = scalar_bits - initial_shift - WindowBits * i;

      const size_t w_i = bits.get_window(idx);
      const auto [tidx, tneg] = booth_recode<WindowBits>(w_i);

      // Conditional ok: loop iteration count is public
      if(i == 0) {
         accum = ProjectivePoint::from_affine(table.ct_select(tidx));
         accum.conditional_assign(tneg, accum.negate());
      } else {
         accum = ProjectivePoint::add_or_sub_iso(accum, table.ct_select(tidx), tneg, table.a());
      }

      accum = accum.dbl_n_iso(table.a(), WindowBits);

      // Conditional ok: loop iteration count is public
      if(i < BlindingRandomness<C>::Rerandomizations) {
         blinding.randomize_rep(accum, i);
      }
   }

   // final window (note one bit shorter than previous reads)
   const size_t w_l = bits.get_window(0) & ((1 << WindowBits) - 1);
   const auto [tidx, tneg] = booth_recode<WindowBits>(w_l << 1);
   accum = ProjectivePoint::add_or_sub_iso(accum, table.ct_select(tidx), tneg, table.a());

   // Map back from the isomorphic curve
   return ProjectivePoint(accum.x(), accum.y(), accum.z() * table.z());
}

template <typename C, size_t W>
typename C::ProjectivePoint varpoint_mul(const typename C::AffinePoint& p,
                                         const typename C::Scalar& s,
                                         RandomNumberGenerator& rng) {
   return varpoint_mul<C, W>(p, s, BlindingRandomness<C>(rng));
}

/**
* Constant time 2-ary multiplication x*P + y*Q
*
* Uses a joint table of all combinations of W bit windows of the two
* scalars, with a shared Z coordinate.
*/
template <typename C, size_t W>
typename C::ProjectivePoint varpoint_mul2(const typename C::AffinePoint& p,
                                          const typename C::Scalar& x,
                                          const typename C::AffinePoint& q,
                                          const typename C::Scalar& y,
                                          RandomNumberGenerator& rng) {
   // We look at W bits of each scalar per iteration
   static_assert(W >= 1 && W <= 4);

   using BlindedScalar = BlindedScalarBits<C, W>;

   const BlindingRandomness<C, 2> blinding(rng);
   const SharedZPointTable<C> table(mul2_setup<C, W>(p, q), C::A, C::FieldElement::one(), blinding.isomorphism());
   const BlindedScalar x_bits(x, blinding, 0);
   const BlindedScalar y_bits(y, blinding, 1);

   return mul2_exec<C, W>(table, x_bits, y_bits, blinding);
}

/**
* Variable time 2-ary multiplication x*G + y*Q
*
* A common use of 2-ary multiplication is when verifying the commitments
* of an elliptic curve signature. Since in this case the inputs are all
* public, there is no problem with variable time computation.
*
* The generator half is read out of the precomputed base point table and
* so needs no doublings. The variable point half uses a small table of odd
* multiples of Q, indexed by the width W non-adjacent form of y.
*/
template <typename C, size_t W>
class VartimeMul2Table final {
   public:
      static_assert(W >= 2 && W <= 7);

      using Scalar = typename C::Scalar;
      using AffinePoint = typename C::AffinePoint;
      using ProjectivePoint = typename C::ProjectivePoint;

      explicit VartimeMul2Table(const AffinePoint& q) : m_table(odd_multiples_setup_vartime<C, W>(q)) {}

      /**
      * Return the point this table was created for
      */
      const AffinePoint& q() const { return m_table[0]; }

      template <size_t GW>
      ProjectivePoint mul2_vartime(const PrecomputedBaseMulTable<C, GW>& g_table,
                                   const Scalar& x,
                                   const Scalar& y) const {
         // Conditional ok: this function is variable time
         if(x.is_zero().as_bool() && y.is_zero().as_bool()) {
            return ProjectivePoint::identity();
         }

         return g_table.mul_vartime(x, this->mul_vartime(y));
      }

   private:
      // Returns s*Q
      ProjectivePoint mul_vartime(const Scalar& s) const {
         const WnafScalar<C, W> naf(s);

         size_t i = naf.length();

         // Conditional ok: this function is variable time
         if(i == 0) {
            return ProjectivePoint::identity();
         }

         const auto lookup = [&](int8_t d) -> const AffinePoint& {
            const size_t mag = static_cast<size_t>((d < 0) ? -d : d);
            return m_table[(mag - 1) / 2];
         };

         --i;
         auto accum = ProjectivePoint::from_affine(lookup(naf.digit(i)));
         if(naf.digit(i) < 0) {
            accum = accum.negate();
         }

         size_t pending_dbl = 0;

         while(i > 0) {
            --i;
            pending_dbl += 1;

            const int8_t d = naf.digit(i);
            if(d != 0) {
               accum = accum.dbl_n(pending_dbl);
               pending_dbl = 0;
               accum = ProjectivePoint::add_or_sub(accum, lookup(d), CT::Choice::from_int(static_cast<uint8_t>(d < 0)));
            }
         }

         if(pending_dbl > 0) {
            accum = accum.dbl_n(pending_dbl);
         }

         return accum;
      }

      std::vector<AffinePoint> m_table;
};

/**
* SSWU constant C2 - (B / (Z * A))
*
* See RFC 9380 section 6.6.2
*/
template <typename C>
const auto& SSWU_C2()
   requires C::ValidForSswuHash
{
   // TODO(Botan4) Make this a constexpr once compilers have caught up
   static const typename C::FieldElement C2 = C::B * invert_field_element<C>(C::SSWU_Z * C::A);
   return C2;
}

/**
* SSWU constant C1 - (-B / A)
*
* See RFC 9380 section 6.6.2
*/
template <typename C>
const auto& SSWU_C1()
   requires C::ValidForSswuHash
{
   // TODO(Botan4) Make this a constexpr
   // We derive it from C2 to avoid a second inversion
   static const typename C::FieldElement C1 = (SSWU_C2<C>() * C::SSWU_Z).negate();
   return C1;
}

/**
* SSWU constant C3 - sqrt(-Z)
*
* Z is not a square, and neither is -1 since p == 3 (mod 4), so -Z is a square
*/
template <typename C>
const auto& SSWU_C3()
   requires C::ValidForSswuHash
{
   // TODO(Botan4) Make this a constexpr once compilers have caught up
   static const typename C::FieldElement C3 = pow_p_plus_1_over_4<C>(C::SSWU_Z.negate());
   return C3;
}

/**
* Map to curve (SSWU)
*
* See RFC 9380 ("Hashing to Elliptic Curves") section 6.6.2
*/
template <typename C>
inline auto map_to_curve_sswu(const typename C::FieldElement& u) -> typename C::AffinePoint {
   CT::poison(u);
   const auto z_u2 = C::SSWU_Z * u.square();  // z * u^2
   const auto z2_u4 = z_u2.square();
   const auto tv1 = invert_field_element<C>(z2_u4 + z_u2);
   auto x1 = SSWU_C1<C>() * (C::FieldElement::one() + tv1);
   x1.conditional_assign(tv1.is_zero(), SSWU_C2<C>());
   const auto x2 = z_u2 * x1;

   /*
   * By design one of gx1 = g(x1) and gx2 = g(x2) is a square, and we need the
   * square root of whichever one that is. Both can be had from a single
   * exponentiation, as in the sqrt_ratio of RFC 9380 Appendix F.2.1.
   *
   * Let s = gx1^((p+1)/4). If gx1 is a square then s is its square root.
   * Otherwise s^2 = -gx1. In that case, since gx2 = (Z * u^2)^3 * gx1
   *
   *   (s * Z * u^3 * sqrt(-Z))^2 = -gx1 * Z^2 * u^6 * -Z = gx2
   *
   * The identity relating gx2 to gx1 does not hold in the exceptional case
   * where tv1 is zero, but Z is chosen such that then gx1 is a square.
   */
   const auto gx1 = C::x3_ax_b(x1);
   const auto s = pow_p_plus_1_over_4<C>(gx1);
   const auto gx1_is_square = (s.square() == gx1);

   const auto y2 = s * z_u2 * u * SSWU_C3<C>();

   const auto x = C::FieldElement::choose(gx1_is_square, x1, x2);
   const auto y = C::FieldElement::choose(gx1_is_square, s, y2);

   auto pt = typename C::AffinePoint(x, y.correct_sign(u.is_even()));

   CT::unpoison(pt);
   return pt;
}

/**
* Hash to curve (SSWU); RFC 9380
*
* This is the Simplified Shallue-van de Woestijne-Ulas (SSWU) map.
*
* The parameter expand_message models the function of RFC 9380 and is provided
* by higher levels. For the curves implemented here it will typically be XMD,
* but could also be an XOF (expand_message_xof) or a MHF like Argon2.
*
* For details see RFC 9380 sections 3, 5.2 and 6.6.2.
*/
template <typename C, bool RO, std::invocable<std::span<uint8_t>> ExpandMsg>
   requires C::ValidForSswuHash
inline auto hash_to_curve_sswu(const ExpandMsg& expand_message)
   -> std::conditional_t<RO, typename C::ProjectivePoint, typename C::AffinePoint> {
   constexpr size_t SecurityLevel = (C::OrderBits + 1) / 2;
   constexpr size_t L = (C::PrimeFieldBits + SecurityLevel + 7) / 8;
   constexpr size_t Cnt = RO ? 2 : 1;

   std::array<uint8_t, L * Cnt> uniform_bytes = {};
   expand_message(uniform_bytes);

   if constexpr(RO) {
      const auto u0 = C::FieldElement::from_wide_bytes(std::span<const uint8_t, L>(uniform_bytes.data(), L));
      const auto u1 = C::FieldElement::from_wide_bytes(std::span<const uint8_t, L>(uniform_bytes.data() + L, L));

      auto accum = C::ProjectivePoint::from_affine(map_to_curve_sswu<C>(u0));
      accum += map_to_curve_sswu<C>(u1);
      return accum;
   } else {
      const auto u = C::FieldElement::from_wide_bytes(std::span<const uint8_t, L>(uniform_bytes.data(), L));
      return map_to_curve_sswu<C>(u);
   }
}

}  // namespace Botan

#endif
