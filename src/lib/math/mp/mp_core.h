/*
* MPI Algorithms
* (C) 1999-2010,2018,2024 Jack Lloyd
*     2006 Luca Piccarreta
*     2016 Matthias Gierlings
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_MP_CORE_OPS_H_
#define BOTAN_MP_CORE_OPS_H_

#include <botan/assert.h>
#include <botan/types.h>
#include <botan/internal/bit_ops.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/loadstor.h>
#include <botan/internal/mem_utils.h>
#include <botan/internal/mp_asmi.h>
#include <array>
#include <bit>
#include <span>
#include <utility>

namespace Botan {

/*
* If cond == 0, does nothing.
* If cond > 0, swaps x[0:size] with y[0:size]
* Runs in constant time
*/
template <WordType W>
inline constexpr void bigint_cnd_swap(W cnd, W x[], W y[], size_t size) {
   const auto mask = CT::Mask<W>::expand(cnd);

   for(size_t i = 0; i != size; ++i) {
      const W a = x[i];
      const W b = y[i];
      x[i] = mask.select(b, a);
      y[i] = mask.select(a, b);
   }
}

/*
* If cond > 0 adds x[0:size] and y[0:size] and returns carry
* Runs in constant time
*/
template <WordType W>
inline constexpr W bigint_cnd_add(W cnd, W x[], const W y[], size_t size) {
   const auto mask = CT::Mask<W>::expand(cnd).value();

   W carry = 0;

   for(size_t i = 0; i != size; ++i) {
      x[i] = word_add(x[i], y[i] & mask, &carry);
   }

   return (mask & carry);
}

/*
* If cond > 0 subtracts y[0:size] from x[0:size] and returns borrow
* Runs in constant time
*/
template <WordType W>
inline constexpr auto bigint_cnd_sub(W cnd, W x[], const W y[], size_t size) -> W {
   const auto mask = CT::Mask<W>::expand(cnd).value();

   W carry = 0;

   for(size_t i = 0; i != size; ++i) {
      x[i] = word_sub(x[i], y[i] & mask, &carry);
   }

   return (mask & carry);
}

/*
* 2s complement absolute value
* If cond > 0 sets x to ~x + 1
* Runs in constant time
*/
template <WordType W>
inline constexpr void bigint_cnd_abs(W cnd, W x[], size_t size) {
   const auto mask = CT::Mask<W>::expand(cnd);

   W carry = mask.if_set_return(1);
   for(size_t i = 0; i != size; ++i) {
      const W z = word_add(~x[i], static_cast<W>(0), &carry);
      x[i] = mask.select(z, x[i]);
   }
}

/**
* Two operand addition with carry out
*/
template <WordType W>
inline constexpr auto bigint_add2(W x[], size_t x_size, const W y[], size_t y_size) -> W {
   W carry = 0;

   BOTAN_ASSERT(x_size >= y_size, "Expected sizes");

   const size_t blocks = y_size - (y_size % 8);

   for(size_t i = 0; i != blocks; i += 8) {
      carry = word8_add2(x + i, y + i, carry);
   }

   for(size_t i = blocks; i != y_size; ++i) {
      x[i] = word_add(x[i], y[i], &carry);
   }

   for(size_t i = y_size; i != x_size; ++i) {
      x[i] = word_add(x[i], static_cast<W>(0), &carry);
   }

   return carry;
}

/**
* Three operand addition with carry out
*/
template <WordType W>
inline constexpr auto bigint_add3(W z[], const W x[], size_t x_size, const W y[], size_t y_size) -> W {
   if(x_size < y_size) {
      return bigint_add3(z, y, y_size, x, x_size);
   }

   W carry = 0;

   const size_t blocks = y_size - (y_size % 8);

   for(size_t i = 0; i != blocks; i += 8) {
      carry = word8_add3(z + i, x + i, y + i, carry);
   }

   for(size_t i = blocks; i != y_size; ++i) {
      z[i] = word_add(x[i], y[i], &carry);
   }

   for(size_t i = y_size; i != x_size; ++i) {
      z[i] = word_add(x[i], static_cast<W>(0), &carry);
   }

   return carry;
}

/**
* Two operand subtraction
*/
template <WordType W>
inline constexpr auto bigint_sub2(W x[], size_t x_size, const W y[], size_t y_size) -> W {
   W borrow = 0;

   BOTAN_ASSERT(x_size >= y_size, "Expected sizes");

   const size_t blocks = y_size - (y_size % 8);

   for(size_t i = 0; i != blocks; i += 8) {
      borrow = word8_sub2(x + i, y + i, borrow);
   }

   for(size_t i = blocks; i != y_size; ++i) {
      x[i] = word_sub(x[i], y[i], &borrow);
   }

   for(size_t i = y_size; i != x_size; ++i) {
      x[i] = word_sub(x[i], static_cast<W>(0), &borrow);
   }

   return borrow;
}

/**
* Two operand subtraction, x = y - x; assumes y >= x
*/
template <WordType W>
inline constexpr void bigint_sub2_rev(W x[], const W y[], size_t y_size) {
   W borrow = 0;

   for(size_t i = 0; i != y_size; ++i) {
      x[i] = word_sub(y[i], x[i], &borrow);
   }

   BOTAN_ASSERT(borrow == 0, "y must be greater than x");
}

/**
* Three operand subtraction
*
* Expects that x_size >= y_size
*
* Writes to z[0:x_size] and returns borrow
*/
template <WordType W>
inline constexpr auto bigint_sub3(W z[], const W x[], size_t x_size, const W y[], size_t y_size) -> W {
   W borrow = 0;

   BOTAN_ASSERT(x_size >= y_size, "Expected sizes");

   const size_t blocks = y_size - (y_size % 8);

   for(size_t i = 0; i != blocks; i += 8) {
      borrow = word8_sub3(z + i, x + i, y + i, borrow);
   }

   for(size_t i = blocks; i != y_size; ++i) {
      z[i] = word_sub(x[i], y[i], &borrow);
   }

   for(size_t i = y_size; i != x_size; ++i) {
      z[i] = word_sub(x[i], static_cast<W>(0), &borrow);
   }

   return borrow;
}

/**
* Conditional subtraction for Montgomery reduction
*
* This function assumes that (x0 || x) is less than 2*p
*
* Computes z[0:N] = (x0 || x[0:N]) - p[0:N]
*
* If z would be positive, returns z[0:N]
* Otherwise returns original input x
*/
template <WordType W>
inline constexpr void bigint_monty_maybe_sub(size_t N, W z[], W x0, const W x[], const W p[]) {
   W borrow = 0;

   const size_t blocks = N - (N % 8);

   for(size_t i = 0; i != blocks; i += 8) {
      borrow = word8_sub3(z + i, x + i, p + i, borrow);
   }

   for(size_t i = blocks; i != N; ++i) {
      z[i] = word_sub(x[i], p[i], &borrow);
   }

   borrow = (x0 - borrow) > x0;

   CT::conditional_assign_mem(CT::Mask<W>::expand_zero_or_one(borrow), z, x, N);
}

/**
* Conditional subtraction for Montgomery reduction
*
* This function assumes that (x0 || x) is less than 2*p
*
* Computes z[0:N] = (x0 || x[0:N]) - p[0:N]
*
* If z would be positive, returns z[0:N]
* Otherwise returns original input x
*/
template <size_t N, WordType W>
inline constexpr void bigint_monty_maybe_sub(W z[N], W x0, const W x[N], const W y[N]) {
   W borrow = 0;

   for(size_t i = 0; i != N; ++i) {
      z[i] = word_sub(x[i], y[i], &borrow);
   }

   borrow = (x0 - borrow) > x0;

   CT::conditional_assign_mem(CT::Mask<W>::expand_zero_or_one(borrow), z, x, N);
}

/**
* Return abs(x-y), ie if x >= y, then compute z = x - y
* Otherwise compute z = y - x
* No borrow is possible since the result is always >= 0
*
* Returns a Mask: |1| if x < y or |0| if x >= y
* @param z output array of at least N words
* @param x input array of N words
* @param y input array of N words
* @param N length of x and y
* @param ws array of at least 2*N words
*/
template <WordType W>
inline constexpr auto bigint_sub_abs(W z[], const W x[], const W y[], size_t N, W ws[]) -> CT::Mask<W> {
   // Subtract in both direction then conditional copy out the result

   W* ws0 = ws;
   W* ws1 = ws + N;

   W borrow0 = 0;
   W borrow1 = 0;

   const size_t blocks = N - (N % 8);

   for(size_t i = 0; i != blocks; i += 8) {
      borrow0 = word8_sub3(ws0 + i, x + i, y + i, borrow0);
      borrow1 = word8_sub3(ws1 + i, y + i, x + i, borrow1);
   }

   for(size_t i = blocks; i != N; ++i) {
      ws0[i] = word_sub(x[i], y[i], &borrow0);
      ws1[i] = word_sub(y[i], x[i], &borrow1);
   }

   return CT::conditional_copy_mem(CT::Mask<W>::expand_zero_or_one(borrow0), z, ws1, ws0, N);
}

/*
* Shift Operations
*/

// Caller must ensure x[x_words..x_size-1] is zeroed.
template <WordType W>
inline constexpr void bigint_shl1(W x[], size_t x_size, size_t x_words, size_t shift) {
   const size_t word_shift = shift / WordInfo<W>::bits;
   const size_t bit_shift = shift % WordInfo<W>::bits;

   BOTAN_ASSERT_NOMSG(word_shift <= x_size);
   BOTAN_ASSERT_NOMSG(x_words <= x_size - word_shift);

   unchecked_copy_memory(x + word_shift, x, x_words);
   zeroize_buffer(x, word_shift);

   const auto carry_mask = CT::Mask<W>::expand(bit_shift);
   const W carry_shift = carry_mask.if_set_return(WordInfo<W>::bits - bit_shift);

   W carry = 0;
   for(size_t i = word_shift; i != x_size; ++i) {
      const W w = x[i];
      x[i] = (w << bit_shift) | carry;
      carry = carry_mask.if_set_return(w >> carry_shift);
   }
}

template <WordType W>
inline constexpr void bigint_shr1(W x[], size_t x_size, size_t shift) {
   const size_t word_shift = shift / WordInfo<W>::bits;
   const size_t bit_shift = shift % WordInfo<W>::bits;

   const size_t top = x_size >= word_shift ? (x_size - word_shift) : 0;

   if(top > 0) {
      unchecked_copy_memory(x, x + word_shift, top);
   }
   zeroize_buffer(x + top, std::min(word_shift, x_size));

   const auto carry_mask = CT::Mask<W>::expand(bit_shift);
   const W carry_shift = carry_mask.if_set_return(WordInfo<W>::bits - bit_shift);

   W carry = 0;

   for(size_t i = 0; i != top; ++i) {
      const W w = x[top - i - 1];
      x[top - i - 1] = (w >> bit_shift) | carry;
      carry = carry_mask.if_set_return(w << carry_shift);
   }
}

template <WordType W>
inline constexpr void bigint_shl2(W y[], size_t y_size, const W x[], size_t x_size, size_t shift) {
   const size_t word_shift = shift / WordInfo<W>::bits;
   const size_t bit_shift = shift % WordInfo<W>::bits;

   BOTAN_ASSERT_NOMSG(word_shift <= y_size);
   BOTAN_ASSERT_NOMSG(x_size < y_size - word_shift);

   unchecked_copy_memory(y + word_shift, x, x_size);
   zeroize_buffer(y, word_shift);
   zeroize_buffer(y + word_shift + x_size, y_size - word_shift - x_size);

   const auto carry_mask = CT::Mask<W>::expand(bit_shift);
   const W carry_shift = carry_mask.if_set_return(WordInfo<W>::bits - bit_shift);

   W carry = 0;
   for(size_t i = word_shift; i != x_size + word_shift + 1; ++i) {
      const W w = y[i];
      y[i] = (w << bit_shift) | carry;
      carry = carry_mask.if_set_return(w >> carry_shift);
   }
}

template <WordType W>
inline constexpr void bigint_shr2(W y[], size_t y_size, const W x[], size_t x_size, size_t shift) {
   const size_t word_shift = shift / WordInfo<W>::bits;
   const size_t bit_shift = shift % WordInfo<W>::bits;
   const size_t new_size = x_size < word_shift ? 0 : (x_size - word_shift);

   BOTAN_ASSERT_NOMSG(new_size <= y_size);

   if(new_size > 0) {
      unchecked_copy_memory(y, x + word_shift, new_size);
   }
   zeroize_buffer(y + new_size, y_size - new_size);

   const auto carry_mask = CT::Mask<W>::expand(bit_shift);
   const W carry_shift = carry_mask.if_set_return(WordInfo<W>::bits - bit_shift);

   W carry = 0;
   for(size_t i = new_size; i > 0; --i) {
      W w = y[i - 1];
      y[i - 1] = (w >> bit_shift) | carry;
      carry = carry_mask.if_set_return(w << carry_shift);
   }
}

/*
* Linear Multiply - returns the carry
*/
template <WordType W>
[[nodiscard]] inline constexpr auto bigint_linmul2(W x[], size_t x_size, W y) -> W {
   W carry = 0;

   for(size_t i = 0; i != x_size; ++i) {
      x[i] = word_madd2(x[i], y, &carry);
   }

   return carry;
}

template <WordType W>
inline constexpr void bigint_linmul3(W z[], const W x[], size_t x_size, W y) {
   const size_t blocks = x_size - (x_size % 8);

   W carry = 0;

   for(size_t i = 0; i != blocks; i += 8) {
      carry = word8_linmul3(z + i, x + i, y, carry);
   }

   for(size_t i = blocks; i != x_size; ++i) {
      z[i] = word_madd2(x[i], y, &carry);
   }

   z[x_size] = carry;
}

/**
* Compute z[0:N] = z[0:N] - q * y[0:N]
*
* Returns the borrow out, a full word value which the caller must
* subtract from z[N]
*/
template <WordType W>
inline constexpr auto bigint_submul(W z[], const W y[], size_t N, W q) -> W {
   W mul_carry = 0;
   W borrow = 0;

   for(size_t i = 0; i != N; ++i) {
      const W t = word_madd2(y[i], q, &mul_carry);
      z[i] = word_sub(z[i], t, &borrow);
   }

   // Both mul_carry <= W_max - 1 and borrow <= 1, so this cannot overflow
   return mul_carry + borrow;
}

/**
* Compare x and y
* Return -1 if x < y
* Return 0 if x == y
* Return 1 if x > y
*/
template <WordType W>
inline constexpr int32_t bigint_cmp(const W x[], size_t x_size, const W y[], size_t y_size) {
   static_assert(sizeof(W) >= sizeof(uint32_t), "Size assumption");

   const W LT = static_cast<W>(-1);
   const W EQ = 0;
   const W GT = 1;

   const size_t common_elems = std::min(x_size, y_size);

   W result = EQ;  // until found otherwise

   for(size_t i = 0; i != common_elems; i++) {
      const auto is_eq = CT::Mask<W>::is_equal(x[i], y[i]);
      const auto is_lt = CT::Mask<W>::is_lt(x[i], y[i]);

      result = is_eq.select(result, is_lt.select(LT, GT));
   }

   if(x_size < y_size) {
      W mask = 0;
      for(size_t i = x_size; i != y_size; i++) {
         mask |= y[i];
      }

      // If any bits were set in high part of y, then x < y
      result = CT::Mask<W>::is_zero(mask).select(result, LT);
   } else if(y_size < x_size) {
      W mask = 0;
      for(size_t i = y_size; i != x_size; i++) {
         mask |= x[i];
      }

      // If any bits were set in high part of x, then x > y
      result = CT::Mask<W>::is_zero(mask).select(result, GT);
   }

   CT::unpoison(result);
   BOTAN_DEBUG_ASSERT(result == LT || result == GT || result == EQ);
   return static_cast<int32_t>(result);
}

/**
* Compare x and y
* Returns a Mask: |1| if x[0:x_size] < y[0:y_size] or |0| otherwise
* If lt_or_equal is true, returns |1| also for x == y
*/
template <WordType W>
inline constexpr auto bigint_ct_is_lt(const W x[], size_t x_size, const W y[], size_t y_size, bool lt_or_equal = false)
   -> CT::Mask<W> {
   const size_t common_elems = std::min(x_size, y_size);

   auto is_lt = CT::Mask<W>::expand_bool(lt_or_equal);

   for(size_t i = 0; i != common_elems; i++) {
      const auto eq = CT::Mask<W>::is_equal(x[i], y[i]);
      const auto lt = CT::Mask<W>::is_lt(x[i], y[i]);
      is_lt = eq.select_mask(is_lt, lt);
   }

   if(x_size < y_size) {
      W mask = 0;
      for(size_t i = x_size; i != y_size; i++) {
         mask |= y[i];
      }
      // If any bits were set in high part of y, then is_lt should be forced true
      is_lt |= CT::Mask<W>::expand(mask);
   } else if(y_size < x_size) {
      W mask = 0;
      for(size_t i = y_size; i != x_size; i++) {
         mask |= x[i];
      }

      // If any bits were set in high part of x, then is_lt should be false
      is_lt &= CT::Mask<W>::is_zero(mask);
   }

   return is_lt;
}

template <WordType W>
inline constexpr auto bigint_ct_is_eq(const W x[], size_t x_size, const W y[], size_t y_size) -> CT::Mask<W> {
   const size_t common_elems = std::min(x_size, y_size);

   W diff = 0;

   for(size_t i = 0; i != common_elems; i++) {
      diff |= (x[i] ^ y[i]);
   }

   // If any bits were set in high part of x/y, then they are not equal
   if(x_size < y_size) {
      for(size_t i = x_size; i != y_size; i++) {
         diff |= y[i];
      }
   } else if(y_size < x_size) {
      for(size_t i = y_size; i != x_size; i++) {
         diff |= x[i];
      }
   }

   return CT::Mask<W>::is_zero(diff);
}

/**
* Compute the reciprocal floor((2^(2b) - 1) / D) - 2^b of a normalized
* divisor D (ie one with its top bit set)
*
* This is the same value as computed by Algorithms 2 and 3 of
* Möller and Granlund "Improved Division by Invariant Integers".
* (https://gmplib.org/~tege/division-paper.pdf)
*
* Uses compiler provided division instructions where available, and
* Algorithm 2 as the portable 64-bit fallback.
*/
template <WordType W>
constexpr W reciprocal_word(W D) {
   BOTAN_DEBUG_ASSERT((D & WordInfo<W>::top_bit) != 0);

   /*
   * Subtracting 2^b*D from the numerator gives
   * v = floor(((~D)*2^b + (2^b - 1)) / D). Since D is normalized, ~D < D
   * and the quotient fits in a word. See the first part of Section III A
   * in the paper.
   */
   if constexpr(sizeof(W) == 4) {
      const auto nD = ~D;  // Work around spurious MSVC warning
      const typename WordInfo<W>::dword n =
         (static_cast<typename WordInfo<W>::dword>(nD) << WordInfo<W>::bits) | WordInfo<W>::max;
      return static_cast<W>(n / D);
   } else {
      if(!std::is_constant_evaluated()) {
#if defined(BOTAN_MP_USE_X86_64_ASM)
         W quotient = 0;
         W remainder = 0;
         // NOLINTNEXTLINE(*-no-assembler)
         asm("divq %[d]"
             : "=a"(quotient), "=d"(remainder)
             : [d] "r"(D), "a"(WordInfo<W>::max), "d"(static_cast<W>(~D))
             : "cc");
         return quotient;
#elif !defined(BOTAN_BUILD_COMPILER_IS_CLANGCL)
         /* clang-cl has a bug where on encountering a 128/64 division it emits
         * a call to __udivti3() but then fails to link the relevant builtin into
         * the binary, causing a link failure. Work around this by simply omitting
         * such code for clang-cl
         *
         * See https://github.com/llvm/llvm-project/issues/25679
         */
         if constexpr(WordInfo<W>::dword_is_native) {
            typename WordInfo<W>::dword n =
               (static_cast<typename WordInfo<W>::dword>(~D) << WordInfo<W>::bits) | WordInfo<W>::max;
            return static_cast<W>(n / D);
         }
#endif
      }

      // Algorithm 2 of Möller and Granlund
      const W d0 = D & 1;
      const W d9 = D >> 55;
      const W d40 = (D >> 24) + 1;
      const W d63 = (D >> 1) + d0;  // ceil(D/2)

      // This division is done with a table lookup in the paper
      const W v0 = ((W(1) << 19) - (W(3) << 8)) / d9;
      const W v1 = (v0 << 11) - ((v0 * v0 * d40) >> 40) - 1;
      const W v2 = (v1 << 13) + ((v1 * ((W(1) << 60) - v1 * d40)) >> 47);

      const W e = W(0) - v2 * d63 + (v2 >> 1) * d0;

      W product_hi = 0;
      word_madd2(v2, e, &product_hi);
      const W v3 = (v2 << 31) + (product_hi >> 1);

      // Compute floor((v3 + 2^64 + 1) * D / 2^64) modulo 2^64
      product_hi = D;
      word_madd2(v3, D, &product_hi);
      return v3 - D - product_hi;
   }
}

/**
* Compute the same reciprocal as reciprocal_word, but running
* in constant time.
*
* Requires that D is normalized (ie with its top bit set)
*/
template <WordType W>
constexpr W reciprocal_word_ct(W D) {
   BOTAN_DEBUG_ASSERT((D & WordInfo<W>::top_bit) != 0);

   // Bit serial long division of ((~D) || (2^b - 1)) / D, with all of the
   // conditional logic computed via masks
   W remainder = static_cast<W>(~D);
   W quotient = 0;

   for(size_t i = 0; i != WordInfo<W>::bits; ++i) {
      const auto carry = CT::Mask<W>::expand_top_bit(remainder);
      remainder = static_cast<W>((remainder << 1) | 1);
      quotient <<= 1;

      const auto sub = carry | CT::Mask<W>::is_gte(remainder, D);
      remainder -= sub.if_set_return(D);
      quotient |= sub.if_set_return(1);
   }

   return quotient;
}

/**
* Setup for word level division/modulo operations
*
* The general case uses a reciprocal of the normalized divisor,
* precomputed at construction time, following Algorithm 4 of Möller and
* Granlund "Improved Division by Invariant Integers" (IEEE Trans.
* Computers, 2011).
*
* The 2/1 division operations run in constant time with respect to the
* numerator. The divisor is treated as public; construction and the
* choice of code path are variable time in it.
*/
template <WordType W>
class divide_precomp final {
   public:
      // The caller must guarantee not to use divisor == 0
      static constexpr divide_precomp setup_vartime(W divisor) {
         const size_t shift = WordInfo<W>::bits - high_bit(divisor);
         const W norm_divisor = divisor << shift;
         const W reciprocal = reciprocal_word(norm_divisor);
         return divide_precomp(divisor, shift, norm_divisor, reciprocal);
      }

      // The caller must guarantee not to use divisor == 0
      static constexpr divide_precomp setup(W divisor) {
         const size_t shift = WordInfo<W>::bits - high_bit(divisor);
         const W norm_divisor = divisor << shift;
         const W reciprocal = reciprocal_word_ct(norm_divisor);
         return divide_precomp(divisor, shift, norm_divisor, reciprocal);
      }

      // Setup using the value of reciprocal() from a previous setup with this divisor
      static constexpr divide_precomp setup_with_reciprocal(W divisor, W reciprocal) {
         // The divisor is public so a variable time count is fine
         const size_t shift = std::countl_zero(divisor);
         return divide_precomp(divisor, shift, divisor << shift, reciprocal);
      }

      constexpr W reciprocal() const { return m_reciprocal; }

      // Return quotient and remainder of (n1 || n0) divided by d
      //
      // This assumes n1 < d so that the quotient fits in a word and
      // will produce incorrect output if n1 >= d, since in that case
      // the quotient exceeds the word size.
      //
      // This is constant time with respect to n1/n0 but leaks information
      // about the divisor
      inline constexpr std::pair<W, W> divmod_2to1_vartime(W n1, W n0) const {
         if(m_divisor == WordInfo<W>::max) {
            const W q = div_2to1_max_d(n1, n0);
            const W r = static_cast<W>(n0 + q);
            return std::make_pair(q, r);
         }

         if(m_divisor == WordInfo<W>::top_bit) {
            // Simply a shift by N-1 bits
            const W q = (n1 << 1) | (n0 >> (WordInfo<W>::bits - 1));
            const W r = static_cast<W>(n0 & (WordInfo<W>::top_bit - 1));
            return std::make_pair(q, r);
         }

         return divmod_2to1_ct(n1, n0);
      }

      // Return quotient and remainder of (n1 || n0) divided by d
      //
      // This assumes n1 < d so that the quotient fits in a word and
      // will produce incorrect output if n1 >= d, since in that case
      // the quotient exceeds the word size.
      inline constexpr std::pair<W, W> divmod_2to1_ct(W n1, W n0) const {
         /*
         * Scale the numerator to match the normalized divisor; the scaling cancels
         * in the quotient and is removed from the remainder by the final shift.
         */
         n1 <<= m_shift;
         const size_t rshift = WordInfo<W>::bits - m_shift;
         /*
         * We can't just `n0 >> rshift` because m_shift may be 0 (high bit divisor)
         * in which case rshift will be the maximum bit length, and >> by the maximum
         * bitlength is undefined behavior despite having an entirely obvious meaning.
         *
         * However we know m_shift is not equal to the bit length of the word, because
         * that would imply that the divisor is 0. Thus rshift must be >= 1. So split
         * the shift into two phases (first rshift-1, then 1)
         */
         n1 |= (n0 >> 1) >> (rshift - 1);
         n0 <<= m_shift;

         const auto [q, scaled_r] = div2by1_preinv(n1, n0, m_norm_divisor, m_reciprocal);
         const W r = scaled_r >> m_shift;
         return std::make_pair(q, r);
      }

      // Return floor((n1 || n0) / d)
      //
      // This assumes n1 < d so that the quotient fits in a word
      //
      // This is constant time with respect to n1/n0 but leaks information about d
      inline constexpr W div_2to1(W n1, W n0) const { return this->divmod_2to1_vartime(n1, n0).first; }

      // Return (n1 || n0) % d
      //
      // This assumes n1 < d
      //
      // This is constant time with respect to n1/n0 but leaks information about d
      inline constexpr W mod_2to1(W n1, W n0) const { return this->divmod_2to1_vartime(n1, n0).second; }

   private:
      constexpr divide_precomp(W divisor, size_t shift, W norm_divisor, W reciprocal) :
            m_divisor(divisor), m_shift(shift), m_norm_divisor(norm_divisor), m_reciprocal(reciprocal) {}

      /*
      * 2/1 division of (u1 || u0) by the normalized divisor D given its
      * reciprocal v, returning quotient and remainder. Requires u1 < D.
      *
      * Algorithm 4 of Möller and Granlund "Improved Division by Invariant
      * Integers", with the conditional corrections computed as masked updates.
      *
      * Runs in constant time with respect to u1 and u0.
      */
      static constexpr std::pair<W, W> div2by1_preinv(W u1, W u0, W D, W v) {
         // Steps 1-3: <q1,q0> = v*u1; <q1,q0> += <u1,u0>; q1 += 1
         W q1 = u0;
         const W q0 = word_madd2(u1, v, &q1);  // <q1,q0> = u1*v + u0
         q1 += u1 + 1;

         // Step 4
         W r = u0 - q1 * D;

         // Steps 5-7: If r >= q0 { q1 -= 1; r += d; }
         const auto fix_down = CT::Mask<W>::is_gt(r, q0);
         q1 -= fix_down.if_set_return(1);
         r += fix_down.if_set_return(D);

         // Steps 8-10: if r >= D { q1 += 1; r -= D; }
         const auto fix_up = CT::Mask<W>::is_gte(r, D);
         q1 += fix_up.if_set_return(1);
         r -= fix_up.if_set_return(D);

         // Step 11
         return std::make_pair(q1, r);
      }

      /*
      * When the divisor is the maximum integer value, then a two word
      * division becomes simple.
      */
      static inline constexpr W div_2to1_max_d(W n1, W n0) {
         /*
         Use k to refer to WordInfo<W>::bits

         We are dividing n = (n1 * 2^k) + n0 by 2^k - 1

         Recall that 2^k = 1 (mod 2^k - 1)

         Rewrite n = n1*2^k + n0 as n1*(2^k - 1) + n1 + n0

         The result of dividing n by (2^k - 1) will be equal to
         (n1*(2^k-1) + n1 + n0) / (2^k-1) =
         n1 + ((n1 + n0) / (2^k-1)

         Use c to refer to ((n1 + n0) / (2^k-1))

         If (n1 + n0) < (2^k - 1) then c is 0
         If (n1 + n0) >= (2^k - 1) then c is 1

         Since n1 < 2^k - 1 [*] and n0 <= 2^k - 1 it is impossible for (n1 + n0) / (2^k -1)
         to be greater than 1.

         [*] We require n1 be strictly less than the divisor to ensure that the
         output fits in a single word; this is checked at the start of divmod_2to1.

         And since n1 + 1 <= 2^k - 1, c == 1 exactly when n0 + (n1 + 1) carries out.
         */

         const W s = n0 + n1 + 1;
         const W c = CT::Mask<W>::is_lt(s, n0).if_set_return(1);
         return n1 + c;
      }

      W m_divisor;
      size_t m_shift;
      W m_norm_divisor;
      W m_reciprocal;
};

/*
* Compute an integer x such that (a*x) == -1 (mod 2^n)
*
* Throws an exception if input is even, since in that case no inverse
* exists. If input is odd, then input and 2^n are relatively prime and
* the inverse exists.
*/
template <WordType W>
inline constexpr auto monty_inverse(W a) -> W {
   BOTAN_ARG_CHECK(CT::driveby_unpoison(a % 2 == 1), "Cannot compute Montgomery inverse of an even integer");

   // Newton's Method, following https://lemire.me/blog/2017/09/18/computing-the-inverse-of-odd-integers/

   constexpr size_t iter = WordInfo<W>::bits == 64 ? 4 : 3;

   // Initial guess provides 5 bits of accuracy
   W r = (3 * a) ^ 2;

   // Each iteration doubles the accuracy
   for(size_t i = 0; i != iter; ++i) {
      r = r * (2 - r * a);
   }

   // Now invert in addition space
   r = (WordInfo<W>::max - r) + 1;

   return r;
}

template <size_t S, WordType W, size_t N>
inline constexpr W shift_left(std::array<W, N>& x) {
   static_assert(N >= 1, "Invalid input size");
   static_assert(S > 0, "Zero shift not supported");
   static_assert(S < WordInfo<W>::bits, "Shift too large");

   const W carry = x[N - 1] >> (WordInfo<W>::bits - S);

   for(size_t i = N - 1; i != 0; --i) {
      x[i] = (x[i] << S) | (x[i - 1] >> (WordInfo<W>::bits - S));
   }
   x[0] <<= S;

   return carry;
}

template <size_t S, WordType W, size_t N>
inline constexpr W shift_right(std::array<W, N>& x) {
   static_assert(N >= 1, "Invalid input size");
   static_assert(S > 0, "Zero shift not supported");
   static_assert(S < WordInfo<W>::bits, "Shift too large");

   const W carry = x[0] << (WordInfo<W>::bits - S);

   for(size_t i = 0; i != N - 1; ++i) {
      x[i] = (x[i] >> S) | (x[i + 1] << (WordInfo<W>::bits - S));
   }
   x[N - 1] >>= S;

   return carry;
}

// Should be consteval but this triggers a bug in Clang 14
template <WordType W, size_t N>
constexpr auto hex_to_words(const char (&s)[N]) {
   // Char count includes null terminator which we ignore
   const constexpr size_t C = N - 1;

   // Number of nibbles that a word can hold
   const constexpr size_t NPW = (WordInfo<W>::bits / 4);

   // Round up to the next number of words that will fit the input
   const constexpr size_t S = (C + NPW - 1) / NPW;

   static_assert(S > 0, "Input too small");

   const auto hex2int = [](char c) -> int8_t {
      if(c >= '0' && c <= '9') {
         return static_cast<int8_t>(c - '0');
      } else if(c >= 'a' && c <= 'f') {
         return static_cast<int8_t>(c - 'a' + 10);
      } else if(c >= 'A' && c <= 'F') {
         return static_cast<int8_t>(c - 'A' + 10);
      } else {
         return -1;
      }
   };

   std::array<W, S> r = {0};

   for(size_t i = 0; i != C; ++i) {
      const int8_t c = hex2int(s[i]);
      if(c >= 0) {
         shift_left<4>(r);
         r[0] += c;
      }
   }

   return r;
}

/*
* Comba Multiplication / Squaring
*/
BOTAN_FUZZER_API void bigint_comba_mul4(word z[8], const word x[4], const word y[4]);
BOTAN_FUZZER_API void bigint_comba_mul6(word z[12], const word x[6], const word y[6]);
BOTAN_FUZZER_API void bigint_comba_mul7(word z[14], const word x[7], const word y[7]);
BOTAN_FUZZER_API void bigint_comba_mul8(word z[16], const word x[8], const word y[8]);
BOTAN_FUZZER_API void bigint_comba_mul9(word z[18], const word x[9], const word y[9]);
BOTAN_FUZZER_API void bigint_comba_mul16(word z[32], const word x[16], const word y[16]);
BOTAN_FUZZER_API void bigint_comba_mul24(word z[48], const word x[24], const word y[24]);

BOTAN_FUZZER_API void bigint_comba_sqr4(word out[8], const word in[4]);
BOTAN_FUZZER_API void bigint_comba_sqr6(word out[12], const word in[6]);
BOTAN_FUZZER_API void bigint_comba_sqr7(word out[14], const word x[7]);
BOTAN_FUZZER_API void bigint_comba_sqr8(word out[16], const word in[8]);
BOTAN_FUZZER_API void bigint_comba_sqr9(word out[18], const word in[9]);
BOTAN_FUZZER_API void bigint_comba_sqr16(word out[32], const word in[16]);
BOTAN_FUZZER_API void bigint_comba_sqr24(word out[48], const word in[24]);

/*
* Comba Fixed Length Multiplication
*/
template <size_t N, WordType W>
constexpr inline void comba_mul(W z[2 * N], const W x[N], const W y[N]) {
   if(!std::is_constant_evaluated()) {
      if constexpr(std::same_as<W, word> && N == 4) {
         return bigint_comba_mul4(z, x, y);
      }
      if constexpr(std::same_as<W, word> && N == 6) {
         return bigint_comba_mul6(z, x, y);
      }
      if constexpr(std::same_as<W, word> && N == 7) {
         return bigint_comba_mul7(z, x, y);
      }
      if constexpr(std::same_as<W, word> && N == 8) {
         return bigint_comba_mul8(z, x, y);
      }
      if constexpr(std::same_as<W, word> && N == 9) {
         return bigint_comba_mul9(z, x, y);
      }
      if constexpr(std::same_as<W, word> && N == 16) {
         return bigint_comba_mul16(z, x, y);
      }
   }

   word3<W> accum;

   for(size_t i = 0; i != 2 * N; ++i) {
      const size_t start = i + 1 < N ? 0 : i + 1 - N;
      const size_t end = std::min(N, i + 1);

      for(size_t j = start; j != end; ++j) {
         accum.mul(x[j], y[i - j]);
      }
      z[i] = accum.extract();
   }
}

template <size_t N, WordType W>
constexpr inline void comba_sqr(W z[2 * N], const W x[N]) {
   if(!std::is_constant_evaluated()) {
      if constexpr(std::same_as<W, word> && N == 4) {
         return bigint_comba_sqr4(z, x);
      }
      if constexpr(std::same_as<W, word> && N == 6) {
         return bigint_comba_sqr6(z, x);
      }
      if constexpr(std::same_as<W, word> && N == 7) {
         return bigint_comba_sqr7(z, x);
      }
      if constexpr(std::same_as<W, word> && N == 8) {
         return bigint_comba_sqr8(z, x);
      }
      if constexpr(std::same_as<W, word> && N == 9) {
         return bigint_comba_sqr9(z, x);
      }
      if constexpr(std::same_as<W, word> && N == 16) {
         return bigint_comba_sqr16(z, x);
      }
   }

   word3<W> accum;

   for(size_t i = 0; i != 2 * N; ++i) {
      const size_t start = i + 1 < N ? 0 : i + 1 - N;
      const size_t end = std::min(N, i + 1);

      for(size_t j = start; j != end; ++j) {
         accum.mul(x[j], x[i - j]);
      }
      z[i] = accum.extract();
   }
}

/*
* Montgomery reduction
*
* Sets r to the Montgomery reduction of z using parameters p / p_dash
*
* The workspace should be of size equal to the prime
*/
BOTAN_FUZZER_API void bigint_monty_redc_4(word r[4], const word z[8], const word p[4], word p_dash, word ws[4]);
BOTAN_FUZZER_API void bigint_monty_redc_6(word r[6], const word z[12], const word p[6], word p_dash, word ws[6]);
BOTAN_FUZZER_API void bigint_monty_redc_8(word r[8], const word z[16], const word p[8], word p_dash, word ws[8]);
BOTAN_FUZZER_API void bigint_monty_redc_12(word r[12], const word z[24], const word p[12], word p_dash, word ws[12]);
BOTAN_FUZZER_API void bigint_monty_redc_16(word r[16], const word z[32], const word p[16], word p_dash, word ws[16]);
BOTAN_FUZZER_API void bigint_monty_redc_24(word r[24], const word z[48], const word p[24], word p_dash, word ws[24]);
BOTAN_FUZZER_API void bigint_monty_redc_32(word r[32], const word z[64], const word p[32], word p_dash, word ws[32]);

BOTAN_FUZZER_API
void bigint_monty_redc_generic(
   word r[], const word z[], size_t z_size, const word p[], size_t p_size, word p_dash, word ws[]);

/**
* Montgomery Reduction
* @param r result of exactly p_size words
* @param z integer to reduce, of size exactly 2*p_size.
* @param p modulus
* @param p_size size of p
* @param p_dash Montgomery value
* @param ws array of at least p_size words
* @param ws_size size of ws in words
*
* It is allowed to set &r[0] == &z[0] however in this case note that only the
* first p_size words of r will be written to and the high p_size words of r/z
* will still hold the original inputs, these must be cleared after use.
* See bigint_monty_redc_inplace
*/
inline void bigint_monty_redc(
   word r[], const word z[], const word p[], size_t p_size, word p_dash, word ws[], size_t ws_size) {
   const size_t z_size = 2 * p_size;

   BOTAN_ARG_CHECK(ws_size >= p_size, "Montgomery reduction workspace too small");

   if(p_size == 4) {
      bigint_monty_redc_4(r, z, p, p_dash, ws);
   } else if(p_size == 6) {
      bigint_monty_redc_6(r, z, p, p_dash, ws);
   } else if(p_size == 8) {
      bigint_monty_redc_8(r, z, p, p_dash, ws);
   } else if(p_size == 12) {
      bigint_monty_redc_12(r, z, p, p_dash, ws);
   } else if(p_size == 16) {
      bigint_monty_redc_16(r, z, p, p_dash, ws);
   } else if(p_size == 24) {
      bigint_monty_redc_24(r, z, p, p_dash, ws);
   } else if(p_size == 32) {
      bigint_monty_redc_32(r, z, p, p_dash, ws);
   } else {
      bigint_monty_redc_generic(r, z, z_size, p, p_size, p_dash, ws);
   }
}

inline void bigint_monty_redc_inplace(word z[], const word p[], size_t p_size, word p_dash, word ws[], size_t ws_size) {
   bigint_monty_redc(z, z, p, p_size, p_dash, ws, ws_size);
   zeroize_buffer(z + p_size, p_size);
}

/**
* Montgomery multiplication
*
* Computes z[0..p_size) = x*y/R mod p, where R = 2^(p_size * word bits),
* and x and y are each p_size words and less than p. z may alias x or y.
*
* ws must be at least 4*p_size words
*/
BOTAN_TEST_API void bigint_monty_mul(
   word z[], const word x[], const word y[], const word p[], size_t p_size, word p_dash, word ws[], size_t ws_size);

/**
* Montgomery squaring
*
* Computes z[0..p_size) = x*x/R mod p, where R = 2^(p_size * word bits),
* and x is p_size words and less than p. z may alias x.
*
* ws must be at least 4*p_size words
*/
BOTAN_TEST_API void bigint_monty_sqr(
   word z[], const word x[], const word p[], size_t p_size, word p_dash, word ws[], size_t ws_size);

/**
* Basecase O(N^2) multiplication
*/
BOTAN_TEST_API
void basecase_mul(word z[], size_t z_size, const word x[], size_t x_size, const word y[], size_t y_size);

/**
* Basecase O(N^2) squaring
*/
BOTAN_TEST_API
void basecase_sqr(word z[], size_t z_size, const word x[], size_t x_size);

/*
* High Level Multiplication/Squaring Interfaces
*/
void bigint_mul(word z[],
                size_t z_size,
                const word x[],
                size_t x_size,
                size_t x_sw,
                const word y[],
                size_t y_size,
                size_t y_sw,
                word workspace[],
                size_t ws_size);

void bigint_sqr(word z[], size_t z_size, const word x[], size_t x_size, size_t x_sw, word workspace[], size_t ws_size);

/**
* Reduce z modulo p = 2**B - C where C is small
*
* z is assumed to be at most (p-1)**2
*
* For details on the algorithm see
* - Handbook of Applied Cryptography, Algorithm 14.47
* - Guide to Elliptic Curve Cryptography, Algorithm 2.54 and Note 2.55
*
*/
template <WordType W, size_t N, W C>
constexpr std::array<W, N> redc_crandall(std::span<const W, 2 * N> z) {
   static_assert(N >= 2);

   std::array<W, N> hi = {};

   // hi = hi * c + lo

   W carry = 0;
   for(size_t i = 0; i != N; ++i) {
      hi[i] = word_madd3(z[i + N], C, z[i], &carry);
   }

   // hi += carry * C
   W carry_c[2] = {0};
   carry_c[0] = word_madd2(carry, C, &carry_c[1]);

   carry = bigint_add2(hi.data(), N, carry_c, 2);

   constexpr W P0 = WordInfo<W>::max - (C - 1);

   std::array<W, N> r = {};

   W borrow = 0;

   /*
   * For undetermined reasons, on GCC (only) removing this asm block causes
   * massive (up to 20%) performance regressions in secp256k1.
   *
   * The generated code without the asm seems quite reasonable, and timing
   * repeated calls to redc_crandall with the cycle counter show that GCC
   * computes it in about the same number of cycles with or without the asm.
   *
   * So the cause of the regression is unclear. But it is reproducible across
   * machines and GCC versions.
   */
#if defined(BOTAN_MP_USE_X86_64_ASM) && defined(__GNUC__) && !defined(__clang__)
   if constexpr(N == 4 && std::same_as<W, uint64_t>) {
      if(!std::is_constant_evaluated()) {
         asm volatile(R"(
                      movq 0(%[x]), %[borrow]
                      subq %[p0], %[borrow]
                      movq %[borrow], 0(%[r])
                      movq 8(%[x]), %[borrow]
                      sbbq $-1, %[borrow]
                      movq %[borrow], 8(%[r])
                      movq 16(%[x]), %[borrow]
                      sbbq $-1, %[borrow]
                      movq %[borrow], 16(%[r])
                      movq 24(%[x]), %[borrow]
                      sbbq $-1, %[borrow]
                      movq %[borrow], 24(%[r])
                      sbbq %[borrow],%[borrow]
                      negq %[borrow]
                      )"
                      : [borrow] "=r"(borrow)
                      : [x] "r"(hi.data()), [p0] "r"(P0), [r] "r"(r.data()), "0"(borrow)
                      : "cc", "memory");

         borrow = (carry - borrow) > carry;
         CT::conditional_assign_mem(CT::Mask<W>::expand_zero_or_one(borrow), r.data(), hi.data(), N);
         return r;
      }
   }
#endif

   r[0] = word_sub(hi[0], P0, &borrow);
   for(size_t i = 1; i != N; ++i) {
      r[i] = word_sub(hi[i], WordInfo<W>::max, &borrow);
   }

   borrow = (carry - borrow) > carry;

   CT::conditional_assign_mem(CT::Mask<W>::expand_zero_or_one(borrow), r.data(), hi.data(), N);

   return r;
}

template <WordType W, size_t N, size_t L>
inline constexpr auto bytes_to_words(std::span<const uint8_t, L> bytes) {
   static_assert(L <= WordInfo<W>::bytes * N);

   std::array<W, N> r = {};

   constexpr size_t full_words = L / WordInfo<W>::bytes;
   constexpr size_t extra_bytes = L % WordInfo<W>::bytes;

   static_assert(full_words + (extra_bytes ? 1 : 0) <= N);

   for(size_t i = 0; i != full_words; ++i) {
      r[i] = load_be<W>(bytes.data(), full_words - 1 - i);
   }

   if constexpr(extra_bytes > 0) {
      constexpr size_t shift = extra_bytes * 8;
      shift_left<shift>(r);

      for(size_t i = 0; i != extra_bytes; ++i) {
         const W b0 = bytes[WordInfo<W>::bytes * full_words + i];
         r[0] |= (b0 << (8 * (extra_bytes - 1 - i)));
      }
   }

   return r;
}

/**
* Return the length bits of the little endian integer x starting at bit offset,
* with words beyond the end of x treated as zero. Constant time with respect to
* the value of x; the offset and length are public.
*/
inline constexpr uint32_t bigint_get_substring(std::span<const word> x, size_t offset, size_t length) {
   BOTAN_ARG_CHECK(length > 0 && length <= 32, "Invalid substring length");

   const uint32_t mask = 0xFFFFFFFF >> (32 - length);

   const size_t word_offset = offset / WordInfo<word>::bits;
   const size_t wshift = offset % WordInfo<word>::bits;

   const auto word_at = [&](size_t i) -> word { return (i < x.size()) ? x[i] : 0; };

   // The substring is within one or at most two words
   const word w0 = word_at(word_offset);

   if(wshift == 0 || (offset + length) / WordInfo<word>::bits == word_offset) {
      return static_cast<uint32_t>(w0 >> wshift) & mask;
   } else {
      const word w1 = word_at(word_offset + 1);
      return static_cast<uint32_t>((w0 >> wshift) | (w1 << (WordInfo<word>::bits - wshift))) & mask;
   }
}

/**
* Return true if the little endian integer x is less than 2^bits, in constant time
* apart from the result
*/
inline constexpr bool bigint_fits_in_bits(std::span<const word> x, size_t bits) {
   auto fits = CT::Mask<word>::set();
   for(size_t i = 0; i != x.size(); ++i) {
      const size_t lo = i * WordInfo<word>::bits;
      if(lo >= bits) {
         fits &= CT::Mask<word>::is_zero(x[i]);
      } else if(bits - lo < WordInfo<word>::bits) {
         fits &= CT::Mask<word>::is_zero(x[i] >> (bits - lo));
      }
   }
   return fits.as_bool();
}

/**
* Return the bit length of the little endian integer x, in variable time
*/
inline constexpr size_t bigint_bits_vartime(std::span<const word> x) {
   for(size_t i = x.size(); i > 0; --i) {
      if(x[i - 1] != 0) {
         return (i - 1) * WordInfo<word>::bits + high_bit(x[i - 1]);
      }
   }
   return 0;
}

// Extract a WindowBits sized window out of s, depending on offset.
template <size_t WindowBits, typename W, size_t N>
constexpr size_t read_window_bits(std::span<const W, N> words, size_t offset) {
   static_assert(WindowBits >= 1 && WindowBits <= 7);

   constexpr uint8_t WindowMask = static_cast<uint8_t>(1 << WindowBits) - 1;

   constexpr size_t W_bits = sizeof(W) * 8;
   const auto bit_shift = offset % W_bits;
   const auto word_offset = words.size() - 1 - (offset / W_bits);

   const bool single_byte_window = bit_shift <= (W_bits - WindowBits) || word_offset == 0;

   const auto w0 = words[word_offset];

   if(single_byte_window) {
      return (w0 >> bit_shift) & WindowMask;
   } else {
      // Otherwise we must join two words and extract the result
      const auto w1 = words[word_offset - 1];
      const auto combined = ((w0 >> bit_shift) | (w1 << (W_bits - bit_shift)));
      return combined & WindowMask;
   }
}

/**
* Booth signed digit recoding of a (window_bits + 1) bit window value,
* in constant time. Returns the digit, in [0, 2^(window_bits-1)], and a
* Choice which is set if the digit is to be negated.
*/
inline constexpr std::pair<size_t, CT::Choice> booth_recode(size_t x, size_t window_bits) {
   const auto sign = CT::Mask<size_t>::expand(x >> window_bits);
   const size_t neg_x = (static_cast<size_t>(1) << (window_bits + 1)) - x - 1;
   size_t digit = sign.select(neg_x, x);
   digit = (digit >> 1) + (digit & 1);
   return {digit, sign.as_choice()};
}

template <size_t WindowBits, std::unsigned_integral T>
constexpr std::pair<size_t, CT::Choice> booth_recode(T x) {
   static_assert(WindowBits >= 1 && WindowBits <= 16);
   return booth_recode(static_cast<size_t>(x), WindowBits);
}

}  // namespace Botan

#endif
