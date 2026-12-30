/*
* BigInt Random Generation
* (C) 1999-2007,2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/bigint.h>

#include <botan/assert.h>
#include <botan/exceptn.h>
#include <botan/rng.h>
#include <botan/internal/bit_ops.h>
#include <botan/internal/divide.h>

namespace Botan {

namespace {

// Return a uniformly random integer in [0, 2^bits)
BigInt random_bigint_of_max_length(RandomNumberGenerator& rng, size_t bits) {
   if(bits == 0) {
      return BigInt::zero();
   }

   secure_vector<uint8_t> bytes = rng.random_vec(ceil_tobytes(bits));

   if(bits % 8 != 0) {
      bytes[0] &= 0xFF >> (8 - (bits % 8));
   }

   return BigInt::from_bytes(bytes);
}

}  // namespace

BigInt BigInt::random_of_exact_length(RandomNumberGenerator& rng, size_t bits) {
   BigInt r = random_bigint_of_max_length(rng, bits);
   if(bits > 0) {
      r.set_bit(bits - 1);
   }
   return r;
}

BigInt BigInt::random_mod_n(RandomNumberGenerator& rng, const BigInt& n) {
   constexpr size_t BigIntRandomModOversampleBytes = 16;

   BOTAN_ARG_CHECK(n.signum() > 0, "BigInt::random_mod_n requires a positive modulus");

   const auto wide = rng.random_vec(n.bytes() + BigIntRandomModOversampleBytes);
   return ct_modulo(BigInt::from_bytes(wide), n);
}

BigInt::BigInt(RandomNumberGenerator& rng, size_t bits, bool set_high_bit) {
   randomize(rng, bits, set_high_bit);
}

void BigInt::randomize(RandomNumberGenerator& rng, size_t bitsize, bool set_high_bit) {
   *this = set_high_bit ? BigInt::random_of_exact_length(rng, bitsize) : random_bigint_of_max_length(rng, bitsize);
}

/*
* Generate a random integer within given range
*/
BigInt BigInt::random_integer(RandomNumberGenerator& rng, const BigInt& min, const BigInt& max) {
   if(min.signum() < 0 || max.signum() < 0 || max <= min) {
      throw Invalid_Argument("BigInt::random_integer invalid range");
   }

   /*
   If min is > 1 then we generate a random number `r` in [0,max-min)
   and return min + r.

   This same logic could also be reasonably chosen for min == 1, but
   that breaks certain tests which expect stability of this function
   when generating within [1,n)
   */
   if(min > 1) {
      const BigInt diff = max - min;
      // This call is recursive, but will not recurse further
      return min + BigInt::random_integer(rng, BigInt::zero(), diff);
   }

   BOTAN_DEBUG_ASSERT(min <= 1);

   const size_t bits = max.bits();

   for(;;) {
      BigInt r = random_bigint_of_max_length(rng, bits);
      if(r >= min && r < max) {
         return r;
      }
   }
}

}  // namespace Botan
