/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_BIGINT_RANDOM_H_
#define BOTAN_BIGINT_RANDOM_H_

#include <botan/bigint.h>

namespace Botan {

class RandomNumberGenerator;

/**
* Return a uniformly random integer in [0, 2^bits)
*
* The high bit is not forced, so the result may be shorter than bits
*/
BOTAN_TEST_API BigInt random_bigint_of_length(RandomNumberGenerator& rng, size_t bits);

/**
* Return a uniformly random integer in [2^(bits-1), 2^bits)
*
* The result is exactly bits long, or zero if bits is zero
*/
BOTAN_TEST_API BigInt random_bigint_of_exact_length(RandomNumberGenerator& rng, size_t bits);

/**
* Return a random integer in [0, n)
*
* This reduces a random value 128 bits longer than n, so the bias is
* negligible. The extra bytes are the high order ones, so an RNG which
* outputs 16 zero bytes followed by the big-endian encoding of some k
* in [0, n) causes k to be returned.
*/
BOTAN_TEST_API BigInt random_bigint_mod_n(RandomNumberGenerator& rng, const BigInt& n);

}  // namespace Botan

#endif
