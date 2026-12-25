/*
* Prime Generation
* (C) 1999-2007,2018,2019 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/primality.h>

#include <botan/exceptn.h>
#include <botan/numthry.h>
#include <botan/rng.h>
#include <botan/internal/big_rand.h>
#include <botan/internal/bit_ops.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/divide.h>
#include <botan/internal/loadstor.h>
#include <botan/internal/monty.h>
#include <numeric>

namespace Botan {

namespace {

// Return x mod m in constant time with respect to x, for m > 0
uint64_t ct_mod_u64(uint64_t x, uint64_t m) {
   uint64_t r = 0;
   for(size_t i = 64; i > 0; --i) {
      // If the top bit is shifted out, the value is at least 2^64 > m
      const auto overflow = CT::Mask<uint64_t>::expand_zero_or_one(r >> 63);
      r = (r << 1) | ((x >> (i - 1)) & 1);
      r -= (overflow | CT::Mask<uint64_t>::is_gte(r, m)).if_set_return(m);
   }
   return r;
}

// Return (x + y) mod m in constant time, for x and y less than m
uint64_t ct_add_mod_u64(uint64_t x, uint64_t y, uint64_t m) {
   const uint64_t s = x + y;
   const auto overflow = CT::Mask<uint64_t>::is_lt(s, x);
   return s - (overflow | CT::Mask<uint64_t>::is_gte(s, m)).if_set_return(m);
}

// Return a mask set if gcd(x, m) == 1, for odd m, in constant time
CT::Mask<uint64_t> ct_is_coprime_u64(uint64_t x, uint64_t m) {
   // Binary gcd in which v is always odd; each iteration shrinks bits(u) + bits(v)
   // by at least one until u is zero, at which point v is the gcd
   uint64_t u = x;
   uint64_t v = m;
   for(size_t i = 0; i != 2 * 64; ++i) {
      const auto u_odd = CT::Mask<uint64_t>::expand_zero_or_one(u & 1);
      const auto swap = u_odd & CT::Mask<uint64_t>::is_lt(u, v);
      const uint64_t t = swap.select(v, u);
      v = swap.select(u, v);
      u = t - u_odd.if_set_return(v);
      u >>= 1;
   }
   return CT::Mask<uint64_t>::is_equal(v, 1);
}

/*
* Return true if the odd integer x is prime, by trial division. This is exact
* for x < 2^32, and returns false for larger values. Variable time.
*/
bool small_odd_is_prime(uint64_t x) {
   if(x < 3 || x >= (static_cast<uint64_t>(1) << 32)) {
      return false;
   }

   for(size_t i = 0; i != PRIME_TABLE_SIZE; ++i) {
      const uint64_t q = PRIMES[i];
      if(q * q > x) {
         break;
      }
      if(x % q == 0) {
         return false;
      }
   }

   return true;
}

uint64_t low_u64(const BigInt& x) {
   if constexpr(sizeof(word) == 8) {
      return x.word_at(0);
   } else {
      return static_cast<uint64_t>(x.word_at(0)) | (static_cast<uint64_t>(x.word_at(1)) << 32);
   }
}

class Prime_Sieve final {
   public:
      Prime_Sieve(const BigInt& init_value, size_t sieve_size, word step, bool check_2p1) :
            m_sieve(mod_small_primes(init_value, std::min(sieve_size, PRIME_TABLE_SIZE))),
            m_step(step),
            m_check_2p1(check_2p1) {}

      /*
      * Also reject values v where gcd(v - 1, coprime) != 1, for an odd coprime
      * of at most 64 bits. If coprime is prime this is just v mod coprime != 1.
      */
      Prime_Sieve(const BigInt& init_value, size_t sieve_size, word step, uint64_t coprime, bool coprime_is_prime) :
            Prime_Sieve(init_value, sieve_size, step, false) {
         BOTAN_ARG_CHECK(coprime > 1 && coprime % 2 == 1, "Invalid coprime for sieve");
         m_coprime = coprime;
         m_coprime_is_prime = coprime_is_prime;
         m_coprime_step = static_cast<uint64_t>(step) % coprime;
         m_coprime_residue = low_u64(ct_modulo(init_value, BigInt::from_u64(coprime)));
      }

      size_t sieve_size() const { return m_sieve.size(); }

      bool check_2p1() const { return m_check_2p1; }

      bool next() {
         auto passes = CT::Mask<word>::set();
         for(size_t i = 0; i != m_sieve.size(); ++i) {
            m_sieve[i] = sieve_step_incr(m_sieve[i], m_step, PRIMES[i]);

            // If m_sieve[i] == 0 then val % p == 0 -> not prime
            passes &= CT::Mask<word>::expand(m_sieve[i]);

            if(this->check_2p1()) {
               /*
               If v % p == (p-1)/2 then 2*v+1 == 0 (mod p)

               So if potentially generating a safe prime, we want to
               avoid this value because 2*v+1 will certainly not be prime.

               See "Safe Prime Generation with a Combined Sieve" M. Wiener
               https://eprint.iacr.org/2003/186.pdf
               */
               passes &= ~CT::Mask<word>::is_equal(m_sieve[i], (PRIMES[i] - 1) / 2);
            }
         }

         if(m_coprime > 0) {
            m_coprime_residue = ct_add_mod_u64(m_coprime_residue, m_coprime_step, m_coprime);
            passes &= CT::Mask<word>::expand(static_cast<word>(coprime_ok().value()));
         }

         return passes.as_bool();
      }

      // Add r to the sieved value, in constant time with respect to r
      void add(uint64_t r) {
         const auto r_mod = mod_small_primes(r, m_sieve.size());
         for(size_t i = 0; i != m_sieve.size(); ++i) {
            const word next = m_sieve[i] + r_mod[i];
            m_sieve[i] = next - CT::Mask<word>::is_gte(next, PRIMES[i]).if_set_return(PRIMES[i]);
         }

         if(m_coprime > 0) {
            m_coprime_residue = ct_add_mod_u64(m_coprime_residue, ct_mod_u64(r, m_coprime), m_coprime);
         }
      }

   private:
      // Return (v + step) % mod
      //
      // This assumes v is already < mod, which is an invariant of the sieve
      static constexpr word sieve_step_incr(word v, word step, word mod) {
         BOTAN_DEBUG_ASSERT(v < mod);
         // The sieve step and primes are public so this modulo is ok
         const word stepmod = (step >= mod) ? (step % mod) : step;

         // This sum is at most 2*(mod-1)
         const word next = (v + stepmod);
         return next - CT::Mask<word>::is_gte(next, mod).if_set_return(mod);
      }

      // Check gcd(v - 1, coprime) == 1 using the residue v mod coprime
      CT::Mask<uint64_t> coprime_ok() const {
         if(m_coprime_is_prime) {
            return ~CT::Mask<uint64_t>::is_equal(m_coprime_residue, 1);
         }

         // (v - 1) mod coprime, where v mod coprime may be zero
         const uint64_t v_minus_1 =
            m_coprime_residue - 1 + CT::Mask<uint64_t>::is_zero(m_coprime_residue).if_set_return(m_coprime);
         return ct_is_coprime_u64(v_minus_1, m_coprime);
      }

      std::vector<word> m_sieve;
      const word m_step;
      const bool m_check_2p1;

      // If non-zero, sieve values are also required to satisfy gcd(v - 1, m_coprime) == 1
      uint64_t m_coprime = 0;
      bool m_coprime_is_prime = false;
      uint64_t m_coprime_step = 0;
      uint64_t m_coprime_residue = 0;
};

#if defined(BOTAN_ENABLE_DEBUG_ASSERTS)

bool no_small_multiples(const BigInt& v, const Prime_Sieve& sieve) {
   const size_t sieve_size = sieve.sieve_size();
   const bool check_2p1 = sieve.check_2p1();

   if(v.is_even())
      return false;

   const BigInt v_x2_p1 = 2 * v + 1;

   for(size_t i = 0; i != sieve_size; ++i) {
      if((v % PRIMES[i]) == 0)
         return false;

      if(check_2p1) {
         if(v_x2_p1 % PRIMES[i] == 0)
            return false;
      }
   }

   return true;
}

#endif

BigInt random_prime_with_sieve(RandomNumberGenerator& rng,
                               size_t bits,
                               const BigInt& coprime,
                               size_t equiv,
                               size_t modulo,
                               size_t prob,
                               bool sieve_check_2p1) {
   const size_t MAX_ATTEMPTS = 32 * 1024;

   const size_t mr_trials = miller_rabin_test_iterations(bits, prob, true);

   // Variable time gcd here is fine since these are generation parameters, not secrets
   if(std::gcd(equiv, modulo) != 1) {
      throw Invalid_Argument("random_prime equiv and modulo must be relatively prime");
   }

   while(true) {
      BigInt p = random_bigint_of_length(rng, bits);

      // Force lowest and two top bits on
      p.set_bit(bits - 1);
      p.set_bit(bits - 2);
      p.set_bit(0);

      // Force p to be equal to equiv mod modulo
      p += (modulo - (p % modulo)) + equiv;

      Prime_Sieve sieve(p, bits, modulo, sieve_check_2p1);

      for(size_t attempt = 0; attempt <= MAX_ATTEMPTS; ++attempt) {
         p += modulo;

         if(!sieve.next()) {
            continue;
         }

         // here p can be even if modulo is odd, continue on in that case
         if(p.is_even()) {
            continue;
         }

         BOTAN_DEBUG_ASSERT(no_small_multiples(p, sieve));

         if(p.bits() > bits) {
            break;
         }

         const Montgomery_Params monty_p(p);

         /*
         Perform a single initial Miller-Rabin test first before other potentially more
         expensive checks like gcd. This uses base 2, which is faster than a random base.
         */
         if(!is_miller_rabin_base2_probable_prime(p, monty_p)) {
            continue;
         }

         if(coprime > 1) {
            /*
            * Check if p - 1 and coprime are relatively prime, using gcd.
            * The gcd computation is const-time
            */
            if(gcd(p - 1, coprime) > 1) {
               continue;
            }
         }

         /*
         * If we are generating this as a strong prime, also perform a single
         * Miller-Rabin on 2*p+1 before further checks. This avoids wasting
         * computation fully validating that p is prime just to throw it away
         * when 2*p+1 is found to be composite.
         */
         if(sieve_check_2p1) {
            const BigInt p2 = (p << 1) + 1;
            const Montgomery_Params monty_p2(p2);
            if(!is_miller_rabin_base2_probable_prime(p2, monty_p2)) {
               continue;
            }
         }

         /*
         * Now run the Miller-Rabin trials with random bases
         */
         if(!is_miller_rabin_probable_prime(p, monty_p, rng, mr_trials)) {
            continue;
         }

         /*
         * Finally run a Lucas test
         */
         if(prob > 32 && !is_lucas_probable_prime(p, monty_p)) {
            continue;
         }

         return p;
      }
   }
}

}  // namespace

/*
* Generate a random prime
*/
BigInt random_prime(
   RandomNumberGenerator& rng, size_t bits, const BigInt& coprime, size_t equiv, size_t modulo, size_t prob) {
   if(bits <= 1) {
      throw Invalid_Argument("random_prime: Can't make a prime of " + std::to_string(bits) + " bits");
   }
   if(coprime.signum() < 0 || (coprime.signum() != 0 && coprime.is_even()) || coprime.bits() >= bits) {
      throw Invalid_Argument("random_prime: invalid coprime");
   }
   // TODO(Botan4) reduce this to ~1000
   if(modulo == 0 || modulo >= 100000) {
      throw Invalid_Argument("random_prime: Invalid modulo value");
   }

   // TODO(Botan4) reject equiv > modulo instead of reducing here
   equiv %= modulo;

   if(equiv == 0) {
      throw Invalid_Argument("random_prime Invalid value for equiv/modulo");
   }

   // Handle small values:

   if(bits <= 16) {
      if(equiv != 1 || modulo != 2 || coprime != 0) {
         throw Not_Implemented("random_prime equiv/modulo/coprime options not usable for small primes");
      }

      if(bits == 2) {
         return BigInt::from_word(((rng.next_byte() % 2) == 0 ? 2 : 3));
      } else if(bits == 3) {
         return BigInt::from_word(((rng.next_byte() % 2) == 0 ? 5 : 7));
      } else if(bits == 4) {
         return BigInt::from_word(((rng.next_byte() % 2) == 0 ? 11 : 13));
      } else {
         for(;;) {
            // This is slightly biased, but for small primes it does not seem to matter
            uint8_t b[4] = {0};
            rng.randomize(b, 4);
            const size_t idx = load_le<uint32_t>(b, 0) % PRIME_TABLE_SIZE;
            const uint16_t small_prime = PRIMES[idx];

            if(high_bit(small_prime) == bits) {
               return BigInt::from_word(small_prime);
            }
         }
      }
   }

   // The check_2p1 sieve filter is only appropriate when generating q for a
   // safe prime; for arbitrary equiv/modulo it can pre-reject every candidate
   // (eg equiv=1, modulo=3 makes the residue mod 3 always equal (3-1)/2).
   return random_prime_with_sieve(rng, bits, coprime, equiv, modulo, prob, false);
}

BigInt generate_rsa_prime(RandomNumberGenerator& keygen_rng,
                          RandomNumberGenerator& prime_test_rng,
                          size_t bits,
                          const BigInt& coprime,
                          size_t prob) {
   if(bits < 512) {
      throw Invalid_Argument("generate_rsa_prime bits too small");
   }

   /*
   * The restriction on coprime <= 64 bits is arbitrary but generally speaking
   * very large RSA public exponents are a bad idea both for performance and due
   * to attacks on small d.
   */
   if(coprime <= 1 || coprime.is_even() || coprime.bits() > 64) {
      throw Invalid_Argument("generate_rsa_prime coprime must be small odd positive integer");
   }

   const size_t MAX_ATTEMPTS = 32 * 1024;

   const size_t mr_trials = miller_rabin_test_iterations(bits, prob, true);

   // The sieve rejects any p with gcd(p - 1, coprime) != 1
   const uint64_t coprime_u64 = low_u64(coprime);
   const bool coprime_is_prime = small_odd_is_prime(coprime_u64);

   while(true) {
      BigInt p = random_bigint_of_length(keygen_rng, bits);

      const auto scope = CT::scoped_poison(p);

      /*
      Force high two bits so multiplication always results in expected n bit integer

      Force the two low bits, and step by 4, so the generated prime is always == 3 (mod 4).
      This way when we perform the inversion modulo phi(n) it is always of the form 2*o
      with o odd, which allows a fastpath and avoids leaking any information about the
      structure of the prime.
      */
      p.set_bit(bits - 1);
      p.set_bit(bits - 2);
      p.set_bit(1);
      p.set_bit(0);

      const word step = 4;

      Prime_Sieve sieve(p, bits, step, coprime_u64, coprime_is_prime);

      /*
      * Which candidates pass the sieve and are then rejected is visible to a side
      * channel, and their offsets from the final prime would reveal its residues
      * modulo the sieve primes. After each rejection, skip ahead by a secret random
      * multiple of the step so that these offsets are unknown.
      */
      const auto skip_ahead = [&]() {
         // Always 64 bits so that the output does not depend on the word size
         uint64_t r = load_le<uint64_t>(keygen_rng.random_array<8>());
         CT::poison(r);
         r *= step;
         p += BigInt::from_u64(r);
         sieve.add(r);
      };

      for(size_t attempt = 0; attempt <= MAX_ATTEMPTS; ++attempt) {
         p += step;

         if(!sieve.next()) {
            continue;
         }

         BOTAN_DEBUG_ASSERT(no_small_multiples(p, sieve));

         const Montgomery_Params monty_p(p);

         if(!is_miller_rabin_probable_prime(p, monty_p, prime_test_rng, 1)) {
            skip_ahead();
            continue;
         }

         if(p.bits() > bits) {
            break;
         }

         if(is_miller_rabin_probable_prime(p, monty_p, prime_test_rng, mr_trials)) {
            return p;
         }

         skip_ahead();
      }
   }
}

/*
* Generate a random safe prime
*/
BigInt random_safe_prime(RandomNumberGenerator& rng, size_t bits) {
   if(bits <= 64) {
      throw Invalid_Argument("random_safe_prime: Can't make a prime of " + std::to_string(bits) + " bits");
   }

   const size_t error_bound = 128;

   BigInt q;
   BigInt p;
   for(;;) {
      /*
      Generate q == 2 (mod 3), since otherwise [in the case of q == 1 (mod 3)],
      2*q+1 == 3 (mod 3) and so certainly not prime.

      Also generate q == 3 (mod 4), so that p == 7 (mod 8) and thus 2 is a
      quadratic residue modulo p. Combined this is q == 11 (mod 12)
      */
      q = random_prime_with_sieve(rng, bits - 1, BigInt::zero(), 11, 12, error_bound, true);
      p = (q << 1) + 1;

      if(is_prime(p, rng, error_bound, true)) {
         return p;
      }
   }
}

}  // namespace Botan
