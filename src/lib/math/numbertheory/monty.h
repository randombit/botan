/*
* (C) 2018,2024 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_MONTY_INT_H_
#define BOTAN_MONTY_INT_H_

#include <botan/bigint.h>

#include <botan/internal/ct_utils.h>
#include <memory>
#include <span>

namespace Botan {

class Barrett_Reduction;
class RandomNumberGenerator;

/**
* Parameters for Montgomery Reduction
*/
class BOTAN_TEST_API Montgomery_Params final {
   public:
      /**
      * Initialize a set of Montgomery reduction parameters. These values
      * can be shared by all values in a specific Montgomery domain.
      *
      * TODO(Botan4) remove this along with the DL_Group Barrett reducers
      */
      Montgomery_Params(const BigInt& p, const Barrett_Reduction& mod_p);

      /**
      * Initialize a set of Montgomery reduction parameters. These values
      * can be shared by all values in a specific Montgomery domain.
      */
      explicit Montgomery_Params(const BigInt& p);

      bool operator==(const Montgomery_Params& other) const;

      bool operator!=(const Montgomery_Params& other) const { return !((*this) == other); }

      const BigInt& p() const { return m_data->p(); }

      const BigInt& R1() const { return m_data->r1(); }

      const BigInt& R2() const { return m_data->r2(); }

      const BigInt& R3() const { return m_data->r3(); }

      word p_dash() const { return m_data->p_dash(); }

      /**
      * Return floor(2^(bits(p) - 1 + WB) / p) where WB is the word size in bits
      */
      word p_top_mu() const { return m_data->p_top_mu(); }

      size_t p_bits() const { return m_data->p_bits(); }

      size_t p_words() const { return m_data->p_size(); }

      void _const_time_poison() const { m_data->_const_time_poison(); }

      void _const_time_unpoison() const { m_data->_const_time_unpoison(); }

      BigInt redc(const BigInt& x, secure_vector<word>& ws) const;

      void mul(BigInt& z, const BigInt& x, const BigInt& y, secure_vector<word>& ws) const;

      void mul(BigInt& z, const BigInt& x, std::span<const word> y, secure_vector<word>& ws) const;

      BigInt mul(const BigInt& x, const BigInt& y, secure_vector<word>& ws) const;

      void mul_by(BigInt& x, const BigInt& y, secure_vector<word>& ws) const;

      BigInt sqr(const BigInt& x, secure_vector<word>& ws) const;

      void sqr(BigInt& z, const BigInt& x, secure_vector<word>& ws) const;

      void sqr(BigInt& z, std::span<const word> x, secure_vector<word>& ws) const;

   private:
      BigInt sqr(std::span<const word> x, secure_vector<word>& ws) const;

      class Data final {
         public:
            // Requires mu = floor(2^(2*WB*words(p)) / p)
            Data(const BigInt& p, const BigInt& mu);

            const BigInt& p() const { return m_p; }

            const BigInt& r1() const { return m_r1; }

            const BigInt& r2() const { return m_r2; }

            const BigInt& r3() const { return m_r3; }

            word p_dash() const { return m_p_dash; }

            word p_top_mu() const { return m_p_top_mu; }

            size_t p_bits() const { return m_p_bits; }

            size_t p_size() const { return m_p_words; }

            void _const_time_poison() const { CT::poison_all(m_p, m_r1, m_r2, m_r3, m_p_dash, m_p_top_mu); }

            void _const_time_unpoison() const { CT::unpoison_all(m_p, m_r1, m_r2, m_r3, m_p_dash, m_p_top_mu); }

         private:
            BigInt m_p;
            BigInt m_r1;
            BigInt m_r2;
            BigInt m_r3;
            word m_p_dash;
            word m_p_top_mu;
            size_t m_p_bits;
            size_t m_p_words;
      };

      std::shared_ptr<const Data> m_data;
};

/**
* The Montgomery representation of an integer
*/
class BOTAN_TEST_API Montgomery_Int final {
   public:
      /**
      * Create a zero-initialized Montgomery_Int
      */
      explicit Montgomery_Int(const Montgomery_Params& params);

      /**
      * Create a Montgomery_Int from a BigInt
      */
      Montgomery_Int(const Montgomery_Params& params, const BigInt& v, bool redc_needed = true);

      /**
      * Create a Montgomery_Int
      *
      * The span must be exactly p_words long and encoding a value less than p already
      * in Montgomery form
      */
      Montgomery_Int(const Montgomery_Params& params, std::span<const word> words);

      /**
      * Return the value 1 in Montgomery form
      */
      static Montgomery_Int one(const Montgomery_Params& params);

      /**
      * Wide reduction - input can be at most 2*bytes long
      */
      static Montgomery_Int from_wide_int(const Montgomery_Params& params, const BigInt& x);

      /**
      * Return a random integer in [1,p)
      *
      * This reduces a random value 128 bits longer than p, so the bias is
      * negligible. The extra bytes are the high order ones, so an RNG which
      * outputs 16 zero bytes followed by the big-endian encoding of some k
      * in [1,p) causes k to be returned.
      */
      static Montgomery_Int random(const Montgomery_Params& params, RandomNumberGenerator& rng);

      std::vector<uint8_t> serialize() const;

      /**
      * Return the value to normal mod-p space
      */
      BigInt value() const;

      /**
      * Return the value in normal mod-p space as p_words() little endian words
      */
      secure_vector<word> value_words() const;

      /**
      * Return the Montgomery representation
      */
      const secure_vector<word>& repr() const { return m_v; }

      Montgomery_Int operator+(const Montgomery_Int& other) const;

      Montgomery_Int operator-(const Montgomery_Int& other) const;

      Montgomery_Int mul(const Montgomery_Int& other, secure_vector<word>& ws) const;

      Montgomery_Int& mul_by(const Montgomery_Int& other, secure_vector<word>& ws);

      Montgomery_Int& mul_by(std::span<const word> other, secure_vector<word>& ws);

      Montgomery_Int square(secure_vector<word>& ws) const;

      Montgomery_Int& square_this_n_times(secure_vector<word>& ws, size_t n);

      Montgomery_Int& operator+=(const Montgomery_Int& other);

      Montgomery_Int& operator-=(const Montgomery_Int& other);

      /**
      * Multiply by an integer d (which is not in Montgomery form)
      *
      * Requires 0 <= d < 2^(WB-2), where WB is the word size in bits (so
      * d < 2^62 with 64-bit words, or d < 2^30 with 32-bit words). Larger
      * values throw Invalid_Argument.
      *
      * This is constant time with respect to the values of this, d, and p
      */
      Montgomery_Int& mul_by_word(word d);

      /**
      * Divide by 2 modulo p
      */
      Montgomery_Int& div2();

      /**
      * If predicate is true assign other to this, in constant time
      */
      void ct_cond_assign(bool predicate, const Montgomery_Int& other);

      /**
      * If predicate is true negate this modulo p, in constant time
      */
      void ct_cond_negate(bool predicate);

      bool is_zero() const;

      void _const_time_poison() const { CT::poison(m_v); }

      void _const_time_unpoison() const { CT::unpoison(m_v); }

      const Montgomery_Params& _params() const { return m_params; }

   private:
      Montgomery_Int(const Montgomery_Params& params, secure_vector<word> words);

      // this = this + other mod p; other may alias this
      void add_mod_p(std::span<const word> other);

      Montgomery_Params m_params;
      secure_vector<word> m_v;
};

}  // namespace Botan

#endif
