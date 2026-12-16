/*
* Montgomery Exponentiation
* (C) 1999-2010,2012,2018,2025 Jack Lloyd
*     2016 Matthias Gierlings
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/monty_exp.h>

#include <botan/exceptn.h>
#include <botan/internal/bit_ops.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/monty.h>
#include <botan/internal/mp_core.h>

#if defined(BOTAN_HAS_MONTY_EXP_AVX512)
   #include <botan/internal/cpuid.h>
   #include <botan/internal/monty_exp_avx512.h>
#endif

namespace Botan {

namespace {

class Montgomery_Exponentiation_Generic final : public Montgomery_Exponentiation_State {
   public:
      Montgomery_Exponentiation_Generic(const Montgomery_Int& g, size_t window_bits);

      Montgomery_Int exponentiation(std::span<const word> k, size_t max_k_bits) const override;

      Montgomery_Int exponentiation_vartime(std::span<const word> k) const override;

   private:
      Montgomery_Params m_params;
      std::vector<Montgomery_Int> m_g;
      size_t m_window_bits;
};

Montgomery_Exponentiation_Generic::Montgomery_Exponentiation_Generic(const Montgomery_Int& g, size_t window_bits) :
      m_params(g._params()), m_window_bits(window_bits) {
   const size_t window_size = (static_cast<size_t>(1) << m_window_bits);

   m_g.reserve(window_size);

   m_g.push_back(Montgomery_Int::one(m_params));

   m_g.push_back(g);

   secure_vector<word> ws(2 * m_params.p_words());

   for(size_t i = 2; i != window_size; ++i) {
      if(i % 2 == 0) {
         m_g.push_back(m_g[i / 2].square(ws));
      } else {
         m_g.push_back(m_g[1].mul(m_g[i - 1], ws));
      }
   }
}

/*
* Set output to g[nibble]
*
* The partial results are kept in registers, since on some CPUs the timing of
* repeatedly loading and storing them would depend on the value, and so on nibble.
*/
void const_time_lookup(secure_vector<word>& output, const std::vector<Montgomery_Int>& g, size_t nibble) {
   const size_t words = output.size();

   for(const auto& g_i : g) {
      BOTAN_ASSERT_NOMSG(g_i.repr().size() >= words);
   }

   size_t w = 0;

   for(; words - w >= 8; w += 8) {
      // Using an array here causes some compilers to place it in memory
      word r0 = 0;
      word r1 = 0;
      word r2 = 0;
      word r3 = 0;
      word r4 = 0;
      word r5 = 0;
      word r6 = 0;
      word r7 = 0;

      for(size_t i = 0; i != g.size(); ++i) {
         const word mask = CT::Mask<word>::is_equal(nibble, i).value();
         const word* g_i = &g[i].repr()[w];

         r0 |= mask & g_i[0];
         r1 |= mask & g_i[1];
         r2 |= mask & g_i[2];
         r3 |= mask & g_i[3];
         r4 |= mask & g_i[4];
         r5 |= mask & g_i[5];
         r6 |= mask & g_i[6];
         r7 |= mask & g_i[7];
      }

      output[w + 0] = r0;
      output[w + 1] = r1;
      output[w + 2] = r2;
      output[w + 3] = r3;
      output[w + 4] = r4;
      output[w + 5] = r5;
      output[w + 6] = r6;
      output[w + 7] = r7;
   }

   for(; w != words; ++w) {
      word r = 0;

      for(size_t i = 0; i != g.size(); ++i) {
         r |= CT::Mask<word>::is_equal(nibble, i).if_set_return(g[i].repr()[w]);
      }

      output[w] = r;
   }
}

Montgomery_Int Montgomery_Exponentiation_Generic::exponentiation(std::span<const word> scalar,
                                                                 size_t max_k_bits) const {
   const size_t exp_nibbles = (max_k_bits + m_window_bits - 1) / m_window_bits;

   if(exp_nibbles == 0) {
      return Montgomery_Int::one(m_params);
   }

   secure_vector<word> e_bits(m_params.p_words());
   secure_vector<word> ws(2 * m_params.p_words());

   const_time_lookup(e_bits, m_g, bigint_get_substring(scalar, m_window_bits * (exp_nibbles - 1), m_window_bits));
   Montgomery_Int x(m_params, std::span{e_bits});

   for(size_t i = exp_nibbles - 1; i > 0; --i) {
      x.square_this_n_times(ws, m_window_bits);
      const_time_lookup(e_bits, m_g, bigint_get_substring(scalar, m_window_bits * (i - 1), m_window_bits));
      x.mul_by(e_bits, ws);
   }

   return x;
}

Montgomery_Int Montgomery_Exponentiation_Generic::exponentiation_vartime(std::span<const word> scalar) const {
   const size_t exp_nibbles = (bigint_bits_vartime(scalar) + m_window_bits - 1) / m_window_bits;

   secure_vector<word> ws(2 * m_params.p_words());

   if(exp_nibbles == 0) {
      return Montgomery_Int::one(m_params);
   }

   Montgomery_Int x = m_g[bigint_get_substring(scalar, m_window_bits * (exp_nibbles - 1), m_window_bits)];

   for(size_t i = exp_nibbles - 1; i > 0; --i) {
      x.square_this_n_times(ws, m_window_bits);

      const uint32_t nibble = bigint_get_substring(scalar, m_window_bits * (i - 1), m_window_bits);
      if(nibble > 0) {
         x.mul_by(m_g[nibble], ws);
      }
   }

   return x;
}

/*
* Exponentiation with a base of 2
*
* Multiplying by a small power of 2 is much cheaper than a general Montgomery
* multiplication, and needs no table
*/
class Montgomery_Exponentiation_Base2 final : public Montgomery_Exponentiation_State {
   public:
      explicit Montgomery_Exponentiation_Base2(const Montgomery_Params& params) : m_params(params) {}

      Montgomery_Int exponentiation(std::span<const word> k, size_t max_k_bits) const override;

      Montgomery_Int exponentiation_vartime(std::span<const word> k) const override {
         return this->exponentiation(k, bigint_bits_vartime(k));
      }

   private:
      // 2^(2^WindowBits - 1) must be small enough for Montgomery_Int::mul_by_word
      static constexpr size_t WindowBits = 4;

      Montgomery_Params m_params;
};

Montgomery_Int Montgomery_Exponentiation_Base2::exponentiation(std::span<const word> scalar, size_t max_k_bits) const {
   const size_t exp_nibbles = (max_k_bits + WindowBits - 1) / WindowBits;

   secure_vector<word> ws(2 * m_params.p_words());

   Montgomery_Int x = Montgomery_Int::one(m_params);

   for(size_t i = exp_nibbles; i > 0; --i) {
      if(i != exp_nibbles) {
         x.square_this_n_times(ws, WindowBits);
      }

      const word nibble = bigint_get_substring(scalar, WindowBits * (i - 1), WindowBits);

      // Compute 2^nibble without shifting by a secret amount
      word pow2 = 1;
      for(size_t b = 0; b != WindowBits; ++b) {
         const auto bit_set = CT::Mask<word>::expand_bit(nibble, b);
         pow2 = bit_set.select(pow2 << (static_cast<size_t>(1) << b), pow2);
      }

      x.mul_by_word(pow2);
   }

   return x;
}

}  // namespace

std::shared_ptr<const Montgomery_Exponentiation_State> monty_precompute_base2(const Montgomery_Params& params) {
#if defined(BOTAN_HAS_MONTY_EXP_AVX512)
   if(CPUID::has(CPUID::Feature::AVX512)) {
      if(auto state = make_monty_exp_base2_avx512(params)) {
         return state;
      }
   }
#endif

   return std::make_shared<const Montgomery_Exponentiation_Base2>(params);
}

std::shared_ptr<const Montgomery_Exponentiation_State> monty_precompute(const Montgomery_Int& g, size_t window_bits) {
   if(window_bits == 0) {
      window_bits = 4;
   }

   if(window_bits < 1 || window_bits > 12) {  // really even 8 is too large ...
      throw Invalid_Argument("Invalid window bits for Montgomery exponentiation");
   }

#if defined(BOTAN_HAS_MONTY_EXP_AVX512)
   if(CPUID::has(CPUID::Feature::AVX512)) {
      if(auto state = make_monty_exp_avx512(g, window_bits)) {
         return state;
      }
   }
#endif

   return std::make_shared<const Montgomery_Exponentiation_Generic>(g, window_bits);
}

std::shared_ptr<const Montgomery_Exponentiation_State> monty_precompute(const Montgomery_Params& params,
                                                                        const BigInt& g,
                                                                        size_t window_bits) {
   BOTAN_ARG_CHECK(g.signum() >= 0 && g < params.p(), "Montgomery exponentiation base integer out of range");
   const Montgomery_Int monty_g(params, g);
   return monty_precompute(monty_g, window_bits);
}

Montgomery_Int monty_execute(const Montgomery_Exponentiation_State& precomputed_state,
                             std::span<const word> k,
                             size_t max_k_bits) {
   BOTAN_ARG_CHECK(bigint_fits_in_bits(k, max_k_bits), "Exponent is larger than max_k_bits");
   return precomputed_state.exponentiation(k, max_k_bits);
}

Montgomery_Int monty_execute(const Montgomery_Exponentiation_State& precomputed_state,
                             const BigInt& k,
                             size_t max_k_bits) {
   BOTAN_ARG_CHECK(k.signum() >= 0, "Invalid scalar for Montgomery exponentiation");
   return monty_execute(precomputed_state, k._as_span(), max_k_bits);
}

Montgomery_Int monty_execute_vartime(const Montgomery_Exponentiation_State& precomputed_state,
                                     std::span<const word> k) {
   return precomputed_state.exponentiation_vartime(k);
}

Montgomery_Int monty_execute_vartime(const Montgomery_Exponentiation_State& precomputed_state, const BigInt& k) {
   BOTAN_ARG_CHECK(k.signum() >= 0, "Invalid scalar for Montgomery exponentiation");
   return monty_execute_vartime(precomputed_state, k._as_span());
}

Montgomery_Int monty_multi_exp(
   const Montgomery_Params& params_p, const BigInt& x_bn, const BigInt& z1, const BigInt& y_bn, const BigInt& z2) {
   if(z1.signum() < 0 || z2.signum() < 0) {
      throw Invalid_Argument("multi_exponentiate exponents must be positive");
   }

#if defined(BOTAN_HAS_MONTY_EXP_AVX512)
   // With IFMA, two separate exponentiations are faster than the joint algorithm below
   if(CPUID::has(CPUID::Feature::AVX512)) {
      if(auto x_exp = make_monty_exp_avx512(Montgomery_Int(params_p, x_bn), 4)) {
         auto y_exp = make_monty_exp_avx512(Montgomery_Int(params_p, y_bn), 4);
         secure_vector<word> ws(2 * params_p.p_words());
         return x_exp->exponentiation_vartime(z1._as_span()).mul(y_exp->exponentiation_vartime(z2._as_span()), ws);
      }
   }
#endif

   // The exponents are consumed two bits at a time
   const size_t max_z1z2 = std::max(z1.bits(), z2.bits());
   const size_t z_bits = 2 * ceil_division<size_t>(max_z1z2, 2);

   secure_vector<word> ws(2 * params_p.p_words());

   const Montgomery_Int one = Montgomery_Int::one(params_p);

   const Montgomery_Int x1(params_p, x_bn);
   const Montgomery_Int x2 = x1.square(ws);
   const Montgomery_Int x3 = x2.mul(x1, ws);

   const Montgomery_Int y1(params_p, y_bn);
   const Montgomery_Int y2 = y1.square(ws);
   const Montgomery_Int y3 = y2.mul(y1, ws);

   const Montgomery_Int y1x1 = y1.mul(x1, ws);
   const Montgomery_Int y1x2 = y1.mul(x2, ws);
   const Montgomery_Int y1x3 = y1.mul(x3, ws);

   const Montgomery_Int y2x1 = y2.mul(x1, ws);
   const Montgomery_Int y2x2 = y2.mul(x2, ws);
   const Montgomery_Int y2x3 = y2.mul(x3, ws);

   const Montgomery_Int y3x1 = y3.mul(x1, ws);
   const Montgomery_Int y3x2 = y3.mul(x2, ws);
   const Montgomery_Int y3x3 = y3.mul(x3, ws);

   // NOLINTNEXTLINE(*-const-correctness) bug in clang-tidy
   const Montgomery_Int* M[16] = {&one,
                                  &x1,  // 0001
                                  &x2,  // 0010
                                  &x3,  // 0011
                                  &y1,  // 0100
                                  &y1x1,
                                  &y1x2,
                                  &y1x3,
                                  &y2,  // 1000
                                  &y2x1,
                                  &y2x2,
                                  &y2x3,
                                  &y3,  // 1100
                                  &y3x1,
                                  &y3x2,
                                  &y3x3};

   Montgomery_Int H = one;

   for(size_t i = 0; i != z_bits; i += 2) {
      if(i > 0) {
         H.square_this_n_times(ws, 2);
      }

      const uint32_t z1_b = z1.get_substring(z_bits - i - 2, 2);
      const uint32_t z2_b = z2.get_substring(z_bits - i - 2, 2);

      const uint32_t z12 = (4 * z2_b) + z1_b;

      if(z12 > 0) {
         H.mul_by(*M[z12], ws);
      }
   }

   return H;
}

}  // namespace Botan
