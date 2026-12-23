/*
* (C) 2018,2024,2025 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/monty.h>

#include <botan/exceptn.h>
#include <botan/mem_ops.h>
#include <botan/rng.h>
#include <botan/internal/barrett.h>
#include <botan/internal/bit_ops.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/divide.h>
#include <botan/internal/mp_core.h>
#include <functional>

namespace Botan {

namespace {

// If the modulus is at most this many words, then use the stack instead
// of a heap variable for some temporary values
constexpr size_t MontgomeryUseStackLimit = 32;

/*
* The typed std::less<T*> specialization gives a strict total order on pointers
* of the same type even when they belong to different allocations (while direct
* < and > on raw pointers are only specified within a single array object).
* The transparent std::less<> forwards to <, so it is unsuitable here.
*/
bool ranges_overlap(const word* a, size_t na, const word* b, size_t nb) {
   if(na == 0 || nb == 0) {
      return false;
   }
   const std::less<const word*> lt;  // NOLINT(modernize-use-transparent-functors)
   return lt(a, b + nb) && lt(b, a + na);
}

}  // namespace

Montgomery_Params::Data::Data(const BigInt& p, const BigInt& mu) {
   // TODO(Botan4) require p >= 128 bits
   if(CT::driveby_unpoison(p.is_even()) || p < 3) {
      throw Invalid_Argument("Montgomery_Params invalid modulus");
   }

   m_p = p;
   m_p_bits = m_p.bits();
   m_p_words = m_p.sig_words();
   m_p_dash = monty_inverse(m_p.word_at(0));

   const size_t p_words = m_p_words;

   // floor(2^(bits(p) - 1 + WB) / p), derived from Barrett's floor(2^(2*WB*p_words) / p)
   m_p_top_mu = (mu >> (2 * WordInfo<word>::bits * p_words - (m_p_bits - 1 + WordInfo<word>::bits))).word_at(0);

   secure_vector<word> ws(4 * p_words);

   // Since mu = floor(R^2 / p), R^2 mod p = R^2 - mu*p, which is less than p < R
   // so it is also -mu*p mod R, and only the low words of mu are needed
   secure_vector<word> mu_p(2 * p_words);
   bigint_mul(
      mu_p.data(), mu_p.size(), mu._data(), p_words, p_words, m_p._data(), p_words, p_words, ws.data(), ws.size());
   secure_vector<word> r2(p_words);
   bigint_sub2(r2.data(), p_words, mu_p.data(), p_words);

   secure_vector<word> r1(2 * p_words);
   if(m_p_bits == WordInfo<word>::bits * p_words) {
      // p > R/2 so R mod p = R - p
      bigint_sub2(r1.data(), p_words, m_p._data(), p_words);
   } else {
      // R = R^2 / R
      copy_mem(r1.data(), r2.data(), p_words);
      bigint_monty_redc_inplace(r1.data(), m_p._data(), p_words, m_p_dash, ws.data(), ws.size());
   }

   // R^3 = R^2 * R^2 / R
   secure_vector<word> r3(p_words);
   bigint_monty_sqr(r3.data(), r2.data(), m_p._data(), p_words, m_p_dash, ws.data(), ws.size());

   m_r1 = BigInt::_from_words(r1);
   m_r2 = BigInt::_from_words(r2);
   m_r3 = BigInt::_from_words(r3);
}

Montgomery_Params::Montgomery_Params(const BigInt& p, const Barrett_Reduction& mod_p) :
      m_data(std::make_shared<Data>(p, mod_p.mu())) {}

Montgomery_Params::Montgomery_Params(const BigInt& p) :
      m_data(std::make_shared<Data>(p, ct_divide_pow2k(2 * WordInfo<word>::bits * p.sig_words(), p))) {}

bool Montgomery_Params::operator==(const Montgomery_Params& other) const {
   if(this->m_data == other.m_data) {
      return true;
   }

   return (this->m_data->p() == other.m_data->p());
}

BigInt Montgomery_Params::redc(const BigInt& x, secure_vector<word>& ws) const {
   const size_t p_size = this->p_words();

   if(ws.size() < p_size) {
      ws.resize(p_size);
   }

   BigInt z = x;
   z.grow_to(2 * p_size);

   bigint_monty_redc_inplace(z.mutable_data(), this->p()._data(), p_size, this->p_dash(), ws.data(), ws.size());

   return z;
}

BigInt Montgomery_Params::mul(const BigInt& x, const BigInt& y, secure_vector<word>& ws) const {
   const size_t p_size = this->p_words();
   BigInt z = BigInt::with_capacity(2 * p_size);
   this->mul(z, x, y, ws);
   return z;
}

void Montgomery_Params::mul(BigInt& z, const BigInt& x, const BigInt& y, secure_vector<word>& ws) const {
   BOTAN_ARG_CHECK(&z != &x && &z != &y, "Montgomery_Params::mul output must not alias inputs");

   const size_t p_size = this->p_words();

   if(ws.size() < 2 * p_size) {
      ws.resize(2 * p_size);
   }

   BOTAN_DEBUG_ASSERT(x.sig_words() <= p_size);
   BOTAN_DEBUG_ASSERT(y.sig_words() <= p_size);

   if(z.size() < 2 * p_size) {
      z.grow_to(2 * p_size);
   }

   bigint_mul(z.mutable_data(),
              z.size(),
              x._data(),
              x.size(),
              std::min(p_size, x.size()),
              y._data(),
              y.size(),
              std::min(p_size, y.size()),
              ws.data(),
              ws.size());

   bigint_monty_redc_inplace(z.mutable_data(), this->p()._data(), p_size, this->p_dash(), ws.data(), ws.size());
}

void Montgomery_Params::mul(BigInt& z, const BigInt& x, std::span<const word> y, secure_vector<word>& ws) const {
   BOTAN_ARG_CHECK(&z != &x, "Montgomery_Params::mul output must not alias x");
   BOTAN_ARG_CHECK(!ranges_overlap(z._data(), z.size(), y.data(), y.size()),
                   "Montgomery_Params::mul output must not overlap y");

   const size_t p_size = this->p_words();

   if(ws.size() < 2 * p_size) {
      ws.resize(2 * p_size);
   }
   if(z.size() < 2 * p_size) {
      z.grow_to(2 * p_size);
   }

   BOTAN_DEBUG_ASSERT(x.sig_words() <= p_size);

   bigint_mul(z.mutable_data(),
              z.size(),
              x._data(),
              x.size(),
              std::min(p_size, x.size()),
              y.data(),
              y.size(),
              std::min(p_size, y.size()),
              ws.data(),
              ws.size());

   bigint_monty_redc_inplace(z.mutable_data(), this->p()._data(), p_size, this->p_dash(), ws.data(), ws.size());
}

void Montgomery_Params::mul_by(BigInt& x, const BigInt& y, secure_vector<word>& ws) const {
   const size_t p_size = this->p_words();

   if(ws.size() < 4 * p_size) {
      ws.resize(4 * p_size);
   }

   word* z_data = ws.data();
   word* ws_data = &ws[2 * p_size];

   BOTAN_DEBUG_ASSERT(x.sig_words() <= p_size);

   bigint_mul(z_data,
              2 * p_size,
              x._data(),
              x.size(),
              std::min(p_size, x.size()),
              y._data(),
              y.size(),
              std::min(p_size, y.size()),
              ws_data,
              2 * p_size);

   bigint_monty_redc_inplace(z_data, this->p()._data(), p_size, this->p_dash(), ws_data, 2 * p_size);

   if(x.size() < 2 * p_size) {
      x.grow_to(2 * p_size);
   }
   copy_mem(x.mutable_data(), z_data, 2 * p_size);
}

BigInt Montgomery_Params::sqr(const BigInt& x, secure_vector<word>& ws) const {
   BOTAN_DEBUG_ASSERT(x.sig_words() <= this->p_words());
   return this->sqr(std::span{x._data(), x.size()}, ws);
}

BigInt Montgomery_Params::sqr(std::span<const word> x, secure_vector<word>& ws) const {
   const size_t p_size = this->p_words();
   BigInt z = BigInt::with_capacity(2 * p_size);
   this->sqr(z, x, ws);
   return z;
}

void Montgomery_Params::sqr(BigInt& z, const BigInt& x, secure_vector<word>& ws) const {
   BOTAN_ARG_CHECK(&z != &x, "Montgomery_Params::sqr output must not alias input");
   this->sqr(z, std::span{x._data(), x.size()}, ws);
}

void Montgomery_Params::sqr(BigInt& z, std::span<const word> x, secure_vector<word>& ws) const {
   BOTAN_ARG_CHECK(!ranges_overlap(z._data(), z.size(), x.data(), x.size()),
                   "Montgomery_Params::sqr output must not overlap input");

   const size_t p_size = this->p_words();

   if(ws.size() < 2 * p_size) {
      ws.resize(2 * p_size);
   }

   if(z.size() < 2 * p_size) {
      z.grow_to(2 * p_size);
   }

   bigint_sqr(z.mutable_data(), z.size(), x.data(), x.size(), std::min(p_size, x.size()), ws.data(), ws.size());

   bigint_monty_redc_inplace(z.mutable_data(), this->p()._data(), p_size, this->p_dash(), ws.data(), ws.size());
}

Montgomery_Int::Montgomery_Int(const Montgomery_Params& params) : m_params(params), m_v(m_params.p_words()) {}

Montgomery_Int::Montgomery_Int(const Montgomery_Params& params, secure_vector<word> words) :
      m_params(params), m_v(std::move(words)) {
   BOTAN_ASSERT_NOMSG(m_v.size() == m_params.p_words());
}

Montgomery_Int Montgomery_Int::one(const Montgomery_Params& params) {
   return Montgomery_Int(params, params.R1(), false);
}

Montgomery_Int Montgomery_Int::from_wide_int(const Montgomery_Params& params, const BigInt& x) {
   secure_vector<word> ws;
   const auto redc_x = params.mul(params.redc(x, ws), params.R3(), ws);
   return Montgomery_Int(params, redc_x, false);
}

//static
Montgomery_Int Montgomery_Int::random(const Montgomery_Params& params, RandomNumberGenerator& rng) {
   const size_t p_bits = params.p_bits();

   for(;;) {
      const auto x = BigInt::from_bytes(rng.random_vec(ceil_tobytes(p_bits) + 16));

      // Montgomery reduction requires x < p*R, which this length only ensures if p is over 128 bits
      // TODO(Botan4) cleanup when p_bits is required to be >= 128
      auto r = (p_bits > 128) ? from_wide_int(params, x) : Montgomery_Int(params, ct_modulo(x, params.p()));

      // Conditional ok: this reveals only that a value we did not use was zero
      if(!CT::driveby_unpoison(r.is_zero())) {
         return r;
      }
   }
}

Montgomery_Int::Montgomery_Int(const Montgomery_Params& params, const BigInt& v, bool redc_needed) :
      m_params(params), m_v(m_params.p_words()) {
   BOTAN_ARG_CHECK(v.signum() >= 0 && v < m_params.p(), "Input out of range");

   const size_t p_size = m_params.p_words();

   auto v_span = v._as_span();

   if(v_span.size() > p_size) {
      // Safe to truncate the span since we already checked v < p
      v_span = v_span.first(p_size);
   }

   BOTAN_ASSERT_NOMSG(m_v.size() >= v_span.size());

   copy_mem(std::span{m_v}.first(v_span.size()), v_span);

   if(redc_needed) {
      secure_vector<word> ws;
      this->mul_by(m_params.R2()._as_span().first(p_size), ws);
   }
}

Montgomery_Int::Montgomery_Int(const Montgomery_Params& params, std::span<const word> words) :
      m_params(params), m_v(words.begin(), words.end()) {
   BOTAN_ARG_CHECK(m_v.size() == m_params.p_words(), "Invalid input span");
}

std::vector<uint8_t> Montgomery_Int::serialize() const {
   return value().serialize();
}

BigInt Montgomery_Int::value() const {
   auto z = value_words();
   return BigInt::_from_words(z);
}

secure_vector<word> Montgomery_Int::value_words() const {
   const size_t p_words = m_params.p_words();
   secure_vector<word> ws(p_words);

   secure_vector<word> z = m_v;
   z.resize(2 * p_words);  // zero extend

   bigint_monty_redc_inplace(z.data(), m_params.p()._data(), p_words, m_params.p_dash(), ws.data(), ws.size());

   z.resize(p_words);
   return z;
}

Montgomery_Int Montgomery_Int::operator+(const Montgomery_Int& other) const {
   BOTAN_STATE_CHECK(other.m_params == m_params);

   const size_t p_size = m_params.p_words();
   BOTAN_ASSERT_NOMSG(m_v.size() == p_size && other.m_v.size() == p_size);

   secure_vector<word> z(2 * p_size);

   word* r = std::span{z}.first(p_size).data();
   word* t = std::span{z}.last(p_size).data();

   // t = this + other
   const word carry = bigint_add3(t, m_v.data(), p_size, other.m_v.data(), p_size);

   // Conditionally subtract r = t - p
   bigint_monty_maybe_sub(p_size, r, carry, t, m_params.p()._data());

   z.resize(p_size);  // truncate leaving only r
   return Montgomery_Int(m_params, std::move(z));
}

Montgomery_Int Montgomery_Int::operator-(const Montgomery_Int& other) const {
   BOTAN_STATE_CHECK(other.m_params == m_params);

   const size_t p_size = m_params.p_words();
   BOTAN_ASSERT_NOMSG(m_v.size() == p_size && other.m_v.size() == p_size);

   secure_vector<word> t(p_size);
   const word borrow = bigint_sub3(t.data(), m_v.data(), p_size, other.m_v.data(), p_size);

   bigint_cnd_add(borrow, t.data(), m_params.p()._data(), p_size);

   return Montgomery_Int(m_params, std::move(t));
}

Montgomery_Int Montgomery_Int::mul(const Montgomery_Int& other, secure_vector<word>& ws) const {
   BOTAN_STATE_CHECK(other.m_params == m_params);

   const size_t p_size = m_params.p_words();
   BOTAN_ASSERT_NOMSG(m_v.size() == p_size && other.m_v.size() == p_size);

   if(ws.size() < 4 * p_size) {
      ws.resize(4 * p_size);
   }

   secure_vector<word> z(p_size);

   bigint_monty_mul(
      z.data(), m_v.data(), other.m_v.data(), m_params.p()._data(), p_size, m_params.p_dash(), ws.data(), ws.size());

   return Montgomery_Int(m_params, std::move(z));
}

Montgomery_Int& Montgomery_Int::mul_by(const Montgomery_Int& other, secure_vector<word>& ws) {
   BOTAN_STATE_CHECK(other.m_params == m_params);
   return this->mul_by(std::span{other.m_v}, ws);
}

Montgomery_Int& Montgomery_Int::mul_by(std::span<const word> other, secure_vector<word>& ws) {
   const size_t p_size = m_params.p_words();
   BOTAN_ASSERT_NOMSG(m_v.size() == p_size && other.size() == p_size);

   if(ws.size() < 4 * p_size) {
      ws.resize(4 * p_size);
   }

   bigint_monty_mul(
      m_v.data(), m_v.data(), other.data(), m_params.p()._data(), p_size, m_params.p_dash(), ws.data(), ws.size());

   return (*this);
}

Montgomery_Int& Montgomery_Int::square_this_n_times(secure_vector<word>& ws, size_t n) {
   const size_t p_size = m_params.p_words();
   BOTAN_ASSERT_NOMSG(m_v.size() == p_size);

   if(ws.size() < 4 * p_size) {
      ws.resize(4 * p_size);
   }

   for(size_t i = 0; i != n; ++i) {
      bigint_monty_sqr(m_v.data(), m_v.data(), m_params.p()._data(), p_size, m_params.p_dash(), ws.data(), ws.size());
   }

   return (*this);
}

void Montgomery_Int::add_mod_p(std::span<const word> other) {
   const size_t p_size = m_params.p_words();
   BOTAN_ASSERT_NOMSG(m_v.size() == p_size && other.size() == p_size);

   const auto do_add = [&](std::span<word> t) {
      const word carry = bigint_add3(t.data(), m_v.data(), p_size, other.data(), p_size);
      bigint_monty_maybe_sub(p_size, m_v.data(), carry, t.data(), m_params.p()._data());
   };

   if(p_size <= MontgomeryUseStackLimit) {
      std::array<word, MontgomeryUseStackLimit> t{};
      do_add(std::span{t}.first(p_size));
   } else {
      secure_vector<word> t(p_size);
      do_add(t);
   }
}

Montgomery_Int& Montgomery_Int::operator+=(const Montgomery_Int& other) {
   BOTAN_STATE_CHECK(other.m_params == m_params);
   this->add_mod_p(other.m_v);
   return (*this);
}

Montgomery_Int& Montgomery_Int::operator-=(const Montgomery_Int& other) {
   BOTAN_STATE_CHECK(other.m_params == m_params);

   const size_t p_size = m_params.p_words();
   BOTAN_ASSERT_NOMSG(m_v.size() == p_size && other.m_v.size() == p_size);

   const word borrow = bigint_sub2(m_v.data(), p_size, other.m_v.data(), p_size);
   bigint_cnd_add(borrow, m_v.data(), m_params.p()._data(), p_size);

   return (*this);
}

Montgomery_Int& Montgomery_Int::mul_by_word(word d) {
   constexpr size_t WB = WordInfo<word>::bits;

   BOTAN_ARG_CHECK(!CT::Mask<word>::expand(d >> (WB - 2)).as_bool(), "Multiplier too large");

   const size_t p_size = m_params.p_words();
   BOTAN_ASSERT_NOMSG(m_v.size() == p_size);

   const word* p = m_params.p()._data();

   const auto do_mul = [&](std::span<word> t) {
      // t = x*d, which is less than d*p < 2^(bits(p) - 2 + WB)
      bigint_linmul3(t.data(), m_v.data(), p_size, d);

      /*
      * Estimate q = floor(t/p) as floor(T*mu / 2^(WB+1)), where T is the WB bits
      * of t starting at bit bits(p) - 2 and mu = floor(2^(bits(p) - 1 + WB) / p).
      * The estimate is never too high, and is low by at most one.
      */
      const size_t pos = m_params.p_bits() - 2;
      const size_t pos_word = pos / WB;
      const size_t pos_bit = pos % WB;
      const word T = (t[pos_word] >> pos_bit) | ((t[pos_word + 1] << 1) << (WB - 1 - pos_bit));

      word q = 0;
      word_madd2(T, m_params.p_top_mu(), &q);
      q >>= 1;

      // Now t - q*p < 2*p
      const word t_hi = t[p_size] - bigint_submul(t.data(), p, p_size, q);
      bigint_monty_maybe_sub(p_size, m_v.data(), t_hi, t.data(), p);
   };

   if(p_size <= MontgomeryUseStackLimit) {
      std::array<word, MontgomeryUseStackLimit + 1> t{};
      do_mul(std::span{t}.first(p_size + 1));
   } else {
      secure_vector<word> t(p_size + 1);
      do_mul(t);
   }

   return (*this);
}

Montgomery_Int& Montgomery_Int::div2() {
   const size_t p_size = m_params.p_words();
   BOTAN_ASSERT_NOMSG(m_v.size() == p_size);
   constexpr size_t WB = WordInfo<word>::bits;

   // If odd, add p (also odd) to make the value even; the sum is below 2p
   const word carry = bigint_cnd_add(m_v[0] & 1, m_v.data(), m_params.p()._data(), p_size);

   for(size_t i = 0; i != p_size - 1; ++i) {
      m_v[i] = (m_v[i] >> 1) | (m_v[i + 1] << (WB - 1));
   }
   m_v[p_size - 1] = (m_v[p_size - 1] >> 1) | (carry << (WB - 1));

   return (*this);
}

void Montgomery_Int::ct_cond_negate(bool predicate) {
   const size_t p_size = m_params.p_words();
   BOTAN_ASSERT_NOMSG(m_v.size() == p_size);

   // The negation of zero is zero, not p
   const auto negate = CT::Mask<word>::expand_bool(predicate) & ~CT::all_zeros(m_v.data(), p_size);

   const auto do_negate = [&](std::span<word> t) {
      bigint_sub3(t.data(), m_params.p()._data(), p_size, m_v.data(), p_size);
      negate.select_n(m_v.data(), t.data(), m_v.data(), p_size);
   };

   if(p_size <= MontgomeryUseStackLimit) {
      std::array<word, MontgomeryUseStackLimit> t{};
      do_negate(std::span{t}.first(p_size));
   } else {
      secure_vector<word> t(p_size);
      do_negate(t);
   }
}

void Montgomery_Int::ct_cond_assign(bool predicate, const Montgomery_Int& other) {
   BOTAN_STATE_CHECK(other.m_params == m_params);
   BOTAN_ASSERT_NOMSG(m_v.size() == other.m_v.size());
   CT::conditional_assign_mem(static_cast<word>(predicate), m_v.data(), other.m_v.data(), m_v.size());
}

bool Montgomery_Int::is_zero() const {
   return CT::all_zeros(m_v.data(), m_v.size()).as_bool();
}

Montgomery_Int Montgomery_Int::square(secure_vector<word>& ws) const {
   auto z = (*this);
   z.square_this_n_times(ws, 1);
   return z;
}

}  // namespace Botan
