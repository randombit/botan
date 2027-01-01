/*
* (C) 2024,2025,2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/bls12_381_fields.h>

#include <botan/internal/ct_utils.h>
#include <botan/internal/mp_core.h>
#include <algorithm>

namespace Botan::BLS12_381 {

namespace {

constexpr auto FE_P = hex_to_words<word>(
   "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab");

// R1 = 2**384 % p
constexpr auto FE_R1 = hex_to_words<word>(
   "15f65ec3fa80e4935c071a97a256ec6d77ce5853705257455f48985753c758baebf4000bc40c0002760900000002fffd");

// R2 = (R1**2) % p
constexpr auto FE_R2 = hex_to_words<word>(
   "11988fe592cae3aa9a793e85b519952d67eb88a9939d83c08de5476c4c95b6d50a76e6a609d104f1f4df1f341c341746");

// R3 = (R1*R2) % p
constexpr auto FE_R3 = hex_to_words<word>(
   "aa6346091755d4d2512d4356572472834c04e5e921e17619a53352a615e29dd315f831e03a7adf8ed48ac6bd94ca1e0");

constexpr word FE_P_DASH = monty_inverse(FE_P[0]);

// (p-1)/2, for the lexicographic comparison
constexpr auto FE_P_HALF = [] {
   auto x = FE_P;
   shift_right<1>(x);
   return x;
}();

std::array<word, FieldElement::N> fe_redc(const std::array<word, 2 * FieldElement::N>& v) {
   std::array<word, FieldElement::N> r{};
   std::array<word, FieldElement::N> ws{};
   bigint_monty_redc(r.data(), v.data(), FE_P.data(), FE_P.size(), FE_P_DASH, ws.data(), ws.size());
   return r;
}

std::array<word, FieldElement::N> fe_to_rep(std::array<word, FieldElement::N> v) {
   std::array<word, 2 * FieldElement::N> z{};
   comba_mul<FieldElement::N>(z.data(), v.data(), FE_R2.data());
   return fe_redc(z);
}

/*
The input may be as large as 2^768 - 1, which exceeds R*p, so the first
reduction's output is not fully reduced; it is bounded by 2^384 and
congruent to v/R. That in turn bounds the second reduction's input by
R*p, which guarantees a fully reduced result.
*/
std::array<word, FieldElement::N> fe_wide_to_rep(const std::array<word, 2 * FieldElement::N>& v) {
   auto redc_v = fe_redc(v);
   std::array<word, 2 * FieldElement::N> z{};
   comba_mul<FieldElement::N>(z.data(), redc_v.data(), FE_R3.data());
   return fe_redc(z);
}

std::array<word, FieldElement::N> fe_from_rep(const std::array<word, FieldElement::N>& v) {
   std::array<word, 2 * FieldElement::N> z{};
   copy_mem(z.data(), v.data(), v.size());
   return fe_redc(z);
}

}  // namespace

//static
FieldElement FieldElement::from_words(std::array<word, FieldElement::N> v) {
   return FieldElement(fe_to_rep(v));
}

//static
FieldElement FieldElement::from_u32(uint32_t v) {
   std::array<word, FieldElement::N> w{};
   w[0] = v;
   return FieldElement::from_words(w);
}

//static
FieldElement FieldElement::one() {
   return FieldElement(FE_R1);
}

std::optional<FieldElement> FieldElement::deserialize(std::span<const uint8_t> bytes) {
   if(bytes.size() != FieldElement::BYTES) {
      return {};
   }

   const auto words = bytes_to_words<word, N, BYTES>(bytes.first<FieldElement::BYTES>());

   if(!bigint_ct_is_lt(words.data(), N, FE_P.data(), N).as_bool()) {
      return {};
   }

   return FieldElement::from_words(words);
}

FieldElement FieldElement::from_bytes_wide(std::span<const uint8_t, 96> bytes) {
   return FieldElement(fe_wide_to_rep(bytes_to_words<word, 2 * N, 2 * BYTES>(bytes)));
}

void FieldElement::serialize_to(std::span<uint8_t, FieldElement::BYTES> bytes) const {
   auto v = fe_from_rep(m_val);
   std::reverse(v.begin(), v.end());
   store_be(bytes, v);
}

FieldElement FieldElement::add(const FieldElement& other) const {
   std::array<word, FieldElement::N> t{};
   word carry = 0;
   for(size_t i = 0; i != FieldElement::N; ++i) {
      t[i] = word_add(m_val[i], other.m_val[i], &carry);
   }

   std::array<word, FieldElement::N> r{};
   bigint_monty_maybe_sub<FieldElement::N>(r.data(), carry, t.data(), FE_P.data());
   return FieldElement(r);
}

FieldElement FieldElement::sub(const FieldElement& other) const {
   std::array<word, FieldElement::N> r;  // NOLINT(*-member-init)
   word borrow = 0;
   for(size_t i = 0; i != FieldElement::N; ++i) {
      r[i] = word_sub(m_val[i], other.m_val[i], &borrow);
   }

   const word mask = CT::Mask<word>::expand(borrow).value();
   word carry = 0;
   for(size_t i = 0; i != FieldElement::N; ++i) {
      r[i] = word_add(r[i], FE_P[i] & mask, &carry);
   }

   return FieldElement(r);
}

FieldElement FieldElement::mul(const FieldElement& other) const {
   std::array<word, 2 * FieldElement::N> z{};
   comba_mul<FieldElement::N>(z.data(), data(), other.data());
   return FieldElement(fe_redc(z));
}

FieldElement FieldElement::square() const {
   std::array<word, 2 * FieldElement::N> z{};
   comba_sqr<FieldElement::N>(z.data(), data());
   return FieldElement(fe_redc(z));
}

void FieldElement::square_n(size_t n) {
   std::array<word, 2 * N> z{};
   for(size_t i = 0; i != n; ++i) {
      comba_sqr<N>(z.data(), this->data());
      m_val = fe_redc(z);
   }
}

FieldElement FieldElement::negate() const {
   auto v_is_zero = CT::all_zeros(this->data(), N);

   std::array<word, N> r{};
   bigint_sub3(r.data(), FE_P.data(), N, this->data(), N);
   v_is_zero.if_set_zero_out(r.data(), N);
   return FieldElement(r);
}

CT::Choice FieldElement::is_zero() const {
   return CT::all_zeros(this->data(), N).as_choice();
}

CT::Choice FieldElement::_is_lexicographically_largest() const {
   const auto v = fe_from_rep(m_val);
   return !bigint_ct_is_lt(v.data(), N, FE_P_HALF.data(), N, true).as_choice();
}

CT::Choice FieldElement::operator==(const FieldElement& other) const {
   // The Montgomery representation of a reduced element is unique
   return CT::is_equal(this->data(), other.data(), N).as_choice();
}

void FieldElement::conditional_assign(CT::Choice cnd, const FieldElement& other) {
   CT::conditional_assign_mem(cnd, m_val.data(), other.m_val.data(), N);
}

CT::Option<FieldElement> FieldElement::sqrt() const {
   // Since p == 3 (mod 4) any square root must be x^((p+1)/4).
   // Addition chain with 375 squarings and 62 multiplications from
   // https://github.com/verifyhash/bls12-381-addition-chains (doi:10.5281/zenodo.25039706)
   const auto& x = *this;

   auto t0 = x.square();
   t0 *= x;
   auto t1 = t0.square();
   auto t2 = x * t1;
   auto t3 = t2.square();
   t3 *= t2;
   auto t4 = t3.square();
   auto t5 = x * t4;
   auto t6 = t4 * t5;
   auto t7 = t6.square();
   auto t8 = t7 * t6;
   t1 *= t8;
   auto t9 = t1.square();
   t9 *= t1;
   auto t10 = t9.square();
   auto t11 = t10.square();
   t11 *= t3;
   auto t12 = t11 * t7;
   t4 *= t9;
   t0 *= t7;
   t10 *= t1;
   t7 = t12;
   t7.square_n(5);
   t7 *= t0;
   t7.square_n(6);
   t7 *= t1;
   t7.square_n(5);
   t7 *= t6;
   t7.square_n(14);
   t7 *= t10;
   t7.square_n(6);
   t7 *= t4;
   t7.square_n(9);
   t7 *= t11;
   t7.square_n(7);
   t7 *= t11;
   t7.square_n(4);
   t7 *= t3;
   t7.square_n(9);
   t7 *= t8;
   t7.square_n(6);
   t7 *= t10;
   t7.square_n(9);
   t7 *= t11;
   t7.square_n(3);
   t7 *= t11;
   t7.square_n(16);
   t7 *= t11;
   t7.square_n(4);
   t7 *= t11;
   t7.square_n(3);
   t7 *= t11;
   t7.square_n(8);
   t7 *= t0;
   t7.square_n(10);
   t7 *= t10;
   t7.square_n(7);
   t7 *= t6;
   t7.square_n(5);
   t7 *= t1;
   t7.square_n(7);
   t7 *= t6;
   t7.square_n(6);
   t7 *= t9;
   t7.square_n(8);
   t7 *= t2;
   t7.square_n(6);
   t7 *= t11;
   t7.square_n(10);
   t7 *= t12;
   t7.square_n(4);
   t7 *= t9;
   t7.square_n(11);
   t7 *= t4;
   t7.square_n(9);
   t7 *= t1;
   t7.square_n(5);
   t7 *= t1;
   t7.square_n(10);
   t7 *= t1;
   t7.square_n(6);
   t7 *= t0;
   t7.square_n(11);
   t7 *= t9;
   t7.square_n(11);
   t7 *= t9;
   t7.square_n(8);
   t7 *= t9;
   t7.square_n(6);
   t7 *= t3;
   t7.square_n(9);
   t7 *= t8;
   t7.square_n(8);
   t7 *= t8;
   t7.square_n(6);
   t7 *= t5;
   t7.square_n(8);
   t7 *= t3;
   t7.square_n(10);
   t7 *= t8;
   t7.square_n(3);
   t7 *= t2;
   t7.square_n(8);
   t7 *= t8;
   t7.square_n(4);
   t7 *= t2;
   t7.square_n(10);
   t7 *= t8;
   t7.square_n(9);
   t7 *= t8;
   t7.square_n(8);
   t7 *= t8;
   t7.square_n(8);
   t7 *= t8;
   t7.square_n(8);
   t7 *= t8;
   t7.square_n(7);
   t7 *= t6;
   t7.square_n(7);
   t7 *= t5;
   return CT::Option<FieldElement>(t7, t7.square() == x);
}

FieldElement FieldElement::invert() const {
   // Addition chain for p - 2 with 378 squarings and 62 multiplications from
   // https://github.com/verifyhash/bls12-381-addition-chains (doi:10.5281/zenodo.25039706)
   const auto& x = *this;

   auto t0 = x;
   t0.square_n(4);
   t0 *= x;
   auto t1 = t0.square();
   auto t2 = t0 * t1;
   auto t3 = t2 * t1;
   auto t4 = t3.square();
   auto t5 = t4 * t2;
   auto t6 = t4 * t5;
   auto t7 = t6.square();
   t7 *= x;
   auto t8 = t7;
   t8.square_n(3);
   t8 *= x;
   auto t9 = x * t4;
   auto t10 = t8 * t4;
   t1 *= t5;
   auto t11 = t8.square();
   auto t12 = t11 * t6;
   t11 *= t10;
   t4 *= t7;
   auto t13 = t12;
   t13.square_n(4);
   t13 *= t8;
   t13.square_n(9);
   t13 *= t12;
   t13.square_n(9);
   t13 *= t7;
   t13.square_n(5);
   t13 *= t6;
   t13.square_n(7);
   t13 *= t8;
   t13.square_n(6);
   t13 *= t6;
   t13.square_n(7);
   t13 *= t7;
   t13.square_n(3);
   t13 *= t3;
   t13.square_n(5);
   t13 *= t9;
   t13.square_n(11);
   t13 *= t5;
   t13.square_n(10);
   t13 *= t2;
   t13.square_n(5);
   t13 *= t8;
   t13.square_n(10);
   t13 *= t2;
   t13.square_n(7);
   t13 *= t5;
   t13.square_n(7);
   t13 *= t2;
   t13.square_n(7);
   t13 *= t0;
   t13.square_n(5);
   t13 *= t4;
   t13.square_n(13);
   t13 *= t4;
   t13.square_n(7);
   t13 *= t9;
   t13.square_n(11);
   t13 *= t8;
   t13.square_n(7);
   t13 *= t2;
   t13.square_n(2);
   t13 *= t11;
   t13.square_n(6);
   t13 *= t0;
   t13.square_n(10);
   t13 *= t9;
   t13.square_n(6);
   t13 *= t1;
   t13.square_n(2);
   t13 *= t5;
   t13.square_n(14);
   t13 *= t12;
   t13.square_n(7);
   t13 *= t11;
   t13.square_n(13);
   t13 *= t2;
   t13 = t13.square();
   t13 *= t6;
   t13.square_n(11);
   t13 *= t7;
   t13.square_n(11);
   t13 *= t7;
   t13.square_n(7);
   t13 *= t6;
   t13.square_n(7);
   t13 *= t3;
   t13.square_n(9);
   t13 *= t1;
   t13.square_n(8);
   t13 *= t1;
   t13.square_n(8);
   t13 *= t9;
   t13.square_n(6);
   t13 *= t3;
   t13.square_n(10);
   t13 *= t1;
   t13.square_n(8);
   t13 *= t1;
   t13.square_n(9);
   t13 *= t3;
   t13.square_n(4);
   t13 *= t8;
   t13.square_n(5);
   t13 *= t5;
   t13.square_n(7);
   t13 *= t1;
   t13.square_n(8);
   t13 *= t1;
   t13.square_n(8);
   t13 *= t1;
   t13.square_n(8);
   t13 *= t1;
   t13.square_n(13);
   t13 *= t10;
   t13.square_n(4);
   t13 *= t8;
   return t13;
}

}  // namespace Botan::BLS12_381
