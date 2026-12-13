/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/bls12_381_fields.h>

#include <botan/internal/ct_utils.h>
#include <botan/internal/mp_core.h>

namespace Botan::BLS12_381 {

namespace {

// Addition chain for (p - 11) / 16 with 376 squarings and 64 multiplications
// from https://github.com/verifyhash/ecc-addition-chains-sm2-nist-bls381
// (doi:10.5281/zenodo.25151653)
FieldElement2 pow_p_minus_11_over_16(const FieldElement2& x) {
   auto t0 = x.square();
   auto t1 = t0 * x;
   auto t2 = t1.square();
   t2.square_n(3);
   t2 *= t1;
   auto t3 = t2.square();
   auto t4 = t3 * t2;
   auto t5 = t4 * t3;
   auto t6 = t0 * t4;
   auto t7 = t6 * t0;
   auto t8 = t5;
   t8.square_n(2);
   t8 *= t1;
   auto t9 = t0 * t2;
   t3 *= t1;
   auto t10 = t5 * t7;
   t9 *= t0;
   auto t11 = t10.square();
   auto t12 = t11 * t7;
   t10 *= t12;
   t0 *= t9;
   t11.square_n(3);
   t11 *= x;
   t11.square_n(4);
   t11 *= t8;
   t11.square_n(6);
   t11 *= t3;
   t11.square_n(5);
   t11 *= t12;
   t11.square_n(9);
   t11 *= t0;
   t11.square_n(11);
   t11 *= t8;
   t11.square_n(9);
   t11 *= t3;
   t11.square_n(8);
   t11 *= t6;
   t11.square_n(4);
   t11 *= t6;
   t11.square_n(11);
   t11 *= t7;
   t11.square_n(4);
   t11 *= t8;
   t11.square_n(5);
   t11 *= t4;
   t11.square_n(6);
   t11 *= t4;
   t11.square_n(11);
   t11 *= t3;
   t11.square_n(7);
   t11 *= t0;
   t11.square_n(5);
   t11 *= t0;
   t11.square_n(8);
   t11 *= t4;
   t11.square_n(6);
   t11 *= t10;
   t11.square_n(7);
   t11 *= t7;
   t11.square_n(6);
   t11 *= t2;
   t11.square_n(5);
   t11 *= t9;
   t11.square_n(12);
   t11 *= t6;
   t11.square_n(4);
   t11 *= t9;
   t11.square_n(12);
   t11 *= t7;
   t11.square_n(5);
   t11 *= t6;
   t11.square_n(6);
   t11 *= t8;
   t11.square_n(10);
   t11 *= t7;
   t11.square_n(2);
   t11 *= t8;
   t11.square_n(11);
   t11 *= t3;
   t11.square_n(9);
   t11 *= t4;
   t11.square_n(7);
   t11 *= t12;
   t11.square_n(2);
   t11 *= t4;
   t11.square_n(3);
   t11 *= t1;
   t11.square_n(14);
   t11 *= t12;
   t11.square_n(4);
   t11 *= t0;
   t11.square_n(15);
   t11 *= t12;
   t11.square_n(9);
   t11 *= t5;
   t11.square_n(8);
   t11 *= t5;
   t11.square_n(8);
   t11 *= t4;
   t11.square_n(3);
   t11 *= t4;
   t11.square_n(6);
   t11 *= t3;
   t11.square_n(8);
   t11 *= t5;
   t11.square_n(8);
   t11 *= t5;
   t11.square_n(6);
   t11 *= t9;
   t11.square_n(10);
   t11 *= t5;
   t11.square_n(11);
   t11 *= t8;
   t11.square_n(10);
   t11 *= t8;
   t11.square_n(10);
   t11 *= t8;
   t11.square_n(6);
   t11 *= t2;
   t11.square_n(7);
   t11 *= t12;
   t11 = t11.square();
   return t11;
}

}  // namespace

FieldElement2 pow_p2_minus_9_over_16(const FieldElement2& x) {
   const auto t = pow_p_minus_11_over_16(x);
   const auto t2 = t.square();
   const auto t4 = t2.square();
   const auto t8 = t4.square();
   const auto t11 = t8 * t2 * t;

   const auto x2 = x.square();
   const auto x3 = x2 * x;
   const auto x6 = x3.square();
   const auto x7 = x6 * x;

   // (p^2-9)/16 = q*p + 11*q + 7 for q = (p-11)/16
   return t.conjugate() * t11 * x7;
}

//static
std::optional<FieldElement2> FieldElement2::deserialize(std::span<const uint8_t> bytes) {
   if(bytes.size() != FieldElement2::BYTES) {
      return {};
   }

   // The c1 coefficient is encoded first
   const auto c1 = FieldElement::deserialize(bytes.first(FieldElement::BYTES));
   const auto c0 = FieldElement::deserialize(bytes.last(FieldElement::BYTES));

   if(!c0 || !c1) {
      return {};
   }

   return FieldElement2(*c0, *c1);
}

void FieldElement2::serialize_to(std::span<uint8_t, FieldElement2::BYTES> bytes) const {
   m_c1.serialize_to(bytes.first<FieldElement::BYTES>());
   m_c0.serialize_to(bytes.last<FieldElement::BYTES>());
}

CT::Choice FieldElement2::is_zero() const {
   return m_c0.is_zero() && m_c1.is_zero();
}

FieldElement2 FieldElement2::add(const FieldElement2& x) const {
   return FieldElement2(m_c0 + x.m_c0, m_c1 + x.m_c1);
}

FieldElement2 FieldElement2::sub(const FieldElement2& x) const {
   return FieldElement2(m_c0 - x.m_c0, m_c1 - x.m_c1);
}

FieldElement2 FieldElement2::mul(const FieldElement2& x) const {
   // Karatsuba multiplication using 3 base field multiplications:
   // (a0 + a1*u)(b0 + b1*u) = (a0*b0 - a1*b1) + ((a0+a1)(b0+b1) - a0*b0 - a1*b1)*u
   const auto v0 = m_c0 * x.m_c0;
   const auto v1 = m_c1 * x.m_c1;
   const auto s = (m_c0 + m_c1) * (x.m_c0 + x.m_c1);

   return FieldElement2(v0 - v1, s - v0 - v1);
}

FieldElement2 FieldElement2::square() const {
   // Complex squaring using 2 base field multiplications:
   // (a + b*u)^2 = (a+b)(a-b) + (2ab)*u
   const auto t0 = (m_c0 + m_c1) * (m_c0 - m_c1);
   const auto t1 = m_c0 * m_c1;

   return FieldElement2(t0, t1 + t1);
}

void FieldElement2::square_n(size_t n) {
   for(size_t i = 0; i != n; ++i) {
      (*this) = this->square();
   }
}

FieldElement2 FieldElement2::negate() const {
   return FieldElement2(m_c0.negate(), m_c1.negate());
}

FieldElement2 FieldElement2::conjugate() const {
   return FieldElement2(m_c0, m_c1.negate());
}

FieldElement2 FieldElement2::mul_by_nonresidue() const {
   // (a + b*u)(u + 1) = (a - b) + (a + b)*u using u^2 = -1
   return FieldElement2(m_c0 - m_c1, m_c0 + m_c1);
}

FieldElement2 FieldElement2::invert() const {
   /*
   * We wish to compute the inverse of (a + b*u) where u^2 = -1
   *
   * Consider the identity (a + b*u)(a - b*u) = a^2 + b^2. Shifting
   * the terms implies the inverse of (a + b*u) is (a - b*u)/(a^2 + b^2)
   */

   // First compute (a^2 + b^2)^-1
   const auto ninv = (m_c0.square() + m_c1.square()).invert();

   // Apply the inverse then additional negate c1
   return FieldElement2(m_c0 * ninv, (m_c1 * ninv).negate());
}

CT::Choice FieldElement2::operator==(const FieldElement2& other) const {
   return (m_c0 == other.m_c0) && (m_c1 == other.m_c1);
}

void FieldElement2::conditional_assign(CT::Choice cnd, const FieldElement2& other) {
   m_c0.conditional_assign(cnd, other.m_c0);
   m_c1.conditional_assign(cnd, other.m_c1);
}

CT::Choice FieldElement2::_is_lexicographically_largest() const {
   return m_c1._is_lexicographically_largest() || (m_c1.is_zero() && m_c0._is_lexicographically_largest());
}

CT::Option<FieldElement2> FieldElement2::sqrt() const {
   // Algorithm 9 of https://eprint.iacr.org/2012/685.pdf for q == 3 (mod 4)

   // a1 = x^((p-3)/4)
   const auto a1 = pow_p_minus_3_over_4(*this);

   // alpha = a1^2 * x = x^((p-1)/2)
   const auto alpha = a1.square() * (*this);

   // x0 = a1 * x = x^((p+1)/4)
   const auto x0 = a1 * (*this);

   // If alpha == -1 the square root is x0 * u; otherwise it is
   // (1 + alpha)^((p-1)/2) * x0, using (p-1)/2 = 2 * ((p-3)/4) + 1.
   // In the first case 1 + alpha == 0 so the generic computation yields
   // zero and is overridden in constant time.
   const auto alpha_plus_one = alpha + FieldElement2::one();
   auto candidate = (pow_p_minus_3_over_4(alpha_plus_one).square() * alpha_plus_one) * x0;

   const auto x0_u = FieldElement2(x0.c1().negate(), x0.c0());
   const auto alpha_is_neg_one = (alpha == FieldElement2::one().negate());
   candidate.conditional_assign(alpha_is_neg_one, x0_u);

   return CT::Option<FieldElement2>(candidate, candidate.square() == (*this));
}

}  // namespace Botan::BLS12_381
