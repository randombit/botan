/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/bls12_381_tower.h>

#include <botan/internal/mp_core.h>

namespace Botan::BLS12_381 {

CT::Choice Fp12::is_zero() const {
   return m_c0.is_zero() && m_c1.is_zero();
}

void Fp12::serialize_to(std::span<uint8_t, Fp12::BYTES> bytes) const {
   constexpr size_t fe_bytes = FieldElement::BYTES;

   const std::array<const FieldElement*, 12> coeffs = {
      &m_c0.c0().c0(),
      &m_c0.c0().c1(),
      &m_c0.c1().c0(),
      &m_c0.c1().c1(),
      &m_c0.c2().c0(),
      &m_c0.c2().c1(),
      &m_c1.c0().c0(),
      &m_c1.c0().c1(),
      &m_c1.c1().c0(),
      &m_c1.c1().c1(),
      &m_c1.c2().c0(),
      &m_c1.c2().c1(),
   };

   for(size_t i = 0; i != coeffs.size(); ++i) {
      coeffs[i]->serialize_to(bytes.subspan(i * fe_bytes).first<fe_bytes>());
   }
}

Fp12 Fp12::add(const Fp12& x) const {
   return Fp12(m_c0 + x.m_c0, m_c1 + x.m_c1);
}

Fp12 Fp12::sub(const Fp12& x) const {
   return Fp12(m_c0 - x.m_c0, m_c1 - x.m_c1);
}

Fp12 Fp12::negate() const {
   return Fp12(m_c0.negate(), m_c1.negate());
}

Fp12 Fp12::mul(const Fp12& x) const {
   // Karatsuba multiplication using 3 Fp6 multiplications, with w^2 = v
   const auto aa = m_c0 * x.m_c0;
   const auto bb = m_c1 * x.m_c1;
   const auto c1 = (m_c1 + m_c0) * (x.m_c0 + x.m_c1) - aa - bb;

   return Fp12(bb.mul_by_nonresidue() + aa, c1);
}

Fp12 Fp12::square() const {
   const auto ab = m_c0 * m_c1;
   const auto c0c1 = m_c0 + m_c1;
   const auto c0 = (m_c1.mul_by_nonresidue() + m_c0) * c0c1 - ab - ab.mul_by_nonresidue();
   const auto c1 = ab + ab;

   return Fp12(c0, c1);
}

Fp12 Fp12::invert() const {
   const auto t = (m_c0.square() - m_c1.square().mul_by_nonresidue()).invert();
   return Fp12(m_c0 * t, (m_c1 * t).negate());
}

Fp12 Fp12::conjugate() const {
   return Fp12(m_c0, m_c1.negate());
}

Fp12 Fp12::mul_by_014(const FieldElement2& b0, const FieldElement2& b1, const FieldElement2& b4) const {
   const auto aa = m_c0.mul_by_01(b0, b1);
   const auto bb = m_c1.mul_by_1(b4);
   const auto c1 = (m_c1 + m_c0).mul_by_01(b0, b1 + b4) - aa - bb;

   return Fp12(bb.mul_by_nonresidue() + aa, c1);
}

Fp12 Fp12::frobenius_map() const {
   // (u+1)^((p-1)/6)
   constexpr auto FP12_FROBENIUS_C1_0 = FieldElement2::_unchecked_from_words(
      hex_to_words<word>(
         "08f2220fb0fb66eb1ce393ea5daace4da35baecab2dc29ee97e83cccd117228fc6695f92b50a831307089552b319d465"),
      hex_to_words<word>(
         "110eefda88847faf2e3813cbe5a0de89c11b9cba40a8e8d0cf4895d42599d3945842a06bfc497cecb2f66aad4ce5d646"));

   // (u+1)^((p-1)/2) = k * (1 + u)
   constexpr auto FP12_FROBENIUS_K = FieldElement::_unchecked_from_words(hex_to_words<word>(
      "0e2b7eedbbfd87d22da2596696cebc1dd1ca2087da74d4a72f088dd86b4ebef1dc17dec12a927e7c7bcfa7a25aa30fda"));

   // (u+1)^(5*(p-1)/6)
   constexpr auto FP12_FROBENIUS_C1_2 = FieldElement2::_unchecked_from_words(
      hex_to_words<word>(
         "171da0fd6cf8eebd4a85ed50f4798a6b7525cf528d50fe95c6f0caa53c65e181a2813e53df9d018f82d83cf50dbce43f"),
      hex_to_words<word>(
         "02e370eccc86f7dd0095ba654ed2226bef517c3266341429a04007fbba4b14a27c2ac1aad1b6fe703726c30af242c66c"));

   const auto c0 = m_c0.frobenius_map();

   // Fuse m_c1.frobenius_map() with scaling by (u+1)^((p-1)/6).
   // For c1_1: (a - b*u) * k*(1 + u) = k*(a + b) + k*(a - b)*u
   const auto c1_0 = m_c1.c0().conjugate() * FP12_FROBENIUS_C1_0;
   const FieldElement2 c1_1((m_c1.c1().c0() + m_c1.c1().c1()) * FP12_FROBENIUS_K,
                            (m_c1.c1().c0() - m_c1.c1().c1()) * FP12_FROBENIUS_K);
   const auto c1_2 = m_c1.c2().conjugate() * FP12_FROBENIUS_C1_2;

   return Fp12(c0, Fp6(c1_0, c1_1, c1_2));
}

Fp12 Fp12::frobenius_map_2() const {
   // All p^2 Frobenius coefficients lie in Fp (and the c1.c1 coefficient is -1)
   constexpr auto C0_1 = FieldElement::_unchecked_from_words(hex_to_words<word>(
      "051ba4ab241b61603636b76660701c6ec26a2ff874fd029b16a8ca3ac61577f7f3b8ddab7ece5a2a30f1361b798a64e8"));
   constexpr auto C0_2 = FieldElement::_unchecked_from_words(hex_to_words<word>(
      "18f020655463874103f97d6e83d050d28eb60ebe01bacb9e587042afd3851b955dab22461fcda5d2cd03c9e48671f071"));
   constexpr auto C1_0 = FieldElement::_unchecked_from_words(hex_to_words<word>(
      "0110f184e51c5f5947222a47bf7b5c04d5c13cc6f1ca47210ec08ff1232bda8ec100ddb891865a2cecfb361b798dba3a"));
   constexpr auto C1_2 = FieldElement::_unchecked_from_words(hex_to_words<word>(
      "14e56d3f1564853a14e4f04fe2db9068a20d1b8c7e88102450880866309b7e2c2af322533285a5d5890dc9e4867545c3"));

   const auto scale = [](const FieldElement2& a, const FieldElement& s) {
      return FieldElement2(a.c0() * s, a.c1() * s);
   };

   const Fp6 c0(m_c0.c0(), scale(m_c0.c1(), C0_1), scale(m_c0.c2(), C0_2));
   const Fp6 c1(scale(m_c1.c0(), C1_0), m_c1.c1().negate(), scale(m_c1.c2(), C1_2));

   return Fp12(c0, c1);
}

Fp12 Fp12::frobenius_map_3() const {
   // (u+1)^((p^3-1)/3) = u, (u+1)^(2*(p^3-1)/3) = -1, and
   // (u+1)^((p^3-1)/6) = k*(-1 + u), (u+1)^(3*(p^3-1)/6) = k*(-1 - u),
   // (u+1)^(5*(p^3-1)/6) = k*(1 - u), with k = (u+1)^((p-1)/2) / (1 + u).
   constexpr auto K = FieldElement::_unchecked_from_words(hex_to_words<word>(
      "0e2b7eedbbfd87d22da2596696cebc1dd1ca2087da74d4a72f088dd86b4ebef1dc17dec12a927e7c7bcfa7a25aa30fda"));

   const Fp6 c0(m_c0.c0().conjugate(),
                FieldElement2(m_c0.c1().c1(), m_c0.c1().c0()),
                FieldElement2(m_c0.c2().c0().negate(), m_c0.c2().c1()));

   const auto c1_0 = FieldElement2((m_c1.c0().c1() - m_c1.c0().c0()) * K, (m_c1.c0().c0() + m_c1.c0().c1()) * K);
   const auto c1_1 =
      FieldElement2(((m_c1.c1().c0() + m_c1.c1().c1()) * K).negate(), (m_c1.c1().c1() - m_c1.c1().c0()) * K);
   const auto c1_2 =
      FieldElement2((m_c1.c2().c0() - m_c1.c2().c1()) * K, ((m_c1.c2().c0() + m_c1.c2().c1()) * K).negate());

   return Fp12(c0, Fp6(c1_0, c1_1, c1_2));
}

Fp12 Fp12::cyclotomic_square() const {
   // See "Guide to Pairing-Based Cryptography", Algorithm 5.5.4

   // Squaring in Fp4 = Fp2[w]/(w^2 - v), on coefficients directly
   const auto fp4_square = [](const FieldElement2& a,
                              const FieldElement2& b) -> std::pair<FieldElement2, FieldElement2> {
      const auto t0 = a.square();
      const auto t1 = b.square();
      const auto c0 = t1.mul_by_nonresidue() + t0;
      const auto c1 = (a + b).square() - t0 - t1;
      return {c0, c1};
   };

   auto z0 = m_c0.c0();
   auto z4 = m_c0.c1();
   auto z3 = m_c0.c2();
   auto z2 = m_c1.c0();
   auto z1 = m_c1.c1();
   auto z5 = m_c1.c2();

   const auto [t0a, t1a] = fp4_square(z0, z1);

   z0 = t0a - z0;
   z0 = z0 + z0 + t0a;
   z1 = t1a + z1;
   z1 = z1 + z1 + t1a;

   const auto [t0b, t1b] = fp4_square(z2, z3);
   const auto [t2, t3] = fp4_square(z4, z5);

   z4 = t0b - z4;
   z4 = z4 + z4 + t0b;
   z5 = t1b + z5;
   z5 = z5 + z5 + t1b;

   const auto t = t3.mul_by_nonresidue();
   z2 = t + z2;
   z2 = z2 + z2 + t;
   z3 = t2 - z3;
   z3 = z3 + z3 + t2;

   return Fp12(Fp6(z0, z4, z3), Fp6(z2, z1, z5));
}

CT::Choice Fp12::operator==(const Fp12& other) const {
   return (m_c0 == other.m_c0) && (m_c1 == other.m_c1);
}

void Fp12::conditional_assign(CT::Choice cnd, const Fp12& other) {
   m_c0.conditional_assign(cnd, other.m_c0);
   m_c1.conditional_assign(cnd, other.m_c1);
}

}  // namespace Botan::BLS12_381
