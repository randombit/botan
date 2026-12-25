/*
* (C) 2025 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/pcurves_generic.h>

#include <botan/bigint.h>
#include <botan/exceptn.h>
#include <botan/rng.h>
#include <botan/internal/buffer_stuffer.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/loadstor.h>
#include <botan/internal/mp_core.h>
#include <botan/internal/pcurves_algos.h>
#include <botan/internal/pcurves_instance.h>
#include <botan/internal/pcurves_mul.h>
#include <botan/internal/primality.h>
#include <algorithm>
#include <variant>

namespace Botan::PCurve {

namespace {

template <size_t N>
constexpr std::optional<std::array<word, N>> bytes_to_words(std::span<const uint8_t> bytes) {
   if(bytes.size() > WordInfo<word>::bytes * N) {
      return std::nullopt;
   }

   std::array<word, N> r{};

   const size_t full_words = bytes.size() / WordInfo<word>::bytes;
   const size_t extra_bytes = bytes.size() % WordInfo<word>::bytes;

   for(size_t i = 0; i != full_words; ++i) {
      r[i] = load_be<word>(bytes.data(), full_words - 1 - i);
   }

   if(extra_bytes > 0) {
      const size_t shift = extra_bytes * 8;
      bigint_shl1(r.data(), r.size(), r.size(), shift);

      for(size_t i = 0; i != extra_bytes; ++i) {
         const word b0 = bytes[WordInfo<word>::bytes * full_words + i];
         r[0] |= (b0 << (8 * (extra_bytes - 1 - i)));
      }
   }

   return r;
}

template <typename T>
T impl_pow_vartime(const T& elem, const T& one, size_t bits, std::span<const word> exp) {
   constexpr size_t WindowBits = 4;
   constexpr size_t WindowElements = (1 << WindowBits) - 1;

   const size_t Windows = (bits + WindowBits - 1) / WindowBits;

   std::vector<T> tbl;
   tbl.reserve(WindowElements);

   tbl.push_back(elem);

   for(size_t i = 1; i != WindowElements; ++i) {
      if(i % 2 == 1) {
         tbl.push_back(tbl[i / 2].square());
      } else {
         tbl.push_back(tbl[i - 1] * tbl[0]);
      }
   }

   auto r = one;

   const size_t w0 = read_window_bits<WindowBits>(exp, (Windows - 1) * WindowBits);

   if(w0 > 0) {
      r = tbl[w0 - 1];
   }

   for(size_t i = 1; i != Windows; ++i) {
      for(size_t j = 0; j != WindowBits; ++j) {
         r = r.square();
      }
      const size_t w = read_window_bits<WindowBits>(exp, (Windows - i - 1) * WindowBits);

      if(w > 0) {
         r *= tbl[w - 1];
      }
   }

   return r;
}

}  // namespace

class GenericCurveParams final {
   public:
      typedef PrimeOrderCurve::StorageUnit StorageUnit;
      static constexpr size_t N = PrimeOrderCurve::StorageWords;

      GenericCurveParams(const BigInt& p,
                         const BigInt& a,
                         const BigInt& b,
                         const BigInt& base_x,
                         const BigInt& base_y,
                         const BigInt& order) :
            m_words(p.sig_words()),
            m_order_bits(order.bits()),
            m_order_bytes(order.bytes()),
            m_field_bits(p.bits()),
            m_field_bytes(p.bytes()),
            m_monty_order(order),
            m_monty_field(p),
            m_field(bn_to_fixed(p)),
            m_field_minus_2(bn_to_fixed_rev(p - 2)),
            m_field_monty_r1(bn_to_fixed(m_monty_field.R1())),
            m_field_monty_r2(bn_to_fixed(m_monty_field.R2())),
            m_field_monty_r3(bn_to_fixed(m_monty_field.R3())),
            m_field_p_plus_1_over_4(bn_to_fixed_rev((p + 1) / 4)),
            m_field_inv_2(bn_to_fixed((p / 2) + 1)),
            m_field_p_dash(m_monty_field.p_dash()),

            m_order(bn_to_fixed(order)),
            m_order_minus_2(bn_to_fixed_rev(order - 2)),
            m_order_monty_r1(bn_to_fixed(m_monty_order.R1())),
            m_order_monty_r2(bn_to_fixed(m_monty_order.R2())),
            m_order_monty_r3(bn_to_fixed(m_monty_order.R3())),
            m_order_inv_2(bn_to_fixed((order / 2) + 1)),
            m_order_p_dash(m_monty_order.p_dash()),

            m_a_is_minus_3(a + 3 == p),
            m_a_is_zero(a.is_zero()),
            m_order_is_lt_field(order < p) {
         secure_vector<word> ws;
         m_monty_curve_a = bn_to_fixed(m_monty_field.mul(a, m_monty_field.R2(), ws));
         m_monty_curve_b = bn_to_fixed(m_monty_field.mul(b, m_monty_field.R2(), ws));

         m_base_x = bn_to_fixed(m_monty_field.mul(base_x, m_monty_field.R2(), ws));
         m_base_y = bn_to_fixed(m_monty_field.mul(base_y, m_monty_field.R2(), ws));
      }

      size_t words() const { return m_words; }

      size_t order_bits() const { return m_order_bits; }

      size_t order_bytes() const { return m_order_bytes; }

      size_t field_bits() const { return m_field_bits; }

      size_t field_bytes() const { return m_field_bytes; }

      const Montgomery_Params& monty_order() const { return m_monty_order; }

      const Montgomery_Params& monty_field() const { return m_monty_field; }

      const StorageUnit& field() const { return m_field; }

      const StorageUnit& field_minus_2() const { return m_field_minus_2; }

      const StorageUnit& field_monty_r1() const { return m_field_monty_r1; }

      const StorageUnit& field_monty_r2() const { return m_field_monty_r2; }

      const StorageUnit& field_monty_r3() const { return m_field_monty_r3; }

      const StorageUnit& field_p_plus_1_over_4() const { return m_field_p_plus_1_over_4; }

      const StorageUnit& field_inv_2() const { return m_field_inv_2; }

      word field_p_dash() const { return m_field_p_dash; }

      const StorageUnit& order() const { return m_order; }

      const StorageUnit& order_minus_2() const { return m_order_minus_2; }

      const StorageUnit& order_monty_r1() const { return m_order_monty_r1; }

      const StorageUnit& order_monty_r2() const { return m_order_monty_r2; }

      const StorageUnit& order_monty_r3() const { return m_order_monty_r3; }

      const StorageUnit& order_inv_2() const { return m_order_inv_2; }

      word order_p_dash() const { return m_order_p_dash; }

      const StorageUnit& monty_curve_a() const { return m_monty_curve_a; }

      const StorageUnit& monty_curve_b() const { return m_monty_curve_b; }

      const StorageUnit& base_x() const { return m_base_x; }

      const StorageUnit& base_y() const { return m_base_y; }

      bool a_is_minus_3() const { return m_a_is_minus_3; }

      bool a_is_zero() const { return m_a_is_zero; }

      bool order_is_less_than_field() const { return m_order_is_lt_field; }

      // Smaller fields use the next larger Comba size; the words above m_words are always zero
      static_assert(N >= 9);

      void mul(std::array<word, 2 * N>& z, const std::array<word, N>& x, const std::array<word, N>& y) const {
         clear_mem(z);

         if(m_words <= 4) {
            bigint_comba_mul4(z.data(), x.data(), y.data());
         } else if(m_words <= 6) {
            bigint_comba_mul6(z.data(), x.data(), y.data());
         } else if(m_words == 7) {
            bigint_comba_mul7(z.data(), x.data(), y.data());
         } else if(m_words == 8) {
            bigint_comba_mul8(z.data(), x.data(), y.data());
         } else if(m_words == 9) {
            bigint_comba_mul9(z.data(), x.data(), y.data());
         } else {
            bigint_mul(z.data(), z.size(), x.data(), m_words, m_words, y.data(), m_words, m_words, nullptr, 0);
         }
      }

      void sqr(std::array<word, 2 * N>& z, const std::array<word, N>& x) const {
         clear_mem(z);

         if(m_words <= 4) {
            bigint_comba_sqr4(z.data(), x.data());
         } else if(m_words <= 6) {
            bigint_comba_sqr6(z.data(), x.data());
         } else if(m_words == 7) {
            bigint_comba_sqr7(z.data(), x.data());
         } else if(m_words == 8) {
            bigint_comba_sqr8(z.data(), x.data());
         } else if(m_words == 9) {
            bigint_comba_sqr9(z.data(), x.data());
         } else {
            bigint_sqr(z.data(), z.size(), x.data(), m_words, m_words, nullptr, 0);
         }
      }

   private:
      static std::array<word, PrimeOrderCurve::StorageWords> bn_to_fixed(const BigInt& n) {
         const size_t n_words = n.sig_words();
         BOTAN_ASSERT_NOMSG(n_words <= PrimeOrderCurve::StorageWords);

         std::array<word, PrimeOrderCurve::StorageWords> r{};
         copy_mem(std::span{r}.first(n_words), n._as_span().first(n_words));
         return r;
      }

      static std::array<word, PrimeOrderCurve::StorageWords> bn_to_fixed_rev(const BigInt& n) {
         auto v = bn_to_fixed(n);
         std::reverse(v.begin(), v.end());
         return v;
      }

   private:
      size_t m_words;
      size_t m_order_bits;
      size_t m_order_bytes;
      size_t m_field_bits;
      size_t m_field_bytes;

      Montgomery_Params m_monty_order;
      Montgomery_Params m_monty_field;

      StorageUnit m_field;
      StorageUnit m_field_minus_2;
      StorageUnit m_field_monty_r1;
      StorageUnit m_field_monty_r2;
      StorageUnit m_field_monty_r3;
      StorageUnit m_field_p_plus_1_over_4;
      StorageUnit m_field_inv_2;
      word m_field_p_dash;

      StorageUnit m_order;
      StorageUnit m_order_minus_2;
      StorageUnit m_order_monty_r1;
      StorageUnit m_order_monty_r2;
      StorageUnit m_order_monty_r3;
      StorageUnit m_order_inv_2;
      word m_order_p_dash;

      StorageUnit m_monty_curve_a{};
      StorageUnit m_monty_curve_b{};

      StorageUnit m_base_x{};
      StorageUnit m_base_y{};

      bool m_a_is_minus_3;
      bool m_a_is_zero;
      bool m_order_is_lt_field;
};

class GenericScalar final {
   public:
      typedef word W;
      typedef PrimeOrderCurve::StorageUnit StorageUnit;
      static constexpr size_t N = PrimeOrderCurve::StorageWords;

      static std::optional<GenericScalar> from_wide_bytes(const GenericPrimeOrderCurve* curve,
                                                          std::span<const uint8_t> bytes) {
         const size_t mlen = curve->_params().order_bytes();

         if(bytes.size() > 2 * mlen) {
            return {};
         }

         std::array<uint8_t, 2 * sizeof(word) * N> padded_bytes{};
         copy_mem(std::span{padded_bytes}.last(bytes.size()), bytes);

         auto words = bytes_to_words<2 * N>(std::span{padded_bytes});
         if(words) {
            const auto in_rep = wide_to_rep(curve, words.value());
            return GenericScalar(curve, in_rep);
         } else {
            return {};
         }
      }

      static std::optional<GenericScalar> deserialize(const GenericPrimeOrderCurve* curve,
                                                      std::span<const uint8_t> bytes) {
         const size_t len = curve->_params().order_bytes();

         if(bytes.size() != len) {
            return {};
         }

         const auto words = bytes_to_words<N>(bytes);

         if(words) {
            if(!bigint_ct_is_lt(words->data(), N, curve->_params().order().data(), N).as_bool()) {
               return {};
            }

            // Safe because we checked above that words is an integer < P
            return GenericScalar(curve, to_rep(curve, *words));
         } else {
            return {};
         }
      }

      static GenericScalar zero(const GenericPrimeOrderCurve* curve) {
         const StorageUnit zeros{};
         return GenericScalar(curve, zeros);
      }

      static GenericScalar one(const GenericPrimeOrderCurve* curve) {
         return GenericScalar(curve, curve->_params().order_monty_r1());
      }

      /**
      * Return a random integer value in [1,n)
      *
      * This reduces a random value 128 bits longer than n (or for a 128 bit
      * order, 120 bits longer) with the extra bytes being the high order ones.
      */
      static GenericScalar random(const GenericPrimeOrderCurve* curve, RandomNumberGenerator& rng) {
         constexpr size_t MAX_ATTEMPTS = 1000;

         const size_t order_bytes = curve->_params().order_bytes();

         // Montgomery reduction requires the input to be less than n*R
         // TODO(Botan4) can just be 128 bits once the minimum group size is increased to 192
         std::vector<uint8_t> buf(order_bytes + std::min<size_t>(16, order_bytes - 1));

         for(size_t i = 0; i != MAX_ATTEMPTS; ++i) {
            rng.randomize(buf);

            // Conditional ok: this reveals only that a value we did not use was zero
            if(auto s = GenericScalar::from_wide_bytes(curve, buf)) {
               if(s.value().is_nonzero().as_bool()) {
                  return s.value();
               }
            }
         }

         throw Internal_Error("Failed to generate random Scalar within bounded number of attempts");
      }

      friend GenericScalar operator+(const GenericScalar& a, const GenericScalar& b) {
         const auto* curve = check_curve(a, b);
         const size_t words = curve->_params().words();

         StorageUnit t{};
         const W carry = bigint_add3(t.data(), a.data(), words, b.data(), words);

         StorageUnit r{};
         bigint_monty_maybe_sub(words, r.data(), carry, t.data(), curve->_params().order().data());
         return GenericScalar(curve, r);
      }

      friend GenericScalar operator-(const GenericScalar& a, const GenericScalar& b) { return a + b.negate(); }

      friend GenericScalar operator*(const GenericScalar& a, const GenericScalar& b) {
         const auto* curve = check_curve(a, b);

         std::array<W, 2 * N> z;  // NOLINT(*-member-init)
         curve->_params().mul(z, a.value(), b.value());
         return GenericScalar(curve, redc(curve, z));
      }

      GenericScalar& operator*=(const GenericScalar& other) {
         const auto* curve = check_curve(*this, other);

         std::array<W, 2 * N> z;  // NOLINT(*-member-init)
         curve->_params().mul(z, value(), other.value());
         m_val = redc(curve, z);
         return (*this);
      }

      GenericScalar square() const {
         const auto* curve = this->m_curve;

         std::array<W, 2 * N> z;  // NOLINT(*-member-init)
         curve->_params().sqr(z, value());
         return GenericScalar(curve, redc(curve, z));
      }

      GenericScalar pow_vartime(const StorageUnit& exp) const {
         const auto one = GenericScalar::one(curve());
         auto bits = curve()->_params().order_bits();
         auto words = curve()->_params().words();
         return impl_pow_vartime(*this, one, bits, std::span{exp}.last(words));
      }

      GenericScalar negate() const {
         auto x_is_zero = CT::all_zeros(this->data(), N);

         StorageUnit r;
         bigint_sub3(r.data(), m_curve->_params().order().data(), N, this->data(), N);
         x_is_zero.if_set_zero_out(r.data(), N);
         return GenericScalar(m_curve, r);
      }

      GenericScalar invert() const { return pow_vartime(m_curve->_params().order_minus_2()); }

      /**
      * Helper for variable time BEEA
      *
      * Note this function assumes that its arguments are in the standard
      * domain, not the Montgomery domain. invert_vartime converts its argument
      * out of Montgomery, and then back to Montgomery when returning the result.
      */
      static void _invert_vartime_div2_helper(GenericScalar& a, GenericScalar& x) {
         const auto& inv_2 = a.curve()->_params().order_inv_2();

         // Conditional ok: this function is variable time
         while((a.m_val[0] & 1) != 1) {
            shift_right<1>(a.m_val);

            const W borrow = shift_right<1>(x.m_val);

            // Conditional ok: this function is variable time
            if(borrow > 0) {
               bigint_add2(x.m_val.data(), N, inv_2.data(), N);
            }
         }
      }

      /*
      * See the comments on invert_vartime in pcurves_impl.h for background
      */
      GenericScalar invert_vartime() const {
         if(this->is_zero().as_bool()) {
            return (*this);
         }

         auto x = GenericScalar(m_curve, std::array<W, N>{1});
         auto b = GenericScalar(m_curve, from_rep(m_curve, m_val));

         // First loop iteration
         GenericScalar::_invert_vartime_div2_helper(b, x);

         auto a = b.negate();
         // y += x but y is zero at the outset
         auto y = x;

         // First half of second loop iteration
         GenericScalar::_invert_vartime_div2_helper(a, y);

         for(;;) {
            // Conditional ok: this function is variable time
            if(a.m_val == b.m_val) {
               // At this point it should be that a == b == 1
               const auto r = y.negate();

               // Convert back to Montgomery
               return GenericScalar(curve(), to_rep(curve(), r.m_val));
            }

            const auto nx = x + y;

            /*
            * Otherwise either b > a or a > b
            *
            * If b > a we want to set b to b - a
            * Otherwise we want to set a to a - b
            *
            * Compute r = b - a and check if it underflowed
            * If it did not then we are in the b > a path
            */
            std::array<W, N> r{};
            const word carry = bigint_sub3(r.data(), b.data(), N, a.data(), N);

            // Conditional ok: this function is variable time
            if(carry == 0) {
               // b > a
               b.m_val = r;
               x = nx;
               GenericScalar::_invert_vartime_div2_helper(b, x);
            } else {
               // We know this can't underflow because a > b
               bigint_sub3(r.data(), a.data(), N, b.data(), N);
               a.m_val = r;
               y = nx;
               GenericScalar::_invert_vartime_div2_helper(a, y);
            }
         }
      }

      template <concepts::resizable_byte_buffer T>
      T serialize() const {
         T bytes(m_curve->_params().order_bytes());
         this->serialize_to(bytes);
         return bytes;
      }

      void serialize_to(std::span<uint8_t> bytes) const {
         auto v = from_rep(m_curve, m_val);
         std::reverse(v.begin(), v.end());

         const size_t flen = m_curve->_params().order_bytes();
         BOTAN_ARG_CHECK(bytes.size() == flen, "Expected output span provided");

         // Remove leading zero bytes
         const auto padded_bytes = store_be(v);
         const size_t extra = N * WordInfo<W>::bytes - flen;
         copy_mem(bytes, std::span{padded_bytes}.subspan(extra, flen));
      }

      CT::Choice is_zero() const { return CT::all_zeros(m_val.data(), m_curve->_params().words()).as_choice(); }

      CT::Choice is_nonzero() const { return !is_zero(); }

      CT::Choice operator==(const GenericScalar& other) const {
         if(this->m_curve != other.m_curve) {
            return CT::Choice::no();
         }

         return CT::is_equal(m_val.data(), other.m_val.data(), m_curve->_params().words()).as_choice();
      }

      /**
      * Convert the integer to standard representation and return the sequence of words
      */
      StorageUnit to_words() const { return from_rep(m_curve, m_val); }

      const StorageUnit& stash_value() const { return m_val; }

      const GenericPrimeOrderCurve* curve() const { return m_curve; }

      GenericScalar(const GenericPrimeOrderCurve* curve, StorageUnit val) : m_curve(curve), m_val(val) {}

   private:
      const StorageUnit& value() const { return m_val; }

      const W* data() const { return m_val.data(); }

      static const GenericPrimeOrderCurve* check_curve(const GenericScalar& a, const GenericScalar& b) {
         BOTAN_STATE_CHECK(a.m_curve == b.m_curve);
         return a.m_curve;
      }

      static StorageUnit redc(const GenericPrimeOrderCurve* curve, std::array<W, 2 * N> z) {
         const auto& mod = curve->_params().order();
         const size_t words = curve->_params().words();
         StorageUnit r{};
         StorageUnit ws{};
         bigint_monty_redc(
            r.data(), z.data(), mod.data(), words, curve->_params().order_p_dash(), ws.data(), ws.size());
         return r;
      }

      static StorageUnit from_rep(const GenericPrimeOrderCurve* curve, StorageUnit z) {
         std::array<W, 2 * N> ze{};
         copy_mem(std::span{ze}.template first<N>(), z);
         return redc(curve, ze);
      }

      static StorageUnit to_rep(const GenericPrimeOrderCurve* curve, StorageUnit x) {
         std::array<W, 2 * N> z;  // NOLINT(*-member-init)
         curve->_params().mul(z, x, curve->_params().order_monty_r2());
         return redc(curve, z);
      }

      static StorageUnit wide_to_rep(const GenericPrimeOrderCurve* curve, std::array<W, 2 * N> x) {
         const auto redc_x = redc(curve, x);
         std::array<W, 2 * N> z;  // NOLINT(*-member-init)
         curve->_params().mul(z, redc_x, curve->_params().order_monty_r3());
         return redc(curve, z);
      }

      const GenericPrimeOrderCurve* m_curve;
      StorageUnit m_val;
};

namespace {

class GenericField final {
   public:
      typedef word W;
      typedef PrimeOrderCurve::StorageUnit StorageUnit;
      static constexpr size_t N = PrimeOrderCurve::StorageWords;

      static std::optional<GenericField> deserialize(const GenericPrimeOrderCurve* curve,
                                                     std::span<const uint8_t> bytes) {
         const size_t len = curve->_params().field_bytes();

         if(bytes.size() != len) {
            return {};
         }

         const auto words = bytes_to_words<N>(bytes);

         if(words) {
            if(!bigint_ct_is_lt(words->data(), N, curve->_params().field().data(), N).as_bool()) {
               return {};
            }

            // Safe because we checked above that words is an integer < P
            return GenericField::from_words(curve, *words);
         } else {
            return {};
         }
      }

      static GenericField from_words(const GenericPrimeOrderCurve* curve, const std::array<word, N>& words) {
         return GenericField(curve, to_rep(curve, words));
      }

      static GenericField zero(const GenericPrimeOrderCurve* curve) {
         const StorageUnit zeros{};
         return GenericField(curve, zeros);
      }

      static GenericField one(const GenericPrimeOrderCurve* curve) {
         return GenericField(curve, curve->_params().field_monty_r1());
      }

      static GenericField curve_a(const GenericPrimeOrderCurve* curve) {
         return GenericField(curve, curve->_params().monty_curve_a());
      }

      static GenericField curve_b(const GenericPrimeOrderCurve* curve) {
         return GenericField(curve, curve->_params().monty_curve_b());
      }

      /**
      * Modular reduce a larger input
      *
      * This takes a bytestring that is at most twice the length of the modulus, and
      * modular reduces it.
      */
      static GenericField from_wide_bytes(const GenericPrimeOrderCurve* curve, std::span<const uint8_t> bytes) {
         BOTAN_ARG_CHECK(bytes.size() <= 2 * curve->_params().field_bytes(), "Input too large");

         std::array<uint8_t, 2 * sizeof(word) * N> padded_bytes{};
         copy_mem(std::span{padded_bytes}.last(bytes.size()), bytes);

         // Cannot fail since the padded input is exactly 2*N words
         const auto words = bytes_to_words<2 * N>(std::span{padded_bytes});
         BOTAN_ASSERT_NOMSG(words.has_value());
         return GenericField(curve, wide_to_rep(curve, words.value()));
      }

      static GenericField random(const GenericPrimeOrderCurve* curve, RandomNumberGenerator& rng) {
         constexpr size_t MAX_ATTEMPTS = 1000;

         const size_t bits = curve->_params().field_bits();

         std::vector<uint8_t> buf(curve->_params().field_bytes());

         for(size_t i = 0; i != MAX_ATTEMPTS; ++i) {
            rng.randomize(buf);

            // Zero off high bits that if set would certainly cause us
            // to be out of range
            if(bits % 8 != 0) {
               const uint8_t mask = 0xFF >> (8 - (bits % 8));
               buf[0] &= mask;
            }

            if(auto s = GenericField::deserialize(curve, buf)) {
               if(s.value().is_nonzero().as_bool()) {
                  return s.value();
               }
            }
         }

         throw Internal_Error("Failed to generate random Scalar within bounded number of attempts");
      }

      /**
      * Return the value of this divided by 2
      */
      GenericField div2() const {
         StorageUnit t = value();
         const W borrow = shift_right<1>(t);

         // If value was odd, add (P/2)+1
         bigint_cnd_add(borrow, t.data(), m_curve->_params().field_inv_2().data(), N);

         return GenericField(m_curve, t);
      }

      /// Return (*this) multiplied by 2
      GenericField mul2() const {
         StorageUnit t = value();
         const W carry = shift_left<1>(t);

         StorageUnit r;
         bigint_monty_maybe_sub<N>(r.data(), carry, t.data(), m_curve->_params().field().data());
         return GenericField(m_curve, r);
      }

      /// Return (*this) multiplied by 3
      GenericField mul3() const { return mul2() + (*this); }

      /// Return (*this) multiplied by 4
      GenericField mul4() const { return mul2().mul2(); }

      /// Return (*this) multiplied by 8
      GenericField mul8() const { return mul2().mul2().mul2(); }

      friend GenericField operator+(const GenericField& a, const GenericField& b) {
         const auto* curve = check_curve(a, b);
         const size_t words = curve->_params().words();

         StorageUnit t{};
         const W carry = bigint_add3(t.data(), a.data(), words, b.data(), words);

         StorageUnit r{};
         bigint_monty_maybe_sub(words, r.data(), carry, t.data(), curve->_params().field().data());
         return GenericField(curve, r);
      }

      friend GenericField operator-(const GenericField& a, const GenericField& b) { return a + b.negate(); }

      friend GenericField operator*(const GenericField& a, const GenericField& b) {
         const auto* curve = check_curve(a, b);

         std::array<W, 2 * N> z;  // NOLINT(*-member-init)
         curve->_params().mul(z, a.value(), b.value());
         return GenericField(curve, redc(curve, z));
      }

      GenericField& operator*=(const GenericField& other) {
         const auto* curve = check_curve(*this, other);

         std::array<W, 2 * N> z;  // NOLINT(*-member-init)
         curve->_params().mul(z, value(), other.value());
         m_val = redc(curve, z);
         return (*this);
      }

      GenericField square() const {
         std::array<W, 2 * N> z;  // NOLINT(*-member-init)
         m_curve->_params().sqr(z, value());
         return GenericField(m_curve, redc(m_curve, z));
      }

      GenericField pow_vartime(const StorageUnit& exp) const {
         const auto one = GenericField::one(curve());
         auto bits = curve()->_params().field_bits();
         auto words = curve()->_params().words();
         return impl_pow_vartime(*this, one, bits, std::span{exp}.last(words));
      }

      GenericField negate() const {
         auto x_is_zero = CT::all_zeros(this->data(), N);

         StorageUnit r;
         bigint_sub3(r.data(), m_curve->_params().field().data(), N, this->data(), N);
         x_is_zero.if_set_zero_out(r.data(), N);
         return GenericField(m_curve, r);
      }

      GenericField invert() const { return pow_vartime(m_curve->_params().field_minus_2()); }

      GenericField invert_vartime() const {
         // TODO take advantage of variable time here using eg BEEA
         // see IntMod::invert_vartime in pcurves_impl.h
         return invert();
      }

      template <concepts::resizable_byte_buffer T>
      T serialize() const {
         T bytes(m_curve->_params().field_bytes());
         serialize_to(bytes);
         return bytes;
      }

      void serialize_to(std::span<uint8_t> bytes) const {
         auto v = from_rep(m_curve, m_val);
         std::reverse(v.begin(), v.end());

         const size_t flen = m_curve->_params().field_bytes();
         BOTAN_ARG_CHECK(bytes.size() == flen, "Expected output span provided");

         // Remove leading zero bytes
         const auto padded_bytes = store_be(v);
         const size_t extra = N * WordInfo<W>::bytes - flen;
         copy_mem(bytes, std::span{padded_bytes}.subspan(extra, flen));
      }

      CT::Choice is_zero() const { return CT::all_zeros(m_val.data(), m_curve->_params().words()).as_choice(); }

      CT::Choice is_nonzero() const { return !is_zero(); }

      CT::Choice operator==(const GenericField& other) const {
         if(this->m_curve != other.m_curve) {
            return CT::Choice::no();
         }

         return CT::is_equal(m_val.data(), other.m_val.data(), m_curve->_params().words()).as_choice();
      }

      const StorageUnit& stash_value() const { return m_val; }

      const GenericPrimeOrderCurve* curve() const { return m_curve; }

      CT::Choice is_even() const {
         auto v = from_rep(m_curve, m_val);
         return !CT::Choice::from_int(v[0] & 0x01);
      }

      /**
      * Convert the integer to standard representation and return the sequence of words
      */
      StorageUnit to_words() const { return from_rep(m_curve, m_val); }

      void _const_time_poison() const { CT::poison(m_val); }

      void _const_time_unpoison() const { CT::unpoison(m_val); }

      static void conditional_swap(CT::Choice cond, GenericField& x, GenericField& y) {
         const W mask = cond.into_bitmask<W>();

         for(size_t i = 0; i != N; ++i) {
            const auto nx = choose(mask, y.m_val[i], x.m_val[i]);
            const auto ny = choose(mask, x.m_val[i], y.m_val[i]);
            x.m_val[i] = nx;
            y.m_val[i] = ny;
         }
      }

      void conditional_assign(CT::Choice cond, const GenericField& nx) {
         const W mask = cond.into_bitmask<W>();

         for(size_t i = 0; i != N; ++i) {
            m_val[i] = choose(mask, nx.m_val[i], m_val[i]);
         }
      }

      /**
      * Conditional assignment
      *
      * If `cond` is true, sets `x` to `nx` and `y` to `ny`
      */
      static void conditional_assign(
         GenericField& x, GenericField& y, CT::Choice cond, const GenericField& nx, const GenericField& ny) {
         const W mask = cond.into_bitmask<W>();

         for(size_t i = 0; i != N; ++i) {
            x.m_val[i] = choose(mask, nx.m_val[i], x.m_val[i]);
            y.m_val[i] = choose(mask, ny.m_val[i], y.m_val[i]);
         }
      }

      /**
      * Conditional assignment
      *
      * If `cond` is true, sets `x` to `nx`, `y` to `ny`, and `z` to `nz`
      */
      static void conditional_assign(GenericField& x,
                                     GenericField& y,
                                     GenericField& z,
                                     CT::Choice cond,
                                     const GenericField& nx,
                                     const GenericField& ny,
                                     const GenericField& nz) {
         const W mask = cond.into_bitmask<W>();

         for(size_t i = 0; i != N; ++i) {
            x.m_val[i] = choose(mask, nx.m_val[i], x.m_val[i]);
            y.m_val[i] = choose(mask, ny.m_val[i], y.m_val[i]);
            z.m_val[i] = choose(mask, nz.m_val[i], z.m_val[i]);
         }
      }

      std::pair<GenericField, CT::Choice> sqrt() const {
         BOTAN_STATE_CHECK(m_curve->_params().field()[0] % 4 == 3);

         auto z = pow_vartime(m_curve->_params().field_p_plus_1_over_4());
         const CT::Choice correct = (z.square() == *this);
         // Zero out the return value if it would otherwise be incorrect
         z.conditional_assign(!correct, zero(m_curve));
         return {z, correct};
      }

      GenericField(const GenericPrimeOrderCurve* curve, StorageUnit val) : m_curve(curve), m_val(val) {}

   private:
      const StorageUnit& value() const { return m_val; }

      const W* data() const { return m_val.data(); }

      static const GenericPrimeOrderCurve* check_curve(const GenericField& a, const GenericField& b) {
         BOTAN_STATE_CHECK(a.m_curve == b.m_curve);
         return a.m_curve;
      }

      static StorageUnit redc(const GenericPrimeOrderCurve* curve, std::array<W, 2 * N> z) {
         const auto& mod = curve->_params().field();
         const size_t words = curve->_params().words();
         StorageUnit r{};
         StorageUnit ws{};
         bigint_monty_redc(
            r.data(), z.data(), mod.data(), words, curve->_params().field_p_dash(), ws.data(), ws.size());
         return r;
      }

      static StorageUnit from_rep(const GenericPrimeOrderCurve* curve, StorageUnit z) {
         std::array<W, 2 * N> ze{};
         copy_mem(std::span{ze}.template first<N>(), z);
         return redc(curve, ze);
      }

      static StorageUnit to_rep(const GenericPrimeOrderCurve* curve, StorageUnit x) {
         std::array<W, 2 * N> z{};
         curve->_params().mul(z, x, curve->_params().field_monty_r2());
         return redc(curve, z);
      }

      static StorageUnit wide_to_rep(const GenericPrimeOrderCurve* curve, std::array<W, 2 * N> x) {
         const auto redc_x = redc(curve, x);
         std::array<W, 2 * N> z{};
         curve->_params().mul(z, redc_x, curve->_params().field_monty_r3());
         return redc(curve, z);
      }

      const GenericPrimeOrderCurve* m_curve;
      StorageUnit m_val;
};

}  // namespace

/**
* Affine Curve Point
*
* This contains a pair of integers (x,y) which satisfy the curve equation
*/
class GenericAffinePoint final {
   public:
      GenericAffinePoint(const GenericField& x, const GenericField& y) : m_x(x), m_y(y) {}

      explicit GenericAffinePoint(const GenericPrimeOrderCurve* curve) :
            m_x(GenericField::zero(curve)), m_y(GenericField::zero(curve)) {}

      static GenericAffinePoint identity(const GenericPrimeOrderCurve* curve) {
         return GenericAffinePoint(GenericField::zero(curve), GenericField::zero(curve));
      }

      static GenericAffinePoint identity(const GenericAffinePoint& pt) { return identity(pt.curve()); }

      CT::Choice is_identity() const { return x().is_zero() && y().is_zero(); }

      GenericAffinePoint negate() const { return GenericAffinePoint(x(), y().negate()); }

      /**
      * Serialize the point in uncompressed format
      */
      void serialize_to(std::span<uint8_t> bytes) const {
         const size_t fe_bytes = curve()->_params().field_bytes();
         BOTAN_ARG_CHECK(bytes.size() == 1 + 2 * fe_bytes, "Buffer size incorrect");
         BOTAN_STATE_CHECK(this->is_identity().as_bool() == false);
         BufferStuffer pack(bytes);
         pack.append(0x04);
         x().serialize_to(pack.next(fe_bytes));
         y().serialize_to(pack.next(fe_bytes));
         BOTAN_DEBUG_ASSERT(pack.full());
      }

      /**
      * If idx is zero then return the identity element. Otherwise return pts[idx - 1]
      *
      * Returns the identity element also if idx is out of range
      */
      static auto ct_select(std::span<const GenericAffinePoint> pts, size_t idx) {
         BOTAN_ARG_CHECK(!pts.empty(), "Cannot select from an empty set");
         auto result = GenericAffinePoint::identity(pts[0].curve());

         // Intentionally wrapping; set to maximum size_t if idx == 0
         const size_t idx1 = idx - 1;
         for(size_t i = 0; i != pts.size(); ++i) {
            const auto found = CT::Mask<size_t>::is_equal(idx1, i).as_choice();
            result.conditional_assign(found, pts[i]);
         }

         return result;
      }

      /**
      * Return (x^3 + A*x + B) mod p
      */
      static GenericField x3_ax_b(const GenericField& x) {
         return (x.square() + GenericField::curve_a(x.curve())) * x + GenericField::curve_b(x.curve());
      }

      /**
      * Point deserialization (SEC1 uncompressed format only)
      */
      static std::optional<GenericAffinePoint> deserialize_uncompressed(const GenericPrimeOrderCurve* curve,
                                                                        std::span<const uint8_t> bytes) {
         const size_t fe_bytes = curve->_params().field_bytes();

         if(bytes.size() == 1 + 2 * fe_bytes && bytes[0] == 0x04) {
            auto x = GenericField::deserialize(curve, bytes.subspan(1, fe_bytes));
            auto y = GenericField::deserialize(curve, bytes.subspan(1 + fe_bytes, fe_bytes));

            if(x && y) {
               const auto lhs = (*y).square();
               const auto rhs = GenericAffinePoint::x3_ax_b(*x);
               if((lhs == rhs).as_bool()) {
                  return GenericAffinePoint(*x, *y);
               }
            }
         }

         return {};
      }

      /**
      * Point deserialization (SEC1 compressed format only)
      */
      static std::optional<GenericAffinePoint> deserialize_compressed(const GenericPrimeOrderCurve* curve,
                                                                      std::span<const uint8_t> bytes) {
         const size_t fe_bytes = curve->_params().field_bytes();

         if(bytes.size() == 1 + fe_bytes && (bytes[0] == 0x02 || bytes[0] == 0x03)) {
            const CT::Choice y_is_even = CT::Mask<uint8_t>::is_equal(bytes[0], 0x02).as_choice();

            if(auto x = GenericField::deserialize(curve, bytes.subspan(1, fe_bytes))) {
               auto [y, is_square] = x3_ax_b(*x).sqrt();

               if(is_square.as_bool()) {
                  const auto flip_y = y_is_even != y.is_even();
                  y.conditional_assign(flip_y, y.negate());
                  return GenericAffinePoint(*x, y);
               }
            }
         }

         return {};
      }

      /**
      * Return the affine x coordinate
      */
      const GenericField& x() const { return m_x; }

      /**
      * Return the affine y coordinate
      */
      const GenericField& y() const { return m_y; }

      /**
      * Conditional assignment of an affine point
      */
      void conditional_assign(CT::Choice cond, const GenericAffinePoint& pt) {
         GenericField::conditional_assign(m_x, m_y, cond, pt.x(), pt.y());
      }

      const GenericPrimeOrderCurve* curve() const { return m_x.curve(); }

      void _const_time_poison() const { CT::poison_all(m_x, m_y); }

      void _const_time_unpoison() const { CT::unpoison_all(m_x, m_y); }

   private:
      GenericField m_x;
      GenericField m_y;
};

class GenericProjectivePoint final {
   public:
      typedef GenericProjectivePoint Self;

      using FieldElement = GenericField;

      /**
      * Convert a point from affine to projective form
      */
      static Self from_affine(const GenericAffinePoint& pt) {
         const auto x = pt.x();
         auto y = pt.y();
         auto z = GenericField::one(x.curve());

         // If pt is identity (0,0) swap y/z to convert (0,0,1) into (0,1,0)
         GenericField::conditional_swap(pt.is_identity(), y, z);
         return GenericProjectivePoint(x, y, z);
      }

      /**
      * Return the identity element
      */
      static Self identity(const GenericPrimeOrderCurve* curve) {
         return Self(GenericField::zero(curve), GenericField::one(curve), GenericField::zero(curve));
      }

      /**
      * Default constructor: the identity element
      */
      explicit GenericProjectivePoint(const GenericPrimeOrderCurve* curve) :
            m_x(GenericField::zero(curve)), m_y(GenericField::one(curve)), m_z(GenericField::zero(curve)) {}

      /**
      * Affine constructor: take x/y coordinates
      */
      GenericProjectivePoint(const GenericField& x, const GenericField& y) :
            m_x(x), m_y(y), m_z(GenericField::one(m_x.curve())) {}

      /**
      * Projective constructor: take x/y/z coordinates
      */
      GenericProjectivePoint(const GenericField& x, const GenericField& y, const GenericField& z) :
            m_x(x), m_y(y), m_z(z) {}

      friend Self operator+(const Self& a, const Self& b) { return Self::add(a, b); }

      friend Self operator+(const Self& a, const GenericAffinePoint& b) { return Self::add_mixed(a, b); }

      friend Self operator+(const GenericAffinePoint& a, const Self& b) { return Self::add_mixed(b, a); }

      Self& operator+=(const Self& other) {
         (*this) = (*this) + other;
         return (*this);
      }

      Self& operator+=(const GenericAffinePoint& other) {
         (*this) = (*this) + other;
         return (*this);
      }

      CT::Choice is_identity() const { return z().is_zero(); }

      void conditional_assign(CT::Choice cond, const Self& pt) {
         GenericField::conditional_assign(m_x, m_y, m_z, cond, pt.x(), pt.y(), pt.z());
      }

      /**
      * Mixed (projective + affine) point addition
      */
      static Self add_mixed(const Self& a, const GenericAffinePoint& b) {
         return point_add_mixed<Self, GenericAffinePoint, GenericField>(
            a, b, GenericField::one(a.curve()), GenericField::curve_a(a.curve()));
      }

      /**
      * Mixed point addition on an isomorphic curve with the given a coefficient
      */
      static Self add_mixed_iso(const Self& a, const GenericAffinePoint& b, const GenericField& curve_a) {
         return point_add_mixed<Self, GenericAffinePoint, GenericField>(a, b, GenericField::one(a.curve()), curve_a);
      }

      /**
      * Mixed point addition, additionally returning H (the sum has Z = a.z * H)
      */
      static std::pair<Self, GenericField> add_mixed_h(const Self& a, const GenericAffinePoint& b) {
         return point_add_mixed_h<Self, GenericAffinePoint, GenericField>(
            a, b, GenericField::one(a.curve()), GenericField::curve_a(a.curve()));
      }

      static Self add_or_sub(const Self& a, const GenericAffinePoint& b, CT::Choice sub) {
         return point_add_or_sub_mixed<Self, GenericAffinePoint, GenericField>(
            a, b, sub, GenericField::one(a.curve()), GenericField::curve_a(a.curve()));
      }

      /**
      * Either add or subtract, on an isomorphic curve with the given a coefficient
      */
      static Self add_or_sub_iso(const Self& a,
                                 const GenericAffinePoint& b,
                                 CT::Choice sub,
                                 const GenericField& curve_a) {
         return point_add_or_sub_mixed<Self, GenericAffinePoint, GenericField>(
            a, b, sub, GenericField::one(a.curve()), curve_a);
      }

      /**
      * Projective point addition
      */
      static Self add(const Self& a, const Self& b) { return point_add<Self, GenericField>(a, b); }

      /**
      * Iterated point doubling
      */
      Self dbl_n(size_t n) const {
         if(curve()->_params().a_is_minus_3()) {
            return dbl_n_a_minus_3(*this, n);
         } else if(curve()->_params().a_is_zero()) {
            return dbl_n_a_zero(*this, n);
         } else {
            const auto A = GenericField::curve_a(curve());
            return dbl_n_generic(*this, A, n);
         }
      }

      /**
      * Iterated point doubling on an isomorphic curve with the given a coefficient
      *
      * If a is zero on this curve it is zero on any isomorphic curve, so the
      * argument is ignored in that case.
      */
      Self dbl_n_iso(const GenericField& a, size_t n) const {
         if(curve()->_params().a_is_zero()) {
            return dbl_n_a_zero(*this, n);
         } else {
            return dbl_n_generic(*this, a, n);
         }
      }

      /**
      * Point doubling on an isomorphic curve with the given a coefficient
      */
      Self dbl_iso(const GenericField& a) const {
         if(curve()->_params().a_is_zero()) {
            return dbl_a_zero(*this);
         } else {
            return dbl_generic(*this, a);
         }
      }

      /**
      * Point doubling
      */
      Self dbl() const {
         if(curve()->_params().a_is_minus_3()) {
            return dbl_a_minus_3(*this);
         } else if(curve()->_params().a_is_zero()) {
            return dbl_a_zero(*this);
         } else {
            const auto A = GenericField::curve_a(curve());
            return dbl_generic(*this, A);
         }
      }

      /**
      * Point negation
      */
      Self negate() const { return Self(x(), y().negate(), z()); }

      /**
      * Randomize the point representation
      *
      * Projective coordinates are redundant; if (x,y,z) is a projective
      * point then so is (x*r^2,y*r^3,z*r) for any non-zero r.
      */
      void randomize_rep(const GenericField& r) {
         const auto r2 = r.square();
         const auto r3 = r2 * r;

         m_x *= r2;
         m_y *= r3;
         m_z *= r;
      }

      /**
      * Return the projective x coordinate
      */
      const GenericField& x() const { return m_x; }

      /**
      * Return the projective y coordinate
      */
      const GenericField& y() const { return m_y; }

      /**
      * Return the projective z coordinate
      */
      const GenericField& z() const { return m_z; }

      const GenericPrimeOrderCurve* curve() const { return m_x.curve(); }

      void _const_time_poison() const { CT::poison_all(m_x, m_y, m_z); }

      void _const_time_unpoison() const { CT::unpoison_all(m_x, m_y, m_z); }

   private:
      GenericField m_x;
      GenericField m_y;
      GenericField m_z;
};

namespace {

class GenericCurve final {
   public:
      typedef GenericField FieldElement;
      typedef GenericScalar Scalar;
      typedef GenericAffinePoint AffinePoint;
      typedef GenericProjectivePoint ProjectivePoint;

      typedef word WordType;
};

/**
* The randomness consumed by one blinded scalar multiplication
*
* The scalar masks, the projective re-randomizations, and the random curve
* isomorphism of the point table are drawn from the RNG with a single request,
* since each request has a fixed cost that dominates for small outputs.
*
* If the provided RNG is not seeded, no randomness is drawn and blinding is
* skipped; the isomorphism parameter is then one.
*/
class GenericBlindingRandomness final {
   public:
      /// Each multiplication re-randomizes the accumulator this many times
      static constexpr size_t Rerandomizations = 4;

      GenericBlindingRandomness(const GenericPrimeOrderCurve* curve, RandomNumberGenerator& rng, size_t scalars) :
            GenericBlindingRandomness(curve, draw_bytes(rng, random_bytes(curve, scalars)), scalars) {}

      /**
      * Create the randomness for two separate multiplications using a single RNG request
      */
      static std::pair<GenericBlindingRandomness, GenericBlindingRandomness> create_pair(
         const GenericPrimeOrderCurve* curve, RandomNumberGenerator& rng) {
         const auto buf = draw_bytes(rng, 2 * random_bytes(curve, 1));
         const auto bytes = std::span{buf};
         const size_t half = bytes.size() / 2;
         return {GenericBlindingRandomness(curve, bytes.first(half), 1),
                 GenericBlindingRandomness(curve, bytes.last(half), 1)};
      }

      bool seeded() const { return m_seeded; }

      std::span<const uint8_t> mask(size_t idx) const {
         BOTAN_ASSERT_NOMSG(idx < m_scalars);
         return std::span{m_masks}.subspan(idx * m_mask_bytes, m_mask_bytes);
      }

      /**
      * Randomize the projective representation of pt using the idx'th element
      */
      void randomize_rep(GenericProjectivePoint& pt, size_t idx) const {
         BOTAN_ASSERT_NOMSG(idx < Rerandomizations);
         // Conditional ok: caller's RNG state (seeded vs not) is presumed public
         if(m_seeded) {
            pt.randomize_rep(m_rerandomizers[idx]);
         }
      }

      /**
      * Return the random curve isomorphism parameter for the point table
      */
      const GenericField& isomorphism() const { return m_isomorphism; }

   private:
      // The buffer is empty if the RNG was not seeded
      GenericBlindingRandomness(const GenericPrimeOrderCurve* curve, std::span<const uint8_t> buf, size_t scalars) :
            m_seeded(!buf.empty()),
            m_scalars(scalars),
            m_mask_bytes(mask_bytes(curve)),
            m_isomorphism(GenericField::one(curve)) {
         // Conditional ok: caller's RNG state (seeded vs not) is presumed public
         if(m_seeded) {
            BOTAN_ASSERT_NOMSG(buf.size() == random_bytes(curve, scalars));

            const auto masks = buf.first(m_scalars * m_mask_bytes);
            m_masks.assign(masks.begin(), masks.end());

            const size_t wide = wide_bytes(curve);

            m_rerandomizers.reserve(Rerandomizations);
            for(size_t i = 0; i != Rerandomizations; ++i) {
               const auto bytes = buf.subspan(m_scalars * m_mask_bytes + i * wide, wide);
               m_rerandomizers.push_back(GenericField::from_wide_bytes(curve, bytes));
            }

            const auto iso = buf.last(wide);
            m_isomorphism = GenericField::from_wide_bytes(curve, iso);
            m_isomorphism.conditional_assign(m_isomorphism.is_zero(), GenericField::one(curve));
         }
      }

      static size_t mask_bytes(const GenericPrimeOrderCurve* curve) {
         const size_t blinder_bits = scalar_blinding_bits(curve->_params().order_bits());
         const size_t mask_words = (blinder_bits + WordInfo<word>::bits - 1) / WordInfo<word>::bits;
         return mask_words * WordInfo<word>::bytes;
      }

      // Reducing 64 extra bits mod p leaves a negligible bias
      static size_t wide_bytes(const GenericPrimeOrderCurve* curve) { return curve->_params().field_bytes() + 8; }

      // Total number of bytes consumed from the RNG
      static size_t random_bytes(const GenericPrimeOrderCurve* curve, size_t scalars) {
         return scalars * mask_bytes(curve) + (Rerandomizations + 1) * wide_bytes(curve);
      }

      // Returns an empty buffer if the RNG is not seeded
      static secure_vector<uint8_t> draw_bytes(RandomNumberGenerator& rng, size_t bytes) {
         // Conditional ok: caller's RNG state (seeded vs not) is presumed public
         if(rng.is_seeded()) {
            return rng.random_vec(bytes);
         } else {
            return {};
         }
      }

      bool m_seeded;
      size_t m_scalars;
      size_t m_mask_bytes;
      secure_vector<uint8_t> m_masks;
      std::vector<GenericField> m_rerandomizers;
      GenericField m_isomorphism;
};

class GenericBlindedScalarBits final {
   public:
      /**
      * Blind the scalar using the idx'th mask of the provided GenericBlindingRandomness
      */
      GenericBlindedScalarBits(const GenericScalar& scalar,
                               const GenericBlindingRandomness& randomness,
                               size_t idx,
                               size_t wb) {
         BOTAN_ASSERT_NOMSG(wb == 1 || wb == 2 || wb == 3 || wb == 4 || wb == 5 || wb == 6 || wb == 7);

         const auto& params = scalar.curve()->_params();

         const size_t order_bits = params.order_bits();
         m_window_bits = wb;

         const size_t blinder_bits = scalar_blinding_bits(order_bits);

         // Conditional ok: caller's RNG state (seeded vs not) is presumed public
         if(blinder_bits > 0 && randomness.seeded()) {
            const size_t mask_words = (blinder_bits + WordInfo<word>::bits - 1) / WordInfo<word>::bits;

            const size_t words = params.words();

            const auto maskb = randomness.mask(idx);
            BOTAN_ASSERT_NOMSG(maskb.size() == mask_words * WordInfo<word>::bytes);

            std::array<word, PrimeOrderCurve::StorageWords> mask{};
            load_le(mask.data(), maskb.data(), mask_words);

            // Mask to exactly blinder_bits and set MSB and LSB
            const size_t excess = mask_words * WordInfo<word>::bits - blinder_bits;
            if(excess > 0) {
               mask[mask_words - 1] &= (static_cast<word>(1) << (WordInfo<word>::bits - excess)) - 1;
            }
            const size_t msb_pos = (blinder_bits - 1) % WordInfo<word>::bits;
            mask[(blinder_bits - 1) / WordInfo<word>::bits] |= static_cast<word>(1) << msb_pos;
            mask[0] |= 1;

            std::array<word, 2 * PrimeOrderCurve::StorageWords> mask_n{};

            const auto sw = scalar.to_words();

            // Compute masked scalar s + k*n
            params.mul(mask_n, mask, params.order());
            bigint_add2(mask_n.data(), 2 * words, sw.data(), words);

            std::reverse(mask_n.begin(), mask_n.end());
            m_bytes = store_be<std::vector<uint8_t>>(mask_n);
            m_bits = order_bits + blinder_bits;
         } else {
            // No RNG available, skip blinding
            m_bytes = scalar.serialize<std::vector<uint8_t>>();
            m_bits = order_bits;
         }

         m_windows = (m_bits + wb - 1) / wb;
      }

      size_t windows() const { return m_windows; }

      size_t bits() const { return m_bits; }

      size_t get_window(size_t offset) const {
         if(m_window_bits == 1) {
            return read_window_bits<1>(std::span{m_bytes}, offset);
         } else if(m_window_bits == 2) {
            return read_window_bits<2>(std::span{m_bytes}, offset);
         } else if(m_window_bits == 3) {
            return read_window_bits<3>(std::span{m_bytes}, offset);
         } else if(m_window_bits == 4) {
            return read_window_bits<4>(std::span{m_bytes}, offset);
         } else if(m_window_bits == 5) {
            return read_window_bits<5>(std::span{m_bytes}, offset);
         } else if(m_window_bits == 6) {
            return read_window_bits<6>(std::span{m_bytes}, offset);
         } else if(m_window_bits == 7) {
            return read_window_bits<7>(std::span{m_bytes}, offset);
         } else {
            BOTAN_ASSERT_UNREACHABLE();
         }
      }

   private:
      std::vector<uint8_t> m_bytes;
      size_t m_bits;
      size_t m_windows;
      size_t m_window_bits;
};

/**
* The scalar without any blinding, for variable time algorithms
*/
template <size_t WindowBits>
class GenericUnblindedScalarBits final {
   public:
      explicit GenericUnblindedScalarBits(const GenericScalar& scalar) :
            m_bytes(scalar.serialize<std::vector<uint8_t>>()), m_bits(scalar.curve()->_params().order_bits()) {}

      size_t bits() const { return m_bits; }

      size_t get_window(size_t offset) const { return read_window_bits<WindowBits>(std::span{m_bytes}, offset); }

   private:
      std::vector<uint8_t> m_bytes;
      size_t m_bits;
};

/**
* Variable point multiplication
*
* This is a fixed window multiplication using a table [1*P, ..., (2^W - 1)*P]
* with a shared Z coordinate. The scalar blinding, the accumulator
* re-randomizations, and the random curve isomorphism of the table all come
* from a single RNG request.
*/
GenericProjectivePoint varpoint_mul(const GenericAffinePoint& pt,
                                    const GenericScalar& s,
                                    const GenericBlindingRandomness& blinding) {
   constexpr size_t WindowBits = VarPointWindowBits;
   constexpr size_t TableSize = (1 << WindowBits) - 1;

   const SharedZPointTable<GenericCurve> table(
      pt, TableSize, GenericField::curve_a(pt.curve()), blinding.isomorphism());
   const GenericBlindedScalarBits bits(s, blinding, 0, WindowBits);

   return varpoint_exec<GenericCurve, WindowBits>(table, bits, blinding);
}

GenericProjectivePoint varpoint_mul(const GenericAffinePoint& pt, const GenericScalar& s, RandomNumberGenerator& rng) {
   return varpoint_mul(pt, s, GenericBlindingRandomness(s.curve(), rng, 1));
}

size_t blinded_scalar_bits(const GenericPrimeOrderCurve& curve) {
   const size_t order_bits = curve.order_bits();
   return order_bits + scalar_blinding_bits(order_bits);
}

}  // namespace

class GenericBaseMulTable final {
   public:
      static constexpr size_t WindowBits = BasePointWindowBits;

      // +1 for Booth carry from the top window
      explicit GenericBaseMulTable(const GenericAffinePoint& pt) :
            m_table(basemul_booth_setup<GenericCurve, WindowBits>(pt, blinded_scalar_bits(*pt.curve()) + 1)) {}

      GenericProjectivePoint mul(const GenericScalar& s, RandomNumberGenerator& rng) const {
         return this->mul(s, GenericBlindingRandomness(s.curve(), rng, 1));
      }

      GenericProjectivePoint mul(const GenericScalar& s, const GenericBlindingRandomness& blinding) const {
         // W+1 bit windows for Booth recoding overlap
         const GenericBlindedScalarBits scalar(s, blinding, 0, WindowBits + 1);
         return basemul_booth_exec<GenericCurve, WindowBits>(m_table, scalar, blinding);
      }

      /**
      * Variable time multiplication, returning accum + s*P
      */
      GenericProjectivePoint mul_vartime(const GenericScalar& s, const GenericProjectivePoint& accum) const {
         const GenericUnblindedScalarBits<WindowBits + 1> scalar(s);
         return basemul_booth_exec_vartime<GenericCurve, WindowBits>(m_table, scalar, accum);
      }

   private:
      std::vector<GenericAffinePoint> m_table;
};

namespace {

/**
* Constant time 2-ary multiplication x*P + y*Q
*/
GenericProjectivePoint varpoint_mul2(const GenericAffinePoint& p,
                                     const GenericScalar& x,
                                     const GenericAffinePoint& q,
                                     const GenericScalar& y,
                                     RandomNumberGenerator& rng) {
   constexpr size_t WindowBits = Mul2PrecompWindowBits;

   const GenericBlindingRandomness blinding(x.curve(), rng, 2);
   const SharedZPointTable<GenericCurve> table(mul2_setup<GenericCurve, WindowBits>(p, q),
                                               GenericField::curve_a(p.curve()),
                                               GenericField::one(p.curve()),
                                               blinding.isomorphism());
   const GenericBlindedScalarBits x_bits(x, blinding, 0, WindowBits);
   const GenericBlindedScalarBits y_bits(y, blinding, 1, WindowBits);

   return mul2_exec<GenericCurve, WindowBits>(table, x_bits, y_bits, blinding);
}

class GenericVartimeWindowedMul2 final {
   public:
      static constexpr size_t WindowBits = Mul2PrecompWindowBits;

      GenericVartimeWindowedMul2(const GenericAffinePoint& p, const GenericAffinePoint& q) :
            m_table(to_affine_batch<GenericCurve, true>(mul2_setup<GenericCurve, WindowBits>(p, q))) {}

      /**
      * Return the second of the two points this table was created for
      */
      const GenericAffinePoint& q() const { return m_table[(1 << WindowBits) - 1]; }

      GenericProjectivePoint mul2_vartime(const GenericScalar& x, const GenericScalar& y) const {
         const auto x_bits = x.serialize<std::vector<uint8_t>>();
         const auto y_bits = y.serialize<std::vector<uint8_t>>();

         const auto& curve = m_table[0].curve();
         auto accum = GenericProjectivePoint(curve);

         const size_t order_bits = curve->order_bits();

         const size_t windows = (order_bits + WindowBits - 1) / WindowBits;

         for(size_t i = 0; i != windows; ++i) {
            auto x_i = read_window_bits<WindowBits>(std::span{x_bits}, (windows - i - 1) * WindowBits);
            auto y_i = read_window_bits<WindowBits>(std::span{y_bits}, (windows - i - 1) * WindowBits);

            if(i > 0) {
               accum = accum.dbl_n(WindowBits);
            }

            const size_t idx = (y_i << WindowBits) + x_i;

            if(idx > 0) {
               accum += m_table[idx - 1];
            }
         }

         return accum;
      }

   private:
      std::vector<GenericAffinePoint> m_table;
};

/**
* Multiplication by a fixed point which is not the generator
*
* See fixedpoint_booth_setup for details. The point itself is assumed to be public.
*/
class GenericFixedPointMulTable final {
   public:
      static constexpr size_t WindowBits = FixedPointWindowBits;
      static constexpr size_t Spacing = FixedPointTableSpacing;

      // +1 for the Booth carry out of the top window
      explicit GenericFixedPointMulTable(const GenericAffinePoint& pt) :
            m_table(
               fixedpoint_booth_setup<GenericCurve, WindowBits, Spacing>(pt, blinded_scalar_bits(*pt.curve()) + 1)) {}

      /**
      * Constant time multiplication, returning s*P
      */
      GenericProjectivePoint mul(const GenericScalar& s, const GenericBlindingRandomness& blinding) const {
         // W+1 bit windows for Booth recoding overlap
         const GenericBlindedScalarBits scalar(s, blinding, 0, WindowBits + 1);
         return fixedpoint_booth_exec<GenericCurve, WindowBits, Spacing>(m_table, scalar, blinding);
      }

      /**
      * Variable time multiplication, returning s*P
      */
      GenericProjectivePoint mul_vartime(const GenericScalar& s) const {
         const GenericUnblindedScalarBits<WindowBits + 1> scalar(s);
         return fixedpoint_booth_exec_vartime<GenericCurve, WindowBits, Spacing>(m_table, scalar);
      }

   private:
      std::vector<GenericAffinePoint> m_table;
};

class GenericPrecomputedMul2Table final : public PrimeOrderCurve::PrecomputedMul2Table {
   public:
      explicit GenericPrecomputedMul2Table(GenericVartimeWindowedMul2 table) : m_table(std::move(table)) {}

      explicit GenericPrecomputedMul2Table(GenericFixedPointMulTable table) : m_table(std::move(table)) {}

      /**
      * Return g*x + q*y in constant time
      */
      GenericProjectivePoint mul2(const GenericBaseMulTable& g_table,
                                  const GenericScalar& x,
                                  const GenericScalar& y,
                                  RandomNumberGenerator& rng) const {
         const auto [x_blinding, y_blinding] = GenericBlindingRandomness::create_pair(x.curve(), rng);
         return g_table.mul(x, x_blinding) + this->mul_q(y, y_blinding);
      }

      /**
      * Return g*x + q*y in variable time
      */
      GenericProjectivePoint mul2_vartime(const GenericBaseMulTable& g_table,
                                          const GenericScalar& x,
                                          const GenericScalar& y) const {
         if(const auto* fixed = std::get_if<GenericFixedPointMulTable>(&m_table)) {
            return g_table.mul_vartime(x, fixed->mul_vartime(y));
         } else {
            return std::get<GenericVartimeWindowedMul2>(m_table).mul2_vartime(x, y);
         }
      }

   private:
      GenericProjectivePoint mul_q(const GenericScalar& y, const GenericBlindingRandomness& blinding) const {
         // Conditional ok: which type of table is in use is public
         if(const auto* fixed = std::get_if<GenericFixedPointMulTable>(&m_table)) {
            return fixed->mul(y, blinding);
         } else {
            return varpoint_mul(std::get<GenericVartimeWindowedMul2>(m_table).q(), y, blinding);
         }
      }

      std::variant<GenericVartimeWindowedMul2, GenericFixedPointMulTable> m_table;
};

}  // namespace

GenericPrimeOrderCurve::GenericPrimeOrderCurve(
   const BigInt& p, const BigInt& a, const BigInt& b, const BigInt& base_x, const BigInt& base_y, const BigInt& order) :
      m_params(std::make_unique<GenericCurveParams>(p, a, b, base_x, base_y, order)) {}

void GenericPrimeOrderCurve::_precompute_base_mul() {
   BOTAN_STATE_CHECK(m_basemul == nullptr);
   m_basemul = std::make_unique<GenericBaseMulTable>(from_stash(generator()));
}

size_t GenericPrimeOrderCurve::order_bits() const {
   return _params().order_bits();
}

size_t GenericPrimeOrderCurve::scalar_bytes() const {
   return _params().order_bytes();
}

size_t GenericPrimeOrderCurve::field_element_bytes() const {
   return _params().field_bytes();
}

PrimeOrderCurve::ProjectivePoint GenericPrimeOrderCurve::mul_by_g(const Scalar& scalar,
                                                                  RandomNumberGenerator& rng) const {
   BOTAN_STATE_CHECK(m_basemul != nullptr);
   return stash(m_basemul->mul(from_stash(scalar), rng));
}

PrimeOrderCurve::Scalar GenericPrimeOrderCurve::base_point_mul_x_mod_order(const Scalar& scalar,
                                                                           RandomNumberGenerator& rng) const {
   BOTAN_STATE_CHECK(m_basemul != nullptr);
   const auto pt_s = m_basemul->mul(from_stash(scalar), rng);
   BOTAN_STATE_CHECK(!pt_s.is_identity().as_bool());
   const auto x_bytes = to_affine_x<GenericCurve>(pt_s).serialize<secure_vector<uint8_t>>();
   if(auto s = GenericScalar::from_wide_bytes(this, x_bytes)) {
      return stash(*s);
   } else {
      throw Internal_Error("Failed to convert x coordinate to integer modulo scalar");
   }
}

PrimeOrderCurve::ProjectivePoint GenericPrimeOrderCurve::mul(const AffinePoint& pt,
                                                             const Scalar& scalar,
                                                             RandomNumberGenerator& rng) const {
   return stash(varpoint_mul(from_stash(pt), from_stash(scalar), rng));
}

secure_vector<uint8_t> GenericPrimeOrderCurve::mul_x_only(const AffinePoint& pt,
                                                          const Scalar& scalar,
                                                          RandomNumberGenerator& rng) const {
   const auto pt_s = varpoint_mul(from_stash(pt), from_stash(scalar), rng);
   BOTAN_STATE_CHECK(!pt_s.is_identity().as_bool());
   return to_affine_x<GenericCurve>(pt_s).serialize<secure_vector<uint8_t>>();
}

std::unique_ptr<const PrimeOrderCurve::PrecomputedMul2Table> GenericPrimeOrderCurve::mul2_setup_g(
   const AffinePoint& q) const {
   return std::make_unique<GenericPrecomputedMul2Table>(
      GenericVartimeWindowedMul2(from_stash(generator()), from_stash(q)));
}

std::unique_ptr<const PrimeOrderCurve::PrecomputedMul2Table> GenericPrimeOrderCurve::mul2_setup_g_fixed_q(
   const AffinePoint& q) const {
   return std::make_unique<GenericPrecomputedMul2Table>(GenericFixedPointMulTable(from_stash(q)));
}

std::optional<PrimeOrderCurve::ProjectivePoint> GenericPrimeOrderCurve::mul2(const PrecomputedMul2Table& tableb,
                                                                             const Scalar& x,
                                                                             const Scalar& y,
                                                                             RandomNumberGenerator& rng) const {
   BOTAN_STATE_CHECK(m_basemul != nullptr);
   const auto& tbl = dynamic_cast<const GenericPrecomputedMul2Table&>(tableb);
   const auto pt = tbl.mul2(*m_basemul, from_stash(x), from_stash(y), rng);
   if(pt.is_identity().as_bool()) {
      return {};
   } else {
      return stash(pt);
   }
}

std::optional<PrimeOrderCurve::ProjectivePoint> GenericPrimeOrderCurve::mul2_vartime(const PrecomputedMul2Table& tableb,
                                                                                     const Scalar& s1,
                                                                                     const Scalar& s2) const {
   BOTAN_STATE_CHECK(m_basemul != nullptr);
   const auto& tbl = dynamic_cast<const GenericPrecomputedMul2Table&>(tableb);
   const auto pt = tbl.mul2_vartime(*m_basemul, from_stash(s1), from_stash(s2));
   if(pt.is_identity().as_bool()) {
      return {};
   } else {
      return stash(pt);
   }
}

std::optional<PrimeOrderCurve::ProjectivePoint> GenericPrimeOrderCurve::mul_px_qy(
   const AffinePoint& p, const Scalar& x, const AffinePoint& q, const Scalar& y, RandomNumberGenerator& rng) const {
   const auto pt = varpoint_mul2(from_stash(p), from_stash(x), from_stash(q), from_stash(y), rng);
   if(pt.is_identity().as_bool()) {
      return {};
   } else {
      return stash(pt);
   }
}

bool GenericPrimeOrderCurve::mul2_vartime_x_mod_order_eq(const PrecomputedMul2Table& tableb,
                                                         const Scalar& v,
                                                         const Scalar& s1,
                                                         const Scalar& s2) const {
   BOTAN_STATE_CHECK(m_basemul != nullptr);
   const auto& tbl = dynamic_cast<const GenericPrecomputedMul2Table&>(tableb);
   const auto pt = tbl.mul2_vartime(*m_basemul, from_stash(s1), from_stash(s2));

   if(!pt.is_identity().as_bool()) {
      const auto z2 = pt.z().square();

      const auto v_bytes = from_stash(v).serialize<std::vector<uint8_t>>();

      if(auto fe_v = GenericField::deserialize(this, v_bytes)) {
         if((*fe_v * z2 == pt.x()).as_bool()) {
            return true;
         }

         if(_params().order_is_less_than_field()) {
            const auto n = GenericField::from_words(this, _params().order());
            const auto neg_n = n.negate().to_words();

            const auto vw = fe_v->to_words();
            if(bigint_ct_is_lt(vw.data(), vw.size(), neg_n.data(), neg_n.size()).as_bool()) {
               return (((*fe_v + n) * z2) == pt.x()).as_bool();
            }
         }
      }
   }

   return false;
}

PrimeOrderCurve::AffinePoint GenericPrimeOrderCurve::generator() const {
   return PrimeOrderCurve::AffinePoint::_create(shared_from_this(), _params().base_x(), _params().base_y());
}

PrimeOrderCurve::AffinePoint GenericPrimeOrderCurve::point_identity() const {
   return stash(GenericAffinePoint::identity(this));
}

PrimeOrderCurve::AffinePoint GenericPrimeOrderCurve::point_to_affine(const ProjectivePoint& pt) const {
   const auto affine = to_affine<GenericCurve>(from_stash(pt));

   const auto y2 = affine.y().square();
   const auto x3_ax_b = GenericCurve::AffinePoint::x3_ax_b(affine.x());
   const auto valid_point = affine.is_identity() || (y2 == x3_ax_b);

   BOTAN_ASSERT(valid_point.as_bool(), "Computed point is on the curve");

   return stash(affine);
}

PrimeOrderCurve::ProjectivePoint GenericPrimeOrderCurve::point_add(const AffinePoint& a, const AffinePoint& b) const {
   return stash(GenericProjectivePoint::from_affine(from_stash(a)) + from_stash(b));
}

PrimeOrderCurve::AffinePoint GenericPrimeOrderCurve::point_negate(const AffinePoint& pt) const {
   return stash(from_stash(pt).negate());
}

bool GenericPrimeOrderCurve::affine_point_is_identity(const AffinePoint& pt) const {
   return from_stash(pt).is_identity().as_bool();
}

void GenericPrimeOrderCurve::serialize_point(std::span<uint8_t> bytes, const AffinePoint& pt) const {
   from_stash(pt).serialize_to(bytes);
}

void GenericPrimeOrderCurve::serialize_scalar(std::span<uint8_t> bytes, const Scalar& scalar) const {
   BOTAN_ARG_CHECK(bytes.size() == _params().order_bytes(), "Invalid length to serialize_scalar");
   from_stash(scalar).serialize_to(bytes);
}

std::optional<PrimeOrderCurve::Scalar> GenericPrimeOrderCurve::deserialize_scalar(
   std::span<const uint8_t> bytes) const {
   if(auto s = GenericScalar::deserialize(this, bytes)) {
      if(s->is_nonzero().as_bool()) {
         return stash(s.value());
      }
   }

   return {};
}

std::optional<PrimeOrderCurve::Scalar> GenericPrimeOrderCurve::scalar_from_wide_bytes(
   std::span<const uint8_t> bytes) const {
   if(auto s = GenericScalar::from_wide_bytes(this, bytes)) {
      return stash(s.value());
   } else {
      return {};
   }
}

std::optional<PrimeOrderCurve::AffinePoint> GenericPrimeOrderCurve::deserialize_point_uncompressed(
   std::span<const uint8_t> bytes) const {
   if(auto pt = GenericAffinePoint::deserialize_uncompressed(this, bytes)) {
      return stash(pt.value());
   } else {
      return {};
   }
}

std::optional<PrimeOrderCurve::AffinePoint> GenericPrimeOrderCurve::deserialize_point_compressed(
   std::span<const uint8_t> bytes) const {
   if(auto pt = GenericAffinePoint::deserialize_compressed(this, bytes)) {
      return stash(pt.value());
   } else {
      return {};
   }
}

PrimeOrderCurve::Scalar GenericPrimeOrderCurve::scalar_add(const Scalar& a, const Scalar& b) const {
   return stash(from_stash(a) + from_stash(b));
}

PrimeOrderCurve::Scalar GenericPrimeOrderCurve::scalar_sub(const Scalar& a, const Scalar& b) const {
   return stash(from_stash(a) - from_stash(b));
}

PrimeOrderCurve::Scalar GenericPrimeOrderCurve::scalar_mul(const Scalar& a, const Scalar& b) const {
   return stash(from_stash(a) * from_stash(b));
}

PrimeOrderCurve::Scalar GenericPrimeOrderCurve::scalar_square(const Scalar& s) const {
   return stash(from_stash(s).square());
}

PrimeOrderCurve::Scalar GenericPrimeOrderCurve::scalar_invert(const Scalar& s) const {
   return stash(from_stash(s).invert());
}

PrimeOrderCurve::Scalar GenericPrimeOrderCurve::scalar_invert_vartime(const Scalar& s) const {
   return stash(from_stash(s).invert_vartime());
}

PrimeOrderCurve::Scalar GenericPrimeOrderCurve::scalar_negate(const Scalar& s) const {
   return stash(from_stash(s).negate());
}

bool GenericPrimeOrderCurve::scalar_is_zero(const Scalar& s) const {
   return from_stash(s).is_zero().as_bool();
}

bool GenericPrimeOrderCurve::scalar_equal(const Scalar& a, const Scalar& b) const {
   return (from_stash(a) == from_stash(b)).as_bool();
}

PrimeOrderCurve::Scalar GenericPrimeOrderCurve::scalar_one() const {
   return stash(GenericScalar::one(this));
}

PrimeOrderCurve::Scalar GenericPrimeOrderCurve::random_scalar(RandomNumberGenerator& rng) const {
   return stash(GenericScalar::random(this, rng));
}

PrimeOrderCurve::Scalar GenericPrimeOrderCurve::stash(const GenericScalar& s) const {
   return Scalar::_create(shared_from_this(), s.stash_value());
}

GenericScalar GenericPrimeOrderCurve::from_stash(const PrimeOrderCurve::Scalar& s) const {
   BOTAN_ARG_CHECK(s._curve().get() == this, "Curve mismatch");
   return GenericScalar(this, s._value());
}

PrimeOrderCurve::AffinePoint GenericPrimeOrderCurve::stash(const GenericAffinePoint& pt) const {
   const auto x_w = pt.x().stash_value();
   const auto y_w = pt.y().stash_value();
   return AffinePoint::_create(shared_from_this(), x_w, y_w);
}

GenericAffinePoint GenericPrimeOrderCurve::from_stash(const PrimeOrderCurve::AffinePoint& pt) const {
   BOTAN_ARG_CHECK(pt._curve().get() == this, "Curve mismatch");
   const auto x = GenericField(this, pt._x());
   const auto y = GenericField(this, pt._y());
   return GenericAffinePoint(x, y);
}

PrimeOrderCurve::ProjectivePoint GenericPrimeOrderCurve::stash(const GenericProjectivePoint& pt) const {
   const auto x_w = pt.x().stash_value();
   const auto y_w = pt.y().stash_value();
   const auto z_w = pt.z().stash_value();
   return ProjectivePoint::_create(shared_from_this(), x_w, y_w, z_w);
}

GenericProjectivePoint GenericPrimeOrderCurve::from_stash(const PrimeOrderCurve::ProjectivePoint& pt) const {
   BOTAN_ARG_CHECK(pt._curve().get() == this, "Curve mismatch");
   const auto x = GenericField(this, pt._x());
   const auto y = GenericField(this, pt._y());
   const auto z = GenericField(this, pt._z());
   return GenericProjectivePoint(x, y, z);
}

bool GenericPrimeOrderCurve::supports_hash_to_curve() const {
   return false;
}

PrimeOrderCurve::AffinePoint GenericPrimeOrderCurve::hash_to_curve_nu(
   std::function<void(std::span<uint8_t>)> expand_message) const {
   BOTAN_UNUSED(expand_message);
   throw Not_Implemented("Hash to curve is not implemented for this curve");
}

PrimeOrderCurve::ProjectivePoint GenericPrimeOrderCurve::hash_to_curve_ro(
   std::function<void(std::span<uint8_t>)> expand_message) const {
   BOTAN_UNUSED(expand_message);
   throw Not_Implemented("Hash to curve is not implemented for this curve");
}

std::shared_ptr<const PrimeOrderCurve> PCurveInstance::from_params(
   const BigInt& p, const BigInt& a, const BigInt& b, const BigInt& base_x, const BigInt& base_y, const BigInt& order) {
   // We don't check that p and order are prime, or that the generator is on
   // the curve, on the assumption this has been checked already by EC_Group

   BOTAN_ARG_CHECK(a >= 0 && a < p, "a is invalid");
   BOTAN_ARG_CHECK(b > 0 && b < p, "b is invalid");
   BOTAN_ARG_CHECK(base_x >= 0 && base_x < p, "base_x is invalid");
   BOTAN_ARG_CHECK(base_y >= 0 && base_y < p, "base_y is invalid");

   const size_t p_bits = p.bits();

   // Same size restrictions as EC_Group however here we do not require
   // exactly the primes for the 521 or 239 bit exceptions; this code
   // should work fine with any such prime and we are relying on the higher
   // levels to prevent creating such a group in the first place
   //
   // TODO(Botan4) increase the 128 here to 192 when the corresponding EC_Group constructor is changed
   //
   if(p_bits != 521 && p_bits != 239 && (p_bits < 128 || p_bits > 512 || p_bits % 32 != 0)) {
      return {};
   }

   // We don't want to deal with Shanks-Tonelli in the generic case
   if(p % 4 != 3) {
      return {};
   }

   // The bit length of the field and order being the same simplifies things
   if(p_bits != order.bits()) {
      return {};
   }

   auto gpoc = std::make_shared<GenericPrimeOrderCurve>(p, a, b, base_x, base_y, order);
   /*
   The implementation of this needs to call shared_from_this which is not usable
   until after the constructor has completed, so we have to do a two-stage
   construction process. This is certainly not so clean but it is contained to
   this single file so seems tolerable.

   Alternately we could lazily compute the base mul table but this brings in
   locking issues which seem a worse alternative overall.
   */
   gpoc->_precompute_base_mul();
   return gpoc;
}

}  // namespace Botan::PCurve
