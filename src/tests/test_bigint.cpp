/*
* (C) 2009,2015,2016 Jack Lloyd
* (C) 2024           Fabian Albert, René Meusel -  Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_NUMBERTHEORY)
   #include "test_rng.h"
   #include <botan/bigint.h>
   #include <botan/exceptn.h>
   #include <botan/numthry.h>
   #include <botan/internal/barrett.h>
   #include <botan/internal/concat_util.h>
   #include <botan/internal/ct_utils.h>
   #include <botan/internal/divide.h>
   #include <botan/internal/fmt.h>
   #include <botan/internal/loadstor.h>
   #include <botan/internal/mod_inv.h>
   #include <botan/internal/monty.h>
   #include <botan/internal/parsing.h>
   #include <botan/internal/primality.h>
   #include <algorithm>
   #include <set>
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_NUMBERTHEORY)

using Botan::BigInt;

class BigInt_Unit_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

         results.push_back(test_bigint_sizes());
         results.push_back(test_random_prime());
         results.push_back(test_rsa_prime());
         results.push_back(test_is_prime_strong());
         results.push_back(test_encode());
         results.push_back(test_bigint_io());
         results.push_back(test_decimal_round_trip());
         results.push_back(test_get_substring());

         return results;
      }

   private:
      static Test::Result test_bigint_sizes() {
         Test::Result result("BigInt size functions");

         for(const size_t bit : {1, 8, 16, 31, 32, 64, 97, 128, 179, 192, 512, 521}) {
            BigInt a;

            a.set_bit(bit);

            // Test 2^n and 2^n-1
            for(size_t i = 0; i != 2; ++i) {
               const size_t exp_bits = bit + 1 - i;
               result.test_sz_eq("BigInt::bits", a.bits(), exp_bits);
               result.test_sz_eq(
                  "BigInt::bytes", a.bytes(), (exp_bits % 8 == 0) ? (exp_bits / 8) : (exp_bits + 8 - exp_bits % 8) / 8);

               if(bit == 1 && i == 1) {
                  result.test_u32_eq("BigInt::to_u32bit zero", a.to_u32bit(), static_cast<uint32_t>(1));
               } else if(bit <= 31 || (bit == 32 && i == 1)) {
                  result.test_u32_eq(
                     "BigInt::to_u32bit", a.to_u32bit(), static_cast<uint32_t>((uint64_t(1) << bit) - i));
               } else {
                  try {
                     a.to_u32bit();
                     result.test_failure("BigInt::to_u32bit roundtripped out of range value");
                  } catch(std::exception&) {
                     result.test_success("BigInt::to_u32bit rejected out of range");
                  }
               }

               a--;
            }
         }

         BigInt x = BigInt::from_u64(3);
         for(size_t i = 0; i != 1000; ++i) {
            x *= 1;
         }
         result.test_sz_lte("Repeated operator*= by a word does not grow the register", x.size(), 16);

         // operator% returns its input as is if it is already reduced, so
         // a product must not be sized from the registers of its operands
         const BigInt p = BigInt::power_of_2(127) - 1;
         const size_t bound = 2 * p.sig_words() + 8;
         for(const Botan::word start : {1, 2}) {
            BigInt r = BigInt::from_word(start);
            for(size_t i = 0; i != 64 && r.size() <= bound; ++i) {
               r = (r * r) % p;
            }
            result.test_sz_lte("Repeated modular squaring does not grow the register", r.size(), bound);
         }

         return result;
      }

      static Test::Result test_is_prime_strong() {
         Test::Result result("BigInt is_prime with many tests");

         auto rng = Test::new_rng("is_prime_strong");

         for(const size_t bits : {512, 1024}) {
            const BigInt p = Botan::random_prime(*rng, bits);
            result.test_is_true("Prime passes a strong check", Botan::is_prime(p, *rng, 128, false));
            result.test_is_true("Prime passes a strong vartime check", Botan::is_prime_vartime(p, *rng, 128, false));
         }

         /*
         * A composite with no small factors, tested with bases that are all n-1,
         * which is a strong liar for any odd n. This forces the Miller-Rabin tests
         * in the calling thread to pass, so that rejection can only come from the
         * remaining tests, including any run in the thread pool.
         */
         const BigInt n = Botan::random_prime(*rng, 512) * Botan::random_prime(*rng, 512);

         // random_integer draws bits(n - 2) bits and returns 2 + r, so r = n - 3 gives n - 1
         const BigInt n_minus_3 = n - 3;
         const auto liar = n_minus_3.serialize(((n - 2).bits() + 7) / 8);

         for(const bool vartime : {false, true}) {
            Fixed_Output_RNG liar_rng(*rng);
            for(size_t i = 0; i != 9; ++i) {
               liar_rng.add_entropy(liar);
            }

            const bool accepted =
               vartime ? Botan::is_prime_vartime(n, liar_rng, 128, false) : Botan::is_prime(n, liar_rng, 128, false);
            result.test_is_false("Composite rejected despite strong liar bases", accepted);
         }

         return result;
      }

      static Test::Result test_random_prime() {
         Test::Result result("BigInt prime generation");

         auto rng = Test::new_rng("random_prime");

         result.test_throws(
            "Invalid bit size", "random_prime: Can't make a prime of 0 bits", [&]() { Botan::random_prime(*rng, 0); });
         result.test_throws(
            "Invalid bit size", "random_prime: Can't make a prime of 1 bits", [&]() { Botan::random_prime(*rng, 1); });
         result.test_throws("Invalid arg", "random_prime Invalid value for equiv/modulo", [&]() {
            Botan::random_prime(*rng, 2, 1, 0, 2);
         });

         BigInt p = Botan::random_prime(*rng, 2);
         result.test_is_true("Only two 2-bit primes", p == 2 || p == 3);

         p = Botan::random_prime(*rng, 3);
         result.test_is_true("Only two 3-bit primes", p == 5 || p == 7);

         p = Botan::random_prime(*rng, 4);
         result.test_is_true("Only two 4-bit primes", p == 11 || p == 13);

         for(size_t bits = 5; bits <= 32; ++bits) {
            p = Botan::random_prime(*rng, bits);
            result.test_sz_eq("Expected bit size", p.bits(), bits);
            result.test_is_true("P is prime", Botan::is_prime(p, *rng));
         }

         const size_t safe_prime_bits = 65;
         const BigInt safe_prime = Botan::random_safe_prime(*rng, safe_prime_bits);
         result.test_sz_eq("Safe prime size", safe_prime.bits(), safe_prime_bits);
         result.test_is_true("P is prime", Botan::is_prime(safe_prime, *rng));
         result.test_is_true("(P-1)/2 is prime", Botan::is_prime((safe_prime - 1) / 2, *rng));
         result.test_sz_eq("Safe prime is 7 mod 8", safe_prime % 8, 7);

         for(const size_t modulo : {3, 5, 7, 11}) {
            const size_t equiv = (modulo - 1) / 2;
            const BigInt q = Botan::random_prime(*rng, 64, BigInt::zero(), equiv, modulo);
            result.test_is_true(
               "random_prime returned a prime for equiv=" + std::to_string(equiv) + " modulo=" + std::to_string(modulo),
               Botan::is_prime(q, *rng));
            result.test_bn_eq("congruence holds", q % BigInt::from_word(modulo), BigInt::from_word(equiv));
         }

         return result;
      }

      static Test::Result test_rsa_prime() {
         Test::Result result("RSA prime generation");

         auto rng = Test::new_rng("rsa_prime");

         // Primes below 2^32 use a residue check, everything else a gcd
         const uint64_t exponents[] = {
            3,
            5,
            17,
            65537,
            4294967291,  // largest prime below 2^32
            15,          // 3*5
            105,         // 3*5*7
            1155,        // 3*5*7*11
            3 * 65537,
            18446744073709551557ULL,  // largest prime below 2^64
            18446744073709551615ULL,  // 2^64-1 = 3*5*17*257*641*65537*6700417
         };

         for(const uint64_t e : exponents) {
            const auto e_bn = BigInt::from_u64(e);
            for(size_t i = 0; i != 4; ++i) {
               const BigInt p = Botan::generate_rsa_prime(*rng, *rng, 512, e_bn);
               const std::string what = Botan::fmt("e={}", e);
               result.test_sz_eq(what + " prime has expected size", p.bits(), 512);
               result.test_is_true(what + " prime is 3 mod 4", p % 4 == 3);
               result.test_is_true(what + " prime is prime", Botan::is_prime(p, *rng));
               result.test_bn_eq(what + " gcd(p-1, e) == 1", Botan::gcd(p - 1, e_bn), BigInt::one());
            }
         }

         result.test_throws("even e rejected",
                            [&]() { Botan::generate_rsa_prime(*rng, *rng, 512, BigInt::from_u64(4)); });
         result.test_throws("e == 1 rejected", [&]() { Botan::generate_rsa_prime(*rng, *rng, 512, BigInt::one()); });
         result.test_throws("65 bit e rejected",
                            [&]() { Botan::generate_rsa_prime(*rng, *rng, 512, BigInt::power_of_2(64) + 1); });

         return result;
      }

      static Test::Result test_encode() {
         Test::Result result("BigInt encoding functions");

         const auto n1 = Botan::BigInt::from_u64(0xffff);
         const auto n2 = Botan::BigInt::from_u64(1023);

         const auto encoded_n1 = n1.serialize(256);
         const auto encoded_n2 = n2.serialize(256);
         const auto expected = Botan::concat(encoded_n1, encoded_n2);

         const auto encoded_n1_n2 = BigInt::encode_fixed_length_int_pair(n1, n2, 256);
         result.test_bin_eq("encode_fixed_length_int_pair", encoded_n1_n2, expected);

         for(size_t i = 0; i < 256 - n1.bytes(); ++i) {
            if(encoded_n1[i] != 0) {
               result.test_failure("BigInt::serialize", "no zero byte");
            }
         }

         return result;
      }

      static Test::Result test_get_substring() {
         Test::Result result("BigInt get_substring");

         const size_t rbits = 1024;

         auto rng = Test::new_rng("get_substring");

         const Botan::BigInt r(*rng, rbits);

         for(size_t wlen = 1; wlen <= 32; ++wlen) {
            for(size_t offset = 0; offset != rbits + 64; ++offset) {
               const uint32_t val = r.get_substring(offset, wlen);

               Botan::BigInt t = r >> offset;
               t.mask_bits(wlen);

               const uint32_t cmp = t.to_u32bit();

               result.test_sz_eq("Same value", size_t(val), size_t(cmp));
            }
         }

         return result;
      }

      static Test::Result test_decimal_round_trip() {
         Test::Result result("BigInt decimal round trip");

         auto rng = Test::new_rng("bigint_decimal_round_trip");

         const auto check_round_trip = [&](const BigInt& n) {
            const std::string dec = n.to_dec_string();
            result.test_bn_eq("decimal round trip", BigInt::from_radix_digits(dec, 10), n);
            result.test_str_eq("negative decimal", (-n).to_dec_string(), "-" + dec);
         };

         for(size_t bits = 1; bits <= 1024; ++bits) {
            check_round_trip(BigInt(*rng, bits));
            check_round_trip(BigInt::power_of_2(bits) - 1);
         }

         for(const size_t bits : {2048, 4096, 10000}) {
            check_round_trip(BigInt(*rng, bits));
         }

         return result;
      }

      static Test::Result test_bigint_io() {
         Test::Result result("BigInt IO operators");

         const std::map<std::string, Botan::BigInt> str_to_val = {{"-13", -Botan::BigInt(13)},
                                                                  {"0", Botan::BigInt(0)},
                                                                  {"0x13", Botan::BigInt(0x13)},
                                                                  {"1", Botan::BigInt(1)},
                                                                  {"4294967297", Botan::BigInt(2147483648) * 2 + 1}};

         for(const auto& vec : str_to_val) {
            Botan::BigInt n;
            std::istringstream iss;

            iss.str(vec.first);
            iss >> n;
            result.test_bn_eq("input '" + vec.first + "'", n, vec.second);
         }

         const auto check_bigint_formatting = [&](const Botan::BigInt& n,
                                                  const std::string& dec,
                                                  const std::string& hex,
                                                  const std::string& neg_dec,
                                                  const std::string& neg_hex) {
            std::ostringstream oss;
            oss << n;
            result.test_str_eq("output decimal", oss.str(), dec);

            oss.str("");
            oss << (-n);
            result.test_str_eq("output negative decimal", oss.str(), neg_dec);

            oss.str("");
            oss << std::hex << n;
            result.test_str_eq("output hex", oss.str(), hex);

            oss.str("");
            oss << std::hex << (-n);
            result.test_str_eq("output negative hex", oss.str(), neg_hex);
         };

         check_bigint_formatting(Botan::BigInt(33), "33", "0x21", "-33", "-0x21");
         check_bigint_formatting(Botan::BigInt::from_s32(-33), "-33", "-0x21", "33", "0x21");
         check_bigint_formatting(Botan::BigInt(255), "255", "0xFF", "-255", "-0xFF");
         check_bigint_formatting(Botan::BigInt(0), "0", "0x00", "0", "0x00");
         check_bigint_formatting(Botan::BigInt(5), "5", "0x05", "-5", "-0x05");

         result.test_throws("octal output not supported", [&]() {
            const Botan::BigInt n(5);
            std::ostringstream oss;
            oss << std::oct << n;
         });

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bigint_unit", BigInt_Unit_Tests);

class BigInt_Cmp_Test final : public Text_Based_Test {
   public:
      BigInt_Cmp_Test() : Text_Based_Test("bn/cmp.vec", "X,Y,R") {}

      Test::Result run_one_test(const std::string& op, const VarMap& vars) override {
         Test::Result result("BigInt Comparison " + op);

         const BigInt x = vars.get_req_bn("X");
         const BigInt y = vars.get_req_bn("Y");
         const bool expected = vars.get_req_bool("R");

         if(op == "EQ") {
            result.test_bool_eq("Values equal", x == y, expected);
         } else if(op == "LT") {
            result.test_bool_eq("Values LT", x < y, expected);

            if(expected) {
               result.test_is_true("If LT then reverse is GT", y >= x);
            } else {
               result.test_is_true("If not LT then GTE", x >= y);
            }
         } else if(op == "LTE") {
            result.test_bool_eq("Values LTE", x <= y, expected);

            if(expected) {
               result.test_is_true("If LTE then either LT or EQ", x < y || x == y);
            } else {
               result.test_is_true("If not LTE then GT", x > y);
            }
         } else {
            throw Test_Error("Unknown BigInt comparison type " + op);
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_cmp", BigInt_Cmp_Test);

class BigInt_Add_Test final : public Text_Based_Test {
   public:
      BigInt_Add_Test() : Text_Based_Test("bn/add.vec", "In1,In2,Output") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("BigInt Addition");

         using Botan::BigInt;

         const BigInt a = vars.get_req_bn("In1");
         const BigInt b = vars.get_req_bn("In2");
         const BigInt c = vars.get_req_bn("Output");

         result.test_bn_eq("a + b", a + b, c);
         result.test_bn_eq("b + a", b + a, c);

         BigInt e = a;
         e += b;
         result.test_bn_eq("a += b", e, c);

         e = b;
         e += a;
         result.test_bn_eq("b += a", e, c);

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_add", BigInt_Add_Test);

class BigInt_Sub_Test final : public Text_Based_Test {
   public:
      BigInt_Sub_Test() : Text_Based_Test("bn/sub.vec", "In1,In2,Output") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("BigInt Subtraction");

         const BigInt a = vars.get_req_bn("In1");
         const BigInt b = vars.get_req_bn("In2");
         const BigInt c = vars.get_req_bn("Output");

         result.test_bn_eq("a - b", a - b, c);

         BigInt e = a;
         e -= b;
         result.test_bn_eq("a -= b", e, c);

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_sub", BigInt_Sub_Test);

class BigInt_Mul_Test final : public Text_Based_Test {
   public:
      BigInt_Mul_Test() : Text_Based_Test("bn/mul.vec", "In1,In2,Output") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("BigInt Multiply");

         const BigInt a = vars.get_req_bn("In1");
         const BigInt b = vars.get_req_bn("In2");
         const BigInt c = vars.get_req_bn("Output");

         result.test_bn_eq("a * b", a * b, c);
         result.test_bn_eq("b * a", b * a, c);

         BigInt e = a;
         e *= b;
         result.test_bn_eq("a *= b", e, c);

         e = b;
         e *= a;
         result.test_bn_eq("b *= a", e, c);

         if(b.signum() >= 0 && b.sig_words() <= 1) {
            const Botan::word w = b.word_at(0);
            result.test_bn_eq("a * word", a * w, c);
            e = a;
            e *= w;
            result.test_bn_eq("a *= word", e, c);
         }

         if(a.signum() >= 0 && a.sig_words() <= 1) {
            const Botan::word w = a.word_at(0);
            result.test_bn_eq("b * word", b * w, c);
            e = b;
            e *= w;
            result.test_bn_eq("b *= word", e, c);
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_mul", BigInt_Mul_Test);

class BigInt_Sqr_Test final : public Text_Based_Test {
   public:
      BigInt_Sqr_Test() : Text_Based_Test("bn/sqr.vec", "Input,Output") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("BigInt Square");

         const BigInt input = vars.get_req_bn("Input");
         const BigInt output = vars.get_req_bn("Output");

         result.test_bn_eq("a * a", input * input, output);
         result.test_bn_eq("sqr(a)", square(input), output);

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_sqr", BigInt_Sqr_Test);

class BigInt_Div_Test final : public Text_Based_Test {
   public:
      BigInt_Div_Test() : Text_Based_Test("bn/divide.vec", "In1,In2,Output") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("BigInt Divide");

         const BigInt a = vars.get_req_bn("In1");
         const BigInt b = vars.get_req_bn("In2");
         const BigInt c = vars.get_req_bn("Output");

         result.test_bn_eq("a / b", a / b, c);

         BigInt e = a;
         e /= b;
         result.test_bn_eq("a /= b", e, c);

         if(b.sig_words() == 1 && b.signum() >= 0) {
            const Botan::word bw = b.word_at(0);
            result.test_bn_eq("Low word correct", Botan::BigInt::from_word(bw), b);

            Botan::BigInt ct_q;
            Botan::word ct_r = 0;
            Botan::ct_divide_word(a, bw, ct_q, ct_r);
            result.test_bn_eq("ct_divide_word q", ct_q, c);
            result.test_bn_eq("ct_divide_word r", ct_q * b + ct_r, a);
         }

         Botan::BigInt ct_q;
         Botan::BigInt ct_r;
         Botan::ct_divide(a, b, ct_q, ct_r);
         result.test_bn_eq("ct_divide q", ct_q, c);
         result.test_bn_eq("ct_divide r", ct_q * b + ct_r, a);

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_div", BigInt_Div_Test);

class BigInt_CtDivide_Test final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("BigInt ct_divide");

         for(size_t y_bits = 1; y_bits <= 384; y_bits += 5) {
            const BigInt y(rng(), y_bits, true);

            const size_t x_bit_choices[] = {1, y_bits / 2 + 1, y_bits, y_bits + 1, y_bits + 65, 2 * y_bits + 3};

            // Test some random inputs of varying sizes
            for(const size_t x_bits : x_bit_choices) {
               const BigInt x(rng(), x_bits, false);
               check_divide(result, x, y);
               check_divide(result, -x, y);
               check_divide(result, x, -y);
            }

            const BigInt q(rng(), y_bits + 64, false);
            check_divide(result, q * y, y);            // Exact multiple
            check_divide(result, q * y + 1, y);        // Smallest non-zero remainder
            check_divide(result, q * y + (y - 1), y);  // Largest possible remainder

            // Cases where x and y are related
            check_divide(result, (y << 64) - 1, y);
            check_divide(result, (y << 128) - 1, y);
            check_divide(result, y - 1, y);
            check_divide(result, y, y);
            check_divide(result, y + 1, y);

            const BigInt x(rng(), y_bits + 130, false);

            // Power of 2 and all-1s divisors
            check_divide(result, x, BigInt::power_of_2(y_bits));
            check_divide(result, x, BigInt::power_of_2(y_bits) - 1);

            // Word sized divisors including 1 and the maximum word
            check_divide(result, x, BigInt::one());
            check_divide(result, x, BigInt::from_word(~static_cast<Botan::word>(0)));
         }

         return {result};
      }

   private:
      static void check_divide(Test::Result& result, const BigInt& x, const BigInt& y) {
         BigInt q;
         BigInt r;
         Botan::ct_divide(x, y, q, r);

         result.test_bn_eq("ct_divide identity", q * y + r, x);
         result.test_is_true("ct_divide r >= 0", r.signum() >= 0);
         result.test_is_true("ct_divide r < |y|", r < y.abs());

         if(y.sig_words() == 1 && y.signum() > 0) {
            // Cross-check with ct_divide_word if possible
            const Botan::word yw = y.word_at(0);

            BigInt wq;
            Botan::word wr = 0;
            Botan::ct_divide_word(x, yw, wq, wr);
            result.test_bn_eq("ct_divide_word q", wq, q);
            result.test_bn_eq("ct_divide_word r", BigInt::from_word(wr), r);

            if(x.signum() >= 0) {
               result.test_bn_eq("ct_mod_word", BigInt::from_word(Botan::ct_mod_word(x, yw)), r);
            }
         }
      }
};

BOTAN_REGISTER_TEST("math", "bn_ct_divide", BigInt_CtDivide_Test);

class BigInt_DivPow2k_Test final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("BigInt divide pow2k");

         for(size_t k = 2; k != 128; ++k) {
            testcase(k, 1, result);
            testcase(k, 2, result);
            testcase(k, 4, result);
         }

         for(size_t k = 4; k != 512; ++k) {
            const BigInt pow2k = BigInt::power_of_2(k);

            for(size_t y_bits = k / 2; y_bits <= (k + 2); ++y_bits) {
               const BigInt y(rng(), y_bits, false);
               if(y.is_zero()) {
                  continue;
               }

               testcase(k, y, result);
            }
         }

         return {result};
      }

   private:
      static void testcase(size_t k, const BigInt& y, Test::Result& result) {
         const BigInt q = ct_divide_pow2k(k, y);
         const BigInt r = BigInt::power_of_2(k) - q * y;

         result.test_is_true("ct_divide_pow2k r >= 0", r.signum() >= 0);
         result.test_is_true("ct_divide_pow2k r < y", r < y);
      }
};

BOTAN_REGISTER_TEST("math", "bn_div_pow2k", BigInt_DivPow2k_Test);

class BigInt_Mod_Test final : public Text_Based_Test {
   public:
      BigInt_Mod_Test() : Text_Based_Test("bn/mod.vec", "In1,In2,Output") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("BigInt Mod");

         const BigInt a = vars.get_req_bn("In1");
         const BigInt b = vars.get_req_bn("In2");
         const BigInt expected = vars.get_req_bn("Output");

         result.test_bn_eq("a % b", a % b, expected);

         BigInt e = a;
         e %= b;
         result.test_bn_eq("a %= b", e, expected);

         if(a.signum() >= 0 && a < (b * b)) {
            const auto mod_b_pub = Botan::Barrett_Reduction::for_public_modulus(b);
            result.test_bn_eq("Barrett public", mod_b_pub.reduce(a), expected);

            const auto mod_b_sec = Botan::Barrett_Reduction::for_secret_modulus(b);
            result.test_bn_eq("Barrett secret", mod_b_sec.reduce(a), expected);
         }

         // if b fits into a Botan::word test %= operator for words
         if(b.sig_words() == 1) {
            const Botan::word b_word = b.word_at(0);

            e = a;
            e %= b_word;
            result.test_bn_eq("a %= b (as word)", e, expected);

            result.test_bn_eq("a % b (as word)", a % b_word, expected);

            Botan::BigInt ct_q;
            Botan::word ct_r = 0;
            Botan::ct_divide_word(a, b.word_at(0), ct_q, ct_r);
            result.test_bn_eq("ct_divide_u8 r", ct_r, expected);
         }

         Botan::BigInt ct_q;
         Botan::BigInt ct_r;
         Botan::ct_divide(a, b, ct_q, ct_r);
         result.test_bn_eq("ct_divide r", ct_r, expected);

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_mod", BigInt_Mod_Test);

class Barrett_Redc_Test final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("Barrett reduction");

         for(size_t t = 0; t != 10000; ++t) {
            const auto mod = [&]() {
               if(t <= 16) {
                  return BigInt::from_u64(t) + 1;
               } else {
                  const size_t bits = (t / 4) + 2;

                  if(t % 4 == 0) {
                     return BigInt::power_of_2(bits);
                  } else if(t % 4 == 1) {
                     return BigInt::power_of_2(bits) - 1;
                  } else if(t % 4 == 2) {
                     return BigInt::power_of_2(bits) + 1;
                  } else {
                     Botan::BigInt b;
                     b.randomize(rng(), bits, true);
                     return b;
                  }
               }
            }();

            const size_t mod_bits = mod.bits();
            const auto barrett = Botan::Barrett_Reduction::for_public_modulus(mod);

            for(size_t i = 0; i != 10; ++i) {
               const auto input = [&]() {
                  Botan::BigInt b;
                  b.randomize(rng(), 2 * mod_bits, false);
                  return b;
               }();

               const auto reduced_ref = input % mod;
               const auto reduced_barrett = barrett.reduce(input);

               result.test_bn_eq("Barrett reduction matches variable time division", reduced_barrett, reduced_ref);
            }
         }

         return {result};
      }
};

BOTAN_REGISTER_TEST("math", "barrett_redc", Barrett_Redc_Test);

class BigInt_GCD_Test final : public Text_Based_Test {
   public:
      BigInt_GCD_Test() : Text_Based_Test("bn/gcd.vec", "X,Y,GCD") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("BigInt GCD");

         const BigInt x = vars.get_req_bn("X");
         const BigInt y = vars.get_req_bn("Y");
         const BigInt expected = vars.get_req_bn("GCD");

         const BigInt g1 = Botan::gcd(x, y);
         result.test_bn_eq("gcd", g1, expected);

         const BigInt g2 = Botan::gcd(y, x);
         result.test_bn_eq("gcd", g2, expected);

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_gcd", BigInt_GCD_Test);

class BigInt_Jacobi_Test final : public Text_Based_Test {
   public:
      BigInt_Jacobi_Test() : Text_Based_Test("bn/jacobi.vec", "A,N,J") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("BigInt Jacobi");

         const BigInt a = vars.get_req_bn("A");
         const BigInt n = vars.get_req_bn("N");
         const std::string expected = vars.get_req_str("J");

         const int32_t j = Botan::jacobi(a, n);

         if(j == 0) {
            result.test_str_eq("jacobi", expected, "0");
         } else if(j == -1) {
            result.test_str_eq("jacobi", expected, "-1");
         } else {
            result.test_str_eq("jacobi", expected, "1");
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_jacobi", BigInt_Jacobi_Test);

class BigInt_Lshift_Test final : public Text_Based_Test {
   public:
      BigInt_Lshift_Test() : Text_Based_Test("bn/lshift.vec", "Value,Shift,Output") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("BigInt Lshift");

         const BigInt value = vars.get_req_bn("Value");
         const size_t shift = vars.get_req_bn("Shift").to_u32bit();
         const BigInt output = vars.get_req_bn("Output");

         result.test_bn_eq("a << s", value << shift, output);

         BigInt e = value;
         e <<= shift;
         result.test_bn_eq("a <<= s", e, output);

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_lshift", BigInt_Lshift_Test);

class BigInt_Rshift_Test final : public Text_Based_Test {
   public:
      BigInt_Rshift_Test() : Text_Based_Test("bn/rshift.vec", "Value,Shift,Output") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("BigInt Rshift");

         const BigInt value = vars.get_req_bn("Value");
         const size_t shift = vars.get_req_bn("Shift").to_u32bit();
         const BigInt output = vars.get_req_bn("Output");

         result.test_bn_eq("a >> s", value >> shift, output);

         BigInt e = value;
         e >>= shift;
         result.test_bn_eq("a >>= s", e, output);

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_rshift", BigInt_Rshift_Test);

Test::Result test_const_time_left_shift() {
   Test::Result result("BigInt const time shift");
   const size_t bits = Test::run_long_tests() ? 4096 : 2048;

   auto rng = Test::new_rng("const_time_left_shift");

   result.start_timer();

   Botan::BigInt a = Botan::BigInt::with_capacity(bits / sizeof(Botan::word));
   for(size_t i = 0; i < bits; ++i) {
      if(rng->next_byte() % 2 == 1) {
         a.set_bit(i);
      }
   }

   for(size_t i = 0; i < bits; ++i) {
      auto ct = a;
      auto chk = a;
      Botan::CT::poison(ct);
      ct.ct_shift_left(i);
      Botan::CT::unpoison(ct);
      chk <<= i;
      result.test_bn_eq(Botan::fmt("ct << {}", i), ct, chk);
   }

   result.end_timer();

   return result;
}

class BigInt_Powmod_Test final : public Text_Based_Test {
   public:
      BigInt_Powmod_Test() : Text_Based_Test("bn/powmod.vec", "Base,Exponent,Modulus,Output") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("BigInt Powmod");

         const BigInt base = vars.get_req_bn("Base");
         const BigInt exponent = vars.get_req_bn("Exponent");
         const BigInt modulus = vars.get_req_bn("Modulus");
         const BigInt expected = vars.get_req_bn("Output");

         result.test_bn_eq("power_mod", Botan::power_mod(base, exponent, modulus), expected);
         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_powmod", BigInt_Powmod_Test);

class BigInt_IsPrime_Test final : public Text_Based_Test {
   public:
      BigInt_IsPrime_Test() : Text_Based_Test("bn/isprime.vec", "X") {}

      Test::Result run_one_test(const std::string& header, const VarMap& vars) override {
         if(header != "Prime" && header != "NonPrime") {
            throw Test_Error("Bad header for prime test " + header);
         }

         const BigInt value = vars.get_req_bn("X");
         const bool is_prime = (header == "Prime");

         Test::Result result("BigInt Test " + header);
         result.test_bool_eq("is_prime", Botan::is_prime(value, this->rng()), is_prime);
         result.test_bool_eq("is_prime_vartime", Botan::is_prime_vartime(value, this->rng(), 64, false), is_prime);

         if(value > 2 && value.is_odd()) {
            const Botan::Montgomery_Params monty(value);
            result.test_bool_eq(
               "is_bailie_psw_probable_prime", Botan::is_bailie_psw_probable_prime(value, monty), is_prime);
            result.test_bool_eq("is_bailie_psw_probable_prime_vartime",
                                Botan::is_bailie_psw_probable_prime_vartime(value, monty),
                                is_prime);

            if(is_prime) {
               result.test_is_true("Prime passes Miller-Rabin base 2",
                                   Botan::is_miller_rabin_base2_probable_prime(value, monty));
            }
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_isprime", BigInt_IsPrime_Test);

class BigInt_ModSmallPrimes_Test final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("BigInt mod_small_primes");

         result.start_timer();

         for(const size_t bits : {1, 16, 17, 31, 64, 100, 256, 1024, 2048}) {
            const Botan::BigInt n(this->rng(), bits);

            for(const size_t num_primes : {100, 6541}) {
               const auto residues = Botan::mod_small_primes(n, num_primes);

               bool all_ok = result.test_sz_eq("expected number of residues", residues.size(), num_primes);

               for(size_t i = 0; i != residues.size(); ++i) {
                  const Botan::word ref = n % Botan::PRIMES[i];
                  if(residues[i] != ref) {
                     result.test_failure(Botan::fmt("Wrong residue of {} mod {}", n.to_hex_string(), Botan::PRIMES[i]));
                     all_ok = false;
                  }
               }

               if(all_ok) {
                  result.test_success(Botan::fmt("Correct residues of a {} bit integer", bits));
               }
            }
         }

         std::vector<uint64_t> values = {
            0, 1, 2, 65520, 65521, 0xFFFFFFFF, 0x100000000, 0x1FFFFFFFF, ~uint64_t(0), ~uint64_t(0) - 3};
         for(size_t i = 0; i != 16; ++i) {
            values.push_back(Botan::load_le<uint64_t>(this->rng().random_array<8>()));
         }

         for(const uint64_t x : values) {
            const auto residues = Botan::mod_small_primes(x, 6541);

            bool all_ok = result.test_sz_eq("expected number of residues", residues.size(), 6541);

            for(size_t i = 0; i != residues.size(); ++i) {
               if(residues[i] != x % Botan::PRIMES[i]) {
                  result.test_failure(Botan::fmt("Wrong residue of {} mod {}", x, Botan::PRIMES[i]));
                  all_ok = false;
               }
            }

            if(all_ok) {
               result.test_success(Botan::fmt("Correct residues of {}", x));
            }
         }

         result.end_timer();

         return {result};
      }
};

BOTAN_REGISTER_TEST("math", "bn_mod_small_primes", BigInt_ModSmallPrimes_Test);

class BigInt_IsSquare_Test final : public Text_Based_Test {
   public:
      BigInt_IsSquare_Test() : Text_Based_Test("bn/perfect_square.vec", "X,R") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         const BigInt value = vars.get_req_bn("X");
         const BigInt expected = vars.get_req_bn("R");
         const BigInt computed = Botan::is_perfect_square(value);

         Test::Result result("BigInt IsSquare");
         result.test_bn_eq("is_perfect_square", computed, expected);
         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_issquare", BigInt_IsSquare_Test);

class BigInt_IsSquare_Random_Test final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("BigInt IsSquare random");

         for(uint32_t x = 1; x <= (1 << 14); ++x) {
            uint32_t root = 0;
            while((root + 1) * (root + 1) <= x) {
               ++root;
            }
            const uint32_t expected = (root * root == x) ? root : 0;
            result.test_bn_eq(
               "is_perfect_square small", Botan::is_perfect_square(BigInt::from_u64(x)), BigInt::from_u64(expected));
         }

         for(size_t bits = 1; bits <= 400; ++bits) {
            const BigInt r(this->rng(), bits);
            const BigInt x = r * r;

            result.test_bn_eq("is_perfect_square r^2", Botan::is_perfect_square(x), r);
            result.test_bn_eq("is_perfect_square r^2 + 1", Botan::is_perfect_square(x + 1), BigInt::zero());
            result.test_bn_eq("is_perfect_square r^2 + 2r", Botan::is_perfect_square(x + 2 * r), BigInt::zero());
            if(x > 1) {
               result.test_bn_eq("is_perfect_square r^2 - 1", Botan::is_perfect_square(x - 1), BigInt::zero());
            }
         }

         return {result};
      }
};

BOTAN_REGISTER_TEST("math", "bn_issquare_random", BigInt_IsSquare_Random_Test);

class BigInt_Sqrt_Modulo_Prime_Test final : public Text_Based_Test {
   public:
      BigInt_Sqrt_Modulo_Prime_Test() : Text_Based_Test("bn/sqrt_modulo_prime.vec", "Input,Modulus,Output") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("BigInt Sqrt Modulo Prime");

         const Botan::BigInt a = vars.get_req_bn("Input");
         const Botan::BigInt p = vars.get_req_bn("Modulus");
         const Botan::BigInt exp = vars.get_req_bn("Output");

         const Botan::BigInt a_sqrt = Botan::sqrt_modulo_prime(a, p);

         // Either square root is acceptable
         if(exp.signum() > 0 && a_sqrt == p - exp) {
            result.test_bn_eq("sqrt_modulo_prime", a_sqrt, p - exp);
         } else {
            result.test_bn_eq("sqrt_modulo_prime", a_sqrt, exp);
         }

         if(a_sqrt > 1) {
            const Botan::BigInt a_sqrt2 = (a_sqrt * a_sqrt) % p;
            result.test_bn_eq("square correct", a_sqrt2, a);
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_sqrt_modulo_prime", BigInt_Sqrt_Modulo_Prime_Test);

class BigInt_Sqrt_Modulo_Prime_Exhaustive_Test final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("BigInt Sqrt Modulo Prime exhaustive");

         const auto is_prime = [](uint32_t n) {
            for(uint32_t d = 2; d * d <= n; ++d) {
               if(n % d == 0) {
                  return false;
               }
            }
            return n >= 2;
         };

         for(uint32_t p = 2; p < 1024; ++p) {
            if(!is_prime(p)) {
               continue;
            }

            std::vector<bool> is_square(p);
            for(uint32_t x = 0; x != p; ++x) {
               is_square[(x * x) % p] = true;
            }

            const BigInt p_bn = BigInt::from_u64(p);

            for(uint32_t a = 0; a != p; ++a) {
               const BigInt r = Botan::sqrt_modulo_prime(BigInt::from_u64(a), p_bn);

               bool ok = false;
               if(is_square[a]) {
                  ok = r.signum() >= 0 && r < p_bn && (r * r) % p_bn == a;
               } else {
                  ok = (r == BigInt::from_s32(-1));
               }

               if(!result.test_is_true("sqrt_modulo_prime result", ok)) {
                  result.test_note(Botan::fmt("a = {} p = {} returned {}", a, p, r.to_dec_string()));
               }
            }
         }

         return {result};
      }
};

BOTAN_REGISTER_TEST("math", "bn_sqrt_modulo_prime_exhaustive", BigInt_Sqrt_Modulo_Prime_Exhaustive_Test);

class BigInt_InvMod_Test final : public Text_Based_Test {
   public:
      BigInt_InvMod_Test() : Text_Based_Test("bn/invmod.vec", "Input,Modulus,Output") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("BigInt InvMod");

         const Botan::BigInt a = vars.get_req_bn("Input");
         const Botan::BigInt mod = vars.get_req_bn("Modulus");
         const Botan::BigInt expected = vars.get_req_bn("Output");

         result.test_bn_eq("inverse_mod", Botan::inverse_mod(a, mod), expected);

         if(a < mod && a > 0 && a < mod) {
            auto g = Botan::inverse_mod_general(a, mod);
            if(g.has_value()) {
               result.test_bn_eq("inverse_mod_general", g.value(), expected);
               result.test_bn_eq("inverse works", ((g.value() * a) % mod), BigInt::one());
            } else {
               result.test_is_true("inverse_mod_general", expected.is_zero());
            }

            if(Botan::is_prime(mod, rng()) && mod != 2) {
               BOTAN_ASSERT_NOMSG(expected > 0);
               result.test_bn_eq("inverse_mod_secret_prime", Botan::inverse_mod_secret_prime(a, mod), expected);
               result.test_bn_eq("inverse_mod_public_prime", Botan::inverse_mod_public_prime(a, mod), expected);
            }
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_invmod", BigInt_InvMod_Test);

class BigInt_InvMod_Random_Test final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("BigInt InvMod random");

         for(const size_t bits : {8,   31,  32,  33,  63,   64,   65,   127,  128,  129,  255, 256,
                                  257, 511, 512, 513, 1023, 1024, 1025, 2047, 2048, 3072, 4096}) {
            for(size_t trial = 0; trial != 8; ++trial) {
               Botan::BigInt mod(rng(), bits);
               if(trial % 2 == 0) {
                  mod.set_bit(0);
               } else {
                  mod.clear_bit(0);
               }
               if(mod < 3) {
                  mod = 3;
               }

               const std::vector<Botan::BigInt> inputs = {
                  Botan::BigInt::one(),
                  mod - 1,
                  mod >> 1,
                  Botan::BigInt(rng(), bits) % mod,
               };

               for(const auto& a : inputs) {
                  const Botan::BigInt inv = Botan::inverse_mod(a, mod);

                  if(Botan::gcd(a, mod) == 1) {
                     result.test_bn_eq("inverse works", (inv * a) % mod, Botan::BigInt::one());
                     result.test_is_true("inverse in range", inv > 0 && inv < mod);
                  } else {
                     result.test_bn_eq("no inverse exists", inv, Botan::BigInt::zero());
                  }
               }
            }
         }

         return {result};
      }
};

BOTAN_REGISTER_TEST("math", "bn_invmod_random", BigInt_InvMod_Random_Test);

class BigInt_Rand_Test final : public Text_Based_Test {
   public:
      BigInt_Rand_Test() : Text_Based_Test("bn/random.vec", "Seed,Min,Max,Output") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("BigInt Random");

         const std::vector<uint8_t> seed = vars.get_req_bin("Seed");
         const Botan::BigInt min = vars.get_req_bn("Min");
         const Botan::BigInt max = vars.get_req_bn("Max");
         const Botan::BigInt expected = vars.get_req_bn("Output");

         Fixed_Output_RNG rng(seed);
         const Botan::BigInt generated = BigInt::random_integer(rng, min, max);

         result.test_bn_eq("random_integer KAT", generated, expected);

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_rand", BigInt_Rand_Test);

class Miller_Rabin_Base2_Test final : public Test {
   public:
      std::vector<Test::Result> run() override {
         const uint32_t max = (Test::run_long_tests() ? 100000 : 10000) + 1;

         // OEIS A001262
         const std::set<uint32_t> strong_pp{
            2047,
            3277,
            4033,
            4681,
            8321,
            15841,
            29341,
            42799,
            49141,
            52633,
            65281,
            74665,
            80581,
            85489,
            88357,
            90751,
         };

         Test::Result result("Miller-Rabin base 2 test");

         for(uint32_t i = 3; i <= max; i += 2) {
            const auto i_bn = Botan::BigInt::from_word(i);
            const Botan::Montgomery_Params monty_i(i_bn);
            const bool passes = Botan::is_miller_rabin_base2_probable_prime(i_bn, monty_i);
            const bool is_prime = Botan::is_prime(i_bn, this->rng());

            if(is_prime) {
               result.test_is_true("Prime passes base 2 test", passes);
            } else {
               result.test_bool_eq("Composite passes only if a strong pseudoprime", passes, strong_pp.contains(i));
            }
         }

         return {result};
      }
};

BOTAN_REGISTER_TEST("math", "miller_rabin_base2", Miller_Rabin_Base2_Test);

class Lucas_Primality_Test final : public Test {
   public:
      std::vector<Test::Result> run() override {
         const uint32_t lucas_max = (Test::run_long_tests() ? 100000 : 10000) + 1;

         // OEIS A217120
         const std::set<uint32_t> lucas_pp{
            323,   377,   1159,  1829,  3827,  5459,  5777,  9071,  9179,  10877, 11419, 11663, 13919, 14839, 16109,
            16211, 18407, 18971, 19043, 22499, 23407, 24569, 25199, 25877, 26069, 27323, 32759, 34943, 35207, 39059,
            39203, 39689, 40309, 44099, 46979, 47879, 50183, 51983, 53663, 56279, 58519, 60377, 63881, 69509, 72389,
            73919, 75077, 77219, 79547, 79799, 82983, 84419, 86063, 90287, 94667, 97019, 97439,
         };

         Test::Result result("Lucas primality test");

         for(uint32_t i = 3; i <= lucas_max; i += 2) {
            const auto i_bn = Botan::BigInt::from_word(i);
            const Botan::Montgomery_Params monty_i(i_bn);
            const bool passes_lucas = Botan::is_lucas_probable_prime(i_bn, monty_i);
            const bool is_prime = Botan::is_prime(i_bn, this->rng());

            result.test_bool_eq(
               "Lucas vartime test agrees", Botan::is_lucas_probable_prime_vartime(i_bn, monty_i), passes_lucas);

            const bool is_lucas_pp = (is_prime == false && passes_lucas == true);

            if(is_lucas_pp) {
               result.test_is_true("Lucas pseudoprime is in list", lucas_pp.contains(i));
            } else {
               result.test_is_true("Lucas non-pseudoprime is not in list", !lucas_pp.contains(i));
            }
         }

         /*
         * Values of the form 1 + k*4*(product of odd primes up to 131, 259 or
         * 515), so that (D/n) == 1 for every D up to that bound. Includes
         * primes, composites, and squares.
         */
         const std::vector<std::pair<const char*, bool>> large_d = {
            {"0xAE4B49E43FD9905611CAF877C712E60AF12A21DEFBA9", true},
            {"0x9CF1ED19D5C15DFF23AF4E2DEC621DD5C36F48BB518B276FBC8778032988F20ED164860986900AD09549B081", false},
            {"0x76AA6E96A7DD219B726554163C183C058747A761EC7C1C9F0AB712E648DA31FE4511CE184CAE048F0280D591", false},
            {"0xCE7AA76E014CD3795A5C326A0921E38DECF32E583CEB73CB97C4C09DD37DCFCC7F309D26E675B666B0770A9", true},
            {"0x158F882BF50A22587DFB18880A975246EC52CD84FBC15B58E3224BFE4F9A998DAF229AB0362D8A89CA0232380E7FC064CD98EEEFECF3EBE73DD1C175F7949CC9581173C19500ABCFD9D454BB22CACAF714A0F6B91503E65",
             false},
            {"0xA689A0390C719688370641E5D6388D2CA5CF0752A16B9570C8C24AFBC7F9993D8F639059E9192542C8E4D35F6367E840BA68874CD4456FEC176CA4490FA7E24E8EC2454005D43D075729D36DFD3522A4C32510A0D24F91",
             false},
            {"0x2E55A630473962F3FE8B8DF41F2377C7523C781DF01C1F181D241A8A043569A22BFB4D121B9F51CD1C9B9EDFB05AFE38C1771D32908AF13BEE9DA3EC829034DEF53D31143E0EA50DDCF2B8FF75C7799A99252CBD79B04985CD",
             true},
            {"0x1015CF3833BE3C28D5AFF708219A4D342445F331B2980B4E7814FAB6641A88E86BDCF9CF78AE8BD6093B2232A062F024170422285B1946E5394DF79D1E56927682C71E50125629C7F2D426B7A17D45986E98EC11E25177F2C6D6F6C4F3F6D1BF00853D98FC6791338F809F9385F7A8C86F087260A495BB5707D6F1D7D7A209946D0F0E62ECB0C3FACCDCB687F3D4BD01F826F0F51412EEA2E5216AA1D76B62CD7D0D7D66AC770B6FB4D6111169491CB42CC9",
             false},
            {"0x862E461218A91249B2B9B0CFDD3BAD98B40EA01D7A49AAE619D8947063DF89C2F7BF63577CEF7F2DF9DBC7F0B6A48B05AC4E3DC26BE68CAA7B90F51EA9EE9E6442EECCBA9495DFD0872FC1E191E4DDB81DDF36BC923E9342EDDC618B08F14DB264925A535B47D7FF8FD04ED3E4B9137EDE8C77169EB6E1C1B01D58CAB6A744236621FA930DC5476F7C05AE9A474A50B76ADE58607B3937D8CD7C248DC7682BA22A31C64810B39AD5521EEEE5AE174D8A629",
             false},
            // Primes with D = 509 and D = 521, the closest possible values on
            // either side of the end of the first block of 256 candidates
            {"0x244AF82885071CF8235622191C56EA2247639CEB9C6319FACBBCEF045BA67A22994B331BD003D204B686C5DF62E5B16256384FECE6CA93946E7CCFD8DB3704165E6B715942CE098415D99561C02CE74AEDF112BE589AC515",
             true},
            {"0x58DF0832A1CA65AA059A5BD0095D357A1BA22556CC89DF4FD32C115442D38FDAB9145D444E292FC85CA430B9A1FE43EEF52BCF157190CA7F8AB8D9E302D171FF933A9D1609E9BA7B1D4B41421CA8911BEF2E1F4173E50286ED",
             true},
         };

         for(const auto& [hex, expected] : large_d) {
            const Botan::BigInt n(hex);
            const Botan::Montgomery_Params monty_n(n);
            result.test_bool_eq("Lucas test with large D", Botan::is_lucas_probable_prime(n, monty_n), expected);
            result.test_bool_eq(
               "Lucas vartime test with large D", Botan::is_lucas_probable_prime_vartime(n, monty_n), expected);
         }

         return {result};
      }
};

BOTAN_REGISTER_TEST("math", "bn_lucas", Lucas_Primality_Test);

class RSA_Compute_Exp_Test : public Test {
   public:
      std::vector<Test::Result> run() override {
         /*
         * Rather than create a fresh p/q for each iteration this test creates
         * a pool of primes then selects 2 at random as p/q
         */
         std::vector<Botan::BigInt> primes;
         for(size_t i = 0; i != 400; ++i) {
            const size_t bits = (128 + (i % 1024)) % 4096;
            primes.push_back(Botan::random_prime(rng(), bits));
         }

         std::vector<Test::Result> results;

         // The RSA exponents which are not deprecated, plus one which uses the general inversion
         for(const uint64_t e : {3, 17, 65537}) {
            results.push_back(test_exponent(e, primes, 1000));
         }
         results.push_back(test_exponent(7, primes, 100));

         results.push_back(test_every_residue());

         return results;
      }

   private:
      Test::Result test_exponent(uint64_t e_u64, const std::vector<Botan::BigInt>& primes, size_t iter) {
         Test::Result result(Botan::fmt("RSA compute exponent e={}", e_u64));

         const auto e = Botan::BigInt::from_u64(e_u64);

         std::vector<Botan::BigInt> coprime;
         std::vector<Botan::BigInt> not_coprime;
         for(const auto& p : primes) {
            if(gcd(p - 1, e) == 1) {
               coprime.push_back(p);
            } else {
               not_coprime.push_back(p);
            }
         }

         for(size_t i = 0; i != iter; ++i) {
            const size_t p_idx = random_index(rng(), coprime.size());
            const size_t q_idx = random_index(rng(), coprime.size());

            if(p_idx == q_idx) {
               continue;
            }

            const auto& p = coprime[p_idx];
            const auto& q = coprime[q_idx];

            const auto phi_n = lcm(p - 1, q - 1);

            const auto d = Botan::compute_rsa_secret_exponent(e, phi_n, p, q);

            if(!result.test_is_true("compute_rsa_secret_exponent found an inverse", d.has_value())) {
               continue;
            }

            result.test_is_true("compute_rsa_secret_exponent result is reduced", *d < phi_n);

            const auto ed_mod_phi_n = (e * *d) % phi_n;

            result.test_bn_eq("compute_rsa_secret_exponent returned inverse", ed_mod_phi_n, Botan::BigInt::one());
         }

         for(size_t i = 0; i != std::min<size_t>(not_coprime.size(), 20); ++i) {
            const auto& p = not_coprime[i];
            const auto& q = coprime[i % coprime.size()];
            const auto d = Botan::compute_rsa_secret_exponent(e, lcm(p - 1, q - 1), p, q);
            result.test_is_false("No inverse if e divides p-1", d.has_value());
         }

         return result;
      }

      // Cover every nonzero value of phi_n mod e, which is the input to the inversion modulo e
      Test::Result test_every_residue() {
         Test::Result result("RSA compute exponent for each phi_n mod e");

         for(const uint64_t e_u64 : {3, 17, 65537}) {
            const auto e = Botan::BigInt::from_u64(e_u64);
            const auto base =
               e * Botan::BigInt::random_integer(rng(), Botan::BigInt::power_of_2(127), Botan::BigInt::power_of_2(128));

            for(uint64_t r = 1; r != e_u64; ++r) {
               const auto phi_n = base + Botan::BigInt::from_u64(r);
               // Only phi_n is used here, not p or q
               const auto d = Botan::compute_rsa_secret_exponent(e, phi_n, phi_n, phi_n);
               const bool ok = d.has_value() && *d < phi_n && (e * *d) % phi_n == 1;
               if(!ok) {
                  result.test_failure(Botan::fmt("Wrong exponent for e={} phi_n mod e={}", e_u64, r));
               }
            }

            result.test_success(Botan::fmt("Every phi_n mod {}", e_u64));
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "rsa_compute_d", RSA_Compute_Exp_Test);

class DSA_ParamGen_Test final : public Text_Based_Test {
   public:
      DSA_ParamGen_Test() : Text_Based_Test("bn/dsa_gen.vec", "P,Q,Counter,Seed") {}

      Test::Result run_one_test(const std::string& header, const VarMap& vars) override {
         const std::vector<uint8_t> seed = vars.get_req_bin("Seed");
         const size_t offset = vars.get_req_sz("Counter");

         const Botan::BigInt exp_P = vars.get_req_bn("P");
         const Botan::BigInt exp_Q = vars.get_req_bn("Q");

         const std::vector<std::string> header_parts = split_on(header, ',');

         if(header_parts.size() != 2) {
            throw Test_Error("Unexpected header '" + header + "' in DSA param gen test");
         }

         const size_t p_bits = Botan::to_u32bit(header_parts[1]);
         const size_t q_bits = Botan::to_u32bit(header_parts[0]);

         Test::Result result("DSA Parameter Generation");

         try {
            Botan::BigInt gen_P;
            Botan::BigInt gen_Q;
            if(Botan::generate_dsa_primes(this->rng(), gen_P, gen_Q, p_bits, q_bits, seed, offset)) {
               result.test_bn_eq("P", gen_P, exp_P);
               result.test_bn_eq("Q", gen_Q, exp_Q);
            } else {
               result.test_failure("Seed did not generate a DSA parameter");
            }
         } catch(Botan::Lookup_Error&) {}

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "dsa_param", DSA_ParamGen_Test);

std::vector<Test::Result> test_bigint_serialization() {
   auto rng = Test::new_rng("test_bigint_serialization");

   return {
      CHECK("BigInt binary serialization",
            [](Test::Result& res) {
               Botan::BigInt a(0x1234567890ABCDEF);
               auto enc = a.serialize();
               res.test_bin_eq("BigInt::serialize", enc, "1234567890ABCDEF");

               auto enc10 = a.serialize(10);
               res.test_bin_eq("BigInt::serialize", enc10, "00001234567890ABCDEF");

               res.test_throws("BigInt::serialize rejects short output", [&]() { a.serialize(7); });
            }),

      CHECK("BigInt truncated/padded binary serialization",
            [&](Test::Result& res) {
               const Botan::BigInt a(0xFEDCBA9876543210);

               std::vector<uint8_t> enc1(a.bytes() - 1);
               a.binary_encode(enc1.data(), enc1.size());
               res.test_bin_eq("BigInt::binary_encode", enc1, "DCBA9876543210");

               std::vector<uint8_t> enc2(a.bytes() - 3);
               a.binary_encode(enc2.data(), enc2.size());
               res.test_bin_eq("BigInt::binary_encode", enc2, "9876543210");

               std::vector<uint8_t> enc3(a.bytes() + 1);
               a.binary_encode(enc3.data(), enc3.size());
               res.test_bin_eq("BigInt::binary_encode", enc3, "00FEDCBA9876543210");

               // make sure that the padding is actually written
               std::vector<uint8_t> enc4(a.bytes() + 3);
               rng->randomize(enc4);
               a.binary_encode(enc4.data(), enc4.size());
               res.test_bin_eq("BigInt::binary_encode", enc4, "000000FEDCBA9876543210");

               const Botan::BigInt b("0xFEDCBA9876543210BAADC0FFEE");

               std::vector<uint8_t> enc5(b.bytes() + 12);
               rng->randomize(enc5);
               b.binary_encode(enc5.data(), enc5.size());
               res.test_bin_eq("BigInt::binary_encode", enc5, "000000000000000000000000FEDCBA9876543210BAADC0FFEE");
            }),

      CHECK("BigInt std::array serialization",
            [](Test::Result& res) {
               const Botan::BigInt testData(0x1234567890ABCDEF);

               const auto arr32 = testData.serialize_to_array<32>();
               res.test_sz_eq("BigInt::serialize std::array size", arr32.size(), size_t{32});
               res.test_bin_eq("BigInt::serialize array compare",
                               arr32,
                               "0000000000000000000000000000000000000000000000001234567890ABCDEF");

               const auto vec32 = testData.serialize<std::vector<uint8_t>>(32);
               res.test_bin_eq("BigInt::serialize std::array matches vector",
                               std::span<const uint8_t>(arr32),
                               std::span<const uint8_t>(vec32));

               res.test_u8_eq("BigInt::serialize std::array last byte", arr32[31], uint8_t{0xEF});
               res.test_u8_eq("BigInt::serialize std::array first bytes zeroed", arr32[0], uint8_t{0x00});

               res.test_throws<Botan::Invalid_Argument>("BigInt::serialize_to_array too small", [&testData]() {
                  [[maybe_unused]] const auto arr = testData.serialize_to_array<4>();
               });

               const Botan::BigInt smallTestData = Botan::BigInt::from_u64(0xFF);
               const auto arr8 = smallTestData.serialize_to_array<8>();
               res.test_sz_eq("BigInt::serialize std::array small size", arr8.size(), size_t{8});
               res.test_u8_eq("BigInt::serialize std::array small value last byte", arr8[7], uint8_t{0xFF});
               res.test_u8_eq("BigInt::serialize std::array small value zeroed", arr8[0], uint8_t{0x00});

               const Botan::BigInt zero = Botan::BigInt::zero();
               const auto arr0 = zero.serialize_to_array<4>();
               res.test_sz_eq("BigInt::serialize std::array zero serialization size", arr0.size(), 4);
               res.test_bin_eq("BigInt::serialize std::array all zeros",
                               std::span<const uint8_t>(arr0),
                               std::vector<uint8_t>(arr0.size(), 0x00));

               const Botan::BigInt large("0xFEDCBA9876543210FEDCBA9876543210");
               const auto arr16 = large.serialize_to_array<16>();
               res.test_sz_eq("BigInt::serialize std::array large size", arr16.size(), size_t{16});
               res.test_u8_eq("BigInt::serialize std::array large first byte", arr16[0], uint8_t{0xFE});
               res.test_u8_eq("BigInt::serialize std::array large last byte", arr16[15], uint8_t{0x10});
            }),
   };
}

BOTAN_REGISTER_TEST_FN("math", "bignum_auxiliary", test_const_time_left_shift, test_bigint_serialization);

class BigInt_FromRadix_Tests final : public Text_Based_Test {
   public:
      BigInt_FromRadix_Tests() : Text_Based_Test("bn/from_radix.vec", "Input,Radix,Output") {}

      bool clear_between_callbacks() const override { return false; }

      Test::Result run_one_test(const std::string& header, const VarMap& vars) override {
         Test::Result result("BigInt from_radix_digits");

         const std::string input = vars.get_req_str("Input");
         const size_t radix = vars.get_req_sz("Radix");
         const std::string expected_output = vars.get_req_str("Output");

         if(header == "Valid") {
            const Botan::BigInt n = Botan::BigInt::from_radix_digits(input, radix);
            const auto serialized = n.serialize();
            result.test_bin_eq("from_radix_digits", serialized, expected_output);

            if(radix == 10) {
               // Decimal formatting does not include leading zeros
               const size_t first_nonzero = input.find_first_not_of('0');
               const std::string canonical = (first_nonzero == std::string::npos) ? "0" : input.substr(first_nonzero);
               const auto value = Botan::BigInt::from_bytes(vars.get_req_bin("Output"));
               result.test_str_eq("to_dec_string", value.to_dec_string(), canonical);
            }
         } else if(header == "Invalid") {
            try {
               Botan::BigInt::from_radix_digits(input, radix);
               result.test_failure("from_radix_digits should have thrown");
            } catch(const std::exception& e) {
               const std::string msg = e.what();
               result.test_is_true("exception message contains '" + expected_output + "'",
                                   msg.find(expected_output) != std::string::npos);
            }
         } else {
            result.test_failure("Unknown header " + header);
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("math", "bn_from_radix", BigInt_FromRadix_Tests);

#endif

}  // namespace

}  // namespace Botan_Tests
