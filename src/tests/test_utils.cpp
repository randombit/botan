/*
* (C) 2015,2018,2024 Jack Lloyd
* (C) 2016 Daniel Neus, Rohde & Schwarz Cybersecurity
* (C) 2017 René Korthaus, Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#include "test_arb_eq.h"
#include <botan/exceptn.h>
#include <botan/hex.h>
#include <botan/mem_ops.h>
#include <botan/rng.h>
#include <botan/strong_type.h>
#include <botan/version.h>
#include <botan/internal/algorithm_spec.h>
#include <botan/internal/bit_ops.h>
#include <botan/internal/calendar.h>
#include <botan/internal/charset.h>
#include <botan/internal/concat_util.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/fmt.h>
#include <botan/internal/hex_array.h>
#include <botan/internal/int_utils.h>
#include <botan/internal/loadstor.h>
#include <botan/internal/parsing.h>
#include <botan/internal/target_info.h>

#include <bit>
#include <limits>

#if defined(BOTAN_HAS_CPUID)
   #include <botan/internal/cpuid.h>
#endif

#if defined(BOTAN_HAS_IPV4_ADDRESS)
   #include <botan/ipv4_address.h>
#endif

#if defined(BOTAN_HAS_IPV6_ADDRESS)
   #include <botan/ipv6_address.h>
#endif

#if defined(BOTAN_HAS_POLY_DBL)
   #include <botan/internal/poly_dbl.h>
#endif

#if defined(BOTAN_HAS_UUID)
   #include <botan/uuid.h>
#endif

namespace Botan_Tests {

namespace {

class Utility_Function_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

         results.push_back(test_checked_add());
         results.push_back(test_checked_mul());
         results.push_back(test_checked_cast());
         results.push_back(test_ceil_division());
         results.push_back(test_loadstore());
         results.push_back(test_loadstore_ambiguity());
         results.push_back(test_loadstore_fallback());
         results.push_back(test_loadstore_constexpr());
         results.push_back(test_xor_buf());
         return Botan::concat(results, test_copy_out_be_le());
      }

   private:
      Test::Result test_checked_add() {
         Test::Result result("checked_add");

         const size_t large = static_cast<size_t>(-5);
         const size_t zero = 0;

         for(int si = -15; si != 15; ++si) {
            const size_t i = static_cast<size_t>(si);
            auto sum1 = Botan::checked_add<size_t>(i, zero, zero, zero, large);
            const auto sum2 = Botan::checked_add<size_t>(large, zero, zero, zero, i);

            result.test_is_true("checked_add looks at all args", sum1 == sum2);

            if(i < 5) {
               result.test_sz_eq("checked_add worked", sum1.value(), i + large);
            } else {
               result.test_is_true("checked_add did not return a result", !sum1.has_value());
            }
         }

         auto& rng = Test::rng();

         for(size_t i = 0; i != 100; ++i) {
            const uint16_t x = Botan::make_uint16(rng.next_byte(), rng.next_byte());
            const uint16_t y = Botan::make_uint16(rng.next_byte(), rng.next_byte());

            const uint32_t ref = static_cast<uint32_t>(x) + y;

            if(auto z = Botan::checked_add(x, y)) {
               result.test_u32_eq("checked_add adds", static_cast<uint32_t>(z.value()), ref);
            } else {
               result.test_is_true("checked_add checks", (ref >> 16) > 0);
            }
         }

         return result;
      }

      Test::Result test_xor_buf() {
         Test::Result result("xor_buf");

         auto& rng = Test::rng();

         for(size_t len = 0; len != 100; ++len) {
            const auto x = rng.random_vec<std::vector<uint8_t>>(len);
            const auto y = rng.random_vec<std::vector<uint8_t>>(len);

            std::vector<uint8_t> expected(len);
            for(size_t i = 0; i != len; ++i) {
               expected[i] = x[i] ^ y[i];
            }

            std::vector<uint8_t> z(len);
            Botan::xor_buf(z, x, y);
            result.test_bin_eq("xor_buf with two inputs", z, expected);

            auto in_place = x;
            Botan::xor_buf(in_place, y);
            result.test_bin_eq("xor_buf in place", in_place, expected);
         }

         return result;
      }

      Test::Result test_checked_mul() {
         Test::Result result("checked_mul");

         auto& rng = Test::rng();

         for(size_t i = 0; i != 100; ++i) {
            const uint16_t x = Botan::make_uint16(rng.next_byte(), rng.next_byte());
            const uint16_t y = Botan::make_uint16(rng.next_byte(), rng.next_byte());

            const uint32_t ref = static_cast<uint32_t>(x) * y;

            if(auto z = Botan::checked_mul(x, y)) {
               result.test_u32_eq("checked_mul multiplies", static_cast<uint32_t>(z.value()), ref);
            } else {
               result.test_is_true("checked_mul checks", (ref >> 16) > 0);
            }
         }

         return result;
      }

      Test::Result test_checked_cast() {
         Test::Result result("checked_cast");

         const uint32_t large = static_cast<uint32_t>(-1);
         const uint32_t is_16_bits = 0x8123;
         const uint32_t is_8_bits = 0x89;

         result.test_throws("checked_cast checks", [&] { Botan::checked_cast_to<uint16_t>(large); });
         result.test_throws("checked_cast checks", [&] { Botan::checked_cast_to<uint8_t>(large); });

         result.test_u32_eq("checked_cast converts", Botan::checked_cast_to<uint32_t>(large), large);
         result.test_u16_eq("checked_cast converts", Botan::checked_cast_to<uint16_t>(is_16_bits), 0x8123);
         result.test_u8_eq("checked_cast converts", Botan::checked_cast_to<uint8_t>(is_8_bits), 0x89);

         return result;
      }

      Test::Result test_ceil_division() {
         Test::Result result("Util ceil_division");

         for(size_t a = 0; a != 1000; ++a) {
            for(size_t b = 1; b != 70; ++b) {
               const size_t q = Botan::ceil_division(a, b);
               result.test_is_true("q*b >= a", q * b >= a);
               result.test_is_true("(q-1)*b < a", q == 0 || (q - 1) * b < a);
            }
         }

         // These would wrap if the computation added b - 1 to a
         const size_t max = std::numeric_limits<size_t>::max();
         result.test_sz_eq("ceil_division(max, 1)", Botan::ceil_division(max, size_t(1)), max);
         result.test_sz_eq("ceil_division(max, 2)", Botan::ceil_division(max, size_t(2)), max / 2 + 1);
         result.test_sz_eq("ceil_division(max - 1, 2)", Botan::ceil_division(max - 1, size_t(2)), max / 2);
         result.test_sz_eq("ceil_division(max, max - 1)", Botan::ceil_division(max, max - 1), 2);
         result.test_sz_eq("ceil_division(max, max)", Botan::ceil_division(max, max), 1);

         // (bits + 7) / 8 would wrap to 0 for the last two
         result.test_sz_eq("ceil_tobytes(max - 7)", Botan::ceil_tobytes(max - 7), max / 8);
         result.test_sz_eq("ceil_tobytes(max - 6)", Botan::ceil_tobytes(max - 6), max / 8 + 1);
         result.test_sz_eq("ceil_tobytes(max)", Botan::ceil_tobytes(max), max / 8 + 1);

         return result;
      }

      using TestInt64 = Botan::Strong<uint64_t, struct TestInt64_>;
      using TestInt32 = Botan::Strong<uint32_t, struct TestInt64_>;
      using TestVectorSink = Botan::Strong<std::vector<uint8_t>, struct TestVectorSink_>;

      enum class TestEnum64 : uint64_t {
         _1 = 0x1234567890ABCDEF,
         _2 = 0xEFCDAB9078563412,
      };

      enum class TestEnum32 : uint32_t {
         _1 = 0x12345678,
         _2 = 0x78563412,
      };

      static Test::Result test_loadstore() {
         Test::Result result("Util load/store");

         const std::vector<uint8_t> membuf = Botan::hex_decode("00112233445566778899AABBCCDDEEFF");
         const uint8_t* mem = membuf.data();

         const uint16_t in16 = 0x1234;
         const uint32_t in32 = 0xA0B0C0D0;
         const uint64_t in64 = 0xABCDEF0123456789;

         result.test_u8_eq(Botan::get_byte<0>(in32), 0xA0);
         result.test_u8_eq(Botan::get_byte<1>(in32), 0xB0);
         result.test_u8_eq(Botan::get_byte<2>(in32), 0xC0);
         result.test_u8_eq(Botan::get_byte<3>(in32), 0xD0);

         result.test_u16_eq(Botan::make_uint16(0xAA, 0xBB), 0xAABB);
         result.test_u32_eq(Botan::make_uint32(0x01, 0x02, 0x03, 0x04), 0x01020304);

         result.test_u16_eq(Botan::load_be<uint16_t>(mem, 0), 0x0011);
         result.test_u16_eq(Botan::load_be<uint16_t>(mem, 1), 0x2233);
         result.test_u16_eq(Botan::load_be<uint16_t>(mem, 2), 0x4455);
         result.test_u16_eq(Botan::load_be<uint16_t>(mem, 3), 0x6677);

         result.test_u16_eq(Botan::load_le<uint16_t>(mem, 0), 0x1100);
         result.test_u16_eq(Botan::load_le<uint16_t>(mem, 1), 0x3322);
         result.test_u16_eq(Botan::load_le<uint16_t>(mem, 2), 0x5544);
         result.test_u16_eq(Botan::load_le<uint16_t>(mem, 3), 0x7766);

         result.test_u32_eq(Botan::load_be<uint32_t>(mem, 0), 0x00112233);
         result.test_u32_eq(Botan::load_be<uint32_t>(mem, 1), 0x44556677);
         result.test_u32_eq(Botan::load_be<uint32_t>(mem, 2), 0x8899AABB);
         result.test_u32_eq(Botan::load_be<uint32_t>(mem, 3), 0xCCDDEEFF);

         result.test_u32_eq(Botan::load_le<uint32_t>(mem, 0), 0x33221100);
         result.test_u32_eq(Botan::load_le<uint32_t>(mem, 1), 0x77665544);
         result.test_u32_eq(Botan::load_le<uint32_t>(mem, 2), 0xBBAA9988);
         result.test_u32_eq(Botan::load_le<uint32_t>(mem, 3), 0xFFEEDDCC);

         result.test_u64_eq(Botan::load_be<uint64_t>(mem, 0), 0x0011223344556677);
         result.test_u64_eq(Botan::load_be<uint64_t>(mem, 1), 0x8899AABBCCDDEEFF);

         result.test_u64_eq(Botan::load_le<uint64_t>(mem, 0), 0x7766554433221100);
         result.test_u64_eq(Botan::load_le<uint64_t>(mem, 1), 0xFFEEDDCCBBAA9988);

         // Check misaligned loads:
         result.test_u16_eq(Botan::load_be<uint16_t>(mem + 1, 0), 0x1122);
         result.test_u16_eq(Botan::load_le<uint16_t>(mem + 3, 0), 0x4433);

         result.test_u32_eq(Botan::load_be<uint32_t>(mem + 1, 1), 0x55667788);
         result.test_u32_eq(Botan::load_le<uint32_t>(mem + 3, 1), 0xAA998877);

         result.test_u64_eq(Botan::load_be<uint64_t>(mem + 1, 0), 0x1122334455667788);
         result.test_u64_eq(Botan::load_le<uint64_t>(mem + 7, 0), 0xEEDDCCBBAA998877);
         result.test_u64_eq(Botan::load_le<uint64_t>(mem + 5, 0), 0xCCBBAA9988776655);

         uint8_t outbuf[16] = {0};

         for(size_t offset = 0; offset != 7; ++offset) {
            uint8_t* out = outbuf + offset;  // NOLINT(*-const-correctness) clang-tidy bug

            Botan::store_be(in16, out);
            result.test_u8_eq(out[0], 0x12);
            result.test_u8_eq(out[1], 0x34);

            Botan::store_le(in16, out);
            result.test_u8_eq(out[0], 0x34);
            result.test_u8_eq(out[1], 0x12);

            Botan::store_be(in32, out);
            result.test_u8_eq(out[0], 0xA0);
            result.test_u8_eq(out[1], 0xB0);
            result.test_u8_eq(out[2], 0xC0);
            result.test_u8_eq(out[3], 0xD0);

            Botan::store_le(in32, out);
            result.test_u8_eq(out[0], 0xD0);
            result.test_u8_eq(out[1], 0xC0);
            result.test_u8_eq(out[2], 0xB0);
            result.test_u8_eq(out[3], 0xA0);

            Botan::store_be(in64, out);
            result.test_u8_eq(out[0], 0xAB);
            result.test_u8_eq(out[1], 0xCD);
            result.test_u8_eq(out[2], 0xEF);
            result.test_u8_eq(out[3], 0x01);
            result.test_u8_eq(out[4], 0x23);
            result.test_u8_eq(out[5], 0x45);
            result.test_u8_eq(out[6], 0x67);
            result.test_u8_eq(out[7], 0x89);

            Botan::store_le(in64, out);
            result.test_u8_eq(out[0], 0x89);
            result.test_u8_eq(out[1], 0x67);
            result.test_u8_eq(out[2], 0x45);
            result.test_u8_eq(out[3], 0x23);
            result.test_u8_eq(out[4], 0x01);
            result.test_u8_eq(out[5], 0xEF);
            result.test_u8_eq(out[6], 0xCD);
            result.test_u8_eq(out[7], 0xAB);
         }

         std::array<uint8_t, 8> outarr{};
         uint16_t i0 = 0;
         uint16_t i1 = 0;
         uint16_t i2 = 0;
         uint16_t i3 = 0;
         Botan::store_be(in64, outarr);

         Botan::load_be(outarr, i0, i1, i2, i3);
         result.test_u16_eq(i0, 0xABCD);
         result.test_u16_eq(i1, 0xEF01);
         result.test_u16_eq(i2, 0x2345);
         result.test_u16_eq(i3, 0x6789);

         Botan::load_le(std::span{outarr}.first<6>(), i0, i1, i2);
         result.test_u16_eq(i0, 0xCDAB);
         result.test_u16_eq(i1, 0x01EF);
         result.test_u16_eq(i2, 0x4523);
         result.test_u16_eq(i3, 0x6789);  // remains unchanged

         Botan::store_le(in64, outarr);

         Botan::load_le(outarr, i0, i1, i2, i3);
         result.test_u16_eq(i0, 0x6789);
         result.test_u16_eq(i1, 0x2345);
         result.test_u16_eq(i2, 0xEF01);
         result.test_u16_eq(i3, 0xABCD);

         Botan::load_be(std::span{outarr}.first<6>(), i0, i1, i2);
         result.test_u16_eq(i0, 0x8967);
         result.test_u16_eq(i1, 0x4523);
         result.test_u16_eq(i2, 0x01EF);
         result.test_u16_eq(i3, 0xABCD);  // remains unchanged

         i0 = 0xAA11;
         i1 = 0xBB22;
         i2 = 0xCC33;
         i3 = 0xDD44;
         Botan::store_be(outarr, i0, i1, i2, i3);
         result.test_bin_eq("store_be", outarr, "AA11BB22CC33DD44");
         std::vector<uint8_t> outvec(8);
         Botan::store_be(outvec, i0, i1, i2, i3);
         result.test_bin_eq("store_be", outvec, "AA11BB22CC33DD44");

         Botan::store_le(outarr, i0, i1, i2, i3);
         result.test_bin_eq("store_le(arr)", outarr, "11AA22BB33CC44DD");
         Botan::store_le(outvec, i0, i1, i2, i3);
         result.test_bin_eq("store_le", outvec, "11AA22BB33CC44DD");

#if !defined(BOTAN_TERMINATE_ON_ASSERTS)
         std::vector<uint8_t> sink56bits(7);
         std::vector<uint8_t> sink72bits(9);
         result.test_throws("store_le with a buffer that is too small",
                            [&] { Botan::store_le(sink56bits, i0, i1, i2, i3); });
         result.test_throws("store_le with a buffer that is too big",
                            [&] { Botan::store_le(sink72bits, i0, i1, i2, i3); });
         result.test_throws("store_be with a buffer that is too small",
                            [&] { Botan::store_be(sink56bits, i0, i1, i2, i3); });
         result.test_throws("store_be with a buffer that is too big",
                            [&] { Botan::store_be(sink72bits, i0, i1, i2, i3); });
#endif

         // can store multiple values straight into a collection
         auto out64_array_be = Botan::store_be(i0, i1, i2, i3);
         auto out64_vec_be = Botan::store_be<std::vector<uint8_t>>(i0, i1, i2, i3);
         auto out64_strong_be = Botan::store_be<TestVectorSink>(i0, i1, i2, i3);
         result.test_bin_eq("store_be(arr)", out64_array_be, "AA11BB22CC33DD44");
         result.test_bin_eq("store_be(vec)", out64_vec_be, "AA11BB22CC33DD44");
         result.test_bin_eq("store_be(strong)", out64_strong_be, "AA11BB22CC33DD44");
         auto out64_array_le = Botan::store_le(i0, i1, i2, i3);
         auto out64_vec_le = Botan::store_le<std::vector<uint8_t>>(i0, i1, i2, i3);
         auto out64_strong_le = Botan::store_le<TestVectorSink>(i0, i1, i2, i3);
         result.test_bin_eq("store_le(arr)", out64_array_le, "11AA22BB33CC44DD");
         result.test_bin_eq("store_le(vec)", out64_vec_le, "11AA22BB33CC44DD");
         result.test_bin_eq("store_le(strong)", out64_strong_le, "11AA22BB33CC44DD");

         result.test_u16_eq(in16, Botan::load_be(Botan::store_be(in16)));
         result.test_u32_eq(in32, Botan::load_be(Botan::store_be(in32)));
         result.test_u64_eq(in64, Botan::load_be(Botan::store_be(in64)));

         result.test_u16_eq(in16, Botan::load_le(Botan::store_le(in16)));
         result.test_u32_eq(in32, Botan::load_le(Botan::store_le(in32)));
         result.test_u64_eq(in64, Botan::load_le(Botan::store_le(in64)));

         // Test that the runtime detects incompatible range sizes
#if !defined(BOTAN_TERMINATE_ON_ASSERTS)
         std::vector<uint16_t> too_big16(4);
         std::vector<uint16_t> too_small16(1);
         result.test_throws("load_le with incompatible buffers",
                            [&] { Botan::load_le(too_big16, Botan::hex_decode("BAADB00B")); });
         result.test_throws("load_le with incompatible buffers",
                            [&] { Botan::load_le(too_small16, Botan::hex_decode("BAADB00B")); });
         result.test_throws("load_be with incompatible buffers",
                            [&] { Botan::load_be(too_big16, Botan::hex_decode("BAADB00B")); });
         result.test_throws("load_be with incompatible buffers",
                            [&] { Botan::load_be(too_small16, Botan::hex_decode("BAADB00B")); });

         std::vector<uint8_t> too_big8(4);
         std::vector<uint8_t> too_small8(1);
         result.test_throws("store_le with incompatible buffers",
                            [&] { Botan::store_le(too_big8, std::array<uint16_t, 1>{}); });
         result.test_throws("store_le with incompatible buffers",
                            [&] { Botan::store_le(too_small8, std::array<uint16_t, 1>{}); });
         result.test_throws("store_be with incompatible buffers",
                            [&] { Botan::store_be(too_big8, std::array<uint16_t, 1>{}); });
         result.test_throws("store_be with incompatible buffers",
                            [&] { Botan::store_be(too_small8, std::array<uint16_t, 1>{}); });
#endif

         // Test store of entire ranges
         const std::array<uint16_t, 2> in16_array = {0x0A0B, 0x0C0D};
         result.test_bin_eq("store_be(vec)", Botan::store_be<std::vector<uint8_t>>(in16_array), "0A0B0C0D");
         result.test_bin_eq("store_le(vec)", Botan::store_le<std::vector<uint8_t>>(in16_array), "0B0A0D0C");

         const std::vector<uint16_t> in16_vector = {0x0A0B, 0x0C0D};
         result.test_bin_eq("store_be(vec)", Botan::store_be<std::vector<uint8_t>>(in16_vector), "0A0B0C0D");
         result.test_bin_eq("store_le(vec)", Botan::store_le<std::vector<uint8_t>>(in16_vector), "0B0A0D0C");

         std::array<uint8_t, 4> out_array{};
         Botan::store_be(out_array, in16_array);
         result.test_bin_eq("store_be(arr)", out_array, "0A0B0C0D");
         Botan::store_le(out_array, in16_array);
         result.test_bin_eq("store_le(arr)", out_array, "0B0A0D0C");

         const auto be_inferred = Botan::store_be(in16_array);
         result.test_bin_eq("store_be(arr)", be_inferred, "0A0B0C0D");
         const auto le_inferred = Botan::store_le(in16_array);
         result.test_bin_eq("store_le(arr)", le_inferred, "0B0A0D0C");

         // Test load of entire ranges
         const auto in_buffer = Botan::hex_decode("AABBCCDD");
         auto out16_array_be = Botan::load_be<std::array<uint16_t, 2>>(in_buffer);
         result.test_u16_eq(out16_array_be[0], 0xAABB);
         result.test_u16_eq(out16_array_be[1], 0xCCDD);
         auto out16_vec_be = Botan::load_be<std::vector<uint16_t>>(in_buffer);
         result.test_sz_eq("be-vector has expected size", out16_vec_be.size(), 2);
         result.test_u16_eq(out16_vec_be[0], 0xAABB);
         result.test_u16_eq(out16_vec_be[1], 0xCCDD);

         auto out16_array_le = Botan::load_le<std::array<uint16_t, 2>>(in_buffer);
         result.test_u16_eq(out16_array_le[0], 0xBBAA);
         result.test_u16_eq(out16_array_le[1], 0xDDCC);
         auto out16_vec_le = Botan::load_le<Botan::secure_vector<uint16_t>>(in_buffer);
         result.test_sz_eq("le-vector has expected size", out16_vec_be.size(), 2);
         result.test_u16_eq(out16_vec_le[0], 0xBBAA);
         result.test_u16_eq(out16_vec_le[1], 0xDDCC);

         // Test loading/storing of strong type integers
         const TestInt64 in64_strong{0xABCDEF0123456789};
         const TestInt32 in32_strong{0xABCDEF01};

         result.test_bin_eq(
            "store_be(u64,strong)", Botan::store_be<std::vector<uint8_t>>(in64_strong), "ABCDEF0123456789");
         result.test_bin_eq(
            "store_le(u64,strong)", Botan::store_le<std::vector<uint8_t>>(in64_strong), "8967452301EFCDAB");
         result.test_bin_eq("store_be(u32,strong)", Botan::store_be<std::vector<uint8_t>>(in32_strong), "ABCDEF01");
         result.test_bin_eq("store_le(u32,strong)", Botan::store_le<std::vector<uint8_t>>(in32_strong), "01EFCDAB");

         test_arb_eq(
            result, "load_be(strong64)", Botan::load_be<TestInt64>(Botan::hex_decode("ABCDEF0123456789")), in64_strong);
         test_arb_eq(
            result, "load_le(strong64)", Botan::load_le<TestInt64>(Botan::hex_decode("8967452301EFCDAB")), in64_strong);
         test_arb_eq(
            result, "load_be(strong32)", Botan::load_be<TestInt32>(Botan::hex_decode("ABCDEF01")), in32_strong);
         test_arb_eq(
            result, "load_le(strong32)", Botan::load_le<TestInt32>(Botan::hex_decode("01EFCDAB")), in32_strong);

         const std::vector<TestInt64> some_in64_strongs{TestInt64{0xABCDEF0123456789}, TestInt64{0x0123456789ABCDEF}};
         result.test_bin_eq("store_be(vector,strong)",
                            Botan::store_be<std::vector<uint8_t>>(some_in64_strongs),
                            "ABCDEF01234567890123456789ABCDEF");
         result.test_bin_eq("store_le(vector,strong)",
                            Botan::store_le<std::vector<uint8_t>>(some_in64_strongs),
                            "8967452301EFCDABEFCDAB8967452301");

         const auto in64_strongs_le =
            Botan::load_le<std::array<TestInt64, 2>>(Botan::hex_decode("8967452301EFCDABEFCDAB8967452301"));
         test_arb_eq(result, "load_le(strong arr)", in64_strongs_le[0], TestInt64{0xABCDEF0123456789});
         test_arb_eq(result, "load_le(strong arr)", in64_strongs_le[1], TestInt64{0x0123456789ABCDEF});

         const auto in64_strongs_be =
            Botan::load_be<std::vector<TestInt64>>(Botan::hex_decode("ABCDEF01234567890123456789ABCDEF"));
         test_arb_eq(result, "load_be(strong arr)", in64_strongs_be[0], TestInt64{0xABCDEF0123456789});
         test_arb_eq(result, "load_be(strong arr)", in64_strongs_be[1], TestInt64{0x0123456789ABCDEF});

         // Test loading/storing of enum types with different endianness
         const auto in64_enum_le = Botan::load_le<TestEnum64>(Botan::hex_decode("1234567890ABCDEF"));
         result.test_enum_eq("load_le(enum64)", in64_enum_le, TestEnum64::_2);
         const auto in64_enum_be = Botan::load_be<TestEnum64>(Botan::hex_decode("1234567890ABCDEF"));
         result.test_enum_eq("load_be(enum64)", in64_enum_be, TestEnum64::_1);
         result.test_bin_eq(
            "store_be(enum64)", Botan::store_le<std::vector<uint8_t>>(TestEnum64::_1), "EFCDAB9078563412");
         result.test_bin_eq("store_be(enum64)", Botan::store_be(TestEnum64::_2), "EFCDAB9078563412");

         const auto in32_enum_le = Botan::load_le<TestEnum32>(Botan::hex_decode("78563412"));
         result.test_enum_eq("load_le(enum32)", in32_enum_le, TestEnum32::_1);
         const auto in32_enum_be = Botan::load_be<TestEnum32>(Botan::hex_decode("78563412"));
         result.test_enum_eq("load_be(enum32)", in32_enum_be, TestEnum32::_2);
         result.test_bin_eq("store_le(enum32)", Botan::store_le<std::vector<uint8_t>>(TestEnum32::_1), "78563412");
         result.test_bin_eq("store_be(enum32)", Botan::store_be(TestEnum32::_2), "78563412");

         return result;
      }

      template <std::unsigned_integral T>
      static T fb_load_be(std::array<const uint8_t, sizeof(T)> in) {
         return Botan::detail::fallback_load_any<std::endian::big, T>(in);
      }

      template <std::unsigned_integral T>
      static T fb_load_le(std::array<const uint8_t, sizeof(T)> in) {
         return Botan::detail::fallback_load_any<std::endian::little, T>(in);
      }

      template <std::unsigned_integral T>
      static decltype(auto) fb_store_be(const T in) {
         std::array<uint8_t, sizeof(T)> out{};
         Botan::detail::fallback_store_any<std::endian::big, T>(in, out);
         return out;
      }

      template <std::unsigned_integral T>
      static decltype(auto) fb_store_le(const T in) {
         std::array<uint8_t, sizeof(T)> out{};
         Botan::detail::fallback_store_any<std::endian::little, T>(in, out);
         return out;
      }

      static Test::Result test_loadstore_ambiguity() {
         // This is a regression test for a (probable) compiler bug in Xcode 15
         // where it would fail to compile the load/store functions for size_t
         //
         // It seems that this platform defines uint64_t as "unsigned long long"
         // and size_t as "unsigned long". Both are 64-bits but the compiler
         // was unable to disambiguate the two in reverse_bytes in bswap.h

         const uint32_t in32 = 0x01234567;
         const uint64_t in64 = 0x0123456789ABCDEF;
         const size_t inszt = 0x87654321;

         Test::Result result("Util load/store ambiguity");
         const auto out_be_32 = Botan::store_be(in32);
         const auto out_le_32 = Botan::store_le(in32);
         const auto out_be_64 = Botan::store_be(in64);
         const auto out_le_64 = Botan::store_le(in64);
         const auto out_be_szt = Botan::store_be(inszt);
         const auto out_le_szt = Botan::store_le(inszt);

         result.test_u32_eq("be 32", Botan::load_be<uint32_t>(out_be_32), in32);
         result.test_u32_eq("le 32", Botan::load_le<uint32_t>(out_le_32), in32);
         result.test_u64_eq("be 64", Botan::load_be<uint64_t>(out_be_64), in64);
         result.test_u64_eq("le 64", Botan::load_le<uint64_t>(out_le_64), in64);
         result.test_sz_eq("be sz", Botan::load_be<size_t>(out_be_szt), inszt);
         result.test_sz_eq("le sz", Botan::load_le<size_t>(out_le_szt), inszt);

         return result;
      }

      static Test::Result test_loadstore_fallback() {
         // The fallback implementation is only used if we don't know the
         // endianness of the target at compile time. This makes sure that the
         // fallback implementation is correct. On all typical platforms it
         // won't be called in production.
         Test::Result result("Util load/store fallback");

         result.test_u16_eq("lLE 16", fb_load_le<uint16_t>({1, 2}), 0x0201);
         result.test_u32_eq("lLE 32", fb_load_le<uint32_t>({1, 2, 3, 4}), 0x04030201);
         result.test_u64_eq("lLE 64", fb_load_le<uint64_t>({1, 2, 3, 4, 5, 6, 7, 8}), 0x0807060504030201);

         result.test_u16_eq("lBE 16", fb_load_be<uint16_t>({1, 2}), 0x0102);
         result.test_u32_eq("lBE 32", fb_load_be<uint32_t>({1, 2, 3, 4}), 0x01020304);
         result.test_u64_eq("lBE 64", fb_load_be<uint64_t>({1, 2, 3, 4, 5, 6, 7, 8}), 0x0102030405060708);

         result.test_bin_eq("sLE 16", fb_store_le<uint16_t>(0x0201), "0102");
         result.test_bin_eq("sLE 32", fb_store_le<uint32_t>(0x04030201), "01020304");
         result.test_bin_eq("sLE 64", fb_store_le<uint64_t>(0x0807060504030201), "0102030405060708");

         result.test_bin_eq("sBE 16", fb_store_be<uint16_t>(0x0102), "0102");
         result.test_bin_eq("sBE 32", fb_store_be<uint32_t>(0x01020304), "01020304");
         result.test_bin_eq("sBE 64", fb_store_be<uint64_t>(0x0102030405060708), "0102030405060708");

         return result;
      }

      static Test::Result test_loadstore_constexpr() {
         Test::Result result("Util load/store constexpr");

         constexpr uint16_t in16 = 0x1234;
         constexpr uint32_t in32 = 0xA0B0C0D0;
         constexpr uint64_t in64 = 0xABCDEF0123456789;

         // clang-format off
         constexpr std::array<uint8_t, 16> cex_mem = {
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
         };
         // clang-format on

         // get_byte<> w/ 16bit
         constexpr auto cex_byte_16_0 = Botan::get_byte<0>(in16);
         result.test_u8_eq(cex_byte_16_0, 0x12);
         constexpr auto cex_byte_16_1 = Botan::get_byte<1>(in16);
         result.test_u8_eq(cex_byte_16_1, 0x34);

         // get_byte<> w/ 32bit
         constexpr auto cex_byte_32_0 = Botan::get_byte<0>(in32);
         result.test_u8_eq(cex_byte_32_0, 0xA0);
         constexpr auto cex_byte_32_1 = Botan::get_byte<1>(in32);
         result.test_u8_eq(cex_byte_32_1, 0xB0);
         constexpr auto cex_byte_32_2 = Botan::get_byte<2>(in32);
         result.test_u8_eq(cex_byte_32_2, 0xC0);
         constexpr auto cex_byte_32_3 = Botan::get_byte<3>(in32);
         result.test_u8_eq(cex_byte_32_3, 0xD0);

         // get_byte<> w/ 64bit
         constexpr auto cex_byte_64_0 = Botan::get_byte<0>(in64);
         result.test_u8_eq(cex_byte_64_0, 0xAB);
         constexpr auto cex_byte_64_1 = Botan::get_byte<1>(in64);
         result.test_u8_eq(cex_byte_64_1, 0xCD);
         constexpr auto cex_byte_64_2 = Botan::get_byte<2>(in64);
         result.test_u8_eq(cex_byte_64_2, 0xEF);
         constexpr auto cex_byte_64_3 = Botan::get_byte<3>(in64);
         result.test_u8_eq(cex_byte_64_3, 0x01);
         constexpr auto cex_byte_64_4 = Botan::get_byte<4>(in64);
         result.test_u8_eq(cex_byte_64_4, 0x23);
         constexpr auto cex_byte_64_5 = Botan::get_byte<5>(in64);
         result.test_u8_eq(cex_byte_64_5, 0x45);
         constexpr auto cex_byte_64_6 = Botan::get_byte<6>(in64);
         result.test_u8_eq(cex_byte_64_6, 0x67);
         constexpr auto cex_byte_64_7 = Botan::get_byte<7>(in64);
         result.test_u8_eq(cex_byte_64_7, 0x89);

         // make_uintXX()
         constexpr auto cex_uint16_t = Botan::make_uint16(0x12, 0x34);
         result.test_u16_eq(cex_uint16_t, in16);
         constexpr auto cex_uint32_t = Botan::make_uint32(0xA0, 0xB0, 0xC0, 0xD0);
         result.test_u32_eq(cex_uint32_t, in32);
         constexpr auto cex_uint64_t = Botan::make_uint64(0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89);
         result.test_u64_eq(cex_uint64_t, in64);

         // store_le/be with a single integer
         constexpr std::array<uint8_t, 2> cex_store_le16 = Botan::store_le(in16);
         result.test_bin_eq("store_le(u16 arr)", cex_store_le16, "3412");
         constexpr std::array<uint8_t, 4> cex_store_le32 = Botan::store_le(in32);
         result.test_bin_eq("store_le(u32 arr)", cex_store_le32, "D0C0B0A0");
         constexpr std::array<uint8_t, 8> cex_store_le64 = Botan::store_le(in64);
         result.test_bin_eq("store_le(u32,arr)", cex_store_le64, "8967452301EFCDAB");

         constexpr std::array<uint8_t, 2> cex_store_be16 = Botan::store_be(in16);
         result.test_bin_eq("store_be(u16 arr)", cex_store_be16, "1234");
         constexpr std::array<uint8_t, 4> cex_store_be32 = Botan::store_be(in32);
         result.test_bin_eq("store_be(u32 arr)", cex_store_be32, "A0B0C0D0");
         constexpr std::array<uint8_t, 8> cex_store_be64 = Botan::store_be(in64);
         result.test_bin_eq("store_be(u64 arr)", cex_store_be64, "ABCDEF0123456789");

         // store_le/be with multiple integers, both as a parameter pack and a range (std::array for constexpr)
         constexpr std::array<uint8_t, 16> cex_store_le16s =
            Botan::store_le(in16, in16, in16, in16, in16, in16, in16, in16);
         constexpr std::array<uint8_t, 16> cex_store_le16s2 =
            Botan::store_le(std::array{in16, in16, in16, in16, in16, in16, in16, in16});
         result.test_bin_eq("store_le", cex_store_le16s, "34123412341234123412341234123412");
         result.test_bin_eq("cex_store_le16s", cex_store_le16s, cex_store_le16s2);
         constexpr std::array<uint8_t, 16> cex_store_le32s = Botan::store_le(in32, in32, in32, in32);
         constexpr std::array<uint8_t, 16> cex_store_le32s2 = Botan::store_le(std::array{in32, in32, in32, in32});
         result.test_bin_eq("cex_store_le32s", cex_store_le32s, "D0C0B0A0D0C0B0A0D0C0B0A0D0C0B0A0");
         result.test_bin_eq("cex_store_le32s2", cex_store_le32s, cex_store_le32s2);
         constexpr std::array<uint8_t, 16> cex_store_le64s = Botan::store_le(in64, in64);
         constexpr std::array<uint8_t, 16> cex_store_le64s2 = Botan::store_le(std::array{in64, in64});
         result.test_bin_eq("cex_store_le64s", cex_store_le64s, "8967452301EFCDAB8967452301EFCDAB");
         result.test_bin_eq("cex_store_le64s2", cex_store_le64s, cex_store_le64s2);

         constexpr std::array<uint8_t, 16> cex_store_be16s =
            Botan::store_be(in16, in16, in16, in16, in16, in16, in16, in16);
         constexpr std::array<uint8_t, 16> cex_store_be16s2 =
            Botan::store_be(std::array{in16, in16, in16, in16, in16, in16, in16, in16});
         result.test_bin_eq("cex_store_be16s", cex_store_be16s, "12341234123412341234123412341234");
         result.test_bin_eq("cex_store_be16s2", cex_store_be16s, cex_store_be16s2);
         constexpr std::array<uint8_t, 16> cex_store_be32s = Botan::store_be(in32, in32, in32, in32);
         constexpr std::array<uint8_t, 16> cex_store_be32s2 = Botan::store_be(std::array{in32, in32, in32, in32});
         result.test_bin_eq("cex_store_be32s", cex_store_be32s, "A0B0C0D0A0B0C0D0A0B0C0D0A0B0C0D0");
         result.test_bin_eq("cex_store_be32s2", cex_store_be32s, cex_store_be32s2);
         constexpr std::array<uint8_t, 16> cex_store_be64s = Botan::store_be(in64, in64);
         constexpr std::array<uint8_t, 16> cex_store_be64s2 = Botan::store_be(std::array{in64, in64});
         result.test_bin_eq("cex_store_be64s", cex_store_be64s, "ABCDEF0123456789ABCDEF0123456789");
         result.test_bin_eq("cex_store_be64s2", cex_store_be64s, cex_store_be64s2);

         // load_le/be a single integer
         constexpr uint16_t cex_load_le16 = Botan::load_le<uint16_t>(cex_store_le16);
         result.test_u16_eq(cex_load_le16, in16);
         constexpr uint32_t cex_load_le32 = Botan::load_le<uint32_t>(cex_store_le32);
         result.test_u32_eq(cex_load_le32, in32);
         constexpr uint64_t cex_load_le64 = Botan::load_le<uint64_t>(cex_store_le64);
         result.test_u64_eq(cex_load_le64, in64);

         constexpr uint16_t cex_load_be16 = Botan::load_be<uint16_t>(cex_store_be16);
         result.test_u16_eq(cex_load_be16, in16);
         constexpr uint32_t cex_load_be32 = Botan::load_be<uint32_t>(cex_store_be32);
         result.test_u32_eq(cex_load_be32, in32);
         constexpr uint64_t cex_load_be64 = Botan::load_be<uint64_t>(cex_store_be64);
         result.test_u64_eq(cex_load_be64, in64);

         // load_le/be multiple integers into a std::array for constexpr
         constexpr auto cex_load_le16s = Botan::load_le<std::array<uint16_t, cex_mem.size() / 2>>(cex_mem);
         test_arb_eq(result,
                     "constexpr load_le(u16)",
                     cex_load_le16s,
                     {0x1100, 0x3322, 0x5544, 0x7766, 0x9988, 0xBBAA, 0xDDCC, 0xFFEE});
         constexpr auto cex_load_le32s = Botan::load_le<std::array<uint32_t, cex_mem.size() / 4>>(cex_mem);
         test_arb_eq(
            result, "constexpr load_le(u32)", cex_load_le32s, {0x33221100, 0x77665544, 0xBBAA9988, 0xFFEEDDCC});
         constexpr auto cex_load_le64s = Botan::load_le<std::array<uint64_t, cex_mem.size() / 8>>(cex_mem);
         test_arb_eq(result, "constexpr load_le(u64)", cex_load_le64s, {0x7766554433221100, 0xFFEEDDCCBBAA9988});

         constexpr auto cex_load_be16s = Botan::load_be<std::array<uint16_t, cex_mem.size() / 2>>(cex_mem);
         test_arb_eq(result,
                     "constexpr load_be(u16)",
                     cex_load_be16s,
                     {0x0011, 0x2233, 0x4455, 0x6677, 0x8899, 0xAABB, 0xCCDD, 0xEEFF});
         constexpr auto cex_load_be32s = Botan::load_be<std::array<uint32_t, cex_mem.size() / 4>>(cex_mem);
         test_arb_eq(
            result, "constexpr load_be(u32)", cex_load_be32s, {0x00112233, 0x44556677, 0x8899AABB, 0xCCDDEEFF});
         constexpr auto cex_load_be64s = Botan::load_be<std::array<uint64_t, cex_mem.size() / 8>>(cex_mem);
         test_arb_eq(result, "constexpr load_be(u64)", cex_load_be64s, {0x0011223344556677, 0x8899AABBCCDDEEFF});

         return result;
      }

      static std::vector<Test::Result> test_copy_out_be_le() {
         return {
            CHECK("copy_out_be with 16bit input (word aligned)",
                  [&](auto& result) {
                     std::vector<uint8_t> out_vector(4);
                     const std::array<uint16_t, 2> in_array = {0x0A0B, 0x0C0D};
                     Botan::copy_out_be(out_vector, in_array);
                     result.test_bin_eq("copy_out_be", out_vector, "0A0B0C0D");
                  }),

            CHECK("copy_out_be with 16bit input (partial words)",
                  [&](auto& result) {
                     std::vector<uint8_t> out_vector(3);
                     const std::array<uint16_t, 2> in_array = {0x0A0B, 0x0C0D};
                     Botan::copy_out_be(out_vector, in_array);
                     result.test_bin_eq("copy_out_be(u16)", out_vector, "0A0B0C");
                  }),

            CHECK("copy_out_le with 16bit input (word aligned)",
                  [&](auto& result) {
                     std::vector<uint8_t> out_vector(4);
                     const std::array<uint16_t, 2> in_array = {0x0A0B, 0x0C0D};
                     Botan::copy_out_le(out_vector, in_array);
                     result.test_bin_eq("copy_out_le(u16)", out_vector, "0B0A0D0C");
                  }),

            CHECK("copy_out_le with 16bit input (partial words)",
                  [&](auto& result) {
                     std::vector<uint8_t> out_vector(3);
                     const std::array<uint16_t, 2> in_array = {0x0A0B, 0x0C0D};
                     Botan::copy_out_le(out_vector, in_array);
                     result.test_bin_eq("copy_out_le(u16)", out_vector, "0B0A0D");
                  }),

            CHECK("copy_out_be with 64bit input (word aligned)",
                  [&](auto& result) {
                     std::vector<uint8_t> out_vector(16);
                     const std::array<uint64_t, 2> in_array = {0x0A0B0C0D0E0F1011, 0x1213141516171819};
                     Botan::copy_out_be(out_vector, in_array);
                     result.test_bin_eq("copy_out_be(u64)", out_vector, "0A0B0C0D0E0F10111213141516171819");
                  }),

            CHECK("copy_out_le with 64bit input (word aligned)",
                  [&](auto& result) {
                     std::vector<uint8_t> out_vector(16);
                     const std::array<uint64_t, 2> in_array = {0x0A0B0C0D0E0F1011, 0x1213141516171819};
                     Botan::copy_out_le(out_vector, in_array);
                     result.test_bin_eq("copy_out_le(u64)", out_vector, "11100F0E0D0C0B0A1918171615141312");
                  }),

            CHECK("copy_out_be with 64bit input (partial words)",
                  [&](auto& result) {
                     std::vector<uint8_t> out_vector(15);
                     const std::array<uint64_t, 2> in_array = {0x0A0B0C0D0E0F1011, 0x1213141516171819};
                     Botan::copy_out_be(out_vector, in_array);
                     result.test_bin_eq("copy_out_be(u64)", out_vector, "0A0B0C0D0E0F101112131415161718");
                  }),

            CHECK("copy_out_le with 64bit input (partial words)",
                  [&](auto& result) {
                     std::vector<uint8_t> out_vector(15);
                     const std::array<uint64_t, 2> in_array = {0x0A0B0C0D0E0F1011, 0x1213141516171819};
                     Botan::copy_out_le(out_vector, in_array);
                     result.test_bin_eq("copy_out_le(u64)", out_vector, "11100F0E0D0C0B0A19181716151413");
                  }),
         };
      }
};

BOTAN_REGISTER_SMOKE_TEST("utils", "util", Utility_Function_Tests);

class AlgorithmSpec_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

         results.push_back(parse_bare_name());
         results.push_back(parse_name_with_args());
         results.push_back(parse_cipher_mode_syntax());
         results.push_back(parse_invalid_names());
         results.push_back(parse_nesting_depth());
         results.push_back(match_exact());
         results.push_back(match_head_alternatives());
         results.push_back(match_wildcard_head());
         results.push_back(match_int_placeholders());
         results.push_back(match_optional_placeholders());
         results.push_back(match_str_and_name_placeholders());
         results.push_back(match_variadic());
         results.push_back(match_literals());
         results.push_back(match_optional_literals());
         results.push_back(match_accessor_errors());

         return results;
      }

   private:
      static Test::Result parse_bare_name() {
         Test::Result result("AlgorithmSpec bare name");
         const Botan::AlgorithmSpec spec("SHA-256");
         result.test_str_eq("head", spec.head(), "SHA-256");
         result.test_sz_eq("no args", spec.arg_count(), 0);
         result.test_str_eq("text", spec.to_string(), "SHA-256");
         result.test_str_eq("canonical", spec.canonical_form(), "SHA-256");

         // Without the cipher mode syntax a slash is an ordinary character
         const Botan::AlgorithmSpec slashed("AES-128/CBC/PKCS7");
         result.test_str_eq("slash is not a separator", slashed.head(), "AES-128/CBC/PKCS7");
         result.test_sz_eq("no args", slashed.arg_count(), 0);
         return result;
      }

      static Test::Result parse_name_with_args() {
         Test::Result result("AlgorithmSpec with arguments");

         const Botan::AlgorithmSpec hmac("HMAC(SHA-256)");
         result.test_str_eq("head", hmac.head(), "HMAC");
         result.test_sz_eq("one arg", hmac.arg_count(), 1);
         result.test_str_eq("arg", hmac.arg(0).to_string(), "SHA-256");
         result.test_throws<Botan::Invalid_Argument>("arg out of range", [&] { hmac.arg(1); });

         const Botan::AlgorithmSpec nested("Foo(A,B(C,D),E)");
         result.test_str_eq("head", nested.head(), "Foo");
         result.test_sz_eq("three args", nested.arg_count(), 3);
         result.test_str_eq("arg0", nested.arg(0).to_string(), "A");
         result.test_str_eq("arg1", nested.arg(1).to_string(), "B(C,D)");
         result.test_str_eq("arg1 head", nested.arg(1).head(), "B");
         result.test_sz_eq("arg1 args", nested.arg(1).arg_count(), 2);
         result.test_str_eq("arg1 arg1", nested.arg(1).arg(1).to_string(), "D");
         result.test_str_eq("arg2", nested.arg(2).to_string(), "E");
         result.test_str_eq("canonical", nested.canonical_form(), "Foo(A,B(C,D),E)");
         result.test_str_eq("with_head", nested.with_head("Bar").to_string(), "Bar(A,B(C,D),E)");

         return result;
      }

      static Test::Result parse_cipher_mode_syntax() {
         Test::Result result("AlgorithmSpec cipher mode syntax");

         using Syntax = Botan::AlgorithmSpec::Syntax;

         const Botan::AlgorithmSpec cbc("AES-128/CBC/PKCS7", Syntax::CipherMode);
         result.test_str_eq("head", cbc.head(), "CBC");
         result.test_sz_eq("two args", cbc.arg_count(), 2);
         result.test_str_eq("cipher", cbc.arg(0).to_string(), "AES-128");
         result.test_str_eq("padding", cbc.arg(1).to_string(), "PKCS7");
         result.test_str_eq("text", cbc.to_string(), "AES-128/CBC/PKCS7");
         result.test_str_eq("canonical", cbc.canonical_form(), "CBC(AES-128,PKCS7)");

         const Botan::AlgorithmSpec gcm("AES-128/GCM(12)", Syntax::CipherMode);
         result.test_str_eq("head", gcm.head(), "GCM");
         result.test_str_eq("canonical", gcm.canonical_form(), "GCM(AES-128,12)");

         const Botan::AlgorithmSpec gcm_pad("AES-128/GCM(12)/Foo", Syntax::CipherMode);
         result.test_str_eq("canonical", gcm_pad.canonical_form(), "GCM(AES-128,12,Foo)");

         const Botan::AlgorithmSpec plain("GCM(AES-128,12)", Syntax::CipherMode);
         result.test_str_eq("canonical", plain.canonical_form(), "GCM(AES-128,12)");

         // A slash below the top level is an ordinary character
         const Botan::AlgorithmSpec inner("AES-128/CBC(Foo/Bar)", Syntax::CipherMode);
         result.test_str_eq("canonical", inner.canonical_form(), "CBC(AES-128,Foo/Bar)");

         const Botan::AlgorithmSpec bare("SHA-256", Syntax::CipherMode);
         result.test_str_eq("head", bare.head(), "SHA-256");
         result.test_sz_eq("no args", bare.arg_count(), 0);

         return result;
      }

      static Test::Result parse_invalid_names() {
         Test::Result result("AlgorithmSpec invalid names rejected");

         using Syntax = Botan::AlgorithmSpec::Syntax;

         const auto verify_rejected = [&](std::string_view name, Syntax syntax) {
            result.test_throws<Botan::Invalid_Algorithm_Name>(Botan::fmt("Invalid name '{}' rejected", name), [&] {
               const Botan::AlgorithmSpec _parsed(name, syntax);
            });
         };

         const std::vector<std::string> invalid_in_any_syntax = {
            "",        "(",       ")",         ",",        "Foo((A))",         "Foo(A(((B))C))", "Foo()",
            "Foo,",    "Foo(",    "Foo)",      "Foo(,)",   "Foo(,A)",          "Foo(A,)",        "Foo(A,,B)",
            "Foo(A)B", "Foo(A))", "Foo(A)(B)", "Foo(A),B", "HMAC(SHA-256)Foo",
         };

         for(const auto& tc : invalid_in_any_syntax) {
            verify_rejected(tc, Syntax::Standard);
            verify_rejected(tc, Syntax::CipherMode);
         }

         const std::vector<std::string> invalid_cipher_modes = {
            "AES-128//CBC",
            "/Foo",
            "Foo/",
            "/",
            "AES-128/CBC(",
            "AES-128/CBC()",
            "AES-128/CBC(A)/",
         };

         for(const auto& tc : invalid_cipher_modes) {
            verify_rejected(tc, Syntax::CipherMode);
         }

         return result;
      }

      static Test::Result parse_nesting_depth() {
         Test::Result result("AlgorithmSpec nesting depth");

         auto nested = [](size_t depth) {
            std::string s = "X";
            for(size_t i = 0; i != depth; ++i) {
               s = Botan::fmt("F({})", s);
            }
            return s;
         };

         result.test_no_throw("moderate nesting accepted", [&] { const Botan::AlgorithmSpec _parsed(nested(10)); });
         result.test_throws<Botan::Invalid_Algorithm_Name>("excessive nesting rejected",
                                                           [&] { const Botan::AlgorithmSpec _parsed(nested(40)); });

         return result;
      }

      static Test::Result match_exact() {
         Test::Result result("AlgorithmSpec exact match");

         const Botan::AlgorithmSpec hmac("HMAC(SHA-512)");
         if(const auto m = hmac.match("HMAC({hash})")) {
            result.test_str_eq("head", m->head(), "HMAC");
            result.test_is_true("hash bound", m->has("hash"));
            result.test_str_eq("hash", m->str("hash"), "SHA-512");
            result.test_str_eq("hash as name", m->name("hash").head(), "SHA-512");
         } else {
            result.test_failure("HMAC(SHA-512) did not match");
         }

         // Extra or missing arguments must not match
         const Botan::AlgorithmSpec extra("HMAC(SHA-512,Foo)");
         result.test_is_false("extra argument rejected", extra.matches("HMAC({hash})"));

         const Botan::AlgorithmSpec none("HMAC");
         result.test_is_false("missing argument rejected", none.matches("HMAC({hash})"));

         const Botan::AlgorithmSpec other("CMAC(AES-128)");
         result.test_is_false("other head rejected", other.matches("HMAC({hash})"));

         // A pattern without elements only matches a bare name
         const Botan::AlgorithmSpec bare("SHA-256");
         result.test_is_true("bare name matches", bare.matches("SHA-256"));
         const Botan::AlgorithmSpec with_arg("SHA-256(1)");
         result.test_is_false("bare pattern rejects args", with_arg.matches("SHA-256"));

         return result;
      }

      static Test::Result match_head_alternatives() {
         Test::Result result("AlgorithmSpec head alternatives");

         const Botan::AlgorithmSpec emsa4("EMSA4(SHA-256)");
         if(const auto m = emsa4.match("PSS|EMSA-PSS|EMSA4({hash})")) {
            result.test_str_eq("matched head", m->head(), "EMSA4");
            result.test_str_eq("hash", m->str("hash"), "SHA-256");
         } else {
            result.test_failure("EMSA4(SHA-256) did not match");
         }

         const Botan::AlgorithmSpec sha2("SHA2-256");
         result.test_is_true("bare alternative", sha2.matches("SHA-256|SHA2-256"));
         const Botan::AlgorithmSpec sha3("SHA-3(256)");
         result.test_is_false("other head", sha3.matches("SHA-256|SHA2-256"));

         return result;
      }

      static Test::Result match_wildcard_head() {
         Test::Result result("AlgorithmSpec wildcard head");

         const Botan::AlgorithmPattern pattern("*({cipher})");

         const Botan::AlgorithmSpec cbc("CBC(AES-128)");
         if(const auto m = cbc.match(pattern)) {
            result.test_str_eq("head", m->head(), "CBC");
            result.test_str_eq("cipher", m->str("cipher"), "AES-128");
         } else {
            result.test_failure("CBC(AES-128) did not match");
         }

         const Botan::AlgorithmSpec other("Anything-At-All(AES-128)");
         if(const auto m = other.match(pattern)) {
            result.test_str_eq("head", m->head(), "Anything-At-All");
         } else {
            result.test_failure("Anything-At-All(AES-128) did not match");
         }

         // The elements are still enforced
         const Botan::AlgorithmSpec bare("CBC");
         result.test_is_false("missing argument rejected", bare.matches(pattern));
         const Botan::AlgorithmSpec extra("CBC(AES-128,x)");
         result.test_is_false("extra argument rejected", extra.matches(pattern));

         const Botan::AlgorithmSpec name_only("SHA-256");
         result.test_is_true("bare wildcard matches any bare name", name_only.matches("*"));
         result.test_is_false("bare wildcard rejects arguments", cbc.matches("*"));

         return result;
      }

      static Test::Result match_int_placeholders() {
         Test::Result result("AlgorithmSpec int placeholders");

         const Botan::AlgorithmPattern ccm("CCM({cipher},{tag_len:int=16},{L:int=3})");

         const Botan::AlgorithmSpec defaults("CCM(AES-128)");
         if(const auto m = defaults.match(ccm)) {
            result.test_str_eq("cipher", m->str("cipher"), "AES-128");
            result.test_is_true("tag_len has default", m->has("tag_len"));
            result.test_sz_eq("tag_len default", m->integer("tag_len"), 16);
            result.test_str_eq("tag_len default text", m->str("tag_len"), "16");
            result.test_sz_eq("L default", m->integer("L"), 3);
         } else {
            result.test_failure("CCM(AES-128) did not match");
         }

         const Botan::AlgorithmSpec partial("CCM(AES-128,8)");
         if(const auto m = partial.match(ccm)) {
            result.test_sz_eq("tag_len", m->integer("tag_len"), 8);
            result.test_sz_eq("L default", m->integer("L"), 3);
         } else {
            result.test_failure("CCM(AES-128,8) did not match");
         }

         const Botan::AlgorithmSpec full("CCM(AES-128,8,4)");
         if(const auto m = full.match(ccm)) {
            result.test_sz_eq("tag_len", m->integer("tag_len"), 8);
            result.test_sz_eq("L", m->integer("L"), 4);
         } else {
            result.test_failure("CCM(AES-128,8,4) did not match");
         }

         const std::vector<std::string> rejected = {
            "CCM(AES-128,08)",
            "CCM(AES-128,+8)",
            "CCM(AES-128,-8)",
            "CCM(AES-128,8 )",
            "CCM(AES-128,x)",
            "CCM(AES-128,8(1))",
            "CCM(AES-128,8,4,5)",
            "CCM(AES-128,99999999999999999999999)",
         };

         for(const auto& tc : rejected) {
            const Botan::AlgorithmSpec spec(tc);
            result.test_is_false(Botan::fmt("'{}' rejected", tc), spec.matches(ccm));
         }

         return result;
      }

      static Test::Result match_optional_placeholders() {
         Test::Result result("AlgorithmSpec optional placeholders");

         const Botan::AlgorithmPattern cfb("CFB({cipher},{feedback_bits:int?})");

         const Botan::AlgorithmSpec absent("CFB(AES-128)");
         if(const auto m = absent.match(cfb)) {
            result.test_str_eq("cipher", m->str("cipher"), "AES-128");
            result.test_is_false("feedback_bits unbound", m->has("feedback_bits"));
            result.test_throws<Botan::Internal_Error>("unbound integer() throws", [&] { m->integer("feedback_bits"); });
            result.test_throws<Botan::Internal_Error>("unbound str() throws", [&] { m->str("feedback_bits"); });
         } else {
            result.test_failure("CFB(AES-128) did not match");
         }

         const Botan::AlgorithmSpec present("CFB(AES-128,8)");
         if(const auto m = present.match(cfb)) {
            result.test_is_true("feedback_bits bound", m->has("feedback_bits"));
            result.test_sz_eq("feedback_bits", m->integer("feedback_bits"), 8);
         } else {
            result.test_failure("CFB(AES-128,8) did not match");
         }

         // An empty str default is permitted
         const Botan::AlgorithmSpec no_pers("Skein-512(256)");
         if(const auto m = no_pers.match("Skein-512({outbits:int=512},{personalization:str=})")) {
            result.test_sz_eq("outbits", m->integer("outbits"), 256);
            result.test_is_true("personalization bound to default", m->has("personalization"));
            result.test_str_eq("personalization empty", m->str("personalization"), "");
         } else {
            result.test_failure("Skein-512(256) did not match");
         }

         return result;
      }

      static Test::Result match_str_and_name_placeholders() {
         Test::Result result("AlgorithmSpec str and name placeholders");

         const Botan::AlgorithmSpec spec("Foo(Bar(Baz,Qux),Quux(1))");
         if(const auto m = spec.match("Foo({s:str},{n})")) {
            result.test_str_eq("str binds verbatim", m->str("s"), "Bar(Baz,Qux)");
            result.test_throws<Botan::Internal_Error>("name() on str placeholder throws", [&] { m->name("s"); });
            result.test_throws<Botan::Internal_Error>("integer() on str placeholder throws", [&] { m->integer("s"); });

            result.test_str_eq("name text", m->str("n"), "Quux(1)");
            const auto& n = m->name("n");
            result.test_str_eq("name head", n.head(), "Quux");
            result.test_sz_eq("name args", n.arg_count(), 1);
            result.test_is_true("name can be matched again", n.matches("Quux({x:int})"));
         } else {
            result.test_failure("Foo(Bar(Baz,Qux),Quux(1)) did not match");
         }

         return result;
      }

      static Test::Result match_variadic() {
         Test::Result result("AlgorithmSpec variadic placeholders");

         const Botan::AlgorithmPattern hss("HSS-LMS({hash},{layer}...)");

         const Botan::AlgorithmSpec two("HSS-LMS(SHA-256,HW(5,1),HW(10,4))");
         if(const auto m = two.match(hss)) {
            result.test_str_eq("hash", m->str("hash"), "SHA-256");
            const auto layers = m->rest("layer");
            result.test_sz_eq("two layers", layers.size(), 2);
            result.test_str_eq("layer 0", layers[0].to_string(), "HW(5,1)");
            result.test_str_eq("layer 1", layers[1].to_string(), "HW(10,4)");
            result.test_is_true("layer matches", layers[1].matches("HW({h:int},{w:int})"));
            result.test_throws<Botan::Internal_Error>("str() on variadic throws", [&] { m->str("layer"); });
            result.test_throws<Botan::Internal_Error>("rest() on non-variadic throws", [&] { m->rest("hash"); });
         } else {
            result.test_failure("HSS-LMS with two layers did not match");
         }

         const Botan::AlgorithmSpec one("HSS-LMS(SHA-256,HW(5,1))");
         if(const auto m = one.match(hss)) {
            result.test_sz_eq("one layer", m->rest("layer").size(), 1);
         } else {
            result.test_failure("HSS-LMS with one layer did not match");
         }

         // Variadic means one or more
         const Botan::AlgorithmSpec zero("HSS-LMS(SHA-256)");
         result.test_is_false("variadic requires at least one", zero.matches(hss));

         return result;
      }

      static Test::Result match_literals() {
         Test::Result result("AlgorithmSpec literals");

         const Botan::AlgorithmPattern plain("Foo(Bar,{x})");
         const Botan::AlgorithmSpec ok("Foo(Bar,A)");
         if(const auto m = ok.match(plain)) {
            result.test_str_eq("x", m->str("x"), "A");
         } else {
            result.test_failure("Foo(Bar,A) did not match");
         }
         const Botan::AlgorithmSpec wrong_literal("Foo(Baz,A)");
         result.test_is_false("wrong literal rejected", wrong_literal.matches(plain));
         const Botan::AlgorithmSpec literal_with_args("Foo(Bar(Z),A)");
         result.test_is_false("literal with args rejected", literal_with_args.matches(plain));

         const Botan::AlgorithmPattern nested("Foo(Bar({x}),{y})");
         const Botan::AlgorithmSpec nested_ok("Foo(Bar(A),B)");
         if(const auto m = nested_ok.match(nested)) {
            result.test_str_eq("x", m->str("x"), "A");
            result.test_str_eq("y", m->str("y"), "B");
         } else {
            result.test_failure("Foo(Bar(A),B) did not match");
         }

         const std::vector<std::string> rejected = {
            "Foo(Bar,B)",
            "Foo(Baz(A),B)",
            "Foo(Bar(A,C),B)",
            "Foo(Bar(A))",
            "Foo(Bar(A),B,C)",
         };
         for(const auto& tc : rejected) {
            const Botan::AlgorithmSpec spec(tc);
            result.test_is_false(Botan::fmt("'{}' rejected", tc), spec.matches(nested));
         }

         return result;
      }

      static Test::Result match_optional_literals() {
         Test::Result result("AlgorithmSpec optional literals");

         const Botan::AlgorithmPattern pattern("Foo([Bar],{x?})");

         const Botan::AlgorithmSpec bare("Foo");
         if(const auto m = bare.match(pattern)) {
            result.test_is_false("x unbound", m->has("x"));
         } else {
            result.test_failure("Foo did not match");
         }

         const Botan::AlgorithmSpec literal_only("Foo(Bar)");
         if(const auto m = literal_only.match(pattern)) {
            result.test_is_false("x unbound", m->has("x"));
         } else {
            result.test_failure("Foo(Bar) did not match");
         }

         const Botan::AlgorithmSpec both("Foo(Bar,A)");
         if(const auto m = both.match(pattern)) {
            result.test_str_eq("x", m->str("x"), "A");
         } else {
            result.test_failure("Foo(Bar,A) did not match");
         }

         // The literal is skipped if the argument is something else
         const Botan::AlgorithmSpec skipped("Foo(A)");
         if(const auto m = skipped.match(pattern)) {
            result.test_str_eq("x", m->str("x"), "A");
         } else {
            result.test_failure("Foo(A) did not match");
         }

         // Including if it has the same head but carries arguments
         const Botan::AlgorithmSpec same_head("Foo(Bar(Z))");
         if(const auto m = same_head.match(pattern)) {
            result.test_str_eq("x", m->str("x"), "Bar(Z)");
         } else {
            result.test_failure("Foo(Bar(Z)) did not match");
         }

         const Botan::AlgorithmSpec too_many("Foo(A,B)");
         result.test_is_false("too many arguments rejected", too_many.matches(pattern));
         const Botan::AlgorithmSpec too_many2("Foo(Bar,A,B)");
         result.test_is_false("too many arguments rejected", too_many2.matches(pattern));

         return result;
      }

      static Test::Result match_accessor_errors() {
         Test::Result result("AlgorithmSpec accessor errors");

         const Botan::AlgorithmSpec spec("HMAC(SHA-256)");
         if(const auto m = spec.match("HMAC({hash})")) {
            result.test_throws<Botan::Internal_Error>("has() unknown variable", [&] { m->has("nope"); });
            result.test_throws<Botan::Internal_Error>("str() unknown variable", [&] { m->str("nope"); });
            result.test_throws<Botan::Internal_Error>("integer() unknown variable", [&] { m->integer("nope"); });
            result.test_throws<Botan::Internal_Error>("name() unknown variable", [&] { m->name("nope"); });
            result.test_throws<Botan::Internal_Error>("rest() unknown variable", [&] { m->rest("nope"); });
            result.test_throws<Botan::Internal_Error>("integer() on name placeholder", [&] { m->integer("hash"); });
            result.test_throws<Botan::Internal_Error>("rest() on name placeholder", [&] { m->rest("hash"); });
         } else {
            result.test_failure("HMAC(SHA-256) did not match");
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("utils", "algorithm_spec", AlgorithmSpec_Tests);

class BitOps_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

         results.push_back(test_power_of_2());
         results.push_back(test_ctz());
         results.push_back(test_sig_bytes());
         results.push_back(test_popcount());
         results.push_back(test_reverse_bits());

         return results;
      }

   private:
      template <typename T>
      void test_ctz(Test::Result& result, T val, size_t expected) {
         Botan::CT::poison(val);
         const size_t computed = Botan::ctz<T>(val);
         Botan::CT::unpoison_all(computed, val);
         result.test_sz_eq("ctz(" + std::to_string(val) + ")", computed, expected);
      }

      Test::Result test_ctz() {
         Test::Result result("ctz");
         test_ctz<uint32_t>(result, 0, 32);
         test_ctz<uint32_t>(result, 1, 0);
         test_ctz<uint32_t>(result, 0x80, 7);
         test_ctz<uint32_t>(result, 0x8000000, 27);
         test_ctz<uint32_t>(result, 0x8100000, 20);
         test_ctz<uint32_t>(result, 0x80000000, 31);

         return result;
      }

      template <typename T>
      void test_sig_bytes(Test::Result& result, T val, size_t expected) {
         Botan::CT::poison(val);
         const size_t computed = Botan::significant_bytes<T>(val);
         Botan::CT::unpoison_all(computed, val);
         result.test_sz_eq("significant_bytes(" + std::to_string(val) + ")", computed, expected);
      }

      Test::Result test_sig_bytes() {
         Test::Result result("significant_bytes");
         test_sig_bytes<uint32_t>(result, 0, 0);
         test_sig_bytes<uint32_t>(result, 1, 1);
         test_sig_bytes<uint32_t>(result, 0x80, 1);
         test_sig_bytes<uint32_t>(result, 255, 1);
         test_sig_bytes<uint32_t>(result, 256, 2);
         test_sig_bytes<uint32_t>(result, 65535, 2);
         test_sig_bytes<uint32_t>(result, 65536, 3);
         test_sig_bytes<uint32_t>(result, 0x80000000, 4);

         test_sig_bytes<uint64_t>(result, 0, 0);
         test_sig_bytes<uint64_t>(result, 1, 1);
         test_sig_bytes<uint64_t>(result, 0x80, 1);
         test_sig_bytes<uint64_t>(result, 256, 2);
         test_sig_bytes<uint64_t>(result, 0x80000000, 4);
         test_sig_bytes<uint64_t>(result, 0x100000000, 5);

         return result;
      }

      template <typename T>
      void test_power_of_2(Test::Result& result, T val, bool expected) {
         result.test_bool_eq("power_of_2(" + std::to_string(val) + ")", Botan::is_power_of_2<T>(val), expected);
      }

      Test::Result test_power_of_2() {
         Test::Result result("is_power_of_2");

         test_power_of_2<uint32_t>(result, 0, false);
         test_power_of_2<uint32_t>(result, 1, false);
         test_power_of_2<uint32_t>(result, 2, true);
         test_power_of_2<uint32_t>(result, 3, false);
         test_power_of_2<uint32_t>(result, 0x8000, true);
         test_power_of_2<uint32_t>(result, 0x8001, false);
         test_power_of_2<uint32_t>(result, 0x8000000, true);

         test_power_of_2<uint64_t>(result, 0, false);
         test_power_of_2<uint64_t>(result, 1, false);
         test_power_of_2<uint64_t>(result, 2, true);
         test_power_of_2<uint64_t>(result, 3, false);
         test_power_of_2<uint64_t>(result, 0x8000, true);
         test_power_of_2<uint64_t>(result, 0x8001, false);
         test_power_of_2<uint64_t>(result, 0x8000000, true);
         test_power_of_2<uint64_t>(result, 0x100000000000, true);

         return result;
      }

      template <typename T>
      auto pc(T val) -> decltype(Botan::ct_popcount(val)) {
         return Botan::ct_popcount(val);
      }

      template <typename T>
      auto random_pc(Test::Result& result) {
         const auto n = Botan::load_le<T>(Test::rng().random_array<sizeof(T)>());
         result.test_sz_eq(Botan::fmt("popcount({}) == {}", n, std::popcount(n)), pc(n), std::popcount(n));
      }

      Test::Result test_popcount() {
         Test::Result result("popcount");

         result.test_u8_eq("popcount<uint8_t>(0)", pc<uint8_t>(0), 0);
         result.test_u8_eq("popcount<uint16_t>(0)", pc<uint16_t>(0), 0);
         result.test_u8_eq("popcount<uint32_t>(0)", pc<uint32_t>(0), 0);
         result.test_u8_eq("popcount<uint64_t>(0)", pc<uint64_t>(0), 0);

         result.test_u8_eq("popcount<uint8_t>(1)", pc<uint8_t>(1), 1);
         result.test_u8_eq("popcount<uint16_t>(1)", pc<uint16_t>(1), 1);
         result.test_u8_eq("popcount<uint32_t>(1)", pc<uint32_t>(1), 1);
         result.test_u8_eq("popcount<uint64_t>(1)", pc<uint64_t>(1), 1);

         result.test_u8_eq("popcount<uint8_t>(0xAA)", pc<uint8_t>(0xAA), 4);
         result.test_u8_eq("popcount<uint16_t>(0xAAAA)", pc<uint16_t>(0xAAAA), 8);
         result.test_u8_eq("popcount<uint32_t>(0xAAAA...)", pc<uint32_t>(0xAAAAAAAA), 16);
         result.test_u8_eq("popcount<uint64_t>(0xAAAA...)", pc<uint64_t>(0xAAAAAAAAAAAAAAAA), 32);

         result.test_u8_eq("popcount<uint8_t>(0xFF)", pc<uint8_t>(0xFF), 8);
         result.test_u8_eq("popcount<uint16_t>(0xFFFF)", pc<uint16_t>(0xFFFF), 16);
         result.test_u8_eq("popcount<uint32_t>(0xFFFF...)", pc<uint32_t>(0xFFFFFFFF), 32);
         result.test_u8_eq("popcount<uint64_t>(0xFFFF...)", pc<uint64_t>(0xFFFFFFFFFFFFFFFF), 64);

         random_pc<uint8_t>(result);
         random_pc<uint16_t>(result);
         random_pc<uint32_t>(result);
         random_pc<uint64_t>(result);

         return result;
      }

      Test::Result test_reverse_bits() {
         Test::Result result("reverse_bits");

         result.test_u8_eq("rev(0u8)", Botan::ct_reverse_bits<uint8_t>(0b00000000), 0b00000000);
         result.test_u8_eq("rev(1u8)", Botan::ct_reverse_bits<uint8_t>(0b01010101), 0b10101010);
         result.test_u8_eq("rev(2u8)", Botan::ct_reverse_bits<uint8_t>(0b01001011), 0b11010010);

         result.test_u16_eq("rev(0u16)", Botan::ct_reverse_bits<uint16_t>(0b0000000000000000), 0b0000000000000000);
         result.test_u16_eq("rev(1u16)", Botan::ct_reverse_bits<uint16_t>(0b0101010101010101), 0b1010101010101010);
         result.test_u16_eq("rev(2u16)", Botan::ct_reverse_bits<uint16_t>(0b0100101101011010), 0b0101101011010010);

         result.test_u32_eq("rev(0u32)", Botan::ct_reverse_bits<uint32_t>(0xFFFFFFFF), 0xFFFFFFFF);
         result.test_u32_eq("rev(1u32)", Botan::ct_reverse_bits<uint32_t>(0x55555555), 0xAAAAAAAA);
         result.test_u32_eq("rev(2u32)", Botan::ct_reverse_bits<uint32_t>(0x4B6A2C1D), 0xB83456D2);

         result.test_u64_eq("rev(0u64)", Botan::ct_reverse_bits<uint64_t>(0xF0E0D0C005040302), 0x40C020A0030B070F);
         result.test_u64_eq("rev(1u64)", Botan::ct_reverse_bits<uint64_t>(0x5555555555555555), 0xAAAAAAAAAAAAAAAA);
         result.test_u64_eq("rev(2u64)", Botan::ct_reverse_bits<uint64_t>(0x4B6A2C1D5E7F8A90), 0x951FE7AB83456D2);

         return result;
      }
};

BOTAN_REGISTER_TEST("utils", "bit_ops", BitOps_Tests);

#if defined(BOTAN_HAS_POLY_DBL)

class Poly_Double_Tests final : public Text_Based_Test {
   public:
      Poly_Double_Tests() : Text_Based_Test("poly_dbl.vec", "In,Out") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("Polynomial doubling");
         const std::vector<uint8_t> in = vars.get_req_bin("In");
         const std::vector<uint8_t> out = vars.get_req_bin("Out");

         std::vector<uint8_t> b = in;
         Botan::poly_double_n(b.data(), b.size());

         result.test_bin_eq("Expected value", b, out);
         return result;
      }
};

BOTAN_REGISTER_TEST("utils", "poly_dbl", Poly_Double_Tests);

#endif

class Version_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("Versions");

         result.test_u32_eq("Version datestamp matches macro", Botan::version_datestamp(), BOTAN_VERSION_DATESTAMP);

         const char* version_cstr = Botan::version_cstr();
         const std::string version_str = Botan::version_string();
         result.test_str_eq("Same version string", version_str, version_cstr);

         const char* sversion_cstr = Botan::short_version_cstr();
         const std::string sversion_str = Botan::short_version_string();
         result.test_str_eq("Same short version string", sversion_str, sversion_cstr);

         const auto expected_sversion =
            Botan::fmt("{}.{}.{}", BOTAN_VERSION_MAJOR, BOTAN_VERSION_MINOR, BOTAN_VERSION_PATCH);

         // May have a suffix eg 4.0.0-rc2
         result.test_is_true("Short version string has expected format", sversion_str.starts_with(expected_sversion));

         const std::string version_check_ok =
            Botan::runtime_version_check(BOTAN_VERSION_MAJOR, BOTAN_VERSION_MINOR, BOTAN_VERSION_PATCH);

         result.test_is_true("Correct version no warning", version_check_ok.empty());

         const std::string version_check_bad = Botan::runtime_version_check(1, 19, 42);

         const std::string expected_error =
            "Warning: linked version (" + sversion_str + ") does not match version built against (1.19.42)\n";

         result.test_str_eq("Expected warning text", version_check_bad, expected_error);

         return {result};
      }
};

BOTAN_REGISTER_TEST("utils", "versioning", Version_Tests);

class Integer_Parsing_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("Decimal integer parsing");

         using Botan::LeadingZeros;
         using Botan::parse_u32;
         using Botan::parse_u64;

         for(const auto mode : {LeadingZeros::Reject, LeadingZeros::Allow}) {
            result.test_is_true("zero", parse_u32("0", mode) == 0U);
            result.test_is_true("trailing zeros", parse_u32("100", mode) == 100U);
            result.test_is_true("largest u32", parse_u32("4294967295", mode) == 4294967295U);
            result.test_is_true("largest u64", parse_u64("18446744073709551615", mode) == 18446744073709551615U);

            result.test_is_false("u32 overflow", parse_u32("4294967296", mode).has_value());
            result.test_is_false("u64 overflow", parse_u64("18446744073709551616", mode).has_value());

            for(const auto* invalid : {"", " ", "-1", "+1", " 1", "1 ", "1.0", "0x10", "1a"}) {
               result.test_is_false("invalid integer", parse_u32(invalid, mode).has_value());
            }
         }

         for(const auto* padded : {"00", "07", "007", "0000000007"}) {
            result.test_is_false("leading zeros are rejected by default", parse_u32(padded).has_value());
            result.test_is_true("leading zeros can be allowed", parse_u32(padded, LeadingZeros::Allow).has_value());
         }

         result.test_is_true("leading zeros do not imply octal", parse_u32("010", LeadingZeros::Allow) == 10U);

         return {result};
      }
};

BOTAN_REGISTER_TEST("utils", "integer_parsing", Integer_Parsing_Tests);

class Date_Format_Tests final : public Text_Based_Test {
   public:
      Date_Format_Tests() : Text_Based_Test("dates.vec", "Date") {}

      static std::vector<uint32_t> parse_date(const std::string& s) {
         const std::vector<std::string> parts = split_on(s, ',');
         if(parts.size() != 6) {
            throw Test_Error("Bad date format '" + s + "'");
         }

         std::vector<uint32_t> u32s;
         u32s.reserve(parts.size());
         for(const auto& sub : parts) {
            if(const auto v = Botan::parse_u32(sub, Botan::LeadingZeros::Allow)) {
               u32s.push_back(*v);
            } else {
               throw Test_Error("Bad date format '" + s + "'");
            }
         }
         return u32s;
      }

      Test::Result run_one_test(const std::string& type, const VarMap& vars) override {
         const std::string date_str = vars.get_req_str("Date");
         Test::Result result("Date parsing");

         const std::vector<uint32_t> d = parse_date(date_str);

         if(type == "valid" || type == "valid.not_std" || type == "valid.64_bit_time_t") {
            const Botan::calendar_point c(d[0], d[1], d[2], d[3], d[4], d[5]);
            result.test_u32_eq(date_str + " year", c.year(), d[0]);
            result.test_u32_eq(date_str + " month", c.month(), d[1]);
            result.test_u32_eq(date_str + " day", c.day(), d[2]);
            result.test_u32_eq(date_str + " hour", c.hour(), d[3]);
            result.test_u32_eq(date_str + " minute", c.minutes(), d[4]);
            result.test_u32_eq(date_str + " second", c.seconds(), d[5]);

            if(type == "valid.not_std" ||
               (type == "valid.64_bit_time_t" && c.year() > 2037 && sizeof(std::time_t) == 4)) {
               result.test_throws("valid but out of std::timepoint range", [c]() { c.to_std_timepoint(); });
            } else {
               const Botan::calendar_point c2(c.to_std_timepoint());
               result.test_u32_eq(date_str + " year", c2.year(), d[0]);
               result.test_u32_eq(date_str + " month", c2.month(), d[1]);
               result.test_u32_eq(date_str + " day", c2.day(), d[2]);
               result.test_u32_eq(date_str + " hour", c2.hour(), d[3]);
               result.test_u32_eq(date_str + " minute", c2.minutes(), d[4]);
               result.test_u32_eq(date_str + " second", c2.seconds(), d[5]);
            }
         } else if(type == "invalid") {
            result.test_throws("invalid date",
                               [d]() { const Botan::calendar_point c(d[0], d[1], d[2], d[3], d[4], d[5]); });
         } else {
            throw Test_Error("Unexpected header '" + type + "' in date format tests");
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("utils", "util_dates", Date_Format_Tests);

class Charset_Tests final : public Text_Based_Test {
   public:
      Charset_Tests() : Text_Based_Test("charset.vec", "In,Out") {}

      Test::Result run_one_test(const std::string& type, const VarMap& vars) override {
         Test::Result result("Charset");

         const std::vector<uint8_t> in = vars.get_req_bin("In");

         const auto in_sv = std::string_view(reinterpret_cast<const char*>(in.data()), in.size());

         if(type == "UTF8-UCS2-INVALID") {
            result.test_throws<Botan::Decoding_Error>("utf8_to_ucs2 rejects invalid input",
                                                      [&] { Botan::utf8_to_ucs2(in_sv); });
            return result;
         }

         if(type == "UTF8-UCS4-INVALID") {
            result.test_throws<Botan::Decoding_Error>("utf8_to_ucs4 rejects invalid input",
                                                      [&] { Botan::utf8_to_ucs4(in_sv); });
            return result;
         }

         const std::vector<uint8_t> expected = vars.get_req_bin("Out");

         std::string converted;

         if(type == "UCS2-UTF8") {
            converted = Botan::ucs2_to_utf8(in);
         } else if(type == "UCS4-UTF8") {
            converted = Botan::ucs4_to_utf8(in);
         } else if(type == "UTF8-UCS2") {
            std::vector<uint8_t> ucs2 = Botan::utf8_to_ucs2(in_sv);
            converted = std::string(ucs2.begin(), ucs2.end());
         } else if(type == "UTF8-UCS4") {
            std::vector<uint8_t> ucs4 = Botan::utf8_to_ucs4(in_sv);
            converted = std::string(ucs4.begin(), ucs4.end());
         } else if(type == "LATIN1-UTF8") {
            converted = Botan::latin1_to_utf8(in);
         } else {
            throw Test_Error("Unexpected header '" + type + "' in charset tests");
         }

         result.test_bin_eq(
            "string converted successfully", std::vector<uint8_t>(converted.begin(), converted.end()), expected);

         return result;
      }
};

BOTAN_REGISTER_TEST("utils", "charset", Charset_Tests);

class Escape_Control_Chars_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("escape_control_chars");

         result.test_str_eq("newline", Botan::escape_control_chars("a\nb"), "a\\x0Ab");
         result.test_str_eq("escape", Botan::escape_control_chars("\x1b[0m"), "\\x1B[0m");
         result.test_str_eq("embedded NUL", Botan::escape_control_chars(std::string("a\0b", 3)), "a\\x00b");
         result.test_str_eq("DEL", Botan::escape_control_chars("\x7f"), "\\x7F");
         result.test_str_eq("C1 control U+009B", Botan::escape_control_chars("\xc2\x9b"), "\\xC2\\x9B");
         result.test_str_eq("printable ASCII ok", Botan::escape_control_chars("Hello.123"), "Hello.123");
         result.test_str_eq("printable UTF-8 ok", Botan::escape_control_chars("Fräulein"), "Fräulein");
         result.test_str_eq("U+00A0 is not a control", Botan::escape_control_chars("\xc2\xa0"), "\xc2\xa0");

         return {result};
      }
};

BOTAN_REGISTER_TEST("utils", "escape_control_chars", Escape_Control_Chars_Tests);

#if defined(BOTAN_HAS_IPV4_ADDRESS)

class IPv4_Parsing_Tests final : public Text_Based_Test {
   public:
      IPv4_Parsing_Tests() : Text_Based_Test("utils/ipv4.vec", "IPv4") {}

      Test::Result run_one_test(const std::string& status, const VarMap& vars) override {
         Test::Result result("IPv4 parsing");

         const std::string input = vars.get_req_str("IPv4");
         const bool valid = (status == "Valid");

         auto ipv4 = Botan::IPv4Address::from_string(input);

         result.test_bool_eq("IPv4Address::from_string accepts only valid", ipv4.has_value(), valid);

         if(ipv4) {
            const std::string rt = ipv4->to_string();
            result.test_str_eq("IPv4Address::from_string and IPv4Address::to_string round trip", input, rt);
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("utils", "ipv4_parse", IPv4_Parsing_Tests);

class IPv4_Subnet_Parsing_Tests final : public Text_Based_Test {
   public:
      IPv4_Subnet_Parsing_Tests() : Text_Based_Test("utils/ipv4_subnet.vec", "IPv4Subnet", "LastAddress") {}

      Test::Result run_one_test(const std::string& header, const VarMap& vars) override {
         Test::Result result("IPv4 subnet parsing");

         const std::string input = vars.get_req_str("IPv4Subnet");
         const bool valid = (header == "Valid");

         const auto subnet = Botan::IPv4Subnet::from_string(input);

         result.test_bool_eq("IPv4Subnet::from_string accepts only valid", subnet.has_value(), valid);

         if(subnet) {
            result.test_str_eq(
               "IPv4Subnet::from_string and IPv4Subnet::to_string round trip", subnet->to_string(), input);

            const auto last = Botan::IPv4Address::from_string(vars.get_req_str("LastAddress"));
            result.test_is_true("LastAddress parses", last.has_value());
            if(last) {
               result.test_str_eq("IPv4Subnet::last_address", subnet->last_address().to_string(), last->to_string());
            }
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("utils", "ipv4_subnet_parse", IPv4_Subnet_Parsing_Tests);

#endif

#if defined(BOTAN_HAS_IPV6_ADDRESS)

class IPv6_Parsing_Tests final : public Text_Based_Test {
   public:
      IPv6_Parsing_Tests() : Text_Based_Test("utils/ipv6.vec", "IPv6") {}

      Test::Result run_one_test(const std::string& header, const VarMap& vars) override {
         Test::Result result("IPv6 parsing");

         const std::string input = vars.get_req_str("IPv6");
         const bool valid = (header == "Valid");

         auto ipv6 = Botan::IPv6Address::from_string(input);

         result.test_bool_eq("IPv6Address::from_string accepts only valid", ipv6.has_value(), valid);

         if(ipv6) {
            const std::string rt = ipv6->to_string();
            result.test_str_eq("IPv6Address to_string and from_string round trip", input, rt);
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("utils", "ipv6_parse", IPv6_Parsing_Tests);

class IPv6_Noncanonical_Parsing_Tests final : public Text_Based_Test {
   public:
      IPv6_Noncanonical_Parsing_Tests() : Text_Based_Test("utils/ipv6_nc.vec", "Input,Canonical") {}

      Test::Result run_one_test(const std::string& /*header*/, const VarMap& vars) override {
         Test::Result result("IPv6 parsing of non-canonical form");

         const std::string input_str = vars.get_req_str("Input");
         const std::string canonical_str = vars.get_req_str("Canonical");

         const auto ipv6 = Botan::IPv6Address::from_string(input_str);
         const auto canonical = Botan::IPv6Address::from_string(canonical_str);

         result.test_is_true("IPv6 non-canonical parsing worked", ipv6.has_value());
         result.test_is_true("IPv6 canonical parsing worked", canonical.has_value());

         if(ipv6.has_value() && canonical.has_value()) {
            result.test_is_true("IPv6 non-canonical decoding", *ipv6 == *canonical);
            result.test_str_eq("IPv6 to_string is canonical", ipv6->to_string(), canonical_str);
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("utils", "ipv6_parse_non_canonical", IPv6_Noncanonical_Parsing_Tests);

class IPv6_Subnet_Parsing_Tests final : public Text_Based_Test {
   public:
      IPv6_Subnet_Parsing_Tests() : Text_Based_Test("utils/ipv6_subnet.vec", "IPv6Subnet", "LastAddress") {}

      Test::Result run_one_test(const std::string& header, const VarMap& vars) override {
         Test::Result result("IPv6 subnet parsing");

         const std::string input = vars.get_req_str("IPv6Subnet");
         const bool valid = (header == "Valid");

         const auto subnet = Botan::IPv6Subnet::from_string(input);

         result.test_bool_eq("IPv6Subnet::from_string accepts only valid", subnet.has_value(), valid);

         if(subnet) {
            result.test_str_eq(
               "IPv6Subnet::from_string and IPv6Subnet::to_string round trip", subnet->to_string(), input);

            const auto last = Botan::IPv6Address::from_string(vars.get_req_str("LastAddress"));
            result.test_is_true("LastAddress parses", last.has_value());
            if(last) {
               result.test_str_eq("IPv6Subnet::last_address", subnet->last_address().to_string(), last->to_string());
            }
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("utils", "ipv6_subnet_parse", IPv6_Subnet_Parsing_Tests);

#endif

#if defined(BOTAN_HAS_CPUID)

class CPUID_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("CPUID");

         const std::string cpuid_string = Botan::CPUID::to_string();
         result.test_success("CPUID::to_string doesn't crash");

         for(size_t b = 0; b != 32; ++b) {
            try {
               const auto bit = static_cast<uint32_t>(1) << b;
               // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
               const auto feat = Botan::CPUID::Feature(static_cast<Botan::CPUID::Feature::Bit>(bit));

               const std::string feat_str = feat.to_string();

               result.test_is_true("Feature string is not empty", !feat_str.empty());

               if(auto from_str = Botan::CPUID::Feature::from_string(feat_str)) {
                  result.test_u32_eq("Feature::from_string returns expected bit", from_str->as_u32(), bit);
               } else {
                  result.test_failure(
                     Botan::fmt("Feature::from_string didn't recognize its own output ({})", feat_str));
               }
            } catch(Botan::Invalid_State&) {
               // This will thrown if the bit is not a valid one
            }
         }

   #if defined(BOTAN_TARGET_ARCH_IS_X86_FAMILY)

         const auto bit = Botan::CPUID::Feature::SSE2;

         if(Botan::CPUID::has(bit)) {
            result.test_is_true("Output string includes sse2", cpuid_string.find("sse2") != std::string::npos);

            Botan::CPUID::clear_cpuid_bit(bit);

            result.test_is_false("After clearing cpuid bit, CPUID::has for SSE2 returns false", Botan::CPUID::has(bit));

            Botan::CPUID::initialize();  // reset state
            result.test_is_true("After reinitializing, CPUID::has for SSE2 returns true again", Botan::CPUID::has(bit));
         }
   #else
         BOTAN_UNUSED(cpuid_string);
   #endif

         return {result};
      }
};

BOTAN_REGISTER_SERIALIZED_TEST("utils", "cpuid", CPUID_Tests);

#endif

#if defined(BOTAN_HAS_UUID)

class UUID_Tests : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("UUID");

         const Botan::UUID empty_uuid;
         const Botan::UUID random_uuid1(this->rng());
         const Botan::UUID random_uuid2(this->rng());
         const Botan::UUID loaded_uuid(std::vector<uint8_t>(16, 4));

         result.test_throws("Cannot load wrong number of bytes",
                            []() { const Botan::UUID u(std::vector<uint8_t>(15)); });

         result.test_is_false("Empty UUID is empty", empty_uuid.is_valid());
         result.test_is_true("Empty UUID equals another empty UUID", empty_uuid == Botan::UUID());

         result.test_throws("Empty UUID cannot become a string", [&]() { empty_uuid.to_string(); });

         result.test_is_true("Random UUID not empty", random_uuid1.is_valid());
         result.test_is_true("Random UUID not empty", random_uuid2.is_valid());

         result.test_is_true("Random UUIDs are distinct", random_uuid1 != random_uuid2);
         result.test_is_true("Random UUIDs not equal to empty", random_uuid1 != empty_uuid);

         const std::string uuid4_str = loaded_uuid.to_string();
         result.test_str_eq("String matches expected", uuid4_str, "04040404-0404-0404-0404-040404040404");

         const std::string uuid_r1_str = random_uuid1.to_string();
         result.test_is_true("UUID from string matches", Botan::UUID(uuid_r1_str) == random_uuid1);

         class AllSame_RNG : public Botan::RandomNumberGenerator {
            public:
               explicit AllSame_RNG(uint8_t b) : m_val(b) {}

               void fill_bytes_with_input(std::span<uint8_t> output, std::span<const uint8_t> /* ignored */) override {
                  std::fill(output.begin(), output.end(), m_val);
               }

               std::string name() const override { return "zeros"; }

               bool accepts_input() const override { return false; }

               void clear() override {}

               bool is_seeded() const override { return true; }

            private:
               uint8_t m_val;
         };

         AllSame_RNG zeros(0x00);
         const Botan::UUID zero_uuid(zeros);
         result.test_str_eq(
            "Zero UUID matches expected", zero_uuid.to_string(), "00000000-0000-4000-8000-000000000000");

         AllSame_RNG ones(0xFF);
         const Botan::UUID ones_uuid(ones);
         result.test_str_eq(
            "Ones UUID matches expected", ones_uuid.to_string(), "FFFFFFFF-FFFF-4FFF-BFFF-FFFFFFFFFFFF");

         return {result};
      }
};

BOTAN_REGISTER_TEST("utils", "uuid", UUID_Tests);

#endif

class Formatter_Tests : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("Format utility");

         /*
         In a number of these tests, we are not strictly depending on the
         behavior, for instance checking `fmt("{}") == "{}"` is more about
         checking that we don't crash, rather than we return that precise string.
         */

         result.test_str_eq("test 1", Botan::fmt("hi"), "hi");
         result.test_str_eq("test 2", Botan::fmt("ignored", 5), "ignored");
         result.test_str_eq("test 3", Botan::fmt("answer is {}", 42), "answer is 42");
         result.test_str_eq("test 4", Botan::fmt("{", 5), "{");
         result.test_str_eq("test 4", Botan::fmt("{}"), "{}");
         result.test_str_eq("test 5", Botan::fmt("{} == '{}'", 5, "five"), "5 == 'five'");

         return {result};
      }
};

BOTAN_REGISTER_TEST("utils", "fmt", Formatter_Tests);

class ScopedCleanup_Tests : public Test {
   public:
      std::vector<Test::Result> run() override {
         return {
            CHECK("leaving a scope results in cleanup",
                  [](Test::Result& result) {
                     bool ran = false;
                     {
                        const auto clean = Botan::scoped_cleanup([&] { ran = true; });
                     }
                     result.test_is_true("cleanup ran", ran);
                  }),

            CHECK("leaving a function, results in cleanup",
                  [](Test::Result& result) {
                     bool ran = false;
                     bool fn_called = false;
                     const auto fn = [&] {
                        const auto clean = Botan::scoped_cleanup([&] { ran = true; });
                        fn_called = true;
                     };

                     result.test_is_true("cleanup not yet ran", !ran);
                     fn();
                     result.test_is_true("fn called", fn_called);
                     result.test_is_true("cleanup ran", ran);
                  }),

            CHECK("stack unwinding results in cleanup",
                  [](Test::Result& result) {
                     bool ran = false;
                     bool fn_called = false;
                     bool exception_caught = false;
                     const auto fn = [&] {
                        const auto clean = Botan::scoped_cleanup([&] { ran = true; });
                        fn_called = true;
                        throw std::runtime_error("test");
                     };

                     result.test_is_true("cleanup not yet ran", !ran);
                     try {
                        fn();
                     } catch(const std::exception&) {
                        exception_caught = true;
                     }

                     result.test_is_true("fn called", fn_called);
                     result.test_is_true("cleanup ran", ran);
                     result.test_is_true("exception caught", exception_caught);
                  }),

            CHECK("cleanup isn't called after disengaging",
                  [](Test::Result& result) {
                     bool ran = false;
                     {
                        auto clean = Botan::scoped_cleanup([&] { ran = true; });
                        clean.disengage();
                     }
                     result.test_is_true("cleanup not ran", !ran);
                  }),

         };
      }
};

BOTAN_REGISTER_TEST("utils", "scoped_cleanup", ScopedCleanup_Tests);

class HexDecoding : public Test {
   public:
      std::vector<Test::Result> run() override {
         return {
            CHECK("constexpr decoding to std::array<>",
                  [this](Test::Result& result) {
                     constexpr char char_array[] = {'d', 'e', 'a', 'd', 'b', 'e', 'e', 'f'};
                     result.test_sz_eq("char array does not contain null-terminator", sizeof(char_array), 8);
                     constexpr auto from_char_array = Botan::hex_decode_array(char_array);
                     result.test_sz_eq("4 bytes", from_char_array.size(), 4);
                     result.test_bin_eq("decoded char array", from_char_array, "DEADBEEF");

                     constexpr auto from_string_literal = Botan::hex_decode_array("baADcAFe133742");
                     result.test_sz_eq("7 bytes", from_string_literal.size(), 7);
                     result.test_bin_eq("decoded string literal", from_string_literal, "BaaDCafE133742");

                     // the smallest valid input: just the null terminator
                     const auto from_empty_char_array = Botan::hex_decode_array("");
                     result.test_sz_eq("0 bytes", from_empty_char_array.size(), 0);

                     char random_char_array[17] = {};
                     for(size_t i = 0; i < sizeof(random_char_array) - 1 /* zero termination */; ++i) {
                        const auto chr = Test::rng().next_byte() % 16;
                        random_char_array[i] =
                           (chr < 10) ? static_cast<uint8_t>('0' + chr) : static_cast<uint8_t>('a' + chr - 10);
                     }

                     // random_char_array is not known at compile-time, hence no constexpr
                     const auto from_random_char_array = Botan::hex_decode_array(random_char_array);
                     result.test_sz_eq("8 bytes", from_random_char_array.size(), 8);
                     result.test_bin_eq(
                        "decoded random char array", from_random_char_array, Botan::hex_decode(random_char_array));
                  }),

            CHECK("constexpr hex literal",
                  [](Test::Result& result) {
                     using namespace Botan::literals;

                     constexpr auto from_literal = "deaDBeef42"_hex;
                     result.test_sz_eq("5 bytes", from_literal.size(), 5);
                     result.test_bin_eq("decoded literal", from_literal, "DEADBEEF42");

                     constexpr auto from_literal_with_colon = "ba:ad:ca:fe"_hex;
                     result.test_sz_eq("4 bytes", from_literal_with_colon.size(), 4);
                     result.test_bin_eq("decoded literal with colons", from_literal_with_colon, "baadcafe");

                     constexpr auto from_literal_with_whitespace = "c0 01 be ef"_hex;
                     result.test_sz_eq("4 bytes", from_literal_with_whitespace.size(), 4);
                     result.test_bin_eq("decoded literal with whitespace", from_literal_with_whitespace, "c001beef");

                     constexpr auto from_empty_literal = ""_hex;
                     result.test_sz_eq("0 bytes", from_empty_literal.size(), 0);
                  }),

            CHECK("runtime decoding of a non-null-terminated char array",
                  [](Test::Result& result) {
                     struct Buffer {
                           char hex[8];    // deliberately not null-terminated
                           char after[8];  // strlen() would wrongly consume this
                     } buf{};

                     for(size_t i = 0; i < sizeof(buf.hex); ++i) {
                        buf.hex[i] = "deadbeef"[i];
                        buf.after[i] = 'X';
                     }

                     const auto from_char_array = Botan::hex_decode_array(buf.hex);
                     result.test_sz_eq("4 bytes", from_char_array.size(), 4);
                     result.test_bin_eq("decoded non-null-terminated char array", from_char_array, "DEADBEEF");
                  }),

            CHECK("runtime decoding error cases",
                  [](Test::Result& result) {
                     char odd_length[7];
                     for(size_t i = 0; i < sizeof(odd_length); ++i) {
                        odd_length[i] = "deadbee"[i];
                     }

                     result.test_throws("odd number of hex characters", [&] { Botan::hex_decode_array(odd_length); });

                     char embedded_null[10];
                     const char pattern[10] = {'d', 'e', 'a', 'd', '\0', 'b', 'e', 'e', 'f', 'X'};
                     for(size_t i = 0; i < sizeof(embedded_null); ++i) {
                        embedded_null[i] = pattern[i];
                     }

                     result.test_throws("embedded null is not a hex character",
                                        [&] { Botan::hex_decode_array(embedded_null); });
                  }),
         };
      }
};

BOTAN_REGISTER_TEST("utils", "hex_decode", HexDecoding);

}  // namespace

}  // namespace Botan_Tests
