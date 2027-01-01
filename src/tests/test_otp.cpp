/*
* OTP tests
* (C) 2017 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_HOTP) && defined(BOTAN_HAS_TOTP)
   #include <botan/hash.h>
   #include <botan/otp.h>
   #include <botan/internal/calendar.h>
   #include <botan/internal/fmt.h>
   #include <botan/internal/parsing.h>
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_HOTP) && defined(BOTAN_HAS_TOTP)

uint32_t parse_otp(std::string_view otp) {
   // OTP is zero padded to the specified number of digits
   if(const auto v = Botan::parse_u32(otp, Botan::LeadingZeros::Allow)) {
      return *v;
   }
   throw Test_Error(Botan::fmt("Invalid OTP value '{}'", otp));
}

class HOTP_KAT_Tests final : public Text_Based_Test {
   public:
      HOTP_KAT_Tests() : Text_Based_Test("otp/hotp.vec", "Key,Digits,Counter,OTP") {}

      bool clear_between_callbacks() const override { return false; }

      Test::Result run_one_test(const std::string& hash_algo, const VarMap& vars) override {
         Test::Result result("HOTP " + hash_algo);

         const auto hash_test = Botan::HashFunction::create(hash_algo);
         if(!hash_test) {
            return {result};
         }

         const auto key = Botan::SymmetricKey(vars.get_req_bin("Key"));
         const uint32_t otp = parse_otp(vars.get_req_str("OTP"));
         const uint64_t counter = vars.get_req_sz("Counter");
         const size_t digits = vars.get_req_sz("Digits");

         Botan::HOTP hotp(key, hash_algo, digits);

         result.test_u32_eq("OTP", hotp.generate_hotp(counter), otp);

         std::pair<bool, uint64_t> otp_res = hotp.verify_hotp(otp, counter, 0);
         result.test_is_true("OTP verify result", otp_res.first);
         result.test_u64_eq("OTP verify next counter", otp_res.second, counter + 1);

         // Test invalid OTP
         otp_res = hotp.verify_hotp(otp + 1, counter, 0);
         result.test_is_false("OTP verify result", otp_res.first);
         result.test_u64_eq("OTP verify next counter", otp_res.second, counter);

         // Test invalid OTP with long range
         otp_res = hotp.verify_hotp(otp + 1, counter, 100);
         result.test_is_false("OTP verify result", otp_res.first);
         result.test_u64_eq("OTP verify next counter", otp_res.second, counter);

         // Test valid OTP with long range
         const uint64_t starting_counter = (counter >= 90) ? (counter - 90) : uint64_t(0);
         otp_res = hotp.verify_hotp(otp, starting_counter, 100);
         result.test_is_true("OTP verify result", otp_res.first);
         result.test_u64_eq("OTP verify next counter", otp_res.second, counter + 1);

         return result;
      }
};

BOTAN_REGISTER_TEST("otp", "otp_hotp", HOTP_KAT_Tests);

class TOTP_KAT_Tests final : public Text_Based_Test {
   public:
      TOTP_KAT_Tests() : Text_Based_Test("otp/totp.vec", "Key,Digits,Timestep,Timestamp,OTP") {}

      bool clear_between_callbacks() const override { return false; }

      Test::Result run_one_test(const std::string& hash_algo, const VarMap& vars) override {
         Test::Result result("TOTP " + hash_algo);

         const auto hash_test = Botan::HashFunction::create(hash_algo);
         if(!hash_test) {
            return {result};
         }

         const auto key = Botan::SymmetricKey(vars.get_req_bin("Key"));
         const uint32_t otp = parse_otp(vars.get_req_str("OTP"));
         const size_t digits = vars.get_req_sz("Digits");
         const size_t timestep = vars.get_req_sz("Timestep");
         const std::string timestamp = vars.get_req_str("Timestamp");

         Botan::TOTP totp(key, hash_algo, digits, timestep);

         const std::chrono::system_clock::time_point time = from_timestring(timestamp);
         const std::chrono::system_clock::time_point later_time = time + std::chrono::seconds(timestep);
         const std::chrono::system_clock::time_point too_late = time + std::chrono::seconds(2 * timestep);
         const std::chrono::system_clock::time_point earlier_time = time - std::chrono::seconds(timestep);
         const std::chrono::system_clock::time_point too_early = time - std::chrono::seconds(2 * timestep);

         result.test_u32_eq("TOTP generate", totp.generate_totp(time), otp);

         result.test_is_true("TOTP verify valid", totp.verify_totp(otp, time, 0));
         result.test_is_false("TOTP verify invalid", totp.verify_totp(otp ^ 1, time, 0));
         result.test_is_false("TOTP verify time slip", totp.verify_totp(otp, later_time, 0));
         result.test_is_true("TOTP verify time slip allowed", totp.verify_totp(otp, later_time, 1));
         result.test_is_false("TOTP verify time slip out of range", totp.verify_totp(otp, too_late, 1));
         result.test_is_false("TOTP verify early clock", totp.verify_totp(otp, earlier_time, 1));
         result.test_is_true("TOTP verify early clock allowed", totp.verify_totp(otp, earlier_time, 0, 1));
         result.test_is_false("TOTP verify early clock out of range", totp.verify_totp(otp, too_early, 0, 1));

         return result;
      }

   private:
      static std::chrono::system_clock::time_point from_timestring(const std::string& time_str) {
         if(time_str.size() != 19) {
            throw Test_Error("Invalid TOTP timestamp string " + time_str);
         }
         const auto parse_field = [](std::string_view s) { return Botan::parse_u32(s, Botan::LeadingZeros::Allow); };

         // YYYY-MM-DDTHH:MM:SS
         // 0123456789012345678
         const auto year = parse_field(time_str.substr(0, 4));
         const auto month = parse_field(time_str.substr(5, 2));
         const auto day = parse_field(time_str.substr(8, 2));
         const auto hour = parse_field(time_str.substr(11, 2));
         const auto minute = parse_field(time_str.substr(14, 2));
         const auto second = parse_field(time_str.substr(17, 2));

         if(year && month && day && hour && minute && second) {
            return Botan::calendar_point(*year, *month, *day, *hour, *minute, *second).to_std_timepoint();
         } else {
            throw Test_Error("Invalid TOTP timestamp string " + time_str);
         }
      }
};

BOTAN_REGISTER_TEST("otp", "otp_totp", TOTP_KAT_Tests);

#endif

}  // namespace

}  // namespace Botan_Tests
