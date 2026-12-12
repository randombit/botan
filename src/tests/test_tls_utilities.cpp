/*
* (C) 2026 René Meusel - Rohde & Schwarz Networks and Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_TLS_13)

   #include <botan/exceptn.h>
   #include <botan/internal/fmt.h>
   #include <botan/internal/tls_types_13.h>
   #include <limits>
   #include <optional>
   #include <tuple>
   #include <vector>

using namespace Botan::TLS;

namespace Botan_Tests {

namespace {

std::vector<Test::Result> test_epoch_numbers() {
   enum class Kind : uint8_t { Unprotected, EarlyTraffic, HandshakeTraffic, ApplicationTraffic };

   struct Epoch {
         EpochNumber epoch;
         EpochNumber::value_type index;
         Kind kind;
         std::optional<EpochNumber::value_type> application_traffic_index;
         bool exhausted_for_dtls;
   };

   constexpr auto max = std::numeric_limits<EpochNumber::value_type>::max();

   const std::vector<Epoch> epochs = {
      {EpochNumber::unprotected(), 0, Kind::Unprotected, std::nullopt, false},
      {EpochNumber::early_traffic(), 1, Kind::EarlyTraffic, std::nullopt, false},
      {EpochNumber::handshake_traffic(), 2, Kind::HandshakeTraffic, std::nullopt, false},
      {EpochNumber::create(3), 3, Kind::ApplicationTraffic, 0, false},
      {EpochNumber::create(42), 42, Kind::ApplicationTraffic, 39, false},
      {EpochNumber::create(1234), 1234, Kind::ApplicationTraffic, 1231, false},
      // RFC 9147 8. (Errata-ID 8050) allows epochs up to 2^16-2
      {EpochNumber::create(0xFFFE), 0xFFFE, Kind::ApplicationTraffic, 0xFFFB, false},
      {EpochNumber::create(0xFFFF), 0xFFFF, Kind::ApplicationTraffic, 0xFFFC, true},
      {EpochNumber::create(0x10000), 0x10000, Kind::ApplicationTraffic, 0xFFFD, true},
      {EpochNumber::create(max), max, Kind::ApplicationTraffic, max - 3, true},
   };

   Test::Result result("TLS epoch numbers");

   for(const auto& e : epochs) {
      const auto what = [&](std::string_view property) { return Botan::fmt("epoch {} {}", e.index, property); };

      result.test_u64_eq(what("index"), e.epoch.index(), e.index);
      result.test_bool_eq(what("is unprotected"), e.epoch.is_unprotected(), e.kind == Kind::Unprotected);
      result.test_bool_eq(what("is protected"), e.epoch.is_protected(), e.kind != Kind::Unprotected);
      result.test_bool_eq(what("is early traffic"), e.epoch.is_early_traffic(), e.kind == Kind::EarlyTraffic);
      result.test_bool_eq(
         what("is handshake traffic"), e.epoch.is_handshake_traffic(), e.kind == Kind::HandshakeTraffic);
      result.test_bool_eq(
         what("is application traffic"), e.epoch.is_application_traffic(), e.kind == Kind::ApplicationTraffic);
      result.test_opt_u64_eq(
         what("application traffic index"), e.epoch.application_traffic_index(), e.application_traffic_index);
      result.test_bool_eq(what("is exhausted for DTLS"), e.epoch.is_exhausted_for_dtls(), e.exhausted_for_dtls);

      if(e.index < max) {
         result.test_u64_eq(what("is followed by the next index"), e.epoch.next().index(), e.index + 1);
      } else {
         result.test_throws<Botan::Invalid_State>(what("cannot be advanced"), [&] { std::ignore = e.epoch.next(); });
      }
   }

   result.test_u64_eq("advanced thrice", EpochNumber::unprotected().next().next().next().index(), 3);

   result.test_is_true("equal epochs", EpochNumber::unprotected() == EpochNumber::create(0));
   result.test_is_true("unequal epochs", EpochNumber::unprotected() != EpochNumber::unprotected().next());
   result.test_is_true("epoch is not greater than itself", !(EpochNumber::unprotected() > EpochNumber::create(0)));
   for(size_t i = 1; i < epochs.size(); ++i) {
      result.test_is_true("epochs order by index", epochs[i - 1].epoch < epochs[i].epoch);
   }

   return {result};
}

BOTAN_REGISTER_TEST_FN("tls", "tls_epoch_number", test_epoch_numbers);

}  // namespace

}  // namespace Botan_Tests

#endif
