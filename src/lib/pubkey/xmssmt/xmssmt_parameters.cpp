/*
 * XMSS^MT Parameters
 * Describes a signature method for XMSS^MT, as defined in:
 * [1] XMSS: Extended Hash-Based Signatures,
 *     Request for Comments: 8391
 *     Release: May 2018.
 *     https://datatracker.ietf.org/doc/rfc8391/
 * [2] Recommendation for Stateful Hash-Based Signature Schemes
 *     NIST Special Publication 800-208
 *     Release: October 2020.
 *     https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf
 *
 * (C) 2026 Johannes Roth - MTG AG
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#include <botan/xmssmt_parameters.h>

#include <botan/exceptn.h>
#include <botan/internal/fmt.h>
#include <botan/internal/loadstor.h>
#include <array>
#include <string>

namespace Botan {

namespace {

struct XMSSMT_Hash final {
      XMSS_WOTS_Parameters::ots_algorithm_t wots_oid;
      std::string_view name;
      size_t hash_id_size;
};

constexpr XMSSMT_Hash SHA2_256{XMSS_WOTS_Parameters::WOTSP_SHA2_256, "SHA-256", 32};
constexpr XMSSMT_Hash SHA2_512{XMSS_WOTS_Parameters::WOTSP_SHA2_512, "SHA-512", 64};
constexpr XMSSMT_Hash SHAKE128_256{XMSS_WOTS_Parameters::WOTSP_SHAKE_256, "SHAKE-128(256)", 32};
constexpr XMSSMT_Hash SHAKE256_512{XMSS_WOTS_Parameters::WOTSP_SHAKE_512, "SHAKE-256(512)", 64};
constexpr XMSSMT_Hash SHA2_192{XMSS_WOTS_Parameters::WOTSP_SHA2_192, "Truncated(SHA-256,192)", 4};
constexpr XMSSMT_Hash SHAKE256_256{XMSS_WOTS_Parameters::WOTSP_SHAKE_256_256, "SHAKE-256(256)", 32};
constexpr XMSSMT_Hash SHAKE256_192{XMSS_WOTS_Parameters::WOTSP_SHAKE_256_192, "SHAKE-256(192)", 4};

struct XMSSMT_Parameter_Set final {
      XMSSMT_Parameters::xmssmt_algorithm_t oid;
      std::string_view name;
      const XMSSMT_Hash& hash;
      uint8_t height;
      uint8_t layers;
};

using enum XMSSMT_Parameters::xmssmt_algorithm_t;

constexpr auto XMSSMT_PARAMETER_SETS = std::to_array<XMSSMT_Parameter_Set>({
   {XMSSMT_SHA2_20_2_256, "XMSSMT-SHA2_20/2_256", SHA2_256, 20, 2},
   {XMSSMT_SHA2_20_4_256, "XMSSMT-SHA2_20/4_256", SHA2_256, 20, 4},
   {XMSSMT_SHA2_40_2_256, "XMSSMT-SHA2_40/2_256", SHA2_256, 40, 2},
   {XMSSMT_SHA2_40_4_256, "XMSSMT-SHA2_40/4_256", SHA2_256, 40, 4},
   {XMSSMT_SHA2_40_8_256, "XMSSMT-SHA2_40/8_256", SHA2_256, 40, 8},
   {XMSSMT_SHA2_60_3_256, "XMSSMT-SHA2_60/3_256", SHA2_256, 60, 3},
   {XMSSMT_SHA2_60_6_256, "XMSSMT-SHA2_60/6_256", SHA2_256, 60, 6},
   {XMSSMT_SHA2_60_12_256, "XMSSMT-SHA2_60/12_256", SHA2_256, 60, 12},

   {XMSSMT_SHA2_20_2_512, "XMSSMT-SHA2_20/2_512", SHA2_512, 20, 2},
   {XMSSMT_SHA2_20_4_512, "XMSSMT-SHA2_20/4_512", SHA2_512, 20, 4},
   {XMSSMT_SHA2_40_2_512, "XMSSMT-SHA2_40/2_512", SHA2_512, 40, 2},
   {XMSSMT_SHA2_40_4_512, "XMSSMT-SHA2_40/4_512", SHA2_512, 40, 4},
   {XMSSMT_SHA2_40_8_512, "XMSSMT-SHA2_40/8_512", SHA2_512, 40, 8},
   {XMSSMT_SHA2_60_3_512, "XMSSMT-SHA2_60/3_512", SHA2_512, 60, 3},
   {XMSSMT_SHA2_60_6_512, "XMSSMT-SHA2_60/6_512", SHA2_512, 60, 6},
   {XMSSMT_SHA2_60_12_512, "XMSSMT-SHA2_60/12_512", SHA2_512, 60, 12},

   {XMSSMT_SHAKE_20_2_256, "XMSSMT-SHAKE_20/2_256", SHAKE128_256, 20, 2},
   {XMSSMT_SHAKE_20_4_256, "XMSSMT-SHAKE_20/4_256", SHAKE128_256, 20, 4},
   {XMSSMT_SHAKE_40_2_256, "XMSSMT-SHAKE_40/2_256", SHAKE128_256, 40, 2},
   {XMSSMT_SHAKE_40_4_256, "XMSSMT-SHAKE_40/4_256", SHAKE128_256, 40, 4},
   {XMSSMT_SHAKE_40_8_256, "XMSSMT-SHAKE_40/8_256", SHAKE128_256, 40, 8},
   {XMSSMT_SHAKE_60_3_256, "XMSSMT-SHAKE_60/3_256", SHAKE128_256, 60, 3},
   {XMSSMT_SHAKE_60_6_256, "XMSSMT-SHAKE_60/6_256", SHAKE128_256, 60, 6},
   {XMSSMT_SHAKE_60_12_256, "XMSSMT-SHAKE_60/12_256", SHAKE128_256, 60, 12},

   {XMSSMT_SHAKE_20_2_512, "XMSSMT-SHAKE_20/2_512", SHAKE256_512, 20, 2},
   {XMSSMT_SHAKE_20_4_512, "XMSSMT-SHAKE_20/4_512", SHAKE256_512, 20, 4},
   {XMSSMT_SHAKE_40_2_512, "XMSSMT-SHAKE_40/2_512", SHAKE256_512, 40, 2},
   {XMSSMT_SHAKE_40_4_512, "XMSSMT-SHAKE_40/4_512", SHAKE256_512, 40, 4},
   {XMSSMT_SHAKE_40_8_512, "XMSSMT-SHAKE_40/8_512", SHAKE256_512, 40, 8},
   {XMSSMT_SHAKE_60_3_512, "XMSSMT-SHAKE_60/3_512", SHAKE256_512, 60, 3},
   {XMSSMT_SHAKE_60_6_512, "XMSSMT-SHAKE_60/6_512", SHAKE256_512, 60, 6},
   {XMSSMT_SHAKE_60_12_512, "XMSSMT-SHAKE_60/12_512", SHAKE256_512, 60, 12},

   {XMSSMT_SHA2_20_2_192, "XMSSMT-SHA2_20/2_192", SHA2_192, 20, 2},
   {XMSSMT_SHA2_20_4_192, "XMSSMT-SHA2_20/4_192", SHA2_192, 20, 4},
   {XMSSMT_SHA2_40_2_192, "XMSSMT-SHA2_40/2_192", SHA2_192, 40, 2},
   {XMSSMT_SHA2_40_4_192, "XMSSMT-SHA2_40/4_192", SHA2_192, 40, 4},
   {XMSSMT_SHA2_40_8_192, "XMSSMT-SHA2_40/8_192", SHA2_192, 40, 8},
   {XMSSMT_SHA2_60_3_192, "XMSSMT-SHA2_60/3_192", SHA2_192, 60, 3},
   {XMSSMT_SHA2_60_6_192, "XMSSMT-SHA2_60/6_192", SHA2_192, 60, 6},
   {XMSSMT_SHA2_60_12_192, "XMSSMT-SHA2_60/12_192", SHA2_192, 60, 12},

   {XMSSMT_SHAKE256_20_2_256, "XMSSMT-SHAKE256_20/2_256", SHAKE256_256, 20, 2},
   {XMSSMT_SHAKE256_20_4_256, "XMSSMT-SHAKE256_20/4_256", SHAKE256_256, 20, 4},
   {XMSSMT_SHAKE256_40_2_256, "XMSSMT-SHAKE256_40/2_256", SHAKE256_256, 40, 2},
   {XMSSMT_SHAKE256_40_4_256, "XMSSMT-SHAKE256_40/4_256", SHAKE256_256, 40, 4},
   {XMSSMT_SHAKE256_40_8_256, "XMSSMT-SHAKE256_40/8_256", SHAKE256_256, 40, 8},
   {XMSSMT_SHAKE256_60_3_256, "XMSSMT-SHAKE256_60/3_256", SHAKE256_256, 60, 3},
   {XMSSMT_SHAKE256_60_6_256, "XMSSMT-SHAKE256_60/6_256", SHAKE256_256, 60, 6},
   {XMSSMT_SHAKE256_60_12_256, "XMSSMT-SHAKE256_60/12_256", SHAKE256_256, 60, 12},

   {XMSSMT_SHAKE256_20_2_192, "XMSSMT-SHAKE256_20/2_192", SHAKE256_192, 20, 2},
   {XMSSMT_SHAKE256_20_4_192, "XMSSMT-SHAKE256_20/4_192", SHAKE256_192, 20, 4},
   {XMSSMT_SHAKE256_40_2_192, "XMSSMT-SHAKE256_40/2_192", SHAKE256_192, 40, 2},
   {XMSSMT_SHAKE256_40_4_192, "XMSSMT-SHAKE256_40/4_192", SHAKE256_192, 40, 4},
   {XMSSMT_SHAKE256_40_8_192, "XMSSMT-SHAKE256_40/8_192", SHAKE256_192, 40, 8},
   {XMSSMT_SHAKE256_60_3_192, "XMSSMT-SHAKE256_60/3_192", SHAKE256_192, 60, 3},
   {XMSSMT_SHAKE256_60_6_192, "XMSSMT-SHAKE256_60/6_192", SHAKE256_192, 60, 6},
   {XMSSMT_SHAKE256_60_12_192, "XMSSMT-SHAKE256_60/12_192", SHAKE256_192, 60, 12},
});

// The registry assigns consecutive IDs starting at one, allowing direct lookup by ID.
static_assert([] {
   for(size_t i = 0; i != XMSSMT_PARAMETER_SETS.size(); ++i) {
      if(XMSSMT_PARAMETER_SETS[i].oid != i + 1) {
         return false;
      }
   }
   return true;
}());

}  // namespace

XMSSMT_Parameters XMSSMT_Parameters::from_encoded_key(std::span<const uint8_t> raw_key) {
   if(raw_key.size() < sizeof(uint32_t)) {
      throw Decoding_Error("XMSS^MT key is too short");
   }

   try {
      return from_id(static_cast<xmssmt_algorithm_t>(load_be<uint32_t>(raw_key.data(), 0)));
   } catch(const Not_Implemented&) {
      throw Decoding_Error("Unknown XMSS^MT algorithm id in encoded key");
   }
}

XMSSMT_Parameters::xmssmt_algorithm_t XMSSMT_Parameters::xmssmt_id_from_string(std::string_view param_set) {
   for(const auto& params : XMSSMT_PARAMETER_SETS) {
      if(params.name == param_set) {
         return params.oid;
      }
   }

   throw Lookup_Error(fmt("Unknown XMSS^MT algorithm param '{}'", param_set));
}

std::string_view XMSSMT_Parameters::hash_function_name() const {
   return XMSSMT_PARAMETER_SETS[m_oid - 1].hash.name;
}

std::string_view XMSSMT_Parameters::name() const {
   return XMSSMT_PARAMETER_SETS[m_oid - 1].name;
}

XMSSMT_Parameters XMSSMT_Parameters::from_name(std::string_view param_set) {
   return from_id(xmssmt_id_from_string(param_set));
}

XMSSMT_Parameters XMSSMT_Parameters::from_id(xmssmt_algorithm_t oid) {
   if(oid == 0 || oid > XMSSMT_PARAMETER_SETS.size()) {
      throw Not_Implemented("Algorithm id does not match any known XMSS^MT algorithm id:" + std::to_string(oid));
   }

   const auto& params = XMSSMT_PARAMETER_SETS[oid - 1];
   const auto wots = XMSS_WOTS_Parameters::from_id(params.hash.wots_oid);
   return XMSSMT_Parameters(
      oid, wots.oid(), wots.element_size(), params.hash.hash_id_size, params.height, params.layers, wots.len());
}

}  // namespace Botan
