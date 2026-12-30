/*
* (C) 1999-2007,2025 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/raw_sig_padding.h>

#include <botan/exceptn.h>
#include <botan/hash.h>
#include <botan/mem_ops.h>
#include <botan/pk_options_readers.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/fmt.h>
#include <botan/internal/pk_options_impl.h>

namespace Botan {

SignRawBytes::SignRawBytes(const PK_Signature_Options_Reader& options) :
      m_expected_size([&]() -> size_t {
         acknowledge_always_deterministic(options);

         // If the caller named the hash they used, the input length is checked against it
         if(options.using_externally_computed_prehash()) {
            if(auto prehash = externally_computed_prehash_name(options)) {
               return HashFunction::create_or_throw(*prehash)->output_length();
            }
         }
         return 0;
      }()) {}

std::string SignRawBytes::name() const {
   if(m_expected_size > 0) {
      return fmt("Raw({})", m_expected_size);
   }
   return "Raw";
}

void SignRawBytes::update(std::span<const uint8_t> input) {
   // The input is just accumulated into the buffer
   m_message.insert(m_message.end(), input.begin(), input.end());
}

std::vector<uint8_t> SignRawBytes::raw_data() {
   /*
   * Return the provided data. If a specific length was indicated (eg for a prehash),
   * check that.
   */

   if(m_expected_size > 0 && m_message.size() != m_expected_size) {
      throw Invalid_Argument(
         fmt("SignRawBytes was configured to use a {} byte hash but instead was used for a {} byte hash",
             m_expected_size,
             m_message.size()));
   }

   std::vector<uint8_t> output;
   std::swap(m_message, output);
   return output;
}

std::vector<uint8_t> SignRawBytes::encoding_of(std::span<const uint8_t> msg,
                                               size_t /*output_bits*/,
                                               RandomNumberGenerator& /*rng*/) {
   if(m_expected_size > 0 && msg.size() != m_expected_size) {
      throw Invalid_Argument(
         fmt("SignRawBytes was configured to use a {} byte hash but instead was used for a {} byte hash",
             m_expected_size,
             msg.size()));
   }

   return std::vector<uint8_t>(msg.begin(), msg.end());
}

bool SignRawBytes::verify(std::span<const uint8_t> coded, std::span<const uint8_t> raw, size_t /*key_bits*/) {
   if(m_expected_size > 0 && raw.size() != m_expected_size) {
      return false;
   }

   if(raw.size() > coded.size()) {
      // handle zero padding differences
      const size_t expected_lz = raw.size() - coded.size();
      const auto zeros_ok = CT::all_zeros(raw.data(), expected_lz);
      const auto contents_ok = CT::is_equal(coded.data(), raw.data() + expected_lz, coded.size());
      return (zeros_ok & contents_ok).as_bool();
   }

   return constant_time_compare(coded, raw);
}

}  // namespace Botan
