/**
 * Utils for HSS/LMS
 * (C) 2023 Jack Lloyd
 *     2023 Fabian Albert, Philippe Lieser - Rohde & Schwarz Cybersecurity GmbH
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#include <botan/internal/hss_lms_utils.h>

#include <botan/exceptn.h>
#include <botan/internal/fmt.h>

namespace Botan {

size_t hss_lms_hash_output_length(std::string_view hash_name) {
   if(hash_name == "SHA-256" || hash_name == "SHAKE-256(256)") {
      return 32;
   }
   if(hash_name == "Truncated(SHA-256,192)" || hash_name == "SHAKE-256(192)") {
      return 24;
   }
   throw Invalid_Argument(fmt("Unsupported HSS-LMS hash function {}", hash_name));
}

// The magic numbers in the initializer list below reflect the structure of the
// m_input_buffer member and must be updated if any of the pre-defined
// std::span<>s are changed.
PseudorandomKeyGeneration::PseudorandomKeyGeneration(std::span<const uint8_t> identifier) :
      m_input_buffer(identifier.size() + 7),
      m_q(std::span(m_input_buffer).last<7>().first<4>()),
      m_i(std::span(m_input_buffer).last<3>().first<2>()),
      m_j(std::span(m_input_buffer).last<1>()) {
   copy_mem(std::span(m_input_buffer).first(identifier.size()), identifier);
}

void PseudorandomKeyGeneration::gen(std::span<uint8_t> out, HashFunction& hash, std::span<const uint8_t> seed) const {
   hash.update(m_input_buffer);
   hash.update(seed);
   hash.final(out);
}

}  // namespace Botan
