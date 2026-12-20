/*
* SHA-3
* (C) 2010,2016 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/sha3.h>

#include <botan/exceptn.h>
#include <botan/mem_ops.h>
#include <botan/internal/fmt.h>
#include <botan/internal/keccak_perm.h>

namespace Botan {

SHA_3::SHA_3(size_t output_bits) :
      m_keccak({.capacity_bits = output_bits * 2, .padding = KeccakPadding::sha3()}), m_output_length(output_bits / 8) {
   // We only support the parameters for SHA-3 in this constructor

   if(output_bits != 224 && output_bits != 256 && output_bits != 384 && output_bits != 512) {
      throw Invalid_Argument(fmt("SHA_3: Invalid output length {}", output_bits));
   }
}

std::string SHA_3::name() const {
   return fmt("SHA-3({})", m_output_length * 8);
}

std::string SHA_3::provider() const {
   return m_keccak.provider();
}

std::unique_ptr<HashFunction> SHA_3::copy_state() const {
   return std::make_unique<SHA_3>(*this);
}

std::unique_ptr<HashFunction> SHA_3::new_object() const {
   return std::make_unique<SHA_3>(m_output_length * 8);
}

void SHA_3::clear() {
   m_keccak.clear();
}

// The sponge state, then the absorb cursor
size_t SHA_3::saved_state_length() const {
   return Keccak_Permutation::state_bytes() + sizeof(uint64_t);
}

void SHA_3::save_state(std::span<uint8_t> state) const {
   BOTAN_ARG_CHECK(state.size() == saved_state_length(), "Invalid hash state length");
   const uint64_t cursor = m_keccak.cursor();
   typecast_copy(state.first(Keccak_Permutation::state_bytes()), m_keccak.state());
   typecast_copy(state.last(sizeof(cursor)), cursor);
}

void SHA_3::restore_state(std::span<const uint8_t> state) {
   BOTAN_ARG_CHECK(state.size() == saved_state_length(), "Invalid hash state length");
   const auto cursor = typecast_copy<uint64_t>(state.last(sizeof(uint64_t)));
   BOTAN_ARG_CHECK(cursor < m_keccak.byte_rate(), "Invalid hash state");
   typecast_copy(m_keccak.state(), state.first(Keccak_Permutation::state_bytes()));
   m_keccak._cursor() = static_cast<size_t>(cursor);
}

void SHA_3::add_data(std::span<const uint8_t> input) {
   m_keccak.absorb(input);
}

void SHA_3::final_result(std::span<uint8_t> output) {
   m_keccak.finish();
   m_keccak.squeeze(output);
   m_keccak.clear();
}

}  // namespace Botan
