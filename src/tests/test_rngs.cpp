/*
* (C) 2023 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "test_rng.h"

#include <botan/hex.h>
#include <algorithm>
#include <array>

#if defined(BOTAN_HAS_AES)
   #include <botan/block_cipher.h>
   #include <botan/internal/loadstor.h>
#endif

namespace Botan_Tests {

std::vector<uint8_t> rng_output_for_mod_n(std::span<const uint8_t> k) {
   // Must match the value in big_rand.cpp
   constexpr size_t BigIntRandomModOversampleBytes = 16;

   // Sized up front since GCC gives a bogus -Warray-bounds if k is appended instead
   std::vector<uint8_t> out(k.size() + BigIntRandomModOversampleBytes);
   // Leave the first bytes all zero so the reduction results in exactly k
   std::copy(k.begin(), k.end(), out.begin() + BigIntRandomModOversampleBytes);
   return out;
}

uint8_t Fixed_Output_RNG::random() {
   if(m_buf_pos >= m_buf.size()) {
      if(m_fallback.has_value()) {
         return m_fallback.value()->next_byte();
      } else {
         throw Test_Error("Fixed output RNG ran out of bytes, test bug?");
      }
   }

   const uint8_t out = m_buf[m_buf_pos];
   m_buf_pos += 1;
   return out;
}

Fixed_Output_RNG::Fixed_Output_RNG(const std::string& in_str) {
   std::vector<uint8_t> in = Botan::hex_decode(in_str);
   m_buf.insert(m_buf.end(), in.begin(), in.end());
}

Fixed_Output_RNG::Fixed_Output_RNG(RandomNumberGenerator& rng, size_t len) {
   std::vector<uint8_t> output;
   rng.random_vec(output, len);
   m_buf.insert(m_buf.end(), output.begin(), output.end());
}

#if defined(BOTAN_HAS_AES)

CTR_DRBG_AES256::~CTR_DRBG_AES256() = default;

void CTR_DRBG_AES256::clear() {
   const uint8_t zeros[32] = {0};
   m_cipher->set_key(zeros, 32);
   m_V0 = 0;
   m_V1 = 0;
}

void CTR_DRBG_AES256::fill_bytes_with_input(std::span<uint8_t> output, std::span<const uint8_t> input) {
   if(!input.empty()) {
      if(input.size() != 48) {
         throw Test_Error("CTR_DRBG(AES-256) assumes 48 byte input");
      }

      clear();
      update(input);
   }

   if(!output.empty()) {
      const size_t full_blocks = output.size() / 16;
      const size_t leftover_bytes = output.size() % 16;

      for(size_t i = 0; i != full_blocks; ++i) {
         incr_V_into(output.subspan(i * 16, 16));
      }

      m_cipher->encrypt_n(output.data(), output.data(), full_blocks);

      if(leftover_bytes > 0) {
         uint8_t block[16];
         incr_V_into(block);
         m_cipher->encrypt(block);
         Botan::copy_mem(output.subspan(full_blocks * 16).data(), block, leftover_bytes);
      }

      update({});
   }
}

CTR_DRBG_AES256::CTR_DRBG_AES256(std::span<const uint8_t> seed) :
      m_cipher(Botan::BlockCipher::create_or_throw("AES-256")) {
   add_entropy(seed);
}

void CTR_DRBG_AES256::incr_V_into(std::span<uint8_t> output) {
   BOTAN_ASSERT_NOMSG(output.size() == 16);

   m_V1 += 1;
   if(m_V1 == 0) {
      m_V0 += 1;
   }

   Botan::store_be<uint64_t>(output.data(), m_V0, m_V1);
}

void CTR_DRBG_AES256::update(std::span<const uint8_t> provided_data) {
   std::array<uint8_t, 3 * 16> temp = {0};

   const std::span<uint8_t> t(temp);
   for(size_t i = 0; i != 3; ++i) {
      incr_V_into(t.subspan(16 * i, 16));
   }

   m_cipher->encrypt_n(temp.data(), temp.data(), 3);

   if(!provided_data.empty()) {
      BOTAN_ASSERT_NOMSG(provided_data.size() == temp.size());
      for(size_t i = 0; i != provided_data.size(); i++) {
         temp[i] ^= provided_data[i];
      }
   }

   m_cipher->set_key(std::span(temp).first(32));

   m_V0 = Botan::load_be<uint64_t>(temp.data() + 32, 0);
   m_V1 = Botan::load_be<uint64_t>(temp.data() + 32, 1);
}

#endif

}  // namespace Botan_Tests
