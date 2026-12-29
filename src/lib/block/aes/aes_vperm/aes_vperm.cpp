/*
* AES using vector permutes (SSSE3, NEON)
* (C) 2010,2016,2019 Jack Lloyd
*
* Based on public domain x86-64 assembly written by Mike Hamburg,
* described in "Accelerating AES with Vector Permute Instructions"
* (CHES 2009). His original code is available at
* https://crypto.stanford.edu/vpaes/
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/aes.h>

#include <botan/internal/ct_utils.h>
#include <botan/internal/isa_extn.h>
#include <botan/internal/simd_4x32.h>
#include <utility>

namespace Botan {

namespace {

inline SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 shiftrows(SIMD_4x32 x, size_t r) {
   const SIMD_4x32 vperm_sr[4] = {
      SIMD_4x32(0x03020100, 0x07060504, 0x0B0A0908, 0x0F0E0D0C),
      SIMD_4x32(0x0F0A0500, 0x030E0904, 0x07020D08, 0x0B06010C),
      SIMD_4x32(0x0B020900, 0x0F060D04, 0x030A0108, 0x070E050C),
      SIMD_4x32(0x070A0D00, 0x0B0E0104, 0x0F020508, 0x0306090C),
   };

   return SIMD_4x32::byte_shuffle(x, vperm_sr[r]);
}

inline SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 low_nibs(SIMD_4x32 x) {
   const SIMD_4x32 lo_nibs_mask = SIMD_4x32::splat_u8(0x0F);
   return lo_nibs_mask & x;
}

inline SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 high_nibs(SIMD_4x32 x) {
   const SIMD_4x32 lo_nibs_mask = SIMD_4x32::splat_u8(0x0F);
   return (x.shr<4>() & lo_nibs_mask);
}

inline SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 aes_enc_first_round(SIMD_4x32 B, SIMD_4x32 K) {
   const SIMD_4x32 k_ipt1 = SIMD_4x32(0x5A2A7000, 0xC2B2E898, 0x52227808, 0xCABAE090);
   const SIMD_4x32 k_ipt2 = SIMD_4x32(0x317C4D00, 0x4C01307D, 0xB0FDCC81, 0xCD80B1FC);

   return SIMD_4x32::byte_shuffle(k_ipt1, low_nibs(B)) ^ SIMD_4x32::byte_shuffle(k_ipt2, high_nibs(B)) ^ K;
}

BOTAN_FORCE_INLINE BOTAN_FN_ISA_SIMD_4X32 std::pair<SIMD_4x32, SIMD_4x32> aes_decompose_kinv(const SIMD_4x32 B) {
   const SIMD_4x32 k_inv1 = SIMD_4x32(0x0D080180, 0x0E05060F, 0x0A0B0C02, 0x04070309);
   const SIMD_4x32 k_inv2 = SIMD_4x32(0x0F0B0780, 0x01040A06, 0x02050809, 0x030D0E0C);

   const SIMD_4x32 Bh = high_nibs(B);
   SIMD_4x32 Bl = low_nibs(B);
   const SIMD_4x32 t2 = SIMD_4x32::byte_shuffle(k_inv2, Bl);
   Bl ^= Bh;

   const SIMD_4x32 t5 = Bl ^ SIMD_4x32::masked_byte_shuffle(k_inv1, t2 ^ SIMD_4x32::byte_shuffle(k_inv1, Bh));
   const SIMD_4x32 t6 = Bh ^ SIMD_4x32::masked_byte_shuffle(k_inv1, t2 ^ SIMD_4x32::byte_shuffle(k_inv1, Bl));

   return std::make_pair(t5, t6);
}

inline SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 aes_enc_round(SIMD_4x32 B, SIMD_4x32 K, size_t r) {
   const SIMD_4x32 sb2u = SIMD_4x32(0x0B712400, 0xE27A93C6, 0xBC982FCD, 0x5EB7E955);
   const SIMD_4x32 sb2t = SIMD_4x32(0x0AE12900, 0x69EB8840, 0xAB82234A, 0xC2A163C8);

   const SIMD_4x32 mc_forward[4] = {SIMD_4x32(0x00030201, 0x04070605, 0x080B0A09, 0x0C0F0E0D),
                                    SIMD_4x32(0x04070605, 0x080B0A09, 0x0C0F0E0D, 0x00030201),
                                    SIMD_4x32(0x080B0A09, 0x0C0F0E0D, 0x00030201, 0x04070605),
                                    SIMD_4x32(0x0C0F0E0D, 0x00030201, 0x04070605, 0x080B0A09)};
   const SIMD_4x32 mc_backward[4] = {
      SIMD_4x32(0x02010003, 0x06050407, 0x0A09080B, 0x0E0D0C0F),
      SIMD_4x32(0x0E0D0C0F, 0x02010003, 0x06050407, 0x0A09080B),
      SIMD_4x32(0x0A09080B, 0x0E0D0C0F, 0x02010003, 0x06050407),
      SIMD_4x32(0x06050407, 0x0A09080B, 0x0E0D0C0F, 0x02010003),
   };
   const SIMD_4x32 sb1u = SIMD_4x32(0xCB503E00, 0xB19BE18F, 0x142AF544, 0xA5DF7A6E);
   const SIMD_4x32 sb1t = SIMD_4x32(0xFAE22300, 0x3618D415, 0x0D2ED9EF, 0x3BF7CCC1);

   const auto [t5, t6] = aes_decompose_kinv(B);

   const SIMD_4x32 t7 = SIMD_4x32::masked_byte_shuffle(sb1t, t6) ^ SIMD_4x32::masked_byte_shuffle(sb1u, t5) ^ K;
   const SIMD_4x32 t8 = SIMD_4x32::masked_byte_shuffle(sb2t, t6) ^ SIMD_4x32::masked_byte_shuffle(sb2u, t5) ^
                        SIMD_4x32::byte_shuffle(t7, mc_forward[r % 4]);

   return SIMD_4x32::byte_shuffle(t8, mc_forward[r % 4]) ^ SIMD_4x32::byte_shuffle(t7, mc_backward[r % 4]) ^ t8;
}

inline SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 aes_enc_last_round(SIMD_4x32 B, SIMD_4x32 K, size_t r) {
   const SIMD_4x32 sbou = SIMD_4x32(0x6FBDC700, 0xD0D26D17, 0xC502A878, 0x15AABF7A);
   const SIMD_4x32 sbot = SIMD_4x32(0x5FBB6A00, 0xCFE474A5, 0x412B35FA, 0x8E1E90D1);

   const auto [t5, t6] = aes_decompose_kinv(B);

   return shiftrows(SIMD_4x32::masked_byte_shuffle(sbou, t5) ^ SIMD_4x32::masked_byte_shuffle(sbot, t6) ^ K, r % 4);
}

inline SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 aes_dec_first_round(SIMD_4x32 B, SIMD_4x32 K) {
   const SIMD_4x32 k_dipt1 = SIMD_4x32(0x0B545F00, 0x0F505B04, 0x114E451A, 0x154A411E);
   const SIMD_4x32 k_dipt2 = SIMD_4x32(0x60056500, 0x86E383E6, 0xF491F194, 0x12771772);

   return SIMD_4x32::byte_shuffle(k_dipt1, low_nibs(B)) ^ SIMD_4x32::byte_shuffle(k_dipt2, high_nibs(B)) ^ K;
}

inline SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 aes_dec_round(SIMD_4x32 B, SIMD_4x32 K, size_t r) {
   const SIMD_4x32 mcx[4] = {
      SIMD_4x32(0x0C0F0E0D, 0x00030201, 0x04070605, 0x080B0A09),
      SIMD_4x32(0x080B0A09, 0x0C0F0E0D, 0x00030201, 0x04070605),
      SIMD_4x32(0x04070605, 0x080B0A09, 0x0C0F0E0D, 0x00030201),
      SIMD_4x32(0x00030201, 0x04070605, 0x080B0A09, 0x0C0F0E0D),
   };

   const SIMD_4x32 sbbu = SIMD_4x32(0x96B44200, 0xD0226492, 0xB0F2D404, 0x602646F6);
   const SIMD_4x32 sbbt = SIMD_4x32(0xCD596700, 0xC19498A6, 0x3255AA6B, 0xF3FF0C3E);
   const SIMD_4x32 sbdu = SIMD_4x32(0xE6B1A200, 0x7D57CCDF, 0x882A4439, 0xF56E9B13);
   const SIMD_4x32 sbdt = SIMD_4x32(0x24C6CB00, 0x3CE2FAF7, 0x15DEEFD3, 0x2931180D);
   const SIMD_4x32 sbeu = SIMD_4x32(0x26D4D000, 0x46F29296, 0x64B4F6B0, 0x22426004);
   const SIMD_4x32 sbet = SIMD_4x32(0xFFAAC100, 0x0C55A6CD, 0x98593E32, 0x9467F36B);
   const SIMD_4x32 sb9u = SIMD_4x32(0x9A86D600, 0x851C0353, 0x4F994CC9, 0xCAD51F50);
   const SIMD_4x32 sb9t = SIMD_4x32(0xECD74900, 0xC03B1789, 0xB2FBA565, 0x725E2C9E);

   const auto [t5, t6] = aes_decompose_kinv(B);

   const SIMD_4x32 mc = mcx[(r - 1) % 4];

   const SIMD_4x32 t8 = SIMD_4x32::masked_byte_shuffle(sb9t, t6) ^ SIMD_4x32::masked_byte_shuffle(sb9u, t5) ^ K;
   const SIMD_4x32 t9 = SIMD_4x32::byte_shuffle(t8, mc) ^ SIMD_4x32::masked_byte_shuffle(sbdu, t5) ^
                        SIMD_4x32::masked_byte_shuffle(sbdt, t6);
   const SIMD_4x32 t12 = SIMD_4x32::byte_shuffle(t9, mc) ^ SIMD_4x32::masked_byte_shuffle(sbbu, t5) ^
                         SIMD_4x32::masked_byte_shuffle(sbbt, t6);
   return SIMD_4x32::byte_shuffle(t12, mc) ^ SIMD_4x32::masked_byte_shuffle(sbeu, t5) ^
          SIMD_4x32::masked_byte_shuffle(sbet, t6);
}

inline SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 aes_dec_last_round(SIMD_4x32 B, SIMD_4x32 K, size_t r) {
   const SIMD_4x32 sboud = SIMD_4x32(0x7EF94000, 0x1387EA53, 0xD4943E2D, 0xC7AA6DB9);
   const SIMD_4x32 sbotd = SIMD_4x32(0x93441D00, 0x12D7560F, 0xD8C58E9C, 0xCA4B8159);

   const uint32_t which_sr = ((((r - 1) << 4) ^ 48) & 48) / 16;

   const auto [t5, t6] = aes_decompose_kinv(B);

   const SIMD_4x32 x = SIMD_4x32::masked_byte_shuffle(sboud, t5) ^ SIMD_4x32::masked_byte_shuffle(sbotd, t6) ^ K;
   return shiftrows(x, which_sr);
}

void BOTAN_FN_ISA_SIMD_4X32
vperm_encrypt_blocks(const uint8_t in[], uint8_t out[], size_t blocks, const SIMD_4x32 K[], size_t rounds) {
   CT::poison(in, blocks * 16);

   const size_t blocks2 = blocks - (blocks % 2);

   for(size_t i = 0; i != blocks2; i += 2) {
      SIMD_4x32 B0 = SIMD_4x32::load_le(in + i * 16);
      SIMD_4x32 B1 = SIMD_4x32::load_le(in + (i + 1) * 16);

      B0 = aes_enc_first_round(B0, K[0]);
      B1 = aes_enc_first_round(B1, K[0]);

      for(size_t r = 1; r != rounds; ++r) {
         B0 = aes_enc_round(B0, K[r], r);
         B1 = aes_enc_round(B1, K[r], r);
      }

      B0 = aes_enc_last_round(B0, K[rounds], rounds);
      B1 = aes_enc_last_round(B1, K[rounds], rounds);

      B0.store_le(out + i * 16);
      B1.store_le(out + (i + 1) * 16);
   }

   for(size_t i = blocks2; i < blocks; ++i) {
      SIMD_4x32 B = SIMD_4x32::load_le(in + i * 16);  // ???

      B = aes_enc_first_round(B, K[0]);

      for(size_t r = 1; r != rounds; ++r) {
         B = aes_enc_round(B, K[r], r);
      }

      B = aes_enc_last_round(B, K[rounds], rounds);
      B.store_le(out + i * 16);
   }

   CT::unpoison(in, blocks * 16);
   CT::unpoison(out, blocks * 16);
}

void BOTAN_FN_ISA_SIMD_4X32
vperm_decrypt_blocks(const uint8_t in[], uint8_t out[], size_t blocks, const SIMD_4x32 K[], size_t rounds) {
   CT::poison(in, blocks * 16);

   const size_t blocks2 = blocks - (blocks % 2);

   for(size_t i = 0; i != blocks2; i += 2) {
      SIMD_4x32 B0 = SIMD_4x32::load_le(in + i * 16);
      SIMD_4x32 B1 = SIMD_4x32::load_le(in + (i + 1) * 16);

      B0 = aes_dec_first_round(B0, K[0]);
      B1 = aes_dec_first_round(B1, K[0]);

      for(size_t r = 1; r != rounds; ++r) {
         B0 = aes_dec_round(B0, K[r], r);
         B1 = aes_dec_round(B1, K[r], r);
      }

      B0 = aes_dec_last_round(B0, K[rounds], rounds);
      B1 = aes_dec_last_round(B1, K[rounds], rounds);

      B0.store_le(out + i * 16);
      B1.store_le(out + (i + 1) * 16);
   }

   for(size_t i = blocks2; i < blocks; ++i) {
      SIMD_4x32 B = SIMD_4x32::load_le(in + i * 16);  // ???

      B = aes_dec_first_round(B, K[0]);

      for(size_t r = 1; r != rounds; ++r) {
         B = aes_dec_round(B, K[r], r);
      }

      B = aes_dec_last_round(B, K[rounds], rounds);
      B.store_le(out + i * 16);
   }

   CT::unpoison(in, blocks * 16);
   CT::unpoison(out, blocks * 16);
}

}  // namespace

void BOTAN_FN_ISA_SIMD_4X32 AES_128::vperm_encrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const {
   const SIMD_4x32 K[11] = {
      SIMD_4x32::load_le(&m_EK[4 * 0]),
      SIMD_4x32::load_le(&m_EK[4 * 1]),
      SIMD_4x32::load_le(&m_EK[4 * 2]),
      SIMD_4x32::load_le(&m_EK[4 * 3]),
      SIMD_4x32::load_le(&m_EK[4 * 4]),
      SIMD_4x32::load_le(&m_EK[4 * 5]),
      SIMD_4x32::load_le(&m_EK[4 * 6]),
      SIMD_4x32::load_le(&m_EK[4 * 7]),
      SIMD_4x32::load_le(&m_EK[4 * 8]),
      SIMD_4x32::load_le(&m_EK[4 * 9]),
      SIMD_4x32::load_le(&m_EK[4 * 10]),
   };

   return vperm_encrypt_blocks(in, out, blocks, K, 10);
}

void BOTAN_FN_ISA_SIMD_4X32 AES_128::vperm_decrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const {
   const SIMD_4x32 K[11] = {
      SIMD_4x32::load_le(&m_DK[4 * 0]),
      SIMD_4x32::load_le(&m_DK[4 * 1]),
      SIMD_4x32::load_le(&m_DK[4 * 2]),
      SIMD_4x32::load_le(&m_DK[4 * 3]),
      SIMD_4x32::load_le(&m_DK[4 * 4]),
      SIMD_4x32::load_le(&m_DK[4 * 5]),
      SIMD_4x32::load_le(&m_DK[4 * 6]),
      SIMD_4x32::load_le(&m_DK[4 * 7]),
      SIMD_4x32::load_le(&m_DK[4 * 8]),
      SIMD_4x32::load_le(&m_DK[4 * 9]),
      SIMD_4x32::load_le(&m_DK[4 * 10]),
   };

   return vperm_decrypt_blocks(in, out, blocks, K, 10);
}

void BOTAN_FN_ISA_SIMD_4X32 AES_192::vperm_encrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const {
   const SIMD_4x32 K[13] = {
      SIMD_4x32::load_le(&m_EK[4 * 0]),
      SIMD_4x32::load_le(&m_EK[4 * 1]),
      SIMD_4x32::load_le(&m_EK[4 * 2]),
      SIMD_4x32::load_le(&m_EK[4 * 3]),
      SIMD_4x32::load_le(&m_EK[4 * 4]),
      SIMD_4x32::load_le(&m_EK[4 * 5]),
      SIMD_4x32::load_le(&m_EK[4 * 6]),
      SIMD_4x32::load_le(&m_EK[4 * 7]),
      SIMD_4x32::load_le(&m_EK[4 * 8]),
      SIMD_4x32::load_le(&m_EK[4 * 9]),
      SIMD_4x32::load_le(&m_EK[4 * 10]),
      SIMD_4x32::load_le(&m_EK[4 * 11]),
      SIMD_4x32::load_le(&m_EK[4 * 12]),
   };

   return vperm_encrypt_blocks(in, out, blocks, K, 12);
}

void BOTAN_FN_ISA_SIMD_4X32 AES_192::vperm_decrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const {
   const SIMD_4x32 K[13] = {
      SIMD_4x32::load_le(&m_DK[4 * 0]),
      SIMD_4x32::load_le(&m_DK[4 * 1]),
      SIMD_4x32::load_le(&m_DK[4 * 2]),
      SIMD_4x32::load_le(&m_DK[4 * 3]),
      SIMD_4x32::load_le(&m_DK[4 * 4]),
      SIMD_4x32::load_le(&m_DK[4 * 5]),
      SIMD_4x32::load_le(&m_DK[4 * 6]),
      SIMD_4x32::load_le(&m_DK[4 * 7]),
      SIMD_4x32::load_le(&m_DK[4 * 8]),
      SIMD_4x32::load_le(&m_DK[4 * 9]),
      SIMD_4x32::load_le(&m_DK[4 * 10]),
      SIMD_4x32::load_le(&m_DK[4 * 11]),
      SIMD_4x32::load_le(&m_DK[4 * 12]),
   };

   return vperm_decrypt_blocks(in, out, blocks, K, 12);
}

void BOTAN_FN_ISA_SIMD_4X32 AES_256::vperm_encrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const {
   const SIMD_4x32 K[15] = {
      SIMD_4x32::load_le(&m_EK[4 * 0]),
      SIMD_4x32::load_le(&m_EK[4 * 1]),
      SIMD_4x32::load_le(&m_EK[4 * 2]),
      SIMD_4x32::load_le(&m_EK[4 * 3]),
      SIMD_4x32::load_le(&m_EK[4 * 4]),
      SIMD_4x32::load_le(&m_EK[4 * 5]),
      SIMD_4x32::load_le(&m_EK[4 * 6]),
      SIMD_4x32::load_le(&m_EK[4 * 7]),
      SIMD_4x32::load_le(&m_EK[4 * 8]),
      SIMD_4x32::load_le(&m_EK[4 * 9]),
      SIMD_4x32::load_le(&m_EK[4 * 10]),
      SIMD_4x32::load_le(&m_EK[4 * 11]),
      SIMD_4x32::load_le(&m_EK[4 * 12]),
      SIMD_4x32::load_le(&m_EK[4 * 13]),
      SIMD_4x32::load_le(&m_EK[4 * 14]),
   };

   return vperm_encrypt_blocks(in, out, blocks, K, 14);
}

void BOTAN_FN_ISA_SIMD_4X32 AES_256::vperm_decrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const {
   const SIMD_4x32 K[15] = {
      SIMD_4x32::load_le(&m_DK[4 * 0]),
      SIMD_4x32::load_le(&m_DK[4 * 1]),
      SIMD_4x32::load_le(&m_DK[4 * 2]),
      SIMD_4x32::load_le(&m_DK[4 * 3]),
      SIMD_4x32::load_le(&m_DK[4 * 4]),
      SIMD_4x32::load_le(&m_DK[4 * 5]),
      SIMD_4x32::load_le(&m_DK[4 * 6]),
      SIMD_4x32::load_le(&m_DK[4 * 7]),
      SIMD_4x32::load_le(&m_DK[4 * 8]),
      SIMD_4x32::load_le(&m_DK[4 * 9]),
      SIMD_4x32::load_le(&m_DK[4 * 10]),
      SIMD_4x32::load_le(&m_DK[4 * 11]),
      SIMD_4x32::load_le(&m_DK[4 * 12]),
      SIMD_4x32::load_le(&m_DK[4 * 13]),
      SIMD_4x32::load_le(&m_DK[4 * 14]),
   };

   return vperm_decrypt_blocks(in, out, blocks, K, 14);
}

namespace {

inline SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 aes_schedule_transform(SIMD_4x32 input, SIMD_4x32 table_1, SIMD_4x32 table_2) {
   return SIMD_4x32::byte_shuffle(table_1, low_nibs(input)) ^ SIMD_4x32::byte_shuffle(table_2, high_nibs(input));
}

inline SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 aes_schedule_transform_init(SIMD_4x32 input) {
   return aes_enc_first_round(input, SIMD_4x32());
}

SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 aes_schedule_mangle(SIMD_4x32 k, uint8_t round_no) {
   const SIMD_4x32 mc_forward0(0x00030201, 0x04070605, 0x080B0A09, 0x0C0F0E0D);

   SIMD_4x32 t = SIMD_4x32::byte_shuffle(k ^ SIMD_4x32::splat_u8(0x5B), mc_forward0);
   SIMD_4x32 t2 = t;
   t = SIMD_4x32::byte_shuffle(t, mc_forward0);
   t2 = t ^ t2 ^ SIMD_4x32::byte_shuffle(t, mc_forward0);
   return shiftrows(t2, round_no % 4);
}

SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 aes_schedule_mangle_dec(SIMD_4x32 k, uint8_t round_no) {
   const SIMD_4x32 mc_forward0(0x00030201, 0x04070605, 0x080B0A09, 0x0C0F0E0D);

   const SIMD_4x32 dsk[8] = {
      SIMD_4x32(0x7ED9A700, 0xB6116FC8, 0x82255BFC, 0x4AED9334),
      SIMD_4x32(0x27143300, 0x45765162, 0xE9DAFDCE, 0x8BB89FAC),
      SIMD_4x32(0xCCA86400, 0x27438FEB, 0xADC90561, 0x4622EE8A),
      SIMD_4x32(0x4F92DD00, 0x815C13CE, 0xBD602FF2, 0x73AEE13C),
      SIMD_4x32(0x01C6C700, 0x03C4C502, 0xFA3D3CFB, 0xF83F3EF9),
      SIMD_4x32(0x38CFF700, 0xEE1921D6, 0x7384BC4B, 0xA5526A9D),
      SIMD_4x32(0x53732000, 0xE3C390B0, 0x10306343, 0xA080D3F3),
      SIMD_4x32(0x036982E8, 0xA0CA214B, 0x8CE60D67, 0x2F45AEC4),
   };

   SIMD_4x32 t = aes_schedule_transform(k, dsk[0], dsk[1]);
   SIMD_4x32 output = SIMD_4x32::byte_shuffle(t, mc_forward0);

   t = aes_schedule_transform(t, dsk[2], dsk[3]);
   output = SIMD_4x32::byte_shuffle(t ^ output, mc_forward0);

   t = aes_schedule_transform(t, dsk[4], dsk[5]);
   output = SIMD_4x32::byte_shuffle(t ^ output, mc_forward0);

   t = aes_schedule_transform(t, dsk[6], dsk[7]);
   output = SIMD_4x32::byte_shuffle(t ^ output, mc_forward0);

   return shiftrows(output, round_no % 4);
}

SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 aes_schedule_mangle_last(SIMD_4x32 k, uint8_t round_no) {
   const SIMD_4x32 out_tr1(0xD6B66000, 0xFF9F4929, 0xDEBE6808, 0xF7974121);
   const SIMD_4x32 out_tr2(0x50BCEC00, 0x01EDBD51, 0xB05C0CE0, 0xE10D5DB1);

   k = shiftrows(k, round_no % 4) ^ SIMD_4x32::splat_u8(0x5B);
   return aes_schedule_transform(k, out_tr1, out_tr2);
}

SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 aes_schedule_mangle_last_dec(SIMD_4x32 k) {
   const SIMD_4x32 deskew1(0x47A4E300, 0x07E4A340, 0x5DBEF91A, 0x1DFEB95A);
   const SIMD_4x32 deskew2(0x83EA6900, 0x5F36B5DC, 0xF49D1E77, 0x2841C2AB);

   k ^= SIMD_4x32::splat_u8(0x5B);
   return aes_schedule_transform(k, deskew1, deskew2);
}

SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 aes_schedule_round(SIMD_4x32 input1, SIMD_4x32 input2) {
   const SIMD_4x32 sb1u = SIMD_4x32(0xCB503E00, 0xB19BE18F, 0x142AF544, 0xA5DF7A6E);
   const SIMD_4x32 sb1t = SIMD_4x32(0xFAE22300, 0x3618D415, 0x0D2ED9EF, 0x3BF7CCC1);

   SIMD_4x32 smeared = input2 ^ input2.shift_elems_left<1>();
   smeared ^= smeared.shift_elems_left<2>();
   smeared ^= SIMD_4x32::splat_u8(0x5B);

   const auto [t5, t6] = aes_decompose_kinv(input1);

   return smeared ^ SIMD_4x32::masked_byte_shuffle(sb1u, t5) ^ SIMD_4x32::masked_byte_shuffle(sb1t, t6);
}

SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 aes_schedule_round_rcon(size_t rc, SIMD_4x32 input1, SIMD_4x32 input2) {
   const SIMD_4x32 rcon[10] = {
      SIMD_4x32(0x00000070, 0x00000000, 0x00000000, 0x00000000),
      SIMD_4x32(0x0000002A, 0x00000000, 0x00000000, 0x00000000),
      SIMD_4x32(0x00000098, 0x00000000, 0x00000000, 0x00000000),
      SIMD_4x32(0x00000008, 0x00000000, 0x00000000, 0x00000000),
      SIMD_4x32(0x0000004D, 0x00000000, 0x00000000, 0x00000000),
      SIMD_4x32(0x0000007C, 0x00000000, 0x00000000, 0x00000000),
      SIMD_4x32(0x0000007D, 0x00000000, 0x00000000, 0x00000000),
      SIMD_4x32(0x00000081, 0x00000000, 0x00000000, 0x00000000),
      SIMD_4x32(0x0000001F, 0x00000000, 0x00000000, 0x00000000),
      SIMD_4x32(0x00000083, 0x00000000, 0x00000000, 0x00000000),
   };

   // This byte shuffle is equivalent to alignr<1>(shuffle32(input1, (3,3,3,3)));
   const SIMD_4x32 shuffle3333_15 = SIMD_4x32::splat(0x0C0F0E0D);
   return aes_schedule_round(SIMD_4x32::byte_shuffle(input1, shuffle3333_15), input2 ^ rcon[rc]);
}

SIMD_4x32 BOTAN_FN_ISA_SIMD_4X32 aes_schedule_192_smear(SIMD_4x32 x, SIMD_4x32 y) {
   const SIMD_4x32 shuffle3332 = SIMD_4x32(0x0B0A0908, 0x0F0E0D0C, 0x0F0E0D0C, 0x0F0E0D0C);
   const SIMD_4x32 shuffle2000 = SIMD_4x32(0x03020100, 0x03020100, 0x03020100, 0x0B0A0908);

   const SIMD_4x32 zero_top_half(0, 0, 0xFFFFFFFF, 0xFFFFFFFF);
   y &= zero_top_half;
   return y ^ SIMD_4x32::byte_shuffle(x, shuffle3332) ^ SIMD_4x32::byte_shuffle(y, shuffle2000);
}

}  // namespace

// NOLINTBEGIN(readability-container-data-pointer)

void BOTAN_FN_ISA_SIMD_4X32 AES_128::vperm_key_schedule(std::span<const uint8_t> keyb) {
   m_EK.resize(11 * 4);
   m_DK.resize(11 * 4);

   SIMD_4x32 key = SIMD_4x32::load_le(keyb.data());

   shiftrows(key, 2).store_le(&m_DK[4 * 10]);

   key = aes_schedule_transform_init(key);
   key.store_le(&m_EK[0]);

   for(size_t i = 1; i != 10; ++i) {
      key = aes_schedule_round_rcon(i - 1, key, key);

      aes_schedule_mangle(key, (12 - i) % 4).store_le(&m_EK[4 * i]);

      aes_schedule_mangle_dec(key, (10 - i) % 4).store_le(&m_DK[4 * (10 - i)]);
   }

   key = aes_schedule_round_rcon(9, key, key);
   aes_schedule_mangle_last(key, 2).store_le(&m_EK[4 * 10]);
   aes_schedule_mangle_last_dec(key).store_le(&m_DK[0]);
}

void BOTAN_FN_ISA_SIMD_4X32 AES_192::vperm_key_schedule(std::span<const uint8_t> keyb) {
   m_EK.resize(13 * 4);
   m_DK.resize(13 * 4);

   SIMD_4x32 key1 = SIMD_4x32::load_le(keyb.data());
   SIMD_4x32 key2 = SIMD_4x32::load_le(keyb.data() + 8);

   shiftrows(key1, 0).store_le(&m_DK[12 * 4]);

   key1 = aes_schedule_transform_init(key1);
   key2 = aes_schedule_transform_init(key2);

   key1.store_le(&m_EK[0]);

   for(size_t i = 0; i != 4; ++i) {
      // key2 with 8 high bytes masked off
      SIMD_4x32 t = key2;
      key2 = aes_schedule_round_rcon(2 * i, key2, key1);
      const auto key2t = SIMD_4x32::alignr8(key2, t);

      aes_schedule_mangle(key2t, (i + 3) % 4).store_le(&m_EK[4 * (3 * i + 1)]);
      aes_schedule_mangle_dec(key2t, (i + 3) % 4).store_le(&m_DK[4 * (11 - 3 * i)]);

      t = aes_schedule_192_smear(key2, t);

      aes_schedule_mangle(t, (i + 2) % 4).store_le(&m_EK[4 * (3 * i + 2)]);
      aes_schedule_mangle_dec(t, (i + 2) % 4).store_le(&m_DK[4 * (10 - 3 * i)]);

      key2 = aes_schedule_round_rcon(2 * i + 1, t, key2);

      if(i == 3) {
         aes_schedule_mangle_last(key2, (i + 1) % 4).store_le(&m_EK[4 * (3 * i + 3)]);
         aes_schedule_mangle_last_dec(key2).store_le(&m_DK[4 * (9 - 3 * i)]);
      } else {
         aes_schedule_mangle(key2, (i + 1) % 4).store_le(&m_EK[4 * (3 * i + 3)]);
         aes_schedule_mangle_dec(key2, (i + 1) % 4).store_le(&m_DK[4 * (9 - 3 * i)]);
      }

      key1 = key2;
      key2 = aes_schedule_192_smear(key2, t);
   }
}

void BOTAN_FN_ISA_SIMD_4X32 AES_256::vperm_key_schedule(std::span<const uint8_t> keyb) {
   m_EK.resize(15 * 4);
   m_DK.resize(15 * 4);

   SIMD_4x32 key1 = SIMD_4x32::load_le(keyb.data());
   SIMD_4x32 key2 = SIMD_4x32::load_le(keyb.data() + 16);

   shiftrows(key1, 2).store_le(&m_DK[4 * 14]);

   key1 = aes_schedule_transform_init(key1);
   key2 = aes_schedule_transform_init(key2);

   key1.store_le(&m_EK[0]);
   aes_schedule_mangle(key2, 3).store_le(&m_EK[4]);

   aes_schedule_mangle_dec(key2, 1).store_le(&m_DK[4 * 13]);

   const SIMD_4x32 shuffle3333 = SIMD_4x32::splat(0x0F0E0D0C);

   for(size_t i = 2; i != 14; i += 2) {
      const SIMD_4x32 k_t = key2;
      key1 = key2 = aes_schedule_round_rcon((i / 2) - 1, key2, key1);

      aes_schedule_mangle(key2, i % 4).store_le(&m_EK[4 * i]);
      aes_schedule_mangle_dec(key2, (i + 2) % 4).store_le(&m_DK[4 * (14 - i)]);

      key2 = aes_schedule_round(SIMD_4x32::byte_shuffle(key2, shuffle3333), k_t);

      aes_schedule_mangle(key2, (i - 1) % 4).store_le(&m_EK[4 * (i + 1)]);
      aes_schedule_mangle_dec(key2, (i + 1) % 4).store_le(&m_DK[4 * (13 - i)]);
   }

   key2 = aes_schedule_round_rcon(6, key2, key1);

   aes_schedule_mangle_last(key2, 2).store_le(&m_EK[4 * 14]);
   aes_schedule_mangle_last_dec(key2).store_le(&m_DK[0]);
}

// NOLINTEND(readability-container-data-pointer)

}  // namespace Botan
