/*
* ARIA
* (C) 2017 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*
* This ARIA implementation is based on the 32-bit implementation by Aaram Yun from the
* National Security Research Institute, KOREA. Aaram Yun's implementation is based on
* the 8-bit implementation by Jin Hong. The source files are available in ARIA.zip from
* the Korea Internet & Security Agency website.
* <A HREF="https://tools.ietf.org/html/rfc5794">RFC 5794, A Description of the ARIA Encryption Algorithm</A>,
* <A HREF="http://seed.kisa.or.kr/iwt/ko/bbs/EgovReferenceList.do?bbsId=BBSMSTR_000000000002">Korea
* Internet & Security Agency homepage</A>
*/

#ifndef BOTAN_ARIA_H_
#define BOTAN_ARIA_H_

#include <botan/block_cipher.h>
#include <botan/secmem.h>

namespace Botan {

/**
* ARIA-128
*/
class ARIA_128 final : public Block_Cipher_Fixed_Params<16, 16> {
   public:
      void encrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const override;
      void decrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const override;

      void clear() override;

      std::string name() const override { return "ARIA-128"; }

      std::unique_ptr<BlockCipher> new_object() const override { return std::make_unique<ARIA_128>(); }

      std::string provider() const override;
      size_t parallelism() const override;
      bool has_keying_material() const override;

   private:
      void key_schedule(std::span<const uint8_t> key) override;

#if defined(BOTAN_HAS_ARIA_AVX512_GFNI)
      void aria_avx512_gfni_encrypt(const uint8_t in[], uint8_t out[], size_t blocks) const;
      void aria_avx512_gfni_decrypt(const uint8_t in[], uint8_t out[], size_t blocks) const;
#endif

#if defined(BOTAN_HAS_ARIA_HWAES)
      void aria_hwaes_encrypt(const uint8_t in[], uint8_t out[], size_t blocks) const;
      void aria_hwaes_decrypt(const uint8_t in[], uint8_t out[], size_t blocks) const;
      static void aria_hwaes_fo(uint32_t& T0, uint32_t& T1, uint32_t& T2, uint32_t& T3);
      static void aria_hwaes_fe(uint32_t& T0, uint32_t& T1, uint32_t& T2, uint32_t& T3);
#endif

      // Encryption and Decryption round keys.
      secure_vector<uint32_t> m_ERK, m_DRK;
};

/**
* ARIA-192
*/
class ARIA_192 final : public Block_Cipher_Fixed_Params<16, 24> {
   public:
      void encrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const override;
      void decrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const override;

      void clear() override;

      std::string name() const override { return "ARIA-192"; }

      std::unique_ptr<BlockCipher> new_object() const override { return std::make_unique<ARIA_192>(); }

      std::string provider() const override;
      size_t parallelism() const override;
      bool has_keying_material() const override;

   private:
      void key_schedule(std::span<const uint8_t> key) override;

#if defined(BOTAN_HAS_ARIA_AVX512_GFNI)
      void aria_avx512_gfni_encrypt(const uint8_t in[], uint8_t out[], size_t blocks) const;
      void aria_avx512_gfni_decrypt(const uint8_t in[], uint8_t out[], size_t blocks) const;
#endif

#if defined(BOTAN_HAS_ARIA_HWAES)
      void aria_hwaes_encrypt(const uint8_t in[], uint8_t out[], size_t blocks) const;
      void aria_hwaes_decrypt(const uint8_t in[], uint8_t out[], size_t blocks) const;
      static void aria_hwaes_fo(uint32_t& T0, uint32_t& T1, uint32_t& T2, uint32_t& T3);
      static void aria_hwaes_fe(uint32_t& T0, uint32_t& T1, uint32_t& T2, uint32_t& T3);
#endif

      // Encryption and Decryption round keys.
      secure_vector<uint32_t> m_ERK, m_DRK;
};

/**
* ARIA-256
*/
class ARIA_256 final : public Block_Cipher_Fixed_Params<16, 32> {
   public:
      void encrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const override;
      void decrypt_n(const uint8_t in[], uint8_t out[], size_t blocks) const override;

      void clear() override;

      std::string name() const override { return "ARIA-256"; }

      std::unique_ptr<BlockCipher> new_object() const override { return std::make_unique<ARIA_256>(); }

      std::string provider() const override;
      size_t parallelism() const override;
      bool has_keying_material() const override;

   private:
      void key_schedule(std::span<const uint8_t> key) override;

#if defined(BOTAN_HAS_ARIA_AVX512_GFNI)
      void aria_avx512_gfni_encrypt(const uint8_t in[], uint8_t out[], size_t blocks) const;
      void aria_avx512_gfni_decrypt(const uint8_t in[], uint8_t out[], size_t blocks) const;
#endif

#if defined(BOTAN_HAS_ARIA_HWAES)
      void aria_hwaes_encrypt(const uint8_t in[], uint8_t out[], size_t blocks) const;
      void aria_hwaes_decrypt(const uint8_t in[], uint8_t out[], size_t blocks) const;
      static void aria_hwaes_fo(uint32_t& T0, uint32_t& T1, uint32_t& T2, uint32_t& T3);
      static void aria_hwaes_fe(uint32_t& T0, uint32_t& T1, uint32_t& T2, uint32_t& T3);
#endif

      // Encryption and Decryption round keys.
      secure_vector<uint32_t> m_ERK, m_DRK;
};

}  // namespace Botan

#endif
