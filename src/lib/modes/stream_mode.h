/*
* (C) 2015 Jack Lloyd
* (C) 2016 Daniel Neus, Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_STREAM_MODE_H_
#define BOTAN_STREAM_MODE_H_

#include <botan/cipher_mode.h>

#include <botan/assert.h>

#if defined(BOTAN_HAS_STREAM_CIPHER)
   #include <botan/exceptn.h>
   #include <botan/stream_cipher.h>
#endif

namespace Botan {

#if defined(BOTAN_HAS_STREAM_CIPHER)

class Stream_Cipher_Mode final : public Cipher_Mode {
   public:
      /**
      * @param cipher underlying stream cipher
      */
      explicit Stream_Cipher_Mode(std::unique_ptr<StreamCipher> cipher) : m_cipher(std::move(cipher)) {}

      size_t output_length(size_t input_length) const override { return input_length; }

      size_t update_granularity() const override { return 1; }

      size_t ideal_granularity() const override {
         const size_t buf_size = m_cipher->buffer_size();
         BOTAN_ASSERT_NOMSG(buf_size > 0);
         if(buf_size >= 256) {
            return buf_size;
         }
         return buf_size * (256 / buf_size);
      }

      size_t minimum_final_size() const override { return 0; }

      size_t default_nonce_length() const override { return m_cipher->default_iv_length(); }

      bool valid_nonce_length(size_t nonce_len) const override { return m_cipher->valid_iv_length(nonce_len); }

      Key_Length_Specification key_spec() const override { return m_cipher->key_spec(); }

      std::string name() const override { return m_cipher->name(); }

      void clear() override {
         m_cipher->clear();
         m_requires_iv = false;
      }

      void reset() override {
         // Ciphers without an IV have a single continuous stream per key.
         if(has_keying_material() && default_nonce_length() > 0) {
            // Drop the old stream state, but never expose the default stream
            // as a result of reset(). Require an explicit IV to resume.
            m_requires_iv = true;
            m_cipher->set_iv({});
         }
      }

      bool has_keying_material() const override { return m_cipher->has_keying_material(); }

   private:
      void check_iv() const {
         if(m_requires_iv) {
            throw Invalid_State(name() + " requires a non-empty IV after reset");
         }
      }

      void start_msg(const uint8_t nonce[], size_t nonce_len) override {
         if(!valid_nonce_length(nonce_len)) {
            throw Invalid_IV_Length(name(), nonce_len);
         }

         assert_key_material_set();
         if(nonce_len == 0) {
            check_iv();
         } else {
            m_cipher->set_iv(nonce, nonce_len);
            m_requires_iv = false;
         }
      }

      size_t process_msg(uint8_t buf[], size_t sz) override {
         check_iv();
         m_cipher->cipher1(buf, sz);
         return sz;
      }

      void finish_msg(secure_vector<uint8_t>& buf, size_t offset) override { return update(buf, offset); }

      void key_schedule(std::span<const uint8_t> key) override {
         m_cipher->set_key(key);
         m_requires_iv = false;
      }

      std::unique_ptr<StreamCipher> m_cipher;
      bool m_requires_iv = false;
};

#endif

}  // namespace Botan

#endif
