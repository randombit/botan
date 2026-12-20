/*
* HMAC
* (C) 1999-2007,2014 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_HMAC_H_
#define BOTAN_HMAC_H_

#include <botan/hash.h>
#include <botan/mac.h>

namespace Botan {

/**
* HMAC
*/
class HMAC final : public MessageAuthenticationCode {
   public:
      void clear() override;
      std::string name() const override;
      std::unique_ptr<MessageAuthenticationCode> new_object() const override;

      size_t output_length() const override;

      Key_Length_Specification key_spec() const override;

      bool has_keying_material() const override;

      /**
      * @param hash the hash to use for HMACing
      */
      explicit HMAC(std::unique_ptr<HashFunction> hash);

   private:
      void add_data(std::span<const uint8_t> input) override;
      void final_result(std::span<uint8_t> output) override;
      void start_msg(std::span<const uint8_t> nonce) override;
      void key_schedule(std::span<const uint8_t> key) override;

      void absorb_ikey_if_pending();
      void absorb_key_block(std::span<const uint8_t> block);

      std::unique_ptr<HashFunction> m_hash;
      // If the hash can save its state, each of these holds the state after
      // absorbing the key block, otherwise the key block itself
      secure_vector<uint8_t> m_ikey;
      secure_vector<uint8_t> m_okey;
      size_t m_hash_output_length;
      size_t m_hash_block_size;
      size_t m_hash_state_length;
      // m_ikey is absorbed lazily so that rekeying or restarting doesn't compress it twice
      bool m_ikey_pending = false;
};

}  // namespace Botan

#endif
