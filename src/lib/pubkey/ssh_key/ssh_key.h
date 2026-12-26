/*
* SSH Public Keys
* (C) 2026 Botan contributors
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_SSH_KEY_H_
#define BOTAN_SSH_KEY_H_

#include <botan/pk_keys.h>

namespace Botan {

/**
* An SSH public key as specified in RFC 4253 section 6.6.
* Currently only the ssh-rsa key format is supported.
*/
class BOTAN_PUBLIC_API(3, 15) SSH_PublicKey final {
   public:
      /**
      * Decode exactly one binary key blob, without Base64 or a comment.
      * @throws Decoding_Error if the format is unknown or the key is invalid.
      */
      explicit SSH_PublicKey(std::span<const uint8_t> blob);

      /** Return the decoded public key. */
      const Public_Key& public_key() const { return *m_key; }

      /**
      * Encode a public key as a binary SSH key blob.
      * @throws Invalid_Argument if the key type is unsupported.
      */
      static std::vector<uint8_t> encode(const Public_Key& key);

   private:
      std::unique_ptr<Public_Key> m_key;
};

}  // namespace Botan

#endif
