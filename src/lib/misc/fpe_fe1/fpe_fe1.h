/*
* Format Preserving Encryption (FE1 scheme)
* (C) 2009,2018 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_FPE_FE1_H_
#define BOTAN_FPE_FE1_H_

#include <botan/bigint.h>
#include <botan/sym_algo.h>
#include <botan/symkey.h>
#include <memory>
#include <span>

namespace Botan {

class MessageAuthenticationCode;

/**
* Format Preserving Encryption using the scheme FE1 from the paper
* "Format-Preserving Encryption" by Bellare, Rogaway, et al
* (https://eprint.iacr.org/2009/251)
*
* @warning This is not constant time; the length of each round's intermediate
* value, as input to the PRF, depends on the values being encrypted
*/
class BOTAN_PUBLIC_API(2, 5) FPE_FE1 final : public SymmetricAlgorithm {
   public:
      /**
      * Create an FE1 format preserving encryption object
      * @param n the modulus. All plaintext and ciphertext values must be
      *        less than this. The value must not be prime and should be easily
      *        factored into roughly equal size values. The common case is that
      *        the modulus is a power of 10.
      * @param rounds the number of rounds to use. Must be at least 3.
      * @param compat_mode An error in versions before 2.5.0 chose incorrect
      *        values for a and b. Set compat_mode to true to select this version.
      * @param mac_algo the PRF to use as the encryption function
      */
      BOTAN_FUTURE_EXPLICIT FPE_FE1(const BigInt& n,
                                    size_t rounds = 5,
                                    bool compat_mode = false,
                                    std::string_view mac_algo = "HMAC(SHA-256)");

      ~FPE_FE1() override;

      /**
      * Return the key lengths supported by this object
      * @return the key length specification
      */
      Key_Length_Specification key_spec() const override;

      /**
      * Test whether a key has been set on this object
      * @return true if a key has been set
      */
      bool has_keying_material() const override;

      /**
      * Return the name of this algorithm
      * @return the algorithm name
      */
      std::string name() const override;

      /**
      * Reset the internal state, including the key
      */
      void clear() override;

      /**
      * Encrypt X from and onto the group Z_n using key and tweak
      * @param x the plaintext to encrypt, where 0 <= x < n
      * @param tweak will modify the ciphertext
      * @return the ciphertext
      */
      BigInt encrypt(const BigInt& x, std::span<const uint8_t> tweak) const;

      /**
      * Decrypt X from and onto the group Z_n using key and tweak
      * @param x the ciphertext to decrypt, where 0 <= x < n
      * @param tweak must match the value used to encrypt
      * @return the plaintext
      */
      BigInt decrypt(const BigInt& x, std::span<const uint8_t> tweak) const;

      /**
      * Encrypt X from and onto the group Z_n using key and tweak
      * @param x the plaintext to encrypt, where 0 <= x < n
      * @param tweak will modify the ciphertext
      * @param tweak_len length of tweak
      */
      BigInt encrypt(const BigInt& x, const uint8_t tweak[], size_t tweak_len) const {
         return encrypt(x, std::span{tweak, tweak_len});
      }

      /**
      * Decrypt X from and onto the group Z_n using key and tweak
      * @param x the ciphertext to decrypt, where 0 <= x < n
      * @param tweak must match the value used to encrypt
      * @param tweak_len length of tweak
      */
      BigInt decrypt(const BigInt& x, const uint8_t tweak[], size_t tweak_len) const {
         return decrypt(x, std::span{tweak, tweak_len});
      }

      /**
      * Encrypt X from and onto the group Z_n using key and tweak
      * @param x the plaintext to encrypt, where 0 <= x < n
      * @param tweak will modify the ciphertext
      * @return the ciphertext
      */
      BigInt encrypt(const BigInt& x, uint64_t tweak) const;

      /**
      * Decrypt X from and onto the group Z_n using key and tweak
      * @param x the ciphertext to decrypt, where 0 <= x < n
      * @param tweak must match the value used to encrypt
      * @return the plaintext
      */
      BigInt decrypt(const BigInt& x, uint64_t tweak) const;

      FPE_FE1(const FPE_FE1& other) = delete;
      /**
      * Move constructor
      */
      FPE_FE1(FPE_FE1&& other) noexcept;
      FPE_FE1& operator=(const FPE_FE1& other) = delete;
      FPE_FE1& operator=(FPE_FE1&& other) = delete;

   private:
      void key_schedule(std::span<const uint8_t> key) override;

      BigInt F(const BigInt& R, size_t round, std::span<const uint8_t> tweak_mac, secure_vector<uint8_t>& tmp) const;

      secure_vector<uint8_t> compute_tweak_mac(std::span<const uint8_t> tweak) const;

      std::unique_ptr<MessageAuthenticationCode> m_mac;
      std::vector<uint8_t> m_n_bytes;
      BigInt m_n;
      BigInt m_a;
      BigInt m_b;
      size_t m_rounds;
};

class OctetString;

namespace FPE {

/**
* Format Preserving Encryption using the scheme FE1 from the paper
* "Format-Preserving Encryption" by Bellare, Rogaway, et al
* (https://eprint.iacr.org/2009/251)
*
* Encrypt X from and onto the group Z_n using key and tweak
* @param n the modulus
* @param X the plaintext as a BigInt
* @param key a random key
* @param tweak will modify the ciphertext (think of as an IV)
*
* @warning This function is hardcoded to use only 3 rounds which
* may be insecure for some values of n. Prefer FPE_FE1 class
*/
BigInt BOTAN_PUBLIC_API(2, 0)
   fe1_encrypt(const BigInt& n, const BigInt& X, const OctetString& key, std::span<const uint8_t> tweak);

/**
* Decrypt X from and onto the group Z_n using key and tweak
* @param n the modulus
* @param X the ciphertext as a BigInt
* @param key is the key used for encryption
* @param tweak the same tweak used for encryption
*
* @warning This function is hardcoded to use only 3 rounds which
* may be insecure for some values of n. Prefer FPE_FE1 class
*/
BigInt BOTAN_PUBLIC_API(2, 0)
   fe1_decrypt(const BigInt& n, const BigInt& X, const OctetString& key, std::span<const uint8_t> tweak);

}  // namespace FPE

}  // namespace Botan

#endif
