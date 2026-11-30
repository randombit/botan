/*
* RFC 6979 Deterministic Nonce Generator
* (C) 2014,2015,2024 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_RFC6979_GENERATOR_H_
#define BOTAN_RFC6979_GENERATOR_H_

#include <botan/secmem.h>
#include <memory>
#include <string_view>

#if defined(BOTAN_HAS_ECC_GROUP)
   #include <botan/ec_scalar.h>
#endif

namespace Botan {

class DL_Group;
class DL_Scalar;
class HMAC_DRBG;

class BOTAN_TEST_API RFC6979_Nonce_Generator final {
   public:
#if defined(BOTAN_HAS_ECC_GROUP)
      RFC6979_Nonce_Generator(std::string_view hash, size_t order_bits, const EC_Scalar& scalar);

      EC_Scalar nonce_for(const EC_Group& group, const EC_Scalar& m);
#endif

#if defined(BOTAN_HAS_DL_GROUP)
      RFC6979_Nonce_Generator(std::string_view hash, size_t order_bits, const DL_Scalar& scalar);

      DL_Scalar nonce_for(const DL_Group& group, const DL_Scalar& m);
#endif

      RFC6979_Nonce_Generator(const RFC6979_Nonce_Generator& other) = delete;
      RFC6979_Nonce_Generator& operator=(const RFC6979_Nonce_Generator& other) = delete;

      RFC6979_Nonce_Generator(RFC6979_Nonce_Generator&& other) noexcept;
      RFC6979_Nonce_Generator& operator=(RFC6979_Nonce_Generator&& other) noexcept;
      ~RFC6979_Nonce_Generator();

   private:
      // Generate the next candidate nonce into m_rng_out
      void next_candidate();

      size_t m_qlen;
      size_t m_rlen;
      std::unique_ptr<HMAC_DRBG> m_hmac_drbg;
      secure_vector<uint8_t> m_rng_in;
      secure_vector<uint8_t> m_rng_out;
};

}  // namespace Botan

#endif
