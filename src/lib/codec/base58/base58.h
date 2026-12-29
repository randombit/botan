/*
* (C) 2018 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_BASE58_CODEC_H_
#define BOTAN_BASE58_CODEC_H_

#include <botan/types.h>

#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace Botan {

/**
* Perform base58 encoding
*
* This is raw base58 encoding, without the checksum
*
* @note base58 encoding is quadratic in cost so an application may want to
* limit the lengths passed to this function.
*
* @param vec the bytes to encode
* @return the base58 encoding of vec
*/
std::string BOTAN_PUBLIC_API(3, 15) base58_encode(std::span<const uint8_t> vec);

/**
* Perform base58 encoding with checksum
*
* @note base58 encoding is quadratic in cost so an application may want to
* limit the lengths passed to this function.
*
* @param vec the bytes to encode
* @return the base58check encoding of vec
*/
std::string BOTAN_PUBLIC_API(3, 15) base58_check_encode(std::span<const uint8_t> vec);

/**
* Perform base58 decoding
*
* This is raw base58 decoding, without the checksum
*
* @note base58 decoding is quadratic in cost so an application may want to
* limit the lengths passed to this function.
*
* @param s the string to decode
* @return the decoded bytes
*/
std::vector<uint8_t> BOTAN_PUBLIC_API(3, 15) base58_decode(std::string_view s);

/**
* Perform base58 decoding with checksum
*
* @note base58 decoding is quadratic in cost so an application may want to
* limit the lengths passed to this function.
*
* @param s the string to decode
* @return the decoded bytes
*/
std::vector<uint8_t> BOTAN_PUBLIC_API(3, 15) base58_check_decode(std::string_view s);

/**
* Perform base58 encoding
*
* This is raw base58 encoding, without the checksum
*
* @note base58 encoding is quadratic in cost so an application may want to
* limit the lengths passed to this function.
*/
inline std::string base58_encode(const uint8_t input[], size_t input_length) {
   return base58_encode(std::span{input, input_length});
}

/**
* Perform base58 encoding with checksum
*
* @note base58 encoding is quadratic in cost so an application may want to
* limit the lengths passed to this function.
*/
inline std::string base58_check_encode(const uint8_t input[], size_t input_length) {
   return base58_check_encode(std::span{input, input_length});
}

/**
* Perform base58 decoding
*
* This is raw base58 encoding, without the checksum
*
* @note base58 decoding is quadratic in cost so an application may want to
* limit the lengths passed to this function.
*/
inline std::vector<uint8_t> base58_decode(const char input[], size_t input_length) {
   return base58_decode(std::string_view{input, input_length});
}

/**
* Perform base58 decoding with checksum
*
* @note base58 decoding is quadratic in cost so an application may want to
* limit the lengths passed to this function.
*/
inline std::vector<uint8_t> base58_check_decode(const char input[], size_t input_length) {
   return base58_check_decode(std::string_view{input, input_length});
}

}  // namespace Botan

#endif
