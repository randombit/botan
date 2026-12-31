/*
* Various string utils and parsing functions
* (C) 1999-2007,2013 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_PARSING_UTILS_H_
#define BOTAN_PARSING_UTILS_H_

#include <botan/types.h>
#include <iosfwd>
#include <map>
#include <optional>
#include <string>
#include <string_view>

namespace Botan {

/**
* Specifies how leading zeros are handled when parsing a decimal integer
*/
enum class LeadingZeros : uint8_t {
   /** Accept only the canonical encoding; "7" and "0" are valid but "007" and "00" are not */
   Reject,
   /** Also accept non-canonical encodings such as "007", eg for fixed width fields */
   Allow,
};

/**
* Attempt to parse a string as a 16-bit decimal integer
*
* @param input the string to convert
* @param leading_zeros if non-canonical encodings with leading zeros are accepted
* @return integer value, or nullopt if invalid
*/
std::optional<uint16_t> parse_u16(std::string_view input, LeadingZeros leading_zeros = LeadingZeros::Reject);

/**
* Attempt to parse a string as a 32-bit decimal integer
*
* @param input the string to convert
* @param leading_zeros if non-canonical encodings with leading zeros are accepted
* @return integer value, or nullopt if invalid
*/
BOTAN_TEST_API std::optional<uint32_t> parse_u32(std::string_view input,
                                                 LeadingZeros leading_zeros = LeadingZeros::Reject);

/**
* Attempt to parse a string as a 64-bit decimal integer
*
* @param input the string to convert
* @param leading_zeros if non-canonical encodings with leading zeros are accepted
* @return integer value, or nullopt if invalid
*/
BOTAN_TEST_API std::optional<uint64_t> parse_u64(std::string_view input,
                                                 LeadingZeros leading_zeros = LeadingZeros::Reject);

/**
* Attempt to parse a string as a size_t-sized decimal integer
*
* @param input the string to convert
* @param leading_zeros if non-canonical encodings with leading zeros are accepted
* @return integer value, or nullopt if invalid
*/
BOTAN_TEST_API std::optional<size_t> parse_sz(std::string_view input,
                                              LeadingZeros leading_zeros = LeadingZeros::Reject);

std::map<std::string, std::string> read_cfg(std::istream& is);

std::string tolower_string(std::string_view str);

}  // namespace Botan

#endif
