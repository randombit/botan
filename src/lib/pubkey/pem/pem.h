/*
* PEM Encoding/Decoding
* (C) 1999-2007 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_PEM_H_
#define BOTAN_PEM_H_

#include <botan/encoding_format.h>
#include <botan/secmem.h>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

BOTAN_FUTURE_INTERNAL_HEADER(pem.h)

namespace Botan {

class DataSource;

namespace PEM_Code {

/**
* Encode some binary data in PEM format
* @param data binary data to encode
* @param data_len length of binary data in bytes
* @param label PEM label put after BEGIN and END
* @param line_width after this many characters, a new line is inserted
*/
BOTAN_PUBLIC_API(2, 0)
std::string encode(const uint8_t data[], size_t data_len, std::string_view label, size_t line_width = 64);

/**
* Encode some binary data in PEM format
* @param data binary data to encode
* @param label PEM label
* @param line_width after this many characters, a new line is inserted
*/
template <typename Alloc>
std::string encode(const std::vector<uint8_t, Alloc>& data, std::string_view label, size_t line_width = 64) {
   return encode(data.data(), data.size(), label, line_width);
}

/**
* Decode PEM data
* @param pem a datasource containing PEM encoded data
* @param label is set to the PEM label found for later inspection
*/
BOTAN_DEPRECATED("Use the overload taking std::string_view")
BOTAN_PUBLIC_API(2, 0) secure_vector<uint8_t> decode(DataSource& pem, std::string& label);

/**
* Decode PEM data
* @param pem a string containing PEM encoded data
* @param label is set to the PEM label found for later inspection
*/
BOTAN_PUBLIC_API(2, 0) secure_vector<uint8_t> decode(std::string_view pem, std::string& label);

/**
* Decode PEM data
* @param pem a datasource containing PEM encoded data
* @param label is what we expect the label to be
*/
BOTAN_DEPRECATED("Use the overload taking std::string_view")
BOTAN_PUBLIC_API(2, 0) secure_vector<uint8_t> decode_check_label(DataSource& pem, std::string_view label);

/**
* Decode PEM data
* @param pem a string containing PEM encoded data
* @param label is what we expect the label to be
*/
BOTAN_PUBLIC_API(2, 0)
secure_vector<uint8_t> decode_check_label(std::string_view pem, std::string_view label);

/**
* Heuristic test for PEM data.
*/
BOTAN_DEPRECATED("Deprecated no replacement")
BOTAN_PUBLIC_API(2, 0) bool matches(DataSource& source, std::string_view extra = "", size_t search_range = 4096);

/**
* Decode every PEM object in a text which has one of the given labels
*
* Text around the PEM objects, and the contents of objects with other labels,
* are ignored.
*
* @param pem the PEM encoded objects
* @param labels the accepted PEM labels
* @param skip_malformed if true, objects which have no end or cannot be
*        decoded are skipped instead of rejected, and the search resumes at the
*        next object
* @param fn called with the label and contents of each object, in order;
*        the contents are only valid during the call
*/
BOTAN_TEST_API void decode_bundle(
   std::string_view pem,
   const std::vector<std::string>& labels,
   bool skip_malformed,
   const std::function<void(std::string_view label, std::span<const uint8_t> contents)>& fn);

/**
* Decode the only PEM object in a text which has one of the given labels
*
* Text around the PEM objects, and objects with other labels, are ignored, but
* every object must be complete, and exactly one must have one of the given
* labels.
*
* @param pem the PEM encoded object
* @param labels the accepted PEM labels; the first is used in errors
* @param source names the input in errors
* @return the PEM label and the contents of the object
*/
BOTAN_TEST_API std::pair<std::string, secure_vector<uint8_t>> decode_single(std::string_view pem,
                                                                            const std::vector<std::string>& labels,
                                                                            std::string_view source);

/**
* Decode the contents of a file holding a single object in either DER or PEM
*
* The contents are DER if they start with a SEQUENCE tag, and otherwise PEM
* which is decoded as by decode_single.
*
* @param contents the contents of the file
* @param labels the accepted PEM labels; the first is used in errors
* @param source names the input in errors
* @return the PEM label (empty for DER) and the DER encoding of the object
*/
BOTAN_TEST_API std::pair<std::string, secure_vector<uint8_t>> decode_der_or_pem(std::span<const uint8_t> contents,
                                                                                const std::vector<std::string>& labels,
                                                                                std::string_view source);

/**
* Read a file holding a single object
*
* DER is returned unchanged, PEM is decoded as by decode_single, and
* Encoding_Format::DerOrPem chooses between them as decode_der_or_pem does.
*
* Throws Not_Implemented if the system has no filesystem
*
* @param path the file to read
* @param labels the accepted PEM labels; the first is used in errors
* @param format the encoding of the file
* @return the PEM label (empty for DER) and the DER encoding of the object
*/
BOTAN_TEST_API std::pair<std::string, secure_vector<uint8_t>> decode_file(std::string_view path,
                                                                          const std::vector<std::string>& labels,
                                                                          Encoding_Format format);

}  // namespace PEM_Code

}  // namespace Botan

#endif
