/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_CMS_HELPERS_H_
#define BOTAN_CMS_HELPERS_H_

#include <botan/asn1_obj.h>
#include <botan/ber_dec.h>
#include <botan/secmem.h>
#include <span>
#include <vector>

namespace Botan::CMS {

/**
* Encode a ContentInfo: SEQUENCE { contentType, [0] EXPLICIT content }.
* @p content is the full DER encoding of the inner content object.
*/
BOTAN_TEST_API std::vector<uint8_t> make_content_info(const OID& content_type, std::span<const uint8_t> content);

/**
* Decode a BER-encoded ContentInfo and reject trailing data.
* Returns the content type OID and the inner content object.
*/
BOTAN_TEST_API std::pair<OID, BER_Object> open_content_info(std::span<const uint8_t> content_info);

/**
* Given an IMPLICIT-tagged SET OF Attribute ([0] signedAttrs or [1]
* authAttrs), return its encoding with the universal SET OF tag, as
* used for signing and AAD computation.
*/
BOTAN_TEST_API std::vector<uint8_t> attrs_as_set_encoding(const BER_Object& obj);

/**
* The CMS_CEK_HKDF_SHA256 function of RFC 9709. Derives the key that
* the content is encrypted with from the content encryption key and
* the DER encoding of the content encryption AlgorithmIdentifier.
*/
BOTAN_TEST_API secure_vector<uint8_t> cek_hkdf_sha256(std::span<const uint8_t> cek,
                                                      std::span<const uint8_t> algorithm_identifier);

}  // namespace Botan::CMS

#endif
