/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_ENCODING_FORMAT_H_
#define BOTAN_ENCODING_FORMAT_H_

#include <botan/types.h>

namespace Botan {

/**
* The encoding of a file holding a serialized object, such as a key or
* certificate
*/
enum class Encoding_Format : uint8_t {
   /**
   * DER: the file is exactly one object, with no trailing data
   */
   Der,

   /**
   * PEM: the file contains exactly one object of the expected kind. Text and
   * other kinds of PEM object are ignored.
   */
   Pem,

   /**
   * DER if the file starts with a SEQUENCE tag (0x30), and PEM otherwise
   */
   DerOrPem,
};

}  // namespace Botan

#endif
