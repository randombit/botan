/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_TEST_MODES_H_
#define BOTAN_TEST_MODES_H_

#include "tests.h"

#if defined(BOTAN_HAS_CIPHER_MODES)

   #include <botan/secmem.h>

namespace Botan {

class Cipher_Mode;

}  // namespace Botan

namespace Botan_Tests {

/**
* Process a message by passing a random number of pieces to update, and
* everything after that to finish
* @param mode the mode, on which start was already called
* @param msg the entire message
* @param rng used to split up the message
* @return the entire output
*/
Botan::secure_vector<uint8_t> process_in_pieces(Botan::Cipher_Mode& mode,
                                                std::span<const uint8_t> msg,
                                                Botan::RandomNumberGenerator& rng);

}  // namespace Botan_Tests

#endif

#endif
