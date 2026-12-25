/*
 * XMSS Hash
 * A collection of pseudorandom hash functions required for XMSS and WOTS
 * computations.
 * (C) 2016,2017 Matthias Gierlings
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#include <botan/internal/xmss_hash.h>

#include <botan/assert.h>
#include <botan/exceptn.h>
#include <botan/xmss_parameters.h>
#include <botan/internal/fmt.h>

namespace Botan {

XMSS_Hash::XMSS_Hash(const XMSS_Hash& hash) :
      m_hash(hash.m_hash->new_object()),
      m_zero_padding(hash.m_zero_padding),
      m_single_threaded(hash.m_single_threaded) {}

XMSS_Hash::XMSS_Hash(const XMSS_Parameters& params) : XMSS_Hash(params.hash_function_name(), params.hash_id_size()) {}

XMSS_Hash::XMSS_Hash(std::string_view hash_function_name, size_t hash_id_size) :
      m_hash(HashFunction::create(hash_function_name)),
      m_zero_padding(hash_id_size - 1 /* hash IDs are a single uint8_t */) {
   if(!m_hash) {
      throw Lookup_Error(fmt("XMSS cannot use hash {} because it is unavailable", hash_function_name));
   }

   BOTAN_ASSERT(m_hash->output_length() > 0, "Hash output length of zero is invalid.");
}

}  // namespace Botan
