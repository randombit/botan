/*
 * XMSS Signature
 * (C) 2016,2017,2018 Matthias Gierlings
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#include <botan/internal/xmss_signature.h>

#include <botan/exceptn.h>
#include <botan/internal/buffer_slicer.h>
#include <botan/internal/loadstor.h>

namespace Botan {

XMSS_Signature::XMSS_Signature(const XMSS_Parameters& params, std::span<const uint8_t> raw_sig) {
   if(raw_sig.size() != encoded_size(params)) {
      throw Decoding_Error("XMSS signature size invalid.");
   }

   BufferSlicer sig(raw_sig);
   m_leaf_idx = load_be<uint32_t>(sig.take<sizeof(uint32_t)>());
   if(m_leaf_idx >= params.total_number_of_signatures()) {
      throw Decoding_Error("XMSS signature leaf index out of bounds.");
   }

   m_randomness = sig.take(params.element_size());
   m_tree_sig = sig.take(sig.remaining());
}

}  // namespace Botan
