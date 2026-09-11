/*
 * XMSS^MT Signature
 * (C) 2026 Johannes Roth - MTG AG
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#include <botan/internal/xmssmt_signature.h>

#include <botan/exceptn.h>
#include <botan/internal/buffer_slicer.h>

namespace Botan {

XMSSMT_Signature::XMSSMT_Signature(const XMSSMT_Parameters& params, std::span<const uint8_t> raw_sig) :
      m_tree_sig_size(reduced_signature_size(params)) {
   if(raw_sig.size() != encoded_size(params)) {
      throw Decoding_Error("XMSS^MT signature size invalid.");
   }

   BufferSlicer sig(raw_sig);
   for(const uint8_t byte : sig.take(params.encoded_idx_size())) {
      m_leaf_idx = (m_leaf_idx << 8) | byte;
   }
   if(m_leaf_idx >= params.total_number_of_signatures()) {
      throw Decoding_Error("XMSS^MT signature leaf index out of bounds.");
   }

   m_randomness = sig.take(params.element_size());
   m_tree_sigs = sig.take(sig.remaining());
}

}  // namespace Botan
