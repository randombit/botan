/*
 * XMSS^MT Signature
 * (C) 2026 Johannes Roth - MTG AG
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#ifndef BOTAN_XMSSMT_SIGNATURE_H_
#define BOTAN_XMSSMT_SIGNATURE_H_

#include <botan/xmssmt_parameters.h>
#include <span>

namespace Botan {

/**
 * Read-only view of an encoded XMSS^MT signature. The input must outlive this view.
 */
class XMSSMT_Signature final {
   public:
      XMSSMT_Signature(const XMSSMT_Parameters& params, std::span<const uint8_t> raw_sig);

      // A WOTS+ signature followed by the authentication path of one layer
      static size_t reduced_signature_size(const XMSSMT_Parameters& params) {
         return (params.len() + params.xmss_tree_height()) * params.element_size();
      }

      static size_t encoded_size(const XMSSMT_Parameters& params) {
         return params.encoded_idx_size() + params.element_size() +
                params.tree_layers() * reduced_signature_size(params);
      }

      uint64_t leaf_index() const { return m_leaf_idx; }

      std::span<const uint8_t> randomness() const { return m_randomness; }

      std::span<const uint8_t> tree(size_t layer) const {
         return m_tree_sigs.subspan(layer * m_tree_sig_size, m_tree_sig_size);
      }

   private:
      uint64_t m_leaf_idx = 0;
      size_t m_tree_sig_size;
      std::span<const uint8_t> m_randomness;
      std::span<const uint8_t> m_tree_sigs;
};

}  // namespace Botan

#endif
