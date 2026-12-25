/*
 * XMSS Signature
 * (C) 2016 Matthias Gierlings
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#ifndef BOTAN_XMSS_SIGNATURE_H_
#define BOTAN_XMSS_SIGNATURE_H_

#include <botan/xmss_parameters.h>
#include <span>

namespace Botan {

/**
 * Read-only view of an encoded XMSS signature. The input must outlive this view.
 */
class XMSS_Signature final {
   public:
      XMSS_Signature(const XMSS_Parameters& params, std::span<const uint8_t> raw_sig);

      static size_t encoded_size(const XMSS_Parameters& params) {
         return sizeof(uint32_t) + (1 + params.len() + params.tree_height()) * params.element_size();
      }

      uint32_t leaf_index() const { return m_leaf_idx; }

      std::span<const uint8_t> randomness() const { return m_randomness; }

      std::span<const uint8_t> tree() const { return m_tree_sig; }

   private:
      uint32_t m_leaf_idx;
      std::span<const uint8_t> m_randomness;
      std::span<const uint8_t> m_tree_sig;
};

}  // namespace Botan

#endif
