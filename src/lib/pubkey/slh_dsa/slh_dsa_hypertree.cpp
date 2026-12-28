/*
 * SLH-DSA's Hypertree Logic (FIPS 205, Section 7)
 * (C) 2023 Jack Lloyd
 *     2023 Fabian Albert, René Meusel, Amos Treiber - Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#include <botan/internal/slh_dsa_hypertree.h>

#include <botan/slh_dsa.h>
#include <botan/internal/buffer_slicer.h>
#include <botan/internal/buffer_stuffer.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/slh_dsa_address.h>
#include <botan/internal/slh_dsa_hash.h>
#include <botan/internal/slh_dsa_treehash.h>
#include <botan/internal/slh_dsa_wots.h>
#include <botan/internal/slh_dsa_xmss.h>

namespace Botan {

void ht_sign(StrongSpan<SlhDsaHypertreeSignature> out_sig,
             const SlhDsaTreeNode& message_to_sign,
             const SlhDsaSecretSeed& secret_seed,
             XmssTreeIndexInLayer tree_index_in_layer,
             TreeNodeIndex idx_leaf,
             const SLH_DSA_Parameters& params,
             SLH_DSA_Hash_Functions& hashes) {
   BOTAN_ASSERT_NOMSG(out_sig.size() == params.ht_signature_bytes());
   BufferStuffer ht_signature(out_sig);

   SLH_DSA_Address wots_addr(SLH_DSA_Address_Type::WotsHash);
   wots_addr.set_tree_address(tree_index_in_layer).set_keypair_address(idx_leaf);

   SLH_DSA_Address tree_addr(SLH_DSA_Address_Type::HashTree);

   SlhDsaTreeNode xmss_root;
   for(HypertreeLayerIndex layer_idx(0); layer_idx < params.d(); layer_idx++) {
      // The first XMSS tree signs the message, the others their underlying XMSS tree root
      const SlhDsaTreeNode& node_to_xmss_sign = (layer_idx == 0U) ? message_to_sign : xmss_root;

      tree_addr.set_layer_address(layer_idx).set_tree_address(tree_index_in_layer);
      wots_addr.copy_subtree_from(tree_addr).set_keypair_address(idx_leaf);

      xmss_root = xmss_sign_and_pkgen(ht_signature.next<SlhDsaXmssSignature>(params.xmss_signature_bytes()),
                                      node_to_xmss_sign,
                                      secret_seed,
                                      wots_addr,
                                      tree_addr,
                                      idx_leaf,
                                      params,
                                      hashes);

      // Each XMSS root is recomputed by the verifier from the signature
      CT::unpoison(xmss_root);

      // Update the indices for the next layer.
      idx_leaf = TreeNodeIndex(tree_index_in_layer.get() & ((1 << params.xmss_tree_height()) - 1));
      tree_index_in_layer = tree_index_in_layer >> params.xmss_tree_height();
   }

   BOTAN_ASSERT_NOMSG(ht_signature.full());
}

bool ht_verify(const SlhDsaTreeNode& signed_msg,
               StrongSpan<const SlhDsaHypertreeSignature> ht_sig,
               const SlhDsaTreeNode& pk_root,
               XmssTreeIndexInLayer tree_index_in_layer,
               TreeNodeIndex idx_leaf,
               const SLH_DSA_Parameters& params,
               SLH_DSA_Hash_Functions& hashes) {
   BOTAN_ASSERT_NOMSG(ht_sig.size() == params.ht_signature_bytes());
   BufferSlicer sig_s(ht_sig);

   SLH_DSA_Address wots_addr(SLH_DSA_Address_Type::WotsHash);
   SLH_DSA_Address tree_addr(SLH_DSA_Address_Type::HashTree);
   SLH_DSA_Address wots_pk_addr(SLH_DSA_Address_Type::WotsPublicKeyCompression);

   SlhDsaTreeNode reconstructed_root(params.n());

   // Each iteration reconstructs the root of one XMSS tree of the hypertree
   for(HypertreeLayerIndex layer_idx(0); layer_idx < params.d(); layer_idx++) {
      // The first XMSS tree signs the message, the others their underlying XMSS tree root
      const SlhDsaTreeNode& current_root = (layer_idx == 0U) ? signed_msg : reconstructed_root;

      tree_addr.set_layer_address(layer_idx);
      tree_addr.set_tree_address(tree_index_in_layer);

      wots_addr.copy_subtree_from(tree_addr);
      wots_addr.set_keypair_address(idx_leaf);

      wots_pk_addr.copy_keypair_from(wots_addr);

      const auto wots_pk = wots_public_key_from_signature(
         current_root, sig_s.take<WotsSignature>(params.wots_bytes()), wots_addr, params, hashes);

      // Compute the leaf node using the WOTS public key.
      const auto leaf = hashes.T<SlhDsaTreeNode>(wots_pk_addr, wots_pk);

      // Compute the root node of this subtree.
      compute_root(StrongSpan<SlhDsaTreeNode>(reconstructed_root),
                   params,
                   hashes,
                   leaf,
                   idx_leaf,
                   0,
                   sig_s.take<SlhDsaAuthenticationPath>(params.xmss_tree_height() * params.n()),
                   params.xmss_tree_height(),
                   tree_addr);

      // Update the indices for the next layer.
      idx_leaf = TreeNodeIndex(tree_index_in_layer.get() & ((1 << params.xmss_tree_height()) - 1));
      tree_index_in_layer = tree_index_in_layer >> params.xmss_tree_height();
   }

   BOTAN_ASSERT_NOMSG(sig_s.empty());

   // Check if the root node equals the root node in the public key.
   return reconstructed_root == pk_root;
}

}  // namespace Botan
