/*
* SLH-DSA's XMSS - eXtended Merkle Signature Scheme (FIPS 205, Section 6)
* (C) 2023 Jack Lloyd
*     2023 Fabian Albert, René Meusel, Amos Treiber - Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/slh_dsa_xmss.h>

#include <botan/internal/buffer_stuffer.h>
#include <botan/internal/slh_dsa_address.h>
#include <botan/internal/slh_dsa_treehash.h>
#include <botan/internal/slh_dsa_wots.h>
#include <optional>

namespace Botan {

SlhDsaTreeNode xmss_sign_and_pkgen(StrongSpan<SlhDsaXmssSignature> out_sig,
                                   const SlhDsaTreeNode& message,
                                   const SlhDsaSecretSeed& secret_seed,
                                   const SLH_DSA_Address& wots_addr,
                                   SLH_DSA_Address& tree_addr,
                                   std::optional<TreeNodeIndex> idx_leaf,
                                   const SLH_DSA_Parameters& params,
                                   SLH_DSA_Hash_Functions& hashes) {
   BufferStuffer sig(out_sig);
   auto wots_bytes_s = sig.next<WotsSignature>(params.wots_bytes());
   const auto auth_path_s = sig.next<SlhDsaAuthenticationPath>(sig.remaining_capacity());

   const auto steps = [&]() -> std::vector<WotsHashIndex> {
      // if `idx_leaf` is not set, we don't want to calculate a signature and
      // therefore won't need to bother preparing the chain lengths either.
      if(idx_leaf.has_value()) {
         return chain_lengths(message, params);
      } else {
         return {};
      };
   }();

   SLH_DSA_Address leaf_addr = SLH_DSA_Address::as_subtree_from(wots_addr);
   SLH_DSA_Address pk_addr = SLH_DSA_Address::as_subtree_from(wots_addr);

   pk_addr.set_type(SLH_DSA_Address_Type::WotsPublicKeyCompression);

   // Each leaf is a full WOTS+ key generation; the hashing is batched over
   // all chains of a group of leaves at once. The group size bounds the
   // WOTS public key scratch while still offering wide hash batches.
   const GenerateLeavesFunction xmss_gen_leaves =
      [&](std::span<uint8_t> out_leaves, TreeNodeIndex first_idx, uint32_t count) {
         constexpr uint32_t leaf_group = 128;
         for(uint32_t j = 0; j < count; j += leaf_group) {
            const uint32_t leaves = std::min(leaf_group, count - j);
            wots_sign_and_pkgen(wots_bytes_s,
                                out_leaves.subspan(j * params.n(), leaves * params.n()),
                                secret_seed,
                                first_idx + j,
                                leaves,
                                idx_leaf,
                                steps,
                                leaf_addr,
                                pk_addr,
                                params,
                                hashes);
         }
      };

   SlhDsaTreeNode next_root(params.n());
   BOTAN_ASSERT_NOMSG(tree_addr.get_type() == SLH_DSA_Address_Type::HashTree);
   treehash(next_root, auth_path_s, params, hashes, idx_leaf, 0, params.xmss_tree_height(), xmss_gen_leaves, tree_addr);

   return next_root;
}

SlhDsaTreeNode xmss_gen_root(const SLH_DSA_Parameters& params,
                             const SlhDsaSecretSeed& secret_seed,
                             SLH_DSA_Hash_Functions& hashes) {
   // We do not need the a sig/auth path in key generation, but it simplifies the
   // code to have just one treehash routine that computes both root and path
   // in one function.
   SlhDsaXmssSignature dummy_sig(params.xmss_tree_height() * params.n() + params.wots_bytes());
   const SlhDsaTreeNode dummy_root(params.n());

   SLH_DSA_Address top_tree_addr(SLH_DSA_Address_Type::HashTree);
   SLH_DSA_Address wots_addr(SLH_DSA_Address_Type::WotsPublicKeyCompression);

   top_tree_addr.set_layer_address(HypertreeLayerIndex(params.d() - 1));
   wots_addr.set_layer_address(HypertreeLayerIndex(params.d() - 1));

   SlhDsaTreeNode root =
      xmss_sign_and_pkgen(dummy_sig, dummy_root, secret_seed, wots_addr, top_tree_addr, std::nullopt, params, hashes);

   return root;
}

}  // namespace Botan
