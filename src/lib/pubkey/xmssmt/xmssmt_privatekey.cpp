/*
 * XMSS^MT Private Key
 * (C) 2026 Johannes Roth - MTG AG
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#include <botan/xmssmt.h>

#include <botan/mutex.h>
#include <botan/pk_options.h>
#include <botan/rng.h>
#include <botan/internal/buffer_slicer.h>
#include <botan/internal/buffer_stuffer.h>
#include <botan/internal/int_utils.h>
#include <botan/internal/loadstor.h>
#include <botan/internal/merkle_tree.h>
#include <botan/internal/pk_options_impl.h>
#include <botan/internal/stateful_key_index_registry.h>
#include <botan/internal/xmss_common_ops.h>
#include <botan/internal/xmss_hash.h>
#include <botan/internal/xmss_tree_builder.h>
#include <botan/internal/xmssmt_signature.h>
#include <botan/internal/xmssmt_signature_operation.h>
#include <algorithm>
#include <memory>

namespace Botan {

namespace {

/**
 * Tag of a section holding one tree of the hypertree
 */
constexpr uint32_t XMSSMT_SECTION_TREE = 1;

/**
 * Size in bytes of the lowest row of the treetop of each tree
 */
size_t tree_row_size(const XMSSMT_Parameters& params) {
   return Merkle_Treetop::row_size(static_cast<uint32_t>(params.xmss_tree_height()), params.element_size());
}

/**
 * Size in bytes of the body of an XMSSMT_SECTION_TREE section for a tree at @p layer
 */
size_t encoded_tree_size(const XMSSMT_Parameters& params, size_t layer) {
   const bool has_root_signature = layer + 1 != params.tree_layers();
   const size_t sig_size = XMSSMT_Signature::reduced_signature_size(params);
   return sizeof(uint32_t) + sizeof(uint64_t) + tree_row_size(params) + (has_root_signature ? sig_size : 0);
}

XMSS_Address tree_address(size_t layer, uint64_t tree_number) {
   XMSS_Address adrs;
   adrs.set_layer_addr(static_cast<uint32_t>(layer));
   adrs.set_tree_addr(tree_number);
   return adrs;
}

/**
 * Public data of one tree of the hypertree, kept between signatures
 */
struct XMSSMT_Cached_Tree final {
      /** The position of the tree within its layer, counting from the left */
      uint64_t tree_number;
      Merkle_Treetop treetop;
      /** The signature of the root of this tree by the tree above. Empty for the top tree. */
      std::vector<uint8_t> root_signature;
};

/**
 * A subtree of an XMSSMT_Cached_Tree, kept between signatures
 */
struct XMSSMT_Cached_Subtree final {
      uint64_t tree_number;
      Merkle_Subtree subtree;
};

}  // namespace

class XMSSMT_PrivateKey_Internal final {
   public:
      XMSSMT_PrivateKey_Internal(const XMSSMT_Parameters& params,
                                 secure_vector<uint8_t> root,
                                 secure_vector<uint8_t> public_seed,
                                 secure_vector<uint8_t> private_seed,
                                 secure_vector<uint8_t> prf) :
            m_xmssmt_params(params),
            m_root(std::move(root)),
            m_public_seed(std::move(public_seed)),
            m_prf(std::move(prf)),
            m_private_seed(std::move(private_seed)),
            // Within a parameter set, keys with the same private and public
            // seeds share a leaf index even if their root or SK_PRF differs.
            m_keyid("XMSSMT",
                    store_be(static_cast<uint32_t>(m_xmssmt_params.oid())),
                    m_xmssmt_params.total_number_of_signatures(),
                    m_private_seed,
                    m_public_seed),
            m_cache(m_xmssmt_params.tree_layers()) {
         const size_t n = m_xmssmt_params.element_size();
         BOTAN_ARG_CHECK(m_root.size() == n, "XMSS^MT: unexpected byte length of root hash");
         BOTAN_ARG_CHECK(m_public_seed.size() == n, "XMSS^MT: unexpected byte length of public seed");
         BOTAN_ARG_CHECK(m_prf.size() == n, "XMSS^MT: unexpected byte length of PRF value");
         BOTAN_ARG_CHECK(m_private_seed.size() == n, "XMSS^MT: unexpected byte length of private seed");
      }

      XMSSMT_PrivateKey_Internal(const XMSSMT_PrivateKey_Internal& other) = delete;
      XMSSMT_PrivateKey_Internal(XMSSMT_PrivateKey_Internal&& other) = delete;
      XMSSMT_PrivateKey_Internal& operator=(const XMSSMT_PrivateKey_Internal& other) = delete;
      XMSSMT_PrivateKey_Internal& operator=(XMSSMT_PrivateKey_Internal&& other) = delete;
      ~XMSSMT_PrivateKey_Internal() = default;

      static std::shared_ptr<XMSSMT_PrivateKey_Internal> generate(XMSSMT_Parameters::xmssmt_algorithm_t xmssmt_algo_id,
                                                                  RandomNumberGenerator& rng) {
         const auto params = XMSSMT_Parameters::from_id(xmssmt_algo_id);
         const size_t n = params.element_size();

         // The seeds are drawn in the same order as for XMSS (public seed, then prf,
         // then private seed); the keygen reference test relies on this order.
         auto public_seed = rng.random_vec(n);
         auto prf = rng.random_vec(n);
         auto private_seed = rng.random_vec(n);

         // The root of the top tree is the root of the public key
         const size_t top = params.tree_layers() - 1;
         const XMSS_Hash hash(params.hash_function_name(), params.hash_id_size());
         auto [treetop, subtree] =
            XMSS_Tree_Builder(
               params.wots_parameters(), WOTS_Derivation_Method::NIST_SP800_208, public_seed, private_seed)
               .merkle_tree(params.xmss_tree_height(), tree_address(top, 0), hash)
               .build(0);
         const auto root_bytes = treetop.root();
         secure_vector<uint8_t> root(root_bytes.begin(), root_bytes.end());

         auto sk = std::make_shared<XMSSMT_PrivateKey_Internal>(
            params, std::move(root), std::move(public_seed), std::move(private_seed), std::move(prf));
         sk->m_cache.at(top) = make_cached_layer(0, std::move(treetop), std::move(subtree), {});
         return sk;
      }

      static std::shared_ptr<XMSSMT_PrivateKey_Internal> decode(const AlgorithmIdentifier& alg_id,
                                                                std::span<const uint8_t> key_bits) {
         // The XMSS^MT parameter set is carried in the key bits; no AlgorithmIdentifier parameters are defined
         if(!alg_id.parameters_are_empty()) {
            throw Decoding_Error("Unexpected parameters for XMSS^MT private key");
         }

         if(!alg_id.oid().empty() && alg_id.oid() != OID::from_string("XMSSMT-Private-Key")) {
            throw Decoding_Error("Unexpected OID for XMSS^MT private key");
         }

         const auto params = XMSSMT_Parameters::from_encoded_key(key_bits);
         const size_t n = params.element_size();

         BufferSlicer slicer(key_bits);

         const auto take = [](BufferSlicer& s, size_t len) {
            if(s.remaining() < len) {
               throw Decoding_Error("Invalid XMSS^MT private key size");
            }
            return s.take(len);
         };
         const auto take_u32 = [&](BufferSlicer& s) {
            return load_be<uint32_t>(take(s, sizeof(uint32_t)).first<sizeof(uint32_t)>());
         };
         const auto take_u64 = [&](BufferSlicer& s) {
            return load_be<uint64_t>(take(s, sizeof(uint64_t)).first<sizeof(uint64_t)>());
         };
         const auto copy = [&](BufferSlicer& s) {
            const auto bytes = take(s, n);
            return secure_vector<uint8_t>(bytes.begin(), bytes.end());
         };

         take(slicer, sizeof(uint32_t));  // the parameter set, already decoded
         auto root = copy(slicer);
         auto public_seed = copy(slicer);
         const uint64_t unused_leaf = take_u64(slicer);
         // An index equal to 2^h denotes an exhausted key.
         if(unused_leaf > params.total_number_of_signatures()) {
            throw Decoding_Error("XMSS^MT private key leaf index out of bounds");
         }
         auto prf = copy(slicer);
         auto private_seed = copy(slicer);

         std::vector<Encoded_Tree> encoded_trees;
         const uint32_t sections = take_u32(slicer);
         for(uint32_t i = 0; i != sections; ++i) {
            const uint32_t tag = take_u32(slicer);
            const uint32_t length = take_u32(slicer);
            BufferSlicer body(take(slicer, length));

            // Sections with unknown tags are skipped, for forward compatibility
            if(tag != XMSSMT_SECTION_TREE) {
               continue;
            }

            const uint32_t layer = take_u32(body);
            // The trees are ordered from the top layer down
            if(layer >= (encoded_trees.empty() ? params.tree_layers() : encoded_trees.back().layer)) {
               throw Decoding_Error("Invalid layer of cached tree in XMSS^MT private key");
            }
            if(length != encoded_tree_size(params, layer)) {
               throw Decoding_Error("Invalid size of cached tree in XMSS^MT private key");
            }

            const auto tree_number = take_u64(body);
            const auto row = body.take(tree_row_size(params));
            encoded_trees.push_back(Encoded_Tree{layer, tree_number, row, body.take(body.remaining())});
         }

         if(!slicer.empty()) {
            throw Decoding_Error("XMSS^MT private key contains more bytes than expected");
         }

         auto sk = std::make_shared<XMSSMT_PrivateKey_Internal>(
            params, std::move(root), std::move(public_seed), std::move(private_seed), std::move(prf));

         sk->adopt_encoded_trees(unused_leaf, encoded_trees);

         // This comes last, after every check that can reject the encoding, since
         // it raises the index lower bound shared by all copies of this key.
         Stateful_Key_Index_Registry::global().set_index_lower_bound(sk->m_keyid, unused_leaf);
         return sk;
      }

      secure_vector<uint8_t> serialize() const {
         uint64_t unused_leaf = 0;
         Tree_Cache cached;

         {
            const lock_guard_type<mutex_type> lock(m_cache_mutex);
            unused_leaf = unused_leaf_index();
            cached = m_cache;
         }

         // OID, root, public seed, index, PRF, private seed and section count
         size_t encoded_size = 2 * sizeof(uint32_t) + sizeof(uint64_t) + 4 * m_xmssmt_params.element_size();

         // Only the trees used by the next signature are worth saving, and each
         // can only be loaded together with all of the trees above it
         const auto pos = leaf_positions(unused_leaf);
         size_t first_saved = cached.size();
         while(first_saved > 0 && cached[first_saved - 1].tree != nullptr &&
               cached[first_saved - 1].tree->tree_number == pos[first_saved - 1].tree_number) {
            first_saved -= 1;
            encoded_size += 2 * sizeof(uint32_t) + encoded_tree_size(m_xmssmt_params, first_saved);
         }

         secure_vector<uint8_t> sk_bytes(encoded_size);
         BufferStuffer out(sk_bytes);
         out.append(store_be(static_cast<uint32_t>(m_xmssmt_params.oid())));
         out.append(m_root);
         out.append(m_public_seed);
         out.append(store_be(unused_leaf));
         out.append(m_prf);
         out.append(m_private_seed);
         out.append(store_be(static_cast<uint32_t>(cached.size() - first_saved)));

         for(size_t layer = cached.size(); layer-- > first_saved;) {
            const auto& tree = *cached[layer].tree;
            out.append(store_be(XMSSMT_SECTION_TREE));
            out.append(store_be(checked_cast_to<uint32_t>(encoded_tree_size(m_xmssmt_params, layer))));
            out.append(store_be(static_cast<uint32_t>(layer)));
            out.append(store_be(tree.tree_number));
            out.append(tree.treetop.row());
            out.append(tree.root_signature);
         }

         BOTAN_ASSERT_NOMSG(out.full());
         return sk_bytes;
      }

      uint64_t reserve_leaf(std::span<uint8_t> auth_path_and_sigs, XMSS_Hash& hash) const {
         uint64_t idx = 0;
         Tree_Cache cached;

         {
            const lock_guard_type<mutex_type> lock(m_cache_mutex);

            // Reserving the index while holding the lock means the cache of this
            // object only ever moves forward, even when signing concurrently
            idx = reserve_unused_leaf_index();
            cached = m_cache;
         }

         const auto pos = leaf_positions(idx);

         auto trees = cached;
         if(!populate_cache(trees, pos, hash)) {
            // Some loaded data did not match the seed; start over from the seed alone
            trees = Tree_Cache(m_xmssmt_params.tree_layers());
            if(!populate_cache(trees, pos, hash)) {
               throw Internal_Error("XMSS^MT tree computed from the seed is inconsistent");
            }
         }

         if(trees != cached) {
            const lock_guard_type<mutex_type> lock(m_cache_mutex);

            // Unless another signature updated or discarded the cache meanwhile
            if(m_cache == cached) {
               m_cache = trees;
            }
         }

         BufferStuffer out(auth_path_and_sigs);
         authentication_path(
            out.next(m_xmssmt_params.xmss_tree_height() * m_xmssmt_params.element_size()), trees[0], pos[0].leaf);
         for(size_t layer = 1; layer != trees.size(); ++layer) {
            out.append(trees[layer - 1].tree->root_signature);
         }
         BOTAN_ASSERT_NOMSG(out.full());

         return idx;
      }

      void discard_cached_trees() const {
         const lock_guard_type<mutex_type> lock(m_cache_mutex);
         m_cache = Tree_Cache(m_xmssmt_params.tree_layers());
      }

      bool root_matches_seed() const {
         const XMSS_Hash hash(m_xmssmt_params.hash_function_name(), m_xmssmt_params.hash_id_size());
         return std::ranges::equal(merkle_tree(m_xmssmt_params.tree_layers() - 1, 0, hash).root(), m_root);
      }

      XMSS_WOTS_PrivateKey wots_private_key_for(const XMSS_Address& adrs, XMSS_Hash& hash) const {
         return tree_builder().wots_private_key_for(adrs, hash);
      }

      const XMSSMT_Parameters& xmssmt_parameters() const { return m_xmssmt_params; }

      const secure_vector<uint8_t>& root() const { return m_root; }

      const secure_vector<uint8_t>& public_seed() const { return m_public_seed; }

      const secure_vector<uint8_t>& prf_value() const { return m_prf; }

      uint64_t remaining_signatures() const {
         return Stateful_Key_Index_Registry::global().remaining_operations(m_keyid);
      }

   private:
      /**
       * The tree and leaf used in one layer for some index
       */
      struct Leaf_Position final {
            uint64_t tree_number;
            uint32_t leaf;
      };

      /**
       * A cached tree as found in the encoding, before validation
       */
      struct Encoded_Tree final {
            size_t layer;
            uint64_t tree_number;
            std::span<const uint8_t> row;
            std::span<const uint8_t> root_signature;
      };

      /**
       * The most recently used tree of a layer, and the subtree of it
       * containing the most recently used leaf
       */
      struct Cached_Layer final {
            std::shared_ptr<const XMSSMT_Cached_Tree> tree;
            std::shared_ptr<const XMSSMT_Cached_Subtree> subtree;

            friend bool operator==(const Cached_Layer& a, const Cached_Layer& b) = default;
      };

      // One entry per layer, starting at the bottom
      using Tree_Cache = std::vector<Cached_Layer>;

      static Cached_Layer make_cached_layer(uint64_t tree_number,
                                            Merkle_Treetop treetop,
                                            Merkle_Subtree subtree,
                                            std::vector<uint8_t> root_signature) {
         return {std::make_shared<const XMSSMT_Cached_Tree>(
                    XMSSMT_Cached_Tree{tree_number, std::move(treetop), std::move(root_signature)}),
                 std::make_shared<const XMSSMT_Cached_Subtree>(XMSSMT_Cached_Subtree{tree_number, std::move(subtree)})};
      }

      uint64_t unused_leaf_index() const { return Stateful_Key_Index_Registry::global().current_index(m_keyid); }

      uint64_t reserve_unused_leaf_index() const {
         const auto idx = Stateful_Key_Index_Registry::global().reserve_next_index(m_keyid);
         if(!idx.has_value()) {
            throw Invalid_State("XMSS^MT private key, one time signatures exhausted");
         }
         return idx.value();
      }

      /**
       * The position used in each layer when signing with index @p idx, starting at the bottom
       */
      std::vector<Leaf_Position> leaf_positions(uint64_t idx) const {
         const size_t h = m_xmssmt_params.xmss_tree_height();
         std::vector<Leaf_Position> pos;
         pos.reserve(m_xmssmt_params.tree_layers());
         for(size_t layer = 0; layer != m_xmssmt_params.tree_layers(); ++layer) {
            const auto leaf = static_cast<uint32_t>(idx & ((uint64_t(1) << h) - 1));
            idx >>= h;
            pos.push_back(Leaf_Position{idx, leaf});
         }
         return pos;
      }

      XMSS_Tree_Builder tree_builder() const {
         return XMSS_Tree_Builder(
            m_xmssmt_params.wots_parameters(), WOTS_Derivation_Method::NIST_SP800_208, m_public_seed, m_private_seed);
      }

      Merkle_Tree_Builder merkle_tree(size_t layer, uint64_t tree_number, const XMSS_Hash& hash) const {
         return tree_builder().merkle_tree(m_xmssmt_params.xmss_tree_height(), tree_address(layer, tree_number), hash);
      }

      /**
       * The authentication path of @p leaf, which @p cached must have the nodes for
       */
      static void authentication_path(std::span<uint8_t> out, const Cached_Layer& cached, uint32_t leaf) {
         cached.tree->treetop.auth_path(out, leaf, (cached.subtree != nullptr) ? &cached.subtree->subtree : nullptr);
      }

      /**
       * Keep the encoded trees which are used when signing with index @p idx,
       * and are consistent with the root
       */
      void adopt_encoded_trees(uint64_t idx, std::span<const Encoded_Tree> encoded) {
         const auto pos = leaf_positions(idx);
         XMSS_Hash hash(m_xmssmt_params.hash_function_name(), m_xmssmt_params.hash_id_size());

         // Each tree is only kept if the trees above it were, which allows
         // checking it against its parent
         size_t layer = m_cache.size();
         for(const auto& tree : encoded) {
            if(tree.layer + 1 != layer || tree.tree_number != pos[tree.layer].tree_number) {
               return;
            }
            layer = tree.layer;

            auto treetop = merkle_tree(layer, tree.tree_number, hash).treetop_from_row(tree.row);
            const auto root = treetop.root();

            if(layer + 1 == m_cache.size()) {
               if(!std::ranges::equal(root, m_root)) {
                  return;
               }
            } else {
               const auto& parent = pos[layer + 1];
               const auto parent_root =
                  XMSS_Common_Ops::root_from_signature(parent.leaf,
                                                       tree.root_signature,
                                                       root,
                                                       tree_address(layer + 1, parent.tree_number),
                                                       m_public_seed,
                                                       hash,
                                                       m_xmssmt_params.wots_parameters(),
                                                       m_xmssmt_params.xmss_tree_height());
               if(!std::ranges::equal(parent_root, m_cache[layer + 1].tree->treetop.root())) {
                  return;
               }
            }

            m_cache[layer].tree = std::make_shared<const XMSSMT_Cached_Tree>(XMSSMT_Cached_Tree{
               tree.tree_number, std::move(treetop), {tree.root_signature.begin(), tree.root_signature.end()}});
         }
      }

      // The following compute whatever @p cache is missing to sign at @p pos.
      // This may wait on threads which are themselves signing with this key, so
      // m_cache_mutex must not be held. They return false if cached data turned
      // out not to match the seed.

      bool populate_cache(Tree_Cache& cache, std::span<const Leaf_Position> pos, XMSS_Hash& hash) const {
         // Top down, since building a tree requires a signature by its parent
         for(size_t layer = cache.size(); layer-- > 0;) {
            if(!ensure_tree(cache, layer, pos, hash)) {
               return false;
            }
         }
         return ensure_subtree(cache, 0, pos, hash);
      }

      bool ensure_tree(Tree_Cache& cache, size_t layer, std::span<const Leaf_Position> pos, XMSS_Hash& hash) const {
         const uint64_t tree_number = pos[layer].tree_number;
         if(cache[layer].tree != nullptr && cache[layer].tree->tree_number == tree_number) {
            return true;
         }

         auto [treetop, subtree] = merkle_tree(layer, tree_number, hash).build(pos[layer].leaf);
         const auto root = treetop.root();

         std::vector<uint8_t> root_signature;
         if(layer + 1 == cache.size()) {
            if(!std::ranges::equal(root, m_root)) {
               throw Invalid_State("XMSS^MT private key does not match its public key");
            }
         } else {
            // The parent signs the root just computed from the seed, never one
            // taken from the cache. Since WOTS+ signing is deterministic, signing
            // it again after the cache was lost reproduces the same signature
            // instead of reusing the one-time key for another message.
            const size_t parent = layer + 1;
            if(!ensure_subtree(cache, parent, pos, hash)) {
               return false;
            }

            auto adrs = tree_address(parent, pos[parent].tree_number);
            adrs.set_type(XMSS_Address::Type::OTS_Hash_Address);
            adrs.set_ots_address(pos[parent].leaf);

            root_signature.resize(XMSSMT_Signature::reduced_signature_size(m_xmssmt_params));
            BufferStuffer out(root_signature);
            const auto wots_sig = out.next(m_xmssmt_params.len() * m_xmssmt_params.element_size());
            wots_private_key_for(adrs, hash).sign(wots_sig, root, m_public_seed, adrs, hash);
            authentication_path(out.next(out.remaining_capacity()), cache[parent], pos[parent].leaf);
         }

         cache[layer] =
            make_cached_layer(tree_number, std::move(treetop), std::move(subtree), std::move(root_signature));
         return true;
      }

      bool ensure_subtree(Tree_Cache& cache, size_t layer, std::span<const Leaf_Position> pos, XMSS_Hash& hash) const {
         const auto& tree = cache[layer].tree;
         const uint32_t k = tree->treetop.k();
         if(k == 0) {
            // The treetop is the whole tree
            return true;
         }

         const uint32_t leaf = pos[layer].leaf;
         auto& cached = cache[layer].subtree;
         if(cached != nullptr && cached->tree_number == tree->tree_number && cached->subtree.index() == (leaf >> k)) {
            return true;
         }

         auto subtree = merkle_tree(layer, tree->tree_number, hash).build_subtree(tree->treetop, leaf);
         if(!subtree.has_value()) {
            return false;
         }
         cached = std::make_shared<const XMSSMT_Cached_Subtree>(
            XMSSMT_Cached_Subtree{tree->tree_number, std::move(subtree.value())});
         return true;
      }

      XMSSMT_Parameters m_xmssmt_params;
      secure_vector<uint8_t> m_root;
      secure_vector<uint8_t> m_public_seed;
      secure_vector<uint8_t> m_prf;
      secure_vector<uint8_t> m_private_seed;
      Stateful_Key_Index_Registry::KeyId m_keyid;

      // The trees are immutable, and only replaced while holding the mutex
      mutable mutex_type m_cache_mutex;
      mutable Tree_Cache m_cache;
};

XMSSMT_PrivateKey::XMSSMT_PrivateKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits) :
      XMSSMT_PrivateKey(XMSSMT_PrivateKey_Internal::decode(alg_id, key_bits)) {}

XMSSMT_PrivateKey::XMSSMT_PrivateKey(XMSSMT_Parameters::xmssmt_algorithm_t xmssmt_algo_id, RandomNumberGenerator& rng) :
      XMSSMT_PrivateKey(XMSSMT_PrivateKey_Internal::generate(xmssmt_algo_id, rng)) {}

XMSSMT_PrivateKey::XMSSMT_PrivateKey(std::shared_ptr<XMSSMT_PrivateKey_Internal> sk) :
      XMSSMT_PublicKey(sk->xmssmt_parameters().oid(), sk->root(), sk->public_seed()), m_private(std::move(sk)) {}

bool XMSSMT_PrivateKey::check_key(RandomNumberGenerator& /*rng*/, bool strong) const {
   if(strong) {
      // Check that the stored root is consistent with the seeds by
      // recomputing it. This costs about as much as a key generation.
      return m_private->root_matches_seed();
   }
   return true;
}

XMSS_WOTS_PrivateKey XMSSMT_PrivateKey::wots_private_key_for(const XMSS_Address& adrs, XMSS_Hash& hash) const {
   return m_private->wots_private_key_for(adrs, hash);
}

secure_vector<uint8_t> XMSSMT_PrivateKey::private_key_bits() const {
   return m_private->serialize();
}

secure_vector<uint8_t> XMSSMT_PrivateKey::raw_private_key_bits() const {
   return private_key_bits();
}

AlgorithmIdentifier XMSSMT_PrivateKey::pkcs8_algorithm_identifier() const {
   // The format of the private key is not standardized, so it gets its own OID
   return AlgorithmIdentifier(OID::from_string("XMSSMT-Private-Key"), AlgorithmIdentifier::USE_EMPTY_PARAM);
}

uint64_t XMSSMT_PrivateKey::reserve_leaf(std::span<uint8_t> auth_path_and_sigs, XMSS_Hash& hash) const {
   return m_private->reserve_leaf(auth_path_and_sigs, hash);
}

void XMSSMT_PrivateKey::discard_cached_trees() const {
   m_private->discard_cached_trees();
}

std::optional<uint64_t> XMSSMT_PrivateKey::remaining_operations() const {
   return m_private->remaining_signatures();
}

const secure_vector<uint8_t>& XMSSMT_PrivateKey::prf_value() const {
   return m_private->prf_value();
}

std::unique_ptr<Public_Key> XMSSMT_PrivateKey::public_key() const {
   return std::make_unique<XMSSMT_PublicKey>(xmssmt_parameters().oid(), root(), public_seed());
}

std::unique_ptr<PK_Ops::Signature> XMSSMT_PrivateKey::_create_signature_op(
   RandomNumberGenerator& rng, const PK_Signature_Options_Reader& options) const {
   BOTAN_UNUSED(rng);

   validate_for_hash_based_signature(options, "XMSSMT", xmssmt_parameters().hash_function_name());
   acknowledge_always_deterministic(options);

   require_software_provider(options, algo_name());

   return std::make_unique<XMSSMT_Signature_Operation>(*this);
}

}  // namespace Botan
