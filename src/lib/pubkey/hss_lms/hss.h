/**
 * HSS - Hierarchical Signatures System (RFC 8554)
 * (C) 2023 Jack Lloyd
 *     2023 Fabian Albert, Philippe Lieser - Rohde & Schwarz Cybersecurity GmbH
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_HSS_H_
#define BOTAN_HSS_H_

#include <botan/asn1_obj.h>
#include <botan/mutex.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/int_utils.h>
#include <botan/internal/lms.h>
#include <botan/internal/stateful_key_index_registry.h>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace Botan {

class RandomNumberGenerator;

/**
 * @brief The index of a node within a specific LMS tree layer
 */
using HSS_Sig_Idx = Strong<uint64_t, struct HSS_Sig_Idx_, EnableArithmeticWithPlainNumber>;

/**
 * @brief The HSS layer in the HSS multi tree starting at 0 from the root
 */
using HSS_Level = Strong<uint32_t, struct HSS_Level_, EnableArithmeticWithPlainNumber>;

/**
 * @brief The HSS-LMS parameters.
 *
 * See RFC 8554 Section 6.
 */
class BOTAN_TEST_API HSS_LMS_Params final {
   public:
      /**
       * @brief Represents a pair of LMS and LMOTS parameters associated with one LMS tree layer.
       */
      class LMS_LMOTS_Params_Pair final {
         public:
            /**
             * @brief The LMS parameters.
             */
            const LMS_Params& lms_params() const { return m_lms_params; }

            /**
             * @brief The LMOTS parameters.
             */
            const LMOTS_Params& lmots_params() const { return m_lmots_params; }

            /**
             * @brief Construct a new params pair
             */
            LMS_LMOTS_Params_Pair(LMS_Params p_lms_params, LMOTS_Params p_lmots_params) :
                  m_lms_params(std::move(p_lms_params)), m_lmots_params(std::move(p_lmots_params)) {}

         private:
            LMS_Params m_lms_params;
            LMOTS_Params m_lmots_params;
      };

      /**
       * @brief Construct the HSS-LMS parameters from a vector LMS and LM-OTS parameters.
       */
      explicit HSS_LMS_Params(std::vector<LMS_LMOTS_Params_Pair> lm_lmots_params);

      /**
       * @brief Construct the HSS-LMS parameters form an algorithm parameter string.
       *
       * The HSS/LMS instance to use for creating new keys is defined using an algorithm parameter string,
       * i.e. to define which hash function (hash), LMS tree height (h)
       * and OTS Winternitz coefficient widths (w) to use. The syntax is the following:
       *
       * HSS-LMS(<hash>,HW(<h>,<w>),HW(<h>,<w>),...)
       *
       * e.g. 'HSS-LMS(SHA-256,HW(5,1),HW(5,1))' to use SHA-256 in a two-layer HSS instance
       * with a LMS tree height 5 and w=1. The following parameters are allowed (which are
       * specified in RFC 8554 and draft-fluhrer-lms-more-parm-sets-11):
       *
       * hash: 'SHA-256', 'Truncated(SHA-256,192)', 'SHAKE-256(256)', SHAKE-256(192)
       * h: '5', '10', '15', '20', '25'
       * w: '1', '2', '4', '8'
       *
       * Note: The selected hash function is also used for seed derivation.
       */
      explicit HSS_LMS_Params(std::string_view algo_params);

      /**
       * @brief Returns the LMS an LM-OTS parameters at the specified @p level of the HSS tree.
       */
      const LMS_LMOTS_Params_Pair& params_at_level(HSS_Level level) const { return m_lms_lmots_params.at(level.get()); }

      /**
       * @brief Returns the number of layers the HSS tree has.
       */
      HSS_Level L() const { return checked_cast_to<HSS_Level>(m_lms_lmots_params.size()); }

      /**
       * @brief The maximal number of signatures allowed for these HSS parameters
       */
      HSS_Sig_Idx max_sig_count() const { return m_max_sig_count; }

      /**
       * @brief The number of hash computations needed to build one LMS tree at every level
       */
      uint64_t tree_hash_count() const;

   private:
      /**
       * @brief Compute the maximal number of signatures
       */
      HSS_Sig_Idx calc_max_sig_count() const;

      std::vector<LMS_LMOTS_Params_Pair> m_lms_lmots_params;
      HSS_Sig_Idx m_max_sig_count;
};

/**
 * @brief The encodings of an HSS-LMS private key
 */
enum class HSS_LMS_PrivateKey_Format : uint8_t {
   /** The parameters, index and secret only (OID HSS-LMS-Private-Key-legacy) */
   // TODO(Botan4) Remove the legacy format
   Legacy,
   /** Additionally the root and cached tree data (OID HSS-LMS-Private-Key) */
   Current,
   /** Raw bytes, which carry no OID: either of the above */
   // TODO(Botan4) Remove; raw bytes are then always in the current format
   Either,
};

/**
 * @brief Public data of one LMS tree of the HSS hypertree, kept between signatures.
 */
class HSS_Cached_Tree final {
   public:
      HSS_Cached_Tree(uint64_t tree_number, Merkle_Treetop treetop, std::vector<uint8_t> signed_pub_key) :
            m_tree_number(tree_number), m_treetop(std::move(treetop)), m_signed_pub_key(std::move(signed_pub_key)) {}

      /**
       * @brief The position of the tree within its level, counting from the left.
       */
      uint64_t tree_number() const { return m_tree_number; }

      const Merkle_Treetop& treetop() const { return m_treetop; }

      /**
       * @brief The parent tree's LMS signature over this tree's public key,
       *        followed by that public key (sig[i-1] || pub[i] of an HSS
       *        signature). Empty for the top tree.
       */
      std::span<const uint8_t> signed_pub_key() const { return m_signed_pub_key; }

   private:
      uint64_t m_tree_number;
      Merkle_Treetop m_treetop;
      std::vector<uint8_t> m_signed_pub_key;
};

/**
 * @brief A subtree of an HSS_Cached_Tree, kept between signatures.
 */
class HSS_Cached_Subtree final {
   public:
      HSS_Cached_Subtree(uint64_t tree_number, Merkle_Subtree subtree) :
            m_tree_number(tree_number), m_subtree(std::move(subtree)) {}

      uint64_t tree_number() const { return m_tree_number; }

      const Merkle_Subtree& subtree() const { return m_subtree; }

   private:
      uint64_t m_tree_number;
      Merkle_Subtree m_subtree;
};

/**
 * @brief The internal HSS-LMS private key.
 *
 * Note that the format is not specified in the RFC 8554,
 * and is Botan specific.
 *
 * Besides the secret, the key keeps the public nodes and signatures of the
 * LMS trees in use, so that a signature only requires a single LM-OTS
 * signature in the common case. This data is also stored in the encoding.
 */
class HSS_LMS_PrivateKeyInternal final {
   public:
      /**
       * @brief Create an internal HSS-LMS private key.
       *
       * @param hss_params The HSS-LMS parameters for the key.
       * @param rng The rng to use.
       */
      HSS_LMS_PrivateKeyInternal(const HSS_LMS_Params& hss_params, RandomNumberGenerator& rng);

      /**
       * @brief Parse a private HSS-LMS key.
       *
       * @param key_bytes The private key bytes to parse.
       * @param format The expected format of @p key_bytes.
       * @return The internal HSS-LMS private key.
       * @throws Decoding_Error If parsing the private key fails.
       */
      static std::shared_ptr<HSS_LMS_PrivateKeyInternal> from_bytes_or_throw(std::span<const uint8_t> key_bytes,
                                                                             HSS_LMS_PrivateKey_Format format);

      /**
       * @brief Returns the used HSS-LMS parameters.
       */
      const HSS_LMS_Params& hss_params() const { return m_hss_params; }

      /**
       * @brief Returns the key in its encoded format.
       */
      secure_vector<uint8_t> to_bytes() const;

      /**
       * @brief The public key of the top LMS tree.
       *
       * If the key was loaded from an encoding that does not contain the
       * root of the top tree, this computes the whole top tree.
       */
      LMS_PublicKey top_lms_public_key() const;

      /**
       * @brief Check that the root of the top tree matches the seed, which
       *        requires computing the whole top tree.
       */
      bool root_matches_seed() const;

      /**
       * @brief Get the number of remaining signatures for this key.
       */
      HSS_Sig_Idx remaining_operations() const;

      /**
       * @brief Set the idx of the next signature to generate.
       *
       * Note that creating two signatures with the same index is insecure.
       * The index must be lower than or equal to hss_params().max_sig_count(),
       * with an index == max indicating the key is completely exhausted.
       * The index will never go backward (highest value wins).
       *
       * The signing state lives in the process-wide
       * Stateful_Key_Index_Registry keyed by the key identity, not in this
       * object, so this leaves *this unchanged and is therefore const.
       */
      void set_idx(HSS_Sig_Idx idx) const;

      /**
       * @brief Create a HSS-LMS signature.
       *
       * See RFC 8554 6.2 - Algorithm 8.
       *
       * Trees are only computed when they are first used, or when the
       * cached data does not match the seed. The signature is verified
       * before it is returned.
       *
       * @param msg The message to sign.
       */
      std::vector<uint8_t> sign(std::span<const uint8_t> msg) const;

      /**
       * @brief Create the HSS root LMS tree's LMS_PrivateKey using the HSS-LMS private key.
       *
       * We use the same generation as the reference implementation (https://github.com/cisco/hash-sigs)
       * with SECRET_METHOD==2.
       *
       * @return The LMS private key
       */
      LMS_PrivateKey hss_derive_root_lms_private_key() const;

      /**
       * @brief Returns the size in bytes of a signature created by this key.
       */
      size_t signature_size() const { return m_sig_size; }

      void _const_time_poison() const { CT::poison(m_hss_seed); }

      void _const_time_unpoison() const { CT::unpoison(m_hss_seed); }

   private:
      /**
       * @brief The tree and leaf used at each level for some HSS index.
       */
      struct Tree_Position final {
            std::vector<LMS_Tree_Node_Idx> q;
            std::vector<uint64_t> tree_number;
      };

      /**
       * @brief A cached tree as found in the encoding, before validation.
       */
      struct Encoded_Tree final {
            HSS_Level level;
            uint64_t tree_number;
            std::span<const uint8_t> row;
            std::span<const uint8_t> signed_pub_key;
      };

      /**
       * @brief The most recently used tree of some level, and the subtree of
       *        it containing the most recently used leaf.
       */
      struct Cached_Level final {
            std::shared_ptr<const HSS_Cached_Tree> tree;
            std::shared_ptr<const HSS_Cached_Subtree> subtree;
      };

      // One entry per level, starting at the top
      using Tree_Cache = std::vector<Cached_Level>;

      HSS_LMS_PrivateKeyInternal(HSS_LMS_Params hss_params, LMS_Seed hss_seed, LMS_Identifier identifier);

      /**
       * @brief Get the index of the next signature to generate and
       *        increase the counter by one.
       */
      HSS_Sig_Idx reserve_next_idx() const;

      Tree_Position tree_position(HSS_Sig_Idx idx) const;

      /**
       * @brief Derive the LMS private keys of the trees used at @p pos, from top to bottom.
       */
      std::vector<LMS_PrivateKey> derive_lms_private_keys(const Tree_Position& pos) const;

      /**
       * @brief Keep the encoded trees which are consistent with each other,
       *        the root, and the index @p idx.
       */
      void adopt_encoded_trees(HSS_Sig_Idx idx, const std::vector<Encoded_Tree>& encoded);

      // The following compute whatever @p cache is missing to sign at @p pos.
      // This may wait on threads which are themselves signing with this key,
      // so m_cache_mutex must not be held. The functions returning bool return
      // false if cached data turned out not to match the seed.

      bool populate_cache(Tree_Cache& cache, const Tree_Position& pos, const std::vector<LMS_PrivateKey>& sks) const;

      bool ensure_tree(Tree_Cache& cache,
                       HSS_Level level,
                       const Tree_Position& pos,
                       const std::vector<LMS_PrivateKey>& sks) const;

      bool ensure_subtree(Tree_Cache& cache, HSS_Level level, const Tree_Position& pos, const LMS_PrivateKey& sk) const;

      /**
       * @brief Replace the cache by @p updated, unless it was updated or
       *        discarded since @p cached was read from it.
       */
      void update_cache(const Tree_Cache& cached, const Tree_Cache& updated) const;

      /**
       * @brief Record the root of the top tree as computed from the seed.
       * @throws Invalid_State if it does not match the root already known.
       */
      void set_root(const LMS_Tree_Node& root) const;

      /**
       * @brief The root of the top tree, computing that tree if the root is not known.
       */
      LMS_Tree_Node root() const;

      /**
       * @brief Derive the seed and identifier of an LMS tree from its parent LMS tree.
       *
       * We use the same generation as the reference implementation (https://github.com/cisco/hash-sigs).
       *
       * @param child_lms_lmots_params The LMS-LMOTS parameter pair of the child tree.
       * @param parent_sk The parent's LMS private key
       * @param parent_q The LMS leaf number the child tree has in its parent tree.
       * @return LMS private key
       */
      static LMS_PrivateKey hss_derive_child_lms_private_key(
         const HSS_LMS_Params::LMS_LMOTS_Params_Pair& child_lms_lmots_params,
         const LMS_PrivateKey& parent_sk,
         LMS_Tree_Node_Idx parent_q);

      HSS_LMS_Params m_hss_params;
      LMS_Seed m_hss_seed;
      LMS_Identifier m_identifier;
      Stateful_Key_Index_Registry::KeyId m_keyid;
      const size_t m_sig_size;

      mutable mutex_type m_cache_mutex;
      // Root of the top tree, if known
      mutable std::optional<LMS_Tree_Node> m_root;
      // The trees are immutable, and only replaced while holding the mutex
      mutable Tree_Cache m_cache;
};

class HSS_Signature;

/**
 * @brief The internal HSS-LMS public key.
 *
 * Format according to RFC 8554:
 * u32str(L) || pub[0]
 */
class HSS_LMS_PublicKeyInternal final {
   public:
      /**
       * @brief Create the public HSS-LMS key from its private key.
       *
       * @param hss_sk The private HSS-LMS key.
       * @return The internal HSS-LMS public key.
       */
      static HSS_LMS_PublicKeyInternal create(const HSS_LMS_PrivateKeyInternal& hss_sk);

      /**
       * @brief Parse a public HSS-LMS key.
       *
       * @param key_bytes The public key bytes to parse.
       * @return The internal HSS-LMS public key.
       * @throws Decoding_Error If parsing the public key fails.
       */
      static std::shared_ptr<HSS_LMS_PublicKeyInternal> from_bytes_or_throw(std::span<const uint8_t> key_bytes);

      HSS_LMS_PublicKeyInternal(HSS_Level L, LMS_PublicKey top_lms_pub_key) :
            m_L(L), m_top_lms_pub_key(std::move(top_lms_pub_key)) {}

      /**
       * @brief Returns the key in its encoded format.
       */
      std::vector<uint8_t> to_bytes() const;

      /**
       * @brief Returns the public LMS key of the top LMS tree.
       */
      const LMS_PublicKey& lms_pub_key() const { return m_top_lms_pub_key; }

      /**
       * @brief Returns the size in bytes the key would have in its encoded format.
       */
      size_t size() const;

      /**
       * @brief The algorithm identifier for HSS-LMS
       */
      AlgorithmIdentifier algorithm_identifier() const;

      /**
       * @brief The object identifier for HSS-LMS
       */
      OID object_identifier() const;

      /**
       * @brief The algorithm name for HSS-LMS
       */
      std::string algo_name() const { return "HSS-LMS"; }

      /**
       * @brief Verify a HSS-LMS signature.
       *
       * See RFC 8554 6.3.
       *
       * @param msg The signed message.
       * @param sig The already parsed HSS-LMS signature.
       * @return True iff the signature is valid.
       */
      bool verify_signature(std::span<const uint8_t> msg, const HSS_Signature& sig) const;

      void _const_time_unpoison() const { CT::unpoison(m_top_lms_pub_key); }

   private:
      HSS_Level m_L;
      LMS_PublicKey m_top_lms_pub_key;
};

/**
 * @brief A HSS-LMS signature.
 *
 * Format according to RFC 8554:
 * u32str(Nspk) || sig[0] || pub[1] || ... || sig[Nspk-1] || pub[Nspk] || sig[Nspk]
 *
 * This is a view of the encoded signature, which must outlive it.
 */
class BOTAN_TEST_API HSS_Signature final {
   public:
      /**
       * @brief A LMS public key signed by the HSS layer above it.
       *
       * signed_pub_key[i] = sig[i] || pub[i+1],
       * for i between 0 and Nspk-1, inclusive.
       */
      class Signed_Pub_Key final {
         public:
            /**
             * @brief Constructor for a new sig-pubkey-pair
             */
            Signed_Pub_Key(LMS_Signature sig, LMS_PublicKey pub);

            /**
             * @brief The signature of the public key
             */
            const LMS_Signature& signature() const { return m_sig; }

            /**
             * @brief The signed public key
             */
            const LMS_PublicKey& public_key() const { return m_pub; }

         private:
            LMS_Signature m_sig;
            LMS_PublicKey m_pub;
      };

      /**
       * @brief Parse a HSS-LMS signature.
       *
       * @param sig_bytes The signature bytes to parse.
       * @return The parsed HSS-LMS signature.
       * @throws Decoding_Error If parsing the signature fails.
       */
      static HSS_Signature from_bytes_or_throw(std::span<const uint8_t> sig_bytes);

      /**
       * @brief Returns the size a signature would have in its encoded format.
       *
       * @param params The HSS-LMS parameters.
       * @return size_t The expected size in bytes.
       */
      static size_t size(const HSS_LMS_Params& params);

      /**
       * @brief Returns the number of signed public keys (Nspk = L-1).
       */
      HSS_Level Nspk() const { return HSS_Level(static_cast<uint32_t>(m_signed_pub_keys.size())); }

      /**
       * @brief Returns the signed LMS key signed by a specific layer.
       *
       * @param layer The layer by which the LMS key is signed.
       * @return The LMS key and the signature by its parent layer.
       */
      const Signed_Pub_Key& signed_pub_key(HSS_Level layer) const { return m_signed_pub_keys.at(layer.get()); }

      /**
       * @brief Returns the LMS signature by the bottom layer of the signed message.
       */
      const LMS_Signature& bottom_sig() const { return m_sig; }

   private:
      /**
       * @brief Private constructor using the individual signature fields.
       */
      HSS_Signature(std::vector<Signed_Pub_Key> signed_pub_keys, LMS_Signature sig) :
            m_signed_pub_keys(std::move(signed_pub_keys)), m_sig(sig) {}

      std::vector<Signed_Pub_Key> m_signed_pub_keys;
      LMS_Signature m_sig;
};

}  // namespace Botan

#endif
