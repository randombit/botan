/*
* SLH-DSA - Stateless Hash-Based Digital Signature Standard - FIPS 205
* (C) 2023 Jack Lloyd
*     2023 Fabian Albert, René Meusel, Amos Treiber - Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
**/

#include <botan/pk_options_readers.h>
#include <botan/slh_dsa.h>

#include <botan/rng.h>
#include <botan/internal/buffer_slicer.h>
#include <botan/internal/buffer_stuffer.h>
#include <botan/internal/concat_util.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/fmt.h>
#include <botan/internal/int_utils.h>
#include <botan/internal/pk_ops_impl.h>
#include <botan/internal/pk_options_impl.h>
#include <botan/internal/slh_dsa_fors.h>
#include <botan/internal/slh_dsa_hash.h>
#include <botan/internal/slh_dsa_hypertree.h>
#include <botan/internal/slh_dsa_treehash.h>
#include <botan/internal/slh_dsa_types.h>
#include <botan/internal/slh_dsa_wots.h>
#include <botan/internal/slh_dsa_xmss.h>

#include <utility>

#if !defined(BOTAN_HAS_SLH_DSA_WITH_SHA2) and !defined(BOTAN_HAS_SLH_DSA_WITH_SHAKE)
static_assert(false, "botan module 'slh_dsa' is useful only when enabling at least 'slh_dsa_sha2' or 'slh_dsa_shake'");
#endif

namespace Botan {

namespace {

SlhDsaContext signature_context(const SLH_DSA_Parameters& params, const PK_Signature_Options_Reader& options) {
   if(const auto& ctx = options.context()) {
      // TODO(Botan4) remove this check when SPHINCS+ is dropped
      BOTAN_ARG_CHECK(params.is_slh_dsa(), "Context is not supported for SPHINCS+");
      BOTAN_ARG_CHECK(ctx->size() <= 255, "SLH-DSA context must not exceed 255 bytes");
      return SlhDsaContext(*ctx);
   }
   return {};
}

// FIPS 205, Algorithm 22, line 8
SlhDsaMessageInternal prepare_message(SlhDsaInputMessage msg,
                                      const SLH_DSA_Parameters& params,
                                      StrongSpan<const SlhDsaContext> context) {
   if(params.is_slh_dsa()) {
      // prefix (no pre-hash mode): input mode byte + |ctx| + ctx
      const uint8_t input_mode_byte = 0x00;  // Pure (TODO: pre-hash mode: 0x01)
      return {
         .prefix = concat<SlhDsaMessagePrefix>(
            store_be(input_mode_byte), store_be(checked_cast_to<uint8_t>(context.size())), context),
         .message = std::move(msg),
      };
   }
#if defined(BOTAN_HAS_SPHINCS_PLUS)
   if(!params.is_slh_dsa()) {
      // SPHINCS+ Round 3.1 uses the message without any prefix
      return {
         .prefix = {},  // SPHINCS+ has no prefix
         .message = std::move(msg),
      };
   }
#endif
   throw Internal_Error("Missing message preparation logic for SLH-DSA or SPHINCS+");
}
}  // namespace

class SLH_DSA_PublicKeyInternal final {
   public:
      SLH_DSA_PublicKeyInternal(SLH_DSA_Parameters params, SlhDsaPublicSeed public_seed, SlhDsaTreeNode root_node) :
            m_params(params), m_public_seed(std::move(public_seed)), m_root(std::move(root_node)) {}

      SLH_DSA_PublicKeyInternal(SLH_DSA_Parameters params, std::span<const uint8_t> key_bits) : m_params(params) {
         if(key_bits.size() != m_params.public_key_bytes()) {
            throw Decoding_Error("SLH-DSA (or SPHINCS+) Public Key doesn't have the expected length");
         }

         BufferSlicer s(key_bits);
         m_public_seed = s.copy<SlhDsaPublicSeed>(params.n());
         m_root = s.copy<SlhDsaTreeNode>(params.n());

         BOTAN_ASSERT_NOMSG(s.empty());
      }

      std::vector<uint8_t> key_bits() const { return concat<std::vector<uint8_t>>(m_public_seed, m_root); }

      const SlhDsaPublicSeed& seed() const { return m_public_seed; }

      const SlhDsaTreeNode& root() const { return m_root; }

      const SLH_DSA_Parameters& parameters() const { return m_params; }

   private:
      SLH_DSA_Parameters m_params;
      SlhDsaPublicSeed m_public_seed;
      SlhDsaTreeNode m_root;
};

class SLH_DSA_PrivateKeyInternal final {
   public:
      SLH_DSA_PrivateKeyInternal(SlhDsaSecretSeed secret_seed, SlhDsaSecretPRF prf) :
            m_secret_seed(std::move(secret_seed)), m_prf(std::move(prf)) {}

      SLH_DSA_PrivateKeyInternal(const SLH_DSA_Parameters& params, std::span<const uint8_t> key_bits) {
         if(key_bits.size() != params.private_key_bytes() - params.public_key_bytes()) {
            throw Decoding_Error("SLH-DSA (or SPHINCS+) Private Key doesn't have the expected length");
         }

         BufferSlicer s(key_bits);
         m_secret_seed = s.copy<SlhDsaSecretSeed>(params.n());
         m_prf = s.copy<SlhDsaSecretPRF>(params.n());

         BOTAN_ASSERT_NOMSG(s.empty());
      }

      const SlhDsaSecretSeed& seed() const { return m_secret_seed; }

      const SlhDsaSecretPRF& prf() const { return m_prf; }

      secure_vector<uint8_t> key_bits() const { return concat<secure_vector<uint8_t>>(m_secret_seed, m_prf); }

      constexpr void _const_time_poison() const { CT::poison_all(m_secret_seed, m_prf); }

      constexpr void _const_time_unpoison() const { CT::unpoison_all(m_secret_seed, m_prf); }

   private:
      SlhDsaSecretSeed m_secret_seed;
      SlhDsaSecretPRF m_prf;
};

SLH_DSA_PublicKey::SLH_DSA_PublicKey(std::span<const uint8_t> pub_key,
                                     SLH_DSA_Parameter_Set type,
                                     SLH_DSA_Hash_Type hash) :
      SLH_DSA_PublicKey(pub_key, SLH_DSA_Parameters::create(type, hash)) {}

SLH_DSA_PublicKey::SLH_DSA_PublicKey(std::span<const uint8_t> pub_key, SLH_DSA_Parameters params) :
      m_public(std::make_shared<SLH_DSA_PublicKeyInternal>(params, pub_key)) {
   if(!params.is_available()) {
      throw Not_Implemented(fmt("{} is not available in this build", params.to_string()));
   }
}

SLH_DSA_PublicKey::SLH_DSA_PublicKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits) :
      SLH_DSA_PublicKey(key_bits, SLH_DSA_Parameters::create(alg_id.oid())) {
   // The parameter set is identified by the OID; no parameters are defined.
   if(!alg_id.parameters_are_empty()) {
      throw Decoding_Error("Unexpected parameters for SLH-DSA/SPHINCS+ public key");
   }
}

SLH_DSA_PublicKey::~SLH_DSA_PublicKey() = default;

size_t SLH_DSA_PublicKey::key_length() const {
   return m_public->parameters().n() * 8;
}

std::string SLH_DSA_PublicKey::algo_name() const {
   // TODO(Botan4) always return "SLH-DSA" when SPHINCS+ is dropped
   return m_public->parameters().is_slh_dsa() ? "SLH-DSA" : "SPHINCS+";
}

size_t SLH_DSA_PublicKey::estimated_strength() const {
   return m_public->parameters().bitsec();
}

AlgorithmIdentifier SLH_DSA_PublicKey::algorithm_identifier() const {
   return m_public->parameters().algorithm_identifier();
}

OID SLH_DSA_PublicKey::object_identifier() const {
   return m_public->parameters().object_identifier();
}

bool SLH_DSA_PublicKey::check_key(RandomNumberGenerator& /*rng*/, bool /*strong*/) const {
   // Nothing to check for the public key. It's literally just hashes. :-)
   return true;
}

std::vector<uint8_t> SLH_DSA_PublicKey::raw_public_key_bits() const {
   return m_public->key_bits();
}

std::vector<uint8_t> SLH_DSA_PublicKey::public_key_bits() const {
   // Currently, there isn't a finalized definition of an ASN.1 structure for
   // SLH-DSA or SPHINCS+ public keys. Therefore, we return the raw public key bits.
   return raw_public_key_bits();
}

std::unique_ptr<Private_Key> SLH_DSA_PublicKey::generate_another(RandomNumberGenerator& rng) const {
   return std::make_unique<SLH_DSA_PrivateKey>(rng, m_public->parameters());
}

namespace {

/// FIPS 205, Algorithm 20
bool slh_verify_internal(const SLH_DSA_PublicKeyInternal& public_key,
                         SLH_DSA_Hash_Functions& hashes,
                         const SlhDsaMessageInternal& msg,
                         std::span<const uint8_t> sig) {
   const auto& p = public_key.parameters();
   if(sig.size() != p.signature_bytes()) {
      return false;
   }

   BufferSlicer s(sig);
   // Compute leaf and tree index from R
   const auto msg_random_s = s.take<SlhDsaMessageRandomness>(p.n());
   auto [mhash, tree_idx, leaf_idx] = hashes.H_msg(msg_random_s, public_key.root(), msg);

   // Reconstruct the FORS tree
   SLH_DSA_Address fors_addr(SLH_DSA_Address_Type::ForsTree);
   fors_addr.set_tree_address(tree_idx).set_keypair_address(leaf_idx);
   const auto fors_sig_s = s.take<ForsSignature>(p.fors_signature_bytes());
   const auto fors_root = fors_public_key_from_signature(mhash, fors_sig_s, fors_addr, p, hashes);

   // Verify the hypertree signature
   const auto ht_sig_s = s.take<SlhDsaHypertreeSignature>(p.ht_signature_bytes());
   BOTAN_ASSERT_NOMSG(s.empty());
   return ht_verify(fors_root, ht_sig_s, public_key.root(), tree_idx, leaf_idx, p, hashes);
}

class SLH_DSA_Verification_Operation final : public PK_Ops::Verification {
   public:
      explicit SLH_DSA_Verification_Operation(std::shared_ptr<const SLH_DSA_PublicKeyInternal> pub_key,
                                              SlhDsaContext context = {}) :
            m_public(std::move(pub_key)),
            m_hashes(Botan::SLH_DSA_Hash_Functions::create(m_public->parameters(), m_public->seed())),
            m_context(std::move(context)) {
         if(!m_public->parameters().is_available()) {
            throw Not_Implemented(fmt("{} is not available in this build", m_public->parameters().to_string()));
         }
      }

      /**
       * Add more data to the message currently being signed
       * @param msg the message
       */
      void update(std::span<const uint8_t> msg) override {
         // TODO(For Pre-Hash Mode): We need to stream the message into a hash function.
         m_msg_buffer.get().insert(m_msg_buffer.end(), msg.begin(), msg.end());
      }

      /**
       * Perform a verification operation
       */
      bool is_valid_signature(std::span<const uint8_t> sig) override {
         const auto internal_msg = prepare_message(std::exchange(m_msg_buffer, {}), m_public->parameters(), m_context);
         return slh_verify_internal(*m_public, *m_hashes, internal_msg, sig);
      }

      std::string hash_function() const override { return m_hashes->msg_hash_function_name(); }

   private:
      std::shared_ptr<const SLH_DSA_PublicKeyInternal> m_public;
      std::unique_ptr<SLH_DSA_Hash_Functions> m_hashes;
      SlhDsaInputMessage m_msg_buffer;
      SlhDsaContext m_context;
};

}  // namespace

std::unique_ptr<PK_Ops::Verification> SLH_DSA_PublicKey::_create_verification_op(
   const PK_Signature_Options_Reader& options) const {
   require_software_provider(options, algo_name());

   auto op =
      std::make_unique<SLH_DSA_Verification_Operation>(m_public, signature_context(m_public->parameters(), options));
   // The message hash depends on the parameter set, so check against what the operation reports
   validate_for_hash_based_signature(options, algo_name(), op->hash_function());
   return op;
}

std::unique_ptr<PK_Ops::Verification> SLH_DSA_PublicKey::create_x509_verification_op(
   const AlgorithmIdentifier& signature_algorithm, std::string_view provider) const {
   if(provider.empty() || provider == "base") {
      // RFC 9909 Section 3:
      // The contents of the parameters component for each algorithm MUST be absent.
      if(signature_algorithm.oid() != this->object_identifier() || !signature_algorithm.parameters_are_empty()) {
         throw Decoding_Error("Unexpected AlgorithmIdentifier for SLH-DSA (or SPHINCS+) signature");
      }
      return std::make_unique<SLH_DSA_Verification_Operation>(m_public);
   }
   throw Provider_Not_Found(algo_name(), provider);
}

bool SLH_DSA_PublicKey::supports_operation(PublicKeyOperation op) const {
   return op == PublicKeyOperation::Signature;
}

namespace {

std::span<const uint8_t> slice_off_public_key(const OID& oid, std::span<const uint8_t> key_bits) {
   const auto params = SLH_DSA_Parameters::create(oid);
   // Note: We need to transiently instantiate the `SLH_DSA_Parameters` object
   //       to know the size of the public/private key. That's slightly
   //       inefficient but was the best we could do. Once we get rid of the
   //       PublicKey-PrivateKey inheritance, we might want to reconsider this
   //       control flow.
   if(key_bits.size() != params.private_key_bytes()) {
      throw Decoding_Error("SLH-DSA (or SPHINCS+) Private Key doesn't have the expected length");
   }

   return key_bits.subspan(params.private_key_bytes() - params.public_key_bytes());
}

}  // namespace

SLH_DSA_PrivateKey::SLH_DSA_PrivateKey(std::span<const uint8_t> private_key,
                                       SLH_DSA_Parameter_Set type,
                                       SLH_DSA_Hash_Type hash) :
      SLH_DSA_PrivateKey(private_key, SLH_DSA_Parameters::create(type, hash)) {}

SLH_DSA_PrivateKey::SLH_DSA_PrivateKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits) :
      SLH_DSA_PrivateKey(key_bits, SLH_DSA_Parameters::create(alg_id.oid())) {
   // The parameter set is identified by the OID; no parameters are defined.
   if(!alg_id.parameters_are_empty()) {
      throw Decoding_Error("Unexpected parameters for SLH-DSA/SPHINCS+ private key");
   }
}

SLH_DSA_PrivateKey::SLH_DSA_PrivateKey(std::span<const uint8_t> private_key, SLH_DSA_Parameters params) :
      SLH_DSA_PublicKey(slice_off_public_key(params.object_identifier(), private_key), params) {
   if(!params.is_available()) {
      throw Not_Implemented(fmt("{} is not available in this build", params.to_string()));
   }

   const auto private_portion_bytes = params.private_key_bytes() - params.public_key_bytes();
   BOTAN_ASSERT_NOMSG(private_key.size() >= private_portion_bytes);

   m_private = std::make_shared<SLH_DSA_PrivateKeyInternal>(params, private_key.first(private_portion_bytes));
}

SLH_DSA_PrivateKey::SLH_DSA_PrivateKey(RandomNumberGenerator& rng, SLH_DSA_Parameter_Set type, SLH_DSA_Hash_Type hash) :
      SLH_DSA_PrivateKey(rng, SLH_DSA_Parameters::create(type, hash)) {}

// FIPS 205, Algorithm 21
SLH_DSA_PrivateKey::SLH_DSA_PrivateKey(RandomNumberGenerator& rng, SLH_DSA_Parameters params) {
   if(!params.is_available()) {
      throw Not_Implemented(fmt("{} is not available in this build", params.to_string()));
   }
   auto sk_seed = rng.random_vec<SlhDsaSecretSeed>(params.n());
   auto sk_prf = rng.random_vec<SlhDsaSecretPRF>(params.n());

   m_private = std::make_shared<SLH_DSA_PrivateKeyInternal>(std::move(sk_seed), std::move(sk_prf));

   auto pub_seed = rng.random_vec<SlhDsaPublicSeed>(params.n());
   auto hashes = SLH_DSA_Hash_Functions::create(params, pub_seed);

   const auto scope = CT::scoped_poison(*m_private);
   auto root = xmss_gen_root(params, m_private->seed(), *hashes);
   CT::unpoison(root);  // part of the public key

   m_public = std::make_shared<SLH_DSA_PublicKeyInternal>(params, std::move(pub_seed), std::move(root));
}

SLH_DSA_PrivateKey::~SLH_DSA_PrivateKey() = default;

secure_vector<uint8_t> SLH_DSA_PrivateKey::private_key_bits() const {
   return concat(m_private->key_bits(), m_public->key_bits());
}

secure_vector<uint8_t> SLH_DSA_PrivateKey::raw_private_key_bits() const {
   return this->private_key_bits();
}

std::unique_ptr<Public_Key> SLH_DSA_PrivateKey::public_key() const {
   return std::make_unique<SLH_DSA_PublicKey>(*this);
}

bool SLH_DSA_PrivateKey::check_key(RandomNumberGenerator& /*rng*/, bool strong) const {
   if(strong) {
      // Check that the embedded public root is consistent with the secret
      // seed by recomputing it. This costs about as much as a key generation,
      // but much less than a sign/verify roundtrip.
      const auto& params = m_public->parameters();
      auto hashes = SLH_DSA_Hash_Functions::create(params, m_public->seed());
      const auto root = xmss_gen_root(params, m_private->seed(), *hashes);
      return root == m_public->root();
   }
   return true;
}

namespace {

class SLH_DSA_Signature_Operation final : public PK_Ops::Signature {
   public:
      SLH_DSA_Signature_Operation(std::shared_ptr<const SLH_DSA_PrivateKeyInternal> private_key,
                                  std::shared_ptr<const SLH_DSA_PublicKeyInternal> public_key,
                                  bool randomized,
                                  SlhDsaContext context) :
            m_private(std::move(private_key)),
            m_public(std::move(public_key)),
            m_hashes(Botan::SLH_DSA_Hash_Functions::create(m_public->parameters(), m_public->seed())),
            m_randomized(randomized),
            m_context(std::move(context)) {
         BOTAN_ARG_CHECK(m_public->parameters().is_available(),
                         "The selected SLH-DSA (or SPHINCS+) instance is not available in this build.");
      }

      void update(std::span<const uint8_t> msg) override {
         // TODO(For Pre-Hash Mode): We need to stream the message into a hash function.
         m_msg_buffer.get().insert(m_msg_buffer.end(), msg.begin(), msg.end());
      }

      std::vector<uint8_t> sign(RandomNumberGenerator& rng) override {
         const auto scope = CT::scoped_poison(*m_private);

         std::optional<SlhDsaOptionalRandomness> addrnd = std::nullopt;
         if(m_randomized) {
            addrnd = rng.random_vec<SlhDsaOptionalRandomness>(m_public->parameters().n());
         }
         const auto internal_msg = prepare_message(std::exchange(m_msg_buffer, {}), m_public->parameters(), m_context);

         auto sig = slh_sign_internal(internal_msg, addrnd);
         CT::unpoison(sig);  // the signature is public output

         // Verification is cheap relative to signing. This fails if the key is
         // inconsistent, or if an error occurred while computing the signature.
         if(!slh_verify_internal(*m_public, *m_hashes, internal_msg, sig)) {
            throw Internal_Error(m_public->parameters().to_string() + " signature failed verification");
         }

         return sig;
      }

      size_t signature_length() const override { return m_public->parameters().signature_bytes(); }

      AlgorithmIdentifier algorithm_identifier() const override {
         return m_public->parameters().algorithm_identifier();
      }

      std::string hash_function() const override { return m_hashes->msg_hash_function_name(); }

   private:
      // FIPS 205, Algorithm 19
      std::vector<uint8_t> slh_sign_internal(const SlhDsaMessageInternal& message,
                                             std::optional<StrongSpan<const SlhDsaOptionalRandomness>> addrnd) {
         const auto& p = m_public->parameters();

         std::vector<uint8_t> sig_buffer(p.signature_bytes());
         BufferStuffer sig(sig_buffer);

         // Compute and append the digest randomization value (R of spec).
         // Use addrng for the randomized variant. Use the public seed for the deterministic one.
         const auto opt_rand =
            (addrnd.has_value()) ? addrnd.value() : StrongSpan<const SlhDsaOptionalRandomness>(m_public->seed());

         const auto msg_random_s = sig.next<SlhDsaMessageRandomness>(p.n());
         m_hashes->PRF_msg(msg_random_s, m_private->prf(), opt_rand, message);
         // R is written into the signature, so it becomes public with it
         CT::unpoison(msg_random_s);

         // Derive the message digest and leaf index from R, PK and M.
         auto [mhash, tree_idx, leaf_idx] = m_hashes->H_msg(msg_random_s, m_public->root(), message);

         // Compute and append the FORS signature
         SLH_DSA_Address fors_addr(SLH_DSA_Address_Type::ForsTree);
         fors_addr.set_tree_address(tree_idx).set_keypair_address(leaf_idx);
         const auto fors_root = fors_sign_and_pkgen(
            sig.next<ForsSignature>(p.fors_signature_bytes()), mhash, m_private->seed(), fors_addr, p, *m_hashes);
         // The verifier recomputes this root from the (public) FORS signature
         CT::unpoison(fors_root);

         // Compute and append the XMSS hypertree signature
         ht_sign(sig.next<SlhDsaHypertreeSignature>(p.ht_signature_bytes()),
                 fors_root,
                 m_private->seed(),
                 tree_idx,
                 leaf_idx,
                 p,
                 *m_hashes);

         BOTAN_ASSERT_NOMSG(sig.full());
         return sig_buffer;
      }

      std::shared_ptr<const SLH_DSA_PrivateKeyInternal> m_private;
      std::shared_ptr<const SLH_DSA_PublicKeyInternal> m_public;
      std::unique_ptr<SLH_DSA_Hash_Functions> m_hashes;
      SlhDsaInputMessage m_msg_buffer;
      bool m_randomized;
      SlhDsaContext m_context;
};

}  // namespace

std::unique_ptr<PK_Ops::Signature> SLH_DSA_PrivateKey::_create_signature_op(
   RandomNumberGenerator& rng, const PK_Signature_Options_Reader& options) const {
   BOTAN_UNUSED(rng);

   // FIPS 205, Section 9.2
   //   The hedged variant is the default and should be used on platforms where
   //   side-channel attacks are a concern.
   const bool randomized = !options.using_deterministic_signature();
   require_software_provider(options, algo_name());

   auto op = std::make_unique<SLH_DSA_Signature_Operation>(
      m_private, m_public, randomized, signature_context(m_public->parameters(), options));
   // The message hash depends on the parameter set, so check against what the operation reports
   validate_for_hash_based_signature(options, algo_name(), op->hash_function());
   return op;
}

}  // namespace Botan
