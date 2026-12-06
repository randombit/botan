/*
 * SLH-DSA Hash Function Interface
 * (C) 2023 Jack Lloyd
 *     2023 Fabian Albert, René Meusel, Amos Treiber - Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#include <botan/internal/slh_dsa_hash.h>

#include <botan/assert.h>
#include <botan/exceptn.h>
#include <botan/slh_dsa.h>
#include <botan/internal/buffer_slicer.h>
#include <botan/internal/hash_engine.h>
#include <memory>

#if defined(BOTAN_HAS_SLH_DSA_WITH_SHAKE)
   #include <botan/internal/slh_dsa_hash_shake.h>
#endif

#if defined(BOTAN_HAS_SLH_DSA_WITH_SHA2)
   #include <botan/internal/slh_dsa_hash_sha2.h>
#endif

namespace Botan {

SLH_DSA_Hash_Functions::SLH_DSA_Hash_Functions(const SLH_DSA_Parameters& params, const SlhDsaPublicSeed& pub_seed) :
      m_params(params), m_pub_seed(pub_seed), m_digest(64) {}

void SLH_DSA_Hash_Functions::T_batch(std::span<std::span<uint8_t>> outputs,
                                     std::span<const SLH_DSA_Address> addresses,
                                     std::span<std::span<const uint8_t>> inputs) {
   BOTAN_ASSERT_NOMSG(outputs.size() == addresses.size() && addresses.size() == inputs.size());

   if(addresses.empty()) {
      return;
   }

   auto& engine = tweak_hash_engine(inputs[0].size());

   const size_t count = addresses.size();
   const size_t adrs_len = address_encoding_len();

   // The encodings are always at the same place, unless the buffer moves.
   // The spans are dropped first, so that none outlive the buffer they are
   // of if growing either fails.
   if(m_adrs_spans.size() < count) {
      m_adrs_spans.clear();
      m_adrs_buf.resize(count * adrs_len);
      m_adrs_spans.resize(count);
      for(size_t i = 0; i != count; ++i) {
         m_adrs_spans[i] = std::span(m_adrs_buf).subspan(i * adrs_len, adrs_len);
      }
   }

   encode_addresses(std::span(m_adrs_buf).first(count * adrs_len), addresses);

   engine.batch_hash(outputs, std::span(m_adrs_spans).first(count), inputs);
}

size_t SLH_DSA_Hash_Functions::T_batch_lanes(size_t input_length) {
   return tweak_hash_engine(input_length).lanes();
}

void SLH_DSA_Hash_Functions::PRF_batch(std::span<std::span<uint8_t>> outputs,
                                       const SlhDsaSecretSeed& sk_seed,
                                       std::span<const SLH_DSA_Address> addresses) {
   m_prf_inputs.assign(addresses.size(), std::span<const uint8_t>(sk_seed.get()));
   T_batch(outputs, addresses, m_prf_inputs);
}

std::unique_ptr<SLH_DSA_Hash_Functions> SLH_DSA_Hash_Functions::create(const SLH_DSA_Parameters& params,
                                                                       const SlhDsaPublicSeed& pub_seed) {
   switch(params.hash_type()) {
      case SLH_DSA_Hash_Type::Sha256:
#if defined(BOTAN_HAS_SLH_DSA_WITH_SHA2)
         return std::make_unique<SLH_DSA_Hash_Functions_Sha2>(params, pub_seed);
#else
         throw Not_Implemented("SLH-DSA (or SPHINCS+) with SHA-256 is not available in this build");
#endif

      case SLH_DSA_Hash_Type::Shake256:
#if defined(BOTAN_HAS_SLH_DSA_WITH_SHAKE)
         return std::make_unique<SLH_DSA_Hash_Functions_Shake>(params, pub_seed);
#else
         throw Not_Implemented("SLH-DSA (or SPHINCS+) with SHAKE is not available in this build");
#endif

      // TODO(Botan4) remove this when SPHINCS+ is dropped
      case SLH_DSA_Hash_Type::Haraka:
         throw Not_Implemented("Haraka is not implemented");
   }
   BOTAN_ASSERT_UNREACHABLE();
}

namespace {

template <typename T>
T from_first_n_bits(const uint32_t nbits, std::span<const uint8_t> bytes) {
   using wrapped_type = typename T::wrapped_type;

   constexpr const auto outsize = sizeof(wrapped_type);
   BOTAN_ASSERT_NOMSG(nbits <= bytes.size() * 8);
   BOTAN_ASSERT_NOMSG(bytes.size() <= outsize);

   // The input buffer might shorter than the byte-length of the desired
   // integer type. This prepends \0-bytes accordingly.
   std::array<uint8_t, outsize> normalized_bytes = {};
   std::copy(bytes.rbegin(), bytes.rend(), normalized_bytes.rbegin());
   const auto bits = load_be<wrapped_type>(normalized_bytes.data(), 0);

   return T(bits & (~wrapped_type(0) >> (8 * outsize - nbits)));
}

}  // namespace

std::tuple<SlhDsaHashedMessage, XmssTreeIndexInLayer, TreeNodeIndex> SLH_DSA_Hash_Functions::H_msg(
   StrongSpan<const SlhDsaMessageRandomness> r, const SlhDsaTreeNode& root, const SlhDsaMessageInternal& message) {
   const auto digest = H_msg_digest(r, root, message);

   // The following calculates the message digest and indices from the
   // raw message digest. See FIPS 205, Algorithm 19, Line 5-10.
   const auto& p = m_params;
   BufferSlicer s(digest);
   auto msg_hash = s.copy<SlhDsaHashedMessage>(p.fors_message_bytes());
   const auto tree_index_bytes = s.take(p.tree_digest_bytes());
   const auto leaf_index_bytes = s.take(p.leaf_digest_bytes());
   BOTAN_ASSERT_NOMSG(s.empty());

   const auto tree_index = from_first_n_bits<XmssTreeIndexInLayer>(p.h() - p.xmss_tree_height(), tree_index_bytes);
   const auto leaf_index = from_first_n_bits<TreeNodeIndex>(p.xmss_tree_height(), leaf_index_bytes);
   return {std::move(msg_hash), tree_index, leaf_index};
}

}  // namespace Botan
