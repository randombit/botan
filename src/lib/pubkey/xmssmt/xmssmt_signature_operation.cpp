/*
 * XMSS^MT Signature Operation
 * Signature generation operation for Extended Hash-Based Signatures (XMSS^MT) as
 * defined in:
 *
 * [1] XMSS: Extended Hash-Based Signatures,
 *     Request for Comments: 8391
 *     Release: May 2018.
 *     https://datatracker.ietf.org/doc/rfc8391/
 *
 * (C) 2026 Johannes Roth - MTG AG
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#include <botan/internal/xmssmt_signature_operation.h>

#include <botan/internal/buffer_stuffer.h>
#include <botan/internal/xmss_tools.h>
#include <span>
#include <utility>
#include <vector>

namespace Botan {

XMSSMT_Signature_Operation::XMSSMT_Signature_Operation(const XMSSMT_PrivateKey& private_key) :
      m_priv_key(private_key),
      m_hash(private_key.xmssmt_parameters().hash_function_name(), private_key.xmssmt_parameters().hash_id_size()),
      m_verifier(private_key) {}

size_t XMSSMT_Signature_Operation::signature_length() const {
   return XMSSMT_Signature::encoded_size(m_priv_key.xmssmt_parameters());
}

void XMSSMT_Signature_Operation::update(std::span<const uint8_t> input) {
   // The leaf index is part of the message hash prefix, so the message is
   // buffered to avoid reserving a leaf before sign() is called
   m_msg_buffer.insert(m_msg_buffer.end(), input.begin(), input.end());
}

std::vector<uint8_t> XMSSMT_Signature_Operation::sign(RandomNumberGenerator& /*rng*/) {
   const std::vector<uint8_t> msg = std::exchange(m_msg_buffer, {});

   const auto& params = m_priv_key.xmssmt_parameters();
   const size_t n = params.element_size();

   std::vector<uint8_t> sig_bytes(signature_length());
   BufferStuffer sig(sig_bytes);
   const auto encoded_idx = sig.next(params.encoded_idx_size());
   const auto encoded_randomness = sig.next(n);
   const auto wots_sig = sig.next(params.len() * n);

   // Reserving the leaf also writes its authentication path and the cached
   // signatures of all the upper layers directly to the output.
   const uint64_t leaf_idx = m_priv_key.reserve_leaf(sig.next(sig.remaining_capacity()), m_hash);

   secure_vector<uint8_t> index_bytes;
   secure_vector<uint8_t> randomness;
   xmss_concat(index_bytes, leaf_idx, 32);
   copy_mem(encoded_idx, std::span(index_bytes).last(encoded_idx.size()));
   m_hash.prf(randomness, m_priv_key.prf_value(), index_bytes);
   copy_mem(encoded_randomness, randomness);
   index_bytes.clear();
   xmss_concat(index_bytes, leaf_idx, n);
   const auto msg_hash = m_hash.h_msg(randomness, m_priv_key.root(), index_bytes, msg);

   // The upper layers sign the roots of the trees below them, so only the
   // signature of the bottom layer depends on the message
   const size_t h = params.xmss_tree_height();
   XMSS_Address adrs;
   adrs.set_type(XMSS_Address::Type::OTS_Hash_Address);
   adrs.set_tree_addr(leaf_idx >> h);
   adrs.set_ots_address(static_cast<uint32_t>(leaf_idx & ((uint64_t(1) << h) - 1)));

   m_priv_key.wots_private_key_for(adrs, m_hash).sign(wots_sig, msg_hash, m_priv_key.public_seed(), adrs, m_hash);

   if(!m_verifier.is_valid_signature_of(msg, sig_bytes)) {
      // Discard the cache so the next signature is computed from the seed alone
      m_priv_key.discard_cached_trees();
      throw Internal_Error("XMSS^MT signature failed verification");
   }

   return sig_bytes;
}

AlgorithmIdentifier XMSSMT_Signature_Operation::algorithm_identifier() const {
   return AlgorithmIdentifier(OID::from_string("XMSSMT"), AlgorithmIdentifier::USE_EMPTY_PARAM);
}

}  // namespace Botan
