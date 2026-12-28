/*
 * XMSS Signature Operation
 * Signature generation operation for Extended Hash-Based Signatures (XMSS) as
 * defined in:
 *
 * [1] XMSS: Extended Hash-Based Signatures,
 *     Request for Comments: 8391
 *     Release: May 2018.
 *     https://datatracker.ietf.org/doc/rfc8391/
 *
 * (C) 2016,2017,2018 Matthias Gierlings
 *     2026 Jack Lloyd
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#include <botan/internal/xmss_signature_operation.h>

#include <botan/internal/buffer_stuffer.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/xmss_tools.h>
#include <utility>

namespace Botan {

XMSS_Signature_Operation::XMSS_Signature_Operation(const XMSS_PrivateKey& private_key) :
      m_priv_key(private_key), m_hash(private_key.xmss_parameters()), m_verifier(private_key) {}

size_t XMSS_Signature_Operation::signature_length() const {
   return XMSS_Signature::encoded_size(m_priv_key.xmss_parameters());
}

void XMSS_Signature_Operation::update(std::span<const uint8_t> input) {
   // The leaf index is part of the message hash prefix, so the message is
   // buffered to avoid reserving a leaf before sign() is called
   m_msg_buffer.insert(m_msg_buffer.end(), input.begin(), input.end());
}

std::vector<uint8_t> XMSS_Signature_Operation::sign(RandomNumberGenerator& /*rng*/) {
   const auto scope = CT::scoped_poison(m_priv_key);

   const std::vector<uint8_t> msg = std::exchange(m_msg_buffer, {});

   const auto& params = m_priv_key.xmss_parameters();
   const size_t n = params.element_size();

   std::vector<uint8_t> sig_bytes(signature_length());
   BufferStuffer sig(sig_bytes);
   const auto encoded_idx = sig.next<sizeof(uint32_t)>();
   const auto encoded_randomness = sig.next(n);
   const auto wots_sig = sig.next(params.len() * n);

   // Reserving the leaf also writes its authentication path.
   const auto leaf_idx = static_cast<uint32_t>(m_priv_key.reserve_leaf(sig.next(params.tree_height() * n), m_hash));

   secure_vector<uint8_t> index_bytes;
   secure_vector<uint8_t> randomness;
   xmss_concat(index_bytes, leaf_idx, 32);
   copy_mem(encoded_idx, std::span(index_bytes).last(encoded_idx.size()));
   m_hash.prf(randomness, m_priv_key.prf_value(), index_bytes);
   // The randomness is written into the signature, so it becomes public with it
   CT::unpoison(randomness);
   copy_mem(encoded_randomness, randomness);
   index_bytes.clear();
   xmss_concat(index_bytes, leaf_idx, n);
   const auto msg_hash = m_hash.h_msg(randomness, m_priv_key.root(), index_bytes, msg);

   XMSS_Address adrs;
   adrs.set_type(XMSS_Address::Type::OTS_Hash_Address);
   adrs.set_ots_address(leaf_idx);

   m_priv_key.wots_private_key_for(adrs, m_hash).sign(wots_sig, msg_hash, m_priv_key.public_seed(), adrs, m_hash);

   CT::unpoison(sig_bytes);  // the signature is public output

   if(!m_verifier.is_valid_signature_of(msg, sig_bytes)) {
      // Discard the cache so the next signature is computed from the seed alone
      m_priv_key.discard_cached_tree();
      throw Internal_Error("XMSS signature failed verification");
   }

   return sig_bytes;
}

AlgorithmIdentifier XMSS_Signature_Operation::algorithm_identifier() const {
   return AlgorithmIdentifier(OID::from_string("XMSS"), AlgorithmIdentifier::USE_EMPTY_PARAM);
}

}  // namespace Botan
