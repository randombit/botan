/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_HASH_ENGINE_MDX_H_
#define BOTAN_HASH_ENGINE_MDX_H_

#include <botan/assert.h>
#include <botan/mem_ops.h>
#include <botan/internal/hash_engine.h>
#include <botan/internal/hash_engine_impl.h>
#include <botan/internal/loadstor.h>
#include <algorithm>
#include <concepts>

namespace Botan {

/**
* Generic multi-buffer engine for big-endian Merkle-Damgard hashes
*
* The states buffer passed to the compression function holds the 8
* chaining variables for each lane, as little-endian words in
* variable-major order (all lanes of A, then all lanes of B, ...).
* blocks[l] points to the first of nblocks contiguous blocks for lane l.
*
* The extract function transposes the states into digests, which holds
* the full (untruncated) big-endian digest of each lane in lane order.
*/
template <std::unsigned_integral W>
class MDx_MB_Engine final : public Hash_Engine {
   public:
      using compress_fn = void (*)(uint8_t* states, const uint8_t* const* blocks, size_t nblocks);
      using extract_fn = void (*)(const uint8_t* states, uint8_t* digests);

      MDx_MB_Engine(std::string_view name,
                    size_t output_length,
                    std::span<const uint8_t> common_prefix,
                    std::string_view provider,
                    size_t lanes,
                    size_t block_bytes,
                    size_t ctr_bytes,
                    std::span<const W> midstate,
                    compress_fn compress,
                    extract_fn extract) :
            Hash_Engine(common_prefix),
            m_name(name),
            m_provider(provider),
            m_output_length(output_length),
            m_lanes(lanes),
            m_prefix_full_bytes(common_prefix.size() - common_prefix.size() % block_bytes),
            m_compress(compress),
            m_extract(extract),
            // The part of the prefix not covered by the midstate is hashed
            // along with the inputs
            m_plan(block_bytes, 1 + ctr_bytes, Hash_Engine::common_prefix().subspan(m_prefix_full_bytes)),
            m_initial_states(8 * lanes * sizeof(W)),
            m_states(8 * lanes * sizeof(W)),
            m_digests(8 * lanes * sizeof(W)),
            m_ptrs(lanes) {
         BOTAN_ASSERT_NOMSG(midstate.size() == 8);

         for(size_t j = 0; j != 8; ++j) {
            for(size_t l = 0; l != m_lanes; ++l) {
               store_le(midstate[j], &m_initial_states[(j * m_lanes + l) * sizeof(W)]);
            }
         }
      }

      std::string name() const override { return m_name; }

      std::string provider() const override { return m_provider; }

      size_t output_length() const override { return m_output_length; }

      size_t parallelism() const override { return m_lanes; }

      size_t uncached_prefix_bytes() const override { return common_prefix().size() - m_prefix_full_bytes; }

      void batch_hash(std::span<std::span<uint8_t>> outputs,
                      std::span<std::span<const uint8_t>> inputs1,
                      std::span<std::span<const uint8_t>> inputs2) override {
         check_batch_args(outputs, inputs1, inputs2);

         const size_t count = inputs1.size();
         if(count == 0) {
            return;
         }

         auto& plan = m_plan;

         if(plan.set_inputs(inputs1, inputs2)) {
            // The padding is a 0x80 byte following the message, then the
            // message length in bits ending the last block. Only the low 8
            // bytes of the length are written; any high bytes stay zero.
            const uint64_t total_bits = 8 * (static_cast<uint64_t>(m_prefix_full_bytes) + plan.stream_len());
            plan.init_scratch(m_scratch, m_lanes, 0x80, store_be(total_bits));
         }

         // Locals, since stores to the outputs could otherwise alias the members
         const size_t output_length = m_output_length;
         const uint8_t* digests = m_digests.data();

         for(size_t base = 0; base < count; base += m_lanes) {
            // Excess lanes of the last batch just recompute the final message
            const auto lane_idx = [&](size_t l) { return std::min(base + l, count - 1); };

            plan.fill_scratch(m_lanes, base);

            copy_mem(m_states, m_initial_states);

            for(const auto& step : plan.steps()) {
               for(size_t l = 0; l != m_lanes; ++l) {
                  m_ptrs[l] = plan.block(step, step.lo, l, lane_idx(l));
               }

               m_compress(m_states.data(), m_ptrs.data(), step.hi - step.lo);
            }

            m_extract(m_states.data(), m_digests.data());

            const size_t used_lanes = std::min(m_lanes, count - base);
            for(size_t l = 0; l != used_lanes; ++l) {
               copy_short(outputs[base + l].data(), &digests[l * DIGEST_BYTES], output_length);
            }
         }
      }

   private:
      static constexpr size_t DIGEST_BYTES = 8 * sizeof(W);

      std::string m_name;
      std::string m_provider;
      size_t m_output_length;
      size_t m_lanes;
      size_t m_prefix_full_bytes;
      compress_fn m_compress;
      extract_fn m_extract;
      Hash_Engine_Block_Plan m_plan;
      secure_vector<uint8_t> m_initial_states;
      secure_vector<uint8_t> m_states;
      secure_vector<uint8_t> m_digests;
      secure_vector<uint8_t> m_scratch;
      std::vector<const uint8_t*> m_ptrs;
};

}  // namespace Botan

#endif
