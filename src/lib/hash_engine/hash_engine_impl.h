/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_HASH_ENGINE_IMPL_H_
#define BOTAN_HASH_ENGINE_IMPL_H_

#include <botan/assert.h>
#include <botan/mem_ops.h>
#include <botan/secmem.h>
#include <botan/types.h>
#include <botan/internal/int_utils.h>
#include <algorithm>
#include <array>
#include <span>

namespace Botan {

/**
* Copy n bytes between non-overlapping buffers
*
* Lengths up to 64 bytes, typical of batch hash inputs and outputs, are
* copied inline, since a call to memmove costs about as much as the copy
*/
inline void copy_short(uint8_t* out, const uint8_t* in, size_t n) {
   // Two fixed size copies, which may overlap, cover any length in [W, 2W]
   if(n >= 16 && n <= 32) {
      copy_mem(out, in, 16);
      copy_mem(out + n - 16, in + n - 16, 16);
   } else if(n > 32 && n <= 64) {
      copy_mem(out, in, 32);
      copy_mem(out + n - 32, in + n - 32, 32);
   } else if(n >= 8 && n < 16) {
      copy_mem(out, in, 8);
      copy_mem(out + n - 8, in + n - 8, 8);
   } else {
      copy_mem(out, in, n);
   }
}

/**
* Where a multi-buffer hash engine reads the blocks of a batch from
*
* The stream hashed for each message of a batch is
*
*   rem || input1 || input2 || padding
*
* where rem is the part of the common prefix not covered by the engine's
* precomputed state. The length of each part, and so the padding, is the
* same for every message.
*
* The stream is split into runs of blocks. A run lying entirely within one
* input is read directly from the caller's buffer. All other blocks are
* assembled in scratch, which has an area for each lane holding just those
* blocks. Everything in them except the input bytes is the same for every
* message, so is written only when the lengths of the inputs change. The
* last block always contains padding and so is always assembled.
*/
class Hash_Engine_Block_Plan final {
   public:
      using Inputs = std::span<const std::span<const uint8_t>>;

      /**
      * A run of blocks [lo, hi) of the stream
      */
      struct Step {
            enum class Kind : uint8_t { Direct1, Direct2, Scratch };

            Kind kind;
            size_t lo;
            size_t hi;
            /// Where block lo starts within the input, or the lane's scratch area
            size_t offset;
      };

      /**
      * @param block_bytes the block size of the hash
      * @param min_padding the least number of bytes the padding can take
      * @param rem the part of the common prefix to hash with each message,
      *        which must be shorter than a block
      */
      Hash_Engine_Block_Plan(size_t block_bytes, size_t min_padding, std::span<const uint8_t> rem) :
            m_block_bytes(block_bytes), m_min_padding(min_padding), m_rem(rem) {
         BOTAN_ASSERT_NOMSG(rem.size() < block_bytes && min_padding > 0);
      }

      /**
      * Set the inputs of the next batch
      *
      * @param inputs1 the first input of each message; must not be empty
      * @param inputs2 the second input of each message, or else empty
      * @return false if the inputs are the same lengths as those of the
      *         last batch, in which case scratch remains as init_scratch
      *         left it, apart from the input bytes
      *
      * Throws Invalid_Argument if the padded length would overflow
      */
      bool set_inputs(Inputs inputs1, Inputs inputs2) {
         BOTAN_ASSERT_NOMSG(!inputs1.empty());

         const size_t len1 = inputs1[0].size();
         const size_t len2 = inputs2.empty() ? 0 : inputs2[0].size();

         m_inputs1 = inputs1;
         m_inputs2 = inputs2;

         if(m_scratch != nullptr && len1 == m_len1 && len2 == m_len2) {
            return false;
         }

         m_scratch = nullptr;
         m_scratch_bytes = 0;
         m_nsteps = 0;
         m_ncopies = 0;

         const size_t block_bytes = m_block_bytes;

         // Checked so that the padded length and the offsets derived from
         // it cannot wrap for huge inputs, which matters on 32-bit targets
         const auto padded_end = checked_add(m_rem.size(), len1, len2, m_min_padding + (block_bytes - 1));
         BOTAN_ARG_CHECK(padded_end.has_value(), "Hash_Engine::batch_hash inputs too long");

         // Where the inputs start in the stream
         const size_t in1_lo = m_rem.size();
         const size_t in2_lo = in1_lo + len1;

         m_stream_len = in2_lo + len2;
         m_blocks = *padded_end / block_bytes;

         // The blocks lying entirely within each input. The padding means
         // that the last block is never among them.
         const size_t d1_lo = (in1_lo + block_bytes - 1) / block_bytes;
         const size_t d1_hi = in2_lo / block_bytes;
         const size_t d2_lo = (in2_lo + block_bytes - 1) / block_bytes;
         const size_t d2_hi = m_stream_len / block_bytes;

         for(size_t b = 0; b < m_blocks;) {
            BOTAN_ASSERT_NOMSG(m_nsteps < MAX_STEPS);
            Step& step = m_steps[m_nsteps++];

            if(b >= d1_lo && b < d1_hi) {
               step = Step{Step::Kind::Direct1, b, d1_hi, block_bytes * b - in1_lo};
            } else if(b >= d2_lo && b < d2_hi) {
               step = Step{Step::Kind::Direct2, b, d2_hi, block_bytes * b - in2_lo};
            } else {
               size_t e = m_blocks;
               if(b < d1_lo && d1_lo < d1_hi) {
                  e = std::min(e, d1_lo);
               }
               if(b < d2_lo && d2_lo < d2_hi) {
                  e = std::min(e, d2_lo);
               }
               step = Step{Step::Kind::Scratch, b, e, m_scratch_bytes};
               m_scratch_bytes += block_bytes * (e - b);

               add_copy(step, false, in1_lo, len1);
               add_copy(step, true, in2_lo, len2);
            }

            b = step.hi;
         }

         m_len1 = len1;
         m_len2 = len2;
         return true;
      }

      /**
      * @return the runs of blocks making up the stream, in order
      */
      std::span<const Step> steps() const { return std::span(m_steps).first(m_nsteps); }

      /**
      * @return the number of blocks in the padded stream
      */
      size_t blocks() const { return m_blocks; }

      /**
      * @return the length of the stream, excluding the padding
      */
      size_t stream_len() const { return m_stream_len; }

      /**
      * Size scratch for the given number of lanes and write everything in
      * it that does not vary between messages: rem, the padding, and
      * zeros. This must be called before fill_scratch or block, whenever
      * set_inputs returns true.
      *
      * The padding is pad_byte immediately following the message, zeros,
      * then trailer ending the last block. Since those may share a byte,
      * the trailer is XORed in.
      */
      void init_scratch(secure_vector<uint8_t>& scratch,
                        size_t lanes,
                        uint8_t pad_byte,
                        std::span<const uint8_t> trailer) {
         if(scratch.size() < lanes * m_scratch_bytes) {
            scratch.resize(lanes * m_scratch_bytes);
         }
         m_scratch = scratch.data();

         // The padding lies within the last run, which ends the lane's area
         const Step& last = m_steps[m_nsteps - 1];
         BOTAN_DEBUG_ASSERT(last.kind == Step::Kind::Scratch && m_block_bytes * last.lo <= m_stream_len);
         const size_t pad_at = last.offset + (m_stream_len - m_block_bytes * last.lo);
         BOTAN_ASSERT_NOMSG(pad_at + trailer.size() <= m_scratch_bytes);
         const size_t trailer_at = m_scratch_bytes - trailer.size();

         for(size_t lane = 0; lane != lanes; ++lane) {
            uint8_t* area = m_scratch + lane * m_scratch_bytes;
            clear_mem(area, m_scratch_bytes);

            // If rem is not empty the first block is not within any input,
            // and so is the first block in scratch
            copy_mem(area, m_rem.data(), m_rem.size());

            area[pad_at] = pad_byte;
            for(size_t i = 0; i != trailer.size(); ++i) {
               area[trailer_at + i] ^= trailer[i];
            }
         }
      }

      /**
      * Copy the parts of the messages that are hashed from scratch into
      * the scratch areas. Lane l is given message base + l, or the last
      * message of the batch if there is no such message.
      */
      void fill_scratch(size_t lanes, size_t base) const {
         const size_t last = m_inputs1.size() - 1;
         const size_t scratch_bytes = m_scratch_bytes;

         // One part at a time, so the copy can be specialized for its length
         for(size_t i = 0; i != m_ncopies; ++i) {
            const Copy copy = m_copies[i];
            const Inputs inputs = copy.second ? m_inputs2 : m_inputs1;
            uint8_t* to = m_scratch + copy.to;

            for(size_t lane = 0; lane != lanes; ++lane) {
               const uint8_t* from = inputs[std::min(base + lane, last)].data() + copy.from;
               copy_short(to + lane * scratch_bytes, from, copy.len);
            }
         }
      }

      /**
      * @return block b, which must be within step, of message idx. If that
      * is a scratch block, the message must be the one that fill_scratch
      * last copied to the given lane.
      */
      const uint8_t* block(const Step& step, size_t b, size_t lane, size_t idx) const {
         const size_t offset = step.offset + m_block_bytes * (b - step.lo);

         if(step.kind == Step::Kind::Scratch) {
            return m_scratch + lane * m_scratch_bytes + offset;
         } else {
            const auto& input = (step.kind == Step::Kind::Direct1) ? m_inputs1[idx] : m_inputs2[idx];
            return input.data() + offset;
         }
      }

   private:
      /**
      * Part of an input to be copied into a lane's scratch area
      */
      struct Copy {
            size_t to;
            size_t from;
            size_t len;
            bool second;
      };

      // At most scratch, direct1, scratch, direct2, scratch
      static constexpr size_t MAX_STEPS = 5;

      // An input is split in two only by its own direct run
      static constexpr size_t MAX_COPIES = 4;

      /**
      * Record which part, if any, of an input at [in_lo, in_lo + in_len)
      * in the stream lies within a scratch step
      */
      void add_copy(const Step& step, bool second, size_t in_lo, size_t in_len) {
         const size_t step_lo = m_block_bytes * step.lo;
         const size_t lo = std::max(step_lo, in_lo);
         const size_t hi = std::min(m_block_bytes * step.hi, in_lo + in_len);

         if(lo < hi) {
            BOTAN_ASSERT_NOMSG(m_ncopies < MAX_COPIES);
            m_copies[m_ncopies++] = Copy{step.offset + (lo - step_lo), lo - in_lo, hi - lo, second};
         }
      }

      size_t m_block_bytes;
      size_t m_min_padding;
      std::span<const uint8_t> m_rem;
      Inputs m_inputs1;
      Inputs m_inputs2;
      size_t m_len1 = 0;
      size_t m_len2 = 0;
      size_t m_stream_len = 0;
      size_t m_blocks = 0;
      size_t m_scratch_bytes = 0;
      uint8_t* m_scratch = nullptr;
      size_t m_nsteps = 0;
      size_t m_ncopies = 0;
      std::array<Step, MAX_STEPS> m_steps{};
      std::array<Copy, MAX_COPIES> m_copies{};
};

}  // namespace Botan

#endif
