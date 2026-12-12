/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_HASH_CHAIN_ROUNDS_H_
#define BOTAN_HASH_CHAIN_ROUNDS_H_

#include <botan/types.h>
#include <span>
#include <vector>

namespace Botan {

/**
* Orders the steps of hash chains of differing lengths into batches for a
* Hash_Engine. Each round takes the next step of some of the chains, and
* never two steps of the same chain. The rounds are sized to fill the lanes
* of the engine, where stepping every unfinished chain together would leave
* most batches with lanes to spare.
*/
class BOTAN_TEST_API Hash_Chain_Rounds final {
   public:
      /**
      * The chains stepped in one round, in ascending order
      */
      class Round final {
         public:
            class Iterator final {
               public:
                  uint32_t operator*() const { return m_chains[m_idx * m_stride]; }

                  Iterator& operator++() {
                     ++m_idx;
                     return *this;
                  }

                  bool operator!=(const Iterator& other) const { return m_idx != other.m_idx; }

               private:
                  friend class Round;

                  Iterator(const uint32_t* chains, size_t stride, size_t idx) :
                        m_chains(chains), m_stride(stride), m_idx(idx) {}

                  const uint32_t* m_chains;
                  size_t m_stride;
                  size_t m_idx;
            };

            size_t size() const { return m_size; }

            uint32_t operator[](size_t i) const { return m_chains[i * m_stride]; }

            Iterator begin() const { return Iterator(m_chains, m_stride, 0); }

            Iterator end() const { return Iterator(m_chains, m_stride, m_size); }

         private:
            friend class Hash_Chain_Rounds;

            Round(const uint32_t* chains, size_t stride, size_t size) :
                  m_chains(chains), m_stride(stride), m_size(size) {}

            const uint32_t* m_chains;
            size_t m_stride;
            size_t m_size;
      };

      /**
      * @param steps the number of hashes each chain needs
      * @param lanes Hash_Engine::lanes() of the engine hashing the rounds
      */
      Hash_Chain_Rounds(std::span<const uint32_t> steps, size_t lanes);

      /**
      * @return the number of rounds
      */
      size_t rounds() const { return m_rounds; }

      /**
      * @return the most chains that any round steps
      */
      size_t width() const { return m_width; }

      /**
      * @return the chains that take their next step in the given round,
      * valid for as long as this object is
      */
      Round round(size_t r) const;

   private:
      size_t m_rounds = 0;
      size_t m_width = 0;

      // If nonzero, m_chains has the steps of each chain end to end, and
      // round r is every m_stride-th of them from the r-th: m_size of
      // them, and one more for the first m_extra rounds
      size_t m_stride = 0;
      size_t m_size = 0;
      size_t m_extra = 0;

      // Otherwise, if not empty, round r is the chains at
      // [m_offsets[r], m_offsets[r + 1]) of m_chains, and if empty
      // every round is all of m_chains
      std::vector<size_t> m_offsets;

      std::vector<uint32_t> m_chains;
};

}  // namespace Botan

#endif
