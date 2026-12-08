/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/hash_chain_rounds.h>

#include <botan/assert.h>
#include <botan/internal/bit_ops.h>
#include <algorithm>

namespace Botan {

Hash_Chain_Rounds::Hash_Chain_Rounds(std::span<const uint32_t> steps, size_t lanes) {
   BOTAN_ARG_CHECK(lanes > 0, "Hash_Chain_Rounds requires at least one lane");

   size_t total = 0;
   size_t active = 0;
   uint32_t most_steps = 0;
   for(const uint32_t s : steps) {
      total += s;
      active += (s > 0) ? 1 : 0;
      most_steps = std::max(most_steps, s);
   }
   const size_t longest = most_steps;

   if(total == 0) {
      return;
   }

   // A batch is hashed as groups of lanes. A round is costed as a quarter
   // of a group, for the fixed work of a batch.
   const auto cost = [](size_t groups, size_t rounds) { return 4 * groups + rounds; };

   // Dealing the steps out evenly, each of r rounds has total / r of them
   // and the first total % r have one more
   const auto dealt_groups = [&](size_t r) {
      const size_t size = total / r;
      const size_t extra = total % r;
      const size_t groups_if_extra = size / lanes + 1;
      const size_t groups = groups_if_extra - (size % lanes == 0 ? 1 : 0);
      return extra * groups_if_extra + (r - extra) * groups;
   };

   const size_t fewest_groups = ceil_division(total, lanes);

   // A chain takes at most one step in a round, so there are at least as
   // many rounds as the longest chain has steps
   size_t rounds = longest;
   size_t groups = dealt_groups(longest);

   // More rounds can be worthwhile where that makes each a whole number
   // of groups. Try each such size of round, from the largest down.
   if(groups > fewest_groups) {
      for(size_t width = lanes * (total / (longest * lanes)); width > 0; width -= lanes) {
         const size_t r = ceil_division(total, width);
         const size_t g = dealt_groups(r);
         if(cost(g, r) < cost(groups, rounds)) {
            groups = g;
            rounds = r;
         }
      }
   }

   // Whether the chains with any steps to take all have as many
   const bool same_length = (total == active * longest);

   if(same_length && rounds == longest) {
      // Every round steps every such chain
      m_rounds = longest;
      m_width = active;
      m_chains.resize(steps.size());
      size_t count = 0;
      for(size_t i = 0; i != steps.size(); ++i) {
         m_chains[count] = static_cast<uint32_t>(i);
         count += (steps[i] > 0) ? 1 : 0;
      }
      m_chains.resize(count);
      return;
   }

   // Stepping every unfinished chain together uses the fewest rounds, and
   // at times no more groups than dealing does, mostly where the chains are
   // short. With fewer steps than fill a group per round it cannot do better.
   const bool dealt_is_least = (groups == fewest_groups && rounds == longest);

   if(!dealt_is_least && !same_length && total >= longest * lanes) {
      // The number of chains with at least k steps
      std::vector<size_t> unfinished(longest + 1);
      for(const uint32_t s : steps) {
         unfinished[s] += 1;
      }
      for(size_t k = longest; k > 0; --k) {
         unfinished[k - 1] += unfinished[k];
      }

      // These only decrease, so one division serves for all the rounds
      size_t together = 0;
      size_t round_groups = ceil_division(unfinished[1], lanes);
      for(size_t k = 1; k <= longest; ++k) {
         while((round_groups - 1) * lanes >= unfinished[k]) {
            round_groups -= 1;
         }
         together += round_groups;
      }

      if(cost(together, longest) < cost(groups, rounds)) {
         m_rounds = longest;
         m_width = unfinished[1];

         m_offsets.resize(longest + 1);
         for(size_t k = 0; k != longest; ++k) {
            m_offsets[k + 1] = m_offsets[k] + unfinished[k + 1];
         }

         // Chain i takes its steps in the first steps[i] rounds
         m_chains.resize(total);
         std::vector<size_t> next(m_offsets.begin(), m_offsets.end() - 1);
         for(size_t i = 0; i != steps.size(); ++i) {
            for(uint32_t k = 0; k != steps[i]; ++k) {
               m_chains[next[k]++] = static_cast<uint32_t>(i);
            }
         }
         return;
      }
   }

   // Lay the steps of each chain end to end and deal them out to the rounds
   // in turn. No chain has more steps than there are rounds, so a round is
   // never dealt the same chain twice.
   m_rounds = rounds;
   m_stride = rounds;
   m_size = total / rounds;
   m_extra = total % rounds;
   m_width = m_size + (m_extra > 0 ? 1 : 0);

   // Each chain is written at the length of the longest, in blocks, leaving
   // the next to overwrite the excess. A loop over the length of each chain
   // would be mispredicted about once per chain.
   constexpr size_t BLOCK = 8;
   const size_t blocks = ceil_division(longest, BLOCK);
   m_chains.resize(total + blocks * BLOCK);
   uint32_t* at = m_chains.data();
   for(size_t i = 0; i != steps.size(); ++i) {
      for(size_t b = 0; b != blocks; ++b) {
         std::fill_n(at + b * BLOCK, BLOCK, static_cast<uint32_t>(i));
      }
      at += steps[i];
   }
   m_chains.resize(total);
}

Hash_Chain_Rounds::Round Hash_Chain_Rounds::round(size_t r) const {
   BOTAN_ARG_CHECK(r < m_rounds, "Hash_Chain_Rounds round out of range");

   if(m_stride > 0) {
      return Round(&m_chains[r], m_stride, m_size + (r < m_extra ? 1 : 0));
   } else if(m_offsets.empty()) {
      return Round(m_chains.data(), 1, m_chains.size());
   } else {
      return Round(&m_chains[m_offsets[r]], 1, m_offsets[r + 1] - m_offsets[r]);
   }
}

}  // namespace Botan
