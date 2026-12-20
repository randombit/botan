/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_HASH_ENGINES) && defined(BOTAN_HAS_HASH)

   #include <botan/hash.h>
   #include <botan/rng.h>
   #include <botan/internal/fmt.h>
   #include <botan/internal/hash_chain_rounds.h>
   #include <botan/internal/hash_engine.h>
   #include <algorithm>
   #include <utility>

namespace Botan_Tests {

namespace {

class Hash_Engine_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

         for(const auto& hash_fn : hash_engine_algorithms()) {
            Test::Result result(Botan::fmt("Hash_Engine {}", hash_fn));

            result.start_timer();

            for(const auto& provider : Botan::Hash_Engine::possible_providers(hash_fn)) {
               auto engine = Botan::Hash_Engine::create_or_null(hash_fn, {}, provider);
               auto ref_hash = Botan::HashFunction::create(hash_fn);

               if(!engine || !ref_hash) {
                  continue;
               }

               result.test_str_eq("Hash_Engine::name", engine->name(), ref_hash->name());
               result.test_str_eq("Hash_Engine::provider", engine->provider(), provider);

               result.test_sz_eq("output_length", engine->output_length(), ref_hash->output_length());
               result.test_sz_gte("parallelism >= 1", engine->parallelism(), 1);

               test_batch_hash(result, rng(), *engine, *ref_hash);
               test_two_part_inputs(result, rng(), *engine, *ref_hash);
               test_common_prefix(result, rng(), *ref_hash, provider);
               test_chaining_in_place(result, rng(), *engine, *ref_hash);
               test_repeated_lengths(result, rng(), *engine, *ref_hash);
            }

            result.end_timer();
            results.push_back(result);
         }

         return results;
      }

   private:
      static void test_batch_hash(Test::Result& result,
                                  Botan::RandomNumberGenerator& rng,
                                  Botan::Hash_Engine& engine,
                                  Botan::HashFunction& ref_hash) {
         // Message sizes chosen to hit various padding edge cases, and long
         // enough to span several absorb strips of the Keccak engine
         const std::vector<size_t> msg_sizes = {0,   1,   7,   24,  32,   55,   56,   63,   64,  65,
                                                111, 112, 127, 128, 129,  135,  136,  137,  200, 255,
                                                256, 257, 271, 272, 1087, 1088, 1089, 1344, 2400};

         const size_t parallelism = engine.parallelism();
         const size_t output_length = engine.output_length();

         for(const size_t count : batch_counts(parallelism)) {
            std::vector<std::vector<uint8_t>> input_bufs(count);
            std::vector<std::vector<uint8_t>> output_bufs(count);
            std::vector<std::span<const uint8_t>> input_spans(count);
            std::vector<std::span<uint8_t>> output_spans(count);

            for(size_t i = 0; i < count; ++i) {
               output_bufs[i].resize(output_length);
               output_spans[i] = output_bufs[i];
            }

            for(const size_t msg_len : msg_sizes) {
               for(size_t i = 0; i < count; ++i) {
                  input_bufs[i].resize(msg_len);
                  rng.randomize(input_bufs[i]);
                  input_spans[i] = input_bufs[i];
               }

               engine.batch_hash(output_spans, input_spans);

               for(size_t i = 0; i < count; ++i) {
                  auto expected = ref_hash.process<std::vector<uint8_t>>(input_spans[i]);
                  result.test_bin_eq("batch_hash output", output_bufs[i], expected);
               }
            }
         }
      }

      static void test_two_part_inputs(Test::Result& result,
                                       Botan::RandomNumberGenerator& rng,
                                       Botan::Hash_Engine& engine,
                                       Botan::HashFunction& ref_hash) {
         const size_t output_length = engine.output_length();
         const size_t count = engine.parallelism() + 3;

         const std::vector<size_t> part_sizes = {0, 1, 22, 32, 55, 64, 111, 137, 1500};

         std::vector<std::vector<uint8_t>> in1_bufs(count);
         std::vector<std::vector<uint8_t>> in2_bufs(count);
         std::vector<std::vector<uint8_t>> output_bufs(count);
         std::vector<std::span<const uint8_t>> in1_spans(count);
         std::vector<std::span<const uint8_t>> in2_spans(count);
         std::vector<std::span<uint8_t>> output_spans(count);

         for(size_t i = 0; i < count; ++i) {
            output_bufs[i].resize(output_length);
            output_spans[i] = output_bufs[i];
         }

         for(const size_t len1 : part_sizes) {
            for(const size_t len2 : part_sizes) {
               for(size_t i = 0; i < count; ++i) {
                  in1_bufs[i].resize(len1);
                  in2_bufs[i].resize(len2);
                  rng.randomize(in1_bufs[i]);
                  rng.randomize(in2_bufs[i]);
                  in1_spans[i] = in1_bufs[i];
                  in2_spans[i] = in2_bufs[i];
               }

               engine.batch_hash(output_spans, in1_spans, in2_spans);

               for(size_t i = 0; i < count; ++i) {
                  ref_hash.update(in1_bufs[i]);
                  ref_hash.update(in2_bufs[i]);
                  const auto expected = ref_hash.final_stdvec();
                  result.test_bin_eq("batch_hash split inputs", output_bufs[i], expected);
               }
            }
         }
      }

      void test_common_prefix(Test::Result& result,
                              Botan::RandomNumberGenerator& rng,
                              Botan::HashFunction& ref_hash,
                              std::string_view provider) {
         const std::vector<size_t> prefix_sizes = {1, 17, 32, 55, 64, 100, 128, 200};
         const std::vector<size_t> msg_sizes = {0, 22, 32, 100};

         // Lengths of the two parts of a message. Those after the first are
         // 2B and 2B-1 bytes for each block size B of the hashes tested.
         // Following a prefix that is not a whole number of blocks, each
         // part then covers a whole block either side of the block the two
         // share. That splits the message into as many runs of blocks as is
         // possible: five, alternately assembled by the engine and hashed
         // directly from the input.
         const std::vector<std::pair<size_t, size_t>> two_part_sizes = {
            {13, 19}, {128, 127}, {144, 143}, {256, 255}, {272, 271}, {336, 335}};

         const std::string hash_fn = ref_hash.name();

         for(const size_t prefix_len : prefix_sizes) {
            const auto prefix = rng.random_vec(prefix_len);

            auto engine = Botan::Hash_Engine::create_or_throw(hash_fn, prefix, provider);

            // The scalar engine resumes from the hash state saved after the prefix
            if(provider == "base" && ref_hash.saved_state_length() > 0 && ref_hash.hash_block_size() > 0) {
               result.test_sz_eq(
                  "uncached prefix", engine->uncached_prefix_bytes(), prefix_len % ref_hash.hash_block_size());
            }

            const size_t output_length = engine->output_length();
            const size_t count = engine->parallelism() + 3;

            std::vector<std::vector<uint8_t>> in1_bufs(count);
            std::vector<std::vector<uint8_t>> in2_bufs(count);
            std::vector<std::vector<uint8_t>> output_bufs(count);
            std::vector<std::span<const uint8_t>> in1_spans(count);
            std::vector<std::span<const uint8_t>> in2_spans(count);
            std::vector<std::span<uint8_t>> output_spans(count);

            for(size_t i = 0; i < count; ++i) {
               output_bufs[i].resize(output_length);
               output_spans[i] = output_bufs[i];
            }

            for(const size_t msg_len : msg_sizes) {
               for(size_t i = 0; i < count; ++i) {
                  in1_bufs[i].resize(msg_len);
                  rng.randomize(in1_bufs[i]);
                  in1_spans[i] = in1_bufs[i];
               }

               engine->batch_hash(output_spans, in1_spans);

               for(size_t i = 0; i < count; ++i) {
                  ref_hash.update(prefix);
                  ref_hash.update(in1_bufs[i]);
                  const auto expected = ref_hash.final_stdvec();
                  result.test_bin_eq("prefixed hash", output_bufs[i], expected);
               }
            }

            // Also check the two part input form with a prefix
            for(const auto& part_sizes : two_part_sizes) {
               for(size_t i = 0; i < count; ++i) {
                  in1_bufs[i].resize(part_sizes.first);
                  in2_bufs[i].resize(part_sizes.second);
                  rng.randomize(in1_bufs[i]);
                  rng.randomize(in2_bufs[i]);
                  in1_spans[i] = in1_bufs[i];
                  in2_spans[i] = in2_bufs[i];
               }

               engine->batch_hash(output_spans, in1_spans, in2_spans);

               for(size_t i = 0; i < count; ++i) {
                  ref_hash.update(prefix);
                  ref_hash.update(in1_bufs[i]);
                  ref_hash.update(in2_bufs[i]);
                  const auto expected = ref_hash.final_stdvec();
                  result.test_bin_eq("prefixed two part hash", output_bufs[i], expected);
               }
            }
         }
      }

      void test_chaining_in_place(Test::Result& result,
                                  Botan::RandomNumberGenerator& rng,
                                  Botan::Hash_Engine& engine,
                                  Botan::HashFunction& ref_hash) {
         const size_t output_length = engine.output_length();
         const size_t count = engine.parallelism() * 2 + 1;
         const size_t steps = 7;

         std::vector<std::vector<uint8_t>> bufs(count);
         std::vector<std::span<const uint8_t>> input_spans(count);
         std::vector<std::span<uint8_t>> output_spans(count);

         for(size_t i = 0; i < count; ++i) {
            bufs[i].resize(output_length);
            rng.randomize(bufs[i]);
            input_spans[i] = bufs[i];
            output_spans[i] = bufs[i];
         }

         std::vector<std::vector<uint8_t>> expected = bufs;

         // Outputs are documented as allowed to alias the respective input,
         // as required for stepping OTS chains in place
         for(size_t step = 0; step != steps; ++step) {
            engine.batch_hash(output_spans, input_spans);
         }

         for(size_t i = 0; i < count; ++i) {
            for(size_t step = 0; step != steps; ++step) {
               expected[i] = ref_hash.process<std::vector<uint8_t>>(expected[i]);
            }
            result.test_bin_eq("chained hash", bufs[i], expected[i]);
         }
      }

      /**
      * Engines keep their layout of the blocks between batches whose inputs
      * are the same lengths, so repeat lengths with differing batch sizes
      */
      static void test_repeated_lengths(Test::Result& result,
                                        Botan::RandomNumberGenerator& rng,
                                        Botan::Hash_Engine& engine,
                                        Botan::HashFunction& ref_hash) {
         const size_t p = engine.parallelism();

         struct Batch {
               size_t len1;
               size_t len2;
               size_t count;
         };

         const std::vector<Batch> batches = {{22, 16, p + 3},
                                             {22, 16, 1},
                                             {22, 16, 2 * p + 1},
                                             {22, 32, p},
                                             {22, 16, p},
                                             {22, 0, 2},
                                             {22, 0, p + 1},
                                             {0, 22, p + 1},
                                             {150, 16, 2},
                                             {150, 16, p + 1}};

         for(const auto& batch : batches) {
            std::vector<std::vector<uint8_t>> in1_bufs(batch.count);
            std::vector<std::vector<uint8_t>> in2_bufs(batch.count);
            std::vector<std::vector<uint8_t>> output_bufs(batch.count);
            std::vector<std::span<const uint8_t>> in1_spans(batch.count);
            std::vector<std::span<const uint8_t>> in2_spans(batch.count);
            std::vector<std::span<uint8_t>> output_spans(batch.count);

            for(size_t i = 0; i != batch.count; ++i) {
               in1_bufs[i] = rng.random_vec<std::vector<uint8_t>>(batch.len1);
               in2_bufs[i] = rng.random_vec<std::vector<uint8_t>>(batch.len2);
               output_bufs[i].resize(engine.output_length());
               in1_spans[i] = in1_bufs[i];
               in2_spans[i] = in2_bufs[i];
               output_spans[i] = output_bufs[i];
            }

            engine.batch_hash(output_spans, in1_spans, in2_spans);

            for(size_t i = 0; i != batch.count; ++i) {
               ref_hash.update(in1_bufs[i]);
               ref_hash.update(in2_bufs[i]);
               result.test_bin_eq("batch_hash repeated lengths", output_bufs[i], ref_hash.final_stdvec());
            }
         }
      }

      /**
      * Batch sizes exercising the empty case, partially filled batches
      * around the parallelism boundaries, and counts large enough to
      * require multiple threads or lane groups
      */
      static std::vector<size_t> batch_counts(size_t parallelism) {
         std::vector<size_t> counts;
         for(size_t i = 0; i <= std::min<size_t>(2 * parallelism, 33); ++i) {
            counts.push_back(i);
         }
         counts.insert(counts.end(),
                       {parallelism - 1,
                        parallelism,
                        parallelism + 1,
                        2 * parallelism - 1,
                        2 * parallelism,
                        2 * parallelism + 1,
                        64,
                        65,
                        128,
                        200,
                        257});

         std::sort(counts.begin(), counts.end());
         counts.erase(std::unique(counts.begin(), counts.end()), counts.end());
         return counts;
      }

      static std::vector<std::string> hash_engine_algorithms() {
         return std::vector<std::string> {
   #if defined(BOTAN_HAS_SHA2_32)
            "SHA-256",
   #endif
   #if defined(BOTAN_HAS_SHA2_32) && defined(BOTAN_HAS_TRUNCATED_HASH)
               "Truncated(SHA-256,128)",
   #endif
   #if defined(BOTAN_HAS_SHA2_64)
               "SHA-512", "SHA-384", "SHA-512-256", "Truncated(SHA-512,256)",
   #endif
   #if defined(BOTAN_HAS_SHAKE)
               "SHAKE-128(256)", "SHAKE-256(192)", "SHAKE-256(256)", "SHAKE-256(2400)",
   #endif
   #if defined(BOTAN_HAS_SHA3)
               "SHA-3", "SHA-3(256)", "SHA-3(512)",
   #endif
   #if defined(BOTAN_HAS_SM3)
               "SM3",
   #endif
         };
      }
};

BOTAN_REGISTER_TEST("hash", "hash_engine", Hash_Engine_Tests);

class Hash_Chain_Rounds_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("Hash_Chain_Rounds");

         for(const size_t lanes : {1, 2, 4, 8, 16}) {
            check(result, {}, lanes);
            check(result, std::vector<uint32_t>(5, 0), lanes);
            check(result, {255}, lanes);
            check(result, {255, 0, 1, 0, 3}, lanes);
            check(result, {1, 1, 1}, lanes);
            check(result, {0, 7, 7, 0, 0, 7, 7, 7, 0, 7}, lanes);

            // With 4 lanes, stepping these together fills as many groups as
            // any schedule can, in the fewest rounds
            std::vector<uint32_t> short_chains;
            short_chains.insert(short_chains.end(), 37, 0);
            short_chains.insert(short_chains.end(), 32, 1);
            short_chains.insert(short_chains.end(), 29, 2);
            short_chains.insert(short_chains.end(), 35, 3);
            check(result, short_chains, lanes);

            // Chains of equal length, as when deriving a public key
            for(const size_t chains : {16, 32, 34, 35, 67, 128}) {
               const std::vector<uint32_t> steps(chains, 15);
               const Botan::Hash_Chain_Rounds schedule(steps, lanes);
               check(result, steps, lanes);
               if(chains % lanes == 0) {
                  result.test_sz_eq("equal chains need no extra rounds", schedule.rounds(), 15);
                  result.test_sz_eq("equal chains all step together", schedule.round(7).size(), chains);
               }
            }

            // Chains of the lengths that the digits of a message give, for
            // the chain counts and Winternitz parameters of the OTS schemes
            uint32_t state = 0x2545F491;
            for(const uint32_t top : {1, 3, 15, 255}) {
               for(const size_t chains : {7, 34, 35, 51, 67, 131, 133, 265}) {
                  for(size_t trial = 0; trial != 4; ++trial) {
                     std::vector<uint32_t> steps(chains);
                     for(auto& s : steps) {
                        state = state * 1664525 + 1013904223;
                        s = (state >> 16) % (top + 1);
                     }
                     check(result, steps, lanes);
                  }
               }
            }
         }

         return {result};
      }

   private:
      static void check(Test::Result& result, const std::vector<uint32_t>& steps, size_t lanes) {
         const Botan::Hash_Chain_Rounds schedule(steps, lanes);

         size_t total = 0;
         size_t longest = 0;
         for(const uint32_t s : steps) {
            total += s;
            longest = std::max<size_t>(longest, s);
         }

         if(total == 0) {
            result.test_sz_eq("nothing to do", schedule.rounds(), 0);
            return;
         }

         result.test_sz_gte("a round per step of the longest chain", schedule.rounds(), longest);

         std::vector<uint32_t> taken(steps.size(), 0);
         size_t groups = 0;
         bool ordered = true;

         for(size_t r = 0; r != schedule.rounds(); ++r) {
            const auto chains = schedule.round(r);
            result.test_sz_gte("round is not empty", chains.size(), 1);
            result.test_sz_lte("round is within the width", chains.size(), schedule.width());

            size_t iterated = 0;
            for(const uint32_t chain : chains) {
               ordered &= (iterated < chains.size()) && (chains[iterated] == chain);
               ++iterated;
            }
            result.test_sz_eq("iteration visits the whole round", iterated, chains.size());

            for(size_t c = 0; c != chains.size(); ++c) {
               // Strictly ascending, so no chain is stepped twice in a round
               ordered &= (chains[c] < steps.size()) && (c == 0 || chains[c - 1] < chains[c]);
               if(chains[c] < steps.size()) {
                  taken[chains[c]] += 1;
               }
            }

            groups += (chains.size() + lanes - 1) / lanes;
         }

         result.test_is_true("chains of a round are distinct and ascending", ordered);
         result.test_is_true("every chain takes all of its steps", taken == steps);

         // Each round can leave at most one group of lanes partly used
         result.test_sz_lt("lanes are filled", groups, total / lanes + schedule.rounds() + 1);

         // Stepping every unfinished chain together
         size_t lock_step_groups = 0;
         for(size_t k = 0; k != longest; ++k) {
            const size_t active = std::count_if(steps.begin(), steps.end(), [&](uint32_t s) { return s > k; });
            lock_step_groups += (active + lanes - 1) / lanes;
         }
         result.test_sz_lte("no more groups than stepping in lock-step", groups, lock_step_groups);
         result.test_is_true("rounds beyond the fewest save groups",
                             schedule.rounds() == longest || groups < lock_step_groups);
      }
};

BOTAN_REGISTER_TEST("hash", "hash_chain_rounds", Hash_Chain_Rounds_Tests);

}  // namespace

}  // namespace Botan_Tests

#endif
