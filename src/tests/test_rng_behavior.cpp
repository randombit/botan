/*
* (C) 2014,2015,2017 Jack Lloyd
* (C) 2016 René Korthaus, Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#include <botan/rng.h>

#include "test_rng.h"

#include <botan/exceptn.h>
#include <botan/hex.h>
#include <botan/internal/target_info.h>
#include <algorithm>
#include <cstring>
#include <limits>
#include <set>
#include <tuple>

#if defined(BOTAN_HAS_HWRNG)
   #include <botan/internal/hwrng.h>
#endif

#if defined(BOTAN_HAS_OS_UTILS)
   #include <botan/internal/os_utils.h>
#endif

#if defined(BOTAN_HAS_STATEFUL_RNG)
   #include <botan/stateful_rng.h>
#endif

#if defined(BOTAN_HAS_HMAC_DRBG)
   #include <botan/hmac_drbg.h>
   #include <botan/mac.h>
#endif

#if defined(BOTAN_HAS_CTR_DRBG)
   #include <botan/block_cipher.h>
   #include <botan/ctr_drbg.h>
   #include <botan/internal/ctr_drbg_nodf.h>
#endif

#if defined(BOTAN_HAS_AUTO_RNG)
   #include <botan/auto_rng.h>
#endif

#if defined(BOTAN_HAS_CHACHA_RNG)
   #include <botan/chacha_rng.h>
#endif

#if defined(BOTAN_HAS_SYSTEM_RNG)
   #include <botan/system_rng.h>
#endif

#if defined(BOTAN_HAS_PROCESSOR_RNG)
   #include <botan/processor_rng.h>
#endif

#if defined(BOTAN_HAS_ENTROPY_SOURCE)
   #include <botan/entropy_src.h>
#endif

#if defined(BOTAN_TARGET_OS_HAS_POSIX1)
   #include <sys/wait.h>
   #include <unistd.h>
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_STATEFUL_RNG)

class Stateful_RNG_Tests : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;
         results.push_back(test_reseed_kat());
         results.push_back(test_reseed());
         results.push_back(test_reseed_interval_limits());
         results.push_back(test_max_number_of_bytes_per_request());
         results.push_back(test_broken_entropy_input());
         results.push_back(test_seed_material_vs_additional_input());
         results.push_back(test_entropy_accumulation());
         results.push_back(test_check_nonce());
         results.push_back(test_prediction_resistance());
         results.push_back(test_randomize_with_ts_input());
         results.push_back(test_security_level());
         results.push_back(test_input_output_edge_cases());

         /*
         * This test uses the library in both parent and child processes. But
         * this causes a race with other threads, where if any other test thread
         * is holding the mlock pool mutex, it is killed after the fork. Then,
         * in the child, any attempt to allocate or free memory will cause a
         * deadlock.
         */
         if(Test::options().test_threads() == 1) {
            results.push_back(test_fork_safety());
            results.push_back(test_fork_then_add_entropy());
         }

         return results;
      }

   protected:
      virtual std::string rng_name() const = 0;

      virtual std::unique_ptr<Botan::Stateful_RNG> create_rng(Botan::RandomNumberGenerator* underlying_rng,
                                                              Botan::Entropy_Sources* underlying_es,
                                                              size_t reseed_interval) = 0;

      std::unique_ptr<Botan::Stateful_RNG> make_rng(Botan::RandomNumberGenerator& underlying_rng,
                                                    size_t reseed_interval = 1024) {
         return create_rng(&underlying_rng, nullptr, reseed_interval);
      }

      std::unique_ptr<Botan::Stateful_RNG> make_rng(Botan::Entropy_Sources& underlying_srcs,
                                                    size_t reseed_interval = 1024) {
         return create_rng(nullptr, &underlying_srcs, reseed_interval);
      }

      std::unique_ptr<Botan::Stateful_RNG> make_rng(Botan::RandomNumberGenerator& underlying_rng,
                                                    Botan::Entropy_Sources& underlying_srcs,
                                                    size_t reseed_interval = 1024) {
         return create_rng(&underlying_rng, &underlying_srcs, reseed_interval);
      }

      virtual Test::Result test_reseed_kat() = 0;

      virtual Test::Result test_security_level() = 0;

      virtual Test::Result test_max_number_of_bytes_per_request() = 0;

      virtual Test::Result test_reseed_interval_limits() = 0;

   private:
      Test::Result test_reseed() {
         Test::Result result(rng_name() + " Reseed");

         // test reseed_interval is enforced
         Request_Counting_RNG counting_rng;

         auto rng = make_rng(counting_rng, 2);

         rng->random_vec(7);
         result.test_sz_eq("initial seeding", counting_rng.randomize_count(), 1);
         rng->random_vec(9);
         result.test_sz_eq("still initial seed", counting_rng.randomize_count(), 1);

         rng->random_vec(1);
         result.test_sz_eq("first reseed", counting_rng.randomize_count(), 2);
         rng->random_vec(15);
         result.test_sz_eq("still first reseed", counting_rng.randomize_count(), 2);

         rng->random_vec(15);
         result.test_sz_eq("second reseed", counting_rng.randomize_count(), 3);
         rng->random_vec(1);
         result.test_sz_eq("still second reseed", counting_rng.randomize_count(), 3);

         if(rng->max_number_of_bytes_per_request() > 0) {
            // request > max_number_of_bytes_per_request, do reseeds occur?
            rng->random_vec(64 * 1024 + 1);
            result.test_sz_eq("request exceeds output limit", counting_rng.randomize_count(), 4);

            rng->random_vec(9 * 64 * 1024 + 1);
            result.test_sz_eq("request exceeds output limit", counting_rng.randomize_count(), 9);
         }

         return result;
      }

      Test::Result test_broken_entropy_input() {
         Test::Result result(rng_name() + " Broken Entropy Input");

   #if defined(BOTAN_HAS_ENTROPY_SOURCE)
         class Broken_Entropy_Source final : public Botan::Entropy_Source {
            public:
               std::string name() const override { return "Broken Entropy Source"; }

               void gather(Botan::Entropy_Accumulator& /*acc*/) override {
                  throw Botan::Not_Implemented("polling not available");
               }
         };

         class Insufficient_Entropy_Source final : public Botan::Entropy_Source {
            public:
               std::string name() const override { return "Insufficient Entropy Source"; }

               void gather(Botan::Entropy_Accumulator& /*acc*/) override {}
         };
   #endif

         // make sure no output is generated when the entropy input source is broken

         // underlying_rng throws exception
         Botan::Null_RNG broken_entropy_input_rng;
         result.test_is_false("Null_RNG not seeded", broken_entropy_input_rng.is_seeded());
         auto rng_with_broken_rng = make_rng(broken_entropy_input_rng);

         result.test_throws("broken underlying rng", [&rng_with_broken_rng]() { rng_with_broken_rng->random_vec(16); });

   #if defined(BOTAN_HAS_ENTROPY_SOURCE)

         // entropy_sources throw exception
         auto broken_entropy_source_1 = std::make_unique<Broken_Entropy_Source>();
         auto broken_entropy_source_2 = std::make_unique<Broken_Entropy_Source>();

         Botan::Entropy_Sources broken_entropy_sources;
         broken_entropy_sources.add_source(std::move(broken_entropy_source_1));
         broken_entropy_sources.add_source(std::move(broken_entropy_source_2));

         auto rng_with_broken_es = make_rng(broken_entropy_sources);
         result.test_throws("broken entropy sources", [&rng_with_broken_es]() { rng_with_broken_es->random_vec(16); });

         // entropy source returns insufficient entropy
         Botan::Entropy_Sources insufficient_entropy_sources;
         auto insufficient_entropy_source = std::make_unique<Insufficient_Entropy_Source>();
         insufficient_entropy_sources.add_source(std::move(insufficient_entropy_source));

         auto rng_with_insufficient_es = make_rng(insufficient_entropy_sources);
         result.test_throws("insufficient entropy source",
                            [&rng_with_insufficient_es]() { rng_with_insufficient_es->random_vec(16); });

         // one of or both underlying_rng and entropy_sources throw exception

         auto rng_with_broken_rng_and_good_es =
            make_rng(broken_entropy_input_rng, Botan::Entropy_Sources::global_sources());

         result.test_throws("broken underlying rng but good entropy sources",
                            [&rng_with_broken_rng_and_good_es]() { rng_with_broken_rng_and_good_es->random_vec(16); });

         auto rng_with_good_rng_and_broken_es = make_rng(this->rng(), broken_entropy_sources);

         result.test_throws("good underlying rng but broken entropy sources",
                            [&rng_with_good_rng_and_broken_es]() { rng_with_good_rng_and_broken_es->random_vec(16); });

         auto rng_with_broken_rng_and_broken_es = make_rng(broken_entropy_input_rng, broken_entropy_sources);

         result.test_throws("underlying rng and entropy sources broken", [&rng_with_broken_rng_and_broken_es]() {
            rng_with_broken_rng_and_broken_es->random_vec(16);
         });
   #endif

         return result;
      }

      Test::Result test_seed_material_vs_additional_input() {
         Test::Result result(rng_name() + " Seed Material vs Additional Input");

         auto rng = create_rng(nullptr, nullptr, 0);
         const size_t seed_bytes = rng->required_seed_bits() / 8;
         const std::vector<uint8_t> input(2 * seed_bytes, 0x42);

         result.test_is_false("not seeded initially", rng->is_seeded());

         rng->randomize_with_input({}, input);
         result.test_is_false("additional input does not seed", rng->is_seeded());

         rng->randomize_with_ts_input({});
         result.test_is_false("timestamp input does not seed", rng->is_seeded());

         result.test_throws<Botan::PRNG_Unseeded>("no output after additional input", [&]() { rng->random_vec(16); });

         rng->add_entropy(std::vector<uint8_t>(seed_bytes - 1, 0x42));
         result.test_is_false("short seed material does not seed", rng->is_seeded());

         rng->add_entropy(std::vector<uint8_t>(seed_bytes, 0x42));
         result.test_is_true("seed material of required_seed_bits bits seeds", rng->is_seeded());
         result.test_no_throw("output after seeding", [&]() { rng->random_vec(16); });

         // additional input is nonetheless mixed into the state
         {
            const std::vector<uint8_t> seed(seed_bytes, 0xA5);

            auto rng1 = create_rng(nullptr, nullptr, 0);
            auto rng2 = create_rng(nullptr, nullptr, 0);
            auto rng3 = create_rng(nullptr, nullptr, 0);

            rng1->initialize_with(seed);
            rng2->initialize_with(seed);
            rng3->initialize_with(seed);

            rng2->randomize_with_input({}, input);

            const auto out1 = rng1->random_vec(32);
            const auto out2 = rng2->random_vec(32);
            const auto out3 = rng3->random_vec(32);

            result.test_is_true("same seed produces same output", out1 == out3);
            result.test_is_true("additional input changes the output", out1 != out2);
         }

         // additional input does not reset the reseed interval, seed material does
         {
            Request_Counting_RNG counting_rng;
            auto rng4 = make_rng(counting_rng, 4);

            rng4->random_vec(1);
            rng4->random_vec(1);
            result.test_sz_eq("initial seeding", counting_rng.randomize_count(), 1);

            rng4->randomize_with_input({}, input);
            result.test_is_true("still seeded", rng4->is_seeded());

            rng4->random_vec(1);
            rng4->random_vec(1);
            result.test_sz_eq("no reseed within interval", counting_rng.randomize_count(), 1);
            rng4->random_vec(1);
            result.test_sz_eq("additional input did not reset the reseed interval", counting_rng.randomize_count(), 2);

            rng4->random_vec(1);
            rng4->add_entropy(input);

            rng4->random_vec(1);
            rng4->random_vec(1);
            rng4->random_vec(1);
            result.test_sz_eq("seed material reset the reseed interval", counting_rng.randomize_count(), 2);
            rng4->random_vec(1);
            result.test_sz_eq("reseed after reset interval", counting_rng.randomize_count(), 3);
         }

         return result;
      }

      Test::Result test_entropy_accumulation() {
         Test::Result result(rng_name() + " Entropy Accumulation");

   #if defined(BOTAN_HAS_ENTROPY_SOURCE)
         // Provides a fixed amount of data with a fixed entropy estimate
         class Fixed_Estimate_Source final : public Botan::Entropy_Source {
            public:
               Fixed_Estimate_Source(size_t bytes, size_t estimate) : m_bytes(bytes), m_estimate(estimate) {}

               std::string name() const override { return "Fixed Estimate Source"; }

               void gather(Botan::Entropy_Accumulator& acc) override {
                  m_polls++;
                  acc.add(std::vector<uint8_t>(m_bytes, 0x42), m_estimate);
               }

               size_t polls() const { return m_polls; }

            private:
               size_t m_bytes;
               size_t m_estimate;
               size_t m_polls = 0;
         };

         // Like a timer based source: many small samples, each with a small estimate
         class Chunked_Source final : public Botan::Entropy_Source {
            public:
               explicit Chunked_Source(size_t bits_per_chunk) : m_bits_per_chunk(bits_per_chunk) {}

               std::string name() const override { return "Chunked Source"; }

               void gather(Botan::Entropy_Accumulator& acc) override {
                  for(uint64_t i = 0; i != 64; ++i) {
                     acc.add_T(i, m_bits_per_chunk);
                  }
               }

            private:
               size_t m_bits_per_chunk;
         };

         // Implements only the legacy poll interface
         class Legacy_Source final : public Botan::Entropy_Source {
            public:
               Legacy_Source(size_t bytes, size_t estimate) : m_bytes(bytes), m_estimate(estimate) {}

               std::string name() const override { return "Legacy Source"; }

               size_t poll(Botan::RandomNumberGenerator& rng) override {
                  rng.add_entropy(std::vector<uint8_t>(m_bytes, 0x42));
                  return m_estimate;
               }

            private:
               size_t m_bytes;
               size_t m_estimate;
         };

         // A legacy source which misuses the RNG it is handed
         class Hostile_Legacy_Source final : public Botan::Entropy_Source {
            public:
               std::string name() const override { return "Hostile Legacy Source"; }

               size_t poll(Botan::RandomNumberGenerator& rng) override {
                  rng.clear();
                  rng.add_entropy(std::vector<uint8_t>(64, 0x42));
                  rng.randomize_with_ts_input({});
                  try {
                     rng.random_vec(1);
                     m_drew_output = true;
                  } catch(Botan::Invalid_State&) {}
                  return 0;
               }

               bool drew_output() const { return m_drew_output; }

            private:
               bool m_drew_output = false;
         };

         // Implements neither interface
         class Neither_Source final : public Botan::Entropy_Source {
            public:
               std::string name() const override { return "Neither Source"; }
         };

         const size_t seed_bits = create_rng(nullptr, nullptr, 0)->required_seed_bits();
         // well above the length at which add_entropy would consider the RNG seeded
         const size_t big = 2 * seed_bits / 8;

         // a source providing plenty of data but claiming no entropy does not seed the RNG
         {
            Botan::Entropy_Sources srcs;
            auto src = std::make_unique<Fixed_Estimate_Source>(big, 0);
            const auto* src_ptr = src.get();
            srcs.add_source(std::move(src));

            auto rng = make_rng(srcs);
            result.test_throws<Botan::PRNG_Unseeded>("uncounted source does not seed", [&]() { rng->random_vec(16); });
            result.test_sz_gte("source was polled", src_ptr->polls(), 1);
            result.test_is_false("not seeded after uncounted poll", rng->is_seeded());
         }

         // small estimates accumulate over a poll
         {
            Botan::Entropy_Sources srcs;
            srcs.add_source(std::make_unique<Chunked_Source>((seed_bits + 63) / 64));

            auto rng = make_rng(srcs);
            result.test_no_throw("chunked source seeds", [&]() { rng->random_vec(16); });
            result.test_is_true("seeded via accumulated estimates", rng->is_seeded());
         }

         // but not if the total is insufficient
         {
            Botan::Entropy_Sources srcs;
            srcs.add_source(std::make_unique<Chunked_Source>(1));

            auto rng = make_rng(srcs);
            result.test_throws<Botan::PRNG_Unseeded>("insufficient chunked source does not seed",
                                                     [&]() { rng->random_vec(16); });
         }

         // a counted source seeds the RNG
         {
            Botan::Entropy_Sources srcs;
            srcs.add_source(std::make_unique<Fixed_Estimate_Source>(seed_bits / 8, seed_bits));

            auto rng = make_rng(srcs);
            result.test_no_throw("counted source seeds", [&]() { rng->random_vec(16); });
            result.test_is_true("seeded", rng->is_seeded());
         }

         // an uncounted source followed by a counted source seeds the RNG
         {
            Botan::Entropy_Sources srcs;
            srcs.add_source(std::make_unique<Fixed_Estimate_Source>(big, 0));
            srcs.add_source(std::make_unique<Fixed_Estimate_Source>(seed_bits / 8, seed_bits));

            auto rng = make_rng(srcs);
            result.test_no_throw("mixed sources seed", [&]() { rng->random_vec(16); });
            result.test_is_true("seeded", rng->is_seeded());
         }

         // an estimate exceeding the data is capped
         {
            Botan::Entropy_Sources srcs;
            srcs.add_source(std::make_unique<Fixed_Estimate_Source>(seed_bits / 16, seed_bits));

            auto rng = make_rng(srcs);
            result.test_throws<Botan::PRNG_Unseeded>("overstated estimate is capped", [&]() { rng->random_vec(16); });
         }

         // a legacy source providing plenty of data but reporting no entropy does not seed the RNG
         {
            Botan::Entropy_Sources srcs;
            srcs.add_source(std::make_unique<Legacy_Source>(8192, 0));

            auto rng = make_rng(srcs);
            result.test_throws<Botan::PRNG_Unseeded>("uncounted legacy source does not seed",
                                                     [&]() { rng->random_vec(16); });
         }

         // a legacy source is credited with what it reports
         {
            Botan::Entropy_Sources srcs;
            srcs.add_source(std::make_unique<Legacy_Source>(seed_bits / 8, seed_bits));

            auto rng = make_rng(srcs);
            result.test_no_throw("counted legacy source seeds", [&]() { rng->random_vec(16); });
            result.test_is_true("seeded", rng->is_seeded());
         }

         // but never with more than it provided
         {
            Botan::Entropy_Sources srcs;
            srcs.add_source(std::make_unique<Legacy_Source>(seed_bits / 16, seed_bits));

            auto rng = make_rng(srcs);
            result.test_throws<Botan::PRNG_Unseeded>("overstated legacy estimate is capped",
                                                     [&]() { rng->random_vec(16); });
         }

         // and it cannot borrow capacity from data provided by an earlier source
         {
            Botan::Entropy_Sources srcs;
            srcs.add_source(std::make_unique<Fixed_Estimate_Source>(big, 0));
            srcs.add_source(std::make_unique<Legacy_Source>(seed_bits / 16, seed_bits));

            auto rng = make_rng(srcs);
            result.test_throws<Botan::PRNG_Unseeded>("legacy estimate cannot borrow from earlier data",
                                                     [&]() { rng->random_vec(16); });
         }

         // a legacy source cannot affect the RNG being seeded
         {
            Botan::Entropy_Sources hostile_srcs;
            auto hostile = std::make_unique<Hostile_Legacy_Source>();
            const auto* hostile_ptr = hostile.get();
            hostile_srcs.add_source(std::move(hostile));

            Botan::Entropy_Sources srcs;
            srcs.add_source(std::make_unique<Hostile_Legacy_Source>());
            srcs.add_source(std::make_unique<Fixed_Estimate_Source>(seed_bits / 8, seed_bits));

            auto rng = make_rng(srcs);
            result.test_no_throw("hostile source followed by good source", [&]() { rng->random_vec(16); });
            result.test_is_true("seeded", rng->is_seeded());

            result.test_sz_eq("hostile source reports nothing", rng->reseed_from(hostile_srcs), 0);
            result.test_is_false("hostile source could not draw output", hostile_ptr->drew_output());
            result.test_is_true("clear from hostile source did not reach the RNG", rng->is_seeded());
            result.test_no_throw("still produces output", [&]() { rng->random_vec(16); });
         }

         // a source implementing neither interface is detected
         {
            Botan::Entropy_Sources srcs;
            srcs.add_source(std::make_unique<Neither_Source>());

            auto rng = make_rng(srcs);
            result.test_throws<Botan::Not_Implemented>("neither interface", [&]() { rng->random_vec(16); });
         }

         // the legacy Entropy_Sources::poll interface mixes data in without seeding
         {
            Botan::Entropy_Sources srcs;
            srcs.add_source(std::make_unique<Fixed_Estimate_Source>(seed_bits / 8, seed_bits));

            auto rng = create_rng(nullptr, nullptr, 0);
            result.test_sz_eq("legacy poll reports estimate", srcs.poll(*rng, seed_bits), seed_bits);
            result.test_is_false("legacy poll does not seed", rng->is_seeded());
            result.test_sz_eq(
               "legacy poll_just reports estimate", srcs.poll_just(*rng, "Fixed Estimate Source"), seed_bits);
            result.test_is_false("legacy poll_just does not seed", rng->is_seeded());
            result.test_sz_eq("reseed_from seeds", rng->reseed_from(srcs), seed_bits);
            result.test_is_true("seeded", rng->is_seeded());
         }

         // the legacy poll with a timeout must not stop early for very large timeouts
         {
            Botan::Entropy_Sources srcs;
            srcs.add_source(std::make_unique<Fixed_Estimate_Source>(seed_bits / 16, seed_bits / 2));
            srcs.add_source(std::make_unique<Fixed_Estimate_Source>(seed_bits / 16, seed_bits / 2));

            auto rng = create_rng(nullptr, nullptr, 0);
            result.test_sz_eq("legacy poll with max timeout polls all sources",
                              srcs.poll(*rng, seed_bits, std::chrono::milliseconds::max()),
                              seed_bits);
      #if defined(BOTAN_TARGET_OS_HAS_SYSTEM_CLOCK)
            result.test_sz_eq("legacy poll with expired timeout stops after first source",
                              srcs.poll(*rng, seed_bits, std::chrono::milliseconds(-1)),
                              seed_bits / 2);
      #endif
         }

         // explicitly reseeding from an uncounted source keeps the RNG seeded
         // but does not reset the reseed interval
         {
            Botan::Entropy_Sources srcs;
            srcs.add_source(std::make_unique<Fixed_Estimate_Source>(big, 0));

            Request_Counting_RNG counting_rng;
            auto rng = make_rng(counting_rng, 4);

            rng->random_vec(1);
            rng->random_vec(1);
            result.test_sz_eq("initial seeding", counting_rng.randomize_count(), 1);

            result.test_sz_eq("no entropy reported", rng->reseed_from(srcs), 0);
            result.test_is_true("remains seeded", rng->is_seeded());

            rng->random_vec(1);
            rng->random_vec(1);
            result.test_sz_eq("no reseed within interval", counting_rng.randomize_count(), 1);
            rng->random_vec(1);
            result.test_sz_eq("uncounted poll did not reset the reseed interval", counting_rng.randomize_count(), 2);
         }
   #endif

         return result;
      }

      Test::Result test_check_nonce() {
         Test::Result result(rng_name() + " Nonce Check");

         // make sure the seed has at least required_seed_bits bits
         auto rng = create_rng(nullptr, nullptr, 0);

         for(const size_t nonce_size : {0, 4, 8, 16, 31, 32, 34, 64}) {
            rng->clear();
            result.test_is_false("not seeded", rng->is_seeded());

            const std::vector<uint8_t> nonce(nonce_size);
            rng->initialize_with(nonce.data(), nonce.size());

            if(nonce_size < rng->required_seed_bits() / 8) {
               result.test_is_false("not seeded", rng->is_seeded());
               result.test_throws("invalid nonce size", [&rng]() { rng->random_vec(32); });
            } else {
               result.test_is_true("is seeded", rng->is_seeded());
               rng->random_vec(32);
            }
         }

         return result;
      }

      Test::Result test_prediction_resistance() {
         Test::Result result(rng_name() + " Prediction Resistance");

         // set reseed_interval = 1, forcing a reseed for every RNG request
         Request_Counting_RNG counting_rng;
         auto rng = make_rng(counting_rng, 1);

         rng->random_vec(16);
         result.test_sz_eq("first request", counting_rng.randomize_count(), size_t(1));

         rng->random_vec(16);
         result.test_sz_eq("second request", counting_rng.randomize_count(), size_t(2));

         rng->random_vec(16);
         result.test_sz_eq("third request", counting_rng.randomize_count(), size_t(3));

         return result;
      }

      Test::Result test_fork_safety() {
         Test::Result result(rng_name() + " Fork Safety");

   #if defined(BOTAN_TARGET_OS_HAS_POSIX1)
         const size_t reseed_interval = 1024;

         // make sure rng is reseeded after every fork
         Request_Counting_RNG counting_rng;
         auto rng = make_rng(counting_rng, reseed_interval);

         rng->random_vec(16);
         result.test_sz_eq("first request", counting_rng.randomize_count(), size_t(1));

         // fork and request from parent and child, both should output different sequences
         size_t count = counting_rng.randomize_count();
         Botan::secure_vector<uint8_t> parent_bytes(16);
         Botan::secure_vector<uint8_t> child_bytes(16);
         int fd[2];
         const int rc = ::pipe(fd);
         if(rc != 0) {
            result.test_failure("failed to create pipe");
         }

         const pid_t pid = ::fork();
         if(pid == -1) {
      #if defined(BOTAN_TARGET_OS_IS_EMSCRIPTEN)
            result.test_note("failed to fork process");
      #else
            result.test_failure("failed to fork process");
      #endif
            return result;
         } else if(pid != 0) {
            // parent process, wait for randomize_count from child's rng
            ::close(fd[1]);  // close write end in parent
            ssize_t got = ::read(fd[0], &count, sizeof(count));

            if(got > 0) {
               result.test_sz_eq("expected bytes from child", got, sizeof(count));
               result.test_sz_eq("parent not reseeded", counting_rng.randomize_count(), 1);
               result.test_sz_eq("child reseed occurred", count, 2);
            } else {
               result.test_failure("Failed to read count size from child process");
            }

            parent_bytes = rng->random_vec(16);
            got = ::read(fd[0], child_bytes.data(), child_bytes.size());

            if(got > 0) {
               result.test_sz_eq("expected bytes from child", got, child_bytes.size());
               result.test_bin_ne("parent and child output sequences differ", parent_bytes, child_bytes);
            } else {
               result.test_failure("Failed to read RNG bytes from child process");
            }
            ::close(fd[0]);  // close read end in parent

            // wait for the child to exit
            int status = 0;
            ::waitpid(pid, &status, 0);
         } else {
            // child process, send randomize_count and first output sequence back to parent
            ::close(fd[0]);  // close read end in child
            rng->randomize(child_bytes.data(), child_bytes.size());
            count = counting_rng.randomize_count();
            [[maybe_unused]] ssize_t written = ::write(fd[1], &count, sizeof(count));
            try {
               rng->randomize(child_bytes.data(), child_bytes.size());
            } catch(std::exception& e) {
               static_cast<void>(fprintf(stderr, "%s", e.what()));  // NOLINT(*-vararg)
            }
            written = ::write(fd[1], child_bytes.data(), child_bytes.size());
            ::close(fd[1]);  // close write end in child

            /*
            * We can't call exit because it causes the mlock pool to be freed (#602)
            * We can't call _exit because it makes valgrind think we leaked memory.
            * So instead we execute something that will return 0 for us.
            */
            ::execl("/bin/true", "true", NULL);  // NOLINT(*-vararg)
            ::_exit(0);                          // just in case /bin/true isn't available (sandbox?)
         }
   #endif
         return result;
      }

   #if defined(BOTAN_TARGET_OS_HAS_POSIX1)
      /*
      * Run fn in a forked child process and return its output to the parent
      */
      static std::vector<uint8_t> run_in_child(Test::Result& result, const std::function<std::vector<uint8_t>()>& fn) {
         int fd[2];
         if(::pipe(fd) != 0) {
            result.test_failure("failed to create pipe");
            return {};
         }

         const pid_t pid = ::fork();
         if(pid == -1) {
            ::close(fd[0]);
            ::close(fd[1]);
      #if defined(BOTAN_TARGET_OS_IS_EMSCRIPTEN)
            result.test_note("failed to fork process");
      #else
            result.test_failure("failed to fork process");
      #endif
            return {};
         }

         if(pid == 0) {
            ::close(fd[0]);
            try {
               const auto output = fn();
               [[maybe_unused]] const ssize_t written = ::write(fd[1], output.data(), output.size());
            } catch(std::exception& e) {
               static_cast<void>(fprintf(stderr, "%s", e.what()));  // NOLINT(*-vararg)
            }
            ::close(fd[1]);

            // See test_fork_safety for why exit/_exit are avoided
            ::execl("/bin/true", "true", NULL);  // NOLINT(*-vararg)
            ::_exit(0);
         }

         ::close(fd[1]);
         std::vector<uint8_t> output;
         uint8_t buf[64];
         for(;;) {
            const ssize_t got = ::read(fd[0], buf, sizeof(buf));
            if(got <= 0) {
               break;
            }
            output.insert(output.end(), buf, buf + got);
         }
         ::close(fd[0]);

         int status = 0;
         ::waitpid(pid, &status, 0);
         return output;
      }
   #endif

      Test::Result test_fork_then_add_entropy() {
         Test::Result result(rng_name() + " Fork Then Add Entropy");

   #if defined(BOTAN_TARGET_OS_HAS_POSIX1)
         const size_t output_len = 16;
         const std::vector<uint8_t> seed(create_rng(nullptr, nullptr, 0)->required_seed_bits() / 8, 0x42);

         // Parent and child both add the same full entropy input after the fork;
         // the child must still detect the fork and reseed
         {
            Request_Counting_RNG counting_rng;
            auto rng = make_rng(counting_rng);
            rng->random_vec(output_len);

            const auto child = run_in_child(result, [&]() {
               rng->add_entropy(seed);
               auto out = rng->random_vec<std::vector<uint8_t>>(output_len);
               out.push_back(static_cast<uint8_t>(counting_rng.randomize_count()));
               return out;
            });

            rng->add_entropy(seed);
            const auto parent_out = rng->random_vec<std::vector<uint8_t>>(output_len);

            if(result.test_sz_eq("child output length", child.size(), output_len + 1)) {
               result.test_sz_eq("child reseeded", child[output_len], 2);
               result.test_bin_ne("parent and child output differ", parent_out, std::span{child}.first(output_len));
            }
            result.test_sz_eq("parent not reseeded", counting_rng.randomize_count(), 1);
         }

         // Same as above, but the fork happens before the RNG is ever seeded
         {
            Request_Counting_RNG counting_rng;
            auto rng = make_rng(counting_rng);

            const auto child = run_in_child(result, [&]() {
               rng->add_entropy(seed);
               auto out = rng->random_vec<std::vector<uint8_t>>(output_len);
               out.push_back(static_cast<uint8_t>(counting_rng.randomize_count()));
               return out;
            });

            rng->add_entropy(seed);
            const auto parent_out = rng->random_vec<std::vector<uint8_t>>(output_len);

            if(result.test_sz_eq("child output length", child.size(), output_len + 1)) {
               result.test_sz_eq("child reseeded", child[output_len], 1);
               result.test_bin_ne("parent and child output differ", parent_out, std::span{child}.first(output_len));
            }
            result.test_sz_eq("parent not reseeded", counting_rng.randomize_count(), 0);
         }

         // If the reseed after a fork fails, adding entropy must not clear the pending fork
         {
            class Failable_RNG final : public Botan::RandomNumberGenerator {
               public:
                  bool accepts_input() const override { return false; }

                  bool is_seeded() const override { return true; }

                  void clear() override {}

                  std::string name() const override { return "Failable_RNG"; }

                  void set_failing() { m_failing = true; }

               private:
                  void fill_bytes_with_input(std::span<uint8_t> output, std::span<const uint8_t> /*input*/) override {
                     if(m_failing) {
                        throw Botan::Internal_Error("Failable_RNG failure");
                     }
                     std::fill(output.begin(), output.end(), 0x80);
                  }

                  bool m_failing = false;
            };

            Failable_RNG failable_rng;
            auto rng = make_rng(failable_rng);
            rng->random_vec(output_len);

            const auto child = run_in_child(result, [&]() {
               failable_rng.set_failing();

               std::vector<uint8_t> threw;
               const auto request_throws = [&]() {
                  try {
                     rng->random_vec(output_len);
                     return false;
                  } catch(std::exception&) {
                     return true;
                  }
               };

               threw.push_back(request_throws() ? 1 : 0);
               rng->add_entropy(seed);
               threw.push_back(request_throws() ? 1 : 0);
               return threw;
            });

            if(result.test_sz_eq("child output length", child.size(), 2)) {
               result.test_is_true("first request in child fails", child[0] == 1);
               result.test_is_true("request after add_entropy in child fails", child[1] == 1);
            }
         }

         // Without a source to reseed from, add_entropy is the only way to recover after fork
         {
            auto rng = create_rng(nullptr, nullptr, 0);
            rng->add_entropy(seed);
            rng->random_vec(output_len);

            const std::vector<uint8_t> child_seed(seed.size(), 0x23);

            const auto child = run_in_child(result, [&]() {
               rng->add_entropy(child_seed);
               return rng->random_vec<std::vector<uint8_t>>(output_len);
            });

            result.test_sz_eq("unsourced RNG usable after add_entropy in child", child.size(), output_len);
         }

         // Explicit initialization must remain deterministic
         {
            auto rng = create_rng(nullptr, nullptr, 0);
            rng->initialize_with(seed);
            rng->random_vec(output_len);

            const auto child = run_in_child(result, [&]() {
               rng->initialize_with(seed);
               return rng->random_vec<std::vector<uint8_t>>(output_len);
            });

            rng->initialize_with(seed);
            const auto parent_out = rng->random_vec<std::vector<uint8_t>>(output_len);

            result.test_bin_eq("initialize_with output identical in parent and child", parent_out, child);
         }
   #endif
         return result;
      }

      Test::Result test_randomize_with_ts_input() {
         Test::Result result(rng_name() + " Randomize With Timestamp Input");

         const size_t request_bytes = 64;
         const std::vector<uint8_t> seed(128);

         // check that randomize_with_ts_input() creates different output based on a timestamp
         // and possibly additional data, such as process id even with identical seeds
         Fixed_Output_RNG fixed_output_rng1(seed);
         Fixed_Output_RNG fixed_output_rng2(seed);

         auto rng1 = make_rng(fixed_output_rng1);
         auto rng2 = make_rng(fixed_output_rng2);

         Botan::secure_vector<uint8_t> output1(request_bytes);
         Botan::secure_vector<uint8_t> output2(request_bytes);

         rng1->randomize(output1.data(), output1.size());
         rng2->randomize(output2.data(), output2.size());

         result.test_bin_eq("equal output due to same seed", output1, output2);

         rng1->randomize_with_ts_input(output1.data(), output1.size());
         rng2->randomize_with_ts_input(output2.data(), output2.size());

         result.test_bin_ne("output differs due to different timestamp", output1, output2);

         return result;
      }

      Test::Result test_input_output_edge_cases() {
         Test::Result result(rng_name() + " randomize");

         const std::vector<uint8_t> seed(128);
         Fixed_Output_RNG fixed_output_rng(seed);

         auto rng = make_rng(fixed_output_rng);

         for(size_t i = 0; i != 4096; ++i) {
            std::vector<uint8_t> buf(i);
            rng->randomize(buf.data(), buf.size());
            rng->add_entropy(buf.data(), buf.size());

            result.test_success("RNG accepted input and output length");
         }

         return result;
      }
};

std::vector<Test::Result> stateful_rng_reseed_limit() {
   return {
      CHECK("Stateful_RNG without a reseed source enforces the reseed interval",
            [](Test::Result& result) {
               class Limited_RNG final : public Botan::Stateful_RNG {
                  public:
                     explicit Limited_RNG(size_t reseed_interval) : Stateful_RNG(reseed_interval) {}

                     std::string name() const override { return "Limited_RNG"; }

                     size_t security_level() const override { return 128; }

                     size_t max_number_of_bytes_per_request() const override { return 0; }

                  private:
                     void generate_output(std::span<uint8_t> output, std::span<const uint8_t> /*input*/) override {
                        std::fill(output.begin(), output.end(), 0x42);
                     }

                     void update(std::span<const uint8_t> /*input*/) override {}

                     void clear_state() override {}
               };

               const std::vector<uint8_t> seed(16);

               Limited_RNG rng(4);
               result.test_sz_eq("reseed interval", rng.reseed_interval(), 4);
               rng.add_entropy(seed);

               for(size_t i = 0; i != 3; ++i) {
                  result.test_no_throw("request within the interval", [&]() { rng.random_vec(1); });
               }

               result.test_throws<Botan::PRNG_Unseeded>("request beyond the interval", [&]() { rng.random_vec(1); });
               result.test_is_false("no longer seeded", rng.is_seeded());

               rng.add_entropy(seed);
               result.test_no_throw("request after reseeding", [&]() { rng.random_vec(1); });
            }),
   };
}

BOTAN_REGISTER_TEST_FN("rng", "stateful_rng_reseed_limit", stateful_rng_reseed_limit);

#endif

#if defined(BOTAN_HAS_HMAC_DRBG) && defined(BOTAN_HAS_SHA2_32)

class HMAC_DRBG_Unit_Tests final : public Stateful_RNG_Tests {
   public:
      std::string rng_name() const override { return "HMAC_DRBG"; }

      std::unique_ptr<Botan::Stateful_RNG> create_rng(Botan::RandomNumberGenerator* underlying_rng,
                                                      Botan::Entropy_Sources* underlying_es,
                                                      size_t reseed_interval) override {
         std::unique_ptr<Botan::MessageAuthenticationCode> mac =
            Botan::MessageAuthenticationCode::create("HMAC(SHA-256)");

         if(underlying_rng != nullptr && underlying_es != nullptr) {
            return std::make_unique<Botan::HMAC_DRBG>(std::move(mac), *underlying_rng, *underlying_es, reseed_interval);
         } else if(underlying_rng != nullptr) {
            return std::make_unique<Botan::HMAC_DRBG>(std::move(mac), *underlying_rng, reseed_interval);
         } else if(underlying_es != nullptr) {
            return std::make_unique<Botan::HMAC_DRBG>(std::move(mac), *underlying_es, reseed_interval);
         } else if(reseed_interval == 0) {
            return std::make_unique<Botan::HMAC_DRBG>(std::move(mac));
         } else {
            throw Test_Error("Invalid reseed interval in HMAC_DRBG unit test");
         }
      }

      Test::Result test_max_number_of_bytes_per_request() override {
         Test::Result result("HMAC_DRBG max_number_of_bytes_per_request");

         const std::string mac_string = "HMAC(SHA-256)";

         Request_Counting_RNG counting_rng;

         result.test_throws("HMAC_DRBG does not accept 0 for max_number_of_bytes_per_request",
                            [&mac_string, &counting_rng]() {
                               const Botan::HMAC_DRBG failing_rng(
                                  Botan::MessageAuthenticationCode::create(mac_string), counting_rng, 2, 0);
                            });

         result.test_throws("HMAC_DRBG does not accept values higher than 64KB for max_number_of_bytes_per_request",
                            [&mac_string, &counting_rng]() {
                               const Botan::HMAC_DRBG failing_rng(
                                  Botan::MessageAuthenticationCode::create(mac_string), counting_rng, 2, 64 * 1024 + 1);
                            });

         // set reseed_interval to 1 so we can test that a long request is split
         // into multiple, max_number_of_bytes_per_request long requests
         // for each smaller request, reseed_check() calls counting_rng::randomize(),
         // which we can compare with
         Botan::HMAC_DRBG rng(Botan::MessageAuthenticationCode::create(mac_string), counting_rng, 1, 64);

         rng.random_vec(63);
         result.test_sz_eq("one request", counting_rng.randomize_count(), 1);

         rng.clear();
         counting_rng.clear();

         rng.random_vec(64);
         result.test_sz_eq("one request", counting_rng.randomize_count(), 1);

         rng.clear();
         counting_rng.clear();

         rng.random_vec(65);
         result.test_sz_eq("two requests", counting_rng.randomize_count(), 2);

         rng.clear();
         counting_rng.clear();

         rng.random_vec(1025);
         result.test_sz_eq("17 requests", counting_rng.randomize_count(), 17);

         return result;
      }

      Test::Result test_reseed_interval_limits() override {
         Test::Result result("HMAC_DRBG reseed_interval limits");

         const std::string mac_string = "HMAC(SHA-256)";

         Request_Counting_RNG counting_rng;

         result.test_throws("HMAC_DRBG does not accept 0 for reseed_interval", [&mac_string, &counting_rng]() {
            const Botan::HMAC_DRBG failing_rng(Botan::MessageAuthenticationCode::create(mac_string), counting_rng, 0);
         });

         result.test_throws("HMAC_DRBG does not accept values higher than 2^24 for reseed_interval",
                            [&mac_string, &counting_rng]() {
                               const Botan::HMAC_DRBG failing_rng(Botan::MessageAuthenticationCode::create(mac_string),
                                                                  counting_rng,
                                                                  (static_cast<size_t>(1) << 24) + 1);
                            });

         return result;
      }

      Test::Result test_security_level() override {
         Test::Result result("HMAC_DRBG Security Level");

         std::vector<std::string> approved_hash_fns{"SHA-1", "SHA-224", "SHA-256", "SHA-512/256", "SHA-384", "SHA-512"};
         std::vector<uint32_t> security_strengths{128, 192, 256, 256, 256, 256};

         for(size_t i = 0; i < approved_hash_fns.size(); ++i) {
            const auto& hash_fn = approved_hash_fns[i];
            const size_t expected_security_level = security_strengths[i];

            const std::string mac_name = "HMAC(" + hash_fn + ")";
            auto mac = Botan::MessageAuthenticationCode::create(mac_name);
            if(!mac) {
               result.note_missing(mac_name);
               continue;
            }

            const Botan::HMAC_DRBG rng(std::move(mac));
            result.test_sz_eq(hash_fn + " security level", rng.security_level(), expected_security_level);
         }

         return result;
      }

      Test::Result test_reseed_kat() override {
         Test::Result result("HMAC_DRBG Reseed KAT");

         Request_Counting_RNG counting_rng;
         auto rng = make_rng(counting_rng, 2);

         const Botan::secure_vector<uint8_t> seed_input(
            {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
             0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF});

         result.test_is_false("is_seeded", rng->is_seeded());

         rng->initialize_with(seed_input.data(), seed_input.size());

         Botan::secure_vector<uint8_t> out(32);

         rng->randomize(out.data(), out.size());
         result.test_sz_eq("underlying RNG calls", counting_rng.randomize_count(), size_t(0));
         result.test_bin_eq(
            "out before reseed", out, "48D3B45AAB65EF92CCFCB9427EF20C90297065ECC1B8A525BFE4DC6FF36D0E38");

         // reseed must happen here
         rng->randomize(out.data(), out.size());
         result.test_sz_eq("underlying RNG calls", counting_rng.randomize_count(), size_t(1));
         result.test_bin_eq(
            "out after reseed", out, "2F8FCA696832C984781123FD64F4B20C7379A25C87AB29A21C9BF468B0081CE2");

         return result;
      }
};

std::vector<Test::Result> hmac_drbg_multiple_requests() {
   auto null_rng = Botan::Null_RNG();
   constexpr auto rng_max_output = 1024;
   const auto seed = Botan::hex_decode("deadbeefbaadcafedeadbeefbaadcafedeadbeefbaadcafedeadbeefbaadcafe");

   auto make_seeded_rng = [&](size_t reseed_interval) {
      auto rng = std::make_unique<Botan::HMAC_DRBG>(Botan::MessageAuthenticationCode::create("HMAC(SHA-256)"),
                                                    null_rng,
                                                    reseed_interval + 1 /* off by one */,
                                                    rng_max_output);
      rng->add_entropy(seed);
      return rng;
   };

   return {CHECK("bulk and split output without input",
                 [&](auto& result) {
                    auto rng1 = make_seeded_rng(2);
                    auto rng2 = make_seeded_rng(2);

                    result.test_is_true("RNG 1 is seeded and ready to go", rng1->is_seeded());
                    result.test_is_true("RNG 2 is seeded and ready to go", rng2->is_seeded());

                    auto bulk = rng1->random_vec<std::vector<uint8_t>>(2 * rng_max_output);

                    auto split1 = rng2->random_vec<std::vector<uint8_t>>(rng_max_output);
                    auto split2 = rng2->random_vec<std::vector<uint8_t>>(rng_max_output);
                    split1.insert(split1.end(), split2.begin(), split2.end());

                    result.test_bin_eq("Output is equal, regardless bulk request", bulk, split1);

                    return result;
                 }),

           CHECK("bulk and split output with input", [&](auto& result) {
              auto rng1 = make_seeded_rng(3);
              auto rng2 = make_seeded_rng(3);

              result.test_is_true("RNG 1 is seeded and ready to go", rng1->is_seeded());
              result.test_is_true("RNG 2 is seeded and ready to go", rng2->is_seeded());

              std::vector<uint8_t> bulk(3 * rng_max_output);
              rng1->randomize_with_input(bulk, seed);

              std::vector<uint8_t> split(3 * rng_max_output);
              const std::span<uint8_t> split_span(split);
              rng2->randomize_with_input(split_span.subspan(0, rng_max_output), seed);
              rng2->randomize_with_input(split_span.subspan(rng_max_output, rng_max_output), {});
              rng2->randomize_with_input(split_span.subspan(2 * rng_max_output), {});

              result.test_bin_eq("Output is equal, regardless bulk request", bulk, split);

              return result;
           })};
}

BOTAN_REGISTER_TEST("rng", "hmac_drbg_unit", HMAC_DRBG_Unit_Tests);
BOTAN_REGISTER_TEST_FN("rng", "hmac_drbg_multi_request", hmac_drbg_multiple_requests);

#endif

#if defined(BOTAN_HAS_CTR_DRBG) && defined(BOTAN_HAS_AES)

class CTR_DRBG_Unit_Tests final : public Stateful_RNG_Tests {
   public:
      std::string rng_name() const override { return "CTR_DRBG"; }

      std::unique_ptr<Botan::Stateful_RNG> create_rng(Botan::RandomNumberGenerator* underlying_rng,
                                                      Botan::Entropy_Sources* underlying_es,
                                                      size_t reseed_interval) override {
         auto cipher = Botan::BlockCipher::create_or_throw("AES-256");

         if(underlying_rng != nullptr && underlying_es != nullptr) {
            return std::make_unique<Botan::CTR_DRBG>(
               std::move(cipher), *underlying_rng, *underlying_es, reseed_interval);
         } else if(underlying_rng != nullptr) {
            return std::make_unique<Botan::CTR_DRBG>(std::move(cipher), *underlying_rng, reseed_interval);
         } else if(underlying_es != nullptr) {
            return std::make_unique<Botan::CTR_DRBG>(std::move(cipher), *underlying_es, reseed_interval);
         } else if(reseed_interval == 0) {
            return std::make_unique<Botan::CTR_DRBG>(std::move(cipher));
         } else {
            throw Test_Error("Invalid reseed interval in CTR_DRBG unit test");
         }
      }

      Test::Result test_max_number_of_bytes_per_request() override {
         Test::Result result("CTR_DRBG max_number_of_bytes_per_request");

         Request_Counting_RNG counting_rng;

         result.test_throws("CTR_DRBG does not accept 0 for max_number_of_bytes_per_request", [&counting_rng]() {
            const Botan::CTR_DRBG failing_rng(Botan::BlockCipher::create_or_throw("AES-256"), counting_rng, 2, 0);
         });

         result.test_throws("CTR_DRBG does not accept values higher than 64KB for max_number_of_bytes_per_request",
                            [&counting_rng]() {
                               const Botan::CTR_DRBG failing_rng(
                                  Botan::BlockCipher::create_or_throw("AES-256"), counting_rng, 2, 64 * 1024 + 1);
                            });

         // set reseed_interval to 1 so we can test that a long request is split
         // into multiple, max_number_of_bytes_per_request long requests
         // for each smaller request, reseed_check() calls counting_rng::randomize(),
         // which we can compare with
         Botan::CTR_DRBG rng(Botan::BlockCipher::create_or_throw("AES-256"), counting_rng, 1, 64);

         rng.random_vec(63);
         result.test_sz_eq("one request", counting_rng.randomize_count(), 1);

         rng.clear();
         counting_rng.clear();

         rng.random_vec(64);
         result.test_sz_eq("one request", counting_rng.randomize_count(), 1);

         rng.clear();
         counting_rng.clear();

         rng.random_vec(65);
         result.test_sz_eq("two requests", counting_rng.randomize_count(), 2);

         rng.clear();
         counting_rng.clear();

         rng.random_vec(1025);
         result.test_sz_eq("17 requests", counting_rng.randomize_count(), 17);

         return result;
      }

      Test::Result test_reseed_interval_limits() override {
         Test::Result result("CTR_DRBG reseed_interval limits");

         Request_Counting_RNG counting_rng;

         result.test_throws("CTR_DRBG does not accept 0 for reseed_interval", [&counting_rng]() {
            const Botan::CTR_DRBG failing_rng(Botan::BlockCipher::create_or_throw("AES-256"), counting_rng, 0);
         });

         result.test_throws("CTR_DRBG does not accept values higher than 2^24 for reseed_interval", [&counting_rng]() {
            const Botan::CTR_DRBG failing_rng(
               Botan::BlockCipher::create_or_throw("AES-256"), counting_rng, (static_cast<size_t>(1) << 24) + 1);
         });

         return result;
      }

      Test::Result test_security_level() override {
         Test::Result result("CTR_DRBG Security Level");

         // Without the derivation function the seed is seedlen bits; with it,
         // 3/2 of the security level to cover the nonce
         const std::vector<std::tuple<std::string, size_t, size_t, size_t>> ciphers = {
            {"AES-128", 128, 192, 256},
            {"AES-192", 192, 288, 320},
            {"AES-256", 256, 384, 384},
         };

         for(const auto& [cipher, expected_security_level, df_seed_bits, nodf_seed_bits] : ciphers) {
            const Botan::CTR_DRBG rng(cipher);
            result.test_sz_eq(cipher + " security level", rng.security_level(), expected_security_level);
            result.test_sz_eq(cipher + " required seed bits", rng.required_seed_bits(), df_seed_bits);

            const auto rng_nodf = Botan::CTR_DRBG_Without_DF::create(cipher);
            result.test_sz_eq(cipher + " NoDF security level", rng_nodf->security_level(), expected_security_level);
            result.test_sz_eq(cipher + " NoDF required seed bits", rng_nodf->required_seed_bits(), nodf_seed_bits);
         }

         return result;
      }

      Test::Result test_reseed_kat() override {
         Test::Result result("CTR_DRBG Reseed KAT");

         Request_Counting_RNG counting_rng;
         auto rng = make_rng(counting_rng, 2);

         const Botan::secure_vector<uint8_t> seed_input(
            {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
             0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
             0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF});

         result.test_is_false("is_seeded", rng->is_seeded());

         rng->initialize_with(seed_input.data(), seed_input.size());

         Botan::secure_vector<uint8_t> out(32);

         rng->randomize(out.data(), out.size());
         result.test_sz_eq("underlying RNG calls", counting_rng.randomize_count(), size_t(0));
         result.test_bin_eq(
            "out before reseed", out, "9BD4B46A4B5B3C5D46FA14DF470640E1A8A693903668EC2B6E4C04BE718FC4BA");

         // reseed must happen here
         rng->randomize(out.data(), out.size());
         result.test_sz_eq("underlying RNG calls", counting_rng.randomize_count(), size_t(1));
         result.test_bin_eq(
            "out after reseed", out, "6138826C951BE359864A904E791CE036B9BC0604C127CFF35085DF1C5C9845FF");

         return result;
      }
};

std::vector<Test::Result> ctr_drbg_misc() {
   std::vector<Test::Result> results = {
      CHECK("CTR_DRBG names",
            [](Test::Result& result) {
               result.test_str_eq("name", Botan::CTR_DRBG("AES-128").name(), "CTR_DRBG(AES-128)");
               result.test_str_eq(
                  "name without df", Botan::CTR_DRBG_Without_DF::create("AES-256")->name(), "CTR_DRBG(AES-256,NoDF)");
            }),

      CHECK("CTR_DRBG rejects unsuitable block ciphers",
            [](Test::Result& result) {
               result.test_throws<Botan::Invalid_Argument>(
                  "null cipher", []() { const Botan::CTR_DRBG rng(std::unique_ptr<Botan::BlockCipher>{}); });

               for(const std::string cipher : {"Blowfish", "DES", "SHACAL2", "Threefish-512"}) {
                  if(auto bc = Botan::BlockCipher::create(cipher)) {
                     result.test_throws<Botan::Invalid_Argument>(cipher + " has wrong block size",
                                                                 [&]() { const Botan::CTR_DRBG rng(std::move(bc)); });
                  }
               }

               if(auto bc = Botan::BlockCipher::create("Cascade(AES-256,AES-128)")) {
                  result.test_throws<Botan::Invalid_Argument>("key length too long",
                                                              [&]() { const Botan::CTR_DRBG rng(std::move(bc)); });
               }
            }),

      CHECK("CTR_DRBG without df rejects long inputs",
            [](Test::Result& result) {
               auto rng = Botan::CTR_DRBG_Without_DF::create("AES-256");

               result.test_throws<Botan::Invalid_Argument>("seed too long",
                                                           [&]() { rng->initialize_with(std::vector<uint8_t>(49)); });
               result.test_is_false("not seeded by rejected input", rng->is_seeded());

               rng->initialize_with(std::vector<uint8_t>(48));
               result.test_is_true("seeded", rng->is_seeded());

               std::vector<uint8_t> out(16);
               result.test_throws<Botan::Invalid_Argument>(
                  "additional input too long", [&]() { rng->randomize_with_input(out, std::vector<uint8_t>(49)); });
               result.test_no_throw("additional input of seed length",
                                    [&]() { rng->randomize_with_input(out, std::vector<uint8_t>(48)); });

               result.test_throws<Botan::Invalid_Argument>("reseed input too long",
                                                           [&]() { rng->add_entropy(std::vector<uint8_t>(49)); });
               result.test_no_throw("short reseed input", [&]() { rng->add_entropy(std::vector<uint8_t>(32)); });
            }),

      CHECK("CTR_DRBG requires the full seed length",
            [](Test::Result& result) {
               for(const std::string cipher : {"AES-128", "AES-192", "AES-256"}) {
                  std::vector<std::unique_ptr<Botan::CTR_DRBG>> rngs;
                  rngs.push_back(std::make_unique<Botan::CTR_DRBG>(cipher));
                  rngs.push_back(Botan::CTR_DRBG_Without_DF::create(cipher));

                  for(auto& rng : rngs) {
                     const size_t seed_bytes = rng->required_seed_bits() / 8;

                     rng->initialize_with(std::vector<uint8_t>(seed_bytes - 1, 0x42));
                     result.test_is_false(rng->name() + " short seed does not seed", rng->is_seeded());
                     result.test_throws<Botan::PRNG_Unseeded>(rng->name() + " no output after short seed",
                                                              [&]() { rng->random_vec(16); });

                     // Even one that would satisfy the security level
                     rng->initialize_with(std::vector<uint8_t>(rng->security_level() / 8, 0x42));
                     if(rng->security_level() / 8 < seed_bytes) {
                        result.test_is_false(rng->name() + " security level seed does not seed", rng->is_seeded());
                     }

                     rng->initialize_with(std::vector<uint8_t>(seed_bytes, 0x42));
                     result.test_is_true(rng->name() + " full seed seeds", rng->is_seeded());
                     result.test_no_throw(rng->name() + " output after full seed", [&]() { rng->random_vec(16); });
                  }
               }
            }),

      CHECK("CTR_DRBG automatic seeding includes a nonce",
            [](Test::Result& result) {
               // Records the size of each request
               class Request_Size_RNG final : public Botan::RandomNumberGenerator {
                  public:
                     bool accepts_input() const override { return false; }

                     bool is_seeded() const override { return true; }

                     void clear() override { m_requests.clear(); }

                     std::string name() const override { return "Request_Size_RNG"; }

                     const std::vector<size_t>& requests() const { return m_requests; }

                  private:
                     void fill_bytes_with_input(std::span<uint8_t> output,
                                                std::span<const uint8_t> /*input*/) override {
                        std::fill(output.begin(), output.end(), 0x80);
                        if(!output.empty()) {
                           m_requests.push_back(output.size());
                        }
                     }

                     std::vector<size_t> m_requests;
               };

               for(const auto& [cipher, seed_bytes] :
                   std::vector<std::pair<std::string, size_t>>{{"AES-128", 24}, {"AES-192", 36}, {"AES-256", 48}}) {
                  Request_Size_RNG source;
                  Botan::CTR_DRBG rng(Botan::BlockCipher::create_or_throw(cipher), source, 2);

                  rng.random_vec(16);
                  rng.random_vec(16);
                  rng.random_vec(16);

                  result.test_sz_eq(cipher + " seeded and reseeded once", source.requests().size(), 2);
                  for(const size_t req : source.requests()) {
                     result.test_sz_eq(cipher + " seed request size", req, seed_bytes);
                  }

                  // An explicit reseed with the default poll bits fully seeds the RNG
                  Botan::CTR_DRBG manual_rng(cipher);
                  source.clear();
                  manual_rng.reseed_from_rng(source);
                  result.test_is_true(cipher + " seeded by reseed_from_rng", manual_rng.is_seeded());
                  result.test_sz_eq(cipher + " reseed_from_rng requests", source.requests().size(), 1);
                  if(!source.requests().empty()) {
                     const size_t expected = std::max(Botan::RandomNumberGenerator::DefaultPollBits / 8, seed_bytes);
                     result.test_sz_eq(cipher + " reseed_from_rng request size", source.requests()[0], expected);
                  }
               }
            }),

      CHECK("CTR_DRBG manual seeding has a reseed limit",
            [](Test::Result& result) {
               const size_t expected = static_cast<size_t>(
                  std::min<uint64_t>(static_cast<uint64_t>(1) << 48, std::numeric_limits<size_t>::max()));

               result.test_sz_eq("reseed limit", Botan::CTR_DRBG("AES-256").reseed_interval(), expected);
               result.test_sz_eq(
                  "NoDF reseed limit", Botan::CTR_DRBG_Without_DF::create("AES-256")->reseed_interval(), expected);
            }),

      CHECK("CTR_DRBG bulk and split output with input",
            [](Test::Result& result) {
               auto null_rng = Botan::Null_RNG();
               constexpr size_t rng_max_output = 1024;
               const auto seed = Botan::hex_decode(
                  "deadbeefbaadcafedeadbeefbaadcafedeadbeefbaadcafedeadbeefbaadcafedeadbeefbaadcafedeadbeefbaadcafe");

               const auto make_seeded_rng = [&]() {
                  auto rng = std::make_unique<Botan::CTR_DRBG>(
                     Botan::BlockCipher::create_or_throw("AES-256"), null_rng, 4, rng_max_output);
                  rng->add_entropy(seed);
                  return rng;
               };

               auto rng1 = make_seeded_rng();
               auto rng2 = make_seeded_rng();

               std::vector<uint8_t> bulk(3 * rng_max_output);
               rng1->randomize_with_input(bulk, seed);

               std::vector<uint8_t> split(3 * rng_max_output);
               const std::span<uint8_t> split_span(split);
               rng2->randomize_with_input(split_span.subspan(0, rng_max_output), seed);
               rng2->randomize_with_input(split_span.subspan(rng_max_output, rng_max_output), {});
               rng2->randomize_with_input(split_span.subspan(2 * rng_max_output), {});

               result.test_bin_eq("Output is equal, regardless bulk request", bulk, split);
            }),
   };

   #if defined(BOTAN_HAS_SYSTEM_RNG) && defined(BOTAN_HAS_ENTROPY_SOURCE)
   results.push_back(CHECK("CTR_DRBG seeds from a single RNG based entropy source", [](Test::Result& result) {
      // AES-192 and AES-256 need more than the default poll of 256 bits
      Botan::Entropy_Sources srcs;
      srcs.add_source(Botan::Entropy_Source::create("system_rng"));

      for(const std::string cipher : {"AES-128", "AES-192", "AES-256"}) {
         Botan::CTR_DRBG rng(Botan::BlockCipher::create_or_throw(cipher), srcs);
         result.test_no_throw(cipher + " produces output", [&]() { rng.random_vec(16); });
         result.test_is_true(cipher + " is seeded", rng.is_seeded());
      }
   }));
   #endif

   return results;
}

BOTAN_REGISTER_TEST("rng", "ctr_drbg_unit", CTR_DRBG_Unit_Tests);
BOTAN_REGISTER_TEST_FN("rng", "ctr_drbg_misc", ctr_drbg_misc);

#endif

#if defined(BOTAN_HAS_CHACHA_RNG)

class ChaCha_RNG_Unit_Tests : public Stateful_RNG_Tests {
   public:
      std::string rng_name() const override { return "ChaCha_RNG"; }

      std::unique_ptr<Botan::Stateful_RNG> create_rng(Botan::RandomNumberGenerator* underlying_rng,
                                                      Botan::Entropy_Sources* underlying_es,
                                                      size_t reseed_interval) override {
         if(underlying_rng != nullptr && underlying_es != nullptr) {
            return std::make_unique<Botan::ChaCha_RNG>(*underlying_rng, *underlying_es, reseed_interval);
         } else if(underlying_rng != nullptr) {
            return std::make_unique<Botan::ChaCha_RNG>(*underlying_rng, reseed_interval);
         } else if(underlying_es != nullptr) {
            return std::make_unique<Botan::ChaCha_RNG>(*underlying_es, reseed_interval);
         } else if(reseed_interval == 0) {
            return std::make_unique<Botan::ChaCha_RNG>();
         } else {
            throw Test_Error("Invalid reseed interval in ChaCha_RNG unit test");
         }
      }

      Test::Result test_security_level() override {
         Test::Result result("ChaCha_RNG Security Level");
         const Botan::ChaCha_RNG rng;
         result.test_sz_eq("Expected security level", rng.security_level(), size_t(256));
         return result;
      }

      Test::Result test_max_number_of_bytes_per_request() override {
         Test::Result result("ChaCha_RNG Max Number of Bytes per Request");
         const Botan::ChaCha_RNG rng;
         result.test_sz_eq("Expected max. bytes per request", rng.max_number_of_bytes_per_request(), 0);
         return result;
      }

      Test::Result test_reseed_interval_limits() override {
         Test::Result result("ChaCha_RNG reseed_interval limits");
         // ChaCha_RNG doesn't apply any limits to reseed_interval
         return result;
      }

      Test::Result test_reseed_kat() override {
         Test::Result result("ChaCha_RNG Reseed KAT");

         Request_Counting_RNG counting_rng;
         auto rng = make_rng(counting_rng, 3);

         const Botan::secure_vector<uint8_t> seed_input(32);

         result.test_is_false("is_seeded", rng->is_seeded());

         rng->initialize_with(seed_input.data(), seed_input.size());

         Botan::secure_vector<uint8_t> out(32);

         rng->randomize(out.data(), out.size());
         result.test_sz_eq("underlying RNG calls", counting_rng.randomize_count(), size_t(0));
         result.test_bin_eq(
            "out before reseed", out, "DEBC38FA382AF877C94999F25D460234F3EFED6D578C6C57EB8087999B337F3F");

         rng->randomize(out.data(), out.size());
         result.test_sz_eq("underlying RNG calls", counting_rng.randomize_count(), size_t(0));
         result.test_bin_eq(
            "out before reseed", out, "3C450EA13C2CA57112805A7C7A76657DA7F19F2FCBA633A84CE816A296179C80");

         // reseed must happen here
         rng->randomize(out.data(), out.size());
         result.test_sz_eq("underlying RNG calls", counting_rng.randomize_count(), size_t(1));
         result.test_bin_eq(
            "out after reseed", out, "F913E2A2D9B7E0CB016D53B43C36595DB7B5A11A48EC1341433FF57EC313A867");

         return result;
      }
};

BOTAN_REGISTER_TEST("rng", "chacha_rng_unit", ChaCha_RNG_Unit_Tests);

/**
* Runs the same suite as ChaCha_RNG_Unit_Tests, but with fast key erasure enabled
*/
class ChaCha_RNG_FKE_Unit_Tests final : public ChaCha_RNG_Unit_Tests {
   public:
      std::string rng_name() const override { return "ChaCha_RNG(FKE)"; }

      std::unique_ptr<Botan::Stateful_RNG> create_rng(Botan::RandomNumberGenerator* underlying_rng,
                                                      Botan::Entropy_Sources* underlying_es,
                                                      size_t reseed_interval) override {
         constexpr auto fke = Botan::ChaCha_RNG::KeyErasure::WithKeyErasure;

         if(underlying_rng != nullptr && underlying_es != nullptr) {
            return std::make_unique<Botan::ChaCha_RNG>(*underlying_rng, *underlying_es, reseed_interval, fke);
         } else if(underlying_rng != nullptr) {
            return std::make_unique<Botan::ChaCha_RNG>(*underlying_rng, reseed_interval, fke);
         } else if(underlying_es != nullptr) {
            return std::make_unique<Botan::ChaCha_RNG>(*underlying_es, reseed_interval, fke);
         } else if(reseed_interval == 0) {
            return std::make_unique<Botan::ChaCha_RNG>(fke);
         } else {
            throw Test_Error("Invalid reseed interval in ChaCha_RNG(FKE) unit test");
         }
      }

      Test::Result test_security_level() override {
         Test::Result result("ChaCha_RNG(FKE) Security Level");
         const Botan::ChaCha_RNG rng(Botan::ChaCha_RNG::KeyErasure::WithKeyErasure);
         result.test_sz_eq("Expected security level", rng.security_level(), size_t(256));
         return result;
      }

      Test::Result test_max_number_of_bytes_per_request() override {
         Test::Result result("ChaCha_RNG(FKE) Max Number of Bytes per Request");
         const Botan::ChaCha_RNG rng(Botan::ChaCha_RNG::KeyErasure::WithKeyErasure);
         result.test_sz_eq("Expected max. bytes per request", rng.max_number_of_bytes_per_request(), (1 << 19) / 8);
         return result;
      }

      Test::Result test_reseed_kat() override {
         Test::Result result("ChaCha_RNG(FKE) Reseed KAT");

         Request_Counting_RNG counting_rng;
         auto rng = make_rng(counting_rng, 3);

         const Botan::secure_vector<uint8_t> seed_input(32);

         result.test_is_false("is_seeded", rng->is_seeded());

         rng->initialize_with(seed_input.data(), seed_input.size());

         Botan::secure_vector<uint8_t> out(32);

         rng->randomize(out.data(), out.size());
         result.test_sz_eq("underlying RNG calls", counting_rng.randomize_count(), size_t(0));
         result.test_bin_eq(
            "out before reseed", out, "12805A7C7A76657DA7F19F2FCBA633A84CE816A296179C805EBDA300C1CA100C");

         rng->randomize(out.data(), out.size());
         result.test_sz_eq("underlying RNG calls", counting_rng.randomize_count(), size_t(0));
         result.test_bin_eq(
            "out before reseed", out, "06998802D70DFC5D1141E4C39A6A5498EB4E75923B5E2F78D3C780542C19753E");

         // reseed must happen here
         rng->randomize(out.data(), out.size());
         result.test_sz_eq("underlying RNG calls", counting_rng.randomize_count(), size_t(1));
         result.test_bin_eq(
            "out after reseed", out, "D203EB11C3F14A0341C5A6D8F2FA7FAA10C1FD2162507CA679B45F2024E72890");

         return result;
      }
};

BOTAN_REGISTER_TEST("rng", "chacha_rng_fke_unit", ChaCha_RNG_FKE_Unit_Tests);

#endif

#if defined(BOTAN_HAS_AUTO_RNG)

class AutoSeeded_RNG_Tests final : public Test {
   private:
      static Test::Result auto_rng_tests() {
         Test::Result result("AutoSeeded_RNG");

         Botan::Null_RNG null_rng;

         result.test_is_false("Null_RNG is null", null_rng.is_seeded());

         try {
            const Botan::AutoSeeded_RNG rng(null_rng);
         } catch(Botan::PRNG_Unseeded&) {
            result.test_success("AutoSeeded_RNG rejected useless RNG");
         }

   #if defined(BOTAN_HAS_ENTROPY_SOURCE)
         Botan::Entropy_Sources no_entropy_for_you;

         try {
            const Botan::AutoSeeded_RNG rng(no_entropy_for_you);
            result.test_failure("AutoSeeded_RNG should have rejected useless entropy source");
         } catch(Botan::PRNG_Unseeded&) {
            result.test_success("AutoSeeded_RNG rejected empty entropy source");
         }

         try {
            const Botan::AutoSeeded_RNG rng(null_rng, no_entropy_for_you);
         } catch(Botan::PRNG_Unseeded&) {
            result.test_success("AutoSeeded_RNG rejected useless RNG+entropy sources");
         }
   #endif

         Botan::AutoSeeded_RNG rng;

         result.test_is_true("AutoSeeded_RNG::name", rng.name().starts_with("HMAC_DRBG(HMAC(SHA-"));

         result.test_is_true("AutoSeeded_RNG starts seeded", rng.is_seeded());
         rng.random_vec(16);  // generate and discard output
         rng.clear();
         result.test_is_false("AutoSeeded_RNG unseeded after calling clear", rng.is_seeded());

         // AutoSeeded_RNG automatically reseeds as required:
         rng.random_vec(16);
         result.test_is_true("AutoSeeded_RNG can be reseeded", rng.is_seeded());

         result.test_is_true("AutoSeeded_RNG ", rng.is_seeded());
         rng.random_vec(16);  // generate and discard output
         rng.clear();
         result.test_is_false("AutoSeeded_RNG unseeded after calling clear", rng.is_seeded());

   #if defined(BOTAN_HAS_ENTROPY_SOURCE)
         const size_t no_entropy_bits = rng.reseed_from(no_entropy_for_you, 256);
         result.test_sz_eq("AutoSeeded_RNG can't reseed from nothing", no_entropy_bits, 0);
         result.test_is_false("AutoSeeded_RNG still unseeded", rng.is_seeded());
   #endif

         rng.random_vec(16);  // generate and discard output
         result.test_is_true("AutoSeeded_RNG can be reseeded", rng.is_seeded());

         Request_Counting_RNG counting_rng;
         Botan::AutoSeeded_RNG counted_rng(counting_rng);
         const size_t initial_reseed_count = counting_rng.randomize_count();

         counted_rng.clear();
         counted_rng.randomize(std::span<uint8_t>{});
         result.test_is_false("Empty output does not seed AutoSeeded_RNG", counted_rng.is_seeded());
         result.test_sz_eq(
            "Empty output does not invoke underlying RNG", counting_rng.randomize_count(), initial_reseed_count);

         counted_rng.random_vec(1);
         result.test_is_true("Nonempty output reseeds AutoSeeded_RNG", counted_rng.is_seeded());
         result.test_sz_eq(
            "Nonempty output invokes underlying RNG", counting_rng.randomize_count(), initial_reseed_count + 1);

         for(size_t i = 0; i != 4096; ++i) {
            std::vector<uint8_t> buf(i);
            rng.randomize(buf.data(), buf.size());
            rng.add_entropy(buf.data(), buf.size());

            result.test_success("AutoSeeded_RNG accepted input and output length");
         }

         rng.clear();

         Botan::AutoSeeded_RNG moved_to(std::move(rng));
         result.test_is_true("moved-to AutoSeeded_RNG works", moved_to.random_vec(16).size() == 16);

         // NOLINTBEGIN(*-use-after-move,clang-analyzer-cplusplus.Move,*-invalid-access-moved)
         result.test_is_false("moved-from AutoSeeded_RNG is not seeded", rng.is_seeded());
         result.test_throws<Botan::Invalid_State>("moved-from AutoSeeded_RNG randomize", [&]() { rng.random_vec(16); });
         result.test_throws<Botan::Invalid_State>("moved-from AutoSeeded_RNG add_entropy",
                                                  [&]() { rng.add_entropy(std::vector<uint8_t>(32)); });
         result.test_throws<Botan::Invalid_State>("moved-from AutoSeeded_RNG name", [&]() { rng.name(); });
         result.test_throws<Botan::Invalid_State>("moved-from AutoSeeded_RNG clear", [&]() { rng.clear(); });
         result.test_throws<Botan::Invalid_State>("moved-from AutoSeeded_RNG force_reseed",
                                                  [&]() { rng.force_reseed(); });
         // NOLINTEND(*-use-after-move,clang-analyzer-cplusplus.Move,*-invalid-access-moved)

         return result;
      }

   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;
         results.push_back(auto_rng_tests());
         return results;
      }
};

BOTAN_REGISTER_TEST("rng", "auto_rng_unit", AutoSeeded_RNG_Tests);

#endif

#if defined(BOTAN_HAS_SYSTEM_RNG)

class System_RNG_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("System_RNG");

         Botan::System_RNG rng;

         result.test_sz_gte("Some non-empty name is returned", rng.name().size(), 1);

         result.test_is_true("System RNG always seeded", rng.is_seeded());
         rng.clear();  // clear is a noop for system rng
         result.test_is_true("System RNG always seeded", rng.is_seeded());

   #if defined(BOTAN_HAS_ENTROPY_SOURCE)
         rng.reseed_from(Botan::Entropy_Sources::global_sources(), 256);
   #endif

         for(size_t i = 0; i != 128; ++i) {
            std::vector<uint8_t> out_buf(i);
            rng.randomize(out_buf.data(), out_buf.size());
            rng.add_entropy(out_buf.data(), out_buf.size());
         }

         if(Test::run_long_tests() && Test::run_memory_intensive_tests() && (sizeof(size_t) > 4)) {
            // Pass buffer with a size greater than 32bit
            constexpr size_t maximum_u32 = 0xFFFFFFFF;
            const size_t checkSize = 1024;
            std::vector<uint8_t> large_buf(maximum_u32 + checkSize);
            std::memset(large_buf.data() + maximum_u32, 0xFE, checkSize);

            rng.randomize(large_buf.data(), large_buf.size());

            std::vector<uint8_t> check_buf(checkSize, 0xFE);

            result.test_is_true("System RNG failed to write after 4GB boundary",
                                std::memcmp(large_buf.data() + maximum_u32, check_buf.data(), checkSize) != 0);
         }

         return std::vector<Test::Result>{result};
      }
};

BOTAN_REGISTER_TEST("rng", "system_rng", System_RNG_Tests);

#endif

#if defined(BOTAN_HAS_PROCESSOR_RNG)

class Processor_RNG_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("Processor_RNG");

         if(Botan::Processor_RNG::available()) {
            Botan::Processor_RNG rng;

            result.test_str_not_empty("Has a name", rng.name());
            result.test_is_true("CPU RNG always seeded", rng.is_seeded());
            rng.clear();  // clear is a noop for rdrand
            result.test_is_true("CPU RNG always seeded", rng.is_seeded());

   #if defined(BOTAN_HAS_ENTROPY_SOURCE)
            const size_t reseed_bits = rng.reseed_from(Botan::Entropy_Sources::global_sources(), 256);
            result.test_sz_eq("CPU RNG cannot consume inputs", reseed_bits, size_t(0));
   #endif

            /*
            Processor_RNG ignores add_entropy calls - confirm this by passing
            an invalid ptr/length field to add_entropy. If it examined its
            arguments, it would crash...
            */
            // NOLINTNEXTLINE(*-no-int-to-ptr)
            const uint8_t* invalid_ptr = reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(0xDEADC0DE));
            const size_t invalid_ptr_len = 64 * 1024;
            rng.add_entropy(invalid_ptr, invalid_ptr_len);

            for(size_t i = 0; i != 128; ++i) {
               std::vector<uint8_t> out_buf(i);
               rng.randomize(out_buf.data(), out_buf.size());
            }
         } else {
            result.test_throws("Processor_RNG throws if instruction not available",
                               []() { const Botan::Processor_RNG rng; });
         }

         return std::vector<Test::Result>{result};
      }
};

BOTAN_REGISTER_TEST("rng", "processor_rng", Processor_RNG_Tests);

#endif

#if defined(BOTAN_HAS_HWRNG)

class HWRNG_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("HWRNG");

         if(Botan::HWRNG::is_available()) {
            // A repeated output within 64 draws of 64 bits indicates a stuck generator
            std::set<uint64_t> seen;
            for(size_t i = 0; i != 64; ++i) {
               const auto output = Botan::HWRNG::read();
               if(result.test_is_true("HWRNG produced output", output.has_value())) {
                  seen.insert(*output);
               }
            }
            result.test_sz_eq("HWRNG outputs are distinct", seen.size(), 64);

            const bool fast = Botan::HWRNG::is_fast();
            result.test_note(fast ? "HWRNG is fast" : "HWRNG is slow");

            // The speed is known by now, so output is returned exactly when the hardware RNG is fast
            result.test_is_true("read_if_fast returns output iff fast",
                                Botan::HWRNG::read_if_fast().has_value() == fast);
         } else {
            result.test_note("HWRNG not available on this CPU");
            result.test_is_false("Unavailable HWRNG is not fast", Botan::HWRNG::is_fast());
            result.test_is_false("Unavailable HWRNG has no fast output", Botan::HWRNG::read_if_fast().has_value());
         }

         return std::vector<Test::Result>{result};
      }
};

BOTAN_REGISTER_TEST("rng", "hwrng", HWRNG_Tests);

#endif

/*
* Records the additional input that randomize_with_ts_input() forwards to
* fill_bytes_with_input(), so its length and content can be inspected
* (regression test for GH #5924).
*/
class Recording_RNG final : public Botan::RandomNumberGenerator {
   public:
      std::string name() const override { return "Recording_RNG"; }

      bool accepts_input() const override { return true; }

      bool is_seeded() const override { return true; }

      void clear() override { m_last_input.clear(); }

      const std::vector<uint8_t>& last_input() const { return m_last_input; }

   private:
      void fill_bytes_with_input(std::span<uint8_t> output, std::span<const uint8_t> input) override {
         m_last_input.assign(input.begin(), input.end());
         std::fill(output.begin(), output.end(), 0);
      }

      std::vector<uint8_t> m_last_input;
};

class RNG_TS_Input_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("randomize_with_ts_input additional input");

         Recording_RNG rng;
         std::vector<uint8_t> out(32);
         rng.randomize_with_ts_input(out);
         const auto first = rng.last_input();
         rng.randomize_with_ts_input(out);
         const auto second = rng.last_input();

         // 8 byte clock if available, 8 bytes of hardware RNG output if it is fast, then
         // the system RNG (or without one, the hardware RNG at any speed) fills the rest
         size_t clock_bytes = 0;
         bool rng_fills = false;
#if defined(BOTAN_HAS_OS_UTILS)
         clock_bytes = Botan::OS::get_high_resolution_clock().has_value() ? 8 : 0;
#endif
#if defined(BOTAN_HAS_SYSTEM_RNG)
         rng_fills = true;
#elif defined(BOTAN_HAS_HWRNG)
         rng_fills = Botan::HWRNG::is_available();
#endif
         const size_t expected = rng_fills ? 22 : clock_bytes;

         result.test_sz_eq("additional input length", first.size(), expected);
         result.test_sz_eq("additional input length is consistent", second.size(), expected);

         if(first.size() != expected || second.size() != expected) {
            return {result};
         }

         if(rng_fills) {
            // Adjacent clock samples may be equal, but RNG output should not be
            result.test_bin_ne("additional input differs between calls", first, second);
         }

#if defined(BOTAN_HAS_HWRNG)
         if(Botan::HWRNG::is_fast()) {
            // Unlike the clock, the hardware RNG output following it never repeats
            result.test_bin_ne("hardware RNG output differs between calls",
                               std::span{first}.subspan(clock_bytes, 8),
                               std::span{second}.subspan(clock_bytes, 8));
         }
#endif

         return {result};
      }
};

BOTAN_REGISTER_TEST("rng", "rng_ts_input", RNG_TS_Input_Tests);

#if defined(BOTAN_HAS_ENTROPY_SOURCE)

Test::Result test_entropy_accumulator() {
   Test::Result result("Entropy_Accumulator");

   std::vector<uint8_t> seen;
   size_t calls = 0;

   Botan::Entropy_Accumulator acc(64, [&](std::span<const uint8_t> in) {
      calls++;
      seen.insert(seen.end(), in.begin(), in.end());
   });

   result.test_sz_eq("goal", acc.goal_bits(), 64);
   result.test_sz_eq("nothing collected", acc.bits_collected(), 0);
   result.test_is_false("goal not reached", acc.goal_reached());

   acc.add({}, 1000);
   result.test_sz_eq("empty input is not credited", acc.bits_collected(), 0);
   result.test_sz_eq("empty input is not forwarded", calls, 0);

   acc.add(std::vector<uint8_t>(4, 1), 16);
   result.test_sz_eq("estimate credited", acc.bits_collected(), 16);
   result.test_sz_eq("input forwarded", calls, 1);
   result.test_sz_eq("input forwarded intact", seen.size(), 4);

   acc.add(std::vector<uint8_t>(1, 2), 100);
   result.test_sz_eq("estimate capped at the length of its own data", acc.bits_collected(), 24);

   acc.add(std::vector<uint8_t>(2, 3), 0);
   result.test_sz_eq("uncounted input", acc.bits_collected(), 24);
   result.test_is_false("goal still not reached", acc.goal_reached());

   acc.add(std::vector<uint8_t>(8, 4), 24);
   result.test_sz_eq("estimates accumulate", acc.bits_collected(), 48);
   result.test_is_false("goal not yet reached", acc.goal_reached());

   const uint32_t v = 0x01020304;
   acc.add_T(v, 32);
   result.test_sz_eq("add_T credited", acc.bits_collected(), 80);
   result.test_is_true("goal reached", acc.goal_reached());
   result.test_sz_eq("add_T forwarded", seen.size(), 19);
   result.test_sz_eq("all inputs forwarded", calls, 5);

   // an overstated estimate cannot borrow capacity from earlier uncounted data
   Botan::Entropy_Accumulator acc2(64, [](std::span<const uint8_t> /*in*/) {});
   acc2.add(std::vector<uint8_t>(32, 5), 0);
   acc2.add(std::vector<uint8_t>(1, 6), 256);
   result.test_sz_eq("no borrowing from uncounted data", acc2.bits_collected(), 8);

   result.test_throws<Botan::Invalid_Argument>("null sink rejected",
                                               [] { const Botan::Entropy_Accumulator bad(64, nullptr); });

   return result;
}

BOTAN_REGISTER_TEST_FN("rng", "entropy_accumulator", test_entropy_accumulator);

#endif

}  // namespace

}  // namespace Botan_Tests
