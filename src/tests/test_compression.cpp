/*
* (C) 2015 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_COMPRESSION)
   #include <botan/compression.h>
   #include <botan/rng.h>
   #include <cstring>
#endif

namespace Botan_Tests {

#if defined(BOTAN_HAS_COMPRESSION)

namespace {

const char* const COMPRESSION_TEST_TEXT =
   "'Twas brillig, and the slithy toves"
   "Did gyre and gimble in the wabe:"
   "All mimsy were the borogoves,"
   "And the mome raths outgrabe."

   "'Beware the Jabberwock, my son!"
   "The jaws that bite, the claws that catch!"
   "Beware the Jubjub bird, and shun"
   "The frumious Bandersnatch!'"

   "He took his vorpal sword in hand;"
   "Long time the manxome foe he sought-"
   "So rested he by the Tumtum tree"
   "And stood awhile in thought."

   "And, as in uffish thought he stood,"
   "The Jabberwock, with eyes of flame,"
   "Came whiffling through the tulgey wood,"
   "And burbled as it came!"

   "One, two! One, two! And through and through"
   "The vorpal blade went snicker-snack!"
   "He left it dead, and with its head"
   "He went galumphing back."

   "'And hast thou slain the Jabberwock?"
   "Come to my arms, my beamish boy!"
   "O frabjous day! Callooh! Callay!'"
   "He chortled in his joy."

   "'Twas brillig, and the slithy toves"
   "Did gyre and gimble in the wabe:"
   "All mimsy were the borogoves,"
   "And the mome raths outgrabe.";

class Compression_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;
         const size_t text_len = std::strlen(COMPRESSION_TEST_TEXT);

         for(const std::string algo : {"zlib", "deflate", "gzip", "bz2", "lzma"}) {
            try {
               Test::Result result(algo + " compression");

               result.start_timer();

               auto c = Botan::Compression_Algorithm::create(algo);
               auto d = Botan::Decompression_Algorithm::create(algo);

               if(!c || !d) {
                  result.note_missing(algo);
                  continue;
               }

               result.test_str_ne("Not the same name", c->name(), d->name());

               const Botan::secure_vector<uint8_t> empty;
               const Botan::secure_vector<uint8_t> all_zeros(text_len, 0);
               const Botan::secure_vector<uint8_t> random_binary = this->rng().random_vec(text_len);
               const Botan::secure_vector<uint8_t> short_text = {'f', 'o', 'o', '\n'};

               const uint8_t* textb = reinterpret_cast<const uint8_t*>(COMPRESSION_TEST_TEXT);
               const Botan::secure_vector<uint8_t> text(textb, textb + text_len);

               const size_t c1_e = run_compression(result, 1, *c, *d, empty);
               const size_t c9_e = run_compression(result, 9, *c, *d, empty);
               const size_t c1_z = run_compression(result, 1, *c, *d, all_zeros);
               const size_t c9_z = run_compression(result, 9, *c, *d, all_zeros);
               const size_t c1_r = run_compression(result, 1, *c, *d, random_binary);
               const size_t c9_r = run_compression(result, 9, *c, *d, random_binary);
               const size_t c1_t = run_compression(result, 1, *c, *d, text);
               const size_t c9_t = run_compression(result, 9, *c, *d, text);
               const size_t c1_s = run_compression(result, 1, *c, *d, short_text);
               const size_t c9_s = run_compression(result, 9, *c, *d, short_text);

               result.test_sz_gte("Empty input L1 compresses to non-empty output", c1_e, 1);
               result.test_sz_gte("Empty input L9 compresses to non-empty output", c9_e, 1);

               // We assume that Level 9 is better than Level 1, but this is not
               // guaranteed (see GitHub #3896). Hence, we assert that level 9
               // it is at most 10% worse than level 1.
               result.test_sz_gte("Level 9 compresses empty at least as well as level 1", c1_e + (c1_e / 10), c9_e);
               result.test_sz_gte("Level 9 compresses zeros at least as well as level 1", c1_z + (c1_z / 10), c9_z);
               result.test_sz_gte("Level 9 compresses random at least as well as level 1", c1_r + (c1_r / 10), c9_r);
               result.test_sz_gte("Level 9 compresses text at least as well as level 1", c1_t + (c1_t / 10), c9_t);
               result.test_sz_gte(
                  "Level 9 compresses short text at least as well as level 1", c1_s + (c1_s / 10), c9_s);

               result.test_sz_lt("Zeros compresses much better than text", c1_z / 8, c1_t);
               result.test_sz_lt("Text compresses much better than random", c1_t / 2, c1_r);

               result.end_timer();

               results.emplace_back(result);
            } catch(std::exception& e) {
               results.emplace_back(Test::Result::Failure("testing " + algo, e.what()));
            }
         }

         return results;
      }

   private:
      void run_compression_in_pieces(Test::Result& result,
                                     size_t level,
                                     Botan::Compression_Algorithm& c,
                                     Botan::Decompression_Algorithm& d,
                                     const Botan::secure_vector<uint8_t>& msg) {
         try {
            Botan::secure_vector<uint8_t> compressed;
            c.start(level);
            for(const auto piece : random_pieces(rng(), msg)) {
               Botan::secure_vector<uint8_t> buf(piece.begin(), piece.end());
               const bool flush = rng().next_byte() % 4 == 0;
               c.update(buf, 0, flush);
               compressed += buf;
            }
            Botan::secure_vector<uint8_t> final_bits;
            c.finish(final_bits);
            compressed += final_bits;

            Botan::secure_vector<uint8_t> decompressed;
            d.start();
            for(const auto piece : random_pieces(rng(), compressed)) {
               Botan::secure_vector<uint8_t> buf(piece.begin(), piece.end());
               d.update(buf);
               decompressed += buf;
            }
            Botan::secure_vector<uint8_t> final_outputs;
            d.finish(final_outputs);
            decompressed += final_outputs;

            result.test_bin_eq("compression in pieces round tripped", decompressed, msg);
         } catch(Botan::Exception& e) {
            result.test_failure("compression in pieces", e.what());
         }
      }

      // Returns # of bytes of compressed message
      size_t run_compression(Test::Result& result,
                             size_t level,
                             Botan::Compression_Algorithm& c,
                             Botan::Decompression_Algorithm& d,
                             const Botan::secure_vector<uint8_t>& msg) {
         Botan::secure_vector<uint8_t> compressed(2 * msg.size());

         for(const bool with_flush : {true, false}) {
            try {
               compressed = msg;

               c.start(level);
               c.update(compressed, 0, false);

               if(with_flush) {
                  Botan::secure_vector<uint8_t> flush_bits;
                  c.update(flush_bits, 0, true);
                  compressed += flush_bits;
               }

               Botan::secure_vector<uint8_t> final_bits;
               c.finish(final_bits);
               compressed += final_bits;

               Botan::secure_vector<uint8_t> decompressed = compressed;
               d.start();
               d.update(decompressed);

               Botan::secure_vector<uint8_t> final_outputs;
               d.finish(final_outputs);

               decompressed += final_outputs;

               result.test_bin_eq("compression round tripped", msg, decompressed);
            } catch(Botan::Exception& e) {
               result.test_failure(e.what());
            }
         }

         run_compression_in_pieces(result, level, c, d, msg);

         return compressed.size();
      }
};

BOTAN_REGISTER_TEST("compression", "compression_tests", Compression_Tests);

class Concatenated_Compression_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

         for(const std::string algo : {"zlib", "deflate", "gzip", "bz2", "lzma"}) {
            try {
               Test::Result result(algo + " concatenated decompression");

               auto c = Botan::Compression_Algorithm::create(algo);
               auto d = Botan::Decompression_Algorithm::create(algo);

               if(!c || !d) {
                  result.note_missing(algo);
                  continue;
               }

               const Botan::secure_vector<uint8_t> msg1 = {'H', 'e', 'l', 'l', 'o'};
               const Botan::secure_vector<uint8_t> msg2 = {'W', 'o', 'r', 'l', 'd'};

               // Compress two messages independently
               const auto compress = [&](const Botan::secure_vector<uint8_t>& msg) {
                  Botan::secure_vector<uint8_t> buf = msg;
                  c->start(6);
                  c->update(buf, 0, false);
                  Botan::secure_vector<uint8_t> final_bits;
                  c->finish(final_bits);
                  buf += final_bits;
                  return buf;
               };

               const auto c1 = compress(msg1);
               const auto c2 = compress(msg2);

               // Concatenate the two compressed streams
               Botan::secure_vector<uint8_t> concatenated = c1;
               concatenated += c2;

               // Decompress in a single update() call
               Botan::secure_vector<uint8_t> decompressed = concatenated;
               d->start();
               d->update(decompressed);
               Botan::secure_vector<uint8_t> final_outputs;
               d->finish(final_outputs);
               decompressed += final_outputs;

               Botan::secure_vector<uint8_t> expected = msg1;
               expected += msg2;
               result.test_bin_eq("concatenated streams decompressed correctly", expected, decompressed);

               // Keep a packet header intact across a stream boundary and output buffer growth.
               Botan::secure_vector<uint8_t> packet = {0xAA, 0x55};
               const size_t header_size = packet.size();
               packet.resize(header_size + 4096, 0x42);
               auto expected_packet = packet;
               expected_packet += msg2;
               c->start(6);
               c->finish(packet, header_size);
               packet += c2;
               d->start();
               d->finish(packet, header_size);
               result.test_bin_eq("concatenated streams with a header", expected_packet, packet);

               // Decompress feeding one byte at a time
               decompressed.clear();
               d->start();
               for(const auto byte : concatenated) {
                  Botan::secure_vector<uint8_t> buf = {byte};
                  d->update(buf);
                  decompressed += buf;
               }
               final_outputs.clear();
               d->finish(final_outputs);
               decompressed += final_outputs;

               result.test_bin_eq("byte-at-a-time concatenated streams", expected, decompressed);

               results.emplace_back(result);
            } catch(std::exception& e) {
               results.emplace_back(Test::Result::Failure("testing " + algo, e.what()));
            }
         }

         return results;
      }
};

BOTAN_REGISTER_TEST("compression", "concat_compression_tests", Concatenated_Compression_Tests);

Test::Result test_decompression_empty_updates() {
   Test::Result result("Decompression with empty updates");

   const Botan::secure_vector<uint8_t> msg(1000, 0x42);

   for(const std::string algo : {"zlib", "deflate", "gzip", "bz2", "lzma"}) {
      auto c = Botan::Compression_Algorithm::create(algo);
      auto d = Botan::Decompression_Algorithm::create(algo);

      if(!c || !d) {
         result.note_missing(algo);
         continue;
      }

      auto compressed = msg;
      c->start(6);
      c->finish(compressed);

      const std::span<const uint8_t> empty;
      const auto first_half = std::span<const uint8_t>{compressed}.first(compressed.size() / 2);
      const auto second_half = std::span<const uint8_t>{compressed}.subspan(first_half.size());

      Botan::secure_vector<uint8_t> decompressed;
      d->start();
      for(const auto piece : {empty, empty, first_half, empty, empty, second_half, empty}) {
         Botan::secure_vector<uint8_t> buf(piece.begin(), piece.end());
         d->update(buf);
         decompressed += buf;
      }
      Botan::secure_vector<uint8_t> final_outputs;
      d->finish(final_outputs);
      decompressed += final_outputs;

      result.test_bin_eq(algo + " decompressed", decompressed, msg);
   }

   return result;
}

BOTAN_REGISTER_TEST_FN("compression", "decompression_empty_updates", test_decompression_empty_updates);

class CompressionCreate_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

         for(const std::string algo : {"zlib", "deflate", "gzip", "bz2", "lzma"}) {
            try {
               Test::Result result(algo + " create compression");

               auto c1 = Botan::Compression_Algorithm::create(algo);
               auto d1 = Botan::Decompression_Algorithm::create(algo);

               if(!c1 || !d1) {
                  result.note_missing(algo);
                  continue;
               }
               result.test_str_ne("Not the same name after create", c1->name(), d1->name());

               auto c2 = Botan::Compression_Algorithm::create_or_throw(algo);
               auto d2 = Botan::Decompression_Algorithm::create_or_throw(algo);

               if(!c2 || !d2) {
                  result.note_missing(algo);
                  continue;
               }
               result.test_str_ne("Not the same name after create_or_throw", c2->name(), d2->name());

               results.emplace_back(result);
            } catch(std::exception& e) {
               results.emplace_back(Test::Result::Failure("testing " + algo, e.what()));
            }
         }

         {
            Test::Result result("create invalid compression");
            result.test_throws("lookup error", "Unavailable Compression bogocompress", [&]() {
               Botan::Compression_Algorithm::create_or_throw("bogocompress");
            });
            result.test_throws("lookup error", "Unavailable Decompression bogocompress", [&]() {
               Botan::Decompression_Algorithm::create_or_throw("bogocompress");
            });
            results.emplace_back(result);
         }

         return results;
      }
};

BOTAN_REGISTER_TEST("compression", "create_compression", CompressionCreate_Tests);

}  // namespace

#endif

}  // namespace Botan_Tests
