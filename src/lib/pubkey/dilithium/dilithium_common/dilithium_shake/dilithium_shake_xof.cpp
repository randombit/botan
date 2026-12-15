/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/dilithium_shake_xof.h>

#include <botan/internal/fmt.h>
#include <botan/internal/hash_engine.h>
#include <botan/internal/loadstor.h>

#include <array>

namespace Botan {

DilithiumShakeXOF::~DilithiumShakeXOF() = default;

//static
std::unique_ptr<Botan::XOF> DilithiumShakeXOF::createXOF(std::string_view name,
                                                         std::span<const uint8_t> seed,
                                                         uint16_t nonce) {
   auto xof = Botan::XOF::create_or_throw(name);
   xof->update(seed);
   xof->update(store_le(nonce));
   return xof;
}

namespace {

void engine_xof_batch(Hash_Engine& engine, std::span<std::span<uint8_t>> outputs, std::span<const uint16_t> nonces) {
   BOTAN_ASSERT_NOMSG(outputs.size() == nonces.size());

   // The largest batch is the k*l = 56 matrix entries of ML-DSA-8x7
   constexpr size_t max_lanes = 64;
   BOTAN_ASSERT_NOMSG(nonces.size() <= max_lanes);

   std::array<uint8_t, sizeof(uint16_t) * max_lanes> nonce_bytes;  // NOLINT(*-member-init)
   std::array<std::span<const uint8_t>, max_lanes> inputs;
   for(size_t i = 0; i < nonces.size(); ++i) {
      BOTAN_DEBUG_ASSERT(outputs[i].size() == outputs[0].size());
      store_le(nonces[i], &nonce_bytes[sizeof(uint16_t) * i]);
      inputs[i] = std::span(nonce_bytes).subspan(sizeof(uint16_t) * i, sizeof(uint16_t));
   }

   engine.batch_hash(outputs, std::span(inputs).first(nonces.size()));
}

class Engine_Batch_XOF final : public DilithiumBatchXOF {
   public:
      explicit Engine_Batch_XOF(std::unique_ptr<Hash_Engine> engine) : m_engine(std::move(engine)) {}

      void output(std::span<std::span<uint8_t>> outputs, std::span<const uint16_t> nonces) const override {
         engine_xof_batch(*m_engine, outputs, nonces);
      }

   private:
      std::unique_ptr<Hash_Engine> m_engine;
};

}  // namespace

//static
void DilithiumShakeXOF::xof_batch(std::string_view name,
                                  std::span<std::span<uint8_t>> outputs,
                                  std::span<const uint8_t> seed,
                                  std::span<const uint16_t> nonces) {
   BOTAN_ASSERT_NOMSG(outputs.size() == nonces.size());
   if(outputs.empty()) {
      return;
   }

   auto engine = Hash_Engine::create_or_throw(fmt("{}({})", name, 8 * outputs[0].size()), seed);
   engine_xof_batch(*engine, outputs, nonces);
}

std::unique_ptr<DilithiumBatchXOF> DilithiumShakeXOF::XOF256_batch_context(std::span<const uint8_t> seed,
                                                                           size_t output_bytes) const {
   return std::make_unique<Engine_Batch_XOF>(
      Hash_Engine::create_or_throw(fmt("SHAKE-256({})", 8 * output_bytes), seed));
}

}  // namespace Botan
