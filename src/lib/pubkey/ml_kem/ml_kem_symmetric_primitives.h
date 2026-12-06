/*
 * Symmetric primitives for ML-KEM
 * (C) 2022 Jack Lloyd
 * (C) 2022 Hannes Rantzsch, René Meusel, neXenio GmbH
 * (C) 2024 René Meusel, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_ML_KEM_SYMMETRIC_PRIMITIVES_H_
#define BOTAN_ML_KEM_SYMMETRIC_PRIMITIVES_H_

#include <botan/hash.h>
#include <botan/xof.h>
#include <botan/internal/buffer_slicer.h>
#include <botan/internal/fmt.h>
#include <botan/internal/hash_engine.h>
#include <botan/internal/ml_kem_constants.h>
#include <botan/internal/ml_kem_types.h>

#include <span>
#include <tuple>

namespace Botan {

/**
 * Adapter class that uses polymorphy to distinguish ML-KEM from the
 * Kyber round 3 "modern" and "90s" modes.
 */
// TODO(Botan4) merge this into ML_KEM_Symmetric_Primitives when Kyber R3 is dropped
class ML_KEM_Symmetric_Primitives_Base /* NOLINT(*-special-member-functions) */ {
   public:
      virtual ~ML_KEM_Symmetric_Primitives_Base() = default;

      // TODO(Botan4) remove this when Kyber R3 is dropped
      MlKemMessage H(StrongSpan<const MlKemMessage> m) const { return create_H()->process<MlKemMessage>(m); }

      // TODO(Botan4) remove this when Kyber R3 is dropped
      KyberHashedCiphertext H(StrongSpan<const MlKemCompressedCiphertext> r) const {
         return create_H()->process<KyberHashedCiphertext>(r);
      }

      MlKemHashedPublicKey H(StrongSpan<const MlKemSerializedPublicKey> pk) const {
         return create_H()->process<MlKemHashedPublicKey>(pk);
      }

      std::pair<MlKemSeedRho, MlKemSeedSigma> G(StrongSpan<const MlKemSeedRandomness> seed,
                                                const MlKemConstants& mode) const {
         if(auto domsep = seed_expansion_domain_separator(mode)) {
            return G_split<MlKemSeedRho, MlKemSeedSigma>(seed, *domsep);
         } else {
            return G_split<MlKemSeedRho, MlKemSeedSigma>(seed);
         }
      }

      std::pair<MlKemSharedSecret, MlKemEncryptionRandomness> G(
         StrongSpan<const MlKemMessage> msg, StrongSpan<const MlKemHashedPublicKey> pubkey_hash) const {
         return G_split<MlKemSharedSecret, MlKemEncryptionRandomness>(msg, pubkey_hash);
      }

      MlKemSharedSecret J(StrongSpan<const MlKemImplicitRejectionValue> rejection_value,
                          StrongSpan<const MlKemCompressedCiphertext> ciphertext) const {
         auto j = create_J();
         j->update(rejection_value);
         j->update(ciphertext);
         return j->final<MlKemSharedSecret>();
      }

      // TODO(Botan4) remove this when Kyber R3 is dropped
      void KDF(StrongSpan<MlKemSharedSecret> out,
               StrongSpan<const MlKemSharedSecret> shared_secret,
               StrongSpan<const KyberHashedCiphertext> hashed_ciphertext) const {
         auto kdf = create_KDF();
         kdf->update(shared_secret);
         kdf->update(hashed_ciphertext);
         kdf->final(out);
      }

      MlKemSamplingRandomness PRF(MlKemSigmaOrEncryptionRandomness seed,
                                  const uint8_t nonce,
                                  const size_t outlen) const {
         const auto bare_seed_span = std::visit([&](const auto s) { return s.get(); }, seed);
         return create_PRF(bare_seed_span, nonce)->output<MlKemSamplingRandomness>(outlen);
      }

      /// Setup an XOF object for matrix sampling
      void setup_XOF(std::unique_ptr<Botan::XOF>& xof,
                     StrongSpan<const MlKemSeedRho> seed,
                     std::tuple<uint8_t, uint8_t> matrix_position) const {
         if(!xof) {
            xof = create_XOF(seed, matrix_position);
         } else {
            init_XOF(*xof, seed, matrix_position);
         }
      }

      /// Setup a seeded PRF XOF for polynomial sampling
      void setup_PRF(std::unique_ptr<Botan::XOF>& xof, std::span<const uint8_t> seed, uint8_t nonce) const {
         if(!xof) {
            xof = create_PRF(seed, nonce);
         } else {
            init_PRF(*xof, seed, nonce);
         }
      }

      /// Batched variant of setup_XOF + output: outputs[i] receives the
      /// leading XOF output for positions[i]. All outputs are equally sized.
      virtual void XOF_batch(std::span<std::span<uint8_t>> outputs,
                             StrongSpan<const MlKemSeedRho> seed,
                             std::span<const std::tuple<uint8_t, uint8_t>> positions) const {
         BOTAN_ASSERT_NOMSG(outputs.size() == positions.size());
         std::unique_ptr<Botan::XOF> xof;
         for(size_t i = 0; i < outputs.size(); ++i) {
            BOTAN_DEBUG_ASSERT(outputs[i].size() == outputs[0].size());
            setup_XOF(xof, seed, positions[i]);
            xof->output(outputs[i]);
         }
      }

      /// Batched variant of setup_PRF + output using consecutive nonces.
      /// All outputs are equally sized.
      ///
      /// Each PRF output fits in a single Keccak block, so a multi-buffer
      /// hash engine (whose setup is bound to the per-operation seed)
      /// cannot amortize its creation cost here and scalar XOFs are used.
      void PRF_batch(std::span<const StrongSpan<MlKemSamplingRandomness>> outputs,
                     std::span<const uint8_t> seed,
                     uint8_t first_nonce) const {
         std::unique_ptr<Botan::XOF> xof;
         for(size_t i = 0; i < outputs.size(); ++i) {
            BOTAN_DEBUG_ASSERT(outputs[i].size() == outputs[0].size());
            setup_PRF(xof, seed, static_cast<uint8_t>(first_nonce + i));
            xof->output(outputs[i]);
         }
      }

   private:
      template <concepts::contiguous_strong_type T1,
                concepts::contiguous_strong_type T2,
                ranges::contiguous_range... InputTs>
      std::pair<T1, T2> G_split(const InputTs&... inputs) const {
         auto g = create_G();
         (g->update(inputs), ...);
         const auto s = g->final();

         BufferSlicer bs(s);
         std::pair<T1, T2> result;
         result.first = bs.copy<T1>(MlKemConstants::SEED_BYTES);
         result.second = bs.copy<T2>(MlKemConstants::SEED_BYTES);
         BOTAN_ASSERT_NOMSG(bs.empty());
         return result;
      }

   protected:
      /// Batch implementations for the SHAKE-based instantiations (used by
      /// the ML-KEM and Kyber round 3 specializations)
      static void shake_XOF_batch(std::span<std::span<uint8_t>> outputs,
                                  StrongSpan<const MlKemSeedRho> seed,
                                  std::span<const std::tuple<uint8_t, uint8_t>> positions) {
         BOTAN_ASSERT_NOMSG(outputs.size() == positions.size());
         if(outputs.empty()) {
            return;
         }

         auto engine = Hash_Engine::create_or_throw(fmt("SHAKE-128({})", 8 * outputs[0].size()), seed);

         std::vector<uint8_t> pos_bytes(2 * positions.size());
         std::vector<std::span<const uint8_t>> inputs(positions.size());
         for(size_t i = 0; i < positions.size(); ++i) {
            BOTAN_DEBUG_ASSERT(outputs[i].size() == outputs[0].size());
            pos_bytes[2 * i] = std::get<0>(positions[i]);
            pos_bytes[2 * i + 1] = std::get<1>(positions[i]);
            inputs[i] = std::span(pos_bytes).subspan(2 * i, 2);
         }

         engine->batch_hash(outputs, inputs);
      }

      // TODO(Botan4) ML-KEM always has a domain separator, simplify this when Kyber R3 is dropped
      virtual std::optional<std::array<uint8_t, 1>> seed_expansion_domain_separator(
         const MlKemConstants& mode) const = 0;

      virtual std::unique_ptr<HashFunction> create_G() const = 0;
      virtual std::unique_ptr<HashFunction> create_H() const = 0;
      virtual std::unique_ptr<HashFunction> create_J() const = 0;
      // TODO(Botan4) remove this when Kyber R3 is dropped
      virtual std::unique_ptr<HashFunction> create_KDF() const = 0;

      virtual std::unique_ptr<Botan::XOF> create_PRF(std::span<const uint8_t> seed, uint8_t nonce) const = 0;
      virtual void init_PRF(Botan::XOF& xof, std::span<const uint8_t> seed, uint8_t nonce) const = 0;

      virtual std::unique_ptr<Botan::XOF> create_XOF(std::span<const uint8_t> seed,
                                                     std::tuple<uint8_t, uint8_t> matrix_position) const = 0;
      virtual void init_XOF(Botan::XOF& xof,
                            std::span<const uint8_t> seed,
                            std::tuple<uint8_t, uint8_t> matrix_position) const = 0;
};

}  // namespace Botan

#endif
