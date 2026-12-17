/*
* Symmetric primitives for ML-DSA
*
* (C) 2022-2023 Jack Lloyd
* (C) 2022-2023 Michael Boric, René Meusel - Rohde & Schwarz Cybersecurity
* (C) 2022      Manuel Glaser - Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_ML_DSA_SYMMETRIC_PRIMITIVES_H_
#define BOTAN_ML_DSA_SYMMETRIC_PRIMITIVES_H_

#include <botan/ml_dsa.h>
#include <botan/xof.h>
#include <botan/internal/ml_dsa_types.h>

namespace Botan {

class RandomNumberGenerator;

/**
 * Wrapper type for the H() function calculating the message representative for
 * the ML-DSA signature scheme. This wrapper may be used multiple times.
 *
 * Namely: mu = H(tr || M)
 */
// TODO(Botan4) merge this into ML_DSA_MessageHash when Dilithium R3 is dropped
class ML_DSA_MessageHash_Base /* NOLINT(*-special-member-functions) */ {
   public:
      explicit ML_DSA_MessageHash_Base(MlDsaHashedPublicKey tr, std::span<const uint8_t> user_context = {});

      virtual ~ML_DSA_MessageHash_Base();

      std::string name() const;

      virtual bool is_valid_user_context(std::span<const uint8_t> user_context) const {
         // Only ML-DSA supports user contexts, for all other modes it must be empty.
         return user_context.empty();
      }

      virtual void start(std::span<const uint8_t> user_context) {
         BOTAN_STATE_CHECK(!m_was_started);
         BOTAN_ARG_CHECK(is_valid_user_context(user_context), "Invalid user context");
         m_was_started = true;
         update(m_tr);  // see calculation of mu in FIPS 204, Algorithm 7, line 6
      }

      void update(std::span<const uint8_t> data) {
         ensure_started();
         m_shake->update(data);
      }

      MlDsaMessageRepresentative final() {
         ensure_started();
         const scoped_cleanup clean([this]() { clear(); });
         return m_shake->output<MlDsaMessageRepresentative>(MlDsaConstants::MESSAGE_HASH_BYTES);
      }

   private:
      void clear() {
         m_shake->clear();
         m_was_started = false;
      }

      void ensure_started() {
         if(!m_was_started) {
            // FIPS 204, page 17, footnote 4: By default, the context is the empty string [...]
            start(m_user_context);
         }
      }

   private:
      MlDsaHashedPublicKey m_tr;
      std::vector<uint8_t> m_user_context;
      bool m_was_started = false;
      std::unique_ptr<XOF> m_shake;
};

/**
* A batched XOF bound to a fixed seed and per-lane output length,
* reusable across multiple batch calls within a single operation
* (e.g. the iterations of the signing rejection loop).
*/
class MlDsaBatchXOF /* NOLINT(*-special-member-functions) */ {
   public:
      virtual ~MlDsaBatchXOF() = default;

      /// Fills outputs[i] with the leading XOF output for nonces[i]
      virtual void output(std::span<std::span<uint8_t>> outputs, std::span<const uint16_t> nonces) const = 0;
};

/**
* Implemented by the derived classes to create the correct XOF instance. This is
* a customization point to enable support for the AES variant of Dilithium. This
* was not standardized in the FIPS 204; ML-DSA always uses SHAKE. Once we decide
* to remove the AES variant, this can be removed.
*/
// TODO(Botan4) remove this and use SHAKE directly when Dilithium R3 is dropped
class MlDsaXOF /* NOLINT(*-special-member-functions) */ {
   public:
      virtual ~MlDsaXOF() = default;

      virtual std::unique_ptr<XOF> XOF128(std::span<const uint8_t> seed, uint16_t nonce) const = 0;
      virtual std::unique_ptr<XOF> XOF256(std::span<const uint8_t> seed, uint16_t nonce) const = 0;

      /**
      * Creates a reusable batched XOF256 bound to @p seed with
      * @p output_bytes per lane. The default falls back to scalar
      * XOF256 invocations.
      */
      virtual std::unique_ptr<MlDsaBatchXOF> XOF256_batch_context(std::span<const uint8_t> seed,
                                                                  size_t output_bytes) const;

      /**
      * Batched variant of XOF128: fills outputs[i] with the leading XOF
      * output of XOF128(seed, nonces[i]). All outputs must be equally sized.
      */
      virtual void XOF128_batch(std::span<std::span<uint8_t>> outputs,
                                std::span<const uint8_t> seed,
                                std::span<const uint16_t> nonces) const {
         BOTAN_ASSERT_NOMSG(outputs.size() == nonces.size());
         for(size_t i = 0; i < outputs.size(); ++i) {
            BOTAN_DEBUG_ASSERT(outputs[i].size() == outputs[0].size());
            XOF128(seed, nonces[i])->output(outputs[i]);
         }
      }

      /**
      * Batched variant of XOF256, as above
      */
      virtual void XOF256_batch(std::span<std::span<uint8_t>> outputs,
                                std::span<const uint8_t> seed,
                                std::span<const uint16_t> nonces) const {
         BOTAN_ASSERT_NOMSG(outputs.size() == nonces.size());
         for(size_t i = 0; i < outputs.size(); ++i) {
            BOTAN_DEBUG_ASSERT(outputs[i].size() == outputs[0].size());
            XOF256(seed, nonces[i])->output(outputs[i]);
         }
      }
};

/**
* Adapter class that uses polymorphy to distinguish ML-DSA from the
* Dilithium round 3 "common" and "AES" modes.
*/
// TODO(Botan4) merge this into ML_DSA_Symmetric_Primitives when Dilithium R3 is dropped
class ML_DSA_Symmetric_Primitives_Base {
   protected:
      ML_DSA_Symmetric_Primitives_Base(const MlDsaConstants& mode, std::unique_ptr<MlDsaXOF> xof_adapter);

   public:
      static std::unique_ptr<ML_DSA_Symmetric_Primitives_Base> create(const MlDsaConstants& mode);

      virtual ~ML_DSA_Symmetric_Primitives_Base() = default;
      ML_DSA_Symmetric_Primitives_Base(const ML_DSA_Symmetric_Primitives_Base&) = delete;
      ML_DSA_Symmetric_Primitives_Base& operator=(const ML_DSA_Symmetric_Primitives_Base&) = delete;
      ML_DSA_Symmetric_Primitives_Base(ML_DSA_Symmetric_Primitives_Base&&) = delete;
      ML_DSA_Symmetric_Primitives_Base& operator=(ML_DSA_Symmetric_Primitives_Base&&) = delete;

      virtual std::unique_ptr<ML_DSA_MessageHash_Base> get_message_hash(MlDsaHashedPublicKey tr,
                                                                        std::span<const uint8_t> user_context) const {
         return std::make_unique<ML_DSA_MessageHash_Base>(std::move(tr), user_context);
      }

      /// Computes the private random seed rho prime used for signing
      /// if a @p rng is given, the seed is randomized
      virtual MlDsaSeedRhoPrime H_maybe_randomized(
         StrongSpan<const MlDsaSigningSeedK> k,
         StrongSpan<const MlDsaMessageRepresentative> mu,
         std::optional<std::reference_wrapper<RandomNumberGenerator>> rng) const = 0;

      MlDsaHashedPublicKey H(StrongSpan<const MlDsaSerializedPublicKey> pk) const {
         return H_256<MlDsaHashedPublicKey>(m_public_key_hash_bytes, pk);
      }

      std::tuple<MlDsaSeedRho, MlDsaSeedRhoPrime, MlDsaSigningSeedK> H(
         StrongSpan<const MlDsaSeedRandomness> seed) const {
         auto xof = XOF::create_or_throw("SHAKE-256");
         xof->update(seed);
         if(auto domsep = seed_expansion_domain_separator()) {
            xof->update(domsep.value());
         }

         // Note: The order of invocations in an initializer list is not
         //       guaranteed by the C++ standard. Hence, we have to store the
         //       results in variables to ensure the correct order of execution.
         auto rho = xof->output<MlDsaSeedRho>(MlDsaConstants::SEED_RHO_BYTES);
         auto rhoprime = xof->output<MlDsaSeedRhoPrime>(MlDsaConstants::SEED_RHOPRIME_BYTES);
         auto k = xof->output<MlDsaSigningSeedK>(MlDsaConstants::SEED_SIGNING_KEY_BYTES);

         return {std::move(rho), std::move(rhoprime), std::move(k)};
      }

      MlDsaCommitmentHash H(StrongSpan<const MlDsaMessageRepresentative> mu,
                            StrongSpan<const MlDsaSerializedCommitment> w1) const {
         return H_256<MlDsaCommitmentHash>(m_commitment_hash_length_bytes, mu, w1);
      }

      std::unique_ptr<XOF> H(StrongSpan<const MlDsaCommitmentHash> seed) const {
         auto xof = XOF::create_or_throw("SHAKE-256");
         xof->update(truncate_commitment_hash(seed));
         return xof;
      }

      std::unique_ptr<XOF> H(StrongSpan<const MlDsaSeedRho> seed, uint16_t nonce) const {
         return m_xof_adapter->XOF128(seed, nonce);
      }

      std::unique_ptr<XOF> H(StrongSpan<const MlDsaSeedRhoPrime> seed, uint16_t nonce) const {
         return m_xof_adapter->XOF256(seed, nonce);
      }

      /// Batched variant of H(seed, nonce): outputs[i] receives the leading
      /// XOF output for nonces[i]
      void H_batch(std::span<std::span<uint8_t>> outputs,
                   StrongSpan<const MlDsaSeedRho> seed,
                   std::span<const uint16_t> nonces) const {
         m_xof_adapter->XOF128_batch(outputs, seed, nonces);
      }

      void H_batch(std::span<std::span<uint8_t>> outputs,
                   StrongSpan<const MlDsaSeedRhoPrime> seed,
                   std::span<const uint16_t> nonces) const {
         m_xof_adapter->XOF256_batch(outputs, seed, nonces);
      }

      /// Reusable batched variant of H(seed, nonce) bound to @p seed,
      /// producing @p output_bytes per lane
      std::unique_ptr<MlDsaBatchXOF> H_batch_context(StrongSpan<const MlDsaSeedRhoPrime> seed,
                                                     size_t output_bytes) const {
         return m_xof_adapter->XOF256_batch_context(seed, output_bytes);
      }

   protected:
      /**
       * Implemented by the derived classes to truncate the commitment hash
       * to the correct length. This is a customization point to enable support
       * for the final ML-DSA standard.
       */
      // TODO(Botan4) remove this when Dilithium R3 is dropped
      virtual StrongSpan<const MlDsaCommitmentHash> truncate_commitment_hash(
         StrongSpan<const MlDsaCommitmentHash> seed) const = 0;

      /**
       * Creates the domain separator for the initial seed expansion.
       * The return value may be std::nullopt meaning that no domain separation
       * is required (for Dilithium).
       */
      // TODO(Botan4) ML-DSA always has a domain separator, simplify this when Dilithium R3 is dropped
      virtual std::optional<std::array<uint8_t, 2>> seed_expansion_domain_separator() const = 0;

      template <concepts::resizable_byte_buffer OutT, ranges::spanable_range... InTs>
      OutT H_256(size_t outbytes, const InTs&... ins) const {
         auto xof = XOF::create_or_throw("SHAKE-256");
         (xof->update(ins), ...);
         return xof->output<OutT>(outbytes);
      }

   private:
      size_t m_commitment_hash_length_bytes;
      size_t m_public_key_hash_bytes;
      ML_DSA_Mode m_mode;

      std::unique_ptr<MlDsaXOF> m_xof_adapter;
};

}  // namespace Botan

#endif
