/**
 * Symmetric primitives for ML-DSA
 *
 * (C) 2022-2023 Jack Lloyd
 * (C) 2022-2023 Michael Boric, René Meusel - Rohde & Schwarz Cybersecurity
 * (C) 2022      Manuel Glaser - Rohde & Schwarz Cybersecurity
 * (C) 2024      Fabian Albert, René Meusel - Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#include <botan/internal/ml_dsa_symmetric_primitives.h>

#include <botan/internal/fmt.h>
#include <botan/internal/ml_dsa_impl.h>

// TODO(Botan4) remove these when Dilithium R3 is dropped
#if defined(BOTAN_HAS_DILITHIUM)
   #include <botan/internal/dilithium_round3.h>
#endif

#if defined(BOTAN_HAS_DILITHIUM_AES)
   #include <botan/internal/dilithium_aes.h>
#endif

namespace Botan {

namespace {

// TODO(Botan4) remove this and MlDsaXOF::XOF256_batch_context when Dilithium R3 is dropped
class Scalar_Batch_XOF final : public MlDsaBatchXOF {
   public:
      Scalar_Batch_XOF(const MlDsaXOF& xof, std::span<const uint8_t> seed) :
            m_xof(xof), m_seed(seed.begin(), seed.end()) {}

      void output(std::span<std::span<uint8_t>> outputs, std::span<const uint16_t> nonces) const override {
         BOTAN_ASSERT_NOMSG(outputs.size() == nonces.size());
         for(size_t i = 0; i < outputs.size(); ++i) {
            BOTAN_DEBUG_ASSERT(outputs[i].size() == outputs[0].size());
            m_xof.XOF256(m_seed, nonces[i])->output(outputs[i]);
         }
      }

   private:
      const MlDsaXOF& m_xof;
      secure_vector<uint8_t> m_seed;
};

}  // namespace

std::unique_ptr<MlDsaBatchXOF> MlDsaXOF::XOF256_batch_context(std::span<const uint8_t> seed,
                                                              size_t output_bytes) const {
   BOTAN_UNUSED(output_bytes);
   return std::make_unique<Scalar_Batch_XOF>(*this, seed);
}

ML_DSA_MessageHash_Base::ML_DSA_MessageHash_Base(MlDsaHashedPublicKey tr, std::span<const uint8_t> user_context) :
      m_tr(std::move(tr)),
      m_user_context(user_context.begin(), user_context.end()),
      m_shake(XOF::create_or_throw("SHAKE-256")) {}

ML_DSA_MessageHash_Base::~ML_DSA_MessageHash_Base() = default;

std::string ML_DSA_MessageHash_Base::name() const {
   return Botan::fmt("{}({})", m_shake->name(), MlDsaConstants::MESSAGE_HASH_BYTES * 8);
}

ML_DSA_Symmetric_Primitives_Base::ML_DSA_Symmetric_Primitives_Base(const MlDsaConstants& mode,
                                                                   std::unique_ptr<MlDsaXOF> xof_adapter) :
      m_commitment_hash_length_bytes(mode.commitment_hash_full_bytes()),
      m_public_key_hash_bytes(mode.public_key_hash_bytes()),
      m_mode(mode.mode()),
      m_xof_adapter(std::move(xof_adapter)) {}

std::unique_ptr<ML_DSA_Symmetric_Primitives_Base> ML_DSA_Symmetric_Primitives_Base::create(const MlDsaConstants& mode) {
   if(mode.is_ml_dsa()) {
      return std::make_unique<ML_DSA_Symmetric_Primitives>(mode);
   }

   // TODO(Botan4) remove the rest of this function when Dilithium R3 is dropped
#if defined(BOTAN_HAS_DILITHIUM)
   if(mode.is_modern() && !mode.is_ml_dsa()) {
      return std::make_unique<Dilithium_Symmetric_Primitives>(mode);
   }
#endif

#if defined(BOTAN_HAS_DILITHIUM_AES)
   if(mode.is_aes()) {
      return std::make_unique<Dilithium_AES_Symmetric_Primitives>(mode);
   }
#endif

   throw Not_Implemented("requested ML-DSA/Dilithium mode is not implemented in this build");
}

}  // namespace Botan
