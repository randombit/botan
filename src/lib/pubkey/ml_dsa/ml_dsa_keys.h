/*
 * ML-DSA Internal Key Types
 *
 * (C) 2021-2024 Jack Lloyd
 *     2021-2023 Jack Lloyd
 *     2021-2022 Manuel Glaser - Rohde & Schwarz Cybersecurity
 *     2021-2023 Michael Boric, René Meusel - Rohde & Schwarz Cybersecurity
 *     2024      René Meusel - Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_ML_DSA_INTERNAL_KEYS_H_
#define BOTAN_ML_DSA_INTERNAL_KEYS_H_

#include <botan/internal/ml_dsa_types.h>

#include <botan/module_lattice_keys.h>
#include <botan/internal/ml_dsa_algos.h>
#include <botan/internal/ml_dsa_symmetric_primitives.h>

namespace Botan {

/// A decoded private key together with the encoding format it was found in
struct MlDsaDecodedKeypair {
      MlDsaInternalKeypair keypair;
      MlPrivateKeyFormat format;
};

// TODO(Botan4) merge this into ML_DSA_Expanding_Keypair_Codec when Dilithium R3 is dropped
class ML_DSA_Keypair_Codec /* NOLINT(*-special-member-functions) */ {
   public:
      static std::unique_ptr<ML_DSA_Keypair_Codec> create(ML_DSA_Mode mode);

      virtual ~ML_DSA_Keypair_Codec() = default;

      /**
       * Encodes the private key in the given @p format as content of the
       * PKCS#8 privateKey field.
       * @throws Encoding_Error if the key cannot be encoded in @p format
       */
      virtual secure_vector<uint8_t> encode_keypair(const MlDsaInternalKeypair& keypair,
                                                    MlPrivateKeyFormat format) const = 0;

      /**
       * Decodes any supported private key encoding and reports the format
       * that was detected.
       */
      virtual MlDsaDecodedKeypair decode_keypair(std::span<const uint8_t> private_key, MlDsaConstants mode) const = 0;
};

class ML_DSA_PublicKeyInternal final {
   public:
      static std::shared_ptr<ML_DSA_PublicKeyInternal> decode(MlDsaConstants mode,
                                                              StrongSpan<const MlDsaSerializedPublicKey> raw_pk) {
         auto [rho, t1] = ML_DSA_Algos::decode_public_key(raw_pk, mode);
         return std::make_shared<ML_DSA_PublicKeyInternal>(std::move(mode), std::move(rho), std::move(t1));
      }

      ML_DSA_PublicKeyInternal(MlDsaConstants mode, MlDsaSeedRho rho, MlDsaPolyVec t1) :
            m_mode(std::move(mode)),
            m_rho(std::move(rho)),
            m_t1(std::move(t1)),
            m_tr(m_mode.symmetric_primitives().H(raw_pk())) {
         BOTAN_ASSERT_NOMSG(!m_rho.empty());
         BOTAN_ASSERT_NOMSG(m_t1.size() > 0);
      }

   public:
      MlDsaSerializedPublicKey raw_pk() const { return ML_DSA_Algos::encode_public_key(m_rho, m_t1, m_mode); }

      const MlDsaHashedPublicKey& tr() const { return m_tr; }

      const MlDsaPolyVec& t1() const { return m_t1; }

      const MlDsaSeedRho& rho() const { return m_rho; }

      const MlDsaConstants& mode() const { return m_mode; }

   private:
      const MlDsaConstants m_mode;
      MlDsaSeedRho m_rho;
      MlDsaPolyVec m_t1;
      MlDsaHashedPublicKey m_tr;
};

class ML_DSA_PrivateKeyInternal final {
   public:
      ML_DSA_PrivateKeyInternal(MlDsaConstants mode,
                                std::optional<MlDsaSeedRandomness> seed,
                                MlDsaSigningSeedK signing_seed,
                                MlDsaPolyVec s1,
                                MlDsaPolyVec s2,
                                MlDsaPolyVec t0) :
            m_mode(std::move(mode)),
            m_seed(std::move(seed)),
            m_signing_seed(std::move(signing_seed)),
            m_t0(std::move(t0)),
            m_s1(std::move(s1)),
            m_s2(std::move(s2)) {}

   public:
      const MlDsaConstants& mode() const { return m_mode; }

      const std::optional<MlDsaSeedRandomness>& seed() const { return m_seed; }

      const MlDsaSigningSeedK& signing_seed() const { return m_signing_seed; }

      const MlDsaPolyVec& s1() const { return m_s1; }

      const MlDsaPolyVec& s2() const { return m_s2; }

      const MlDsaPolyVec& t0() const { return m_t0; }

      void _const_time_poison() const {
         // Note: m_rho and m_tr is public knowledge
         CT::poison_all(m_signing_seed, m_s1, m_s2, m_t0);
         CT::poison(m_seed);
      }

      void _const_time_unpoison() const {
         CT::unpoison_all(m_signing_seed, m_s1, m_s2, m_t0);
         CT::unpoison(m_seed);
      }

   private:
      const MlDsaConstants m_mode;
      std::optional<MlDsaSeedRandomness> m_seed;
      MlDsaSigningSeedK m_signing_seed;
      MlDsaPolyVec m_t0;
      MlDsaPolyVec m_s1;
      MlDsaPolyVec m_s2;
};

}  // namespace Botan

#endif
