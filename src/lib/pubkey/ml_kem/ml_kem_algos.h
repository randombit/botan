/*
 * ML-KEM Internal Algorithms
 * Based on the public domain reference implementation by the
 * designers (https://github.com/pq-crystals/kyber)
 *
 * Further changes
 * (C) 2021-2024 Jack Lloyd
 * (C) 2021-2022 Manuel Glaser and Michael Boric, Rohde & Schwarz Cybersecurity
 * (C) 2021-2022 René Meusel and Hannes Rantzsch, neXenio GmbH
 * (C) 2024 René Meusel, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#ifndef BOTAN_ML_KEM_ALGOS_H_
#define BOTAN_ML_KEM_ALGOS_H_

#include <botan/internal/concat_util.h>
#include <botan/internal/ml_kem_symmetric_primitives.h>
#include <botan/internal/ml_kem_types.h>

#include <array>

namespace Botan::ML_KEM_Algos {

void encode_polynomial_vector(std::span<uint8_t> out, const MlKemPolyVecNTT& p);

MlKemPolyVecNTT decode_polynomial_vector(std::span<const uint8_t> a, const MlKemConstants& mode);

MlKemPoly polynomial_from_message(StrongSpan<const MlKemMessage> msg);

MlKemMessage polynomial_to_message(const MlKemPoly& p);

MlKemInternalKeypair expand_keypair(MlKemPrivateKeySeed seed, MlKemConstants mode);

void compress_ciphertext(StrongSpan<MlKemCompressedCiphertext> out,
                         const MlKemPolyVec& u,
                         const MlKemPoly& v,
                         const MlKemConstants& m_mode);

std::pair<MlKemPolyVec, MlKemPoly> decompress_ciphertext(StrongSpan<const MlKemCompressedCiphertext> ct,
                                                         const MlKemConstants& mode);

MlKemPolyMat sample_matrix(StrongSpan<const MlKemSeedRho> seed, bool transposed, const MlKemConstants& mode);

void sample_polynomial_from_cbd(MlKemPoly& poly,
                                MlKemConstants::MlKemEta eta,
                                StrongSpan<const MlKemSamplingRandomness> randomness);

template <concepts::resizable_byte_buffer T = secure_vector<uint8_t>>
T encode_polynomial_vector(const MlKemPolyVecNTT& vec, const MlKemConstants& mode) {
   T r(mode.polynomial_vector_bytes());
   encode_polynomial_vector(r, vec);
   return r;
}

/**
 * Allows sampling multiple polynomials from a single seed via a XOF.
 *
 * Used in Algorithms 13 (K-PKE.KeyGen) and 14 (K-PKE.Encrypt), and takes care
 * of the continuous nonce value internally.
 */
template <typename SeedT>
   requires std::same_as<MlKemSeedSigma, SeedT> || std::same_as<MlKemEncryptionRandomness, SeedT>
class PolynomialSampler {
   public:
      PolynomialSampler(StrongSpan<const SeedT> seed, const MlKemConstants& mode) :
            m_seed(seed), m_mode(mode), m_nonce(0) {}

      MlKemPolyVec sample_polynomial_vector_cbd_eta1() {
         MlKemPolyVec vec(m_mode.k());
         sample_polys_cbd(vec.polynomials(), m_mode.eta1());
         return vec;
      }

      /// Samples two polynomial vectors in a single PRF batch
      std::pair<MlKemPolyVec, MlKemPolyVec> sample_polynomial_vector_pair_cbd_eta1() {
         auto result = std::make_pair(MlKemPolyVec(m_mode.k()), MlKemPolyVec(m_mode.k()));
         sample_polys_cbd(concat(result.first.polynomials(),  //
                                 result.second.polynomials()),
                          m_mode.eta1());
         return result;
      }

      /// Samples a polynomial vector and a single polynomial in one PRF batch
      std::pair<MlKemPolyVec, MlKemPoly> sample_polynomial_vector_and_poly_cbd_eta2()
         requires std::same_as<MlKemEncryptionRandomness, SeedT>
      {
         std::pair<MlKemPolyVec, MlKemPoly> result{MlKemPolyVec(m_mode.k()), MlKemPoly()};
         sample_polys_cbd(concat(result.first.polynomials(), std::array{&result.second}), m_mode.eta2());
         return result;
      }

   private:
      static size_t cbd_randomness_bytes(const MlKemPoly& poly, MlKemConstants::MlKemEta eta) {
         switch(eta) {
            case MlKemConstants::MlKemEta::_2:
               return 2 * poly.size() / 4;
            case MlKemConstants::MlKemEta::_3:
               return 3 * poly.size() / 4;
         }

         BOTAN_ASSERT_UNREACHABLE();
      }

      /// Samples all @p polys with consecutive nonces, allowing the PRF
      /// outputs to be produced in one batch
      void sample_polys_cbd(std::span<MlKemPoly* const> polys, MlKemConstants::MlKemEta eta) {
         BOTAN_ASSERT_NOMSG(!polys.empty());
         const size_t poly_bytes = cbd_randomness_bytes(*polys[0], eta);

         MlKemSamplingRandomness randomness(polys.size() * poly_bytes);
         std::vector<StrongSpan<MlKemSamplingRandomness>> outputs(polys.size());
         for(size_t i = 0; i < polys.size(); ++i) {
            outputs[i] = StrongSpan(randomness).subspan(i * poly_bytes, poly_bytes);
         }

         const auto& sym = m_mode.symmetric_primitives();
         sym.PRF_batch(outputs, m_seed, m_nonce);
         m_nonce += static_cast<uint8_t>(polys.size());

         for(size_t i = 0; i < polys.size(); ++i) {
            sample_polynomial_from_cbd(*polys[i], eta, outputs[i]);
         }
      }

   private:
      StrongSpan<const SeedT> m_seed;
      const MlKemConstants& m_mode;
      uint8_t m_nonce;
};

template <typename T>
PolynomialSampler(T, const MlKemConstants&) -> PolynomialSampler<T>;

}  // namespace Botan::ML_KEM_Algos

#endif
