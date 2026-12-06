/*
 * ML-KEM Internal Key Types
 *
 * (C) 2021-2024 Jack Lloyd
 * (C) 2021-2022 Manuel Glaser and Michael Boric, Rohde & Schwarz Cybersecurity
 * (C) 2021-2022 René Meusel and Hannes Rantzsch, neXenio GmbH
 * (C) 2024 René Meusel, Fabian Albert, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#include <botan/internal/ml_kem_keys.h>

#include <botan/asn1_obj.h>
#include <botan/ber_dec.h>
#include <botan/der_enc.h>
#include <botan/exceptn.h>
#include <botan/mem_ops.h>
#include <botan/internal/buffer_slicer.h>
#include <botan/internal/concat_util.h>
#include <botan/internal/ml_kem_symmetric_primitives.h>

namespace Botan {

namespace {

MlKemSerializedPublicKey validate_public_key_length(MlKemSerializedPublicKey public_key, size_t expected_length) {
   if(public_key.size() != expected_length) {
      throw Decoding_Error("Public key does not have the correct byte count");
   }
   return public_key;
}

}  // namespace

/**
 * Key decoding as specified in Crystals Kyber (Version 3.01),
 * Algorithms 4 (CPAPKE.KeyGen()), and 7 (CCAKEM.KeyGen())
 *
 * Public Key: pk  := (encode(t) || rho)
 * Secret Key: sk' := encode(s)
 *
 * Expanded Secret Key: sk  := (sk' || pk || H(pk) || z)
 */
MlKemInternalKeypair Expanded_Keypair_Codec::decode_keypair(std::span<const uint8_t> sk, MlKemConstants mode) const {
   const auto scope = CT::scoped_poison(sk);
   BufferSlicer s(sk);

   auto skpv = ML_KEM_Algos::decode_polynomial_vector(s.take(mode.polynomial_vector_bytes()), mode);
   auto pub_key = s.copy<MlKemSerializedPublicKey>(mode.public_key_bytes());
   auto puk_key_hash = s.take<MlKemHashedPublicKey>(MlKemConstants::PUBLIC_KEY_HASH_BYTES);
   auto z = s.copy<MlKemImplicitRejectionValue>(MlKemConstants::SEED_BYTES);

   BOTAN_ASSERT_NOMSG(s.empty());

   CT::unpoison_all(pub_key, puk_key_hash, skpv, z);

   // Needed for the consistency check below, and kept with the public key for the KEM operations
   const auto rho = MlKemSeedRho(std::span{pub_key}.last(MlKemConstants::SEED_BYTES));
   const auto At = std::make_shared<const MlKemPolyMat>(ML_KEM_Algos::sample_matrix(rho, true /* transposed */, mode));

   MlKemInternalKeypair keypair{
      std::make_shared<ML_KEM_PublicKeyInternal>(mode, std::move(pub_key), At),
      std::make_shared<ML_KEM_PrivateKeyInternal>(
         std::move(mode),
         std::move(skpv),
         MlKemPrivateKeySeed{std::nullopt,  // Reading from an expanded and encoded
                             // private key cannot reconstruct the
                             // original seed from key generation.
                             std::move(z)}),
   };

   BOTAN_ASSERT(keypair.first && keypair.second, "reading private key encoding");

   const auto& computed_hash = keypair.first->H_public_key_bits_raw();
   if(computed_hash.size() != puk_key_hash.size() ||
      !std::equal(computed_hash.begin(), computed_hash.end(), puk_key_hash.begin())) {
      throw Decoding_Error("Public key hash does not match the hash stored in the private key");
   }

   {
      // Pairwise consistency check: the hash check above does not detect a
      // secret vector s that does not belong to the public key (see RFC 9935,
      // Appendix C.4, example 2). A deterministic K-PKE encryption of an
      // arbitrary message with the public key must decrypt correctly with s.
      //
      // TODO(Botan4): reuse the ML_KEM_Encryptor/Decryptor helpers for this
      //               roundtrip check. The encryptor might need an additional
      //               interface to accept a fixed randomness value.
      // See: https://github.com/randombit/botan/pull/5934#discussion_r4454849589
      const auto& pk = *keypair.first;
      const auto& priv = *keypair.second;
      const auto& sym = pk.mode().symmetric_primitives();
      const auto& pk_hash = pk.H_public_key_bits_raw();
      const MlKemMessage m(pk_hash.begin(), pk_hash.end());
      const auto [K, r] = sym.G(m, pk_hash);
      BOTAN_UNUSED(K);
      const auto ct = pk.indcpa_encrypt(m, r, *At, pk.mode());
      const auto m_prime = priv.indcpa_decrypt(ct);
      if(m_prime.size() != m.size() || !constant_time_compare(m_prime, m)) {
         throw Decoding_Error("ML-KEM expanded private key is inconsistent with its public key");
      }
   }

   return keypair;
}

secure_vector<uint8_t> Expanded_Keypair_Codec::encode_keypair(MlKemInternalKeypair keypair) const {
   BOTAN_ASSERT_NONNULL(keypair.first);
   BOTAN_ASSERT_NONNULL(keypair.second);
   const auto& mode = keypair.first->mode();
   const auto scope = CT::scoped_poison(*keypair.second);
   auto result = concat(ML_KEM_Algos::encode_polynomial_vector(keypair.second->s(), mode),
                        keypair.first->public_key_bits_raw(),
                        keypair.first->H_public_key_bits_raw(),
                        keypair.second->z());
   CT::unpoison(result);
   return result;
}

MlKemInternalKeypair Seed_Expanding_Keypair_Codec::decode_keypair(std::span<const uint8_t> private_key,
                                                                  MlKemConstants mode) const {
   BufferSlicer s(private_key);
   auto seed = MlKemPrivateKeySeed{
      s.copy<MlKemSeedRandomness>(MlKemConstants::SEED_BYTES),
      s.copy<MlKemImplicitRejectionValue>(MlKemConstants::SEED_BYTES),
   };
   BOTAN_ASSERT_NOMSG(s.empty());
   return ML_KEM_Algos::expand_keypair(std::move(seed), std::move(mode));
}

secure_vector<uint8_t> Seed_Expanding_Keypair_Codec::encode_keypair(MlKemInternalKeypair keypair) const {
   BOTAN_ASSERT_NONNULL(keypair.second);
   const auto& seed = keypair.second->seed();
   BOTAN_ARG_CHECK(seed.d.has_value(), "Cannot encode keypair without the full private seed");
   return concat<secure_vector<uint8_t>>(seed.d.value(), seed.z);
}

namespace {

MlKemInternalKeypair decode_ml_kem_seed(std::span<const uint8_t> seed, MlKemConstants mode) {
   if(seed.size() != mode.seed_private_key_bytes()) {
      throw Decoding_Error("invalid length of ML-KEM private key seed");
   }
   return Seed_Expanding_Keypair_Codec().decode_keypair(seed, std::move(mode));
}

MlKemInternalKeypair decode_ml_kem_expanded(std::span<const uint8_t> expanded, MlKemConstants mode) {
   if(expanded.size() != mode.expanded_private_key_bytes()) {
      throw Decoding_Error("invalid length of ML-KEM expanded private key");
   }
   return Expanded_Keypair_Codec().decode_keypair(expanded, std::move(mode));
}

}  // namespace

MlKemDecodedKeypair decode_ml_kem_private_key(std::span<const uint8_t> private_key, MlKemConstants mode) {
   // TODO(Botan4) remove this check when Kyber R3 is dropped
   BOTAN_ARG_CHECK(mode.mode().is_ml_kem(), "RFC 9935 private key encodings are only defined for ML-KEM");

   if(private_key.size() == mode.seed_private_key_bytes()) {
      // backwards compatibility (not RFC 9935 conforming) to the raw seed d || z
      return {
         .keypair = decode_ml_kem_seed(private_key, std::move(mode)),
         .format = MlPrivateKeyFormat::Seed,
      };
   }
   if(private_key.size() == mode.expanded_private_key_bytes()) {
      // raw expanded key in the FIPS 203 dk encoding without ASN.1 wrapping (not RFC 9935
      // conforming), as used e.g. by the NIST ACVP and Wycheproof test vectors. The length
      // cannot collide with any of the RFC 9935 encodings.
      return {
         .keypair = decode_ml_kem_expanded(private_key, std::move(mode)),
         .format = MlPrivateKeyFormat::Expanded,
      };
   }

   auto dec = BER_Decoder(private_key, BER_Decoder::Limits::DER());

   // RFC 9935, Section 6: the ASN.1 tag identifies the CHOICE alternative
   const auto obj = [&]() {
      try {
         return dec.peek_next_object();
      } catch(const Decoding_Error&) {
         throw Decoding_Error("Invalid ML-KEM private key encoding");
      }
   }();

   if(obj.type() == ASN1_Type(0) && obj.class_tag() == ASN1_Class::ContextSpecific) {
      // "seed" alternative: [0] IMPLICIT OCTET STRING
      secure_vector<uint8_t> seed;
      dec.decode(seed, ASN1_Type::OctetString, ASN1_Type(0), ASN1_Class::ContextSpecific).verify_end();

      return {
         .keypair = decode_ml_kem_seed(seed, std::move(mode)),
         .format = MlPrivateKeyFormat::Seed,
      };
   }

   if(obj.type() == ASN1_Type::OctetString && obj.class_tag() == ASN1_Class::Universal) {
      // "expandedKey" alternative: OCTET STRING
      secure_vector<uint8_t> expanded;
      dec.decode(expanded, ASN1_Type::OctetString).verify_end();

      return {
         .keypair = decode_ml_kem_expanded(expanded, std::move(mode)),
         .format = MlPrivateKeyFormat::Expanded,
      };
   }

   if(obj.type() == ASN1_Type::Sequence && obj.class_tag() == ASN1_Class::Constructed) {
      // "both" alternative: SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
      secure_vector<uint8_t> seed;
      secure_vector<uint8_t> expanded;
      dec.start_sequence()
         .decode(seed, ASN1_Type::OctetString)
         .decode(expanded, ASN1_Type::OctetString)
         .end_cons()
         .verify_end();

      if(expanded.size() != mode.expanded_private_key_bytes()) {
         throw Decoding_Error("invalid length of ML-KEM expanded private key");
      }

      // RFC 9935, Section 8: the expanded key must be the expansion of the seed
      auto keypair = decode_ml_kem_seed(seed, std::move(mode));
      const auto expanded_from_seed = Expanded_Keypair_Codec().encode_keypair(keypair);
      if(expanded_from_seed.size() != expanded.size() || !constant_time_compare(expanded_from_seed, expanded)) {
         throw Decoding_Error("seed and expanded key in ML-KEM private key do not match");
      }

      return {
         .keypair = std::move(keypair),
         .format = MlPrivateKeyFormat::Both,
      };
   }

   throw Decoding_Error("Invalid ML-KEM private key encoding");
}

secure_vector<uint8_t> encode_ml_kem_private_key(const MlKemInternalKeypair& keypair, MlPrivateKeyFormat format) {
   BOTAN_ASSERT_NONNULL(keypair.second);
   // TODO(Botan4) remove this check when Kyber R3 is dropped
   BOTAN_ARG_CHECK(keypair.second->mode().mode().is_ml_kem(),
                   "RFC 9935 private key encodings are only defined for ML-KEM");
   if(format != MlPrivateKeyFormat::Expanded && !keypair.second->seed().d.has_value()) {
      throw Encoding_Error("ML-KEM private key does not contain the seed, cannot encode it in the requested format");
   }

   DER_Encoder der_enc;
   switch(format) {
      case MlPrivateKeyFormat::Seed:
         // RFC 9935 "seed" CHOICE alternative: [0] IMPLICIT OCTET STRING
         der_enc.encode(Seed_Expanding_Keypair_Codec().encode_keypair(keypair),
                        ASN1_Type::OctetString,
                        ASN1_Type(0),
                        ASN1_Class::ContextSpecific);
         break;
      case MlPrivateKeyFormat::Expanded:
         // RFC 9935 "expandedKey" CHOICE alternative: OCTET STRING
         der_enc.encode(Expanded_Keypair_Codec().encode_keypair(keypair), ASN1_Type::OctetString);
         break;
      case MlPrivateKeyFormat::Both:
         // RFC 9935 "both" CHOICE alternative:
         // SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
         der_enc.start_sequence()
            .encode(Seed_Expanding_Keypair_Codec().encode_keypair(keypair), ASN1_Type::OctetString)
            .encode(Expanded_Keypair_Codec().encode_keypair(keypair), ASN1_Type::OctetString)
            .end_cons();
         break;
   }

   return der_enc.get_contents();
}

ML_KEM_PublicKeyInternal::ML_KEM_PublicKeyInternal(MlKemConstants mode,
                                                   MlKemSerializedPublicKey public_key,
                                                   std::shared_ptr<const MlKemPolyMat> At) :
      m_mode(std::move(mode)),
      m_public_key_bits_raw(validate_public_key_length(std::move(public_key), m_mode.public_key_bytes())),
      m_H_public_key_bits_raw(m_mode.symmetric_primitives().H(m_public_key_bits_raw)),
      m_t(ML_KEM_Algos::decode_polynomial_vector(
         std::span{m_public_key_bits_raw}.first(m_mode.polynomial_vector_bytes()), m_mode)),
      m_rho(std::span{m_public_key_bits_raw}.last(Botan::MlKemConstants::SEED_BYTES)),
      m_At(std::move(At)) {}

ML_KEM_PublicKeyInternal::ML_KEM_PublicKeyInternal(MlKemConstants mode,
                                                   MlKemPolyVecNTT t,
                                                   MlKemSeedRho rho,
                                                   std::shared_ptr<const MlKemPolyMat> At) :
      m_mode(std::move(mode)),
      m_public_key_bits_raw(concat(ML_KEM_Algos::encode_polynomial_vector<std::vector<uint8_t>>(t, m_mode), rho)),
      m_H_public_key_bits_raw(m_mode.symmetric_primitives().H(m_public_key_bits_raw)),
      m_t(std::move(t)),
      m_rho(std::move(rho)),
      m_At(std::move(At)) {}

/**
 * NIST FIPS 203, Algorithm 14 (K-PKE.Encrypt)
 *
 * In contrast to FIPS 203, the matrix @p At is not sampled for every invocation,
 * instead it is precomputed and passed in as a parameter. Similarly, the t^T is
 * already decoded and available as a member variable. This allows to reuse these
 * structures for multiple encryptions.
 *
 * The sampling loops spelled out in FIPS 203 are hidden in the sample_* functions.
 */
void ML_KEM_PublicKeyInternal::indcpa_encrypt(StrongSpan<MlKemCompressedCiphertext> out_ct,
                                              StrongSpan<const MlKemMessage> m,
                                              StrongSpan<const MlKemEncryptionRandomness> r,
                                              const MlKemPolyMat& At,
                                              const MlKemConstants& mode) const {
   // The nonce N is handled internally by the PolynomialSampler
   ML_KEM_Algos::PolynomialSampler ps(r, mode);
   const auto y = ntt(ps.sample_polynomial_vector_cbd_eta1());
   const auto [e1, e2] = ps.sample_polynomial_vector_and_poly_cbd_eta2();

   auto u = inverse_ntt(At * y);
   u += e1;
   u.reduce();

   const auto mu = ML_KEM_Algos::polynomial_from_message(m);
   auto v = inverse_ntt(m_t * y);
   v += e2;
   v += mu;
   v.reduce();

   ML_KEM_Algos::compress_ciphertext(out_ct, u, v, m_mode);
}

/**
 * NIST FIPS 203, Algorithm 15 (K-PKE.Decrypt)
 *
 * s^T is already decoded and available as a member variable. This allows to reuse
 * the structure for multiple decryptions.
 */
MlKemMessage ML_KEM_PrivateKeyInternal::indcpa_decrypt(StrongSpan<const MlKemCompressedCiphertext> ct) const {
   auto [u, v] = ML_KEM_Algos::decompress_ciphertext(ct, m_mode);
   v -= inverse_ntt(m_s * ntt(std::move(u)));
   v.reduce();
   return ML_KEM_Algos::polynomial_to_message(v);
}

}  // namespace Botan
