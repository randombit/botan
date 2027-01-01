/*
 * ML-DSA Internal Algorithms (aka. "Auxiliary Functions")
 *
 * This implements the auxiliary functions of the ML-DSA signature
 * scheme as specified in NIST FIPS 204, Chapter 7.
 *
 * Some implementations are based on the public domain reference implementation
 * by the designers (https://github.com/pq-crystals/dilithium)
 *
 * (C) 2021-2024 Jack Lloyd
 * (C) 2021-2022 Manuel Glaser and Michael Boric, Rohde & Schwarz Cybersecurity
 * (C) 2021-2022 René Meusel and Hannes Rantzsch, neXenio GmbH
 * (C) 2024 Fabian Albert and René Meusel, Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 */

#include <botan/internal/ml_dsa_algos.h>

#include <botan/internal/bit_ops.h>
#include <botan/internal/buffer_slicer.h>
#include <botan/internal/buffer_stuffer.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/loadstor.h>
#include <botan/internal/ml_dsa_keys.h>
#include <botan/internal/ml_dsa_symmetric_primitives.h>
#include <botan/internal/pqcrystals_encoding.h>
#include <botan/internal/pqcrystals_helpers.h>
#include <algorithm>
#include <utility>

namespace Botan::ML_DSA_Algos {

namespace {

/**
 * Returns an all-one mask if @p x is negative, otherwise an all-zero mask.
 */
template <std::signed_integral T>
constexpr auto is_negative_mask(T x) {
   using unsigned_T = std::make_unsigned_t<T>;
   return CT::Mask<unsigned_T>::expand_top_bit(static_cast<unsigned_T>(x));
}

template <MlDsaConstants::T b>
constexpr std::make_unsigned_t<MlDsaConstants::T> map_range(MlDsaConstants::T c) {
   // NIST FIPS 204, Algorithm 17 (BitPack)
   //   c is in range [-a, b] and must be mapped to [0, a + b] as follows:
   BOTAN_DEBUG_ASSERT(b - c >= 0);
   return b - c;
}

template <MlDsaConstants::T b>
constexpr MlDsaConstants::T unmap_range(std::make_unsigned_t<MlDsaConstants::T> c) {
   // NIST FIPS 204, Algorithm 19 (BitUnpack)
   //   c is in range [0, a + b] and must be mapped to [-a, b] as follows:
   return static_cast<MlDsaConstants::T>(b - c);
}

template <MlDsaConstants::T a, MlDsaConstants::T b, CRYSTALS::crystals_trait PolyTrait, CRYSTALS::Domain D>
constexpr void poly_pack(const CRYSTALS::Polynomial<PolyTrait, D>& p, BufferStuffer& stuffer) {
   p.require_range(-a, b, "ML-DSA encoding input");

   if constexpr(a == 0) {
      // If `a` is 0, we assume SimpleBitPack (Algorithm 16) where the
      // coefficients are in the range [0, b].
      CRYSTALS::pack<b>(p, stuffer);
   } else {
      // Otherwise, for BitPack (Algorithm 17), we must map the coefficients to
      // positive values as they are in the range [-a, b].
      CRYSTALS::pack<a + b>(p, stuffer, map_range<b>);
   }
}

template <MlDsaConstants::T a,
          MlDsaConstants::T b,
          CRYSTALS::byte_source ByteSourceT,
          CRYSTALS::crystals_trait PolyTrait,
          CRYSTALS::Domain D>
constexpr void poly_unpack(CRYSTALS::Polynomial<PolyTrait, D>& p, ByteSourceT& get_bytes, bool check_range = false) {
   if constexpr(a == 0) {
      // If `a` is 0, we assume SimpleBitUnpack (Algorithm 18) where the
      // coefficients are in the range [0, b].
      CRYSTALS::unpack<b>(p, get_bytes);
   } else {
      // Otherwise, BitUnpack (Algorithm  19) must map the unpacked coefficients
      // to the range [-a, b].
      CRYSTALS::unpack<a + b>(p, get_bytes, unmap_range<b>);
   }

   // `check_range` should only be enabled if the requested range is not fully
   // covered by the encodeable range, i.e |range| is not a power of 2.
   BOTAN_DEBUG_ASSERT(!check_range ||
                      (a >= 0 && b >= 0 && !is_power_of_2(static_cast<uint64_t>(b) - static_cast<uint64_t>(a) + 1)));

   if(check_range && !p.ct_validate_value_range(-a, b)) {
      throw Decoding_Error("Decoded polynomial coefficients out of range");
   }

   p.declare_range(-a, b);
}

/**
 * NIST FIPS 204, Algorithm 16 (SimpleBitPack)
 * (for a = 2^(bitlen(q-1)-d) - 1)
 */
void poly_pack_t1(const MlDsaPoly& p, BufferStuffer& stuffer) {
   constexpr auto b = (1 << (bitlen(MlDsaConstants::Q - 1) - MlDsaConstants::D)) - 1;
   poly_pack<0, b>(p, stuffer);
}

/**
 * NIST FIPS 204, Algorithm 16 (SimpleBitPack)
 * (for a = (q-1)/(2*gamma2-1))
 */
void poly_pack_w1(const MlDsaPoly& p, BufferStuffer& stuffer, const MlDsaConstants& mode) {
   using Gamma2 = MlDsaConstants::MlDsaGamma2;
   const auto calculate_b = [](auto gamma2) { return ((MlDsaConstants::Q - 1) / (2 * gamma2)) - 1; };
   switch(mode.gamma2()) {
      case Gamma2::Qminus1DividedBy88:
         return poly_pack<0, calculate_b(Gamma2::Qminus1DividedBy88)>(p, stuffer);
      case Gamma2::Qminus1DividedBy32:
         return poly_pack<0, calculate_b(Gamma2::Qminus1DividedBy32)>(p, stuffer);
   }

   BOTAN_ASSERT_UNREACHABLE();
}

/**
 * NIST FIPS 204, Algorithm 17 (BitPack)
 * (for a = -gamma1 - 1, b = gamma1)
 */
void poly_pack_gamma1(const MlDsaPoly& p, BufferStuffer& stuffer, const MlDsaConstants& mode) {
   using Gamma1 = MlDsaConstants::MlDsaGamma1;
   switch(mode.gamma1()) {
      case Gamma1::ToThe17th:
         return poly_pack<Gamma1::ToThe17th - 1, Gamma1::ToThe17th>(p, stuffer);
      case Gamma1::ToThe19th:
         return poly_pack<Gamma1::ToThe19th - 1, Gamma1::ToThe19th>(p, stuffer);
   }

   BOTAN_ASSERT_UNREACHABLE();
}

/**
 * NIST FIPS 204, Algorithm 17 (BitPack)
 * (for a = -eta, b = eta)
 */
void poly_pack_eta(const MlDsaPoly& p, BufferStuffer& stuffer, const MlDsaConstants& mode) {
   using Eta = MlDsaConstants::MlDsaEta;
   switch(mode.eta()) {
      case Eta::_2:
         return poly_pack<Eta::_2, Eta::_2>(p, stuffer);
      case Eta::_4:
         return poly_pack<Eta::_4, Eta::_4>(p, stuffer);
   }

   BOTAN_ASSERT_UNREACHABLE();
}

/**
 * NIST FIPS 204, Algorithm 17 (BitPack)
 * (for a = -2^(d-1) - 1, b = 2^(d-1))
 */
void poly_pack_t0(const MlDsaPoly& p, BufferStuffer& stuffer) {
   constexpr auto TwoToTheDminus1 = 1 << (MlDsaConstants::D - 1);
   poly_pack<TwoToTheDminus1 - 1, TwoToTheDminus1>(p, stuffer);
}

/**
 * NIST FIPS 204, Algorithm 18 (SimpleBitUnpack)
 * (for a = 2^(bitlen(q-1)-d) - 1)
 */
void poly_unpack_t1(MlDsaPoly& p, BufferSlicer& slicer) {
   constexpr auto b = (1 << (bitlen(MlDsaConstants::Q - 1) - MlDsaConstants::D)) - 1;
   // The range of valid output coefficients [0, b] fully covers the encodeable
   // range. Hence, no range check is needed despite this being exposed to
   // potentially untrusted serialized public keys.
   static_assert(b >= 0 && is_power_of_2(static_cast<uint32_t>(b) + 1));
   poly_unpack<0, b>(p, slicer);
}

/**
 * NIST FIPS 204, Algorithm 19 (BitUnpack)
 * (for a = -gamma1 - 1, b = gamma1)
 */
template <typename ByteSourceT>
void poly_unpack_gamma1(MlDsaPoly& p, ByteSourceT& byte_source, const MlDsaConstants& mode) {
   using Gamma1 = MlDsaConstants::MlDsaGamma1;
   switch(mode.gamma1()) {
      case Gamma1::ToThe17th:
         return poly_unpack<Gamma1::ToThe17th - 1, Gamma1::ToThe17th>(p, byte_source);
      case Gamma1::ToThe19th:
         return poly_unpack<Gamma1::ToThe19th - 1, Gamma1::ToThe19th>(p, byte_source);
   }

   BOTAN_ASSERT_UNREACHABLE();
}

/**
 * NIST FIPS 204, Algorithm 19 (BitUnpack)
 * (for a = -eta, b = eta)
 */
void poly_unpack_eta(MlDsaPoly& p, BufferSlicer& slicer, const MlDsaConstants& mode, bool check_range = false) {
   using Eta = MlDsaConstants::MlDsaEta;
   switch(mode.eta()) {
      case Eta::_2:
         return poly_unpack<Eta::_2, Eta::_2>(p, slicer, check_range);
      case Eta::_4:
         return poly_unpack<Eta::_4, Eta::_4>(p, slicer, check_range);
   }

   BOTAN_ASSERT_UNREACHABLE();
}

/**
 * NIST FIPS 204, Algorithm 19 (BitUnpack)
 * (for a = -2^(d-1) - 1, b = 2^(d-1))
 */
void poly_unpack_t0(MlDsaPoly& p, BufferSlicer& slicer) {
   constexpr auto TwoToTheDminus1 = 1 << (MlDsaConstants::D - 1);
   poly_unpack<TwoToTheDminus1 - 1, TwoToTheDminus1>(p, slicer);
}

/**
 * NIST FIPS 204, Algorithm 20 (HintBitPack)
 */
void hint_pack(const MlDsaPolyVec& h, BufferStuffer& stuffer, const MlDsaConstants& mode) {
   BOTAN_ASSERT_NOMSG(h.size() == mode.k());
   BOTAN_DEBUG_ASSERT(h.ct_validate_value_range(0, 1));

   BufferStuffer bit_positions(stuffer.next(mode.omega()));
   BufferStuffer offsets(stuffer.next(mode.k()));

   uint8_t index = 0;
   for(const auto& p : h) {
      for(size_t i = 0; i < p.size(); ++i) {
         if(p[i] == 1) {
            bit_positions.append(static_cast<uint8_t>(i));
            ++index;
         }
      }
      offsets.append(index);
   }

   // Fill the remaining bit positions with zeros
   bit_positions.append(0, bit_positions.remaining_capacity());
}

/**
 * NIST FIPS 204, Algorithm 21 (HintBitUnpack)
 */
std::optional<MlDsaPolyVec> hint_unpack(BufferSlicer& slicer, const MlDsaConstants& mode) {
   BufferSlicer bit_positions(slicer.take(mode.omega()));
   BufferSlicer offsets(slicer.take(mode.k()));

   MlDsaPolyVec hint(mode.k());
   uint8_t index = 0;
   for(auto& p : hint) {
      const auto end_index = offsets.take_byte();

      // Check the bounds of the end index for this polynomial
      if(end_index < index || end_index > mode.omega()) {
         return std::nullopt;
      }

      const auto set_bits = bit_positions.take(end_index - index);

      // Check that the set bit positions are ordered (strong unforgeability)
      // TODO: explicitly add a test for this, Whycheproof perhaps?
      for(size_t i = 1; i < set_bits.size(); ++i) {
         if(set_bits[i] <= set_bits[i - 1]) {
            return std::nullopt;
         }
      }

      // Set the specified bits in the polynomial
      for(const auto i : set_bits) {
         p[i] = 1;
      }

      index = end_index;
   }

   // Check that the remaining bit positions are all zero (strong unforgeability)
   uint8_t sum = 0;
   for(const uint8_t b : bit_positions.take(bit_positions.remaining())) {
      sum |= b;
   }

   if(sum != 0) {
      return std::nullopt;
   }

   hint.declare_range(0, 1);
   return hint;
}

/**
 * NIST FIPS 204, Algorithm 6, lines 5-7 (ML-DSA.KeyGen_internal)
 *
 * We have to expose this independently to derive the public key from the
 * private key when loading a key pair from a serialized private key. This
 * is needed because of Botan's design decision to let the private key
 * class inherit from the public key class.
 *
 * TODO(Botan4): This should be refactored after PrivateKey does not inherit
 *               from PublicKey anymore.
 */
std::pair<MlDsaPolyVec, MlDsaPolyVec> compute_t1_and_t0(const MlDsaPolyMatNTT& A,
                                                        const MlDsaPolyVec& s1,
                                                        const MlDsaPolyVec& s2) {
   auto t_hat = A * ntt(s1.clone());
   t_hat.reduce();
   auto t = inverse_ntt(std::move(t_hat));
   t += s2;
   t.reduce();
   t.conditional_add_q();

   return ML_DSA_Algos::power2round(t);
}

}  // namespace

/**
 * NIST FIPS 204, Algorithm 22 (pkEncode)
 */
MlDsaSerializedPublicKey encode_public_key(StrongSpan<const MlDsaSeedRho> rho,
                                           const MlDsaPolyVec& t1,
                                           const MlDsaConstants& mode) {
   MlDsaSerializedPublicKey pk(mode.public_key_bytes());
   BufferStuffer stuffer(pk);

   stuffer.append(rho);
   for(const auto& p : t1) {
      poly_pack_t1(p, stuffer);
   }

   BOTAN_ASSERT_NOMSG(stuffer.full());
   return pk;
}

/**
 * NIST FIPS 204, Algorithm 23 (pkDecode)
 */
std::pair<MlDsaSeedRho, MlDsaPolyVec> decode_public_key(StrongSpan<const MlDsaSerializedPublicKey> pk,
                                                        const MlDsaConstants& mode) {
   if(pk.size() != mode.public_key_bytes()) {
      throw Decoding_Error("Dilithium: Invalid public key length");
   }

   BufferSlicer slicer(pk);
   auto rho = slicer.copy<MlDsaSeedRho>(MlDsaConstants::SEED_RHO_BYTES);

   MlDsaPolyVec t1(mode.k());
   for(auto& p : t1) {
      poly_unpack_t1(p, slicer);
   }
   BOTAN_ASSERT_NOMSG(slicer.empty());

   return {std::move(rho), std::move(t1)};
}

/**
 * NIST FIPS 204, Algorithm 24 (skEncode)
 */
MlDsaSerializedPrivateKey encode_keypair(const MlDsaInternalKeypair& keypair) {
   const auto& [pk, sk] = keypair;
   BOTAN_ASSERT_NONNULL(pk);
   BOTAN_ASSERT_NONNULL(sk);
   const auto& mode = sk->mode();
   const auto scope = CT::scoped_poison(*sk);

   MlDsaSerializedPrivateKey serialization(mode.private_key_bytes());
   BufferStuffer stuffer(serialization);

   stuffer.append(pk->rho());
   stuffer.append(sk->signing_seed());
   stuffer.append(pk->tr());

   for(const auto& p : sk->s1()) {
      poly_pack_eta(p, stuffer, mode);
   }

   for(const auto& p : sk->s2()) {
      poly_pack_eta(p, stuffer, mode);
   }

   for(const auto& p : sk->t0()) {
      poly_pack_t0(p, stuffer);
   }

   BOTAN_ASSERT_NOMSG(stuffer.full());
   CT::unpoison(serialization);

   return serialization;
}

/**
 * NIST FIPS 204, Algorithm 25 (skDecode)
 *
 * Because Botan's Private_Key class inherits from Public_Key, we have to
 * derive the public key from the private key here.
 *
 * TODO(Botan4): This should be refactored after PrivateKey does not inherit
 *               from PublicKey anymore.
 */
MlDsaInternalKeypair decode_keypair(StrongSpan<const MlDsaSerializedPrivateKey> sk, MlDsaConstants mode) {
   const auto scope = CT::scoped_poison(sk);

   if(sk.size() != mode.private_key_bytes()) {
      throw Decoding_Error("invalid size for expanded ML-DSA (or Dilithium) private key");
   }

   BufferSlicer slicer(sk);

   auto rho = slicer.copy<MlDsaSeedRho>(MlDsaConstants::SEED_RHO_BYTES);
   auto K = slicer.copy<MlDsaSigningSeedK>(MlDsaConstants::SEED_SIGNING_KEY_BYTES);
   const auto tr = slicer.copy<MlDsaHashedPublicKey>(mode.public_key_hash_bytes());

   MlDsaPolyVec s1(mode.l());
   for(auto& p : s1) {
      poly_unpack_eta(p, slicer, mode, true /* check decoded value range */);
   }

   MlDsaPolyVec s2(mode.k());
   for(auto& p : s2) {
      poly_unpack_eta(p, slicer, mode, true /* check decoded value range */);
   }

   MlDsaPolyVec t0(mode.k());
   for(auto& p : t0) {
      poly_unpack_t0(p, slicer);
   }

   BOTAN_ASSERT_NOMSG(slicer.empty());

   // Currently, Botan's Private_Key class inherits from Public_Key, forcing us
   // to derive the public key from the private key here.
   // TODO(Botan4): Reconsider once PrivateKey/PublicKey issue is tackled.

   CT::unpoison(rho);  // rho is public (used in rejection sampling of matrix A)

   const auto A = expand_A(rho, mode);
   auto [t1, t0_recomputed] = compute_t1_and_t0(A, s1, s2);

   CT::unpoison(t1);  // part of the public key

   MlDsaInternalKeypair keypair{
      std::make_shared<ML_DSA_PublicKeyInternal>(mode, std::move(rho), std::move(t1)),
      std::make_shared<ML_DSA_PrivateKeyInternal>(std::move(mode),
                                                  std::nullopt,  // decoding cannot recover the private seed
                                                  std::move(K),
                                                  std::move(s1),
                                                  std::move(s2),
                                                  std::move(t0)),
   };

   CT::unpoison(tr);  // hash of the public key

   if(keypair.first->tr() != tr) {
      throw Decoding_Error("Calculated dilithium public key hash does not match the one stored in the private key");
   }

   CT::unpoison(*keypair.second);

   // t0 is fully determined by (rho, s1, s2), so the encoded value must agree
   CT::unpoison(t0_recomputed);
   if(!std::ranges::equal(keypair.second->t0().coefficients(), t0_recomputed.coefficients())) {
      throw Decoding_Error("Decoded dilithium private key t0 does not match the value derived from s1 and s2");
   }

   return keypair;
}

/**
 * NIST FIPS 204, Algorithm 26 (sigEncode)
 */
MlDsaSerializedSignature encode_signature(StrongSpan<const MlDsaCommitmentHash> c,
                                          const MlDsaPolyVec& response,
                                          const MlDsaPolyVec& hint,
                                          const MlDsaConstants& mode) {
   MlDsaSerializedSignature sig(mode.signature_bytes());
   BufferStuffer stuffer(sig);

   stuffer.append(c);
   for(const auto& p : response) {
      poly_pack_gamma1(p, stuffer, mode);
   }
   hint_pack(hint, stuffer, mode);

   return sig;
}

/**
 * NIST FIPS 204, Algorithm 27 (sigDecode)
 */
std::optional<std::tuple<MlDsaCommitmentHash, MlDsaPolyVec, MlDsaPolyVec>> decode_signature(
   StrongSpan<const MlDsaSerializedSignature> sig, const MlDsaConstants& mode) {
   BufferSlicer slicer(sig);
   BOTAN_ASSERT_NOMSG(slicer.remaining() == mode.signature_bytes());

   auto commitment_hash = slicer.copy<MlDsaCommitmentHash>(mode.commitment_hash_full_bytes());

   MlDsaPolyVec response(mode.l());
   for(auto& p : response) {
      poly_unpack_gamma1(p, slicer, mode);
   }
   BOTAN_ASSERT_NOMSG(slicer.remaining() == size_t(mode.omega()) + mode.k());

   auto hint = hint_unpack(slicer, mode);
   BOTAN_ASSERT_NOMSG(slicer.empty());
   if(!hint.has_value()) {
      return std::nullopt;
   }

   return std::make_tuple(std::move(commitment_hash), std::move(response), std::move(hint.value()));
}

/**
 * NIST FIPS 204, Algorithm 28 (w1Encode)
 */
MlDsaSerializedCommitment encode_commitment(const MlDsaPolyVec& w1, const MlDsaConstants& mode) {
   MlDsaSerializedCommitment commitment(mode.serialized_commitment_bytes());
   BufferStuffer stuffer(commitment);

   for(const auto& p : w1) {
      poly_pack_w1(p, stuffer, mode);
   }

   return commitment;
}

/**
 * NIST FIPS 204, Algorithm 29 (SampleInBall)
 */
MlDsaPoly sample_in_ball(StrongSpan<const MlDsaCommitmentHash> seed, const MlDsaConstants& mode) {
   // This generator resembles the while loop in the spec.
   auto xof = mode.symmetric_primitives().H(seed);
   auto bounded_xof = Bounded_XOF<MlDsaConstants::SAMPLE_IN_BALL_XOF_BOUND + 8>(*xof);

   MlDsaPoly c;
   uint64_t signs = load_le(bounded_xof.next<8>());
   for(size_t i = c.size() - mode.tau(); i < c.size(); ++i) {
      const auto j = bounded_xof.next_byte([i](uint8_t byte) { return byte <= i; });
      c[i] = c[j];
      c[j] = 1 - 2 * (signs & 1);
      signs >>= 1;
   }

   c.declare_range(-1, 1);
   BOTAN_DEBUG_ASSERT(c.hamming_weight() == mode.tau());

   return c;
}

namespace {

/**
 * NIST FIPS 204, Algorithm 30 (RejNTTPoly)
 */
void sample_ntt_uniform(StrongSpan<const MlDsaSeedRho> rho,
                        MlDsaPolyNTT& p,
                        uint16_t nonce,
                        const MlDsaConstants& mode) {
   /**
    * A generator that returns the next coefficient sampled from the XOF,
    * according to: NIST FIPS 204, Algorithm 14 (CoeffFromThreeBytes).
    */
   auto xof = mode.symmetric_primitives().H(rho, nonce);
   auto bounded_xof = Bounded_XOF<MlDsaConstants::SAMPLE_NTT_POLY_FROM_XOF_BOUND>(*xof);

   for(auto& coeff : p) {
      coeff =
         bounded_xof.next<3>([](const auto bytes) { return make_uint32(0, bytes[2], bytes[1], bytes[0]) & 0x7FFFFF; },
                             [](const uint32_t z) { return z < MlDsaConstants::Q; });
   }

   p.declare_range(0, MlDsaConstants::Q - 1);
}

/**
 * As above, but sampling from a pre-squeezed XOF output buffer. Returns
 * false if the buffer did not contain enough accepted candidates.
 */
bool sample_ntt_uniform_from_buffer(MlDsaPolyNTT& p, std::span<const uint8_t> buf) {
   size_t pos = 0;

   for(auto& coeff : p) {
      while(true) {
         if(pos + 3 > buf.size()) {
            return false;
         }
         const uint32_t z = make_uint32(0, buf[pos + 2], buf[pos + 1], buf[pos]) & 0x7FFFFF;
         pos += 3;
         if(z < MlDsaConstants::Q) {
            coeff = static_cast<int32_t>(z);
            break;
         }
      }
   }

   p.declare_range(0, MlDsaConstants::Q - 1);
   return true;
}

/**
 * NIST FIPS 204, Algorithm 15 (CoeffFromHalfByte)
 *
 * The coefficient is returned in two's complement, since CT::Option can only
 * select between unsigned integers.
 *
 * Magic numbers for (b mod 5) are taken from the reference implementation.
 */
template <MlDsaConstants::MlDsaEta eta>
CT::Option<uint32_t> coeff_from_halfbyte(uint32_t b) {
   BOTAN_DEBUG_ASSERT(b < 16);

   if constexpr(eta == MlDsaConstants::MlDsaEta::_2) {
      const auto accepted = CT::Mask<uint32_t>::is_lt(b, 15).as_choice();
      b = b - (205 * b >> 10) * 5;  // b = b mod 5
      return {2 - b, accepted};
   } else {
      static_assert(eta == MlDsaConstants::MlDsaEta::_4);
      const auto accepted = CT::Mask<uint32_t>::is_lt(b, 9).as_choice();
      return {4 - b, accepted};
   }
}

/**
 * Appends the two half-byte candidates in @p byte to the first @p count
 * coefficients of @p p, if they are accepted. Returns true once p is complete.
 *
 * Acceptance is unpredictable, so instead of branching on it a rejected
 * candidate is written as zero and then overwritten by the next one.
 */
template <MlDsaConstants::MlDsaEta eta>
bool append_eta_candidates(MlDsaPoly& p, size_t& count, uint8_t byte) {
   for(const uint8_t b : {static_cast<uint8_t>(byte & 0x0F), static_cast<uint8_t>(byte >> 4)}) {
      const auto coeff = coeff_from_halfbyte<eta>(b);
      p[count] = static_cast<int32_t>(coeff.value_or(0));
      // This reveals which candidates are accepted, but not their values
      count += static_cast<size_t>(coeff.has_value().as_bool());
      if(count == p.size()) {
         return true;
      }
   }

   return false;
}

template <MlDsaConstants::MlDsaEta eta>
void sample_uniform_eta(MlDsaPoly& p, Botan::XOF& xof) {
   Bounded_XOF<MlDsaConstants::SAMPLE_POLY_FROM_XOF_BOUND> bounded_xof(xof);

   size_t count = 0;
   while(!append_eta_candidates<eta>(p, count, bounded_xof.next_byte())) {}
}

/**
 * As above, but sampling from a pre-squeezed XOF output buffer. Returns
 * false if the buffer did not contain enough accepted candidates.
 */
template <MlDsaConstants::MlDsaEta eta>
bool sample_uniform_eta_from_buffer(MlDsaPoly& p, std::span<const uint8_t> buf) {
   size_t count = 0;
   for(const uint8_t byte : buf) {
      if(append_eta_candidates<eta>(p, count, byte)) {
         return true;
      }
   }

   return false;
}

/**
 * NIST FIPS 204, Algorithm 31 (RejBoundedPoly)
 */
void sample_uniform_eta(StrongSpan<const MlDsaSeedRhoPrime> rhoprime,
                        MlDsaPoly& p,
                        uint16_t nonce,
                        const MlDsaConstants& mode) {
   using Eta = MlDsaConstants::MlDsaEta;

   auto xof = mode.symmetric_primitives().H(rhoprime, nonce);
   switch(mode.eta()) {
      case Eta::_2:
         sample_uniform_eta<Eta::_2>(p, *xof);
         break;
      case Eta::_4:
         sample_uniform_eta<Eta::_4>(p, *xof);
         break;
   }

   // Rejection sampling is done. Secret polynomial can be repoisoned.
   CT::poison(p);

   p.declare_range(-static_cast<int32_t>(mode.eta()), mode.eta());
}

}  // namespace

/**
 * NIST FIPS 204, Algorithm 6 (ML-DSA.KeyGen_internal)
 *
 * Lines 5-7 are extracted into a separate function, see above. The key
 * encoding is deferred until the user explicitly invokes the encoding.
 */
MlDsaInternalKeypair expand_keypair(MlDsaSeedRandomness xi, MlDsaConstants mode) {
   if(xi.size() != MlDsaConstants::SEED_RANDOMNESS_BYTES) {
      throw Decoding_Error("Invalid ML-DSA seed size");
   }
   const auto& sympriv = mode.symmetric_primitives();
   CT::poison(xi);

   auto [rho, rhoprime, K] = sympriv.H(xi);
   CT::unpoison(rho);  // rho is public (seed for the public matrix A)

   const auto A = ML_DSA_Algos::expand_A(rho, mode);
   auto [s1, s2] = ML_DSA_Algos::expand_s(rhoprime, mode);
   auto [t1, t0] = ML_DSA_Algos::compute_t1_and_t0(A, s1, s2);

   CT::unpoison(t1);  // part of the public key

   MlDsaInternalKeypair keypair{
      std::make_shared<ML_DSA_PublicKeyInternal>(mode, std::move(rho), std::move(t1)),
      std::make_shared<ML_DSA_PrivateKeyInternal>(
         std::move(mode), std::move(xi), std::move(K), std::move(s1), std::move(s2), std::move(t0)),
   };

   CT::unpoison(*keypair.second);

   return keypair;
}

/**
 * NIST FIPS 204, Algorithm 32 (ExpandA)
 *
 * Note that the actual concatenation of rho, s and r is done downstream
 * in the sampling function.
 */
MlDsaPolyMatNTT expand_A(StrongSpan<const MlDsaSeedRho> rho, const MlDsaConstants& mode) {
   MlDsaPolyMatNTT A(mode.k(), mode.l());

   // Pre-squeeze the XOFs of all matrix entries at once, sized so that the
   // rejection sampling loop practically never needs more (280 candidates
   // for 256 coefficients, each accepted with probability Q/2^23 ~ 0.999).
   // Lanes that do run out fall back to the incremental sampling above.
   constexpr size_t buffered_bytes = 5 * 168;  // 5 SHAKE-128 blocks

   const size_t lanes = static_cast<size_t>(mode.k()) * mode.l();
   std::vector<uint8_t> buffer(lanes * buffered_bytes);
   std::vector<uint16_t> nonces;
   std::vector<std::span<uint8_t>> outputs;
   nonces.reserve(lanes);
   outputs.reserve(lanes);

   for(uint8_t r = 0; r < mode.k(); ++r) {
      for(uint8_t s = 0; s < mode.l(); ++s) {
         nonces.push_back(load_le(std::array{s, r}));
         outputs.push_back(std::span(buffer).subspan(outputs.size() * buffered_bytes, buffered_bytes));
      }
   }

   mode.symmetric_primitives().H_batch(outputs, rho, nonces);

   size_t lane = 0;
   for(uint8_t r = 0; r < mode.k(); ++r) {
      for(uint8_t s = 0; s < mode.l(); ++s, ++lane) {
         if(!sample_ntt_uniform_from_buffer(A[r][s], outputs[lane])) {
            sample_ntt_uniform(rho, A[r][s], nonces[lane], mode);
         }
      }
   }

   return A;
}

/**
 * NIST FIPS 204, Algorithm 33 (ExpandS)
 */
std::pair<MlDsaPolyVec, MlDsaPolyVec> expand_s(StrongSpan<const MlDsaSeedRhoPrime> rhoprime,
                                               const MlDsaConstants& mode) {
   using Eta = MlDsaConstants::MlDsaEta;

   auto result = std::make_pair(MlDsaPolyVec(mode.l()), MlDsaPolyVec(mode.k()));
   auto& [s1, s2] = result;

   // Pre-squeeze the XOFs of all polynomials at once, sized so that the
   // rejection sampling loop practically never needs more. The 544 half-byte
   // candidates are accepted with probability 15/16 for eta = 2 and 9/16 for
   // eta = 4, so 256 coefficients are exceeded by 4 sigma even for eta = 4.
   // Lanes that do run out fall back to incremental sampling.
   constexpr size_t buffered_bytes = 2 * 136;  // SHAKE-256 blocks

   const size_t lanes = static_cast<size_t>(mode.l()) + mode.k();
   secure_vector<uint8_t> buffer(lanes * buffered_bytes);
   std::vector<uint16_t> nonces(lanes);
   std::vector<std::span<uint8_t>> outputs(lanes);

   for(size_t i = 0; i < lanes; ++i) {
      nonces[i] = static_cast<uint16_t>(i);
      outputs[i] = std::span(buffer).subspan(i * buffered_bytes, buffered_bytes);
   }

   mode.symmetric_primitives().H_batch(outputs, rhoprime, nonces);

   uint16_t nonce = 0;
   auto sample = [&](MlDsaPoly& p) {
      const bool sampled = [&] {
         switch(mode.eta()) {
            case Eta::_2:
               return sample_uniform_eta_from_buffer<Eta::_2>(p, outputs[nonce]);
            case Eta::_4:
               return sample_uniform_eta_from_buffer<Eta::_4>(p, outputs[nonce]);
         }
         BOTAN_ASSERT_UNREACHABLE();
      }();

      if(sampled) {
         // Rejection sampling is done. Secret polynomial can be repoisoned.
         CT::poison(p);
         p.declare_range(-static_cast<int32_t>(mode.eta()), mode.eta());
      } else {
         sample_uniform_eta(rhoprime, p, nonce, mode);
      }

      ++nonce;
   };

   for(auto& p : s1) {
      sample(p);
   }

   for(auto& p : s2) {
      sample(p);
   }

   return result;
}

namespace {

size_t expand_mask_poly_bytes(const MlDsaConstants& mode) {
   using Gamma1 = MlDsaConstants::MlDsaGamma1;

   // Unlike the expansions of A and s1/s2 this does not use rejection
   // sampling, so the XOF output length per polynomial is fixed
   return (mode.gamma1() == Gamma1::ToThe17th) ? (32 * 18) : (32 * 20);
}

}  // namespace

Mask_Expander::Mask_Expander(StrongSpan<const MlDsaSeedRhoPrime> rhoprime, const MlDsaConstants& mode) :
      m_xof(mode.symmetric_primitives().H_batch_context(rhoprime, expand_mask_poly_bytes(mode))),
      m_buffer(mode.l() * expand_mask_poly_bytes(mode)),
      m_nonces(mode.l()),
      m_outputs(mode.l()) {
   const size_t poly_bytes = expand_mask_poly_bytes(mode);
   for(size_t i = 0; i < m_outputs.size(); ++i) {
      m_outputs[i] = std::span(m_buffer).subspan(i * poly_bytes, poly_bytes);
   }
}

Mask_Expander::~Mask_Expander() = default;

MlDsaPolyVec Mask_Expander::expand_mask(uint16_t nonce, const MlDsaConstants& mode) {
   MlDsaPolyVec s(mode.l());
   BOTAN_ASSERT_NOMSG(s.size() == m_outputs.size());

   for(size_t i = 0; i < m_nonces.size(); ++i) {
      m_nonces[i] = static_cast<uint16_t>(nonce + i);
   }

   m_xof->output(m_outputs, m_nonces);

   size_t lane = 0;
   for(auto& p : s) {
      BufferSlicer slicer(m_outputs[lane++]);
      poly_unpack_gamma1(p, slicer, mode);
   }
   return s;
}

/**
 * NIST FIPS 204, Algorithm 35 (Power2Round)
 *
 * In contrast to the spec, this function takes a polynomial vector and
 * performs the power2round operation on each coefficient in the vector.
 * The actual Algorithm 35 as specified is actually just the inner lambda.
 */
std::pair<MlDsaPolyVec, MlDsaPolyVec> power2round(const MlDsaPolyVec& vec) {
   vec.require_range(0, MlDsaConstants::Q - 1, "Power2Round input");

   // This procedure is taken verbatim from Dilithium's reference implementation.
   const auto power2round = [d = MlDsaConstants::D](int32_t r) -> std::pair<int32_t, int32_t> {
      const int32_t r1 = (r + (1 << (d - 1)) - 1) >> d;
      const int32_t r0 = r - (r1 << d);
      return {r1, r0};
   };

   auto result = std::make_pair(MlDsaPolyVec(vec.size()), MlDsaPolyVec(vec.size()));

   for(size_t i = 0; i < vec.size(); ++i) {
      for(size_t j = 0; j < vec[i].size(); ++j) {
         std::tie(result.first[i][j], result.second[i][j]) = power2round(vec[i][j]);
      }
   }

   constexpr int32_t half = 1 << (MlDsaConstants::D - 1);
   result.first.declare_range(0, (MlDsaConstants::Q - 1) >> MlDsaConstants::D);
   result.second.declare_range(-half + 1, half);

   return result;
}

namespace {

/**
 * NIST FIPS 204, Algorithm 36 (Decompose)
 *
 * The implementation is adapted from the verbatim reference implementation using
 * the magic numbers that depend on the values of Q and gamma2 and ensure that
 * this operation is done in constant-time.
 */
template <MlDsaConstants::MlDsaGamma2 gamma2>
std::pair<int32_t, int32_t> decompose(int32_t r) {
   int32_t r1 = (r + 127) >> 7;

   if constexpr(gamma2 == MlDsaConstants::MlDsaGamma2::Qminus1DividedBy32) {
      r1 = (r1 * 1025 + (1 << 21)) >> 22;
      r1 &= 15;
   } else if constexpr(gamma2 == MlDsaConstants::MlDsaGamma2::Qminus1DividedBy88) {
      r1 = (r1 * 11275 + (1 << 23)) >> 24;
      r1 = is_negative_mask(43 - r1).if_not_set_return(r1);
   }

   int32_t r0 = r - r1 * 2 * gamma2;

   // reduce r0 mod q
   r0 -= is_negative_mask((MlDsaConstants::Q - 1) / 2 - r0).if_set_return(MlDsaConstants::Q);

   return {r1, r0};
}

/**
 * This is templated on all possible values of gamma2 to allow for compile-time
 * optimization given the statically known value of gamma2.
 */
template <MlDsaConstants::MlDsaGamma2 gamma2>
std::pair<MlDsaPolyVec, MlDsaPolyVec> decompose_all_coefficients(const MlDsaPolyVec& vec) {
   vec.require_range(0, MlDsaConstants::Q - 1, "Decompose input");

   auto result = std::make_pair(MlDsaPolyVec(vec.size()), MlDsaPolyVec(vec.size()));

   for(size_t i = 0; i < vec.size(); ++i) {
      for(size_t j = 0; j < vec[i].size(); ++j) {
         std::tie(result.first[i][j], result.second[i][j]) = decompose<gamma2>(vec[i][j]);
      }
   }

   constexpr auto g2 = static_cast<int32_t>(gamma2);
   result.first.declare_range(0, (MlDsaConstants::Q - 1) / (2 * g2) - 1);
   result.second.declare_range(-g2, g2);

   return result;
}

}  // namespace

/**
 * NIST FIPS 204, Algorithm 36 (Decompose) on a polynomial vector
 *
 * Algorithms 37 (HighBits) and 38 (LowBits) are not implemented explicitly,
 * simply use the first (HighBits) and second (LowBits) element of the result.
 */
std::pair<MlDsaPolyVec, MlDsaPolyVec> decompose(const MlDsaPolyVec& vec, const MlDsaConstants& mode) {
   using Gamma2 = MlDsaConstants::MlDsaGamma2;
   switch(mode.gamma2()) {
      case Gamma2::Qminus1DividedBy32:
         return decompose_all_coefficients<Gamma2::Qminus1DividedBy32>(vec);
         break;
      case Gamma2::Qminus1DividedBy88:
         return decompose_all_coefficients<Gamma2::Qminus1DividedBy88>(vec);
         break;
   }

   BOTAN_ASSERT_UNREACHABLE();
}

/**
 * NIST FIPS 204, Algorithm 39 (MakeHint)
 *
 * MakeHint is specified per value in FIPS 204. This implements the algorithm
 * for the entire polynomial vector. The specified algorithm is equivalent to
 * the inner lambda.
 *
 * TODO: This is taken from the reference implementation. We should implement it
 *       as specified in the spec, and see if that has any performance impact.
 */
MlDsaPolyVec make_hint(const MlDsaPolyVec& z, const MlDsaPolyVec& r, const MlDsaConstants& mode) {
   BOTAN_DEBUG_ASSERT(z.size() == r.size());
   z.require_range(0, MlDsaConstants::Q - 1, "MakeHint input");

   const auto make_hint = [gamma2 = uint32_t(mode.gamma2()),
                           q_gamma2 = static_cast<uint32_t>(MlDsaConstants::Q) - uint32_t(mode.gamma2())](
                             int32_t c0, int32_t c1) -> CT::Choice {
      BOTAN_DEBUG_ASSERT(c0 >= 0);
      BOTAN_DEBUG_ASSERT(c1 >= 0);

      const uint32_t pc0 = static_cast<uint32_t>(c0);
      const uint32_t pc1 = static_cast<uint32_t>(c1);

      return (CT::Mask<uint32_t>::is_gt(pc0, gamma2) & CT::Mask<uint32_t>::is_lte(pc0, q_gamma2) &
              ~(CT::Mask<uint32_t>::is_equal(pc0, q_gamma2) & CT::Mask<uint32_t>::is_zero(pc1)))
         .as_choice();
   };

   MlDsaPolyVec hint(r.size());

   for(size_t i = 0; i < r.size(); ++i) {
      for(size_t j = 0; j < r[i].size(); ++j) {
         hint[i][j] = static_cast<int>(make_hint(z[i][j], r[i][j]).as_bool());
      }
   }

   hint.declare_range(0, 1);

   return hint;
}

namespace {

/**
 * This is templated on all possible values of gamma2 to allow for compile-time
 * optimization given the statically known value of gamma2.
 */
template <MlDsaConstants::MlDsaGamma2 gamma2>
void use_hint_on_coefficients(const MlDsaPolyVec& hints, MlDsaPolyVec& vec) {
   constexpr auto m = (MlDsaConstants::Q - 1) / (2 * gamma2);

   auto modulo_m = [](int32_t r1) -> int32_t {
      BOTAN_DEBUG_ASSERT(r1 >= -static_cast<decltype(r1)>(m) && r1 <= static_cast<decltype(r1)>(m));
      return (r1 + m) % m;
   };

   const auto use_hint = [&modulo_m](bool hint, int32_t r) -> int32_t {
      auto [r1, r0] = decompose<gamma2>(r);

      if(!hint) {
         return r1;
      }

      if(r0 > 0) {
         return modulo_m(r1 + 1);
      } else {
         return modulo_m(r1 - 1);
      }
   };

   for(size_t i = 0; i < vec.size(); ++i) {
      for(size_t j = 0; j < vec[i].size(); ++j) {
         vec[i][j] = use_hint(hints[i][j], vec[i][j]);
      }
   }
}

}  // namespace

/**
 * NIST FIPS 204, Algorithm 40 (UseHint)
 *
 * UseHint is specified per value in FIPS 204. This implements the algorithm
 * for the entire polynomial vector. The specified algorithm is equivalent to
 * the inner lambdas of 'use_hint_with_coefficients'.
 */
void use_hint(MlDsaPolyVec& vec, const MlDsaPolyVec& hints, const MlDsaConstants& mode) {
   BOTAN_DEBUG_ASSERT(hints.size() == vec.size());
   BOTAN_DEBUG_ASSERT(hints.ct_validate_value_range(0, 1));
   vec.require_range(0, MlDsaConstants::Q - 1, "UseHint input");

   using Gamma2 = MlDsaConstants::MlDsaGamma2;
   switch(mode.gamma2()) {
      case Gamma2::Qminus1DividedBy32:
         use_hint_on_coefficients<Gamma2::Qminus1DividedBy32>(hints, vec);
         break;
      case Gamma2::Qminus1DividedBy88:
         use_hint_on_coefficients<Gamma2::Qminus1DividedBy88>(hints, vec);
         break;
   }

   vec.declare_range(0, (MlDsaConstants::Q - 1) / static_cast<int32_t>(2 * mode.gamma2()) - 1);
}

bool infinity_norm_within_bound(const MlDsaPolyVec& vec, size_t bound) {
   BOTAN_DEBUG_ASSERT(bound <= (MlDsaConstants::Q - 1) / 8);

   // Beyond this, a coefficient's centralized representative could be within the
   // bound even though its absolute value is not.
   const auto max_abs = MlDsaConstants::Q - static_cast<int32_t>(bound);
   vec.require_range(-max_abs, max_abs, "ML-DSA infinity norm input");

   // It is ok to leak which coefficient violates the bound as the probability
   // for each coefficient is independent of secret data but we must not leak
   // the sign of the centralized representative.
   for(const auto& p : vec) {
      for(const auto c : p) {
         const auto abs_c = c - is_negative_mask(c).if_set_return(2 * c);
         if(CT::driveby_unpoison(abs_c >= bound)) {
            return false;
         }
      }
   }

   return true;
}

}  // namespace Botan::ML_DSA_Algos
