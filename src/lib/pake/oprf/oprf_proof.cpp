/*
* The discrete logarithm equivalence proof of RFC 9497 section 2.2
* (C) 2026 CB Farrell
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/oprf_internal.h>

#include <botan/assert.h>
#include <botan/exceptn.h>
#include <botan/rng.h>

namespace Botan::OPRF {

namespace {

std::vector<uint8_t> to_bytes(std::string_view s) {
   return std::vector<uint8_t>(s.begin(), s.end());
}

void append(std::vector<uint8_t>& out, std::span<const uint8_t> bytes) {
   out.insert(out.end(), bytes.begin(), bytes.end());
}

struct Composites {
      EC_AffinePoint m;
      EC_AffinePoint z;
};

/**
* ComputeCompositesFast when k is given (Z = k * M), ComputeComposites otherwise
* (Z = sum of d_i * D_i), RFC 9497 section 2.2.1
*/
Composites compute_composites(const Context& ctx,
                              const EC_Scalar* k,
                              const EC_AffinePoint& b,
                              std::span<const EC_AffinePoint> c,
                              std::span<const EC_AffinePoint> d,
                              RandomNumberGenerator& rng) {
   const auto& group = ctx.suite().group();

   const auto bm = b.serialize_compressed();
   std::vector<uint8_t> seed_transcript;
   append_length_prefixed(seed_transcript, bm);
   append_length_prefixed(seed_transcript, ctx.seed_dst());
   const auto seed = ctx.hash(seed_transcript);

   auto m = EC_AffinePoint::identity(group);
   auto z = EC_AffinePoint::identity(group);

   for(size_t i = 0; i != c.size(); ++i) {
      const auto ci = c[i].serialize_compressed();
      const auto di = d[i].serialize_compressed();

      std::vector<uint8_t> composite_transcript;
      append_length_prefixed(composite_transcript, seed);
      composite_transcript.push_back(static_cast<uint8_t>(i >> 8));
      composite_transcript.push_back(static_cast<uint8_t>(i & 0xFF));
      append_length_prefixed(composite_transcript, ci);
      append_length_prefixed(composite_transcript, di);
      append(composite_transcript, to_bytes("Composite"));

      const auto di_scalar = ctx.hash_to_scalar(composite_transcript);
      m = c[i].mul(di_scalar, rng).add(m);
      if(k == nullptr) {
         z = d[i].mul(di_scalar, rng).add(z);
      }
   }

   if(k != nullptr) {
      z = m.mul(*k, rng);
   }

   return Composites{std::move(m), std::move(z)};
}

EC_Scalar challenge(const Context& ctx,
                    const EC_AffinePoint& b,
                    const EC_AffinePoint& m,
                    const EC_AffinePoint& z,
                    const EC_AffinePoint& t2,
                    const EC_AffinePoint& t3) {
   std::vector<uint8_t> transcript;
   append_length_prefixed(transcript, b.serialize_compressed());
   append_length_prefixed(transcript, m.serialize_compressed());
   append_length_prefixed(transcript, z.serialize_compressed());
   append_length_prefixed(transcript, t2.serialize_compressed());
   append_length_prefixed(transcript, t3.serialize_compressed());
   append(transcript, to_bytes("Challenge"));
   return ctx.hash_to_scalar(transcript);
}

}  // namespace

std::vector<uint8_t> generate_proof(const Context& ctx,
                                    const EC_Scalar& k,
                                    const EC_AffinePoint& a,
                                    const EC_AffinePoint& b,
                                    std::span<const EC_AffinePoint> c,
                                    std::span<const EC_AffinePoint> d,
                                    const EC_Scalar& r,
                                    RandomNumberGenerator& rng) {
   BOTAN_ARG_CHECK(c.size() == d.size() && !c.empty(), "Proof batch sizes differ or are empty");
   BOTAN_ARG_CHECK(c.size() < 65536, "Proof batch too large");

   const auto comp = compute_composites(ctx, &k, b, c, d, rng);

   const auto t2 = a.mul(r, rng);
   const auto t3 = comp.m.mul(r, rng);

   const auto ch = challenge(ctx, b, comp.m, comp.z, t2, t3);
   const auto s = r - ch * k;

   auto proof = ch.serialize();
   const auto s_bytes = s.serialize();
   proof.insert(proof.end(), s_bytes.begin(), s_bytes.end());
   return proof;
}

bool verify_proof(const Context& ctx,
                  const EC_AffinePoint& a,
                  const EC_AffinePoint& b,
                  std::span<const EC_AffinePoint> c,
                  std::span<const EC_AffinePoint> d,
                  std::span<const uint8_t> proof,
                  RandomNumberGenerator& rng) {
   BOTAN_ARG_CHECK(c.size() == d.size() && !c.empty(), "Proof batch sizes differ or are empty");

   const size_t ns = ctx.suite().scalar_size();
   if(proof.size() != 2 * ns) {
      return false;
   }

   const auto ch = EC_Scalar::deserialize(ctx.suite().group(), proof.first(ns));
   const auto s = EC_Scalar::deserialize(ctx.suite().group(), proof.subspan(ns));
   if(!ch || !s) {
      return false;
   }

   const auto comp = compute_composites(ctx, nullptr, b, c, d, rng);

   // t2 = s * A + c * B, t3 = s * M + c * Z
   const auto t2 = EC_AffinePoint::mul_px_qy(a, *s, b, *ch, rng);
   const auto t3 = EC_AffinePoint::mul_px_qy(comp.m, *s, comp.z, *ch, rng);
   if(!t2 || !t3) {
      return false;
   }

   const auto expected = challenge(ctx, b, comp.m, comp.z, *t2, *t3);
   return expected == *ch;
}

}  // namespace Botan::OPRF
