/*
 * SLH-DSA Hash Function Interface
 * (C) 2023 Jack Lloyd
 *     2023 Fabian Albert, René Meusel, Amos Treiber - Rohde & Schwarz Cybersecurity
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#ifndef BOTAN_SLH_DSA_HASH_H_
#define BOTAN_SLH_DSA_HASH_H_

#include <botan/assert.h>
#include <botan/hash.h>
#include <botan/mem_ops.h>
#include <botan/secmem.h>
#include <botan/sp_parameters.h>
#include <botan/internal/slh_dsa_address.h>
#include <botan/internal/slh_dsa_types.h>

namespace Botan {

class Hash_Engine;

/**
 * A collection of pseudorandom hash functions required for SLH-DSA
 * computations. See FIPS 205, Section 11.2.1 and 11.2.2.
 **/
class BOTAN_TEST_API Sphincs_Hash_Functions /* NOLINT(*-special-member-functions) */ {
   public:
      virtual ~Sphincs_Hash_Functions() = default;

      /**
       * Creates a Sphincs_Hash_Functions object instantiating the hash
       * functions used for the specified @p sphincs_params. The @p pub_seed is
       * used to seed the hash functions (possibly padded). This is pre-computed
       * and the respective state is copied on the further calls on H(seed) with
       * tweak_hash, i.e., T and PRF.
       */
      static std::unique_ptr<Sphincs_Hash_Functions> create(const Sphincs_Parameters& sphincs_params,
                                                            const SphincsPublicSeed& pub_seed);

      std::tuple<SphincsHashedMessage, XmssTreeIndexInLayer, TreeNodeIndex> H_msg(
         StrongSpan<const SphincsMessageRandomness> r,
         const SphincsTreeNode& root,
         const SphincsMessageInternal& message);

      /**
       * Using SK.PRF, the optional randomness, and a message, computes the message random R,
       * and the tree and leaf indices.
       *
       * @param out output location for the message hash
       * @param sk_prf SK.PRF
       * @param opt_rand optional randomness
       * @param msg message
       */
      virtual void PRF_msg(StrongSpan<SphincsMessageRandomness> out,
                           StrongSpan<const SphincsSecretPRF> sk_prf,
                           StrongSpan<const SphincsOptionalRandomness> opt_rand,
                           const SphincsMessageInternal& msg) = 0;

      template <typename... BufferTs>
      void T(std::span<uint8_t> out, const Sphincs_Address& address, const BufferTs&... in) {
         auto& hash = tweak_hash(address, (in.size() + ...));
         (hash.update(in), ...);
         // The hash is not necessarily truncated to the output length
         const auto digest = std::span(m_digest).first(hash.output_length());
         BOTAN_ASSERT_NOMSG(out.size() <= digest.size());
         hash.final(digest);
         copy_mem(out, digest.first(out.size()));
      }

      template <typename OutT = std::vector<uint8_t>, typename... BufferTs>
      OutT T(const Sphincs_Address& address, const BufferTs&... in) {
         OutT t(m_sphincs_params.n());
         T(t, address, in...);
         return t;
      }

      void PRF(StrongSpan<ForsLeafSecret> out, const SphincsSecretSeed& sk_seed, const Sphincs_Address& address) {
         T(out, address, sk_seed);
      }

      void PRF(StrongSpan<WotsNode> out, const SphincsSecretSeed& sk_seed, const Sphincs_Address& address) {
         T(out, address, sk_seed);
      }

      /**
      * Batched variant of T with a single input buffer per lane
      *
      * Computes outputs[i] = T(addresses[i], inputs[i]). All inputs must
      * have identical length. outputs[i] may alias inputs[i], as used for
      * stepping WOTS+ chains in place.
      */
      void T_batch(std::span<std::span<uint8_t>> outputs,
                   std::span<const Sphincs_Address> addresses,
                   std::span<std::span<const uint8_t>> inputs);

      /**
      * @return how many hashes of inputs of the given length T_batch
      * computes at once; a batch is best a multiple of this
      */
      size_t T_batch_lanes(size_t input_length);

      /**
      * Batched variant of PRF: outputs[i] = PRF(sk_seed, addresses[i])
      */
      void PRF_batch(std::span<std::span<uint8_t>> outputs,
                     const SphincsSecretSeed& sk_seed,
                     std::span<const Sphincs_Address> addresses);

      virtual std::string msg_hash_function_name() const = 0;

   protected:
      Sphincs_Hash_Functions(const Sphincs_Parameters& sphincs_params, const SphincsPublicSeed& pub_seed);

      /**
       * Prepare the underlying hash function for hashing any given input
       * depending on the expected input length.
       *
       * @param address       the SLH-DSA address of the hash to be tweaked
       * @param input_length  the input buffer length that will be processed
       *                      with the tweaked hash (typically N or 2*N)
       * @returns a reference to a Botan::HashFunction that is preconditioned
       *          with the given tweaking parameters.
       *
       * @note Callers are expected to finalize (i.e. reset) the returned
       *       HashFunction after use.
       */
      virtual HashFunction& tweak_hash(const Sphincs_Address& address, size_t input_length) = 0;

      /**
      * @return engine for batched tweaked hashing of inputs of the given length
      */
      virtual Hash_Engine& tweak_hash_engine(size_t input_length) = 0;

      /**
      * @return byte length of the address encoding used for tweaked hashing
      */
      virtual size_t address_encoding_len() const = 0;

      /**
      * Write the encodings of @p addresses used for tweaked hashing to @p out,
      * one after another, each address_encoding_len() bytes long
      */
      virtual void encode_addresses(std::span<uint8_t> out, std::span<const Sphincs_Address> addresses) const = 0;

      virtual std::vector<uint8_t> H_msg_digest(StrongSpan<const SphincsMessageRandomness> r,
                                                const SphincsTreeNode& root,
                                                const SphincsMessageInternal& message) = 0;

      const Sphincs_Parameters& m_sphincs_params;  // NOLINT(*non-private-member-variable*)
      const SphincsPublicSeed& m_pub_seed;         // NOLINT(*non-private-member-variable*)

   private:
      secure_vector<uint8_t> m_digest;

      // Scratch space for batched hashing
      std::vector<uint8_t> m_adrs_buf;
      std::vector<std::span<const uint8_t>> m_adrs_spans;
      std::vector<std::span<const uint8_t>> m_prf_inputs;
};

}  // namespace Botan

#endif
