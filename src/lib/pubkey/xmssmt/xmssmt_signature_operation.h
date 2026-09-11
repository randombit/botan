/*
 * XMSS^MT Signature Operation
 * (C) 2026 Johannes Roth - MTG AG
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#ifndef BOTAN_XMSSMT_SIGNATURE_OPERATION_H_
#define BOTAN_XMSSMT_SIGNATURE_OPERATION_H_

#include <botan/pk_ops.h>
#include <botan/xmssmt.h>
#include <botan/internal/xmss_address.h>
#include <botan/internal/xmss_hash.h>
#include <botan/internal/xmss_wots.h>
#include <botan/internal/xmssmt_signature.h>
#include <botan/internal/xmssmt_verification_operation.h>

namespace Botan {

/**
 * Signature generation operation for Extended Hash-Based Signatures (XMSS^MT) as
 * defined in:
 *
 * [1] XMSS: Extended Hash-Based Signatures,
 *     Request for Comments: 8391
 *     Release: May 2018.
 *     https://datatracker.ietf.org/doc/rfc8391/
 **/
class XMSSMT_Signature_Operation final : public virtual PK_Ops::Signature {
   public:
      explicit XMSSMT_Signature_Operation(const XMSSMT_PrivateKey& private_key);

      /**
       * Creates an XMSS^MT signature for the message provided through call to
       * update().
       *
       * @return serialized XMSS^MT signature.
       **/
      std::vector<uint8_t> sign(RandomNumberGenerator& rng) override;

      void update(std::span<const uint8_t> input) override;

      size_t signature_length() const override;

      AlgorithmIdentifier algorithm_identifier() const override;

      std::string hash_function() const override { return m_hash.hash_function(); }

   private:
      XMSSMT_PrivateKey m_priv_key;
      XMSS_Hash m_hash;
      // Checks each signature before it is released
      XMSSMT_Verification_Operation m_verifier;
      std::vector<uint8_t> m_msg_buffer;
};

}  // namespace Botan

#endif
