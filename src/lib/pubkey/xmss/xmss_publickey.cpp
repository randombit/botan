/*
 * XMSS Public Key
 * An XMSS: Extended Hash-Based Signature public key.
 * The raw key format described in [1] is used. When embedded in a
 * SubjectPublicKeyInfo, the raw key is placed in the BIT STRING without
 * any further ASN.1 wrapping, as specified in [2].
 *
 * [1] XMSS: Extended Hash-Based Signatures,
 *     Request for Comments: 8391
 *     Release: May 2018.
 *     https://datatracker.ietf.org/doc/rfc8391/
 * [2] Use of the HSS and XMSS Hash-Based Signature Algorithms in
 *     Internet X.509 Public Key Infrastructure,
 *     Request for Comments: 9802
 *     https://datatracker.ietf.org/doc/rfc9802/
 *
 * (C) 2016,2017 Matthias Gierlings
 *
 * Botan is released under the Simplified BSD License (see license.txt)
 **/

#include <botan/xmss.h>

#include <botan/ber_dec.h>
#include <botan/pk_options.h>
#include <botan/rng.h>
#include <botan/internal/buffer_slicer.h>
#include <botan/internal/concat_util.h>
#include <botan/internal/loadstor.h>
#include <botan/internal/pk_options_impl.h>
#include <botan/internal/xmss_tools.h>
#include <botan/internal/xmss_verification_operation.h>

namespace Botan {

namespace {

XMSS_Parameters::xmss_algorithm_t deserialize_xmss_oid(std::span<const uint8_t> raw_key) {
   if(raw_key.size() < 4) {
      throw Decoding_Error("XMSS signature OID missing.");
   }

   // extract and convert algorithm id to enum type
   uint32_t raw_id = 0;
   for(size_t i = 0; i < 4; i++) {
      raw_id = ((raw_id << 8) | raw_key[i]);
   }

   return static_cast<XMSS_Parameters::xmss_algorithm_t>(raw_id);
}

std::vector<uint8_t> unwrap_octet_string(std::span<const uint8_t> key_bits) {
   std::vector<uint8_t> raw_key;
   BER_Decoder(key_bits, BER_Decoder::Limits::DER()).decode(raw_key, ASN1_Type::OctetString).verify_end();
   return raw_key;
}

/*
* RFC 9802 places the raw XMSS public key directly into the SubjectPublicKeyInfo
* BIT STRING. draft-vangeest-x509-hash-sigs, which earlier Botan versions and
* some other implementations followed, used a different OID and wrapped the raw
* key in an OCTET STRING. The OID therefore determines the encoding.
*/
std::vector<uint8_t> unwrap_public_key_bits(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits) {
   // The XMSS parameter set is carried in the key bits; no AlgorithmIdentifier parameters are defined
   if(!alg_id.parameters_are_empty()) {
      throw Decoding_Error("Unexpected parameters for XMSS public key");
   }

   const auto& oid = alg_id.oid();

   if(oid == OID::from_string("XMSS")) {
      return std::vector<uint8_t>(key_bits.begin(), key_bits.end());
   } else if(oid == OID::from_string("XMSS-draft-vangeest")) {
      return unwrap_octet_string(key_bits);
   } else if(oid.empty()) {
      // Without an OID either encoding is accepted, since public_key_bits() of
      // Botan versions before 3.15 returned the key wrapped in an OCTET STRING
      // TODO(Botan4) Accept only the raw key
      if(xmss_key_is_wrapped_in_octet_string(key_bits)) {
         return unwrap_octet_string(key_bits);
      }
      return std::vector<uint8_t>(key_bits.begin(), key_bits.end());
   } else {
      throw Decoding_Error("Unexpected AlgorithmIdentifier for XMSS public key");
   }
}

XMSS_Parameters parameters_from_raw_key(std::span<const uint8_t> raw_key) {
   const auto xmss_oid = deserialize_xmss_oid(raw_key);
   try {
      return XMSS_Parameters::from_id(xmss_oid);
   } catch(const Not_Implemented&) {
      throw Decoding_Error("Unknown XMSS algorithm id in encoded key");
   }
}

}  // namespace

class XMSS_PublicKey_Internal final {
   public:
      XMSS_PublicKey_Internal(const XMSS_Parameters& params,
                              secure_vector<uint8_t> root,
                              secure_vector<uint8_t> public_seed) :
            m_xmss_params(params),
            m_wots_params(m_xmss_params.wots_parameters()),
            m_root(std::move(root)),
            m_public_seed(std::move(public_seed)) {}

      const XMSS_Parameters& xmss_parameters() const { return m_xmss_params; }

      const XMSS_WOTS_Parameters& wots_parameters() const { return m_wots_params; }

      const secure_vector<uint8_t>& root() const { return m_root; }

      const secure_vector<uint8_t>& public_seed() const { return m_public_seed; }

      std::vector<uint8_t> raw_public_key_bits() const {
         return concat<std::vector<uint8_t>>(
            store_be(static_cast<uint32_t>(m_xmss_params.oid())), m_root, m_public_seed);
      }

   private:
      XMSS_Parameters m_xmss_params;
      XMSS_WOTS_Parameters m_wots_params;
      secure_vector<uint8_t> m_root;
      secure_vector<uint8_t> m_public_seed;
};

XMSS_PublicKey::XMSS_PublicKey(XMSS_Parameters::xmss_algorithm_t xmss_oid, RandomNumberGenerator& rng) {
   const auto params = XMSS_Parameters::from_id(xmss_oid);
   m_public_key = std::make_shared<XMSS_PublicKey_Internal>(
      params, secure_vector<uint8_t>(params.element_size()), rng.random_vec(params.element_size()));
}

XMSS_PublicKey::XMSS_PublicKey(std::span<const uint8_t> key_bits) : XMSS_PublicKey(AlgorithmIdentifier(), key_bits) {}

XMSS_PublicKey::XMSS_PublicKey(const AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits) :
      XMSS_PublicKey(alg_id, key_bits, Key_Encoding::PublicKey) {}

XMSS_PublicKey::XMSS_PublicKey(const AlgorithmIdentifier& alg_id,
                               std::span<const uint8_t> key_bits,
                               Key_Encoding encoding) {
   const auto raw_key = unwrap_public_key_bits(alg_id, key_bits);
   const auto params = parameters_from_raw_key(raw_key);

   if(encoding == Key_Encoding::PublicKey) {
      if(raw_key.size() != params._raw_public_key_size()) {
         throw Decoding_Error("Invalid XMSS public key size detected");
      }
   } else if(raw_key.size() != params._raw_private_key_size() &&
             raw_key.size() != params._raw_legacy_private_key_size()) {
      throw Decoding_Error("Invalid XMSS private key size");
   }

   BufferSlicer s(raw_key);
   s.skip(4 /* algorithm ID -- already consumed by `deserialize_xmss_oid()` */);

   auto root = s.copy_as_secure_vector(params.element_size());
   auto public_seed = s.copy_as_secure_vector(params.element_size());

   m_public_key = std::make_shared<XMSS_PublicKey_Internal>(params, std::move(root), std::move(public_seed));
}

XMSS_PublicKey::XMSS_PublicKey(XMSS_Parameters::xmss_algorithm_t xmss_oid,
                               secure_vector<uint8_t> root,
                               secure_vector<uint8_t> public_seed) {
   const auto params = XMSS_Parameters::from_id(xmss_oid);
   BOTAN_ARG_CHECK(root.size() == params.element_size(), "XMSS: unexpected byte length of root hash");
   BOTAN_ARG_CHECK(public_seed.size() == params.element_size(), "XMSS: unexpected byte length of public seed");
   m_public_key = std::make_shared<XMSS_PublicKey_Internal>(params, std::move(root), std::move(public_seed));
}

const secure_vector<uint8_t>& XMSS_PublicKey::public_seed() const {
   return m_public_key->public_seed();
}

const secure_vector<uint8_t>& XMSS_PublicKey::root() const {
   return m_public_key->root();
}

const XMSS_Parameters& XMSS_PublicKey::xmss_parameters() const {
   return m_public_key->xmss_parameters();
}

size_t XMSS_PublicKey::estimated_strength() const {
   return xmss_parameters().estimated_strength();
}

size_t XMSS_PublicKey::key_length() const {
   return xmss_parameters().estimated_strength();
}

bool XMSS_PublicKey::check_key(RandomNumberGenerator& /*rng*/, bool /*strong*/) const {
   // The public key consists of (OID, root hash, public seed). The OID is
   // validated and the byte lengths of root and public_seed are verified
   // against the parameter set during deserialization. These are opaque
   // hash outputs with no further structural invariants to check.
   return true;
}

std::unique_ptr<PK_Ops::Verification> XMSS_PublicKey::_create_verification_op(
   const PK_Signature_Options_Reader& options) const {
   validate_for_hash_based_signature(options, "XMSS", xmss_parameters().hash_function_name());

   require_software_provider(options, algo_name());

   return std::make_unique<XMSS_Verification_Operation>(*this);
}

std::unique_ptr<PK_Ops::Verification> XMSS_PublicKey::create_x509_verification_op(const AlgorithmIdentifier& alg_id,
                                                                                  std::string_view provider) const {
   if(provider == "base" || provider.empty()) {
      // Signatures created with the legacy OID from draft-vangeest-x509-hash-sigs
      // remain verifiable
      const AlgorithmIdentifier legacy_alg_id("XMSS-draft-vangeest", AlgorithmIdentifier::USE_EMPTY_PARAM);
      if(alg_id != this->algorithm_identifier() && alg_id != legacy_alg_id) {
         throw Decoding_Error("Unexpected AlgorithmIdentifier for XMSS X509 signature");
      }
      return std::make_unique<XMSS_Verification_Operation>(*this);
   }
   throw Provider_Not_Found(algo_name(), provider);
}

std::vector<uint8_t> XMSS_PublicKey::raw_public_key_bits() const {
   return m_public_key->raw_public_key_bits();
}

std::vector<uint8_t> XMSS_PublicKey::public_key_bits() const {
   // RFC 9802 Section 5.2: the raw XMSS public key is used without ASN.1 wrapping
   return raw_public_key_bits();
}

std::vector<uint8_t> XMSS_PublicKey::raw_public_key() const {
   return raw_public_key_bits();
}

std::unique_ptr<Private_Key> XMSS_PublicKey::generate_another(RandomNumberGenerator& rng) const {
   // Note: Given only an XMSS public key we cannot know which WOTS key
   //       derivation method was used to build the XMSS tree. Hence, we have to
   //       use the default here.
   return std::make_unique<XMSS_PrivateKey>(xmss_parameters().oid(), rng);
}

}  // namespace Botan
