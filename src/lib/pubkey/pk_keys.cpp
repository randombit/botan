/*
* PK Key Types
* (C) 1999-2007 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/pk_keys.h>

#include <botan/assert.h>
#include <botan/ber_dec.h>
#include <botan/der_enc.h>
#include <botan/hash.h>
#include <botan/hex.h>
#include <botan/pem.h>
#include <botan/pk_algs.h>
#include <botan/pk_ops.h>
#include <botan/internal/fmt.h>
#include <botan/internal/pk_options_impl.h>

namespace Botan {

const BigInt& Asymmetric_Key::get_int_field(std::string_view field) const {
   throw Unknown_PK_Field_Name(algo_name(), field);
}

OID Asymmetric_Key::object_identifier() const {
   try {
      return OID::from_string(algo_name());
   } catch(Lookup_Error&) {
      throw Lookup_Error(fmt("Public key algorithm {} has no defined OIDs", algo_name()));
   }
}

Signature_Format Asymmetric_Key::_default_x509_signature_format() const {
   if(_signature_element_size_for_DER_encoding()) {
      return Signature_Format::DerSequence;
   } else {
      return Signature_Format::Standard;
   }
}

std::string create_hex_fingerprint(std::span<const uint8_t> bits, std::string_view hash_name) {
   auto hash_fn = HashFunction::create_or_throw(hash_name);
   hash_fn->update(bits);
   auto digest = hash_fn->final_stdvec();
   return format_hex_fingerprint(digest);
}

std::string format_hex_fingerprint(std::span<const uint8_t> bits) {
   const std::string hex = hex_encode(bits);

   std::string fprint;
   fprint.reserve(3 * bits.size());

   for(size_t i = 0; i != hex.size(); i += 2) {
      if(i != 0) {
         fprint.push_back(':');
      }

      fprint.push_back(hex[i]);
      fprint.push_back(hex[i + 1]);
   }

   return fprint;
}

std::vector<uint8_t> Public_Key::subject_public_key() const {
   std::vector<uint8_t> output;

   DER_Encoder(output)
      .start_sequence()
      .encode(algorithm_identifier())
      .encode_octet_aligned_bitstring(public_key_bits())
      .end_cons();

   return output;
}

std::unique_ptr<Public_Key> Public_Key::parse_der(std::span<const uint8_t> der) {
   AlgorithmIdentifier alg_id;
   std::vector<uint8_t> key_bits;

   BER_Decoder(der, BER_Decoder::Limits::DER())
      .start_sequence()
      .decode(alg_id)
      .decode_octet_aligned_bitstring(key_bits)
      .end_cons()
      .verify_end();

   if(key_bits.empty()) {
      throw Decoding_Error("Empty public key");
   }

   return load_public_key(alg_id, key_bits);
}

std::unique_ptr<Public_Key> Public_Key::parse_pem(std::string_view pem) {
   return Public_Key::parse_der(PEM_Code::decode_check_label(pem, "PUBLIC KEY"));
}

#if defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)
std::unique_ptr<Public_Key> Public_Key::parse_file(std::string_view path) {
   return Public_Key::parse_der(PEM_Code::decode_der_or_pem_file(path, {"PUBLIC KEY"}).second);
}
#endif

std::string Public_Key::to_pem() const {
   return PEM_Code::encode(subject_public_key(), "PUBLIC KEY");
}

secure_vector<uint8_t> Private_Key::private_key_info() const {
   const size_t PKCS8_VERSION = 0;

   return DER_Encoder()
      .start_sequence()
      .encode(PKCS8_VERSION)
      .encode(pkcs8_algorithm_identifier())
      .encode(private_key_bits(), ASN1_Type::OctetString)
      .end_cons()
      .get_contents();
}

secure_vector<uint8_t> Private_Key::raw_private_key_bits() const {
   throw Not_Implemented(algo_name() + " does not implement raw_private_key_bits");
}

/*
* Hash of the X.509 subjectPublicKey encoding
*/
std::string Public_Key::fingerprint_public(std::string_view hash_algo) const {
   return create_hex_fingerprint(subject_public_key(), hash_algo);
}

/*
* Hash of the PKCS #8 encoding for this key object
*/
std::string Private_Key::fingerprint_private(std::string_view hash_algo) const {
   return create_hex_fingerprint(private_key_bits(), hash_algo);
}

std::unique_ptr<PK_Ops::Encryption> Public_Key::_create_encryption_op(
   RandomNumberGenerator& rng, const PK_Encryption_Options_Reader& options) const {
   BOTAN_UNUSED(rng, options);
   throw Lookup_Error(fmt("{} does not support encryption", algo_name()));
}

std::unique_ptr<PK_Ops::KEM_Encryption> Public_Key::_create_kem_encryption_op(
   const PK_KEM_Options_Reader& options) const {
   BOTAN_UNUSED(options);
   throw Lookup_Error(fmt("{} does not support KEM encryption", algo_name()));
}

std::unique_ptr<PK_Ops::Verification> Public_Key::_create_verification_op(
   const PK_Signature_Options_Reader& options) const {
   BOTAN_UNUSED(options);
   throw Lookup_Error(fmt("{} does not support verification", algo_name()));
}

std::unique_ptr<PK_Ops::Verification> Public_Key::create_x509_verification_op(const AlgorithmIdentifier& /*params*/,
                                                                              std::string_view /*provider*/) const {
   throw Lookup_Error(fmt("{} does not support X.509 verification", algo_name()));
}

std::unique_ptr<PK_Ops::Decryption> Private_Key::_create_decryption_op(
   RandomNumberGenerator& rng, const PK_Encryption_Options_Reader& options) const {
   BOTAN_UNUSED(rng, options);
   throw Lookup_Error(fmt("{} does not support decryption", algo_name()));
}

std::unique_ptr<PK_Ops::KEM_Decryption> Private_Key::_create_kem_decryption_op(
   RandomNumberGenerator& rng, const PK_KEM_Options_Reader& options) const {
   BOTAN_UNUSED(rng, options);
   throw Lookup_Error(fmt("{} does not support KEM decryption", algo_name()));
}

std::unique_ptr<PK_Ops::Signature> Private_Key::_create_signature_op(RandomNumberGenerator& rng,
                                                                     const PK_Signature_Options_Reader& options) const {
   BOTAN_UNUSED(rng, options);
   throw Lookup_Error(fmt("{} does not support signatures", algo_name()));
}

std::unique_ptr<PK_Ops::Key_Agreement> Private_Key::_create_key_agreement_op(
   RandomNumberGenerator& rng, const PK_Key_Agreement_Options_Reader& options) const {
   BOTAN_UNUSED(rng, options);
   throw Lookup_Error(fmt("{} does not support key agreement", algo_name()));
}

// Forwarding functions for compat

std::unique_ptr<PK_Ops::Verification> Public_Key::create_verification_op(std::string_view params,
                                                                         std::string_view provider) const {
   const auto options = parse_legacy_sig_options(*this, params).with_provider(provider);
   const auto reader = PK_Options_Reader_Access::for_verification(options);
   auto op = this->_create_verification_op(reader);
   PK_Options_Reader_Access::throw_if_unexamined(reader, algo_name());
   return op;
}

std::unique_ptr<PK_Ops::Signature> Private_Key::create_signature_op(RandomNumberGenerator& rng,
                                                                    std::string_view params,
                                                                    std::string_view provider) const {
   const auto options = parse_legacy_sig_options(*this, params).with_provider(provider);
   const auto reader = PK_Options_Reader_Access::for_signing(options);
   auto op = this->_create_signature_op(rng, reader);
   PK_Options_Reader_Access::throw_if_unexamined(reader, algo_name());
   return op;
}

std::unique_ptr<PK_Ops::Encryption> Public_Key::create_encryption_op(RandomNumberGenerator& rng,
                                                                     std::string_view params,
                                                                     std::string_view provider) const {
   const auto options = parse_legacy_enc_options(*this, params).with_provider(provider);
   const auto reader = PK_Options_Reader_Access::read(options);
   auto op = this->_create_encryption_op(rng, reader);
   PK_Options_Reader_Access::throw_if_unexamined(reader, algo_name());
   return op;
}

std::unique_ptr<PK_Ops::Decryption> Private_Key::create_decryption_op(RandomNumberGenerator& rng,
                                                                      std::string_view params,
                                                                      std::string_view provider) const {
   const auto options = parse_legacy_enc_options(*this, params).with_provider(provider);
   const auto reader = PK_Options_Reader_Access::read(options);
   auto op = this->_create_decryption_op(rng, reader);
   PK_Options_Reader_Access::throw_if_unexamined(reader, algo_name());
   return op;
}

std::unique_ptr<PK_Ops::KEM_Encryption> Public_Key::create_kem_encryption_op(std::string_view params,
                                                                             std::string_view provider) const {
   const auto options = parse_legacy_kem_options(params).with_provider(provider);
   const auto reader = PK_Options_Reader_Access::read(options);
   auto op = this->_create_kem_encryption_op(reader);
   PK_Options_Reader_Access::throw_if_unexamined(reader, algo_name());
   return op;
}

std::unique_ptr<PK_Ops::KEM_Decryption> Private_Key::create_kem_decryption_op(RandomNumberGenerator& rng,
                                                                              std::string_view params,
                                                                              std::string_view provider) const {
   const auto options = parse_legacy_kem_options(params).with_provider(provider);
   const auto reader = PK_Options_Reader_Access::read(options);
   auto op = this->_create_kem_decryption_op(rng, reader);
   PK_Options_Reader_Access::throw_if_unexamined(reader, algo_name());
   return op;
}

std::unique_ptr<PK_Ops::Key_Agreement> Private_Key::create_key_agreement_op(RandomNumberGenerator& rng,
                                                                            std::string_view params,
                                                                            std::string_view provider) const {
   const auto options = parse_legacy_ka_options(params).with_provider(provider);
   const auto reader = PK_Options_Reader_Access::read(options);
   auto op = this->_create_key_agreement_op(rng, reader);
   PK_Options_Reader_Access::throw_if_unexamined(reader, algo_name());
   return op;
}

}  // namespace Botan
