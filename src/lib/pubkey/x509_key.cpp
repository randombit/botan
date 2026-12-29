/*
* X.509 Public Key
* (C) 1999-2010 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/x509_key.h>

#include <botan/asn1_obj.h>
#include <botan/ber_dec.h>
#include <botan/data_src.h>
#include <botan/pem.h>
#include <botan/pk_algs.h>
#include <botan/internal/asn1_utils.h>

namespace Botan::X509 {

/*
* Extract a public key and return it
*/
std::unique_ptr<Public_Key> load_key(DataSource& source) {
   try {
      AlgorithmIdentifier alg_id;
      std::vector<uint8_t> key_bits;

      // DER is not searched for PEM, since DER objects can contain PEM text
      if(ASN1::maybe_BER(source)) {
         BER_Decoder(source, BER_Decoder::Limits::DER())
            .start_sequence()
            .decode(alg_id)
            .decode_octet_aligned_bitstring(key_bits)
            .end_cons()
            .verify_end();
      } else {
         DataSource_Memory ber(PEM_Code::decode_check_label(source, "PUBLIC KEY"));

         BER_Decoder(ber, BER_Decoder::Limits::DER())
            .start_sequence()
            .decode(alg_id)
            .decode_octet_aligned_bitstring(key_bits)
            .end_cons()
            .verify_end();
      }

      if(key_bits.empty()) {
         throw Decoding_Error("X.509 public key decoding");
      }

      return load_public_key(alg_id, key_bits);
   } catch(Decoding_Error& e) {
      throw Decoding_Error("X.509 public key decoding", e);
   }
}

#if defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)
std::unique_ptr<Public_Key> load_key(std::string_view filename) {
   DataSource_Stream source(filename, true);
   return X509::load_key(source);
}
#endif

std::unique_ptr<Public_Key> load_key(const std::vector<uint8_t>& enc) {
   DataSource_Memory source(enc);
   return X509::load_key(source);
}

std::unique_ptr<Public_Key> load_key(std::span<const uint8_t> enc) {
   DataSource_Memory source(enc);
   return X509::load_key(source);
}

}  // namespace Botan::X509
