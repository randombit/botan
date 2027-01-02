/*
* (C) 2022 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "fuzzers.h"

#include <botan/ber_dec.h>
#include <botan/x509cert.h>
#include <botan/x509path.h>

void fuzz(std::span<const uint8_t> in) {
   try {
      Botan::X509_Certificate subject;
      Botan::X509_Certificate issuer;
      Botan::BER_Decoder(in, Botan::BER_Decoder::Limits::DER()).decode(subject).decode(issuer);

      std::vector<Botan::Certificate_Store*> roots;
      const std::unique_ptr<Botan::Certificate_Store> root_store(new Botan::Certificate_Store_In_Memory(issuer));
      roots.push_back(root_store.get());

      const Botan::Path_Validation_Policy restrictions;

      x509_path_validate({subject}, restrictions, roots);
   } catch(const Botan::Exception& e) {}
}
