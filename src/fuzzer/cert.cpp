/*
* (C) 2015,2016 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "fuzzers.h"

#include <botan/data_src.h>
#include <botan/x509cert.h>

void fuzz(std::span<const uint8_t> in) {
   if(in.size() > max_fuzzer_input_size) {
      return;
   }

   try {
      const auto cert = Botan::X509_Certificate::parse_der(in);
   } catch(const Botan::Exception& e) {}

   // Fuzzes the deprecated constructor, which guesses DER or PEM; remove this along with it
   try {
      Botan::DataSource_Memory input(in);
      const Botan::X509_Certificate cert(input);
   } catch(const Botan::Exception& e) {}
}
