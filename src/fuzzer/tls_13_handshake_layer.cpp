/*
* (C) 2022 Jack Lloyd
* (C) 2022 René Meusel - neXenio GmbH
* (C) 2022 Lukas Zeller - neXenio GmbH
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "fuzzers.h"

#include <botan/tls_crypto_operations.h>
#include <botan/tls_policy.h>
#include <botan/internal/tls_handshake_layer_13.h>
#include <botan/internal/tls_transcript_hash_13.h>

void fuzz(std::span<const uint8_t> in) {
   static const Botan::TLS::Default_Policy policy;
   static const Botan::TLS::CryptoOperations crypto;
   constexpr auto epoch_appdata_0 = Botan::TLS::EpochNumber::create(3);

   const auto in_record = Botan::TLS::Handshake_Record{
      {.type = Botan::TLS::Record_Type::Handshake,
       .sequence_number = std::nullopt,
       .payload = {in.begin(), in.end()},
       .epoch = std::nullopt},
   };

   try {
      auto hl1 = Botan::TLS::TLS_Handshake_Layer(Botan::TLS::Connection_Side::Client);
      std::ignore = hl1.copy_data(policy, in_record);
      Botan::TLS::Transcript_Hash_State transcript_hash(Botan::TLS::TLS_Flavor::TLS, "SHA-256");
      while(hl1.next_message(policy, transcript_hash, crypto).has_value()) {};

      auto hl2 = Botan::TLS::TLS_Handshake_Layer(Botan::TLS::Connection_Side::Client);
      std::ignore = hl2.copy_data(policy, in_record);
      while(hl2.next_post_handshake_message(policy, epoch_appdata_0).has_value()) {};
   } catch(const Botan::Exception& e) {}
}
