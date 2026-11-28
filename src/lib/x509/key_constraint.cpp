/*
* (C) 1999-2007,2016 Jack Lloyd
* (C) 2016 René Korthaus, Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/pkix_enums.h>

#include <botan/pk_keys.h>
#include <sstream>
#include <string_view>

namespace Botan {

std::string Key_Constraints::to_string() const {
   if(this->m_value == Key_Constraints::None) {
      return "no_constraints";
   }

   std::ostringstream out;

   const auto add_if_set = [&](const Key_Constraints::Bits usage, std::string_view name) {
      if((m_value & usage) == usage) {
         if(out.tellp() > 0) {
            out << ",";
         }
         out << name;
      }
   };

   add_if_set(Key_Constraints::DigitalSignature, "digital_signature");
   add_if_set(Key_Constraints::NonRepudiation, "non_repudiation");
   add_if_set(Key_Constraints::KeyEncipherment, "key_encipherment");
   add_if_set(Key_Constraints::DataEncipherment, "data_encipherment");
   add_if_set(Key_Constraints::KeyAgreement, "key_agreement");
   add_if_set(Key_Constraints::KeyCertSign, "key_cert_sign");
   add_if_set(Key_Constraints::CrlSign, "crl_sign");
   add_if_set(Key_Constraints::EncipherOnly, "encipher_only");
   add_if_set(Key_Constraints::DecipherOnly, "decipher_only");

   auto result = out.str();

   // Not 0 (checked at start) but nothing matched above!
   if(result.empty()) {
      return "other_unknown_constraints";
   }

   return result;
}

/*
* Make sure the given key constraints are permitted for the given key type
*/
bool Key_Constraints::compatible_with(const Public_Key& pub_key) const {
   uint32_t permitted = 0;

   if(pub_key.supports_operation(PublicKeyOperation::KeyAgreement)) {
      permitted |= Key_Constraints::KeyAgreement | Key_Constraints::EncipherOnly | Key_Constraints::DecipherOnly;
   }

   if(pub_key.supports_operation(PublicKeyOperation::Encryption)) {
      permitted |= Key_Constraints::KeyEncipherment | Key_Constraints::DataEncipherment;
   }

   if(pub_key.supports_operation(PublicKeyOperation::KeyEncapsulation)) {
      permitted |= Key_Constraints::KeyEncipherment;
   }

   if(pub_key.supports_operation(PublicKeyOperation::Signature)) {
      permitted |= Key_Constraints::DigitalSignature | Key_Constraints::NonRepudiation | Key_Constraints::KeyCertSign |
                   Key_Constraints::CrlSign;
   }

   if((m_value & permitted) != m_value) {
      return false;
   }

   return true;
}

}  // namespace Botan
