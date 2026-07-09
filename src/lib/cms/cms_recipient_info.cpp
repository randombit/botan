/*
* CMS RecipientInfo
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/cms_recipient_info.h>

#include <botan/ber_dec.h>
#include <botan/der_enc.h>

namespace Botan::CMS {

namespace {

size_t decode_implicit_sequence_version(const BER_Object& obj) {
   std::vector<uint8_t> sequence;
   DER_Encoder(sequence).add_object(ASN1_Type::Sequence, ASN1_Class::Universal | ASN1_Class::Constructed, obj.data());
   BER_Decoder outer(sequence, BER_Decoder::Limits::BER());
   BER_Decoder inner = outer.start_sequence();
   size_t version = 0;
   inner.decode(version);
   return version;
}

/*
* A RecipientInfo alternative which is not supported. It matches no
* certificate, so decryption skips over it.
*/
class Unsupported_RecipientInfo final : public RecipientInfo {
   public:
      explicit Unsupported_RecipientInfo(size_t enveloped_data_version) :
            m_enveloped_data_version(enveloped_data_version) {}

      void encode_into(DER_Encoder& /*to*/) const override {
         throw Not_Implemented("Encoding an unsupported CMS RecipientInfo");
      }

      size_t enveloped_data_version() const override { return m_enveloped_data_version; }

      bool matches(const X509_Certificate& /*cert*/) const override { return false; }

      secure_vector<uint8_t> unwrap_cek(const Private_Key& /*key*/,
                                        size_t /*cek_len*/,
                                        const Decryption_Options& /*options*/,
                                        RandomNumberGenerator& /*rng*/) const override {
         throw Not_Implemented("Decrypting an unsupported CMS RecipientInfo");
      }

   private:
      size_t m_enveloped_data_version;
};

}  // namespace

std::unique_ptr<RecipientInfo> RecipientInfo::decode(const BER_Object& obj) {
   const auto is_implicit = [&](uint32_t tag) {
      return obj.is_a(ASN1_Type(tag), ASN1_Class::ContextSpecific | ASN1_Class::Constructed);
   };

   if(obj.is_a(ASN1_Type::Sequence, ASN1_Class::Constructed)) {
      return std::make_unique<KeyTransRecipientInfo>(obj);
   } else if(is_implicit(1)) {
      if(decode_implicit_sequence_version(obj) != 3) {
         throw Decoding_Error("CMS KeyAgreeRecipientInfo has invalid version");
      }
      return std::make_unique<Unsupported_RecipientInfo>(2);
   } else if(is_implicit(2)) {
      if(decode_implicit_sequence_version(obj) != 4) {
         throw Decoding_Error("CMS KEKRecipientInfo has invalid version");
      }
      return std::make_unique<Unsupported_RecipientInfo>(2);
   } else if(is_implicit(3)) {
      if(decode_implicit_sequence_version(obj) != 0) {
         throw Decoding_Error("CMS PasswordRecipientInfo has invalid version");
      }
      return std::make_unique<Unsupported_RecipientInfo>(3);
   } else if(is_implicit(4)) {
      BER_Decoder ori(obj, BER_Decoder::Limits::BER());

      OID ori_type;
      ori.decode(ori_type);
      if(ori_type != OID::from_string("CMS.KEMRecipientInfo")) {
         // An unknown OtherRecipientInfo type; skip this recipient
         ori.discard_remaining();
         return std::make_unique<Unsupported_RecipientInfo>(3);
      }

      auto kemri = std::make_unique<KEMRecipientInfo>(ori.get_next_object());
      ori.verify_end();
      return kemri;
   } else {
      throw Decoding_Error("CMS RecipientInfo has unexpected tag");
   }
}

}  // namespace Botan::CMS
