/*
* CMS common types
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_CMS_TYPES_H_
#define BOTAN_CMS_TYPES_H_

#include <botan/asn1_obj.h>
#include <botan/pkix_types.h>
#include <variant>
#include <vector>

namespace Botan {

class X509_Certificate;

}  // namespace Botan

namespace Botan::CMS {

/**
* RFC 5652 IssuerAndSerialNumber
*/
class BOTAN_TEST_API IssuerAndSerialNumber final : public ASN1_Object {
   public:
      IssuerAndSerialNumber() = default;

      /**
      * Identify @p cert by its issuer DN and serial number
      */
      explicit IssuerAndSerialNumber(const X509_Certificate& cert);

      void encode_into(DER_Encoder& to) const override;
      void decode_from(BER_Decoder& from) override;

      const X509_DN& issuer() const { return m_issuer; }

      const X509_Serial_Number& serial() const { return m_serial; }

      /**
      * Return true if this issuer/serial identifies @p cert
      */
      bool matches(const X509_Certificate& cert) const;

   private:
      X509_DN m_issuer;
      X509_Serial_Number m_serial;
};

/**
* RFC 5652 SignerIdentifier, also used as RecipientIdentifier: a CHOICE
* of IssuerAndSerialNumber or [0] SubjectKeyIdentifier
*/
class BOTAN_TEST_API SignerIdentifier final : public ASN1_Object {
   public:
      SignerIdentifier() = default;

      /**
      * Identify @p cert using the issuerAndSerialNumber alternative
      */
      explicit SignerIdentifier(const X509_Certificate& cert);

      void encode_into(DER_Encoder& to) const override;
      void decode_from(BER_Decoder& from) override;

      bool is_issuer_and_serial() const { return std::holds_alternative<IssuerAndSerialNumber>(m_id); }

      /**
      * Precondition: is_issuer_and_serial() is true
      */
      const IssuerAndSerialNumber& issuer_and_serial() const;

      /**
      * Precondition: is_issuer_and_serial() is false
      */
      const std::vector<uint8_t>& subject_key_id() const;

      /**
      * Return true if this identifier matches @p cert
      */
      bool matches(const X509_Certificate& cert) const;

   private:
      std::variant<IssuerAndSerialNumber, std::vector<uint8_t>> m_id;
};

}  // namespace Botan::CMS

#endif
