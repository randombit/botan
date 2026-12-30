/*
* PKCS#11 X.509
* (C) 2016 Daniel Neus, Sirrix AG
* (C) 2016 Philipp Weber, Sirrix AG
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/p11_x509.h>

#if defined(BOTAN_HAS_X509_CERTIFICATES)

   #include <botan/assert.h>

namespace Botan::PKCS11 {

namespace {

// Parse before creating the token object, so invalid input leaves nothing behind
const X509_CertificateProperties& check_certificate(const X509_CertificateProperties& props) {
   const X509_Certificate cert(props.value());
   BOTAN_UNUSED(cert);
   return props;  // NOLINT(*-return-const-ref-from-parameter)
}

}  // namespace

const X509_Certificate& PKCS11_X509_Certificate::certificate() const {
   // TODO(Botan4) this should instead return a ref to a member variable
   return (*this);
}

X509_CertificateProperties::X509_CertificateProperties(std::span<const uint8_t> subject,
                                                       std::span<const uint8_t> value) :
      CertificateProperties(CertificateType::X509),
      m_subject(subject.begin(), subject.end()),
      m_value(value.begin(), value.end()) {
   add_binary(AttributeType::Subject, m_subject);
   add_binary(AttributeType::Value, m_value);
}

PKCS11_X509_Certificate::PKCS11_X509_Certificate(Session& session, ObjectHandle handle) :
      Object(session, handle), X509_Certificate(unlock(get_attribute_value(AttributeType::Value))) {}

PKCS11_X509_Certificate::PKCS11_X509_Certificate(Session& session, const X509_CertificateProperties& props) :
      Object(session, check_certificate(props)), X509_Certificate(props.value()) {}

}  // namespace Botan::PKCS11

#endif
