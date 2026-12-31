/*
* (C) 2019 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_SYSTEM_CERT_STORE_H_
#define BOTAN_SYSTEM_CERT_STORE_H_

#include <botan/certstor.h>

namespace Botan {

class BOTAN_PUBLIC_API(2, 11) System_Certificate_Store final : public Certificate_Store {
   public:
      System_Certificate_Store();

      std::optional<X509_Certificate> find_cert(const X509_DN& subject_dn,
                                                std::span<const uint8_t> key_id) const override;

      std::vector<X509_Certificate> find_all_certs(const X509_DN& subject_dn,
                                                   std::span<const uint8_t> key_id) const override;

      std::optional<X509_Certificate> find_cert_by_pubkey_sha1(std::span<const uint8_t> key_hash) const override;

      std::optional<X509_Certificate> find_cert_by_raw_subject_dn_sha256(
         std::span<const uint8_t> subject_hash) const override;

      std::optional<X509_Certificate> find_cert_by_issuer_dn_and_serial_number(
         const X509_DN& issuer_dn, std::span<const uint8_t> serial_number) const override;

      std::optional<X509_CRL> find_crl_for(const X509_Certificate& subject) const override;

      bool contains(const X509_Certificate& cert) const override;

      std::vector<X509_DN> all_subjects() const override;

   private:
      std::shared_ptr<Certificate_Store> m_system_store;
};

}  // namespace Botan

#endif
