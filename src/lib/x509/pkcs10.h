/*
* PKCS #10
* (C) 1999-2007 Jack Lloyd
* (C) 2016 René Korthaus, Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_PKCS10_H_
#define BOTAN_PKCS10_H_

#include <botan/pkix_enums.h>
#include <botan/x509_obj.h>
#include <vector>

namespace Botan {

class PKCS10_Data;

class Private_Key;
class Extensions;
class X509_DN;
class AlternativeName;

/**
* PKCS #10 Certificate Request.
*/
class BOTAN_PUBLIC_API(2, 0) PKCS10_Request final : public X509_Object {
   public:
      /**
      * Get the subject public key.
      * @return subject public key
      */
      std::unique_ptr<Public_Key> subject_public_key() const;

      /**
      * Get the raw DER encoded public key.
      * @return raw DER encoded public key
      */
      const std::vector<uint8_t>& raw_public_key() const;

      /**
      * Get the subject DN.
      * @return subject DN
      */
      const X509_DN& subject_dn() const;

      /**
      * Get the subject alternative name.
      * @return subject alternative name.
      */
      const AlternativeName& subject_alt_name() const;

      /**
      * Get the key constraints for the key associated with this
      * PKCS#10 object.
      * @return key constraints
      */
      Key_Constraints constraints() const;

      /**
      * Get the extendend key constraints (if any).
      * @return extended key constraints
      */
      std::vector<OID> ex_constraints() const;

      /**
      * Find out whether this is a CA request.
      * @result true if it is a CA request, false otherwise.
      */
      bool is_CA() const;

      /**
      * Return the constraint on the path length defined in the BasicConstraints extension.
      *
      * Note this returns 0 if the extension is not set
      *
      * @return path limit
      */
      BOTAN_DEPRECATED("Use path_length_constraint") size_t path_limit() const {
         return path_length_constraint().value_or(0);
      }

      /**
      * Return the constraint on the path length defined in the BasicConstraints extension.
      *
      * @return path limit (or nullopt if not set)
      */
      std::optional<size_t> path_length_constraint() const;

      /**
      * Get the challenge password for this request
      * @return challenge password for this request
      */
      std::string challenge_password() const;

      /**
      * Get the X509v3 extensions.
      * @return X509v3 extensions
      */
      const Extensions& extensions() const;

      /**
      * Parse a DER encoded certificate request
      *
      * @param der exactly one certificate request, with no trailing data
      * @throws Decoding_Error if the input is malformed
      */
      static PKCS10_Request parse_der(std::span<const uint8_t> der);

      /**
      * Parse a PEM encoded certificate request
      *
      * The input must contain exactly one "CERTIFICATE REQUEST" (or "NEW
      * CERTIFICATE REQUEST") object. Text, and other kinds of PEM object, are
      * ignored.
      *
      * @param pem the PEM encoded certificate request
      * @throws Decoding_Error if the input is malformed
      */
      static PKCS10_Request parse_pem(std::string_view pem);

      /**
      * Read a certificate request from a file in either DER or PEM
      *
      * DER is read as by parse_der and PEM as by parse_pem. By default the
      * file is DER if it starts with a SEQUENCE tag (0x30), and PEM otherwise.
      *
      * @param path the file to read
      * @param format the encoding of the file
      * @throws Stream_IO_Error if the file cannot be read
      * @throws Not_Implemented if the system has no filesystem
      * @throws Decoding_Error if the contents are malformed
      */
      static PKCS10_Request parse_file(std::string_view path, Encoding_Format format = Encoding_Format::DerOrPem);

      /**
      * Create a PKCS#10 Request from a data source. The format is guessed.
      * @param source the data source providing the DER or PEM encoded request
      */
      BOTAN_DEPRECATED("Use PKCS10_Request::parse_der or parse_pem") explicit PKCS10_Request(DataSource& source);

#if defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)
      /**
      * Create a PKCS#10 Request from a file.
      * @param filename the name of the file containing the DER or PEM
      * encoded request file. Only the first request in the file is read.
      */
      BOTAN_DEPRECATED("Use PKCS10_Request::parse_file") explicit PKCS10_Request(std::string_view filename);
#endif

      /**
      * Create a PKCS#10 Request from binary data.
      * @param vec a std::vector containing the DER value
      */
      BOTAN_DEPRECATED("Use PKCS10_Request::parse_der") explicit PKCS10_Request(const std::vector<uint8_t>& vec);

      /**
      * Create a new PKCS10 certificate request
      * @param key the key that will be included in the certificate request
      * @param subject_dn the DN to be placed in the request
      * @param extensions extensions to include in the request
      * @param hash_fn the hash function to use to create the signature
      * @param rng a random number generator
      * @param padding_scheme if set specifies the padding scheme, otherwise an
      *        algorithm-specific default is used.
      * @param challenge a challenge string to be included in the PKCS10 request,
      *        sometimes used for revocation purposes.
      */
      static PKCS10_Request create(const Private_Key& key,
                                   const X509_DN& subject_dn,
                                   const Extensions& extensions,
                                   std::string_view hash_fn,
                                   RandomNumberGenerator& rng,
                                   std::string_view padding_scheme = "",
                                   std::string_view challenge = "");

   private:
      PKCS10_Request() = default;

      std::string PEM_label() const override;

      std::vector<std::string> alternate_PEM_labels() const override;

      void force_decode() override;

      const PKCS10_Data& data() const;

      std::shared_ptr<PKCS10_Data> m_data;
};

}  // namespace Botan

#endif
