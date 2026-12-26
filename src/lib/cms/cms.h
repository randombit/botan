/*
* Cryptographic Message Syntax (RFC 5652)
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_CMS_H_
#define BOTAN_CMS_H_

#include <botan/asn1_obj.h>
#include <botan/exceptn.h>
#include <botan/secmem.h>
#include <botan/x509cert.h>
#include <botan/x509path.h>
#include <chrono>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace Botan {

class Private_Key;
class RandomNumberGenerator;
class Certificate_Store;

}  // namespace Botan

namespace Botan::CMS {

/**
* Thrown when recovery of the content encryption key or decryption of
* the content itself fails, or when the message uses an algorithm that
* the Decryption_Options do not accept.
*/
class BOTAN_PUBLIC_API(3, 15) Decryption_Error final : public Exception {
   public:
      explicit Decryption_Error(std::string_view msg) : Exception("CMS decryption failed:", msg) {}

      ErrorType error_type() const noexcept override { return ErrorType::InvalidTag; }
};

/**
* Thrown when a SignedData signature does not verify, when a signed
* attribute is inconsistent with the content, or when the certificate
* of a signer is not acceptable.
*/
class BOTAN_PUBLIC_API(3, 15) Verification_Error final : public Exception {
   public:
      explicit Verification_Error(std::string_view msg) : Exception("CMS verification failed:", msg) {}

      ErrorType error_type() const noexcept override { return ErrorType::InvalidTag; }
};

/**
* Encrypt a message for one or more recipients. Each recipient can
* decrypt the message independently. The caller must verify that each
* certificate belongs to the intended recipient.
*/
class BOTAN_PUBLIC_API(3, 15) Enveloped_Data_Builder final {
   public:
      Enveloped_Data_Builder();
      ~Enveloped_Data_Builder();
      Enveloped_Data_Builder(const Enveloped_Data_Builder&) = delete;
      Enveloped_Data_Builder& operator=(const Enveloped_Data_Builder&) = delete;
      Enveloped_Data_Builder(Enveloped_Data_Builder&&) noexcept;
      Enveloped_Data_Builder& operator=(Enveloped_Data_Builder&&) noexcept;

      /**
      * Add an RSA key transport recipient. @p padding is "OAEP(SHA-256)"
      * (the default) or "PKCS1v15". If @p cert specifies a key usage,
      * it must allow key encipherment.
      */
      Enveloped_Data_Builder& add_rsa_recipient(const X509_Certificate& cert,
                                                std::string_view padding = "OAEP(SHA-256)");

      /**
      * Add a KEM recipient (RFC 9629). @p cert must carry an ML-KEM,
      * FrodoKEM or Classic McEliece key. If present, the key usage must
      * allow key encipherment. For ML-KEM this must be the only usage.
      * Botan uses HKDF-SHA-256 and AES-256 key wrap.
      */
      Enveloped_Data_Builder& add_kem_recipient(const X509_Certificate& cert);

      /**
      * Select the content encryption algorithm. "AES-256/GCM" (the
      * default), "AES-192/GCM" and "AES-128/GCM" produce AuthEnvelopedData.
      * "AES-256/CBC", "AES-192/CBC" and "AES-128/CBC" produce EnvelopedData.
      * By default decrypt() rejects CBC messages because they lack integrity
      * protection.
      */
      Enveloped_Data_Builder& set_content_encryption(std::string_view algo);

      /**
      * Bind the encryption key to the content encryption algorithm
      * and its parameters (RFC 9709). Disabled by default because all
      * recipients need to support this feature to decrypt the message.
      */
      Enveloped_Data_Builder& set_content_key_derivation(bool enabled);

      /**
      * Encrypt @p content for the configured recipients.
      * @return a DER-encoded ContentInfo
      */
      std::vector<uint8_t> build(std::span<const uint8_t> content, RandomNumberGenerator& rng) const;

   private:
      struct Recipient;
      std::vector<Recipient> m_recipients;
      std::string m_content_enc_algo;
      bool m_derive_content_key = false;
};

/**
* By default decrypt() requires authenticated content (AuthEnvelopedData)
* and OAEP for RSA key transport. Each with_* function returns a modified
* copy of these options.
*/
class BOTAN_PUBLIC_API(3, 15) Decryption_Options final {
   public:
      /**
      * Accept EnvelopedData, whose CBC content encryption has no
      * integrity protection. An application which reveals anything
      * about the result of decrypting such messages can be used to
      * recover the content of other messages, including that of
      * AuthEnvelopedData messages which do not use RFC 9709.
      */
      Decryption_Options with_accepted_unauthenticated_content(bool accepted = true) const;

      /**
      * Accept RSA key transport using PKCS #1 v1.5 padding
      */
      Decryption_Options with_accepted_pkcs1v15_key_transport(bool accepted = true) const;

      bool accept_unauthenticated_content() const { return m_accept_unauthenticated_content; }

      bool accept_pkcs1v15_key_transport() const { return m_accept_pkcs1v15_key_transport; }

   private:
      bool m_accept_unauthenticated_content = false;
      bool m_accept_pkcs1v15_key_transport = false;
};

/**
* Decrypt a BER-encoded ContentInfo holding EnvelopedData or
* AuthEnvelopedData. Supply the recipient's certificate @p cert and
* matching private key @p key. Successful decryption alone does not
* identify the sender.
*
* Throws Decoding_Error on malformed input, Invalid_Argument if no
* supported recipient matches @p cert, and Decryption_Error if key
* recovery or content decryption fails or @p options rejects the message.
*/
BOTAN_PUBLIC_API(3, 15)
secure_vector<uint8_t> decrypt(std::span<const uint8_t> content_info,
                               const Private_Key& key,
                               const X509_Certificate& cert,
                               RandomNumberGenerator& rng,
                               const Decryption_Options& options = Decryption_Options());

/**
* Creates a SignedData (RFC 5652) message, always with signed
* attributes (content-type, message-digest, signing-time, and
* CMSAlgorithmProtection).
*/
class BOTAN_PUBLIC_API(3, 15) Signed_Data_Builder final {
   public:
      Signed_Data_Builder();
      ~Signed_Data_Builder();
      Signed_Data_Builder(const Signed_Data_Builder&) = delete;
      Signed_Data_Builder& operator=(const Signed_Data_Builder&) = delete;
      Signed_Data_Builder(Signed_Data_Builder&&) noexcept;
      Signed_Data_Builder& operator=(Signed_Data_Builder&&) noexcept;

      /**
      * Add a signer. The builder borrows @p key, which must match @p cert
      * and remain valid through the last call to sign().
      *
      * If @p hash_fn is empty, SHA-512 is used for Ed25519 and ML-DSA,
      * and SHA-256 otherwise. The padding default is chosen per key
      * type using the same rules as X.509 certificate signing.
      *
      * Throws Invalid_Argument if the key does not match the
      * certificate, or if the certificate's key usage does not permit
      * signing. A hash which cannot be used with the key is rejected
      * by sign().
      */
      Signed_Data_Builder& add_signer(const X509_Certificate& cert,
                                      const Private_Key& key,
                                      std::string_view hash_fn = "",
                                      std::string_view padding = "");

      /**
      * Embed an additional certificate (signer certs are always included)
      */
      Signed_Data_Builder& include_certificate(const X509_Certificate& cert);

      /**
      * Omit the signed content from the message if @p is_detached is true.
      * The verifier must then supply the original bytes to verify_detached().
      */
      Signed_Data_Builder& detached(bool is_detached);

      /**
      * Sign @p content
      * @return a DER-encoded ContentInfo
      */
      std::vector<uint8_t> sign(std::span<const uint8_t> content, RandomNumberGenerator& rng) const;

   private:
      struct Signer;
      std::vector<Signer> m_signers;
      std::vector<X509_Certificate> m_certs;
      bool m_detached = false;
};

/**
* A SignerInfo whose signature verified
*/
class BOTAN_PUBLIC_API(3, 15) Verified_Signer final {
   public:
      /**
      * The certificate of the signer, as carried in the message
      */
      const X509_Certificate& certificate() const { return m_cert; }

      const AlgorithmIdentifier& digest_algorithm() const { return m_digest_alg; }

      const AlgorithmIdentifier& signature_algorithm() const { return m_sig_alg; }

      /**
      * True if certificate() was validated against trusted roots,
      * false if only the signature was checked
      */
      bool certificate_validated() const { return m_path.has_value(); }

      /**
      * The successful validation of certificate().
      * Precondition: certificate_validated() is true
      */
      const Path_Validation_Result& path_validation() const;

   private:
      friend class Signed_Data_Verifier;

      Verified_Signer(X509_Certificate cert,
                      AlgorithmIdentifier digest_alg,
                      AlgorithmIdentifier sig_alg,
                      std::optional<Path_Validation_Result> path);

      X509_Certificate m_cert;
      AlgorithmIdentifier m_digest_alg;
      AlgorithmIdentifier m_sig_alg;
      std::optional<Path_Validation_Result> m_path;
};

/**
* The result of verifying a SignedData message
*/
class BOTAN_PUBLIC_API(3, 15) Signed_Data_Verification final {
   public:
      /**
      * One entry per verified signature. A signer can appear more than once.
      */
      const std::vector<Verified_Signer>& signers() const { return m_signers; }

      /**
      * True if the message carried its content, false if it was a
      * detached signature
      */
      bool has_content() const { return m_content.has_value(); }

      /**
      * The encapsulated content, which may be empty.
      * Precondition: has_content() is true
      */
      const std::vector<uint8_t>& content() const;

      /**
      * All certificates carried in the message, including any unrelated
      * certificates. Use signers() to identify the signers.
      */
      const std::vector<X509_Certificate>& certificates() const { return m_certs; }

   private:
      friend class Signed_Data_Verifier;

      Signed_Data_Verification(std::vector<Verified_Signer> signers,
                               std::vector<X509_Certificate> certificates,
                               std::optional<std::vector<uint8_t>> content);

      std::vector<Verified_Signer> m_signers;
      std::vector<X509_Certificate> m_certs;
      std::optional<std::vector<uint8_t>> m_content;
};

/**
* Control how verify() and verify_detached() validate signer certificates.
* Each with_* function returns a modified copy of these options.
*/
class BOTAN_PUBLIC_API(3, 15) Verification_Options final {
   public:
      Verification_Options();

      /**
      * Override the default Path_Validation_Policy. Botan also applies
      * key_is_acceptable() to each signer's own key.
      */
      Verification_Options with_path_validation_policy(std::shared_ptr<const Path_Validation_Policy> policy) const;

      /**
      * Validate the certificates as of @p time instead of the current time
      */
      Verification_Options with_validation_time(std::chrono::system_clock::time_point time) const;

      const Path_Validation_Policy& path_validation_policy() const { return *m_policy; }

      std::chrono::system_clock::time_point validation_time() const;

   private:
      std::shared_ptr<const Path_Validation_Policy> m_policy;
      std::optional<std::chrono::system_clock::time_point> m_validation_time;
};

/**
* Verify all signatures on an attached SignedData message and validate
* each embedded signer certificate against @p trusted_roots. The caller
* must check that the returned signers are authorized for this content.
*
* Throws Verification_Error if a signature or signer certificate fails
* verification, Decoding_Error on structural errors, and Invalid_Argument
* if the message is detached or has no signers.
*/
BOTAN_PUBLIC_API(3, 15)
Signed_Data_Verification verify(std::span<const uint8_t> content_info,
                                const Certificate_Store& trusted_roots,
                                const Verification_Options& options = Verification_Options());

/**
* As verify(), but for a detached signature over @p detached_content.
* Throws Invalid_Argument if the message carries its content.
*/
BOTAN_PUBLIC_API(3, 15)
Signed_Data_Verification verify_detached(std::span<const uint8_t> content_info,
                                         std::span<const uint8_t> detached_content,
                                         const Certificate_Store& trusted_roots,
                                         const Verification_Options& options = Verification_Options());

/**
* Check the signatures using the public keys in the message, skipping
* certificate path validation. Use this only if the application establishes
* trust in each signer independently.
*/
BOTAN_PUBLIC_API(3, 15) Signed_Data_Verification verify_signatures_only(std::span<const uint8_t> content_info);

/**
* As verify_signatures_only(), but for a detached signature over
* @p detached_content
*/
BOTAN_PUBLIC_API(3, 15)
Signed_Data_Verification verify_detached_signatures_only(std::span<const uint8_t> content_info,
                                                         std::span<const uint8_t> detached_content);

}  // namespace Botan::CMS

#endif
