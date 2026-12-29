.. _cms:

Cryptographic Message Syntax (CMS)
====================================

.. versionadded:: 3.15.0

CMS (:rfc:`5652`) is a standard format for signing and encrypting data using
:ref:`X.509 certificates <x509_certificates>`. For example, you can distribute
a file with a separate signature, or encrypt a document so that any one of
several recipients can open it.

* **Sign** with your private key. Anyone can read the content. A recipient
  can verify the signature and check who signed it.
* **Encrypt** with the recipient's certificate. By default Botan also checks
  the integrity of the content on decryption. Anyone with the recipient's
  certificate can create such a message, so decryption alone cannot tell you
  who sent it.

Botan reads and writes binary CMS messages. If you are working with S/MIME,
your mail software must handle the MIME headers and transfer encoding. For
examples using the ``botan`` command, see :ref:`cms_cli`.

The C++ API is in the ``Botan::CMS`` namespace. The examples below use
the following headers. They assume you have read the file into a
``std::vector<uint8_t>`` called ``data`` and created a :doc:`random number
generator <rng>` such as ``Botan::AutoSeeded_RNG rng``.

.. code-block:: cpp

   #include <botan/auto_rng.h>
   #include <botan/certstor.h>
   #include <botan/cms.h>
   #include <botan/data_src.h>
   #include <botan/pkcs8.h>
   #include <stdexcept>
   #include <vector>

Signing and Verifying
-----------------------

An **attached signature** keeps the content and signature together in one
CMS message. This is the default. Use a **detached signature** if you want
to distribute the original file unchanged, for instance alongside a
downloadable signature file.

Load your certificate and its matching private key. This example uses an
unencrypted PKCS #8 key. See :ref:`serializing_private_keys` for
password-protected keys. Keep the key alive for as long as you use the
builder.

.. code-block:: cpp

   Botan::X509_Certificate signer("signer.pem");
   Botan::DataSource_Stream key_file("signer.key");
   auto key = Botan::PKCS8::load_key(key_file);

   Botan::CMS::Signed_Data_Builder builder;
   builder.add_signer(signer, *key);
   const auto message = builder.sign(data, rng);

Botan selects the signature algorithm from the key. The same code works
with RSA, ECDSA, Ed25519 and ML-DSA. Call ``add_signer()`` again before
``sign()`` to include another signature.

The message includes each signer's certificate. If the recipient needs an
intermediate certificate to build the chain to a trusted certificate
authority (CA), add it with ``builder.include_certificate(intermediate)``
before signing.

Verifying an attached signature
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Build a trust store from CA certificates you obtained independently of
the message. ``verify()`` checks every signature and validates each signer's
certificate against that store. It throws an exception if any check fails.

A trusted CA may issue certificates to many people. If only one specific
signer is authorized, check for that signer before using the content. This
example requires exactly one signature and compares the signer with a
certificate obtained in advance.

.. code-block:: cpp

   Botan::Certificate_Store_In_Memory roots{Botan::X509_Certificate("root.pem")};
   const Botan::X509_Certificate expected("expected-signer.pem");

   const auto result = Botan::CMS::verify(message, roots);
   if(result.signers().size() != 1 ||
      result.signers().front().certificate() != expected) {
      throw std::runtime_error("Unexpected CMS signer");
   }

   const auto& file_bytes = result.content();

The result owns the returned bytes. Keep ``result`` alive while using
``file_bytes``, or copy the bytes if you need them later.

Working with a detached signature
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Use the same builder and trust store as above, but send the signature and
the original file separately. The verifier needs the exact bytes that were
signed. Even converting line endings can invalidate the signature.

.. code-block:: cpp

   builder.detached(true);
   const auto signature = builder.sign(data, rng);

   const auto detached = Botan::CMS::verify_detached(signature, data, roots);

Apply the same signer checks to ``detached.signers()`` before using ``data``.
A detached signature contains no copy of the file, so ``detached.has_content()``
returns false.

Encrypting and Decrypting
---------------------------

First check that the certificate belongs to the intended recipient. The
builder checks the key type and key usage, but leaves certificate validation
to your application. For an RSA certificate, the defaults are AES-256/GCM
for the content and RSA-OAEP with SHA-256 for the content encryption key.

.. code-block:: cpp

   Botan::X509_Certificate recipient("recipient.pem");
   Botan::CMS::Enveloped_Data_Builder envelope;
   envelope.add_rsa_recipient(recipient);
   const auto encrypted = envelope.build(data, rng);

For an ML-KEM certificate, use ``envelope.add_kem_recipient(recipient)``.
You can call either method multiple times and mix recipient types. Each
recipient can decrypt the entire message with their own private key.

To decrypt, supply the certificate used by the sender and its matching
private key. Botan uses the certificate to find the recipient's entry and
reads the required algorithms from the message.

.. code-block:: cpp

   Botan::X509_Certificate recipient("recipient.pem");
   Botan::DataSource_Stream key_file("recipient.key");
   auto key = Botan::PKCS8::load_key(key_file);
   const auto plaintext = Botan::CMS::decrypt(encrypted, *key, recipient, rng);

To **sign and encrypt** a file, pass the bytes of an attached signed message
to ``envelope.build()``. The recipient decrypts the outer message, passes the
resulting bytes to ``verify()`` and checks the signer before using the file.

.. _cms_legacy:

Reading older messages
~~~~~~~~~~~~~~~~~~~~~~~~~

By default, ``decrypt`` requires authenticated encryption and, for RSA
recipients, OAEP padding. Older software may use AES-CBC for the content,
RSA PKCS #1 v1.5 for key transport, or both. These are independent choices.
Enable only the options your peer requires. This example accepts RSA
PKCS #1 v1.5 while still requiring authenticated content.

.. code-block:: cpp

   const auto options = Botan::CMS::Decryption_Options()
                           .with_accepted_pkcs1v15_key_transport();
   const auto plaintext =
      Botan::CMS::decrypt(encrypted, *key, recipient, rng, options);

.. warning::

   AES-CBC in CMS EnvelopedData provides no integrity check. Modified
   ciphertext can decrypt successfully. Even disclosing whether decryption
   succeeded can put other messages encrypted to the same key at risk,
   including AES-GCM messages that do not use :rfc:`9709`. Avoid enabling
   ``with_accepted_unauthenticated_content()`` in a service that accepts
   messages from untrusted senders.

If all recipients support :rfc:`9709`, call
``envelope.set_content_key_derivation(true)`` before encryption. This binds
the encryption key to the algorithm and its parameters, protecting against
algorithm substitution. Botan automatically handles such messages on
decryption. Older implementations may be unable to read them.

.. _cms_formats:

Message Formats and Algorithm Support
---------------------------------------

Botan writes a DER-encoded CMS ``ContentInfo`` and accepts BER input,
including the indefinite-length encoding produced by ``openssl cms -stream``.
Signed and authenticated attributes must use DER. The encapsulated content
type is always ``id-data`` (arbitrary bytes).

Botan processes the whole message in memory. Its ASN.1 decoder accepts at
most 128 MiB of content per object. The outer CMS object includes the
certificates, signatures and other overhead, so a 128 MiB file already
exceeds this limit when attached or encrypted. The builders can produce
messages larger than Botan can read. For large files, a detached signature
keeps the file itself outside this limit.

The algorithms available depend on which modules were enabled at build time.

.. list-table::
   :header-rows: 1

   * - Operation
     - Supported algorithms
   * - Signatures
     - RSA (PKCS #1 v1.5), ECDSA, Ed25519, ML-DSA
   * - Message digests
     - SHA-256, SHA-384, SHA-512 and SHA-3, subject to the signature scheme
   * - Content encryption
     - AES-128, AES-192 or AES-256 in GCM mode (AuthEnvelopedData,
       :rfc:`5083` and :rfc:`5084`) or CBC mode (EnvelopedData)
   * - Content key derivation
     - CEK-HKDF-SHA256 (:rfc:`9709`)
   * - RSA key transport
     - OAEP or PKCS #1 v1.5
   * - Key encapsulation (:rfc:`9629`)
     - ML-KEM-512, ML-KEM-768, ML-KEM-1024, FrodoKEM and Classic McEliece
       with HKDF and AES key wrap

Botan skips recipient entries for key agreement (including ECDH), passwords
and pre-shared key encryption keys. A message can still be decrypted if it
also has a supported recipient entry for your certificate. Botan does not
process originator certificates, embedded revocation lists, countersignatures
or timestamps. CompressedData, DigestedData and EncryptedData are unsupported.

Signature API
---------------

.. cpp:class:: Botan::CMS::Signed_Data_Builder

   .. cpp:function:: Signed_Data_Builder& add_signer(const X509_Certificate& cert, \
         const Private_Key& key, std::string_view hash_fn = "", \
         std::string_view padding = "")

      Add a signer. Call once per signature. The builder retains a reference
      to ``key`` for every call to ``sign()``. A mismatched key or a certificate
      whose ``keyUsage`` permits neither ``digitalSignature`` nor
      ``nonRepudiation`` causes ``Invalid_Argument``.

      An empty ``hash_fn`` selects SHA-512 for Ed25519 and ML-DSA, and SHA-256
      for RSA and ECDSA. Ed25519 requires SHA-512. For ML-DSA, the digest
      applies to the message-digest attribute. The default padding follows
      the rules for X.509 certificate signing.

   .. cpp:function:: Signed_Data_Builder& include_certificate(const X509_Certificate& cert)

      Include an additional certificate in the message. Botan always
      includes the signer certificates.

   .. cpp:function:: Signed_Data_Builder& detached(bool is_detached)

      Set to true to omit the content from the message.

   .. cpp:function:: std::vector<uint8_t> sign(std::span<const uint8_t> content, \
         RandomNumberGenerator& rng) const

      Return a DER-encoded SignedData message with the signed attributes
      content-type, message-digest, signing-time and CMSAlgorithmProtection.
      Throws ``Invalid_State`` if there are no signers and ``Invalid_Argument``
      for an incompatible digest.

.. cpp:function:: CMS::Signed_Data_Verification Botan::CMS::verify( \
      std::span<const uint8_t> content_info, \
      const Certificate_Store& trusted_roots, \
      const Verification_Options& options = Verification_Options())

   Verify an attached SignedData message. Every signer certificate must
   be present in the message, permit signing and validate against
   ``trusted_roots``. Botan can use other embedded certificates to build
   each path. An embedded root gains no trust from its inclusion.

   Throws ``CMS::Verification_Error`` if a signature fails or a signer
   certificate is missing or unacceptable, ``Decoding_Error`` for malformed
   input, and ``Invalid_Argument`` for a detached message or a message with
   no signers.

.. cpp:function:: CMS::Signed_Data_Verification Botan::CMS::verify_detached( \
      std::span<const uint8_t> content_info, \
      std::span<const uint8_t> detached_content, \
      const Certificate_Store& trusted_roots, \
      const Verification_Options& options = Verification_Options())

   Perform the same checks as ``verify`` using ``detached_content`` as the
   signed bytes. Throws ``Invalid_Argument`` if the message includes content.

.. cpp:function:: CMS::Signed_Data_Verification Botan::CMS::verify_signatures_only( \
      std::span<const uint8_t> content_info)

   Check the signatures and signer key usage for an attached message,
   skipping certificate path validation.

.. cpp:function:: CMS::Signed_Data_Verification Botan::CMS::verify_detached_signatures_only( \
      std::span<const uint8_t> content_info, \
      std::span<const uint8_t> detached_content)

   Perform the same checks as ``verify_signatures_only`` for a detached
   signature over ``detached_content``.

.. warning::

   Both signatures-only functions use public keys from certificates supplied
   in the message. Anyone can supply their own certificate and sign a
   message. Use these functions only if your application establishes trust
   in each signer independently, for example by comparing the certificate
   with one you already trust.

.. cpp:class:: Botan::CMS::Verification_Options

   The ``with_*`` functions return modified copies. Pass the returned
   options to ``verify`` or ``verify_detached``.

   .. cpp:function:: Verification_Options with_path_validation_policy( \
         std::shared_ptr<const Path_Validation_Policy> policy) const

      Apply the given :cpp:class:`Path_Validation_Policy` to each path.
      Botan also applies ``key_is_acceptable()`` to each signer's own key.

   .. cpp:function:: Verification_Options with_validation_time( \
         std::chrono::system_clock::time_point time) const

      Validate certificates at ``time``. The default is the current time.
      The signing-time attribute is a claim by the signer and supplies
      no independent evidence of when the signature was made.

.. cpp:class:: Botan::CMS::Signed_Data_Verification

   .. cpp:function:: const std::vector<Verified_Signer>& signers() const

      One entry per verified signature (SignerInfo). The same certificate
      can appear more than once, so the number of signatures need not
      equal the number of distinct signers.

   .. cpp:function:: bool has_content() const

      True for an attached message, even when the signed file was empty.

   .. cpp:function:: const std::vector<uint8_t>& content() const

      Return the attached content. Throws ``Invalid_State`` for a detached
      signature.

   .. cpp:function:: const std::vector<X509_Certificate>& certificates() const

      All certificates in the message, including any unrelated certificates.
      Use ``signers()`` to identify the signers.

.. cpp:class:: Botan::CMS::Verified_Signer

   .. cpp:function:: const X509_Certificate& certificate() const

      The signer's certificate as carried in the message.

   .. cpp:function:: const AlgorithmIdentifier& digest_algorithm() const

      The message digest algorithm recorded in the SignerInfo.

   .. cpp:function:: const AlgorithmIdentifier& signature_algorithm() const

      The signature algorithm recorded in the SignerInfo.

   .. cpp:function:: bool certificate_validated() const

      True after ``verify`` or ``verify_detached``. False after either
      signatures-only function.

   .. cpp:function:: const Path_Validation_Result& path_validation() const

      Return the successful validation result for this signer. Throws
      ``Invalid_State`` if ``certificate_validated()`` is false.

Encryption API
----------------

.. cpp:class:: Botan::CMS::Enveloped_Data_Builder

   .. cpp:function:: Enveloped_Data_Builder& add_rsa_recipient(const X509_Certificate& cert, \
         std::string_view padding = "OAEP(SHA-256)")

      Add an RSA recipient. Choose ``"OAEP(SHA-256)"`` (the default) or
      ``"PKCS1v15"``. If the certificate has a ``keyUsage`` extension, it
      must include ``keyEncipherment``.

   .. cpp:function:: Enveloped_Data_Builder& add_kem_recipient(const X509_Certificate& cert)

      Add a recipient using a key encapsulation mechanism (KEM). If the
      certificate specifies a ``keyUsage``, it must include ``keyEncipherment``
      (:rfc:`9629`). For ML-KEM this must be the only usage (:rfc:`9935`).

      ML-KEM follows :rfc:`9936`. For FrodoKEM and Classic McEliece, Botan
      identifies the KEM by the object identifier of the certificate's
      public key. Botan rejects eFrodoKEM because its keys are intended
      for ephemeral use.

      Botan uses HKDF-SHA-256 and AES-256 key wrap when encrypting.
      Decryption also accepts HKDF with SHA-384 or SHA-512 and AES key
      wrap with 128-bit or 192-bit keys.

   .. cpp:function:: Enveloped_Data_Builder& set_content_encryption(std::string_view algo)

      Choose ``"AES-256/GCM"`` (the default), ``"AES-192/GCM"`` or
      ``"AES-128/GCM"`` for authenticated encryption. For compatibility,
      ``"AES-256/CBC"``, ``"AES-192/CBC"`` and ``"AES-128/CBC"`` are also
      available.

   .. cpp:function:: Enveloped_Data_Builder& set_content_key_derivation(bool enabled)

      Enable or disable :rfc:`9709` content key derivation. Disabled by
      default for compatibility.

   .. cpp:function:: std::vector<uint8_t> build(std::span<const uint8_t> content, \
         RandomNumberGenerator& rng) const

      Encrypt ``content`` once and protect the content encryption key
      separately for each recipient. Return a DER-encoded CMS message.
      Throws ``Invalid_State`` if there are no recipients.

.. cpp:function:: secure_vector<uint8_t> Botan::CMS::decrypt(std::span<const uint8_t> content_info, \
      const Private_Key& key, const X509_Certificate& cert, RandomNumberGenerator& rng, \
      const Decryption_Options& options = Decryption_Options())

   Find the recipient by issuer and serial number or subject key identifier
   of ``cert``, then decrypt using ``key``. Throws ``Decoding_Error`` for
   malformed input and ``Invalid_Argument`` if no supported recipient matches.
   A policy rejection, key recovery failure or content decryption failure
   raises ``CMS::Decryption_Error``.

.. cpp:class:: Botan::CMS::Decryption_Options

   Both options are off by default. Each function returns a modified copy.

   .. cpp:function:: Decryption_Options with_accepted_unauthenticated_content( \
         bool accepted = true) const

      Allow AES-CBC content encryption. See :ref:`cms_legacy` before enabling
      this option.

   .. cpp:function:: Decryption_Options with_accepted_pkcs1v15_key_transport( \
         bool accepted = true) const

      Allow RSA key transport with PKCS #1 v1.5 padding. This setting has
      no effect on RSA signatures.
