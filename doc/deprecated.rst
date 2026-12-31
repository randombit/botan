Deprecated Features
========================

Certain functionality is deprecated and is likely to be removed in
a future major release.

To help warn users, macros are used to annotate deprecated functions
and headers. These warnings are enabled by default, but can be
disabled by defining the macro ``BOTAN_NO_DEPRECATED_WARNINGS`` prior
to including any Botan headers.

.. warning::
    Not all of the functionality which is currently deprecated has an
    associated warning.

If you are using something which is currently deprecated and there
doesn't seem to be an obvious alternative, contact the developers to
explain your use case if you want to make sure your code continues to
work.

Platform Support Deprecations
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

* Support for building for Windows systems prior to Windows 10 is deprecated.

X509/PKIX Deprecations
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

* Decoding or processing of certificates with negative serial numbers, or CRLs
  containing any negative serial numbers in the revocation list, is
  deprecated. In a future major release, any such certificate or CRL will be
  rejected at parse time.

* Currently the library accepts wildcard certificates following the rules of RFC 6125,
  and accepts for example ``foo*baz.example.net`` as matching the hostname of
  ``foobarbaz.example.net``. In a future major release the semantics of wildcard
  certificates will follow RFC 9525 in which case only wildcard certificates of the form
  ``*.example.net`` will be allowed.

* Currently the library falls back to checking the CN field if the subjectAlternativeName
  extension is not included in the certificate. In a future major release, CN
  fallback will be removed entirely.

* ``Path_Validation_Restrictions`` is deprecated. Use ``Path_Validation_Options``,
  or derive from ``Path_Validation_Policy``.

TLS Protocol Deprecations
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

The following TLS protocol features are deprecated and will be removed
in a future major release:

- Support for point compression in TLS. This is supported in v1.2 but
  removed in v1.3. For simplicity it will be removed in v1.2 also.

- All CBC mode ciphersuites. This includes all available 3DES ciphersuites.
  This implies also removing Encrypt-then-MAC extension.

- All DHE ciphersuites

- Support for renegotiation in TLS v1.2

- All ciphersuites using static RSA key exchange

- Support for CCM-8 ciphersuites

- Support for OCB ciphersuites

- ``Credentials_Manager::psk()`` to provide various TLS-specific keys and
  secrets, most notably "session-ticket", "dtls-cookie-secret" and the actual
  TLS PSKs for given identities and hosts. Instead, use the dedicated methods in
  ``Credentials_Manager`` and do not override the ``psk()`` method any longer.

- ``TLS::Callbacks::tls_register_deferred_operation()`` becomes the preferred
  way to schedule deferred operations for DTLS, replacing
  ``TLS::Channel::timeout_check()`` as well as
  ``TLS::Channel::next_retransmission_timeout()``.

- Interfaces passing a raw public key (RFC 7250) as a ``Public_Key``:
  ``TLS::Callbacks::tls_verify_raw_public_key()`` taking a ``Public_Key``,
  ``TLS::Channel::peer_raw_public_key()``,
  ``TLS::Session_Base::peer_raw_public_key()``, and the ``TLS::Session_Base``
  and TLS 1.3 ``TLS::Session`` constructors taking a ``Public_Key``. Use the
  variants taking or returning the encoded SubjectPublicKeyInfo instead. Note
  that compilers do not warn when overriding the deprecated callback.

- ``TLS::Policy::dtls_server_require_cookie_exchange()``,
  ``TLS::Policy::dtls_cookie_lifetime()``, and
  ``Credentials_Manager::dtls_cookie_secret()`` are deprecated in favor of the
  protocol-flavor-agnostic ``TLS::Policy::server_require_cookie_exchange()``,
  ``TLS::Policy::cookie_lifetime()``, and
  ``Credentials_Manager::cookie_secret()``.

Elliptic Curve Deprecations
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

A number of features relating to elliptic curves are deprecated.  As a typical
user you would probably not notice these; their removal would not affect for
example using ECDSA signatures or TLS, but only applications doing unusual things
such as custom elliptic curve parameters, or creating your own protocol using
elliptic curve points.

- Botan currently contains support for a number of relatively weak or little
  used elliptic curves. These are deprecated.

  The curves "secp160k1", "secp160r1", "secp160r2", "brainpool160r1" and
  "secp224k1" will be removed in Botan4, and it *will not be possible* to add
  support for them as an application specified curve. If your application makes
  use of any of these curves please open an issue asap so we can understand your
  use case.

  Other curves including "secp192k1", "brainpool192r1", "brainpool224r1",
  "brainpool320r1", "x962_p192v2", "x962_p192v3", "x962_p239v1", "x962_p239v2",
  "x962_p239v3", "gost_256A", "gost_512A" are deprecated, and may also be
  removed from Botan4. However it will be possible to add support for any
  curves from this list as an application specified curve.

- The EC_Point type is deprecated and will be removed. Use EC_AffinePoint.

- Support for explicit ECC curve parameters and ImplicitCA encoded parameters in
  ``EC_Group`` and all users (including X.509 certificates and PKCS#8 private keys).

- Currently it is possible to create an ``EC_Group`` with cofactor > 1. None of
  the builtin groups have composite order, and in the future it will be
  impossible to create composite order ``EC_Group``.

- Currently it is possible to create an application specific
  ``EC_Group`` with parameters of effectively arbitrary size. In a
  future release the parameters of application provided elliptic curve
  will be limited in the following ways.

  a) The bitlength must be between 192 and 512 bits, and a multiple of 32
  b) As an extension of (a) you can also use the 521 bit Mersenne prime
     or the X9.62 239 bit prime.
  c) The prime must be congruent to 3 modulo 4
  d) The bitlength of the prime and the bitlength of the order must be equal

- Elliptic curve points can be encoded in several different ways.  The
  most common are "compressed" and "uncompressed"; both are widely
  used in various systems. Botan additionally supports a "hybrid"
  encoding format which is effectively uncompressed but with an
  additional indicator of the parity of the y coordinate. This
  format is quite obscure and seemingly rarely implemented. Support
  for this encoding will be removed in a future release.

- The SEC1 standard specifies that the identity element is encoded as a single
  byte consisting of 0. This was not well thought out. In addition identity
  elements are rarely if ever useful serialized into a protocol.  Support for
  encoding or decoding EC identity elements is deprecated and will be removed.


ASN.1 Deprecations
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Support for encoding or decoding TeletexString types is deprecated and will
be removed in a future major release.

Deprecated Modules
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

In a number of cases an entire module is deprecated. If the build is configured
with ``--disable-deprecated`` then these will not be included. In a future major
release the source for these modules will be entirely removed.

Deprecated modules include

- Kyber mode ``kyber_90s``: Kyber's "90s mode" is not in the NIST ML-KEM
  standard, and seems to have been never implemented widely.

- Dilithium mode ``dilithium_aes``: Similar situation to Kyber 90s mode.

- Kyber R3 support: prefer ML-KEM

- Dilithium R3 support: prefer ML-DSA

- SPHINCS+: prefer SLH-DSA

- Block cipher ``gost_28147``: This cipher was obsolete 20 years ago.

- Block cipher ``noekeon``: An interesting design but not widely implemented.

- Block cipher ``lion``: Similar situation to Noekeon

- Checksum ``adler32``: Not useful cryptographically

- Checksum ``crc32``: Not useful cryptographically

- Hash function ``gost_3411``: Very weak and questionable hash function.

- Hash function ``streebog``: Incredibly sketchy situation with the sbox

- Hash function ``md4``: It's time to let go

- Hash function ``md5``: See above

- Hash function ``keccak``: Note this is not SHA-3 or the Keccak
  permutation, but rather the Keccak hash originally proposed during
  the SHA-3 competition.

- MAC ``siphash``: Only supports a 64-bit output length, and not really intended
  for cryptography per se.

- MAC ``x919_mac``: Quite obsolete at this point

- Signature scheme ``dsa``: Finite field DSA is slow, very rarely used anymore,
  and no longer approved by NIST

- Signature scheme ``gost_3410``

- McEliece implementation ``mce``. Use Classic McEliece or ML-KEM for PQ KEM.

- Stream cipher ``shake_cipher``. Note this deprecation affects only
  using SHAKE as a ``StreamCipher`` not as a hash or XOF

- Stream cipher ``ofb``: Inferior to CTR in every way

- Stream cipher ``rc4``: Slow, broken, and obsolete

- ``cryptobox``: A not unreasonable password based encryption utility
  but neither modern (these days) nor widely implemented.

- ``passhash9`` prefer Argon2 or bcrypt

- ``srp6`` prefer SPAKE2+

- ``iso9796``: Obscure, complicated, and apparently little used.

- ``dlies``: DLIES is considered quite obsolete

- ``tpm`` (TPM 1.2 only, rarely tested)

- ``emsa_x931``: X9.31 padding is no longer allowed by NIST

- ``prf_x942``: Prefer HKDF or one of the SP KDFs

- ``comp4p``: An interesting design but obscure and rarely used

- ``certstor_sql`` and ``certstor_sqlite3``: unclear usage, many bugs

- ``filters``: inefficient and sometimes difficult to use safely

- ``commoncrypto``: if there is any algorithm that is actually faster in
  CommonCrypto than it is implemented by Botan on the same hardware, open an issue.

Other Deprecated Functionality
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

This section lists other functionality which will be removed in a future major
release, or where a backwards incompatible change is expected.

- The ``PBKDF`` class is deprecated in favor of ``PasswordHash`` and
  ``PasswordHashFamily``.

- Currently PBKDF2 accepts using a more or less arbitrary MAC (such as
  for example CMAC or keyed BLAKE2b). In a future major release only HMAC,
  which is how PBKDF2 is actually specified, will be supported.

- Similarly, using any MAC besides HMAC with ``HMAC_DRBG``, HKDF (including
  ``HKDF-Extract`` and ``HKDF-Expand``), ``TLS-12-PRF``, or ``FPE_FE1`` is
  deprecated.

- The ``HMAC_DRBG`` constructors taking a ``MessageAuthenticationCode``. Use the
  versions taking the name of the hash function.

- The functions and constructors in ``pbkdf2.h``, all of which take a
  ``MessageAuthenticationCode``. Use ``PasswordHashFamily::create``.

- The constructors of ``TLS::Alert``, ``OCSP::Response``, and ``X509_CRL`` taking
  a vector. Use the versions taking a ``std::span``.

- Using any MAC besides HMAC or CMAC with the SP 800-108 KDFs, ``SP800-56C``,
  ECIES, or DLIES is deprecated. ECIES and DLIES already reject MACs which
  require a new key for each message, such as Poly1305, and MACs with an output
  of less than 128 bits, such as SipHash.

- Using CMAC with a 64-bit block cipher, such as ``CMAC(TripleDES)``, with the
  SP 800-108 KDFs or ``SP800-56C``.

- Hash functions with a configurable output length (``SHAKE-128``,
  ``SHAKE-256``, ``BLAKE2b``, ``Skein-512``, and ``Truncated``) currently
  support very short outputs. Creating such a hash with an output of less than
  192 bits is deprecated.

- Using a checksum (``Adler32``, ``CRC24``, ``CRC32``), MD4, or MD5 as the hash
  function in OAEP (including for MGF1), KDF1, KDF2, KDF1-18033, SP800-56A, or
  SRP6 is deprecated, as is using a checksum with OpenPGP-S2K. Signature schemes
  where the hash can be freely chosen, and SM2 encryption, already reject these.

- Using Ed448 with a prehash function other than ``SHAKE-256(512)``, which is the
  only one specified for Ed448ph.

- Using a bare ``HKDF-Extract``, ``HKDF-Expand``, or ``TLS-12-PRF`` as the KDF of
  a key agreement or key encapsulation operation. Use ``HKDF`` instead.

- XTS mode using a cipher with a 64-bit block size

- Creating a ``TLS::ExternalPSK`` with a PRF hash that is not used by any TLS 1.3
  ciphersuite.

- ``ML_KEM_PrivateKey::private_key_bits_with_format`` is deprecated in favor of
  ``formatted_raw_private_key_bits`` of the common ``Module_Lattice_PrivateKey``
  interface.

- The header ``kyber.h`` and the names ``KyberMode``, ``Kyber_PublicKey`` and
  ``Kyber_PrivateKey`` are deprecated. Use ``ML_KEM_Mode``, ``ML_KEM_PublicKey``
  and ``ML_KEM_PrivateKey`` from ``ml_kem.h``, which are the same types.

- The header ``dilithium.h`` and the names ``DilithiumMode``,
  ``Dilithium_PublicKey`` and ``Dilithium_PrivateKey`` are deprecated. Use
  ``ML_DSA_Mode``, ``ML_DSA_PublicKey`` and ``ML_DSA_PrivateKey`` from
  ``ml_dsa.h``, which are the same types. ``ML_DSA_Mode::is_dilithium_round3``
  and ``ML_DSA_PrivateKey::is_dilithium_round3`` are deprecated as well.

- Implicit conversion of a private key into a public key. Currently
  ``Private_Key`` derives from ``Public_Key`` (and likewise for each of the
  algorithm specific classes, eg ``RSA_PrivateKey`` derives from
  ``RSA_PublicKey``). In a future release these derivations will not exist. To
  correctly extract the public key from a private key, use the function
  ``Private_Key::public_key()``

- The headers ``sphincsplus.h`` and ``sp_parameters.h``, and the names
  ``SphincsPlus_PublicKey``, ``SphincsPlus_PrivateKey``,
  ``Sphincs_Parameters``, ``Sphincs_Parameter_Set`` and ``Sphincs_Hash_Type``
  are deprecated. Use ``SLH_DSA_PublicKey``, ``SLH_DSA_PrivateKey``,
  ``SLH_DSA_Parameters``, ``SLH_DSA_Parameter_Set`` and ``SLH_DSA_Hash_Type``
  from ``slh_dsa.h``, which are the same types.
  ``SLH_DSA_Parameters::sphincs_signature_bytes`` is deprecated in favor of
  ``signature_bytes``.

- Prior to 2.8.0, SM2 algorithms were implemented as two distinct key
  types, one used for encryption and the other for signatures. In 2.8,
  the two types were merged. However it is still possible to refer to
  SM2 using the split names of "SM2_Enc" or "SM2_Sig". In a future major
  release this will be removed, and only "SM2" will be recognized.

- DSA, ECDSA, ECGDSA, ECKCDSA, and GOST-34.10 previously (before Botan 3)
  required that the hash be named as "EMSA1(HASH_NAME)". This is no longer
  required. In a future major release, only "HASH_NAME" will be accepted.

- The ``Buffered_Computation`` base class. In a future release the
  class will be removed, and all of member functions instead declared
  directly on ``MessageAuthenticationCode`` and ``HashFunction``. So
  this only affects you if you are directly referencing
  ``Botan::Buffered_Computation`` in some way.

- Using the Cascade cipher construction where the two block ciphers do
  not have identical block lengths is deprecated.

- GCM support for 64-bit tags

- All built in MODP groups < 2048 bits

- All pre-created DSA groups

- All support for loading, generating or using RSA keys with a public
  exponent larger than 2**64-1

- Currently RSA_PrivateKey will allow generating any key of bitlength
  greater than or equal to 1024 bits. In a future major release the
  allowed bitlengths of new RSA keys will be restricted to 2048 bits
  or higher, and the bitlength must be a multiple of 1024 bits.

  Additionally in the future the public exponent for newly generated
  keys will be restricted to exactly 3, 17, or 65537.

- The RFC 3779 address type ``Cert_Extension::IPAddressBlocks::IPAddress<V>``
  will become an alias of ``IPv4Address`` or ``IPv6Address``. Use ``to_bytes``
  in place of the deprecated ``value``, construct it from an ``IPv4Address`` or
  ``IPv6Address`` rather than from a span of bytes, and use its implicit
  conversion to ``IPv4Address`` or ``IPv6Address`` rather than relying on any
  other functionality of the class (such as ``operator+``). Similarly
  ``IPAddressBlocks::add_address`` taking ``std::array`` arguments is
  deprecated in favor of the overloads taking ``IPv4Address``,
  ``IPv6Address``, ``IPv4Subnet``, or ``IPv6Subnet``, and ``IPAddressOrRange``
  can be constructed directly from these types.

- Currently some public key padding mechanisms can be used with several
  different names. This is deprecated.
  "EMSA_PKCS1", "EMSA-PKCS1-v1_5", "EMSA3": Use "PKCS1v15"
  "PSSR_Raw": Use "PSS_Raw"
  "PSSR", "EMSA-PSS", "PSS-MGF1", "EMSA4": Use "PSS"
  "EMSA_X931", "EMSA2": Use "X9.31"

Deprecated Headers
^^^^^^^^^^^^^^^^^^^^^^

These headers are currently publicly available, but will be made
internal to the library in the future.

  System-specific certificate store headers: ``certstor_macos.h``, ``certstor_windows.h`` --
  use via ``Certificate_Store_System`` in ``certstor_system.h``

  PBKDF headers: ``bcrypt_pbkdf.h``, ``pbkdf2.h``, ``pgp_s2k.h``, ``scrypt.h``,
  and ``argon2.h``: Use the ``PasswordHash`` interface instead.

  Internal implementation headers - seemingly no reason for applications to use:
  ``assert.h``,
  ``curve_gfp.h``,
  ``pem.h``,
  ``reducer.h``,
  ``tls_algos.h``,
  ``tls_magic.h``

  Utility headers, nominally useful in applications but not a core part of
  the library API and most are just sufficient for what the library needs
  to implement other functionality.
  ``compiler.h``,
  ``uuid.h``,
