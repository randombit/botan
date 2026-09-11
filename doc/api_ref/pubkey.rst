=================================
Public Key Cryptography
=================================

Public key cryptography is a collection of techniques allowing for encryption,
signatures, and key agreement.

Key Objects
----------------------------------------

Public and private keys are represented by classes ``Public_Key`` and
``Private_Key``. Both derive from ``Asymmetric_Key``.

Currently there is an inheritance relationship between ``Private_Key`` and
``Public_Key``, so that a private key can also be used as the corresponding
public key. It is best to avoid relying on this, as this inheritance will be
removed in a future major release.

.. cpp:class:: Asymmetric_Key

  .. cpp:function:: std::string algo_name()

     Return a short string identifying the algorithm of this key,
     eg "RSA" or "ML-DSA".

  .. cpp:function:: size_t estimated_strength() const

     Return an estimate of the strength of this key, in terms of brute force
     key search. For example if this function returns 128, then it is is
     estimated to be roughly as difficult to crack as AES-128.

  .. cpp:function:: OID object_identifier() const

     Return an object identifier which can be used to identify this
     type of key.

  .. cpp:function:: bool supports_operation(PublicKeyOperation op) const

     Check if this key could be used for the queried operation type.

.. cpp:class:: Public_Key

   .. cpp:function:: size_t key_length() const = 0;

      Return an integer value that most accurately captures for the security
      level of the key. For example for RSA this returns the length of the
      public modules, while for ECDSA keys it returns the size of the elliptic
      curve group.

   .. cpp:function:: bool check_key(RandomNumberGenerator& rng, bool strong) const = 0;

      Check if the key seems to be valid. If *strong* is set to true then more
      expensive tests are performed.

   .. cpp:function:: AlgorithmIdentifier algorithm_identifier() const = 0;

      Return an X.509 algorithm identifier that can be used to identify the key.

   .. cpp:function:: std::vector<uint8_t> public_key_bits() const = 0;

      Returns a binary representation of the public key. Typically this is a
      BER encoded structure that includes metadata like the algorithm and
      parameter set used to generate the key.

      Note that pre-standard post-quantum algorithms of the NIST competition
      (e.g. Kyber, Dilithium, FrodoKEM, etc) do not have a standardized BER
      encoding, yet. For the time being, the raw public key bits are returned
      for these algorithms. That might change as the standards evolve.

   .. cpp:function:: std::vector<uint8_t> raw_public_key_bits() const = 0;

      Returns a binary representation of the public key's canonical structure.
      Typically, this does not include any metadata like an algorithm identifier
      or parameter set. Note that some schemes (e.g. RSA) do not know such "raw"
      canonical structure and therefore throw `Not_Implemented`.
      For key agreement algorithms, this is the canonical public value of the
      scheme.

      Decoding the resulting raw bytes typically requires knowledge of the
      algorithm and parameters used to generate the key.

   .. cpp:function:: std::vector<uint8_t> subject_public_key() const;

      Return the X.509 ``SubjectPublicKeyInfo`` encoding of this key. See
      :rfc:`5280` for details.

   .. cpp:function:: std::string fingerprint_public(const std::string& alg = "SHA-256") const;

      Return a hashed fingerprint of this public key.

.. cpp:class:: Private_Key

   .. cpp:function:: std::unique_ptr<Public_Key> public_key() const

      Return an object containing the public key corresponding to this private key.

      Prefer this over the (deprecated) implicit conversion of a private key to
      a public key currently possible due to an inheritance relation.

   .. cpp:function:: secure_vector<uint8_t> private_key_info() const

      Return the key encoded as a PKCS #8 `PrivateKeyInfo` structure. See
      :rfc:`5208` for details.

      Further functions relating to encoding and encrypting PKCS #8 private are
      detailed in :ref:`serializing_private_keys`.

   .. cpp:function:: secure_vector<uint8_t> private_key_bits() const

      Return the serialization of the private key, corresponding to the
      `PrivateKey` field of a PKCS #8 `PrivateKeyInfo` structure. See
      :rfc:`5208` for details.

   .. cpp:function:: bool stateful_operation() const;

      Returns true for XMSS, XMSS^MT and HSS-LMS. Signing with these keys
      advances their state. See :ref:`stateful_signatures` for how to keep
      a persistent key up to date.

   .. cpp:function:: std::optional<uint64_t> remaining_operations() const

      If this algorithm is stateful, returns the number of private operations
      remaining before this key is exhausted. Returns `nullopt` if the key is
      not stateful.

Public Key Algorithms
------------------------

Botan includes a number of public key algorithms, some of which are in common
use, others only used in specialized or niche applications.

RSA
~~~~~~

Based on the difficulty of factoring. Usable for encryption, signatures, and key encapsulation.

ECDSA
~~~~~~

Fast signature scheme based on elliptic curves.

ECDH, DH, X25519 and X448
~~~~~~~~~~~~~~~~~~~~~~~~~

Key agreement schemes. DH uses arithmetic over finite fields and is slower and
with larger keys. ECDH, X25519 and X448 use elliptic curves instead.

ML-DSA (FIPS 204)
~~~~~~~~~~~~~~~~~

Post-quantum secure signature scheme based on (structured) lattices.
This algorithm is standardized in FIPS 204.

Private keys are encoded as the ``ML-DSA-PrivateKey`` structure of :rfc:`9881`
in PKCS #8 containers. All three ``CHOICE`` alternatives of that structure are
supported when loading a key: the 32-byte private random seed (``xi``), the
expanded key specified in FIPS 204, or both. For backwards compatibility the
raw seed and the raw expanded key without ASN.1 wrapping are accepted as well
when loading a key. A loaded key retains the format it was loaded from and is
serialized in that format again; newly generated keys are serialized in the
``seed`` format. Keys that contain the seed can be exported in any of the
formats using the common :ref:`ml_private_key_formats` interface, keys loaded
from the expanded key only cannot be exported as seed. Note that Botan versions
prior to 3.14 only accepted the raw seed as private key encoding; see
:ref:`ml_private_key_formats` for the consequences.

Support for ML-DSA is implemented in the module ``ml_dsa``. The key classes
``ML_DSA_PublicKey`` and ``ML_DSA_PrivateKey`` and the parameter set type
``ML_DSA_Mode`` are declared in ``ml_dsa.h``. The older names
``Dilithium_PublicKey``, ``Dilithium_PrivateKey`` and ``DilithiumMode`` refer
to the same types; they are deprecated, as is the header ``dilithium.h``.

Additionally, support for the pre-standardized version "Dilithium" is retained
for the time being, but is deprecated and will be removed in a future major
release. The implemented specification is commonly referred to as version 3.1
of the CRYSTALS-Dilithium submission to NIST's third round of the PQC
competition. This is not compatible to the "Initial Public Draft" version of
FIPS 204 for which Botan does not offer an implementation. Dilithium keys use
the same classes as ML-DSA, with one of the ``Dilithium`` values of
``ML_DSA_Mode``.

Currently two flavors of Dilithium are implemented in separate Botan modules:

 * ``dilithium``, that uses Keccak (SHAKE), and that saw some public usage
   by early adopters.
 * ``dilithium_aes``, that uses AES instead of Keccak-based primitives.

ML-KEM (FIPS 203)
~~~~~~~~~~~~~~~~~

Post-quantum key encapsulation scheme based on (structured) lattices. This
algorithm is standardized in FIPS 203.

Private keys are encoded as the ``ML-KEM-PrivateKey`` structure of :rfc:`9935`
in PKCS #8 containers. All three ``CHOICE`` alternatives of that structure are
supported when loading a key: the 64-byte private random seed (``d || z``), the
expanded decapsulation key specified in FIPS 203, or both. For backwards
compatibility the raw seed and the raw expanded key without ASN.1 wrapping are
accepted as well when loading a key. Loading an expanded key performs the hash
check of FIPS 203 and a pairwise consistency check; a key in the ``both`` format
is rejected if the expanded key is not the expansion of the seed. A loaded key
retains the format it was loaded from and is serialized in that format again;
newly generated keys are serialized in the ``seed`` format. Keys that contain
the seed can be exported in any of the formats using the common
:ref:`ml_private_key_formats` interface, keys loaded from the expanded key only
cannot be exported as seed. Note that Botan versions prior to 3.14 wrote the raw
seed or the raw expanded key into the PKCS #8 container and accept only those;
see :ref:`ml_private_key_formats` for the consequences.

Support for ML-KEM is implemented in the module ``ml_kem``. The key classes
``ML_KEM_PublicKey`` and ``ML_KEM_PrivateKey`` and the parameter set type
``ML_KEM_Mode`` are declared in ``ml_kem.h``. The older names
``Kyber_PublicKey``, ``Kyber_PrivateKey`` and ``KyberMode`` of the deprecated
header ``kyber.h`` refer to the same types.

Additionally, support for the pre-standardized version "Kyber" is retained for
the time being, but is deprecated and will be removed in a future major
release. The implemented specification is commonly referred to as version 3.01
of the CRYSTALS-Kyber submission to NIST's third round of the PQC competition.
This is not compatible to the "Initial Public Draft" version of FIPS 203 for
which Botan does not offer an implementation. Kyber keys use the same classes
as ML-KEM, with one of the ``Kyber`` values of ``ML_KEM_Mode``.

Currently two flavors of Kyber are implemented in separate Botan modules:

 * ``kyber``, that uses Keccak (SHAKE and SHA-3), and that saw some public
   usage by early adopters.
 * ``kyber_90s``, that uses AES/SHA-2 instead of Keccak-based primitives.

.. _ml_private_key_formats:

Private Key Formats of ML-KEM and ML-DSA
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. versionadded:: 3.14.0

The private keys of the module-lattice schemes ML-KEM and ML-DSA (and their
pre-standard variants Kyber and Dilithium) can be represented by their private
seed, by the expanded key of FIPS 203/204, or by both. Their key
classes ``ML_KEM_PrivateKey`` and ``ML_DSA_PrivateKey`` implement the common
interface ``Module_Lattice_PrivateKey`` declared in ``botan/module_lattice_keys.h``,
which allows to query the format of a key and to encode it in a specific format.
Given a generic ``Private_Key``, the interface is obtained with a
``dynamic_cast<const Module_Lattice_PrivateKey*>``.

.. cpp:enum-class:: MlPrivateKeyFormat

   .. cpp:enumerator:: Seed

      Only the private random seed (64 bytes ``d || z`` for ML-KEM, 32 bytes
      ``xi`` for ML-DSA). This is the default for newly generated ML-KEM and
      ML-DSA keys. Not available for Kyber and Dilithium round 3 keys.

   .. cpp:enumerator:: Expanded

      The expanded private key as specified in FIPS 203 or FIPS 204.

   .. cpp:enumerator:: Both

      Seed and expanded key together, corresponding to the ``both`` alternative
      of :rfc:`9935` (ML-KEM) and :rfc:`9881` (ML-DSA). There is no raw
      (non-ASN.1) encoding of this format.

.. cpp:class:: Module_Lattice_PrivateKey : public virtual Private_Key

   .. cpp:function:: MlPrivateKeyFormat private_key_format() const

      The format this key was loaded from or, for a freshly generated key, the
      default format of the scheme (``Seed`` for ML-KEM and ML-DSA, ``Expanded``
      for the pre-standard Kyber and Dilithium variants).
      This is the format used by ``private_key_bits()``, ``private_key_info()``
      and ``raw_private_key_bits()``.

   .. cpp:function:: secure_vector<uint8_t> formatted_raw_private_key_bits(MlPrivateKeyFormat format) const

      The raw private key material in the given format without any ASN.1
      wrapping, i.e. the bare seed or the expanded key. Throws
      ``Encoding_Error`` if the key cannot be encoded in the requested format.
      This is the case for ``Both``, which has no raw encoding, for ``Seed``
      if the key was loaded from an expanded key, and for anything but
      ``Expanded`` on Kyber and Dilithium round 3 keys.

   .. cpp:function:: secure_vector<uint8_t> formatted_private_key_bits(MlPrivateKeyFormat format) const

      The private key encoded in the given format as it appears in the
      ``privateKey`` field of a PKCS #8 ``PrivateKeyInfo`` structure. For ML-KEM
      this is the ``ML-KEM-PrivateKey`` encoding of :rfc:`9935`, for ML-DSA the
      ``ML-DSA-PrivateKey`` encoding of :rfc:`9881`. The pre-standard Kyber and
      Dilithium variants return the raw expanded key. Throws
      ``Encoding_Error`` if the key cannot be encoded in the requested format.

   .. cpp:function:: secure_vector<uint8_t> private_key_bits() const

      Equivalent to ``formatted_private_key_bits(private_key_format())``.

   .. cpp:function:: secure_vector<uint8_t> raw_private_key_bits() const

      Equivalent to ``formatted_raw_private_key_bits(private_key_format())``,
      except that keys in the format ``Both`` return the seed.

Newly generated ML-KEM and ML-DSA keys use the ``Seed`` format, storing only
the seed from which the key pair is expanded. The ``Expanded`` and ``Both``
formats can be requested explicitly via ``formatted_private_key_bits()``.
Note the consequences for interoperability with earlier versions of Botan:
versions prior to 3.14 accept only the raw seed
(ML-DSA) or the raw seed or raw expanded key (ML-KEM) as content of the PKCS #8
``privateKey`` field and cannot read any of the RFC 9881/9935 structures.
Botan 3.14 now instead produces PKCS #8 containers compliant to the respective RFC.
To transfer an RFC-compliant key to an earlier Botan version, export the raw key material with
``raw_private_key_bits()`` or ``formatted_raw_private_key_bits()`` and load it
with the algorithm specific constructor (or ``botan_privkey_load_ml_kem``
/ ``botan_privkey_load_ml_dsa`` in the FFI) in pre-3.14 Botan. Also note that
``Private_Key::fingerprint_private()`` covers the encoded private key and thus
depends on the key's format: a freshly generated key and the same key reloaded
from an expanded-only encoding have different fingerprints.

The method ``ML_KEM_PrivateKey::private_key_bits_with_format()`` is deprecated
in favor of ``formatted_raw_private_key_bits()``.

Ed25519 and Ed448
~~~~~~~~~~~~~~~~~

Signature schemes based on a specific elliptic curve.

XMSS
~~~~~~~~~

XMSS is a stateful, hash-based post-quantum signature scheme. The height of
its Merkle tree determines how many messages a key can sign. Read
:ref:`stateful_signatures` before using XMSS.

XMSS^MT
~~~~~~~~~

XMSS^MT is the multi-tree variant of XMSS. It supports more signatures per
key by combining smaller trees into a hierarchy. The same
:ref:`state management requirements <stateful_signatures>` apply.

HSS-LMS
~~~~~~~

HSS-LMS is a stateful, hash-based post-quantum signature scheme that supports
one or more layers of LMS trees. Read :ref:`stateful_signatures` before
using HSS-LMS.

Depending on the parameters and hardware, computing the trees of an HSS-LMS key can
take anywhere from milliseconds to days. ``HSS_LMS_PrivateKey::tree_hash_count``
returns the number of hash computations needed to build one tree at each level.
Applications which accept private keys from untrusted sources should check this
before using the key, since the first signature generated may have to compute all of
these trees.

Private keys written by versions before 3.15 do not include the root of the top tree,
which must then be recomputed each time the key is loaded; for the largest such keys
which are accepted this can take over an hour. Keys are rejected if they would
require more than 10\ :sup:`10` hash computations, which includes any key using a
tree of height 25. Given the matching public key, ``src/scripts/convert_hss_lms_key.py``
converts such keys to the current format without computing any trees.

SLH-DSA (FIPS 205)
~~~~~~~~~~~~~~~~~~

The Stateless Hash-Based Digital Signature Standard (SLH-DSA)
is the FIPS 205 post-quantum secure signature scheme whose security is solely
based on the security of a hash function. Unlike XMSS, it is a stateless
signature scheme, meaning that the private key does not change with each
signature. It has high security but very long signatures and high runtime.

Support for SLH-DSA is implemented in the modules ``slh_dsa_sha2`` and
``slh_dsa_shake``. The key classes ``SLH_DSA_PublicKey`` and
``SLH_DSA_PrivateKey`` and the parameter set types ``SLH_DSA_Parameters`` and
``SLH_DSA_Parameter_Set`` are declared in ``slh_dsa.h``. The older names
``SphincsPlus_PublicKey``, ``SphincsPlus_PrivateKey``, ``Sphincs_Parameters``
and ``Sphincs_Parameter_Set`` of the deprecated headers ``sphincsplus.h`` and
``sp_parameters.h`` refer to the same types.

Additionally, support for the pre-standardized version "SPHINCS+" is retained
for the time being, but is deprecated and will be removed in a future major
release. The implemented specification is commonly referred to as version 3.1
of the SPHINCS+ submission to NIST's third round of the PQC competition. This is
not compatible with the "Initial Public Draft" version of FIPS 205 for which
Botan does not offer an implementation. Also, Botan does not support the Haraka
hash function. SPHINCS+ keys use the same classes as SLH-DSA, with one of the
``Sphincs`` values of ``SLH_DSA_Parameter_Set``.

Currently, two flavors of SPHINCS+ are implemented in separate Botan modules,
each building on the corresponding SLH-DSA module:

 * ``sphincsplus_shake``, that uses Keccak (SHAKE) hash functions and requires
   ``slh_dsa_shake``
 * ``sphincsplus_sha2``, that uses SHA-2 hash functions and requires
   ``slh_dsa_sha2``

FrodoKEM
~~~~~~~~

A post-quantum secure key encapsulation scheme based on (unstructured) lattices.

McEliece
~~~~~~~~~~

.. deprecated:: 3.0.0

Post-quantum secure key encapsulation scheme based on the hardness of certain
decoding problems. Deprecated; use Classic McEliece

Classic McEliece
~~~~~~~~~~~~~~~~

Post-quantum secure, code-based key encapsulation scheme.

.. warning::

   Recent research suggests that the security of Classic McEliece may be
   significantly lower than what was previously thought. The best known attacks
   are still very far from practical, but future advances may further erode the
   security. As of Sep 2026, Germany's BSI recommends that Classic McEliece
   "should currently no longer be used in new developments or when planning new
   cryptographic applications" and that Classic McEliece be used only in a
   hybrid scheme, paired with either a classical EC algorithm or a lattice-based
   scheme such as ML-KEM.

ElGamal
~~~~~~~~

Encryption scheme based on the discrete logarithm problem. Generally unused
except in PGP.

DSA
~~~~

.. deprecated:: 3.7.0

Finite field based signature scheme. A NIST standard but now quite obsolete.

ECGDSA, ECKCDSA, SM2, GOST-34.10
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A set of signature schemes based on elliptic curves. All are national standards
in their respective countries (Germany, South Korea, China, and Russia, resp),
and are completely obscure and unused outside of that context.

GOST-34.10 support is deprecated.

.. _creating_new_private_keys:

Creating New Private Keys
----------------------------------------

Creating a new private key requires two things: a source of random numbers (see
:ref:`random_number_generators`) and potentially some algorithm specific
parameters.

Generic Method
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

There is a generic method which can create keys of any algorithm type, defined
in ``pk_algs.h``

.. cpp:function:: std::unique_ptr<Private_Key> create_private_key(std::string_view algo, \
                                                RandomNumberGenerator& rng, \
                                                std::string_view params)

    Examples of algorithm/parameter pairs that can be provided here:

    * "RSA" / "3072"
    * "ECDSA" / "secp384r1"
    * "Ed448" / ""
    * "ML-KEM" / "ML-KEM-768"
    * "DH" / "modp/ietf/2048"

    If *params* is left empty then a suitable algorithm-specific default
    will be chosen. This default may change from release to release, but
    generally tries to reflect a conservative setting.

Creating A New RSA Private Key
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. cpp:function:: RSA_PrivateKey::RSA_PrivateKey(RandomNumberGenerator& rng, size_t bits)

  A constructor that creates a new random RSA private key with a modulus
  of length *bits*.

  RSA key generation is relatively slow, and can take an unpredictable
  amount of time. Generating a 2048 bit RSA key might take 5 to 10
  seconds on a slow machine like a Raspberry Pi 2. Even on a fast
  desktop it might take up to half a second. In a GUI blocking for
  that long can be a problem. The usual approach is to perform key
  generation in a new thread, with a animated modal UI element so the
  user knows the application is still alive. If you wish to provide a
  progress estimate things get a bit complicated but some library
  users documented their approach in
  `a blog post <https://medium.com/nexenio/indicating-progress-of-rsa-key-pair-generation-the-practical-approach-a049ba829dbe>`_.

Creating A New EC Private Key
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

For a few schemes, the curve and signature scheme come as a package, and there
are no extra parameters:

.. cpp:function:: Ed25519_PrivateKey::Ed25519_PrivateKey(RandomNumberGenerator& rng)

   Generate a new Ed25519 private key

.. cpp:function:: Ed448_PrivateKey::Ed448_PrivateKey(RandomNumberGenerator& rng)

   Generate a new Ed448 private key

.. cpp:function:: X25519_PrivateKey::X25519_PrivateKey(RandomNumberGenerator& rng)

   Generate a new X25519 private key

.. cpp:function:: X448_PrivateKey::X448_PrivateKey(RandomNumberGenerator& rng)

   Generate a new X448 private key

Others require additionally specifying which curve to use. First create a
relevant :cpp:class:`EC_Group` using for example :cpp:func:`EC_Group::from_name`
or :cpp:func:`EC_Group::from_OID`. Then pass it to the private key
constructor. If the choice of group is not otherwise mandated by your
application, use "secp384r1" (aka P-384) as it is fast, widely implemented,
and considered secure.

.. cpp:function:: ECDH_PrivateKey::ECDH_PrivateKey(RandomNumberGenerator& rng, const EC_Group& group)

   Generate a new ECDH private key

.. cpp:function:: ECDSA_PrivateKey::ECDSA_PrivateKey(RandomNumberGenerator& rng, const EC_Group& group)

   Generate a new ECDSA private key

.. cpp:function:: ECKCDSA_PrivateKey::ECKCDSA_PrivateKey(RandomNumberGenerator& rng, const EC_Group& group)

   Generate a new ECKCDSA private key

.. cpp:function:: ECGDSA_PrivateKey::ECGDSA_PrivateKey(RandomNumberGenerator& rng, const EC_Group& group)

   Generate a new ECGDSA private key

.. cpp:function:: GOST_3410_PrivateKey::GOST_3410_PrivateKey(RandomNumberGenerator& rng, const EC_Group& group)

   Generate a new GOST-34.10 private key

.. cpp:function:: SM2_PrivateKey::SM2_PrivateKey(RandomNumberGenerator& rng, const EC_Group& group)

   Generate a new SM2 private key

Creating A New Finite Field DL Private Key
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Instead of elliptic curves, some older algorithms are based on the security of
discrete logarithms in the group of integers modulo a prime. For security, these
require much larger keys than elliptic curve schemes, and are typically much slower.

.. warning::

   Avoid such algorithms in new code

.. cpp:function:: DH_PrivateKey::DH_PrivateKey(RandomNumberGenerator& rng, const DL_Group& group)

   Create a new Diffie-Hellman private key. In most protocols that still support
   finite field DH, it is used with a set of pre-created and trusted groups. These
   were specified in :rfc:`3526` and are usually called the IETF MODP groups.

   The MODP groups are built into the library and can be accessed by name for
   example ``DL_Group::from_name("modp/ietf/3072")``, where 3072 refers to the
   number of bits in the prime modulus.

   Key agreement does not check that the peer's public value is in the prime
   order subgroup. This is not necessary for safe prime groups such as the MODP
   and FFDHE groups. If a private key is reused with any other group, check the
   peer's public value with ``DL_Group::verify_public_element`` first.

.. cpp:function:: DSA_PrivateKey::DSA_PrivateKey(RandomNumberGenerator& rng, const DL_Group& group)

   Create a new DSA private key. DSA requires groups of a special form. The best way to create
   such a group is to create a new ``DL_Group`` at random for each key, using the "DSA kosherizer"
   algorithm. See :ref:`dl_group` for more information.

.. cpp:function:: ElGamal_PrivateKey::ElGamal_PrivateKey(RandomNumberGenerator& rng, const DL_Group& group)

Creating EC Keys From Raw Values
----------------------------------------

Some protocols and formats represent an EC private key as just the secret
scalar, or an EC public key as just the encoded public point, rather than using
the PKCS #8 or X.509 SubjectPublicKeyInfo encodings. To load such a key, first
convert the value to an :cpp:class:`EC_Scalar` or :cpp:class:`EC_AffinePoint`
(see :doc:`ecc`), then pass it to the key constructor along with the relevant
:cpp:class:`EC_Group`.

A secret scalar is loaded using :cpp:func:`EC_Scalar::deserialize`. A public
point in one of the SEC1 formats is loaded using
:cpp:func:`EC_AffinePoint::deserialize`,
:cpp:func:`EC_AffinePoint::deserialize_compressed` or
:cpp:func:`EC_AffinePoint::deserialize_uncompressed`. If instead the affine x
and y coordinates of the point are known, use
:cpp:func:`EC_AffinePoint::from_bigint_xy`. All of these return ``nullopt`` if
the input is not valid for the group.

The following constructors are available since Botan 3.7

.. cpp:function:: ECDH_PrivateKey::ECDH_PrivateKey(const EC_Group& group, const EC_Scalar& x)

   Create an ECDH private key from the secret scalar *x*, which must not be zero

.. cpp:function:: ECDSA_PrivateKey::ECDSA_PrivateKey(const EC_Group& group, const EC_Scalar& x)

   Create an ECDSA private key from the secret scalar *x*, which must not be zero

.. cpp:function:: ECKCDSA_PrivateKey::ECKCDSA_PrivateKey(const EC_Group& group, const EC_Scalar& x)

   Create an ECKCDSA private key from the secret scalar *x*, which must not be zero

.. cpp:function:: ECGDSA_PrivateKey::ECGDSA_PrivateKey(const EC_Group& group, const EC_Scalar& x)

   Create an ECGDSA private key from the secret scalar *x*, which must not be zero

.. cpp:function:: SM2_PrivateKey::SM2_PrivateKey(const EC_Group& group, const EC_Scalar& x)

   Create an SM2 private key from the secret scalar *x*, which must not be zero

.. cpp:function:: ECDH_PublicKey::ECDH_PublicKey(const EC_Group& group, const EC_AffinePoint& public_key)

   Create an ECDH public key from the point *public_key*, which must not be the
   identity element

.. cpp:function:: ECDSA_PublicKey::ECDSA_PublicKey(const EC_Group& group, const EC_AffinePoint& public_key)

   Create an ECDSA public key from the point *public_key*, which must not be the
   identity element

.. cpp:function:: ECKCDSA_PublicKey::ECKCDSA_PublicKey(const EC_Group& group, const EC_AffinePoint& public_key)

   Create an ECKCDSA public key from the point *public_key*, which must not be the
   identity element

.. cpp:function:: ECGDSA_PublicKey::ECGDSA_PublicKey(const EC_Group& group, const EC_AffinePoint& public_key)

   Create an ECGDSA public key from the point *public_key*, which must not be the
   identity element

.. cpp:function:: GOST_3410_PublicKey::GOST_3410_PublicKey(const EC_Group& group, const EC_AffinePoint& public_key)

   Create a GOST-34.10 public key from the point *public_key*, which must not be the
   identity element

.. cpp:function:: SM2_PublicKey::SM2_PublicKey(const EC_Group& group, const EC_AffinePoint& public_key)

   Create an SM2 public key from the point *public_key*, which must not be the
   identity element

Code Example: Loading A Raw EC Private Key
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The following loads an ECDH private key from the bytes of its secret scalar.

.. literalinclude:: /../src/examples/ecc_raw_private_key.cpp
   :language: cpp

Code Example: Loading A Raw EC Public Key
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The following loads an ECDSA public key from the x and y coordinates of its
public point.

.. literalinclude:: /../src/examples/ecc_raw_public_key.cpp
   :language: cpp

.. _serializing_private_keys:

Serializing Private Keys Using PKCS #8
----------------------------------------

The standard format for serializing a private key is PKCS #8, the operations
for which are defined in ``pkcs8.h``. It supports both unencrypted and
encrypted storage.

.. cpp:function:: secure_vector<uint8_t> PKCS8::BER_encode(const Private_Key& key, \
   RandomNumberGenerator& rng, const std::string& password, const std::string& pbe_algo = "")

  Takes any private key object, serializes it, encrypts it using
  *password*, and returns a binary structure representing the private
  key.

  The final (optional) argument, *pbe_algo*, specifies a particular
  password based encryption (or PBE) algorithm. If you don't specify a
  PBE, a sensible default will be used.

  The currently supported PBE is PBES2 from PKCS5. Format is as follows:
  ``PBE-PKCS5v20(CIPHER,PBKDF)`` or ``PBES2(CIPHER,PBKDF)``.

  Cipher can be any block cipher using CBC or GCM modes, for example
  "AES-128/CBC" or "Camellia-256/GCM". For best interop with other systems, use
  AES in CBC mode. The PBKDF can be either the name of a hash function (in which
  case PBKDF2 is used with that hash) or "Scrypt", which causes the scrypt
  memory hard password hashing function to be used. Scrypt is supported since
  version 2.7.0.

  Use `PBE-PKCS5v20(AES-256/CBC,SHA-256)` if you want to ensure the keys can
  be imported by different software packages. Use
  `PBE-PKCS5v20(AES-256/GCM,Scrypt)` for best security assuming you do not
  care about interop.

  For ciphers you can use anything which has an OID defined for CBC, GCM or SIV
  modes. Currently this includes AES, Camellia, Serpent, Twofish, and SM4. Most
  other libraries only support CBC mode for private key encryption. GCM has
  been supported in PBES2 since 2.0. SIV has been supported since 2.8.

  When CBC mode is used, the key is additionally authenticated with a MAC; see
  :ref:`pkcs8_cbc_mac`.

.. cpp:function:: std::string PKCS8::PEM_encode(const Private_Key& key, \
   RandomNumberGenerator& rng, const std::string& pass, const std::string& pbe_algo = "")

  This formats the key in the same manner as ``BER_encode``, but additionally
  encodes it into a text format with identifying headers. Using PEM encoding
  is *highly* recommended for many reasons, including compatibility with other
  software, for transmission over 8-bit unclean channels, because it can be
  identified by a human without special tools, and because it sometimes allows
  more sane behavior of tools that process the data.

.. _pkcs8_cbc_mac:

Authenticating CBC Encrypted Keys
------------------------------------

PBES2 with CBC mode provides no integrity protection, so an attacker who can
modify an encrypted key can alter the decrypted key material without this being
detected. Since 3.15.0, when Botan encrypts a private key using CBC mode, it also
includes a MAC, in a way that other PKCS #8 implementations ignore.

The salt passed to PBKDF2 or Scrypt is the 16 byte ASCII string ``Botan PKCS#8
MAC``, followed by one byte specifying the expected PKCS #7 padding length,
followed by 16 random bytes. The padding length is between 1 and the cipher's
block size, inclusive. RFC 8018 section 4.1 describes using a salt which contains
such non-random data.

The ``PrivateKeyInfo`` which is encrypted ends with the following attribute::

  id-botan-pkcs8-mac OBJECT IDENTIFIER ::= { 1 3 6 1 4 1 25258 5 1 }

  -- Attribute { type id-botan-pkcs8-mac, values SET SIZE (1) OF Pkcs8Mac }
  Pkcs8Mac ::= SEQUENCE {
     macAlgorithm  AlgorithmIdentifier,  -- hmacWithSHA256 with NULL parameters
     mac           OCTET STRING          -- 32 bytes
  }

The MAC is HMAC-SHA-256 of the DER encoded ``PrivateKeyInfo``, excluding the
final 32 bytes (that is, the MAC value itself). The HMAC key is derived from
the cipher key using HKDF-SHA-256 with an empty salt, with the 16 byte ASCII
label used as the HKDF info.

When decrypting, if the salt begins with the label, it must have exactly the
33 byte format above and the cipher mode must be CBC. The ``PrivateKeyInfo``
must end with the attribute, using exactly the encoding above, and both the MAC
and padding must be valid. Otherwise decryption fails. Since the salt is an
input to the key derivation, neither the label nor the expected padding length
can be changed without also changing the key. If the salt does not begin with
the label, the attribute is ignored.

The padding length is placed in the salt so that a modified key cannot be used
as a padding oracle. Since the position of the MAC then does not depend on the
decrypted data, the padding, attribute encoding, and MAC are verified together,
and every modification fails with the same error and timing. As a consequence
the exact length of the ``PrivateKeyInfo`` is revealed, rather than only its
length rounded up to the cipher block size.

Some libraries reject a ``PrivateKeyInfo`` containing any attributes, notably
mbedTLS 3.5 and later, and Crypto++ for Ed25519 keys. These libraries cannot
load keys Botan encrypts using CBC mode.

Unencrypted serialization is also supported.

.. warning::

  In most situations, using unencrypted private key storage is a bad idea,
  because anyone can come along and grab the private key without having to
  know any passwords or other secrets. Unless you have very particular
  security requirements, always use the versions that encrypt the key based on
  a passphrase, described above.

.. cpp:function:: secure_vector<uint8_t> PKCS8::BER_encode(const Private_Key& key)

  Serializes the private key and returns the result.

.. cpp:function:: std::string PKCS8::PEM_encode(const Private_Key& key)

  Serializes the private key, base64 encodes it, and returns the
  result.

Last but not least, there are some functions that will load (and
decrypt, if necessary) a PKCS #8 private key:

.. cpp:function:: std::unique_ptr<Private_Key> load_key(DataSource& source, \
                                      std::function<std::string ()> get_passphrase)
.. cpp:function:: std::unique_ptr<Private_Key> load_key(DataSource& source, \
                                      const std::string& pass)
.. cpp:function:: std::unique_ptr<Private_Key> load_key(DataSource& source)

These functions will return an object allocated key object based on the data
from whatever source it is using (assuming, of course, the source is in fact
storing a representation of a private key, and the decryption was
successful). The encoding used (PEM or BER) need not be specified; the format
will be detected automatically. The ``DataSource`` is usually a
``DataSource_Stream`` to read from a file or ``DataSource_Memory`` for an
in-memory buffer.

The versions taking a ``std::string`` attempt to decrypt using the password
given (if the key is encrypted; if it is not, the passphase value will be
ignored). If the passphrase does not decrypt the key, an exception will be
thrown.

Decrypting a key runs the password hash using the parameters stored in the key,
before the passphrase can be checked. These parameters are bounded, but a key
using the largest allowed parameters can take a long time and (with scrypt) up
to about 8 GiB of memory to load. Apply resource limits when loading encrypted
keys from untrusted sources.

.. _serializing_public_keys:

Serializing Public Keys
-----------------------------

To parse a public key, use:

.. cpp:function:: static std::unique_ptr<Public_Key> Public_Key::parse_der(std::span<const uint8_t> der)

  .. versionadded:: 3.15.0

  Parses a DER encoded SubjectPublicKeyInfo. The input must be exactly one
  SubjectPublicKeyInfo, with no trailing data.

.. cpp:function:: static std::unique_ptr<Public_Key> Public_Key::parse_pem(std::string_view pem)

  .. versionadded:: 3.15.0

  Parses a PEM encoded SubjectPublicKeyInfo. The input must contain exactly one
  object with the label ``PUBLIC KEY``. Whitespace within the object, text
  around it, and other kinds of PEM object, such as a certificate, are ignored.
  An input with more than one public key is rejected, rather than returning the
  first key and ignoring the rest.

.. cpp:enum-class:: Encoding_Format : uint8_t

  .. versionadded:: 3.15.0

  The encoding of a file read by one of the ``parse_file`` functions, such as
  :cpp:func:`Public_Key::parse_file`.

  .. cpp:enumerator:: Der

     The file is read as by ``parse_der``: it must be exactly one object, with
     no trailing data.

  .. cpp:enumerator:: Pem

     The file is read as by ``parse_pem``: it must contain exactly one object of
     the expected kind, and text and other kinds of PEM object are ignored.

  .. cpp:enumerator:: DerOrPem

     The file is DER if its first byte is a SEQUENCE tag (``0x30``), which every
     DER encoded key or certificate starts with, and PEM otherwise. So a PEM
     file whose text starts with the character ``0`` is read as DER, and
     rejected. Use ``Der`` or ``Pem`` when the encoding is known.

.. cpp:function:: static std::unique_ptr<Public_Key> Public_Key::parse_file(std::string_view path, \
                  Encoding_Format format = Encoding_Format::DerOrPem)

  .. versionadded:: 3.15.0

  Read a SubjectPublicKeyInfo from a file holding either DER or PEM, as
  :cpp:func:`Public_Key::parse_der` or :cpp:func:`Public_Key::parse_pem` would.
  By default the encoding is guessed from the first byte of the file; see
  :cpp:enum:`Encoding_Format`.

  Throws ``Not_Implemented`` on systems without a filesystem.

.. cpp:function:: std::string Public_Key::to_pem() const

  .. versionadded:: 3.15.0

  Return the SubjectPublicKeyInfo (as returned by ``subject_public_key``) PEM
  encoded with the label ``PUBLIC KEY``. Note that when called on a private key
  object, this still returns the encoding of the public key.

  .. TODO(Botan4) remove the private key note above after key hierarchy is split

The older import and export functions in ``x509_key.h`` are deprecated, as is
the header itself:

.. cpp:function:: std::vector<uint8_t> X509::BER_encode(const Public_Key& key)

  .. deprecated:: 3.15.0

     Use ``Public_Key::subject_public_key``, which this calls.

.. cpp:function:: std::string X509::PEM_encode(const Public_Key& key)

  .. deprecated:: 3.15.0

     Use :cpp:func:`Public_Key::to_pem`, which this calls.

.. cpp:function:: std::unique_ptr<Public_Key> X509::load_key(DataSource& in)

.. cpp:function:: std::unique_ptr<Public_Key> X509::load_key(const secure_vector<uint8_t>& buffer)

.. cpp:function:: std::unique_ptr<Public_Key> X509::load_key(std::string_view filename)

  .. deprecated:: 3.15.0

     Use :cpp:func:`Public_Key::parse_der`, :cpp:func:`Public_Key::parse_pem`
     or :cpp:func:`Public_Key::parse_file`.

  These functions operate in the same way as the ones described in
  :ref:`serializing_private_keys`, except that no encryption option is
  available.

.. note::

   In versions prior to 3.0, these functions returned a raw pointer instead of a
   ``unique_ptr``.

.. _dl_group:

DL_Group
------------------------------

.. cpp:class:: DL_Group

   Represents parameters for finite field discrete logarithm algorithms

.. cpp:function:: static DL_Group DL_Group::from_name(std::string_view name)

  The name here is a (Botan specific) identifier which maps to one of the
  standard discrete logarithm groups.

  For the groups from :rfc:`5208` (often called the MODP groups, the
  IETF groups, or the IPsec groups) use "modp/ietf/N" where N can be
  any of 1024, 1536, 2048, 3072, 4096, 6144, or 8192. This group type
  is used for Diffie-Hellman and ElGamal algorithms, but *cannot*
  be used with DSA.

  For the groups from :rfc:`7919` (often called the TLS FFDHE groups)
  use "ffdhe/ietf/N" where N is any of 2048, 3072, 4096, 6144, or 8192.
  These groups are typically only used in TLS, but can be used with
  Diffie-Hellman more generally. They *cannot* be used with DSA.

  For the groups from :rfc:`5054` (the SRP6 groups) use "modp/srp/N"
  where N can be any of 1024, 1536, 2048, 3072, 4096, 6144, or 8192.
  These groups *should only be used with SRP6*.

  Finally a small number of pre-created groups usable for DSA are available.
  These are "dsa/jce/1024", "dsa/botan/2048", and "dsa/botan/3072". Support for
  these groups is deprecated and they will be removed in a future major release.
  Should DSA be required, create a new random group for each key.

You can generate a new random group using

.. cpp:function:: DL_Group::DL_Group(RandomNumberGenerator& rng, \
   PrimeType type, size_t pbits, size_t qbits = 0)

  The *type* can be

  * ``Strong``: A group where (p-1)/2 is also prime. Best for Diffie-Hellman,
    but very slow to generate.
  * ``Prime_Subgroup``: A group where (p-1) is divided by a large prime q,
    of size ``qbits``. Faster to generate than ``Strong``, suitable for
    Diffie-Hellman.
  * ``DSA_Kosherizer``: Generate a group suitable for DSA using the
    algorithm specified in FIPS 186-3.

  If *qbits* is set to zero then a suitable value is chosen relative to the
  value of *pbits* and the type of group being created.

You can serialize a ``DL_Group`` using

.. cpp:function:: std::vector<uint8_t> DL_Group::DER_encode(Format format) const

or

.. cpp:function:: std::string DL_Group::PEM_encode(Format format) const

where *format* is any of

* ``ANSI_X9_42`` (or ``DH_PARAMETERS``) for modp groups
* ``ANSI_X9_57`` (or ``DSA_PARAMETERS``) for DSA-style groups
* ``PKCS_3`` is an older format for modp groups; it should only
  be used for backwards compatibility.

You can reload a serialized group from BER or PEM formats using

.. cpp:function:: DL_Group::DL_Group(std::span<const uint8_t> ber, DL_Group_Format format)

.. cpp:function:: static DL_Group DL_Group::from_PEM(std::string_view pem)

Code Example: DL_Group
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The example below creates a new 2048 bit ``DL_Group``, prints the generated
parameters and ANSI_X9_42 encodes the created group for further usage with DH.

.. literalinclude:: /../src/examples/dl_group.cpp
   :language: cpp


Key Checking
---------------------------------

Most public key algorithms have limitations or restrictions on their
parameters. For example RSA requires an odd exponent, and algorithms
based on the discrete logarithm problem need a generator > 1.

Each public key type has a function

.. cpp:function:: bool Asymmetric_Key::check_key(RandomNumberGenerator& rng, bool strong)

  This function performs a number of algorithm-specific tests that the key
  seems to be mathematically valid and consistent, and returns true if all of
  the tests pass.

  It does not have anything to do with the validity of the key for any
  particular use, nor does it have anything to do with certificates that link
  a key (which, after all, is just some numbers) with a user or other
  entity. If *strong* is ``true``, then it does "strong" checking, which
  includes expensive operations like primality checking.

As key checks are not automatically performed they must be called manually after
loading keys from untrusted sources. If a key from an untrusted source is not
checked, the implementation might be vulnerable to algorithm specific attacks.

The following example loads the Subject Public Key from the x509
certificate ``cert.pem`` and checks the loaded key. If the key check
fails a respective error is thrown.

.. literalinclude:: /../src/examples/check_key.cpp
   :language: cpp

Public Key Encryption/Decryption
----------------------------------

Safe public key encryption requires the use of a padding scheme which hides
the underlying mathematical properties of the algorithm.  Additionally, they
will add randomness, so encrypting the same plaintext twice produces two
different ciphertexts.

The padding scheme and its parameters are specified using a
:cpp:class:`PK_Encryption_Options` object.

.. _pk_encryption_options:

Encryption Options
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. versionadded:: 3.14.0

.. cpp:class:: PK_Encryption_Options

   Describes how a message is to be encrypted or decrypted. As with
   :cpp:class:`PK_Signature_Options`, the object is built up in a builder
   style; each ``with_xxx`` function returns a new options object with that
   option added::

      auto opts = Botan::PK_Encryption_Options()
                     .with_padding("OAEP")
                     .with_hash("SHA-256");

      Botan::PK_Encryptor_EME enc(pub_key, rng, opts);
      Botan::PK_Decryptor_EME dec(priv_key, rng, opts);

   Every option that is set must be understood and acted upon by the scheme in
   use; if it is not (for example a context with ``PKCS1v15`` padding, or any
   padding scheme with SM2) then constructing the :cpp:class:`PK_Encryptor_EME`
   or :cpp:class:`PK_Decryptor_EME` throws an exception naming the offending
   option(s). An option is never silently ignored. Each option can be set at
   most once; setting one a second time throws ``Invalid_State``.

   The encryptor and decryptor must be configured identically, since every
   option affects the ciphertext format.

   .. cpp:function:: PK_Encryption_Options()

      Creates an empty set of options. This is sufficient only for SM2; RSA and
      ElGamal require a padding scheme.

   .. cpp:function:: PK_Encryption_Options with_padding(std::string_view padding)

      Specify the padding scheme. RSA and ElGamal require this; the available
      schemes are ``OAEP``, ``PKCS1v15`` and ``Raw``, described in
      :ref:`eme`. Encrypting without padding is dangerous, so there is no
      default. SM2 does not use padding and rejects this option.

      An empty string is ignored.

   .. cpp:function:: PK_Encryption_Options with_hash(std::string_view hash)

      Specify the hash function. ``OAEP`` requires this; the hash is used for
      the label and, unless :cpp:func:`PK_Encryption_Options::with_mgf1_hash`
      is also given, for the mask generation function. For SM2 it selects the
      hash used within the scheme, and defaults to SM3 if not given.
      ``PKCS1v15`` and ``Raw`` padding do not use a hash and reject this
      option.

      An empty string is ignored.

   .. cpp:function:: PK_Encryption_Options with_mgf1_hash(std::string_view hash)

      Use a different hash function for OAEP's MGF1 than for the label. This
      is rarely needed, but some protocols (and some implementations, by
      default) use for example SHA-256 for OAEP with SHA-1 for MGF1. Only
      ``OAEP`` supports this option.

      An empty string is ignored.

   .. cpp:function:: PK_Encryption_Options with_context(std::span<const uint8_t> context)
   .. cpp:function:: PK_Encryption_Options with_context(std::string_view context)

      Specify a context which is bound into the ciphertext. Currently this is
      only supported by ``OAEP``, where it is the label (``L`` in RFC 8017).
      The label defaults to the empty string. A ciphertext created with one
      label will not decrypt with another.

   .. cpp:function:: PK_Encryption_Options with_provider(std::string_view provider)

      Request a specific implementation. This is rarely needed; the main use is
      with keys held in hardware (providers ``pkcs11``, ``tpm2``), which accept
      only their own provider name.

      The hardware providers support ``OAEP`` and ``PKCS1v15``. PKCS#11 also
      supports ``Raw``. The TPM2 provider does not currently support an OAEP
      label, or an MGF1 hash differing from the OAEP hash.

   .. cpp:function:: std::string to_string() const

      Formats the options as a string, for debugging and error messages. The
      format is not fixed.

Encryption Options Accepted by Each Scheme
""""""""""""""""""""""""""""""""""""""""""""""""

- **RSA** and **ElGamal**: require a padding scheme. With ``OAEP`` a hash is
  also required, and an MGF1 hash and a context (the label) are accepted.
  ``PKCS1v15`` and ``Raw`` take no further options.
- **SM2**: accepts a hash (default SM3) and nothing else.

Encrypting and Decrypting
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The primary interface for encryption is

.. cpp:class:: PK_Encryptor

   .. cpp:function:: std::vector<uint8_t> encrypt( \
         const uint8_t in[], size_t length, RandomNumberGenerator& rng) const

   .. cpp:function:: std::vector<uint8_t> encrypt( \
      std::span<const uint8_t> in, RandomNumberGenerator& rng) const

      These encrypt a message, returning the ciphertext.

   .. cpp:function::  size_t maximum_input_size() const

      Returns the maximum size of the message that can be processed, in
      bytes. If you call :cpp:func:`PK_Encryptor::encrypt` with a value larger
      than this the operation will fail with an exception.

   .. cpp:function:: size_t ciphertext_length(size_t ctext_len) const

      Return an upper bound on the returned size of a ciphertext, if this
      particular key/padding scheme is used to encrypt a message of the provided
      length.

:cpp:class:`PK_Encryptor` is only an interface - to actually encrypt you have to
create an implementation, of which there are currently three available in the
library, :cpp:class:`PK_Encryptor_EME`, :cpp:class:`DLIES_Encryptor` and
:cpp:class:`ECIES_Encryptor`. DLIES is a hybrid encryption scheme (from
IEEE 1363) that uses Diffie-Hellman key agreement technique in combination with
a KDF, a MAC and a symmetric encryption algorithm to perform message
encryption. ECIES is similar to DLIES, but uses ECDH for the key
agreement. Normally, public key encryption is done using algorithms which
support it directly, such as RSA or ElGamal; these use the EME class:

.. cpp:class:: PK_Encryptor_EME

   .. cpp:function:: PK_Encryptor_EME(const Public_Key& key, \
         RandomNumberGenerator& rng, \
         const PK_Encryption_Options& options)

     With *key* being the key you want to encrypt messages to, configured as
     described by *options* (see :ref:`pk_encryption_options`).

     The passed *rng* object must outlive any PK operations object created using it.

     If you are not sure what padding to use, use
     ``PK_Encryption_Options().with_padding("OAEP").with_hash("SHA-256")``.
     If you need compatibility with protocols using the PKCS #1 v1.5 standard,
     you can also use ``with_padding("PKCS1v15")``.

     For SM2 encryption, only a hash may be specified; normally it is left at
     the default of SM3.

   .. cpp:function:: PK_Encryptor_EME(const Public_Key& key, \
         RandomNumberGenerator& rng, \
         std::string_view padding, \
         std::string_view provider = "")

     The padding method to use is specified by the string *padding*, which is
     the interface available in previous versions of Botan. The string is
     translated into the equivalent :cpp:class:`PK_Encryption_Options`; new
     code should prefer to construct the options directly.

     For RSA and ElGamal the string names a :ref:`padding scheme <eme>`, for
     example "OAEP(SHA-256)" or "PKCS1v15". For SM2 encryption, the padding
     string specifies which hash function to use; normally this would be "SM3".

.. cpp:class:: DLIES_Encryptor

   .. deprecated:: 2.13.0

      DLIES should no longer be used

   Available in the header ``dlies.h``

   .. cpp:function:: DLIES_Encryptor(const DH_PrivateKey& own_priv_key, \
         RandomNumberGenerator& rng, \
         std::unique_ptr<KDF> kdf, \
         std::unique_ptr<MessageAuthenticationCode> mac, \
         size_t mac_key_len = 20)

      Where *kdf* is a key derivation function (see
      :ref:`key_derivation_function`) and *mac* is a
      MessageAuthenticationCode. The encryption is performed by XORing the
      message with a stream of bytes provided by the KDF.

   .. cpp:function:: DLIES_Encryptor(const DH_PrivateKey& own_priv_key, \
         RandomNumberGenerator& rng, \
         std::unique_ptr<KDF> kdf, \
         std::unique_ptr<Cipher_Mode> cipher, \
         size_t cipher_key_len, \
         std::unique_ptr<MessageAuthenticationCode> mac, \
         size_t mac_key_len = 20)

      Instead of XORing the message with KDF output, a cipher mode can be used

.. cpp:class:: ECIES_Encryptor

   Available in the header ``ecies.h``.

   .. warning::

      ECIES is standardized by various organizations (including IEEE and ISO)
      but unfortunately has dozens of different options which greatly hinder
      interoperability. ECDH key exchange with a static receiver key is much
      simpler, and provides similar security properties.

      Prefer HPKE in new systems.

   Parameters for encryption and decryption are set by the
   :cpp:class:`ECIES_System_Params` class which stores the EC domain parameters,
   the KDF (see :ref:`key_derivation_function`), the cipher (see
   :ref:`cipher_modes`) and the MAC.

   .. cpp:function:: ECIES_Encryptor(const PK_Key_Agreement_Key& private_key, \
         const ECIES_System_Params& ecies_params, \
         RandomNumberGenerator& rng)

      Where *private_key* is the key to use for the key agreement. The system
      parameters are specified in *ecies_params* and the RNG to use is passed in
      *rng*.

   .. cpp:function:: ECIES_Encryptor(RandomNumberGenerator& rng, \
         const ECIES_System_Params& ecies_params)

      Creates an ephemeral private key which is used for the key agreement.

   .. cpp:function:: void ECIES_Encryptor::set_initialization_vector(const InitializationVector& iv)

      Set a new initialization vector for the encryptor. This must be called
      before each message with a random nonce suitable for the chosen cipher. In
      the ECIES message format the nonce is not conveyed with the produced
      ciphertext, so it must be set separately.

      .. warning::

         The ECIES specification has a flaw that the initialization vector is
         not authenticated. If ECIES is used with a CBC mode cipher, an attacker
         can trivially modify ciphertexts by flipping bits, and may also be able
         to mount a padding oracle attack. To avoid this only use ECIES with an
         AEAD mode such as GCM, or additionally authenticate the IV by including
         it in the value passed to `set_label`. Alternately, use HPKE.

   .. cpp:function:: void ECIES_Encryptor::set_label(std::string_view label)

      Provide some additional data which is authenticated along with the ciphertext.

.. cpp:class:: PK_Decryptor

   Interface for public key decryption.

   .. cpp:function:: secure_vector<uint8_t> decrypt(std::span<const uint8_t> in) const

      Decrypts a message, throwing an exception in the case of failure.

      .. warning::

         If using PKCS1v1.5 encryption padding this function is not safe since
         it exposes via a side channel if the decryption succeeded or not. This
         side channel *is sufficient for an attacker to decrypt arbitrary
         messages and forge arbitrary signatures*. Use
         :cpp:func:`PK_Decryptor::decrypt_or_random` to avoid this situation.

   .. cpp:function:: secure_vector<uint8_t> decrypt_or_random(const uint8_t in[], \
                                               size_t length, \
                                               size_t expected_pt_len, \
                                               RandomNumberGenerator& rng) const

         Similar to `decrypt` except that if the decryption fails, or if the
         decrypted key is not of the expected length, then it returns a random
         string of the expected length. This hides the PKCS1v1.5 oracle.

   .. cpp:function:: secure_vector<uint8_t> decrypt_or_random(const uint8_t in[], \
                                               size_t length, \
                                               size_t expected_pt_len, \
                                               RandomNumberGenerator& rng, \
                                               const uint8_t required_content_bytes[], \
                                               const uint8_t required_content_offsets[], \
                                               size_t required_contents) const

         Similar to `decrypt` except that if the decryption fails, or if the
         decrypted key is not of the expected length, then it returns a random
         string of the expected length. This hides the PKCS1v1.5 oracle.

         This variant of the function is used if there are specific bytes within
         the message which must take on a certain value, rather than the
         encrypted "message" just being a random key, which is the more typical
         usage. If any of the required values are incorrect, then again a
         randomly generated key is returned to hide the PKCS1v1.5 oracle.

.. cpp:class:: PK_Decryptor_EME

   The decryption counterpart of :cpp:class:`PK_Encryptor_EME`, for RSA,
   ElGamal and SM2.

   .. cpp:function:: PK_Decryptor_EME(const Private_Key& key, \
         RandomNumberGenerator& rng, \
         const PK_Encryption_Options& options)

      Construct a decryptor for *key*. The *options* must be the same as those
      used to create the ciphertext (see :ref:`pk_encryption_options`).

      The passed *rng* object must outlive any PK operations object created using it.

   .. cpp:function:: PK_Decryptor_EME(const Private_Key& key, \
         RandomNumberGenerator& rng, \
         std::string_view padding, \
         std::string_view provider = "")

      Construct a decryptor using a padding string, which is translated into
      the equivalent :cpp:class:`PK_Encryption_Options` exactly as for
      :cpp:class:`PK_Encryptor_EME`.

      The passed *rng* object must outlive any PK operations object created using it.

Botan implements the following encryption algorithms. The string parameter
each accepts in the string based constructors is described below; the
equivalent options are listed in :ref:`pk_encryption_options`.

1. RSA. Requires a :ref:`padding scheme <eme>` as parameter.
#. DLIES (deprecated)
#. ECIES
#. SM2. Takes an optional ``HashFunction`` as parameter which defaults to SM3.
#. ElGamal. Requires a :ref:`padding scheme <eme>` as parameter.

.. _rsa_example:

Code Example: RSA Encryption
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The following code sample reads a PKCS #8 keypair from the passed location and
subsequently encrypts a fixed plaintext with the included public key, using OAEP
with SHA-256. For the sake of completeness, the ciphertext is then decrypted using
the private key.

.. literalinclude:: /../src/examples/rsa_encrypt.cpp
   :language: cpp

.. _eme:

Available encryption padding schemes
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. note::

   Padding schemes in the context of encryption are sometimes also called
   *Encoding Method for Encryption* (EME).

OAEP
""""

OAEP (called EME1 in IEEE 1363 and in earlier versions of the library)
as specified in PKCS#1 v2.0 (RFC 2437) or PKCS#1 v2.1 (RFC 3447).

- Name: ``OAEP``,
- Deprecated aliases: ``EME-OAEP``, ``EME1``
- Parameters specification:

  - ``(<HashFunction>)``
  - ``(<HashFunction>,MGF1)``
  - ``(<HashFunction>,MGF1(<HashFunction>))``
  - ``(<HashFunction>,MGF1(<HashFunction>),<optional label>)``

- The only Mask generation function available is MGF1, which is also the default.
- By default the same hash function will be used for the label and MGF1.
- By default the OAEP label is the empty string
- Examples:
  ``OAEP(SHA-256)``,
  ``OAEP(SHA-256,MGF1)``,
  ``OAEP(SHA-256,MGF1(SHA-512))``,
  ``OAEP(SHA-512,MGF1(SHA-512),TCPA)``
- With :cpp:class:`PK_Encryption_Options` the hash, MGF1 hash and label are
  given using ``with_hash``, ``with_mgf1_hash`` and ``with_context``
  respectively; ``OAEP(SHA-512,MGF1(SHA-512),TCPA)`` is equivalent to
  ``with_padding("OAEP").with_hash("SHA-512").with_context("TCPA")``.

PKCS #1 v1.5 Type 2 (encryption)
""""""""""""""""""""""""""""""""

PKCS #1 v1.5 Type 2 (encryption) padding.

Name: ``PKCS1v15``
Deprecated alias: ``EME-PKCS1-v1_5``

.. warning::

   PKCS v1.5 encryption padding is prone to oracle attacks (the Bleichenbacher
   attack, and the many variations thereof). Avoid it if at all possible. If you
   must use it, use :cpp:func:`PK_Decryptor::decrypt_or_random` function which
   can hide the decryption failures.

Raw EME
"""""""

Does not change the input during padding. Unpadding will strip leading zero bytes.

.. warning::

   This is extremely unsafe and only necessary in specialized situations. Don't
   use this unless you know what you are doing.

Name: ``Raw``

Public Key Signature Schemes
---------------------------------

Signatures are generated using :cpp:class:`PK_Signer` and verified using
:cpp:class:`PK_Verifier`. Both are configured with a
:cpp:class:`PK_Signature_Options` object, which specifies every detail of how the
signature is formed: the hash function, any padding scheme, the signature
encoding, and so on.

.. _stateful_signatures:

Managing Stateful Signature Keys
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

An XMSS, XMSS^MT or HSS-LMS private key can sign many messages. Each
signature consumes a different one-time signing key. Botan keeps the
index of the next unused key in memory. Even a failed signing attempt
can advance this index. :cpp:func:`Private_Key::remaining_operations`
tells you how many signatures the key can still produce.

.. warning::

   Reusing a one-time signing key can allow an attacker to forge signatures.
   **If you keep the private key across restarts, durably save its updated
   state before releasing each signature.** Otherwise a crash could leave
   you with a key that will reuse the same index.

Botan coordinates index allocation for copies of the same key within one
process only. Never let separate processes or machines sign independently
from copies of the same key. Your application must update the stored key.
Even within one process, concurrent writes can overwrite a newer state
with an older one.

A simple way to manage a persistent key is to give one signer exclusive
access for the entire operation.

#. Load the latest private key and sign the message. Keep the signature
   private for now.
#. Serialize the updated key. :cpp:func:`Private_Key::private_key_info`
   returns a complete, unencrypted PKCS #8 encoding. See
   :ref:`serializing_private_keys` for encrypted storage.
#. Atomically replace the stored key and ensure the update will survive a
   crash or power loss. Only then return, publish or store the signature.

If signing fails, save any change to the key state. If saving fails,
discard the signature and stop signing until you can safely store the
advanced state. Never resume signing from an old backup or a machine
snapshot. If you cannot establish the latest state, retire the key.

Prefer the stateless SLH-DSA for new designs. See :rfc:`8391` and
:rfc:`8554` for the state requirements of XMSS and LMS respectively, and
:rfc:`10033` for guidance on managing state and backups.

.. note::

   `NIST SP 800-208 <https://doi.org/10.6028/NIST.SP.800-208>`_ requires
   key generation and signing inside a hardware cryptographic module that
   prevents export of secret key material. Botan's software implementations
   support parameter sets from this publication but do not meet that
   hardware requirement.

.. _pk_signature_options:

Signature Options
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. versionadded:: 3.14.0

.. cpp:class:: PK_Signature_Options

   Describes how a signature is to be generated or verified. The object is
   built up in a builder style; each ``with_xxx`` function returns a new
   options object with that option added, so the calls can be chained::

      auto opts = Botan::PK_Signature_Options()
                     .with_hash("SHA-256")
                     .with_der_encoded_signature();

      Botan::PK_Signer signer(key, rng, opts);
      Botan::PK_Verifier verifier(key, opts);

   Every option that is set must be understood and acted upon by the signature
   scheme in use. If a scheme does not support an option (for example a context
   for RSA, or a padding scheme for Ed25519) then constructing the
   :cpp:class:`PK_Signer` or :cpp:class:`PK_Verifier` throws an exception which
   names the offending option(s); an option is never silently ignored. The
   options are validated when the signer or verifier is constructed, not when
   they are set.

   Each option can be set at most once; attempting to set an option a second time
   throws ``Invalid_State``.

   The signer and verifier must be configured compatibly. Most options (the
   hash, padding, encoding, context, and the prehash options) affect the
   signature itself and so must match on both sides. The exception is
   :cpp:func:`PK_Signature_Options::with_deterministic_signature`, which only
   affects signature generation and is ignored by :cpp:class:`PK_Verifier`.

   .. cpp:function:: PK_Signature_Options()

      Creates an empty set of options. This is sufficient for schemes which
      take no parameters (such as Ed25519, ML-DSA, or XMSS).

   .. cpp:function:: PK_Signature_Options with_hash(std::string_view hash)

      Specify the hash function used for signing and verification. Most, but not
      all, schemes require this; RSA, DSA, ECDSA, ECGDSA, ECKCDSA and GOST 34.10
      must be given a hash, while SM2 defaults to SM3 if none is given.

      Hash functions which do not provide meaningful collision resistance, such
      as checksums, MD4, MD5, or hashes with a very short output, are rejected.
      (As an exception, MD5 can still be used with RSA ``PKCS1v15``.)

      Schemes where the hash is fixed by the key (XMSS, XMSS^MT, HSS-LMS, SLH-DSA)
      accept this option only if it names the hash the operation uses, as reported by
      :cpp:func:`PK_Signer::hash_function`; so that name can always be passed
      to a verifier. Note that for SLH-DSA this is the function used to hash
      the message, which for the larger parameter sets is not the one named in
      the parameter set (for example SLH-DSA-SHA2-192s reports ``SHA-512``).
      Schemes which have no hash function parameter at all (Ed25519, Ed448,
      ML-DSA) reject it.

      An empty string is ignored, which allows passing through a possibly-unset
      user configuration.

   .. cpp:function:: PK_Signature_Options with_padding(std::string_view padding)

      Specify a padding scheme. This is only used for RSA, which requires it;
      see :ref:`rsa_padding` for the available schemes. All other schemes reject
      this option.

      An empty string is ignored.

   .. cpp:function:: PK_Signature_Options with_der_encoded_signature(bool der = true)

      Produce, or expect, a signature encoded as an ASN.1 ``SEQUENCE`` of two
      integers, rather than the default fixed-length concatenation of the two
      signature elements. This formatting is used in protocols such as TLS and
      in X.509 certificates.

      Supported by DSA, ECDSA, ECGDSA, ECKCDSA, GOST 34.10 and SM2; rejected by
      all other schemes.

   .. cpp:function:: PK_Signature_Options with_deterministic_signature(bool deterministic = true)

      Request a deterministic signature, that is one which depends only on the
      key and the message and not on the random number generator.

      Some schemes are always deterministic (for example RSA PKCS #1 v1.5,
      Ed25519, XMSS, XMSS^MT, HSS-LMS); these accept the option as it is trivially
      satisfied. DSA and ECDSA are randomized by default but can produce
      deterministic signatures using the RFC 6979 nonce derivation; this
      requires the ``rfc6979`` module, and if it is not included in the build
      the option is rejected with ``Not_Implemented``. ML-DSA and SLH-DSA use
      their "hedged" (randomized) variants by default, and this option selects
      the deterministic variant instead. Schemes which cannot produce a
      deterministic signature (for example RSA-PSS with a non-zero salt) reject
      the option.

      This option is ignored for verification.

   .. cpp:function:: PK_Signature_Options with_salt_size(size_t salt_size)

      Specify the size in bytes of the random salt. This applies to RSA with the
      ``PSS`` and ``ISO_9796_DS2`` padding schemes, where the salt size
      otherwise defaults to the output length of the hash function. When
      verifying a ``PSS`` signature, if a salt size is specified then the
      signature is only accepted if its salt has exactly that size; otherwise
      any salt size is accepted. For ``ISO_9796_DS2`` the salt size is part of
      the encoding, so the verifier must use the same size as the signer.

      ML-DSA also accepts this option, but only if the size equals the 32 bytes
      of randomness the scheme uses (64 for Dilithium), and not in combination
      with a deterministic signature.

   .. cpp:function:: PK_Signature_Options with_context(std::span<const uint8_t> context)
   .. cpp:function:: PK_Signature_Options with_context(std::string_view context)

      Specify a context which is bound into the signature. ML-DSA and SLH-DSA
      accept up to 255 bytes and default to an empty context. The verifier
      must use the same context as the signer.

      For SM2 the context is the user identifier ``IDA``. If no context is
      given, SM2 uses the default identifier ``1234567812345678`` specified
      in GM/T 0009-2012.

   .. cpp:function:: PK_Signature_Options with_prehash(std::optional<std::string> prehash = std::nullopt)

      Request that the library hash the message before signing it, for schemes
      which normally sign the entire message directly. Ed25519 and Ed448 are
      such schemes; they sign the full message (which consequently must be
      buffered in memory), but also define prehashed variants Ed25519ph and
      Ed448ph. Calling this with no argument selects the scheme's standard
      prehash (SHA-512 for Ed25519ph, SHAKE-256(512) for Ed448ph). Naming a
      hash function instead uses that function; for Ed25519 this selects the
      hash-then-sign construction used by GnuPG, which is not compatible with
      Ed25519ph even if SHA-512 is named. See :ref:`Ed25519_Ed448_variants`.

      The caller still provides the complete message, and the library computes
      the hash. Schemes which always hash the message as part of signing (DSA,
      ECDSA, RSA, ...) do not offer a separate prehash mode and reject this
      option, with the exception that DSA, ECDSA, ECGDSA and GOST 34.10 accept
      it if the named prehash is the same as the signature hash.

      This cannot be combined with
      :cpp:func:`PK_Signature_Options::with_externally_computed_prehash`.

   .. cpp:function:: PK_Signature_Options with_externally_computed_prehash(std::optional<std::string> hash = std::nullopt)

      Specify that the caller has already hashed the message. The data passed
      to the signer or verifier is then not the message but a digest of it, and
      is signed (or verified) directly without being hashed again.

      .. warning::

         This is intended for situations where the hash is computed by another
         component and only the digest is available for signing. Many ways of
         doing this are insecure. Don't use this unless you know what you are
         doing.

      The hash function the caller used may be named, either as the argument
      here or using :cpp:func:`PK_Signature_Options::with_hash` (if both are
      given they must agree). Naming it allows the scheme to check that the
      input has the correct length, and to identify the hash in the signature
      where the format requires it; for example a signature created with RSA
      ``PKCS1v15`` and an externally computed SHA-256 digest is identical to one
      created over the original message with ``PKCS1v15`` and ``SHA-256``. If no
      hash is named the input is signed as an opaque byte string of any length.

      This is supported by DSA, ECDSA, ECGDSA, GOST 34.10 (these four require
      the ``raw_hash`` module, and reject the option with ``Lookup_Error`` if
      it is not included in the build), SM2 (where the ``ZA`` identifier hash
      is then not computed and any context is rejected) and RSA with the
      ``PKCS1v15`` or ``Raw`` padding schemes. It is rejected by
      ECKCDSA (whose hash input includes a key-derived prefix), by the RSA
      padding schemes which must hash the message themselves, and by all other
      schemes.

      This cannot be combined with :cpp:func:`PK_Signature_Options::with_prehash`.

   .. cpp:function:: PK_Signature_Options with_explicit_trailer_field(bool trailer = true)

      Use the "explicit" trailer field, which identifies the hash function,
      rather than the "implicit" one. This only applies to the RSA
      ``ISO_9796_DS2`` and ``ISO_9796_DS3`` padding schemes, which default to
      the explicit trailer; all other schemes reject it.

   .. cpp:function:: PK_Signature_Options with_provider(std::string_view provider)

      Request a specific implementation. This is rarely needed.

   .. cpp:function:: std::string to_string() const

      Formats the options as a string, for debugging and error messages. The
      format is not fixed.

Signature Options Accepted by Each Scheme
""""""""""""""""""""""""""""""""""""""""""""""""

The following summarizes which options each signature scheme accepts; any
option not listed is rejected when the signer or verifier is constructed.

- **RSA**: requires a padding scheme, and (except for ``Raw`` padding) a hash.
  See :ref:`rsa_padding`. Additionally accepts a salt size (``PSS``,
  ``ISO_9796_DS2``), an explicit trailer field (``ISO_9796_DS2``,
  ``ISO_9796_DS3``), an externally computed prehash (``PKCS1v15``, ``Raw``),
  and a deterministic signature (``PKCS1v15``, ``X9.31``, ``ISO_9796_DS3``,
  and ``PSS`` or ``ISO_9796_DS2`` with a salt size of zero).
- **DSA** and **ECDSA**: require a hash. Accept DER encoding, a deterministic
  signature (RFC 6979), and an externally computed prehash.
- **ECGDSA** and **GOST 34.10**: require a hash. Accept DER encoding and an
  externally computed prehash.
- **ECKCDSA**: requires a hash, which must have a defined block size. Accepts DER
  encoding.
- **SM2**: accepts a hash (default SM3), whose output length must match the size
  of the group, a context (the user identifier), DER encoding, and an externally
  computed prehash.
- **Ed25519** and **Ed448**: take no hash. Accept a prehash and a deterministic
  signature (they are always deterministic).
- **ML-DSA** (and Dilithium): accept a deterministic signature, and a salt size
  equal to the scheme's randomness length. ML-DSA also accepts a context.
- **SLH-DSA**, **XMSS**, **XMSS^MT**, **HSS-LMS**: accept a hash only if it names
  the hash the operation reports. SLH-DSA accepts a context and uses randomized
  signatures by default, with an option for deterministic signing. XMSS, XMSS^MT
  and HSS-LMS are always deterministic.

Signing and Verifying
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Signature generation is performed using

.. cpp:class:: PK_Signer

   .. cpp:function:: PK_Signer(const Private_Key& key, \
      RandomNumberGenerator& rng, \
      const PK_Signature_Options& options = PK_Signature_Options())

      Constructs a new signer object for the private key *key*, configured as
      described by *options* (see :ref:`pk_signature_options`). The key must
      support signature operations. In the current version of the library, this
      includes RSA, ECDSA, ML-DSA, ECKCDSA, ECGDSA, SM2, and others.

      The passed *rng* object must outlive any PK operations object created using it.

      Most common algorithms, including RSA and ECDSA, require the options to
      specify at least a hash function (and for RSA, a padding scheme). Schemes
      without any parameters, such as Ed25519, ML-DSA or XMSS, can be used with
      the default options.

      Any option not supported by the key's algorithm causes an exception.

   .. cpp:function:: PK_Signer(const Private_Key& key, \
      RandomNumberGenerator& rng, \
      std::string_view padding, \
      Signature_Format format = Signature_Format::Standard, \
      std::string_view provider = "")

      Constructs a new signer using the hash/padding specified by the string
      *padding*, which is the interface available in previous versions of
      Botan. The string is translated into the equivalent
      :cpp:class:`PK_Signature_Options`; new code should prefer to construct
      the options directly.

      The passed *rng* object must outlive any PK operations object created using it.

      The proper value of *padding* depends on the algorithm. For many signature
      schemes including ECDSA and DSA, simply naming a hash function like
      "SHA-256" is all that is required.

      For RSA, more complicated padding is required. The two most common schemes
      for RSA signature padding are PSS and PKCS1v1.5, so you must specify both
      the padding mechanism as well as a hash, for example "PSS(SHA-256)"
      or "PKCS1v15(SHA-256)".

      Certain newer signature schemes, especially post-quantum based ones, hardcode the
      hash function associated with their signatures, and no configuration is
      possible. In this case *padding* should be left blank, or may possibly be used to identify
      some algorithm-specific option. For instance ML-DSA may be parameterized with
      "Randomized" or "Deterministic" to choose if the generated signature is randomized or
      not. If left blank, a default is chosen.

      Another available option, usable in certain specialized scenarios, is using
      padding scheme "Raw", where the provided input is treated as if it was
      already hashed, and directly signed with no other processing. This
      corresponds to :cpp:func:`PK_Signature_Options::with_externally_computed_prehash`.

      The *format* defaults to ``Standard`` which is either the usual, or the
      only, available formatting method, depending on the algorithm. For certain
      signature schemes including ECDSA, DSA, ECGDSA and ECKCDSA you can also use
      ``DerSequence``, which will format the signature as an ASN.1 SEQUENCE
      value. This formatting is used in protocols such as TLS and Bitcoin. This
      corresponds to :cpp:func:`PK_Signature_Options::with_der_encoded_signature`.

      .. note::

         Botan both supports non-deterministic and deterministic (as per RFC
         6979) DSA and ECDSA signatures. Either type of signature can be verified
         by any other (EC)DSA library, regardless of which mode it prefers. With
         the string interface, a deterministic signature can be requested by
         appending ",Deterministic" to the hash name, eg "SHA-256,Deterministic";
         this requires the ``rfc6979`` module.

   .. cpp:function:: void update(const uint8_t* in, size_t length)
   .. cpp:function:: void update(std::span<const uint8_t> in)
   .. cpp:function:: void update(uint8_t in)

      These add more data to be included in the signature computation. Typically, the
      input will be provided directly to a hash function.

   .. cpp:function:: std::vector<uint8_t> signature(RandomNumberGenerator& rng)

      Creates the signature and returns it. The rng may or may not be used,
      depending on the scheme.

      For persistent :ref:`stateful keys <stateful_signatures>`, save the
      updated private key durably before releasing the signature.

   .. cpp:function:: std::vector<uint8_t> sign_message( \
      const uint8_t* in, size_t length, RandomNumberGenerator& rng)

   .. cpp:function:: std::vector<uint8_t> sign_message( \
       std::span<const uint8_t> in, RandomNumberGenerator& rng)

      These functions are equivalent to calling :cpp:func:`PK_Signer::update` and then
      :cpp:func:`PK_Signer::signature`. Any data previously provided using ``update`` will
      also be included in the signature.

   .. cpp:function:: size_t signature_length() const

      Return an upper bound on the length of the signatures returned by this object.

   .. cpp:function:: AlgorithmIdentifier algorithm_identifier() const

      Return an algorithm identifier appropriate to identify signatures generated
      by this object in an X.509 structure.

   .. cpp:function:: std::string hash_function() const

      Return the hash function which is being used

Signatures are verified using

.. cpp:class:: PK_Verifier

   .. cpp:function:: PK_Verifier(const Public_Key& pub_key, \
          const PK_Signature_Options& options = PK_Signature_Options())

      Construct a new verifier for signatures associated with public key
      *pub_key*. The *options* should be the same as those used by the signer
      (see :ref:`pk_signature_options`); the deterministic signature option is
      ignored, as it does not affect verification.

   .. cpp:function:: PK_Verifier(const Public_Key& pub_key, \
          std::string_view padding, \
          Signature_Format format = Signature_Format::Standard, \
          std::string_view provider = "")

      Construct a new verifier for signatures associated with public key *pub_key*. The
      *padding* and *format* should be the same as that used by the signer. As
      with :cpp:class:`PK_Signer`, the string is translated into the equivalent
      :cpp:class:`PK_Signature_Options`.

   .. cpp:function:: void update(const uint8_t* in, size_t length)
   .. cpp:function:: void update(std::span<const uint8_t> in)
   .. cpp:function:: void update(uint8_t in)

      Add further message data that is purportedly associated with the
      signature that will be checked.

   .. cpp:function:: bool check_signature(const uint8_t* sig, size_t length)
   .. cpp:function:: bool check_signature(std::span<const uint8_t> sig)

      Check to see if *sig* is a valid signature for the message data that was written
      in. Return true if so. This function clears the internal message state, so after
      this call you can call :cpp:func:`PK_Verifier::update` to start verifying another
      message.

   .. cpp:function:: bool verify_message(const uint8_t* msg, size_t msg_length, \
                                         const uint8_t* sig, size_t sig_length)

   .. cpp:function:: bool verify_message(std::span<const uint8_t> msg, \
                                         std::span<const uint8_t> sig)

      These are equivalent to calling :cpp:func:`PK_Verifier::update` on *msg* and then
      calling :cpp:func:`PK_Verifier::check_signature` on *sig*. Any data previously
      provided to :cpp:func:`PK_Verifier::update` will also be included.

Botan implements the following signature algorithms. The string parameter
each accepts in the string based constructors is described below; the
equivalent options are listed in :ref:`pk_signature_options`.

1. RSA. Requires a :ref:`padding scheme <rsa_padding>` as parameter.
#. DSA. Requires a :ref:`hash function <sig_with_hash>` as parameter.
#. ECDSA. Requires a :ref:`hash function <sig_with_hash>` as parameter.
#. ECGDSA. Requires a :ref:`hash function <sig_with_hash>` as parameter.
#. ECKDSA.
   Requires a :ref:`hash function <sig_with_hash>` as parameter,
   not supporting ``Raw``.
#. GOST 34.10-2001.
   Requires a :ref:`hash function <sig_with_hash>` as parameter.
#. Ed25519 and Ed448. See :ref:`Ed25519_Ed448_variants` for parameters.
#. SM2.
   Takes one of the following as parameter:

   - ``<user ID>`` (uses ``SM3``)
   - ``<user ID>,<HashFunction>``

#. ML-DSA (Dilithium).
   Takes the optional parameter ``Deterministic`` or ``Randomized`` (default).
   ML-DSA additionally accepts an application context string of at most 255
   bytes via ``PK_Signature_Options::with_context`` (FIPS 204, Algorithm 2);
   the same context must be given for verification. The pre-standard Dilithium
   round 3 variants do not support a context.
#. SLH-DSA.
   Takes the optional parameter ``Deterministic`` or ``Randomized`` (default).
   SLH-DSA accepts an application context of up to 255 bytes via
   ``PK_Signature_Options::with_context``. SPHINCS+ does not support a context.
#. XMSS. Takes no parameter.
#. XMSSMT. Takes no parameter.
#. HSS-LMS. Takes no parameter.

.. _ecdsa_example:

Code Example: ECDSA Signature
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The following sample program below demonstrates the generation of a new ECDSA keypair over
the curve secp512r1 and a ECDSA signature using SHA-256. Subsequently the computed
signature is validated.

.. literalinclude:: /../src/examples/ecdsa.cpp
   :language: cpp

.. _rsa_padding:

RSA signature padding schemes
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

These signature padding mechanisms are specific to RSA; no other public
key algorithms included in Botan make use of then. For historical reasons,
many different padding schemes have been defined for RSA over the years.
The most common are PSS and the (now obsolete) PKCS1v15.

.. note::

   Padding schemes in the context of signatures are sometimes also called
   *Encoding methods for signatures with appendix* (EMSA).

PKCS #1 v1.5 Type 1 (signature)
"""""""""""""""""""""""""""""""

PKCS #1 v1.5 Type 1 (signature) padding, aka EMSA3 in IEEE 1363.

.. note::

   While not as actively unsafe as PKCS1v15 encryption padding is,
   PKCS1 signature padding is considered quite obsolete.

- Name: ``PKCS1v15``
- Deprecated aliases: ``EMSA_PKCS1``, ``EMSA-PKCS1-v1_5``, ``EMSA3``
- Parameters specification:

  - ``(<HashFunction>)``
  - ``(Raw,<optional HashFunction>)``

- The raw variant encodes a precomputed hash,
  optionally with the digest ID of the given hash. With
  :cpp:class:`PK_Signature_Options` this is selected using
  :cpp:func:`PK_Signature_Options::with_externally_computed_prehash`.
- Examples:
  ``PKCS1v15(SHA-256)``,
  ``PKCS1v15(Raw)``,
  ``PKCS1v15(Raw,MD5)``,

Probabilistic signature scheme (PSS)
"""""""""""""""""""""""""""""""""""""""

Called EMSA4 in IEEE 1363.

- Name: ``PSS``
- Deprecated aliases: ``EMSA-PSS``, ``PSSR``, ``PSS-MGF1``, ``EMSA4``
- Parameters specification:

  - ``(<HashFunction>)``
  - ``(<HashFunction>,MGF1,<optional salt size>)``

- Examples:
  ``PSS(SHA-256)``,
  ``PSS(SHA-256,MGF1,32)``,

There also exists a raw version,
which accepts a pre-hashed buffer instead of the message.
Don't use this unless you know what you are doing.

- Name: ``PSS_Raw``
- Deprecated alias: ``PSSR_Raw``
- Parameters specification:

  - ``(<HashFunction>)``
  - ``(<HashFunction>,MGF1,<optional salt size>)``

ISO-9796-2
""""""""""

The ISO-9796-2 padding schemes are used for signatures in the EMV contactless
payment card system. There is likely no reason to use it in other contexts.

ISO-9796-2 - Digital signature scheme 2 (probabilistic).

- Name: ``ISO_9796_DS2``
- Parameters specification:

  - ``(<HashFunction>)``
  - ``(<HashFunction>,<exp|imp>,<optional salt size>)``

- Defaults to the explicit mode.
- Examples:
  ``ISO_9796_DS2(RIPEMD-160)``,
  ``ISO_9796_DS2(RIPEMD-160,imp)``

ISO-9796-2 - Digital signature scheme 3 (deterministic),
i.e. DS2 without a salt.

- Name: ``ISO_9796_DS3``
- Parameters specification:

  - ``(<HashFunction>)``
  - ``(<HashFunction>,<exp|imp>``

- Defaults to the explicit mode.
- Examples:
  ``ISO_9796_DS3(RIPEMD-160)``,
  ``ISO_9796_DS3(RIPEMD-160,imp)``,

X9.31
"""""

Padding scheme from ANSI X9.31. Called EMSA2 in IEEE 1363.

.. deprecated:: 3.7.0

   X9.31 signatures are obsolete, and support for it is deprecated

- Name: ``X9.31``
- Deprecated aliases: ``EMSA2``, ``EMSA_X931``
- Parameters specification:
  ``(<HashFunction>)``
- Example: ``X9.31(SHA-256)``

Raw
""""""""

Sign inputs directly with no hashing or padding

.. warning::

   This exists as an escape hatch allowing an application to define some
   protocol-specific padding scheme, and using it in a naive way is completely
   insecure. Don't use this unless you know what you are doing.

- Name: ``Raw``
- Parameters specification:
  ``(<optional HashFunction>)``
- Examples:
  ``Raw``,
  ``Raw(SHA-256)``
- With :cpp:class:`PK_Signature_Options`, the optional hash is given using
  :cpp:func:`PK_Signature_Options::with_externally_computed_prehash`.

.. _sig_with_hash:

Signature with Hash
~~~~~~~~~~~~~~~~~~~

For many signature schemes including ECDSA and DSA,
simply naming a hash function like ``SHA-256`` is all that is required.

.. note::

   Previous versions of Botan required using a hash specifier like
   ``EMSA1(SHA-256)`` when generating or verifying ECDSA/DSA signatures, with
   the specified hash. The ``EMSA1`` was a reference to a now obsolete IEEE
   standard.

Parameters specification:

- ``<HashFunction>``
- ``EMSA1(<HashFunction>)`` [deprecated]

There also exists a raw mode, which accepts a pre-hashed buffer
instead of the message.

.. warning::

   This is used for situations where somehow the hash is computed by another
   module and then signed. Many ways of doing this are insecure. Don't use this
   unless you know what you are doing.

Parameters specification:

- ``Raw``
- ``Raw(<HashFunction>)``

With :cpp:class:`PK_Signature_Options`, this mode is selected using
:cpp:func:`PK_Signature_Options::with_externally_computed_prehash`.

.. _Ed25519_Ed448_variants:

Ed25519 and Ed448 Variants
~~~~~~~~~~~~~~~~~~~~~~~~~~

.. warning::

   Ed25519 and Ed448 have different verification criteria, depending
   on the implementation. This can be problematic in systems which rely on
   consensus - see `It’s 255:19AM. Do you know what your validation criteria
   are? <https://hdevalence.ca/blog/2020-10-04-its-25519am>`_ for details.

Most signature schemes in Botan follow a hash-then-sign paradigm. That is, the
entire message is digested to a fixed length representative using a collision
resistant hash function, and then the digest is signed. Ed25519 and Ed448 instead sign
the message directly. This is beneficial, in that the design should
remain secure even in the (extremely unlikely) event that a collision attack on
SHA-512 is found. However it means the entire message must be buffered in
memory, which can be a problem for many applications which might need to sign
large inputs. To use this variety of Ed25519/Ed448, use a padding name of "Pure".

This is the default mode if no padding name is given.

Parameter specification:
``Pure`` / ``Identity``

Ed25519ph (or Ed448) (pre-hashed) instead hashes the message with SHA-512 (or SHAKE256(512))
and then signs the digest plus a special prefix specified in RFC 8032. To use it, specify
padding name "Ed25519ph" (or "Ed448ph"), or with :cpp:class:`PK_Signature_Options`
call :cpp:func:`PK_Signature_Options::with_prehash` with no argument.

Parameter specification:
``Ed25519ph``

Another variant of pre-hashing is used by GnuPG. There the message is digested
with some hash function, then the digest is signed. To use it, specify any collision
resistant hash function (or pass its name to :cpp:func:`PK_Signature_Options::with_prehash`).
Even if SHA-512 is used, this variant is not compatible with Ed25519ph.

Parameter specification:
``<HashFunction>``

For best interop with other systems, prefer "Ed25519ph".

Key Agreement
---------------------------------

Key agreement is a scheme where two parties exchange public keys, after which it is
possible for them to derive a secret key which is known only to the two of them.

There are different approaches possible for key agreement. In many protocols, both parties
generate a new key, exchange public keys, and derive a secret, after which they throw away
their private keys, using them only the once. However this requires the parties to both be
online and able to communicate with each other.

In other protocols, one of the parties publishes their public key online in some way, and
then it is possible for someone to send encrypted messages to that recipient by generating
a new keypair, performing key exchange with the published public key, and then sending
both the message along with their ephemeral public key. Then the recipient uses the
provided public key along with their private key to complete the key exchange, recover the
shared secret, and decrypt the message.

Typically the raw output of the key agreement function is not uniformly distributed,
and may not be of an appropriate length to use as a key. To resolve these problems,
key agreement will use a :ref:`key_derivation_function` on the shared secret to
produce an output of the desired length.

1. ECDH over GF(p) Weierstrass curves
#. ECDH over x25519 or x448
#. DH over prime fields

How the agreed value is turned into the shared key is specified using a
:cpp:class:`PK_Key_Agreement_Options` object.

.. _pk_key_agreement_options:

Key Agreement Options
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. versionadded:: 3.14.0

.. cpp:class:: PK_Key_Agreement_Options

   Describes how the shared key is derived from the agreed value. As with
   :cpp:class:`PK_Signature_Options`, the object is built up in a builder
   style; each ``with_xxx`` function returns a new options object with that
   option added::

      auto opts = Botan::PK_Key_Agreement_Options().with_kdf("HKDF(SHA-256)");

      Botan::PK_Key_Agreement ka(priv_key, rng, opts);

   Every option that is set must be understood by the scheme in use, otherwise
   constructing the :cpp:class:`PK_Key_Agreement` throws an exception naming
   the offending option(s). Each option can be set at most once. Both parties
   must use the same options to arrive at the same shared key.

   The agreed value is never a uniformly random key: for ECDH it is the x
   coordinate of a curve point, for DH a group element, and for X25519/X448 the
   output of the Montgomery ladder. So, unlike :cpp:class:`PK_KEM_Options`,
   there is no usable default; the caller must either specify a KDF or
   explicitly ask for the raw value, and the default options are rejected.

   .. cpp:function:: PK_Key_Agreement_Options()

      Creates an empty set of options. These are always rejected; see above.

   .. cpp:function:: PK_Key_Agreement_Options with_kdf(std::string_view kdf)

      Derive the shared key from the agreed value using the named
      :ref:`key derivation function <key_derivation_function>`. The salt and
      the key length passed to :cpp:func:`PK_Key_Agreement::derive_key` are
      inputs to the KDF, so any length of key can be requested. The name must
      not be empty.

      For keys held in a PKCS#11 token the derivation is performed by the
      token, and this instead names the PKCS#11 key derivation function by its
      hash (``SHA-256`` and so on), optionally followed by ``,Cofactor`` to
      select the cofactor variant of the mechanism; see :doc:`pkcs11`. Naming
      ``Raw`` here is rejected; the raw value is requested with
      :cpp:func:`PK_Key_Agreement_Options::with_raw_shared_key` as for any
      other key. The one exception is ``Raw,Cofactor``, the cofactor variant
      with raw output, which cannot otherwise be expressed.

      This cannot be combined with
      :cpp:func:`PK_Key_Agreement_Options::with_raw_shared_key`.

   .. cpp:function:: PK_Key_Agreement_Options with_raw_shared_key()

      Return the agreed value itself as the shared key, without applying a
      KDF. The key length passed to :cpp:func:`PK_Key_Agreement::derive_key` is
      then ignored (the result has length :cpp:func:`PK_Key_Agreement::agreed_value_size`)
      and no salt may be given. This acknowledges that the application will
      process the raw value itself, as for example TLS does in its key
      schedule.

      This cannot be combined with :cpp:func:`PK_Key_Agreement_Options::with_kdf`.

   .. cpp:function:: PK_Key_Agreement_Options with_provider(std::string_view provider)

      Request a specific implementation. This is rarely needed.

   .. cpp:function:: std::string to_string() const

      Formats the options as a string, for debugging and error messages. The
      format is not fixed.

Deriving Keys
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. cpp:class:: PK_Key_Agreement

  .. cpp:function:: PK_Key_Agreement(const Private_Key& key, \
                    RandomNumberGenerator& rng, \
                    const PK_Key_Agreement_Options& options)

      Set up to perform key derivation using the given private key, configured
      as described by *options* (see :ref:`pk_key_agreement_options`).

  .. cpp:function:: PK_Key_Agreement(const Private_Key& key, \
                    RandomNumberGenerator& rng, \
                    std::string_view kdf, \
                    std::string_view provider = "")

      Set up to perform key derivation using the given private key and the
      KDF named by the string *kdf*, which is the interface available in
      previous versions of Botan. The string must either name a KDF (equivalent
      to :cpp:func:`PK_Key_Agreement_Options::with_kdf`) or be "Raw" (equivalent
      to :cpp:func:`PK_Key_Agreement_Options::with_raw_shared_key`); an empty
      string is rejected, as it always has been. New code should prefer to
      construct the options directly.

  .. cpp:function:: size_t agreed_value_size() const

      Return the byte length of what the underlying key agreement outputs.
      For example ECDH with secp384r1 will return 48, while finite field
      Diffie-Hellman with a 2048 bit modulus will return 256.

  .. cpp:function:: SymmetricKey derive_key(size_t key_len, \
                    const uint8_t peer_key[], \
                    size_t peer_key_len, \
                    const uint8_t salt[], \
                    size_t salt_len) const

  .. cpp:function:: SymmetricKey derive_key(size_t key_len, \
                    std::span<const uint8_t> peer_key, \
                    const uint8_t salt[], size_t salt_len) const

  .. cpp:function:: SymmetricKey derive_key(size_t key_len, \
                    const uint8_t peer_key[], size_t peer_key_len, \
                    const std::string& salt = "") const

  .. cpp:function:: SymmetricKey derive_key(size_t key_len, \
                    std::span<const uint8_t> peer_key, \
                    const std::string& salt = "") const

     Return a shared secret key.

     The *peer_key* parameter must be the public key associated with the other party.

     The shared key will be of length *key_len*. If the KDF cannot accommodate
     outputs of this size (only likely for very large values, or if using KDF1),
     an exception will be thrown. If a KDF is not in use (the raw shared key was
     requested), *key_len* is ignored and this function will always return
     directly what the agreement scheme output, of length equal to
     :cpp:func:`agreed_value_size`.

     The *salt* will be hashed along with the shared secret by the KDF; this can
     be useful to bind the shared secret to a specific usage. If a KDF is not
     being used then any non-empty salt will be rejected.

.. _ecdh_example:

Code Example: ECDH Key Agreement
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The code below performs an unauthenticated ECDH key agreement using the secp521r1 elliptic
curve and applies the key derivation function KDF2(SHA-256) with 256 bit output length to
the computed shared secret.

.. literalinclude:: /../src/examples/ecdh.cpp
   :language: cpp

Key Encapsulation
-------------------

Key encapsulation (KEM) is a variation on public key encryption which is commonly used by
post-quantum secure schemes. Instead of choosing a random secret and encrypting it, as in
typical public key encryption, a KEM encryption takes no inputs and produces two values,
the shared secret and the encapsulated key. The decryption operation takes in the
encapsulated key and returns the shared secret.

How the shared secret is turned into the shared key returned to the
application is specified using a :cpp:class:`PK_KEM_Options` object.

.. _pk_kem_options:

KEM Options
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. versionadded:: 3.14.0

.. cpp:class:: PK_KEM_Options

   Describes how the shared key is derived from the KEM's output. As with
   :cpp:class:`PK_Signature_Options`, the object is built up in a builder
   style; each ``with_xxx`` function returns a new options object with that
   option added::

      auto opts = Botan::PK_KEM_Options().with_kdf("HKDF(SHA-256)");

      Botan::PK_KEM_Encryptor enc(pub_key, opts);
      Botan::PK_KEM_Decryptor dec(priv_key, rng, opts);

   Every option that is set must be understood by the scheme in use, otherwise
   constructing the :cpp:class:`PK_KEM_Encryptor` or
   :cpp:class:`PK_KEM_Decryptor` throws an exception naming the offending
   option(s). Each option can be set at most once. The encryptor and decryptor
   must be configured identically.

   The raw output of a KEM is not always suitable for direct use as a key. For
   schemes such as ML-KEM, FrodoKEM and Classic McEliece the output is already a
   uniformly random string of the right size, and it is returned directly unless
   a KDF is requested. For others it is not: the output of RSA-KEM or HyMES
   McEliece is a random group element, and a key agreement scheme used as a KEM
   (as in the hybrid KEMs used by TLS) produces a group element or a
   concatenation of secrets. Such schemes reject the default options; the
   caller must either specify a KDF or explicitly ask for the raw output.

   .. cpp:function:: PK_KEM_Options()

      Creates an empty set of options. For KEMs whose output is a uniform key
      this returns that output; all other KEMs reject it.

   .. cpp:function:: PK_KEM_Options with_kdf(std::string_view kdf)

      Derive the shared key from the KEM output using the named
      :ref:`key derivation function <key_derivation_function>`. The salt and
      the desired key length passed to the encapsulation and decapsulation
      functions are inputs to the KDF, so any length of key can be requested.
      The name must not be empty.

      This cannot be combined with
      :cpp:func:`PK_KEM_Options::with_raw_shared_key`.

   .. cpp:function:: PK_KEM_Options with_raw_shared_key()

      Return the raw output of the KEM as the shared key, without applying a
      KDF. The desired key length passed to the encapsulation and decapsulation
      functions is then ignored (the key has the KEM's fixed output length,
      see ``shared_key_length``), and no salt may be given.

      For KEMs with a uniform output this is the same as the default; for the
      others it acknowledges that the application will process the raw value
      itself. The TLS hybrid KEMs support only this option, as TLS hashes the
      concatenated secrets in its own key schedule.

      This cannot be combined with :cpp:func:`PK_KEM_Options::with_kdf`.

   .. cpp:function:: PK_KEM_Options with_provider(std::string_view provider)

      Request a specific implementation. This is rarely needed.

   .. cpp:function:: std::string to_string() const

      Formats the options as a string, for debugging and error messages. The
      format is not fixed.

Encapsulating and Decapsulating
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. cpp:class:: PK_KEM_Encryptor

  .. cpp:function:: PK_KEM_Encryptor(const Public_Key& key, \
                       const PK_KEM_Options& options)

     Create a KEM encryptor, configured as described by *options* (see
     :ref:`pk_kem_options`).

  .. cpp:function:: PK_KEM_Encryptor(const Public_Key& key, \
                       std::string_view kdf = "", \
                       std::string_view provider = "")

     Create a KEM encryptor using a string parameter, which is the interface
     available in previous versions of Botan. The string must either name a
     KDF (equivalent to :cpp:func:`PK_KEM_Options::with_kdf`) or be "Raw"
     (equivalent to :cpp:func:`PK_KEM_Options::with_raw_shared_key`); an
     empty string is rejected, as it always has been. New code should prefer
     to construct the options directly.

  .. cpp:function:: size_t shared_key_length(size_t desired_shared_key_len) const

     Size in bytes of the shared key being produced by this PK_KEM_Encryptor.

  .. cpp:function:: size_t encapsulated_key_length() const

     Size in bytes of the encapsulated key being produced by this PK_KEM_Encryptor.

  .. cpp:function:: KEM_Encapsulation encrypt(RandomNumberGenerator& rng, \
                                size_t desired_shared_key_len = 32, \
                                std::span<const uint8_t> salt = {})

     Perform a key encapsulation operation with the result being returned
     as a convenient struct.

  .. cpp:function:: void encrypt(std::span<uint8_t> out_encapsulated_key, \
                   std::span<uint8_t> out_shared_key, \
                   RandomNumberGenerator& rng, \
                   size_t desired_shared_key_len = 32, \
                   std::span<const uint8_t> salt = {})

     Perform a key encapsulation operation by passing in out-buffers of
     the correct output length. Use encapsulated_key_length() and
     shared_key_length() to pre-allocate the output buffers.

  .. cpp:function:: void encrypt(secure_vector<uint8_t>& out_encapsulated_key, \
                   secure_vector<uint8_t>& out_shared_key, \
                   size_t desired_shared_key_len, \
                   RandomNumberGenerator& rng, \
                   std::span<const uint8_t> salt)

      Perform a key encapsulation operation by passing in out-vectors
      that will be re-allocated to the correct output size.

.. cpp:class:: KEM_Encapsulation

  .. cpp:function::  std::vector<uint8_t> encapsulated_shared_key() const

  .. cpp:function:: secure_vector<uint8_t> shared_key() const

.. cpp:class:: PK_KEM_Decryptor

  .. cpp:function:: PK_KEM_Decryptor(const Private_Key& key, \
                       RandomNumberGenerator& rng, \
                       const PK_KEM_Options& options)

     Create a KEM decryptor. The *options* must be the same as those used by
     the encryptor (see :ref:`pk_kem_options`).

  .. cpp:function:: PK_KEM_Decryptor(const Private_Key& key, \
                       RandomNumberGenerator& rng, \
                       std::string_view kdf = "", \
                       std::string_view provider = "")

     Create a KEM decryptor using a string parameter, translated into the
     equivalent :cpp:class:`PK_KEM_Options` exactly as for
     :cpp:class:`PK_KEM_Encryptor`.

  .. cpp:function:: size_t encapsulated_key_length() const

     Size in bytes of the encapsulated key expected by this PK_KEM_Decryptor.

  .. cpp:function:: size_t shared_key_length(size_t desired_shared_key_len) const

     Size in bytes of the shared key being produced by this PK_KEM_Encryptor.

  .. cpp:function:: secure_vector<uint8> decrypt(std::span<const uint8> encapsulated_key, \
                    size_t desired_shared_key_len, \
                    std::span<const uint8_t> salt)

      Perform a key decapsulation operation

  .. cpp:function:: void decrypt(std::span<uint8_t> out_shared_key, \
                   std::span<const uint8_t> encap_key, \
                   size_t desired_shared_key_len = 32, \
                   std::span<const uint8_t> salt = {})

      Perform a key decapsulation operation by passing in a pre-allocated
      out-buffer. Use shared_key_length() to determine the byte-length required.

Botan implements the following KEM schemes:

1. RSA (RSA-KEM). The raw output is not a uniform key, so a KDF (or the raw
   shared key) must be requested explicitly.
#. ML-KEM (formerly known as Kyber). The raw output is a uniform 32 byte key.
#. FrodoKEM. The raw output is a uniform key.
#. Classic McEliece. The raw output is a uniform key.
#. HyMES McEliece (deprecated). The raw output is not a uniform key.

.. _mlkem_example:

Code Example: ML-KEM
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The code below demonstrates key encapsulation using ML-KEM (FIPS 203), formerly
known as Kyber.

.. literalinclude:: /../src/examples/ml_kem.cpp
   :language: cpp

.. _mceliece:

HyMES McEliece cryptosystem
------------------------------

McEliece is a cryptographic scheme based on error correcting codes which is
thought to be resistant to quantum computers. First proposed in 1978, it is fast
and patent-free. Variants have been proposed and broken, but with suitable
parameters the original scheme remains secure. However the public keys are quite
large, which has hindered deployment in the past.

The implementation of McEliece in Botan was contributed by cryptosource GmbH. It
is based on the implementation HyMES, with the kind permission of Nicolas
Sendrier and INRIA to release a C++ adaption of their original C code under the
Botan license. It was then modified by Falko Strenzke to add side channel and
fault attack countermeasures. You can read more about the implementation at
http://www.cryptosource.de/docs/mceliece_in_botan.pdf

Encryption in the McEliece scheme consists of choosing a message block of size
`n`, encoding it in the error correcting code which is the public key, then
adding `t` bit errors. The code is created such that knowing only the public
key, decoding `t` errors is intractable, but with the additional knowledge of
the secret structure of the code a fast decoding technique exists.

The McEliece implementation in HyMES, and also in Botan, uses an optimization to
reduce the public key size, by converting the public key into a systemic code.
This means a portion of the public key is a identity matrix, and can be excluded
from the published public key. However it also means that in McEliece the
plaintext is represented directly in the ciphertext, with only a small number of
bit errors. Thus it is absolutely essential to only use McEliece with a CCA2
secure scheme.

The deprecated McEliece implementation only supports the following parameter
sets. For a given security level (SL) a McEliece key would use parameters n and
t, and have the corresponding key sizes listed:

+-----+------+-----+---------------+----------------+
| SL  |   n  |   t | public key KB | private key KB |
+=====+======+=====+===============+================+
|  80 | 1632 |  33 |            59 |            140 |
+-----+------+-----+---------------+----------------+
| 107 | 2480 |  45 |           128 |            300 |
+-----+------+-----+---------------+----------------+
| 128 | 2960 |  57 |           195 |            459 |
+-----+------+-----+---------------+----------------+
| 147 | 3408 |  67 |           265 |            622 |
+-----+------+-----+---------------+----------------+
| 191 | 4624 |  95 |           516 |           1234 |
+-----+------+-----+---------------+----------------+
| 256 | 6624 | 115 |           942 |           2184 |
+-----+------+-----+---------------+----------------+

You can check the speed of McEliece with the suggested parameters above
using ``botan speed McEliece``

Classic McEliece KEM
--------------------

`Classic McEliece <https://classic.mceliece.org/>`_ is an IND-CCA2 secure key
encapsulation algorithm based on the McEliece cryptosystem introduced in 1978.
It is a code-based scheme that relies on conservative security assumptions and
is considered secure against quantum computers. It is an alternative to
lattice-based schemes.

Other advantages of Classic McEliece are the small ciphertext size and the fast
encapsulation. Key generation and decapsulation are slower than in lattice-based
schemes. The main disadvantage of Classic McEliece is the large public key size,
ranging from 0.26 MB to 1.36 MB, depending on the instance. Due to its large key
size, Classic McEliece is recommended for applications where the public key is
stored for a long time, and memory is not a critical resource. Usage with
ephemeral keys is not recommended.

Botan's implementation covers the parameter sets of the `NIST round 4
specification <https://classic.mceliece.org/mceliece-spec-20221023.pdf#page=15>`_
and of ISO/IEC 18033-2:2006/Amd 2 (published June 2026), which standardized
Classic McEliece. The ISO document itself is not freely available; the `official
Classic McEliece specification <https://classic.mceliece.org/>`_, which the
Classic McEliece team states is `compatible with the ISO standard
<https://classic.mceliece.org/iso.html>`_, serves as a freely available
reference. Botan implements the following parameter sets:

+------------------+-------------------+-------------------+--------------------+-------------------+
| Set without f/pc | Set with f        | Set with pc       | Set with pcf       | Public Key Size   |
+==================+===================+===================+====================+===================+
|  mceliece348864  | mceliece348864f   |                   |                    | 0.26 MB           |
+------------------+-------------------+-------------------+--------------------+-------------------+
| mceliece460896   | mceliece460896f   |                   |                    | 0.52 MB           |
+------------------+-------------------+-------------------+--------------------+-------------------+
| mceliece6688128  | mceliece6688128f  | mceliece6688128pc | mceliece6688128pcf | 1.04 MB           |
+------------------+-------------------+-------------------+--------------------+-------------------+
| mceliece6960119  | mceliece6960119f  | mceliece6960119pc | mceliece6960119pcf | 1.05 MB           |
+------------------+-------------------+-------------------+--------------------+-------------------+
| mceliece8192128  | mceliece8192128f  | mceliece8192128pc | mceliece8192128pcf | 1.36 MB           |
+------------------+-------------------+-------------------+--------------------+-------------------+

The instances with the suffix 'f' use a faster key generation algorithm that is more consistent in
runtime. The instances with the suffix 'pc' use plaintext confirmation, which is only specified in
the ISO standard. The instances mceliece348864(f) are only defined in the NIST round 4 submission.
The ISO standard additionally defines the instances mceliece460896pc(f), which are not currently
implemented by Botan.


eXtended Merkle Signature Scheme (XMSS)
----------------------------------------

Botan implements the single tree version of the eXtended Merkle Signature
Scheme (XMSS) using Winternitz One Time Signatures+ (WOTS+). The implementation
is based on `RFC 8391 "XMSS: eXtended Merkle Signature Scheme"
<https://tools.ietf.org/html/rfc8391>`_.

.. warning::

   Each XMSS signature consumes one WOTS+ key. If you store the private
   key, :ref:`save its updated state <stateful_signatures>` durably before
   releasing the signature. Reusing a WOTS+ key can allow forgeries.

XMSS uses the Botan interfaces for public key cryptography.
The following algorithms are implemented:

1. XMSS-SHA2_10_256
#. XMSS-SHA2_16_256
#. XMSS-SHA2_20_256
#. XMSS-SHA2_10_512
#. XMSS-SHA2_16_512
#. XMSS-SHA2_20_512
#. XMSS-SHAKE_10_256
#. XMSS-SHAKE_16_256
#. XMSS-SHAKE_20_256
#. XMSS-SHAKE_10_512
#. XMSS-SHAKE_16_512
#. XMSS-SHAKE_20_512
#. XMSS-SHA2_10_192
#. XMSS-SHA2_16_192
#. XMSS-SHA2_20_192
#. XMSS-SHAKE256_10_256
#. XMSS-SHAKE256_16_256
#. XMSS-SHAKE256_20_256
#. XMSS-SHAKE256_10_192
#. XMSS-SHAKE256_16_192
#. XMSS-SHAKE256_20_192

The algorithm name contains the hash function name, tree height and digest
width defined by the corresponding parameter set. Choosing `XMSS-SHA2_10_256`
for instance will use the SHA2-256 hash function to generate a tree of height
ten.

Besides the secret, the private key encoding holds 1024 nodes from the upper
part of the tree, which avoids recomputing the tree when signing, at the cost of
between 24 and 64 KiB of encoding. Keys in the older encoding, which lacks this data, are
still accepted, but keys are always written in the new encoding. It uses a
different PKCS #8 algorithm identifier, which older versions of Botan do not
recognize.

.. _xmss_example:

Code Example: XMSS
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The following code snippet shows a minimum example on how to create an XMSS
public/private key pair and how to use these keys to create and verify a
signature:

.. literalinclude:: /../src/examples/xmss.cpp
   :language: cpp

Multi-Tree XMSS (XMSS^MT)
----------------------------------------

Botan implements the multi-tree version of the eXtended Merkle Signature
Scheme (XMSS^MT) using Winternitz One Time Signatures+ (WOTS+). The implementation
is based on `RFC 8391 "XMSS: eXtended Merkle Signature Scheme"
<https://tools.ietf.org/html/rfc8391>`_
and `Recommendation for Stateful Hash-Based Signature Schemes
<https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf>`_.

.. warning::

   Each XMSS^MT signature consumes one WOTS+ key in the bottom layer.
   If you store the private key, :ref:`save its updated state <stateful_signatures>`
   durably before releasing the signature. Reusing a WOTS+ key can allow
   forgeries.

XMSS^MT uses the Botan interfaces for public key cryptography.
The following algorithms are implemented:

1. XMSSMT-SHA2_20/2_256
#. XMSSMT-SHA2_20/4_256
#. XMSSMT-SHA2_40/2_256
#. XMSSMT-SHA2_40/4_256
#. XMSSMT-SHA2_40/8_256
#. XMSSMT-SHA2_60/3_256
#. XMSSMT-SHA2_60/6_256
#. XMSSMT-SHA2_60/12_256
#. XMSSMT-SHA2_20/2_512
#. XMSSMT-SHA2_20/4_512
#. XMSSMT-SHA2_40/2_512
#. XMSSMT-SHA2_40/4_512
#. XMSSMT-SHA2_40/8_512
#. XMSSMT-SHA2_60/3_512
#. XMSSMT-SHA2_60/6_512
#. XMSSMT-SHA2_60/12_512
#. XMSSMT-SHAKE_20/2_256
#. XMSSMT-SHAKE_20/4_256
#. XMSSMT-SHAKE_40/2_256
#. XMSSMT-SHAKE_40/4_256
#. XMSSMT-SHAKE_40/8_256
#. XMSSMT-SHAKE_60/3_256
#. XMSSMT-SHAKE_60/6_256
#. XMSSMT-SHAKE_60/12_256
#. XMSSMT-SHAKE_20/2_512
#. XMSSMT-SHAKE_20/4_512
#. XMSSMT-SHAKE_40/2_512
#. XMSSMT-SHAKE_40/4_512
#. XMSSMT-SHAKE_40/8_512
#. XMSSMT-SHAKE_60/3_512
#. XMSSMT-SHAKE_60/6_512
#. XMSSMT-SHAKE_60/12_512
#. XMSSMT-SHA2_20/2_192
#. XMSSMT-SHA2_20/4_192
#. XMSSMT-SHA2_40/2_192
#. XMSSMT-SHA2_40/4_192
#. XMSSMT-SHA2_40/8_192
#. XMSSMT-SHA2_60/3_192
#. XMSSMT-SHA2_60/6_192
#. XMSSMT-SHA2_60/12_192
#. XMSSMT-SHAKE256_20/2_256
#. XMSSMT-SHAKE256_20/4_256
#. XMSSMT-SHAKE256_40/2_256
#. XMSSMT-SHAKE256_40/4_256
#. XMSSMT-SHAKE256_40/8_256
#. XMSSMT-SHAKE256_60/3_256
#. XMSSMT-SHAKE256_60/6_256
#. XMSSMT-SHAKE256_60/12_256
#. XMSSMT-SHAKE256_20/2_192
#. XMSSMT-SHAKE256_20/4_192
#. XMSSMT-SHAKE256_40/2_192
#. XMSSMT-SHAKE256_40/4_192
#. XMSSMT-SHAKE256_40/8_192
#. XMSSMT-SHAKE256_60/3_192
#. XMSSMT-SHAKE256_60/6_192
#. XMSSMT-SHAKE256_60/12_192

The algorithm name contains the hash function name, tree height, number of layers,
and digest width defined by the corresponding parameter set. Choosing `XMSSMT-SHA2_20/2_256`
for instance will use the SHA2-256 hash function to generate a tree of height
twenty, divided into two layers (of equal height).

Besides the secret, the private key encoding holds nodes and signatures of the
trees in use (one per layer), which avoids recomputing them when signing, at the
cost of between 7 and 430 KiB of encoding. The first signature by a new key, and
the first one after all leaves of a tree were used, must compute a new tree and so
take much longer. For parameter sets with layers of height twenty (`40/2` and
`60/3`) this can take minutes.

.. _xmssmt_example:

Code Example: XMSS^MT
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The following code snippet shows a minimum example on how to create an XMSS^MT
public/private key pair and how to use these keys to create and verify a
signature:

.. literalinclude:: /../src/examples/xmssmt.cpp
   :language: cpp


Hierarchical Signature System with Leighton-Micali Hash-Based Signatures (HSS-LMS)
----------------------------------------------------------------------------------

HSS-LMS is a stateful hash-based signature scheme which is defined in `RFC 8554
"Leighton-Micali Hash-Based Signatures" <https://datatracker.ietf.org/doc/html/rfc8554>`_.

It is a multitree scheme, which is highly configurable. Multitree means, it consists
of multiple layers of Merkle trees, which can be defined individually. Moreover, the
used hash function and the Winternitz Parameter of the underlying one-time signature
can be chosen for each tree layer. For a sensible selection of parameters refer to
`RFC 8554 Section 6.4. <https://datatracker.ietf.org/doc/html/rfc8554#section-6.4>`_.

.. warning::

   Each HSS-LMS signature consumes one LM-OTS key in the bottom layer.
   If you store the private key, :ref:`save its updated state <stateful_signatures>`
   durably before releasing the signature. Reusing an LM-OTS key can allow
   forgeries.

HSS-LMS uses the Botan interfaces for public key cryptography. The ``params``
argument of the HSS-LMS private key is used to define the parameter set.
The syntax of this argument must be the following:

``HSS-LMS(<hash>,HW(<h>,<w>),HW(<h>,<w>),...)``

e.g. ``HSS-LMS(SHA-256,HW(5,1),HW(5,1))`` to use SHA-256 in a two-layer HSS instance
with LMS tree height 5 and Winternitz parameter 1. This results in a
private key that can be used to create up to 2^(5+5)=1024 signatures.

The following parameters are allowed (which are specified in
`RFC 8554 <https://datatracker.ietf.org/doc/html/rfc8554>`_ and
and `draft-fluhrer-lms-more-parm-sets-11 <https://datatracker.ietf.org/doc/html/draft-fluhrer-lms-more-parm-sets-11>`_):

- hash: ``SHA-256``, ``Truncated(SHA-256,192)``, ``SHAKE-256(256)``, ``SHAKE-256(192)``
- h: ``5``, ``10``, ``15``, ``20``, ``25``
- w: ``1``, ``2``, ``4``, ``8``

Besides the secret, the private key encoding holds public data about the LMS
trees currently in use: the root of the top tree, the upper nodes of each tree,
and the signatures which link each tree to its parent. This avoids recomputing
the trees when a key is loaded or used for signing, at the cost of up to about
40 KiB of encoding per level. Keys in the older encoding, which lacks this data,
are still accepted, but keys are always written in the new encoding. It uses a
different PKCS #8 algorithm identifier, which older versions of Botan do not
recognize.
