Oblivious Pseudorandom Functions
==================================

.. versionadded:: 3.15.0

An implementation of the OPRF, VOPRF and POPRF protocols of RFC 9497 is included,
for the ``P256-SHA256``, ``P384-SHA384`` and ``P521-SHA512`` ciphersuites.

An oblivious pseudorandom function is a two party protocol. The server holds a
private key, the client holds an input. At the end the client learns the output
of a pseudorandom function keyed by the server's key, evaluated on its input,
while the server learns nothing about the input or the output. The protocol has
two messages: the client sends a blinded element, the server returns its
evaluation of that element.

Three modes are defined. In the base mode (``OPRF``) the client simply trusts
the server. In the verifiable mode (``VOPRF``) the server also proves, in zero
knowledge, that it used the private key matching a public key the client knows.
In the partially oblivious mode (``POPRF``) the two parties additionally agree on
a public ``info`` string which is bound into the output.

The message flow is::

    Client                                   Server

    Client::blind
                    --- blinded element -->
                                             Server::blind_evaluate
                    <-- evaluated element (and proof) ---
    Client::finalize / Client::finalize_batch

The verifiable modes evaluate a batch of blinded elements under a single proof;
the batch may have a single element.

Ciphersuites and Keys
------------------------

.. cpp:class:: OPRF::Ciphersuite

   The prime order group and hash function. The static functions
   ``rfc9497_p256_sha256``, ``rfc9497_p384_sha384`` and ``rfc9497_p521_sha512``
   return the ciphersuites of RFC 9497 section 4 on the NIST curves. Group
   elements are serialized as compressed SEC1 points (``element_size`` bytes, 33,
   49 or 67), scalars as big-endian integers of ``scalar_size`` bytes (32, 48 or
   66), and the protocol output has ``hash_size`` bytes (32, 48 or 64).

.. cpp:enum-class:: OPRF::Mode

   ``OPRF`` (0x00), ``VOPRF`` (0x01) and ``POPRF`` (0x02). The value is the mode
   byte of the RFC 9497 context string ``"OPRFV1-" || mode || "-" || identifier``,
   so keys and messages of one mode are not interchangeable with another.

.. cpp:class:: OPRF::PrivateKey

   A server key for one ciphersuite and mode.

   .. cpp:function:: static PrivateKey generate(const Ciphersuite& suite, Mode mode, RandomNumberGenerator& rng)

      ``GenerateKeyPair`` of RFC 9497 section 3.2: a random nonzero scalar.

   .. cpp:function:: static PrivateKey derive(const Ciphersuite& suite, Mode mode, \
                        std::span<const uint8_t> seed, std::span<const uint8_t> info)

      ``DeriveKeyPair`` of RFC 9497 section 3.2: the key is derived
      deterministically from a seed and an info string, so the same inputs always
      give the same key. Throws ``Invalid_Argument`` in the (practically impossible)
      event that no nonzero scalar is found in 256 attempts.

   .. cpp:function:: static PrivateKey deserialize(const Ciphersuite& suite, Mode mode, std::span<const uint8_t> bytes)

      Decodes a serialized scalar; throws ``Decoding_Error`` if it has the wrong
      length or is not less than the group order.

   .. cpp:function:: secure_vector<uint8_t> serialize() const

   .. cpp:function:: PublicKey public_key(RandomNumberGenerator& rng) const

      The matching public key. The RNG blinds the scalar multiplication.

.. cpp:class:: OPRF::PublicKey

   The server's public key, which clients of the verifiable modes use to check
   proofs. ``deserialize`` throws ``Decoding_Error`` for anything that is not a
   valid, non-identity point; ``serialize`` returns the compressed encoding.

The Client
------------

.. cpp:class:: OPRF::Client

   .. cpp:function:: Client(const Ciphersuite& suite, Mode mode)

      A client for mode ``OPRF``, which needs no server key.

   .. cpp:function:: Client(const Ciphersuite& suite, Mode mode, const PublicKey& server_key)

      A client for mode ``VOPRF`` or ``POPRF``, which verifies the server's proofs
      under this key.

   .. cpp:function:: Blinded blind(std::span<const uint8_t> input, RandomNumberGenerator& rng) const

      Blinds an input (RFC 9497 section 3.3.1 and 3.3.2). The returned structure
      holds the ``blinded_element`` to send to the server and the ``blind`` scalar
      to keep for ``finalize``. The blind is the first value drawn from the RNG.
      Throws ``Invalid_Argument`` if the input hashes to the identity element,
      which happens with negligible probability.

   .. cpp:function:: Blinded blind(std::span<const uint8_t> input, std::span<const uint8_t> info, \
                        RandomNumberGenerator& rng) const

      The ``POPRF`` variant (RFC 9497 section 3.3.3), which also checks that the
      public info yields a valid tweaked key.

   .. cpp:function:: secure_vector<uint8_t> finalize(std::span<const uint8_t> input, const Blinded& blinded, \
                        std::span<const uint8_t> evaluated_element, RandomNumberGenerator& rng) const

      ``Finalize`` for mode ``OPRF``: unblinds the server's evaluation and returns
      the protocol output of ``hash_size`` bytes.

   .. cpp:function:: std::vector<secure_vector<uint8_t>> finalize_batch( \
                        std::span<const std::vector<uint8_t>> inputs, \
                        std::span<const Blinded> blinded, \
                        std::span<const std::vector<uint8_t>> evaluated_elements, \
                        std::span<const uint8_t> proof, RandomNumberGenerator& rng) const

      ``Finalize`` for mode ``VOPRF``: verifies the server's proof over the whole
      batch, then unblinds each element. Throws ``Invalid_Argument`` if the proof
      does not verify, before any output is computed.

   .. cpp:function:: std::vector<secure_vector<uint8_t>> finalize_batch( \
                        std::span<const std::vector<uint8_t>> inputs, \
                        std::span<const uint8_t> info, \
                        std::span<const Blinded> blinded, \
                        std::span<const std::vector<uint8_t>> evaluated_elements, \
                        std::span<const uint8_t> proof, RandomNumberGenerator& rng) const

      ``Finalize`` for mode ``POPRF``, with the public info.

The Server
------------

.. cpp:class:: OPRF::Server

   .. cpp:function:: explicit Server(PrivateKey key)

   .. cpp:function:: std::vector<uint8_t> blind_evaluate(std::span<const uint8_t> blinded_element, \
                        RandomNumberGenerator& rng) const

      ``BlindEvaluate`` for mode ``OPRF``. Throws ``Decoding_Error`` if the element
      is not a valid point.

   .. cpp:function:: Evaluation blind_evaluate(std::span<const std::vector<uint8_t>> blinded_elements, \
                        RandomNumberGenerator& rng) const

      ``BlindEvaluate`` for mode ``VOPRF``: evaluates a batch of elements and
      returns them with a single proof (``2 * scalar_size`` bytes). The proof's
      random scalar is the first value drawn from the RNG.

   .. cpp:function:: Evaluation blind_evaluate(std::span<const std::vector<uint8_t>> blinded_elements, \
                        std::span<const uint8_t> info, RandomNumberGenerator& rng) const

      ``BlindEvaluate`` for mode ``POPRF``. Throws ``Invalid_Argument`` if the info
      yields a zero evaluation key, which happens with negligible probability.

   .. cpp:function:: secure_vector<uint8_t> evaluate(std::span<const uint8_t> input, RandomNumberGenerator& rng) const

   .. cpp:function:: secure_vector<uint8_t> evaluate(std::span<const uint8_t> input, \
                        std::span<const uint8_t> info, RandomNumberGenerator& rng) const

      ``Evaluate``: the protocol output for an input, computed by the server
      alone. It equals what a client obtains for the same input through the
      protocol.

Code Example
--------------

.. literalinclude:: /../src/examples/oprf.cpp
   :language: cpp
