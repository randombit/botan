OPAQUE Augmented Password Authenticated Key Exchange
======================================================

.. versionadded:: 3.15.0

An implementation of OPAQUE-3DH, the augmented password authenticated key
exchange of RFC 9807, is included, in the ``P256-SHA256`` configuration (the OPRF
ciphersuite ``P256-SHA256`` of RFC 9497, HKDF and HMAC with SHA-256, and P-256 for
the key exchange).

OPAQUE lets a client prove knowledge of a password to a server, and lets both
derive a fresh session key, without the server ever seeing the password, not
even during registration. The server stores a registration record per client; an
attacker who steals the records must still run an expensive offline dictionary
attack against each one, and learns nothing about the passwords of clients who
never log in. The protocol is *augmented*: the client knows the password, the
server knows only the record.

The protocol has two phases:

* *Registration* (performed once): the client blinds its password and sends it
  to the server, the server evaluates its per-client OPRF key and returns the
  result with its public key, and the client finishes by producing a
  registration record which it gives to the server to store.

* *Login* (performed per session): three messages, ``KE1`` from the client,
  ``KE2`` from the server, ``KE3`` from the client, after which both hold the
  same session key. The client also recovers an *export key*, a value known only
  to the client which an application may use to protect other data.

The message flow is::

    Client                                        Server

    RegistrationClient::create_request
                    --- registration request -->
                                                  RegistrationServer::create_response
                    <-- registration response ---
    RegistrationClient::finalize
                    --- registration record -->   (stored)

    ClientContext::generate_ke1
                    --- KE1 -->
                                                  ServerContext::generate_ke2
                    <-- KE2 ---
    ClientContext::generate_ke3
                    --- KE3 -->
                                                  ServerContext::server_finish

Configuration
---------------

.. cpp:class:: OPAQUE::Configuration

   ``rfc9807_p256_sha256`` returns the P-256 configuration of RFC 9807 section 7
   with no key stretching; ``with_ksf`` returns a copy using another key
   stretching function. The sizes of the configuration are available as
   ``hash_size`` (Nh), ``public_key_size`` (Npk), ``private_key_size`` (Nsk),
   ``mac_size`` (Nm), ``nonce_size`` (Nn), ``seed_size`` (Nseed), ``element_size``
   (Noe), ``oprf_key_size`` (Nok) and ``envelope_size`` (Ne).

.. cpp:class:: OPAQUE::KSF

   The key stretching function applied to the OPRF output before the client's
   keys are derived from it. ``KSF::identity`` applies no stretching, which is
   what the RFC's test vectors use. ``KSF::argon2id(memory_kib, iterations,
   parallelism)`` is the RFC's recommendation for deployments; RFC 9807 section 7
   suggests 2 GiB of memory, 1 iteration and 4 lanes. ``KSF::scrypt(n, r, p)`` is
   also available. Both use a zero salt of 16 bytes, as the RFC specifies.

Server Setup and Records
-------------------------

.. cpp:class:: OPAQUE::ServerSetup

   The server's long term material: an AKE private key, its public key, and the
   OPRF seed from which each client's OPRF key is derived. ``generate`` creates a
   fresh setup; ``from_parts`` builds one from an existing private key and seed;
   ``serialize`` and ``deserialize`` store it as
   ``private_key || public_key || oprf_seed``. The serialized setup is secret.

.. cpp:class:: OPAQUE::RegistrationRecord

   What the server stores for a client: ``client_public_key || masking_key ||
   envelope``. ``RegistrationRecord::fake`` creates a record for clients that do
   not exist, so that the server can answer login attempts for unknown users
   indistinguishably from real ones (RFC 9807 section 6.3.2.2). A fake record
   should be created once and stored alongside the real ones.

Registration
--------------

.. cpp:class:: OPAQUE::RegistrationClient

   .. cpp:function:: std::vector<uint8_t> create_request(std::span<const uint8_t> password, RandomNumberGenerator& rng)

      The registration request (``CreateRegistrationRequest``). The blind is the
      first value drawn from the RNG.

   .. cpp:function:: Result finalize(std::span<const uint8_t> response, \
                        std::span<const uint8_t> server_identity, \
                        std::span<const uint8_t> client_identity, RandomNumberGenerator& rng)

      Processes the server's response (``FinalizeRegistrationRequest``) and returns
      the registration record together with the export key. The envelope nonce is
      the first value drawn from the RNG. Identities left empty default to the
      respective public keys, as the RFC specifies; the same identities must be
      given at login.

.. cpp:class:: OPAQUE::RegistrationServer

   .. cpp:function:: std::vector<uint8_t> create_response(std::span<const uint8_t> request, \
                        std::span<const uint8_t> credential_identifier, RandomNumberGenerator& rng) const

      Answers a registration request (``CreateRegistrationResponse``). The
      credential identifier is a stable, unique identifier for the client's
      account, used to derive its OPRF key from the server's seed.

Login
-------

.. cpp:class:: OPAQUE::ClientContext

   .. cpp:function:: ClientContext(const Configuration& config, std::span<const uint8_t> context = {})

      The optional context string is bound into the transcript; both sides must
      use the same one.

   .. cpp:function:: std::vector<uint8_t> generate_ke1(std::span<const uint8_t> password, RandomNumberGenerator& rng)

      The first message. It draws, in this order, the blind, the client nonce
      and the client keyshare seed from the RNG, and only then computes.

   .. cpp:function:: Finished generate_ke3(std::span<const uint8_t> ke2, \
                        std::span<const uint8_t> client_identity, \
                        std::span<const uint8_t> server_identity, RandomNumberGenerator& rng)

      Processes the server's ``KE2`` and returns the third message together with
      the session key and the export key. Throws ``Invalid_Authentication_Tag``
      if the envelope cannot be recovered (the password is wrong, or the record
      was not made for these identities) or if the server's authentication tag
      is wrong. Nothing is returned in that case, and the context cannot be used
      further.

.. cpp:class:: OPAQUE::ServerContext

   .. cpp:function:: ServerContext(const Configuration& config, const ServerSetup& setup, \
                        std::span<const uint8_t> context = {})

   .. cpp:function:: std::vector<uint8_t> generate_ke2(std::span<const uint8_t> ke1, \
                        const RegistrationRecord& record, \
                        std::span<const uint8_t> credential_identifier, \
                        std::span<const uint8_t> client_identity, \
                        std::span<const uint8_t> server_identity, RandomNumberGenerator& rng)

      Processes the client's ``KE1`` and returns ``KE2``. It draws, in this order,
      the masking nonce, the server nonce and the server keyshare seed from the
      RNG, and only then computes. For an unknown client, pass the fake record.

   .. cpp:function:: secure_vector<uint8_t> server_finish(std::span<const uint8_t> ke3)

      Checks the client's ``KE3`` and returns the session key, or throws
      ``Invalid_Authentication_Tag``. The key is returned only once.

Code Example
--------------

.. literalinclude:: /../src/examples/opaque.cpp
   :language: cpp
