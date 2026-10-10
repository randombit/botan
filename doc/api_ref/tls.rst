Transport Layer Security (TLS)
========================================

Botan has client and server implementations of TLS 1.2 and 1.3. Support for
older versions of the protocol was removed with Botan 3.0.

There is also support for DTLS (currently v1.2 only), a variant of TLS
adapted for operation on datagram transports such as UDP and
SCTP. DTLS support should be considered as beta quality and further
testing is invited.

The TLS implementation does not know anything about sockets or the
network layer. Instead, it calls a user provided callback (hereafter
``output_fn``) whenever it has data that it would want to send to the
other party (for instance, by writing it to a network socket), and
whenever the application receives some data from the counterparty (for
instance, by reading from a network socket) it passes that information
to TLS using :cpp:func:`TLS::Channel::received_data`. If the data
passed in results in some change in the state, such as a handshake
completing, or some data or an alert being received from the other
side, then the appropriate user provided callback will be invoked.

If the reader is familiar with OpenSSL's BIO layer, it might be analogous
to saying the only way of interacting with Botan's TLS is via a `BIO_mem` I/O
abstraction. This makes the library completely agnostic to how you
write your network layer, be it blocking sockets, libevent, asio, a
message queue, lwIP on RTOS, some carrier pigeons, etc.

Note that we support :ref:`an optional Boost ASIO stream <tls_asio_stream>`
that is a convenient way to use Botan's TLS implementation as an almost drop-in
replacement of ASIO's `ssl::stream`. Applications that build their network
layer on Boost ASIO are advised to use this wrapper of ``TLS::Client`` and
``TLS::Server``.

Application callbacks are encapsulated as the class ``TLS::Callbacks`` with the
following members. The first three (``tls_emit_data``, ``tls_record_received``,
``tls_alert``) are mandatory for using TLS, all others are optional and provide
additional information about the connection.

 .. cpp:function:: void tls_emit_data(std::span<const uint8_t> data)

    Mandatory. The TLS stack requests that all bytes of *data* be queued up to send to the
    counterparty. After this function returns, the buffer containing *data* will
    be overwritten, so a copy of the input must be made if the callback
    cannot send the data immediately.

    As an example you could ``send`` to perform a blocking write on a socket,
    or append the data to a queue managed by your application, and initiate
    an asynchronous write.

    For TLS all writes must occur *in the order requested*.
    For DTLS this ordering is not strictly required, but is still recommended.

 .. cpp:function:: void tls_record_received(uint64_t rec_no, std::span<const uint8_t> data)

    Mandatory. Called once for each application_data record which is received, with the
    matching (TLS level) record sequence number.

    Currently empty records are ignored and do not instigate a callback,
    but this may change in a future release.

     As with ``tls_emit_data``, the array will be overwritten sometime after
     the callback returns, so a copy should be made if needed.

     For TLS the record number will always increase.

     For DTLS, it is possible to receive records with the `rec_no` field out of
     order, or with gaps, corresponding to reordered or lost datagrams.

 .. cpp:function:: void tls_alert(Alert alert)

     Mandatory. Called when an alert is received from the peer. Note that alerts
     received before the handshake is complete are not authenticated and
     could have been inserted by a MITM attacker.

 .. cpp:function:: void tls_session_established(const Botan::TLS::Session_Summary& session)

     Optional - default implementation is a no-op
     Called whenever a negotiation completes. This can happen more than once on
     TLS 1.2 connections, if renegotiation occurs. The *session* parameter
     provides information about the session which was just established.

     If this function wishes to cancel the handshake, it can throw an
     exception which will send a close message to the counterparty and
     reset the connection state.

 .. cpp:function:: void tls_verify_cert_chain(const std::vector<X509_Certificate>& cert_chain, \
                   const std::vector<std::shared_ptr<const OCSP::Response>>& ocsp_responses, \
                   const std::vector<Certificate_Store*>& trusted_roots, \
                   Usage_Type usage, \
                   std::string_view hostname, \
                   const Policy& policy)

     Optional - default implementation should work for many users.
     It can be overridden for implementing extra validation routines
     such as public key pinning.

     Verifies the certificate chain in *cert_chain*, assuming the leaf
     certificate is the first element. Throws an exception if any
     error makes this certificate chain unacceptable.

     The default implementation does not accept SHA-1 signatures on
     certificates, CRLs or OCSP responses, whatever the policy. An
     application which must accept them, for example for a private CA,
     has to override this function and perform its own path validation.

     Each key which signed a certificate or OCSP response in the chain must
     be an RSA, ECDSA or ML-DSA key, and its algorithm must be included in
     ``allowed_signature_methods``. If
     ``acceptable_certificate_signature_schemes`` returns a list, the
     signature on each certificate other than the trust anchor must use
     one of its schemes. ECDSA schemes are matched by their hash only,
     since TLS 1.2 does not tie them to a curve. Restricting
     ``acceptable_signature_schemes`` alone does not affect which
     certificate signatures are accepted.

     If usage is `Usage_Type::TLS_SERVER_AUTH`, then *hostname* should
     match the information in the server certificate. If usage is
     `TLS_CLIENT_AUTH`, then *hostname* specifies the host the client
     is authenticating against (from SNI); the callback can use this for
     any special site specific auth logic.

     The `ocsp_responses` is a possibly empty list of OCSP responses provided by
     the server. In the current implementation of TLS OCSP stapling, only a
     single OCSP response can be returned. A existing TLS extension allows the
     server to send multiple OCSP responses, this extension may be supported in
     the future in which case more than one OCSP response may be given during
     this callback.

     The `trusted_roots` parameter was returned by a call from the associated
     `Credentials_Manager`.

     The `policy` provided is the policy for the TLS session which is
     being authenticated using this certificate chain. It can be consulted
     for values such as allowable signature methods and key sizes.

 .. cpp:function:: void tls_verify_raw_public_key(std::span<const uint8_t> raw_public_key_info, \
                   Usage_Type usage, \
                   std::string_view hostname, \
                   const Policy& policy)

     Optional - default implementation rejects all raw public keys.
     Applications that negotiate raw public keys (RFC 7250) must override
     this to authenticate the peer.

     *raw_public_key_info* is the DER encoded SubjectPublicKeyInfo exactly as
     sent by the peer, for example to compare against a pinned value. Throw
     an exception if the key is not acceptable.

     The overload taking a ``const Public_Key&`` is deprecated; the default
     implementation of this function decodes the key and calls it.

 .. cpp:function:: std::chrono::milliseconds tls_verify_cert_chain_ocsp_timeout() const

     Called by default `tls_verify_cert_chain` to set timeout for online OCSP requests
     on the certificate chain. Return 0 to disable OCSP. Current default is 0.

 .. cpp:function:: std::string tls_server_choose_app_protocol(const std::vector<std::string>& client_protos)

     Optional. Called by the server when a client includes a list of protocols in the ALPN extension.
     The server then choose which protocol to use, or "" to disable sending any ALPN response.
     The default implementation returns the empty string all of the time, effectively disabling
     ALPN responses. The server may also throw an exception to reject the connection; this is
     recommended when the client sends a list of protocols and the server does not understand
     any of them.

     .. warning::

        The ALPN RFC requires that if the server does not understand any of the
        protocols offered by the client, it should close the connection using an
        alert. Carrying on the connection (for example by ignoring ALPN when the
        server does not understand the protocol list) can expose applications to
        cross-protocol attacks.

 .. cpp:function:: void tls_session_activated()

    Optional. By default does nothing. This is called when the session is
    activated, that is once it is possible to send or receive data on the
    channel.  In particular it is possible for an implementation of this
    function to perform an initial write on the channel.

 .. cpp:function:: std::vector<uint8_t> tls_provide_cert_status(const std::vector<X509_Certificate>& chain, \
                                                           const Certificate_Status_Request& csr)

     Optional. This can return a cached OCSP response. This is only
     used on the server side, and only if the client requests OCSP
     stapling.

 .. cpp:function:: std::vector<std::vector<uint8_t>> tls_provide_cert_chain_status( \
                   const std::vector<X509_Certificate>& chain, \
                   const Certificate_Status_Request& csr)

     Optional. This may be called by TLS 1.3 clients or servers when OCSP
     stapling was negotiated. In contrast to ``tls_provide_cert_status``,
     this allows providing OCSP responses for each certificate in the chain.

     Note that the returned list of encoded OCSP responses must be of the same
     length as the input list of certificates in the chain. By default, this will
     call ``tls_provide_cert_status`` to obtain an OCSP response for the end-entity
     only.

 .. cpp:function:: std::string tls_peer_network_identity()

     Optional. Return a string that identifies the peer in some unique way
     (for example, by formatting the remote IP and port into a string).
     This is currently used to bind DTLS cookies to the network identity.

 .. cpp:function:: bool tls_dtls_peer_restarted(std::vector<uint8_t> client_hello_record)

     Optional. Called on a DTLS server whose policy both enables ``allow_dtls_epoch0_restart``
     and disables ``dtls_epoch0_restart_in_place`` when the client of an established
     association has started a new handshake from the same address and port and has
     completed a cookie exchange for it (see RFC 6347 section 4.2.8).

     The default implementation does nothing (discarding the new client hello),
     and then returns true, which causes the current connection to become inactive.

     The existing channel does not go on to conduct the new handshake. To accept
     the client hello, create a new ``TLS::Server`` for this peer and pass the
     provided *client_hello_record* to its ``received_data``, exactly as if it had
     just arrived from the network.

     If this returns true, the association is abandoned as soon as the call
     returns. The channel is closed, its keys are destroyed, and it ignores
     anything further it is given. No alert is sent to the peer.

     If this returns false, the association is left as it was, and the application
     decides when to give it up. This is useful where the client authenticates
     itself (eg using certificates): the cookie exchange only shows that the sender
     is capable of sending and receiving packets with the peer's network address,
     while a completed handshake also checks the client's credentials.

     Until the new handshake completes, there are two servers for one peer.
     Everything that arrives from the peer's address can go to both, since each
     server discards what is not for it. A ClientHello is reported once, however
     often retransmissions of it reaches the old server. A report of a different
     hello means the client has started over again, and a new server for it
     replaces the one created by the earlier report. Once the new server is
     active, the application must drop the old one to abandon the old association.

     This callback is called from inside ``received_data`` of the server
     reporting the restart, which must not be destroyed until that call has
     returned. Keep the record (it is passed by value, and can be moved from)
     and replace the server afterwards.

     Passing the record on is optional. A client that gets no response will send
     its ClientHello again, and a new server accepts that retransmission the
     same way. The only cost here is the wait for the client's retransmission
     timeout to expire.

 .. cpp:function:: void tls_inspect_handshake_msg(const Handshake_Message&)

     This callback is optional, and can be used to inspect all handshake messages
     while the session establishment occurs.

 .. cpp:function:: void tls_modify_extensions(Extensions& extn, Connection_Side which_side, \
                                              Handshake_Type which_message)

     This callback is optional, and can be used to modify extensions before they
     are sent to the peer. For example this enables adding a custom extension,
     or replacing or removing an extension set by the library.

 .. cpp:function:: void tls_examine_extensions(const Extensions& extn, Connection_Side which_side, \
                                               Handshake_Type which_message)

     This callback is optional, and can be used to examine extensions sent by
     the peer.

 .. cpp:function:: void tls_register_deferred_operation(uint64_t monotonic_delay_ms, \
                                                        std::function<void()> op)

     ..
        TODO(Botan4): When timeout_check is removed, this becomes _required_ for DTLS.

     Optional, but recommended for DTLS. This callback is used to schedule a
     deferred operation to be invoked after a specified number of milliseconds.
     This is used by DTLS to schedule retransmissions of handshake messages that
     are considered lost in transit.

     If this is not used, the application must call ``Channel::timeout_check()``
     independently and regularly whenever a DTLS handshake is in progress. In
     contrast, if it is implemented by the application, make sure to never call
     ``Channel::timeout_check()`` directly.

     The TLS implementation is not re-entrant. The ``op`` must be invoked in a
     thread-safe manner when no other thread is concurrently interacting with
     the respective instance of the TLS channel.

     Invoking ``op`` might throw an exception. Typically this indicates that the
     maximum number of retransmission attempts has been reached (see also
     ``Policy::dtls_maximum_retransmissions()``) and the association is being
     abandoned.

     During an invocation of ``op`` the DTLS implementation might call
     ``tls_register_deferred_operation()`` again to schedule another operation.
     This must be supported by the user implementation.

     Since its introduction in Botan 3.14.0, this is the recommended approach to
     handle DTLS retransmissions, as it allows the library to transparently and
     asynchronously invoke the deferred operations without relying on the down-
     stream application.

 .. cpp:function:: void tls_log_error(const char* msg)

     Optional logging for an error message. (Not currently used)

 .. cpp:function:: void tls_log_debug(const char* msg)

     Optional logging for an debug message. (Not currently used)

 .. cpp:function:: void tls_log_debug_bin(const char* descr, const uint8_t val[], size_t len)

     Optional logging for an debug value. (Not currently used)

TLS Channels
----------------------------------------

TLS servers and clients share an interface called `TLS::Channel`. A
TLS channel (either client or server object) has these methods
available:

.. cpp:class:: TLS::Channel

   .. cpp:function:: size_t received_data(const uint8_t buf[], size_t buf_size)
   .. cpp:function:: size_t received_data(std::span<const uint8_t> buf)

     This function is used to provide data sent by the counterparty
     (eg data that you read off the socket layer). Depending on the
     current protocol state and the amount of data provided this may
     result in one or more callback functions that were provided to
     the constructor being called.

     The return value of ``received_data`` specifies how many more
     bytes of input are needed to make any progress, unless the end of
     the data fell exactly on a message boundary, in which case it
     will return 0 instead.

   .. cpp:function:: void send(const uint8_t buf[], size_t buf_size)
   .. cpp:function:: void send(std::string_view str)
   .. cpp:function:: void send(std::span<const uint8_t> vec)

     Create one or more new TLS application records containing the
     provided data and send them. This will eventually result in at
     least one call to the ``output_fn`` callback before ``send``
     returns.

     If the current TLS connection state is unable to transmit new
     application records (for example because a handshake has not
     yet completed or the connection has already ended due to an
     error) an exception will be thrown.

   .. cpp:function:: void close()

     A close notification is sent to the counterparty, and the
     internal state is cleared.

   .. cpp:function:: void send_alert(const Alert& alert)

     Some other alert is sent to the counterparty. If the alert is
     fatal, the internal state is cleared.

   .. cpp:function:: bool is_active()

     Returns true if and only if a handshake has been completed on
     this connection and the connection has not been subsequently
     closed.

   .. cpp:function:: std::optional<std::chrono::milliseconds> next_retransmission_timeout()

      Returns the remaining time until a call to ``timeout_check`` might
      retransmit DTLS handshake data. A zero duration means that a
      retransmission is due. If ``std::nullopt`` is returned, no timeout check
      is currently needed.

     .. note::

        This method is deprecated and will be removed in Botan 4.
        For DTLS 1.3 this will always return std::nullopt because a call to
        ``timeout_check`` won't work for it anyway.

   .. cpp:function:: bool is_closed()

      Returns true if and only if either a close notification or a
      fatal alert message have been either sent or received.

   .. cpp:function:: bool is_closed_for_reading()

      TLS 1.3 supports half-open connections. If the peer notified a
      connection closure, this will return true. For TLS 1.2 this will
      always return the same ``is_closed``.

   .. cpp:function:: bool is_closed_for_writing()

      TLS 1.3 supports half-open connections. After calling ``close``
      on the channel, this will return true. For TLS 1.2 this will
      always return the same ``is_closed``.

   .. cpp:function:: bool timeout_check()

      This function does nothing unless the channel represents a DTLS
      connection with a handshake in progress. Returns true if a timeout
      condition occurred and handshake packets were retransmitted.

      Consider using ``Callbacks::tls_register_deferred_operation`` to
      handle retransmission timers transparently instead of polling this
      function at regular intervals. Never do both, either implement the
      callback or poll this function, but not both.

     .. note::

        This method is deprecated and will be removed in Botan 4.
        DTLS 1.3 requires finer-grained timer control and works with
        ``Callbacks::tls_register_deferred_operation`` exclusively already
        in Botan 3.15.0

   .. cpp:function:: void renegotiate(bool force_full_renegotiation = false)

      Initiates a renegotiation. The counterparty is allowed by the
      protocol to ignore this request. If a successful renegotiation
      occurs, the *handshake_cb* callback will be called again.

      Note that TLS 1.3 does not support renegotiation. This method will
      throw when called on a channel that uses TLS 1.3.

      If *force_full_renegotiation* is false, then the client will
      attempt to simply renew the current session - this will refresh
      the symmetric keys but will not change the session master
      secret. Otherwise it will initiate a completely new session.

      For a server, if *force_full_renegotiation* is false, then a
      session resumption will be allowed if the client attempts
      it. Otherwise the server will prevent resumption and force the
      creation of a new session.

   .. cpp:function:: void update_traffic_keys(bool request_peer_update = false)

      After a successful handshake, this will update our traffic keys and
      may send a request to do the same to the peer.

      Note that a TLS 1.3 channel initiates such a key update by itself
      after encrypting ``Policy::records_per_traffic_key()`` records with
      the same key. Applications only need to call this method to force a
      key update at a specific point in time.

      Note that this is a TLS 1.3 feature and invocations on a channel
      using TLS 1.2 will throw.

   .. cpp:function:: std::vector<X509_Certificate> peer_cert_chain()

      Returns the certificate chain of the counterparty. When acting
      as a client, this value will be non-empty. Acting as a server,
      this value will ordinarily be empty, unless the server requested
      a certificate and the client responded with one.

   .. cpp:function:: std::vector<uint8_t> peer_raw_public_key_info() const

      Returns the DER encoded SubjectPublicKeyInfo of the counterparty's raw
      public key (RFC 7250), or an empty vector if no raw public key was used.
      This replaces the deprecated ``peer_raw_public_key()``.

   .. cpp:function:: std::optional<std::string> external_psk_identity() const

      When this connection was established using a user-defined Preshared Key
      this will return the identity of the PSK used. If no PSK was used in
      the establishment of the connection this will return std::nullopt.

      Note that TLS 1.3 session resumption is based on PSKs internally.
      Neverthelees, connections that were established using a session resumption
      will return std::nullopt here.

   .. cpp:function:: SymmetricKey key_material_export( \
          std::string_view label, \
          std::string_view context, \
          size_t length)

      Returns an exported key of *length* bytes derived from *label*,
      *context*, and the session's master secret and client and server
      random values. This key will be unique to this connection, and
      as long as the session master secret remains secure an attacker
      should not be able to guess the key.

      Per :rfc:`5705`, *label* should begin with "EXPERIMENTAL" unless
      the label has been standardized in an RFC.

.. _tls_crypto_operations:

Custom Cryptographic Operations
----------------------------------------

.. versionadded:: 3.15.0

.. warning::

   Providing custom crypto operations is required only for unusual scenarios,
   typically involving using external hardware devices such as HSMs.

Some unusual applications may need to directly modify how cryptography is
implemented in the TLS stack. A common usage scenario involves needing to
delegate certain operations to hardware devices for security or performance
reasons.

Historically, Botan allowed the application to override some (but not all)
crypto operations using various hooks in ``TLS::Callbacks``, such as
``TLS::Callbacks::tls_generate_ephemeral_key``. However this was not systematic.
Starting in 3.15.0, the TLS stack delegates all cryptographic operations and
object creation (eg of an AEAD) to ``TLS::CryptoOperations``. All methods have
defaults, so a subclass only needs to override the operations it needs to hook.

The pre-existing Callbacks hooks for crypto integrations are deprecated, and will
be removed in Botan 4.0.

Unlike the ``tls_sign_message`` and ``tls_verify_message`` callbacks, which are
passed a padding string and a ``Signature_Format``, ``sign_message`` and
``verify_message`` are passed the negotiated ``TLS::Signature_Scheme``. Its
``padding_string`` and ``format`` functions return the values which the callbacks
are passed.

Each algorithm factory receives a usage parameter (for example
``CryptoOperations::Hash_Usage::TranscriptHash``) identifying what TLS will use
the object for. An implementation can customize some uses and defer to the base
class for the others, for example to leave the TLS 1.3 transcript hash alone
when its own hash objects cannot implement ``copy_state``.

For example, to choose a particular Botan provider for TLS's hash objects::

   #include <botan/hash.h>
   #include <botan/tls_crypto_operations.h>

   class MyCryptoOperations : public Botan::TLS::CryptoOperations {
      public:
         std::unique_ptr<Botan::HashFunction>
         create_hash(std::string_view algorithm, Hash_Usage usage) const override {
            if(algorithm == "SHA-256" && usage != Hash_Usage::TranscriptHash) {
               return std::make_unique<MyCustomSha256Impl>();
            } else {
               return CryptoOperations::create_hash(algorithm, usage);
            }
         }
   };

Pass the operations object immediately after the callbacks argument in the new
``TLS::Client`` or ``TLS::Server`` constructor overload::

   auto crypto = std::make_shared<MyCryptoOperations>();
   Botan::TLS::Client client(callbacks, crypto, sessions, credentials, policy, rng,
                             Botan::TLS::Server_Information("example.com"));

The channel retains shared ownership of this object throughout its lifetime,
including TLS version downgrade, resumption, retries, and traffic key updates.
For ASIO streams, call ``TLS::Context::set_crypto_operations(crypto)`` before
starting a handshake. The policy still determines the permitted algorithms;
the RNG and credentials manager are supplied separately as before.

Factories must return a usable object or throw an exception. Note that specifying,
for instance, a custom hash function via ``create_hash`` has no effect on hash
functions used implicitly via ``create_mac``, ``create_kdf``, or in public key
operations; you would have to additional override those factories where required.

Hash objects created for ``Hash_Usage::TranscriptHash`` must implement
``copy_state`` and ``new_object`` with their usual semantics, because TLS clones
transcript state. If an operations object is shared across concurrent channels,
its overrides must support concurrent calls.

The key schedule requests its KDFs from ``create_kdf`` with ``KDF_Usage::KeySchedule``:
``TLS-12-PRF(<hash>)`` in TLS 1.2, and ``HKDF-Extract(<hash>)`` and
``HKDF-Expand(<hash>)`` in TLS 1.3. Overriding these allows performing key
derivation in a hardware-protected environment, for example when a pre-shared key
must remain inaccessible to the rest of the system.

The channel does not pass its operations object to the session manager. Instead,
the session managers that encrypt sessions take an optional operations object as
their last constructor argument: ``Session_Manager_Stateless`` and
``Session_Manager_Hybrid`` use it for session tickets, and the SQL and SQLite
session managers for encrypting the stored sessions. To use custom operations for
both a channel and its session storage, pass the same object to both.

Session encryption and PSK importing can also run independently of a channel:
``Session::encrypt``, ``Session::decrypt``, and ``PSKImporter::derive_imported_psk``
have overloads taking a final ``const CryptoOperations&`` argument.

.. _tls_client:

TLS Clients
----------------------------------------

.. cpp:class:: TLS::Client

   .. cpp:function:: Client( \
         const std::shared_ptr<Callbacks>& callbacks, \
         const std::shared_ptr<Session_Manager>& session_manager, \
         const std::shared_ptr<Credentials_Manager>& creds, \
         const std::shared_ptr<const Policy>& policy, \
         const std::shared_ptr<RandomNumberGenerator>& rng, \
         Server_Information server_info = Server_Information(), \
         Protocol_Version offer_version = Protocol_Version::latest_tls_version(), \
         const std::vector<std::string>& next_protocols = std::vector<std::string>(), \
         size_t reserved_io_buffer_size = 16*1024 \
         )

   Initialize a new TLS client. The constructor will immediately
   initiate a new session.

   The *callbacks* parameter specifies the various application callbacks
   which pertain to this particular client connection.

   The *session_manager* is an interface for storing TLS sessions,
   which allows for session resumption upon reconnecting to a server.
   In the absence of a need for persistent sessions, use
   :cpp:class:`TLS::Session_Manager_In_Memory` which caches
   connections for the lifetime of a single process. See
   :ref:`tls_session_managers` for more about session managers.

   The *credentials_manager* is an interface that will be called to
   retrieve any certificates, private keys, or pre-shared keys; see
   :doc:`credentials_manager` for more information.

   Use the optional *server_info* to specify the DNS name of the
   server you are attempting to connect to, if you know it. This helps
   the server select what certificate to use and helps the client
   validate the connection.

   Note that the server name indicator name must be a FQDN.  IP
   addresses are not allowed by RFC 6066 and may lead to interoperability
   problems.

   Use the optional *offer_version* to control the version of TLS you
   wish the client to offer. Normally, you'll want to offer the most
   recent version of (D)TLS that is available, however some broken
   servers are intolerant of certain versions being offered, and for
   classes of applications that have to deal with such servers
   (typically web browsers) it may be necessary to implement a version
   backdown strategy if the initial attempt fails.

   .. warning::

     Implementing such a backdown strategy allows an attacker to
     downgrade your connection to the weakest protocol that both you
     and the server support.

   Setting *offer_version* is also used to offer DTLS instead of TLS;
   use :cpp:func:`TLS::Protocol_Version::latest_dtls_version`.

   Optionally, the client will advertise *app_protocols* to the
   server using the ALPN extension.

   The optional *reserved_io_buffer_size* specifies how many bytes to
   pre-allocate in the I/O buffers. Use this if you want to control
   how much memory the channel uses initially (the buffers will be
   resized as needed to process inputs). Otherwise some reasonable
   default is used.

.. _tls_client_example:

Code Example: TLS Client
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
A minimal example of a TLS client is provided below.
The full code for a TLS client using BSD sockets is in `src/cli/tls_client.cpp`

.. literalinclude:: /../src/examples/tls_client.cpp
   :language: cpp

.. _tls_server:

TLS Servers
----------------------------------------

.. cpp:class:: TLS::Server

   .. cpp:function:: Server( \
         const std::shared_ptr<Callbacks>& callbacks, \
         const std::shared_ptr<Session_Manager>& session_manager, \
         const std::shared_ptr<Credentials_Manager>& creds, \
         const std::shared_ptr<const Policy>& policy, \
         const std::shared_ptr<RandomNumberGenerator>& rng, \
         bool is_datagram = false, \
         size_t reserved_io_buffer_size = 16*1024 \
         )

The first 5 arguments as well as the final argument
*reserved_io_buffer_size*, are treated similarly to the :ref:`client
<tls_client>`.

If a client sends the ALPN extension, the ``callbacks`` function
``tls_server_choose_app_protocol`` will be called and the result
sent back to the client. If the empty string is returned, the server
will not send an ALPN response. The function can also throw an exception
to abort the handshake entirely, the ALPN specification says that if this
occurs the alert should be of type `NO_APPLICATION_PROTOCOL`.

The optional argument *is_datagram* specifies if this is a TLS or DTLS
server; unlike clients, which know what type of protocol (TLS vs DTLS)
they are negotiating from the start via the *offer_version*, servers
would not until they actually received a client hello.

.. _tls_server_example:

Code Example: TLS Server
^^^^^^^^^^^^^^^^^^^^^^^^^^^^
A minimal example of a TLS server is provided below.
The full code for a TLS server using asio is in `src/cli/tls_proxy.cpp`.

.. literalinclude:: /../src/examples/tls_proxy.cpp
   :language: cpp

.. _tls_sessions:

TLS Sessions
----------------------------------------

TLS allows clients and servers to support *session resumption*, where
the end point retains some information about an established session
and then reuse that information to bootstrap a new session in way that
is much cheaper computationally than a full handshake.

Every time the handshake callback (``TLS::Callbacks::tls_session_established``)
is called, a new session has been established, and a ``TLS::Session_Summary`` is
included that provides information about that session:

.. cpp:class:: TLS::Session_Summary

   .. cpp:function:: Protocol_Version version() const

       Returns the :cpp:class:`protocol version <TLS::Protocol_Version>`
       that was negotiated

   .. cpp:function:: Ciphersuite ciphersuite() const

       Returns the :cpp:class:`ciphersuite <TLS::Ciphersuite>` that
       was negotiated.

   .. cpp:function:: Server_Information server_info() const

       Returns information that identifies the server side of the
       connection.  This is useful for the client in that it
       identifies what was originally passed to the constructor. For
       the server, it includes the name the client specified in the
       server name indicator extension.

   .. cpp:function:: bool was_resumption() const

       Returns true if the session resulted from a resumption of a previously
       established session.

   .. cpp:function:: std::vector<X509_Certificate> peer_certs() const

       Returns the certificate chain of the peer

   .. cpp:function:: const std::vector<uint8_t>& peer_raw_public_key_info() const

       Returns the DER encoded SubjectPublicKeyInfo of the peer's raw public
       key, or an empty vector if no raw public key was used. This replaces
       the deprecated ``peer_raw_public_key()``.

   .. cpp:function:: std::optional<std::string> external_psk_identity() const

       If the session was established using a user-provided Preshared Key,
       its identity will be provided here. If no PSK was used, std::nullopt
       will be reported.

   .. cpp:function:: bool psk_used() const

       Returns true if the session was established using a user-provided
       Preshared Key.

.. _tls_session_managers:

TLS Session Managers
----------------------------------------

You may want sessions stored in a specific format or storage type. To
do so, implement the ``TLS::Session_Manager`` interface and pass your
implementation to the ``TLS::Client`` or ``TLS::Server`` constructor.

.. note::

   The serialization format of ``Session`` is not considered stable and is
   allowed to change even across minor releases. In the event of such a change,
   old sessions will no longer be able to be resumed.

The interface of the ``TLS::Session_Manager`` was completely redesigned
with Botan 3.0 to accommodate the new requirements of TLS 1.3. Please also see
:ref:`the migration guide <tls_session_manager_migration>` for an outline of
the differences between the Botan 2.x and 3.x API.

In Botan 3.0 the server-side ``TLS::Session_Manager`` gained the competency to
decide whether to store sessions in a stateful database and just return a
handle to it. Or to serialize the session into an encrypted ticket and pass it
back to the client. To distinguish those use cases, Botan 3.0 introduced a
``TLS::Session_Handle`` class that is used throughout this API.

Below is a brief overview of the most important methods that a custom
implementation must implement. There are more methods that provide applications
with full flexibility to handle session objects. More detail can be found in
the API documentation inline.

.. cpp:class:: TLS::Session_Manager

 .. cpp:function:: void store(const Session& session, const Session_Handle& handle)

     Attempts to save a new *session*. Typical implementations will use
     ``TLS::Session::encrypt``, ``TLS::Session::DER_encode`` or
     ``TLS::Session::PEM_encode`` to obtain an opaque and serialized session
     object for storage. It is legal to simply drop an incoming session for
     whatever reason.

 .. cpp:function:: size_t remove(const Session_Handle& handle)

      Remove the session identified by *handle*. Future attempts
      at resumption should fail for this session. Returns the number of sessions
      actually removed.

 .. cpp:function:: size_t remove_all()

      Empties the session storage. Returns the number of sessions actually
      removed.

 .. cpp:function:: std::optional<Session> retrieve_one(const Session_Handle& handle)

      Attempts to retrieve a single session that corresponds to *handle* from
      storage. Typical implementations will use ``TLS::Session::decrypt`` or the
      ``TLS::Session`` constructors that deserialize a session from DER or PEM.
      If no session was found for the given *handle*, return std::nullopt. This
      method is called in TLS servers to find a specific session for a given
      handle. Sessions that were stored by a TLS client (via ``store``) must not
      be returned, as a single manager may be shared between a client and a
      server role.

 .. cpp:function:: std::vector<Session_with_Handle> find_some(const Server_Information& info, size_t max_sessions_hint)

      Try to find some saved sessions using information about the server. TLS
      1.3 clients may offer more than one session for resumption to the server.
      It is okay to ignore the *max_sessions_hint* and just return exactly one
      or no sessions at all. Sessions that were established by a TLS server
      (via ``establish``) must not be returned, as a single manager may be
      shared between a client and a server role.

 .. cpp:function:: recursive_mutex_type& mutex()

      Derived implementations may use this mutex to serialize concurrent requests.

.. _tls_session_manager_inmem:

In Memory Session Manager
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

The ``TLS::Session_Manager_In_Memory`` implementation saves sessions
in memory, with an upper bound on the maximum number of sessions and
the lifetime of a session.

It is safe to share a single object across many threads as it uses a
lock internally.

.. cpp:class:: TLS::Session_Managers_In_Memory

 .. cpp:function:: Session_Manager_In_Memory(RandomNumberGenerator& rng, \
                                             size_t max_sessions = 1000)

    Limits the maximum number of saved sessions to *max_sessions*.

Noop Session Manager
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

The ``TLS::Session_Manager_Noop`` implementation does not save
sessions at all, and thus session resumption always fails. Its
constructor has no arguments.

SQLite3 Session Manager
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

This session manager is only available if support for SQLite3 was
enabled at build time. If the macro
``BOTAN_HAS_TLS_SQLITE3_SESSION_MANAGER`` is defined, then
``botan/tls_session_manager_sqlite.h`` contains
``TLS::Session_Manager_SQLite`` which stores sessions persistently to
a sqlite3 database. The session data is encrypted using a passphrase,
and stored in two tables, named ``tls_sessions`` (which holds the
actual session information) and ``tls_sessions_metadata`` (which holds
the PBKDF information).

.. warning:: The hostnames associated with the saved sessions are
             stored in the database in plaintext. This may be a
             serious privacy risk in some applications.

.. cpp:class:: TLS::Session_Manager_SQLite

 .. cpp:function:: Session_Manager_SQLite( \
       std::string_view passphrase, \
       const std::shared_ptr<RandomNumberGenerator>& rng, \
       std::string_view db_filename, \
       size_t max_sessions = 1000, \
       std::shared_ptr<CryptoOperations> crypto = nullptr)

   Uses the sqlite3 database named by *db_filename*. If given, *crypto* is
   used to encrypt and decrypt the stored sessions.

Stateless Session Manager
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

This session manager is useful for servers that want to implement stateless
session resumption. If supported by the client, sessions are always encoded as
opaque and encrypted session tickets. Sessions are encrypted with a symmetric
secret obtained via ``TLS::Credentials_Manager::session_ticket_key()``.

 .. cpp:function:: Session_Manager_Stateless( \
       const std::shared_ptr<Credentials_Manager>& credentials_manager, \
       const std::shared_ptr<RandomNumberGenerator>& rng, \
       std::shared_ptr<CryptoOperations> crypto = nullptr)

    Creates a stateless session manager. If given, *crypto* is used to
    encrypt and decrypt the session tickets.


Hybrid Session Manager
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

This is a meta-manager that combines a ``TLS::Session_Manager_Stateless`` with
any (built-in or user-provided) stateful session manager. Typically, such a
hybrid manager is useful for TLS servers that want to support both stateless
session tickets and stateful session storage.

 .. cpp:function:: Session_Manager_Hybrid(std::unique_ptr<Session_Manager> stateful_manager, \
                   const std::shared_ptr<Credentials_Manager>& credentials_manager, \
                   const std::shared_ptr<RandomNumberGenerator>& rng, \
                   bool prefer_tickets = true, \
                   std::shared_ptr<CryptoOperations> crypto = nullptr)

    Creates a hybrid session manager that uses *stateful_manager* as its storage
    backend when session tickets are not supported or desired. If given,
    *crypto* is used to encrypt and decrypt the session tickets.

TLS Policies
----------------------------------------

``TLS::Policy`` is how an application can control details of what will
be negotiated during a handshake. The base class acts as the default
policy. There is also a ``Strict_Policy`` (which forces only secure
options, reducing compatibility) and ``Text_Policy`` which reads
policy settings from a file.

.. cpp:class:: TLS::Policy

 .. cpp:function:: std::vector<std::string> allowed_ciphers() const

     Returns the list of ciphers we are willing to negotiate, in order
     of preference.

     Clients send a list of ciphersuites in order of preference,
     servers are free to choose any of them. Some servers will use the
     clients preferences, others choose from the clients list
     prioritizing based on its preferences.

     No export key exchange mechanisms or ciphersuites are supported
     by botan. The null encryption ciphersuites (which provide only
     authentication, sending data in cleartext) are only supported if
     they are explicitly enabled at build time by activating the
     tls_null module.

     Cipher names without an explicit mode refers to CBC+HMAC ciphersuites.

     Default value: "AES-256/GCM", "AES-128/GCM", "ChaCha20Poly1305"

     Also allowed: "AES-256", "AES-128",
     "AES-256/CCM", "AES-128/CCM", "AES-256/CCM(8)", "AES-128/CCM(8)",
     "Camellia-256/GCM", "Camellia-128/GCM", "ARIA-256/GCM", "ARIA-128/GCM"

     Also allowed (though currently experimental): "AES-256/OCB(12)"

     In versions up to 2.8.0, the CBC and CCM ciphersuites "AES-256",
     "AES-128", "AES-256/CCM" and "AES-128/CCM" were enabled by default.

     Also allowed (although **not recommended**): "3DES"

     .. note::

        Before 1.11.30 only the non-standard ChaCha20Poly1305 ciphersuite
        was implemented. The RFC 7905 ciphersuites are supported in 1.11.30
        onwards.

     .. note::

        Support for the broken RC4 cipher was removed in 1.11.17

     .. note::

        All CBC ciphersuites are deprecated and will be removed in a future release.

 .. cpp:function:: std::vector<std::string> allowed_macs() const

     Returns the list of algorithms we are willing to use for
     message authentication, in order of preference.

     Default: "AEAD", "SHA-256", "SHA-384", "SHA-1"

     A plain hash function indicates HMAC

     .. note::

        SHA-256 is preferred over SHA-384 in CBC mode because the
        protections against the Lucky13 attack are somewhat more
        effective for SHA-256 than SHA-384.

 .. cpp:function:: std::vector<std::string> allowed_key_exchange_methods() const

     Returns the list of key exchange methods we are willing to use,
     in order of preference.

     Default: "ECDH", "DH"

     Also allowed: "RSA", "ECDHE_PSK", "PSK"

     .. note::

        Static RSA ciphersuites are disabled by default since 1.11.34.
        In addition to not providing forward security, any server which is
        willing to negotiate these ciphersuites exposes themselves to a variety
        of chosen ciphertext oracle attacks which are all easily avoided by
        signing (as in PFS) instead of decrypting.

     .. note::

        In order to enable RSA or PSK ciphersuites one must also enable
        authentication method "IMPLICIT", see :cpp:func:`allowed_signature_methods`.

 .. cpp:function:: std::vector<std::string> allowed_signature_hashes() const

     Returns the list of hash algorithms we are willing to use for
     public key signatures, in order of preference.

     Default: "SHA-512", "SHA-384", "SHA-256"

     Also allowed (although **not recommended**): "SHA-1"

     .. note::

        This is only used with TLS v1.2. In earlier versions of the
        protocol, signatures are fixed to using only SHA-1 (for
        DSA/ECDSA) or a MD5/SHA-1 pair (for RSA).

 .. cpp:function:: std::vector<std::string> allowed_signature_methods() const

     Default: "ML-DSA", "ECDSA", "RSA"

     Also allowed (disabled by default): "IMPLICIT"

     "IMPLICIT" enables ciphersuites which are authenticated not by a signature
     but through a side-effect of the key exchange. In particular this setting
     is required to enable PSK and static RSA ciphersuites.

     This list also restricts the keys which may sign the peer's certificate
     chain; see ``tls_verify_cert_chain``. A policy using static RSA must
     therefore list "RSA" as well as "IMPLICIT".

 .. cpp:function:: std::vector<Group_Params> key_exchange_groups() const

     Return a list of ECC curve and DH group TLS identifiers we are willing to use, in order of preference.

     Default:

     Group_Params_Code::HYBRID_X25519_ML_KEM_768,
     Group_Params_Code::HYBRID_SECP384R1_ML_KEM_1024,
     Group_Params_Code::HYBRID_SECP256R1_ML_KEM_768,
     Group_Params::X448,
     Group_Params::SECP384R1,
     Group_Params::SECP521R1,
     Group_Params::BRAINPOOL384R1,
     Group_Params::BRAINPOOL384R1TLS13,
     Group_Params::BRAINPOOL512R1,
     Group_Params::BRAINPOOL512R1TLS13,
     Group_Params::X25519,
     Group_Params::SECP256R1

 .. cpp:function:: std::vector<Group_Param> key_exchange_groups_to_offer() const

     Return a list of groups to opportunistically offer key exchange information
     for in the initial ClientHello when offering TLS 1.3. This policy has no
     effect on TLS 1.2 connections.

     Default: the most preferred post-quantum group from ``key_exchange_groups``
     plus ``Group_Params::SECP384R1`` if enabled, otherwise the most preferred
     ECC group. With the default groups that is ``HYBRID_X25519_ML_KEM_768`` and
     ``SECP384R1``.

 .. cpp:function:: bool use_ecc_point_compression() const

     Prefer ECC point compression.

     Signals that we prefer ECC points to be compressed when transmitted to us.
     The other party may not support ECC point compression and therefore may still
     send points uncompressed.

     Note that the certificate used during authentication must also follow the other
     party's preference.

     Default: false

     .. note::

        Support for EC point compression is deprecated and will be removed in a
        future major release.

 .. cpp:function:: bool acceptable_protocol_version(Protocol_Version version)

     Return true if this version of the protocol is one that we are
     willing to negotiate.

     Default: Accepts TLS v1.2 and DTLS v1.2, and rejects all older versions.

 .. cpp:function:: bool server_uses_own_ciphersuite_preferences() const

     If this returns true, a server will pick the cipher it prefers the
     most out of the client's list. Otherwise, it will negotiate the
     first cipher in the client's ciphersuite list that it supports.

     Default: true

 .. cpp:function:: bool allow_client_initiated_renegotiation() const

     If this function returns true, a server will accept a
     client-initiated renegotiation attempt. Otherwise it will send
     the client a non-fatal ``no_renegotiation`` alert.

     Default: false

 .. cpp:function:: bool allow_server_initiated_renegotiation() const

     If this function returns true, a client will accept a
     server-initiated renegotiation attempt. Otherwise it will send
     the server a non-fatal ``no_renegotiation`` alert.

     Default: false

 .. cpp:function:: bool abort_connection_on_undesired_renegotiation() const

     If a renegotiation attempt is being rejected due to the configuration of
     :cpp:func:`TLS::Policy::allow_client_initiated_renegotiation` or
     :cpp:func:`TLS::Policy::allow_server_initiated_renegotiation`, and
     this function returns true then the connection is closed with a fatal
     alert instead of the default warning alert.

     Default: false

 .. cpp:function:: bool allow_insecure_renegotiation() const

     If this function returns true, we will allow renegotiation attempts
     even if the counterparty does not support the RFC 5746 extensions.

     .. warning:: Returning true here could expose you to attacks

     Default: false

 .. cpp:function:: size_t minimum_signature_strength() const

     Return the minimum strength (as ``n``, representing ``2**n`` work)
     we will accept for a signature algorithm on any certificate.

     Use 80 to enable RSA-1024 (*not recommended*), or 128 to require
     either ECC or large (~3000 bit) RSA keys.

     RSA and ECDSA keys which signed a certificate in the chain must
     also satisfy ``minimum_rsa_bits`` and ``minimum_ecdsa_group_size``
     respectively. SHA-1 signatures are not accepted for any value.

     Default: 110 (allowing 2048 bit RSA)

 .. cpp:function:: bool require_cert_revocation_info() const

     If this function returns true, and a ciphersuite using certificates was
     negotiated, then we must have access to a valid CRL or OCSP response in
     order to trust the certificate.

     .. warning:: Returning false here could expose you to attacks

     Default: true

 .. cpp:function:: Group_Params default_dh_group() const

     For ephemeral Diffie-Hellman key exchange, the server sends a
     group parameter. Return the 2 Byte TLS group identifier specifying the group parameter a
     server should use.

     Default: the first FFDHE group in ``key_exchange_groups`` of at least
     ``minimum_dh_group_size`` bits, otherwise the smallest RFC 7919 group of
     at least that size.

 .. cpp:function:: size_t minimum_dh_group_size() const

     Return the minimum size in bits for a Diffie-Hellman group that a
     client will accept. Due to the design of the protocol the client
     has only two options - accept the group, or reject it with a
     fatal alert then attempt to reconnect after disabling ephemeral
     Diffie-Hellman.

     Groups from ``key_exchange_groups`` which are smaller than this are
     neither offered nor selected.

     Default: 2048 bits

 .. cpp:function:: bool allow_tls12() const

      Return true from here to allow TLS v1.2. Returns ``true`` by default.

 .. cpp:function:: bool allow_tls13() const

      Return true from here to allow TLS v1.3. Returns ``true`` by default.

 .. cpp:function:: size_t minimum_rsa_bits() const

     Minimum accepted RSA key size. Default 2048 bits. This applies to
     the key of the peer, and to any key which signed a certificate in
     the peer's certificate chain.

 .. cpp:function:: size_t minimum_ecdsa_group_size() const

     Minimum size for ECDSA keys (256 bits). This applies to the key of
     the peer, and to any key which signed a certificate in the peer's
     certificate chain.

 .. cpp:function:: size_t minimum_ecdh_group_size() const

     Minimum size for ECDH keys (255 bits). Groups from
     ``key_exchange_groups`` which are smaller than this are neither offered
     nor selected. The classical part of a hybrid post-quantum group is not
     counted, so it does not prevent the use of a hybrid group.

 .. cpp:function:: void check_peer_key_acceptable(const Public_Key& public_key) const

     Allows the policy to examine peer public keys. Throw an exception
     if the key should be rejected. Default implementation checks
     against policy values `minimum_dh_group_size`, `minimum_rsa_bits`,
     `minimum_ecdsa_group_size`, and `minimum_ecdh_group_size`.

 .. cpp:function:: bool hide_unknown_users() const

     The PSK suites work using an identifier along with a
     shared secret. If this function returns true, when an identifier
     that the server does not recognize is provided by a client, a
     random shared secret will be generated in such a way that a
     client should not be able to tell the difference between the
     identifier not being known and the secret being wrong.  This can
     help protect against some username probing attacks.  If it
     returns false, the server will instead send an
     ``unknown_psk_identity`` alert when an unknown identifier is
     used.

     Default: false

 .. cpp:function:: std::chrono::seconds session_ticket_lifetime() const

     Return the lifetime of session tickets. Each session includes the
     start time. Sessions resumptions using tickets older than
     ``session_ticket_lifetime`` seconds will fail, forcing a full
     renegotiation.

     Default: 86400 seconds (1 day)

 .. cpp:function:: size_t new_session_tickets_upon_handshake_success() const

     Return the number of session tickets a TLS 1.3 server should issue
     automatically once a successful handshake was made. Alternatively, users
     may manually call ``TLS::Server::send_new_session_tickets()`` at any time
     after a successful handshake.

     Default: 1

 .. cpp:function:: std::optional<uint16_t> record_size_limit() const

     Defines the maximum TLS record length this peer is willing to receive or
     std::nullopt in case of no preference (will use the maximum allowed).

     This is currently implemented for TLS 1.3 only and will not be negotiated
     if TLS 1.2 is used or allowed.

     Default: no preference (use maximum allowed by the protocol)

 .. cpp:function:: uint64_t records_per_traffic_key() const

     The maximum number of records to encrypt with a single traffic key
     before a TLS 1.3 channel initiates a KeyUpdate on its own. Such
     automatic key updates request a reciprocal update from the peer, so
     that a peer which never initiates key updates gets its keys rotated
     as well. Return 0 to disable automatic key updates.

     If 1.5 times this many records were received without the peer
     updating its keys, the channel will also request a key update from
     the peer, at most once until the peer complies.

     This has no effect on TLS 1.2 connections.

     Default: 2^23 records

 .. cpp:function:: std::optional<size_t> max_useless_records() const

     The maximum number of consecutive records received from the peer which are
     dropped without having any effect: empty records, warning alerts other than
     ``close_notify``, and in TLS 1.3 the ChangeCipherSpec records of middlebox
     compatibility mode. If more than this many such records arrive without any
     useful record in between, the connection is closed with an alert. Return
     ``std::nullopt`` to disable the limit.

     In DTLS, records received in epoch 0 are unauthenticated and so are not
     counted.

     Default: 32

 .. cpp:function:: bool allow_dtls_epoch0_restart() const

     If true, a DTLS server lets a client that has lost an association replace
     it by starting a new handshake from the same address and port, as described
     in RFC 6347 section 4.2.8. This is what a client does after a reboot if it
     always uses the same source port, or if operating in an environment that
     does not have source ports.

     A new ClientHello arriving unprotected on an established association is
     challenged with a cookie exchange, without otherwise affecting the
     association. If the client completes the exchange, the server abandons the
     association, unless ``Callbacks::tls_dtls_peer_restarted`` keeps it. Who
     conducts the new handshake is decided by ``dtls_epoch0_restart_in_place``.

     This mechanism requires that both ``Credentials_Manager::dtls_cookie_secret``
     and ``Callbacks::tls_peer_network_identity`` be set. If they are not, the
     ClientHello is simply ignored. The ClientHello must also fit in a single
     record and be no larger than ``maximum_handshake_message_size``; one that is
     fragmented or too large is ignored.

     .. warning::

        This mechanism exists only for certain specialized applications. You
        should never enable this on a DTLS server exposed to the open internet.

        The cookie exchange shows only that the sender of the ClientHello receives
        what is sent to the client's address. That stops an attacker who cannot
        observe the traffic from ending the association. An attacker who can both
        observe and inject traffic can reset the connection; without client
        authentication this is intrinsic to the mechanism, since such an attacker
        is, from a capabilities perspective, indistinguishable from the
        legitimate peer. Where the client authenticates, the application can keep
        the association until the new handshake has completed; see
        ``Callbacks::tls_dtls_peer_restarted``.

     Default: false

 .. cpp:function:: bool dtls_epoch0_restart_in_place() const

     Decides what a DTLS server does once a client has completed the cookie
     exchange for a restart (see ``allow_dtls_epoch0_restart``).

     If true, the ``TLS::Server`` that held the old association also conducts
     the new handshake, as servers did before Botan 3.15. The application is
     not told that this happened: ``is_active`` turns false until the new
     handshake completes, and ``Callbacks::tls_session_activated`` is called
     again when it does. ``Callbacks::tls_dtls_peer_restarted`` is not called.
     If the server refuses the new handshake, ``received_data`` throws and the
     server is closed, as for any handshake that fails. Only DTLS 1.2 can be
     negotiated this way.

     If false, the channel reports the restart through
     ``Callbacks::tls_dtls_peer_restarted``, which decides whether it closes.
     The application carries on with a new ``TLS::Server``.

     .. note::

        This will be removed in Botan 4. A server will then always behave as
        it does now when this returns false. New applications should return
        false here, and either implement the callback or replace any server
        that is closed.

     Default: true

 .. cpp:function:: std::optional<std::chrono::seconds> dtls_cookie_lifetime() const

     How long the cookie in a DTLS 1.2 HelloVerifyRequest or a DTLS 1.3
     HelloRetryRequest is good for.

     A DTLS 1.2 ClientHello returning an older cookie is answered with another
     HelloVerifyRequest, as one without a cookie is, so a client that takes
     longer than this to return its cookie needs one more round trip. DTLS 1.3
     gives no second chance: the handshake is aborted, and the client has to
     start over with a new initial ClientHello.

     The cookie holds the time it was issued at, as given by
     ``Callbacks::tls_current_timestamp``. Servers which share a cookie secret
     must have sufficiently synchronized clocks, or they will reject each
     others cookies.

     If ``std::nullopt``, cookies have no expiration but instead are valid
     until the cookie secret is rotated.

     Default: 60 seconds

 .. cpp:function:: bool tls_13_middlebox_compatibility_mode() const

     Enables middlebox compatibility mode as defined in RFC 8446 Appendix D.4.

     Default: true


TLS Ciphersuites
----------------------------------------

.. cpp:class:: TLS::Ciphersuite

 .. cpp:function:: uint16_t ciphersuite_code() const

     Return the numerical code for this ciphersuite

 .. cpp:function:: std::string to_string() const

     Return the full name of ciphersuite (for example
     "RSA_WITH_RC4_128_SHA" or "ECDHE_RSA_WITH_AES_128_GCM_SHA256")

 .. cpp:function:: std::string kex_algo() const

     Return the key exchange algorithm of this ciphersuite

 .. cpp:function:: std::string sig_algo() const

     Return the signature algorithm of this ciphersuite

 .. cpp:function:: std::string cipher_algo() const

     Return the cipher algorithm of this ciphersuite

 .. cpp:function:: std::string mac_algo() const

     Return the authentication algorithm of this ciphersuite

 .. cpp:function:: bool acceptable_ciphersuite(const Ciphersuite& suite) const

     Return true if ciphersuite is accepted by the policy.

     Allows an application to reject any ciphersuites, which are
     undesirable for whatever reason without having to reimplement
     :cpp:func:`ciphersuite_list`

 .. cpp:function:: std::vector<uint16_t> ciphersuite_list(Protocol_Version version) const

     Return allowed ciphersuites in order of preference

     Allows an application to have full control over ciphersuites
     by returning desired ciphersuites in preference order.

.. _tls_alerts:

TLS Alerts
----------------------------------------

A ``TLS::Alert`` is passed to every invocation of a channel's *alert_cb*.

.. cpp:class:: TLS::Alert

  .. cpp:function:: is_valid() const

       Return true if this alert is not a null alert

  .. cpp:function:: is_fatal() const

       Return true if this alert is fatal. A fatal alert causes the
       connection to be immediately disconnected. Otherwise, the alert
       is a warning and the connection remains valid.

  .. cpp:function:: Type type() const

       Returns the type of the alert as an enum

  .. cpp:function:: std::string type_string()

       Returns the type of the alert as a string

TLS Protocol Version
----------------------------------------

TLS has several different versions with slightly different behaviors.
The ``TLS::Protocol_Version`` class represents a specific version:

.. cpp:class:: TLS::Protocol_Version

 .. cpp:enum:: Version_Code

     ``TLS_V10``, ``TLS_V11``, ``TLS_V12``, ``DTLS_V10``, ``DTLS_V12``

 .. cpp:function:: Protocol_Version(Version_Code named_version)

      Create a specific version

 .. cpp:function:: uint8_t major_version() const

      Returns major number of the protocol version

 .. cpp:function:: uint8_t minor_version() const

      Returns minor number of the protocol version

 .. cpp:function:: std::string to_string() const

      Returns string description of the version, for instance "TLS
      v1.1" or "DTLS v1.0".

 .. cpp:function:: static Protocol_Version latest_tls_version()

      Returns the latest version of the TLS protocol known to the library
      (currently TLS v1.2)

 .. cpp:function:: static Protocol_Version latest_dtls_version()

      Returns the latest version of the DTLS protocol known to the
      library (currently DTLS v1.2)


Post-quantum-secure key exchange
--------------------------------

.. versionadded:: :: 3.2

Botan allows TLS 1.3 handshakes using both pure post-quantum secure algorithms
or a hybrid key exchange that combines a classical and a post-quantum secure
algorithm. For the latter it implements :rfc:`9954`.

The default policy enables the ML-KEM hybrids, prefers them over all classical
groups, and sends a ``HYBRID_X25519_ML_KEM_768`` key share in the initial
ClientHello. To change this, override `TLS::Policy::key_exchange_groups()` and
return a list of the desired exchange groups. For text-based policy
configurations use the identifiers in parenthesis.

Currently, Botan supports the following post-quantum secure key exchanges:

* ML-KEM plus ECC hybrid, as specified in :rfc:`10024`

  * ``HYBRID_SECP256R1_ML_KEM_768`` ("secp256r1/ML-KEM-768")
  * ``HYBRID_SECP384R1_ML_KEM_1024`` ("secp384r1/ML-KEM-1024")
  * ``HYBRID_X25519_ML_KEM_768`` ("x25519/ML-KEM-768")

* Pure ML-KEM as documented in IETF draft ``draft-connolly-tls-mlkem-key-agreement``

  * ``ML_KEM_512``
  * ``ML_KEM_768``
  * ``ML_KEM_1024``

TLS Custom Key Exchange Mechanisms
----------------------------------------

Applications can override the ephemeral key exchange mechanism used in TLS.
This is not necessary for typical applications and might pose a serious security risk.
Though, it allows the usage of custom groups or curves, offloading of cryptographic calculations to
special hardware or the addition of entirely different algorithms (e.g. for post-quantum resilience).

From a technical point of view, the supported_groups TLS extension is used in the client hello to
advertise a list of supported elliptic curves and DH groups. The server subsequently selects one of
the groups, which is supported by both endpoints. Groups are represented by their TLS identifier.
This two-byte identifier is standardized for commonly used groups and curves. In addition, the standard
reserves the identifiers 0xFE00 to 0xFEFF for custom groups, curves or other algorithms.

To use custom curves with the Botan :cpp:class:`TLS::Client` or :cpp:class:`TLS::Server` the following
additional adjustments have to be implemented as shown in the following code examples.

1. Registration of the custom curve
2. Implementation of TLS callbacks ``tls_generate_ephemeral_key`` and ``tls_deserialize_peer_public_key``
3. Adjustment of the TLS policy by allowing the custom curve

Below is a code example for a TLS client using a custom curve.
For servers, it works exactly the same.

Code Example: TLS Client using Custom Curve
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

.. literalinclude:: /../src/examples/tls_custom_curves_client.cpp
   :language: cpp

Special Case: Custom ECDH provider for TLS 1.2
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Users that wish to implement a custom ECDH provider for TLS 1.2 (e.g. to offload the implementation of
standard curves to some crypto hardware), must take the negotiated ECC point encoding (compressed vs.
uncompressed) into account. They should use the special callback  ``tls12_generate_ephemeral_ecdh_key``
which provides the desired ECC point encoding as an input parameter.

This special callback is called *only for TLS 1.2* and *only for ECDH using standardized curves* that
Botan is aware of (for instance ``secp256r1``, ``brainpool256r1`` and such). Explicitly, that *does not
include X25519 and X448* as those algorithms have a well-defined point format. TLS 1.3 does not allow
negotiating the ECC point encoding (see `RFC 8446 Section 4.2.8.2 <https://www.rfc-editor.org/rfc/rfc8446#section-4.2.8.2>`_)
and thus does not call this callback either. Support for compressed points in TLS 1.2 is deprecated in
Botan and this callback will disappear when it is removed in a future release.

.. _tls_asio_stream:

TLS Stream
----------------------------------------

:cpp:class:`TLS::Stream` offers a Boost.Asio compatible wrapper around :cpp:class:`TLS::Client` and :cpp:class:`TLS::Server`.
It can be used as an alternative to Boost.Asio's `ssl::stream <https://www.boost.org/doc/libs/1_66_0/doc/html/boost_asio/reference/ssl__stream.html>`_ with minor adjustments to the using code.

To use the asio stream wrapper, a relatively recent version of boost is required.
Include ``botan/asio_compat.h`` and check that ``BOTAN_FOUND_COMPATIBLE_BOOST_ASIO_VERSION``
is defined before including ``botan/asio_stream.h`` to be ensure compatibility at
compile time of your application.

The asio Stream offers the following interface:

.. cpp:class:: template <class StreamLayer, class ChannelT> TLS::Stream

   *StreamLayer* specifies the type of the stream's *next layer*, for example a `Boost.Asio TCP socket <https://www.boost.org/doc/libs/1_66_0/doc/html/boost_asio/reference/ip__tcp/socket.html>`_.
   *ChannelT* is the type of the stream's *native handle*; it defaults to :cpp:class:`TLS::Channel` and should not be specified manually.

   .. cpp:function:: template <typename... Args> \
                     explicit Stream(Context& context, Args&& ... args)

   Construct a new TLS stream.
   The *context* parameter will be used to initialize the underlying *native handle*, i.e. the :ref:`TLS::Client <tls_client>` or :ref:`TLS::Server <tls_server>`, when :cpp:func:`handshake` is called.
   Using code must ensure the context is kept alive for the lifetime of the stream.
   The further *args* will be forwarded to the *next layer*'s constructor.

   .. cpp:function:: template <typename... Args> \
                     explicit Stream(Arg&& arg, Context& context)

   Convenience constructor for :cpp:class:`boost::asio::ssl::stream` compatibility.
   The parameters have the same meaning as for the first constructor, but their order is changed and only one argument can be passed to the *next layer* constructor.


   .. cpp:function:: void handshake(Connection_Side side, boost::system::error_code& ec)

   Set up the *native handle* and perform the TLS handshake.

   .. cpp:function:: void handshake(Connection_Side side)

   Overload of :cpp:func:`handshake` that throws an exception if an error occurs.

   .. cpp:function:: template <typename HandshakeHandler> \
                     DEDUCED async_handshake(Connection_Side side, HandshakeHandler&& handler)

   Asynchronous variant of :cpp:func:`handshake`.
   The function returns immediately and calls the *handler* callback function after performing asynchronous I/O to complete the TLS handshake.
   The return type is an automatically deduced specialization of :cpp:class:`boost::asio::async_result`, depending on the *HandshakeHandler* type.


   .. cpp:function:: void shutdown(boost::system::error_code& ec)

   Calls :cpp:func:`TLS::Channel::close` on the native handle and writes the TLS alert to the *next layer*.

   .. cpp:function:: void shutdown()

   Overload of :cpp:func:`shutdown` that throws an exception if an error occurs.

   .. cpp:function:: template <typename ShutdownHandler> \
                     void async_shutdown(ShutdownHandler&& handler)

   Asynchronous variant of :cpp:func:`shutdown`.
   The function returns immediately and calls the *handler* callback function after performing asynchronous I/O to complete the TLS shutdown.


   .. cpp:function:: template <typename MutableBufferSequence> \
                     std::size_t read_some(const MutableBufferSequence& buffers, boost::system::error_code& ec)

   Reads encrypted data from the *next layer*, decrypts it, and writes it into the provided *buffers*.
   If an error occurs, *error_code* is set.
   Returns the number of bytes read.

   .. cpp:function:: template <typename MutableBufferSequence> \
                     std::size_t read_some(const MutableBufferSequence& buffers)

   Overload of :cpp:func:`read_some` that throws an exception if an error occurs.

   .. cpp:function:: template <typename MutableBufferSequence, typename ReadHandler> \
                     DEDUCED async_read_some(const MutableBufferSequence& buffers, ReadHandler&& handler)

   Asynchronous variant of :cpp:func:`read_some`.
   The function returns immediately and calls the *handler* callback function after writing the decrypted data into the provided *buffers*.
   The return type is an automatically deduced specialization of :cpp:class:`boost::asio::async_result`, depending on the *ReadHandler* type.
   *ReadHandler* should suffice the `requirements to a Boost.Asio read handler <https://www.boost.org/doc/libs/1_66_0/doc/html/boost_asio/reference/ReadHandler.html>`_.


   .. cpp:function:: template <typename ConstBufferSequence> \
                     std::size_t write_some(const ConstBufferSequence& buffers, boost::system::error_code& ec)

   Encrypts data from the provided *buffers* and writes it to the *next layer*.
   If an error occurs, *error_code* is set.
   Returns the number of bytes written.

   .. cpp:function:: template <typename ConstBufferSequence> \
                     std::size_t write_some(const ConstBufferSequence& buffers)

   Overload of :cpp:func:`write_some` that throws an exception rather than setting an error code.

   .. cpp:function:: template <typename ConstBufferSequence, typename WriteHandler> \
                     DEDUCED async_write_some(const ConstBufferSequence& buffers, WriteHandler&& handler)

   Asynchronous variant of :cpp:func:`write_some`.
   The function returns immediately and calls the *handler* callback function after writing the encrypted data to the *next layer*.
   The return type is an automatically deduced specialization of :cpp:class:`boost::asio::async_result`, depending on the *WriteHandler* type.
   *WriteHandler* should suffice the `requirements to a Boost.Asio write handler <https://www.boost.org/doc/libs/1_66_0/doc/html/boost_asio/reference/WriteHandler.html>`_.

.. cpp:class:: TLS::Context

   A helper class to initialize and configure the Stream's underlying *native handle* (see :cpp:class:`TLS::Client` and :cpp:class:`TLS::Server`).

   .. cpp:function:: Context(Credentials_Manager&   credentialsManager, \
                             RandomNumberGenerator& randomNumberGenerator, \
                             Session_Manager&       sessionManager, \
                             Policy&                policy, \
                             Server_Information     serverInfo = Server_Information())

   Constructor for TLS::Context.

   .. cpp:function:: void set_verify_callback(Verify_Callback callback)

   Set a user-defined callback function for certificate chain verification. This
   will cause the stream to override the default implementation of the
   :cpp:func:`tls_verify_cert_chain` callback.

.. _https_client_example:

Code Examples: HTTPS Client using Boost Beast
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Starting with Botan 3.3.0 (and assuming a recent version of Boost), one may use
Botan's TLS using C++20 coroutines. The following example implements a minimal
HTTPS client to fetch content from web servers.

To establish trust in the server's certificate, the example uses the system's
trust store (supported on macOS, Linux and Windows). If that does not work, you
might get an error indicating that the certificate is not trusted. In that case,
you can return a custom trust store from the :cpp:class:`Credentials_Manager`
subclass.

Note that Botan's default TLS policy requires servers to provide a valid CRL or
OCSP response for their certificate. As many servers do not provide one, the
example disables this by deriving the default policy class
:cpp:class:`TLS::Policy` and overriding
:cpp:func:`require_cert_revocation_info()`. Applications should carefully
consider whether or not to require revocation information.

.. literalinclude:: /../src/examples/tls_stream_coroutine_client.cpp
   :language: cpp

.. _asio_client_example:

Aside of the modern coroutines-based approach, the ASIO stream may also be used
in a more traditional way, using callback handler methods instead of coroutines.

As above, custom :cpp:class:`Credentials_Manager` and :cpp:class:`TLS::Policy`
subclasses are passed to the :cpp:class:`TLS::Stream` via a
:cpp:class:`TLS::Context` object.

.. literalinclude:: /../src/examples/tls_stream_client.cpp
   :language: cpp

.. _tls_session_encryption:

TLS Session Encryption
-------------------------

A unified format is used for encrypting TLS sessions either for durable storage
(on client or server) or when creating TLS session tickets. This format is *not
stable* even across the same major version.

The current session encryption scheme was introduced in 2.13.0, replacing the
format previously used since 1.11.13.

Session encryption accepts a key of any length, though for best security a key
of 256 bits should be used. This master key is used to key an instance of HMAC
using the SHA-512/256 hash.

First a "key name" or identifier is created, by HMAC'ing the fixed string "BOTAN
TLS SESSION KEY NAME" and truncating to 4 bytes. This is the initial prefix of
the encrypted session, and will remain fixed as long as the same ticket key is
used. This allows quickly rejecting sessions which are encrypted using an
unknown or incorrect key.

Then a key used for AES-256 in GCM mode is created by first choosing a 128 bit
random seed, and HMAC'ing it to produce a 256-bit value. This means for any one
master key as many as 2\ :sup:`128` GCM keys can be created. This is done
because NIST recommends that when using random nonces no one GCM key be used to
encrypt more than 2\ :sup:`32` messages (to avoid the possibility of nonce
reuse).

A random 96-bit nonce is created and included in the header.

AES in GCM is used to encrypt and authenticate the serialized session. The
key name, key seed, and AEAD nonce are all included as additional data.
