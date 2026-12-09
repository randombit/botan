/*
* Hooks for application level policies on TLS connections
* (C) 2004-2006,2013 Jack Lloyd
*     2017 Harry Reimann, Rohde & Schwarz Cybersecurity
*     2022 René Meusel, Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_TLS_POLICY_H_
#define BOTAN_TLS_POLICY_H_

#include <botan/tls_algos.h>
#include <botan/tls_version.h>
#include <chrono>
#include <map>
#include <optional>
#include <vector>

namespace Botan {

class Public_Key;

namespace TLS {

class Ciphersuite;
class Signature_Scheme;

/**
* TLS Policy Base Class
* Inherit and overload as desired to suit local policy concerns
*/
class BOTAN_PUBLIC_API(2, 0) Policy /* NOLINT(*-special-member-functions) */ {
   public:
      /**
      * Allow ssl key log file
      * @note If function returns true, then Callbacks::tls_ssl_key_log_data
      *       will be invoked containing secret information for logging purposes
      */
      virtual bool allow_ssl_key_log_file() const;

      /**
      * Returns a list of ciphers we are willing to negotiate, in
      * order of preference.
      */
      virtual std::vector<std::string> allowed_ciphers() const;

      /**
      * Returns a list of hash algorithms we are willing to use for
      * signatures, in order of preference.
      */
      virtual std::vector<std::string> allowed_signature_hashes() const;

      /**
      * Returns a list of MAC algorithms we are willing to use.
      */
      virtual std::vector<std::string> allowed_macs() const;

      /**
      * Returns a list of key exchange algorithms we are willing to
      * use, in order of preference. Allowed values: DH, empty string
      * (representing RSA using server certificate key)
      */
      virtual std::vector<std::string> allowed_key_exchange_methods() const;

      /**
      * Returns a list of signature algorithms we are willing to
      * use, in order of preference.
      *
      * Keys which sign the peer's certificate chain must be RSA, ECDSA or
      * ML-DSA keys of an algorithm included in this list.
      */
      virtual std::vector<std::string> allowed_signature_methods() const;

      /**
      * Returns a list of signature schemes we are willing to use, in order of
      * preference. By default, this list contains all supported schemes that
      * comply with the outputs of allowed_signature_methods() and
      * allowed_signature_hashes().
      */
      virtual std::vector<Signature_Scheme> allowed_signature_schemes() const;

      /**
      * Return a list of schemes we are willing to accept
      */
      virtual std::vector<Signature_Scheme> acceptable_signature_schemes() const;

      /**
      * Return a list of schemes we are willing to accept for signatures in
      * certificates. If a list is returned, the default tls_verify_cert_chain()
      * rejects a chain with any other signature, apart from that of the trust
      * anchor.
      *
      * By default, the same restrictions as in acceptable_signature_schemes()
      * are advertised to the peer, but the signatures in the peer's chain are
      * not checked against them.
      *
      * @return std::nullopt to advertise only acceptable_signature_schemes(),
      *         without checking certificate signatures
      */
      virtual std::optional<std::vector<Signature_Scheme>> acceptable_certificate_signature_schemes() const;

      /**
      * The minimum signature strength we will accept
      *
      * Returning 80 allows RSA 1024. Returning 110 allows RSA 2048. Return 128
      * to force ECC (P-256) or large (~3000 bit) RSA keys.
      *
      * RSA and ECDSA keys must also satisfy minimum_rsa_bits() and
      * minimum_ecdsa_group_size() respectively.
      *
      * SHA-1 signatures in a certificate chain are not accepted, whatever
      * value is returned here.
      *
      * Default is 110
      */
      virtual size_t minimum_signature_strength() const;

      /**
      * Return if certificate revocation info (CRL/OCSP) is required
      *
      * If true, certificates won't be trusted unless a valid CRL or OCSP
      * response was examined.
      *
      * Default: true
      */
      virtual bool require_cert_revocation_info() const;

      bool allowed_signature_method(std::string_view sig_method) const;
      bool allowed_signature_hash(std::string_view hash) const;

      /**
      * Return a list of key exchange group TLS identifiers we are willing
      * to use, in order of preference. The default ordering puts the
      * post-quantum hybrids first, then classical groups with the 256-bit
      * groups last.
      *
      * Default: Group_Params::HYBRID_X25519_ML_KEM_768,
      *          Group_Params::HYBRID_SECP384R1_ML_KEM_1024,
      *          Group_Params::HYBRID_SECP256R1_ML_KEM_768,
      *          Group_Params::X448, Group_Params::SECP384R1,
      *          Group_Params::SECP521R1, Group_Params::BRAINPOOL384R1,
      *          Group_Params::BRAINPOOL384R1TLS13, Group_Params::BRAINPOOL512R1,
      *          Group_Params::BRAINPOOL512R1TLS13, Group_Params::X25519,
      *          Group_Params::SECP256R1
      *
      * Groups which are not available in this build are omitted.
      */
      virtual std::vector<Group_Params> key_exchange_groups() const;

      /**
      * Return a list of groups to provide prepared key share offers in the
      * initial client hello for. Groups in this list must be reflected in
      * key_exchange_groups() and in the same order.
      * If an empty list is returned, no prepared key share offers are sent
      * and the decision of the group to use is left to the server.
      *
      * Default: the most preferred post-quantum group from key_exchange_groups(),
      * plus Group_Params::SECP384R1 if enabled, otherwise the most preferred
      * ECC group.
      *
      * @note Has an effect on (D)TLS 1.3 clients, only. For DTLS, note that
      *       the defaults / post-quantum groups may result in a fragmented
      *       client hello. Since a DTLS 1.3 server may react with a
      *       HelloRetryRequest for DoS protection (RFC 9147 5.1), it is
      *       preferable to return an empty vector here to avoid fragmentation
      *       in such a case.
      */
      virtual std::vector<Group_Params> key_exchange_groups_to_offer() const;

      /**
      * Request that ECC curve points are sent compressed
      *
      * Signals that we prefer ECC points to be compressed when transmitted to
      * us. The other party may not support ECC point compression and therefore
      * may still send points uncompressed.
      *
      * Note that the certificate used during authentication must also follow
      * the other party's preference.
      *
      * @note Support for EC point compression is deprecated and will be removed
      *       in a future major release. TLS 1.3 does not support point compression
      *       at all (see RFC 8446 4.2.8.2)
      */
      virtual bool use_ecc_point_compression() const;

      /**
      * Select a key exchange group to use, from the list of groups sent by the
      * peer. In TLS 1.3 handshakes the peer might have provided cryptographic material
      * for a subset of its available groups. Choosing a group for which no share was
      * provided will result in an additional round trip. If none are acceptable, return
      * Group_Params::NONE.
      *
      * By default this will try to optimize for less round trips even if this results
      * in the usage of a less preferred group.
      */
      virtual Group_Params choose_key_exchange_group(const std::vector<Group_Params>& supported_by_peer,
                                                     const std::vector<Group_Params>& offered_by_peer) const;

      /**
      * Allow renegotiation even if the counterparty doesn't support the secure
      * renegotiation extension.
      *
      * Default: false
      *
      * @warning Changing this to true exposes you to injected plaintext
      *          attacks. Read RFC 5746 for background.
      *
      * @note Has no effect for TLS 1.3 connections.
      */
      virtual bool allow_insecure_renegotiation() const;

      /**
      * The protocol dictates that the first 32 bits of the random
      * field are the current time in seconds. However this allows
      * client fingerprinting attacks. Set to false to disable, in
      * which case random bytes will be used instead.
      *
      * Default: true
      */
      virtual bool include_time_in_hello_random() const;

      /**
      * Consulted by server side. If true, allows clients to initiate a new
      * handshake
      *
      * If this function returns true, a server will accept a client-initiated
      * renegotiation attempt. Otherwise it will send the client a non-fatal
      * TLS::AlertType::NoRenegotiation alert.
      *
      * Default: false
      *
      * @note Has no effect for TLS 1.3 connections.
      */
      virtual bool allow_client_initiated_renegotiation() const;

      /**
      * Consulted by client side. If true, allows servers to initiate a new
      * handshake
      *
      * If this function returns true, a client will accept a server-initiated
      * renegotiation attempt. Otherwise it will send the server a non-fatal
      * TLS::AlertType::NoRenegotiation alert.
      *
      * Default: false
      *
      * @note Has no effect for TLS 1.3 connections.
      */
      virtual bool allow_server_initiated_renegotiation() const;

      /**
      * If true, a request to renegotiate will close the connection with
      * a fatal alert. Otherwise, a warning alert is sent.
      *
      * @sa allow_client_initiated_renegotiation
      * @sa allow_server_initiated_renegotiation
      *
      * Default: false
      *
      * @note Has no effect for TLS 1.3 connections.
      */
      virtual bool abort_connection_on_undesired_renegotiation() const;

      /**
       * Only resume sessions when their original protocol version matches
       * the current version exactly.
       *
       * Default: true
       */
      virtual bool only_resume_with_exact_version() const;

      /**
      * Allow TLS v1.2
      */
      virtual bool allow_tls12() const;

      /**
      * Allow TLS v1.3
      */
      virtual bool allow_tls13() const;

      /**
      * Allow DTLS v1.2
      */
      virtual bool allow_dtls12() const;

      /**
      * Allow DTLS v1.3
      */
      virtual bool allow_dtls13() const;

      /**
      * For ephemeral Diffie-Hellman key exchange, the server sends a group
      * parameter. Return the 2 Byte TLS group identifier specifying the group
      * parameter a server should use.
      *
      * Default: the first FFDHE group in key_exchange_groups() of at least
      * minimum_dh_group_size() bits, otherwise the smallest RFC 7919 group of
      * at least that size
      *
      * @note Has no effect for TLS 1.3 connections.
      */
      virtual Group_Params default_dh_group() const;

      /**
      * Return the minimum DH group size we're willing to use
      *
      * Return the minimum size in bits for a Diffie-Hellman group that a client
      * will accept. Due to the design of the protocol the client has only two
      * options - accept the group, or reject it with a fatal alert then attempt
      * to reconnect after disabling ephemeral Diffie-Hellman.
      *
      * Smaller groups in key_exchange_groups() are neither offered
      * nor selected.
      *
      * Default: 2048 bits
      */
      virtual size_t minimum_dh_group_size() const;

      /**
      * Largest DH group size (in bits) the client will accept from a server.
      *
      * Default: 8192 bits (the largest FFDHE group)
      *
      * This only affects the TLS 1.2 client
      */
      virtual size_t maximum_dh_group_size() const;

      /**
      * For ECDSA authenticated ciphersuites, the smallest key size the
      * client will accept.
      * This policy is currently only enforced on the server by the client.
      *
      * This also applies to any ECDSA key which signed a certificate in
      * the peer's certificate chain.
      *
      * Default: 256
      */
      virtual size_t minimum_ecdsa_group_size() const;

      /**
      * Return the minimum ECDH group size we're willing to use
      * for key exchange
      *
      * Smaller groups in key_exchange_groups() are neither offered
      * nor selected. The classical part of a hybrid post-quantum
      * group is not counted.
      *
      * Default 255, allowing x25519 and larger
      * x25519 is the smallest curve we will negotiate
      * P-521 is the largest
      */
      virtual size_t minimum_ecdh_group_size() const;

      /**
      * Return the minimum bit size we're willing to accept for RSA
      * key exchange or server signatures.
      *
      * This also applies to any RSA key which signed a certificate in
      * the peer's certificate chain.
      *
      * Default is 2048 which is smallest RSA key size still secure
      * for medium term security.
      */
      virtual size_t minimum_rsa_bits() const;

      /**
      * Allows the policy to examine peer public keys. Throw an exception if the
      * key should be rejected. Default implementation checks against policy
      * values minimum_dh_group_size(), minimum_rsa_bits(),
      * minimum_ecdsa_group_size(), and minimum_ecdh_group_size().
      *
      * Override if you'd like to perform some other kind of test on (or logging
      * of) the peer's keys.
      */
      virtual void check_peer_key_acceptable(const Public_Key& public_key) const;

      /**
      * The PSK suites work using an identifier along with a shared secret. If
      * this function returns true, when an identifier that the server does not
      * recognize is provided by a client, a random shared secret will be
      * generated in such a way that a client should not be able to tell the
      * difference between the identifier not being known and the secret being
      * wrong. This can help protect against some username probing attacks. If
      * it returns false, the server will instead send an
      * TLS::AlertType::UnknownPSKIdentity alert when an unknown identifier is
      * used.
      *
      * Default: false
      */
      virtual bool hide_unknown_users() const;

      /**
      * Defines the maximum number of session tickets a client might
      * offer in a single resumption attempt. Must be greater than 0.
      *
      * TODO: Currently, the TLS 1.3 client implementation supports
      *       exactly one ticket per handshake. RFC 8446 allows for
      *       an arbitrary amount, though.
      *
      * Default: 1
      *
      * @note Has an effect on TLS 1.3 connections, only.
      */
      virtual size_t maximum_session_tickets_per_client_hello() const;

      /**
      * Return the allowed lifetime of a session ticket. If 0, session
      * tickets do not expire until the session ticket key rolls over.
      * For TLS 1.3 session tickets the lifetime must not be longer than
      * seven days. Expired session tickets cannot be used to resume a
      * session.
      *
      * Default: 1 day
      */
      virtual std::chrono::seconds session_ticket_lifetime() const;

      /**
       * Decides whether stored session tickets should be used multiple
       * times (until their lifetime runs out). This might allow passive
       * observers to correlate connections (RFC 8446 Appendix C.4). This
       * has no effect on TLS 1.2 resumptions based on session IDs as those
       * are negotiated in the clear anyway.
       *
       * Default: false
       */
      virtual bool reuse_session_tickets() const;

      /**
      * Return the number of new session tickets a TLS 1.3 server should issue
      * automatically upon a successful handshake. Note that applications can
      * use `TLS::Server::send_new_session_tickets()` regardless of this policy.
      *
      * For convenience (and compatibility with the TLS 1.2 behaviour), this
      * returns '1' by default.
      *
      * @note Has an effect on TLS 1.3 connections, only.
      */
      virtual size_t new_session_tickets_upon_handshake_success() const;

      /**
      * If this returns a non-empty vector, and DTLS is negotiated,
      * then we will also attempt to negotiate the SRTP extension from
      * RFC 5764 using the returned values as the profile ids.
      */
      virtual std::vector<uint16_t> srtp_profiles() const;

      /**
      * @return true if and only if we are willing to accept this version
      * Default accepts TLS v1.2 and later or DTLS v1.2 or later.
      */
      virtual bool acceptable_protocol_version(Protocol_Version version) const;

      /**
      * Returns the most recent protocol version we are willing to
      * use, for either TLS or DTLS depending on datagram param.
      * Shouldn't ever need to override this unless you want to allow
      * a user to disable specific TLS versions.
      */
      virtual Protocol_Version latest_supported_version(bool datagram) const;

      /**
      * Allows policy to reject any ciphersuites which are undesirable
      * for whatever reason without having to reimplement ciphersuite_list
      */
      virtual bool acceptable_ciphersuite(const Ciphersuite& suite) const;

      /**
      * Default: true
      *
      * @return true if servers should choose the ciphersuite matching
      *         their highest preference, rather than the clients.
      *         Has no effect on client side.
      */
      virtual bool server_uses_own_ciphersuite_preferences() const;

      /**
      * Indicates whether the encrypt-then-MAC extension should be negotiated
      * (RFC 7366)
      *
      * @note Has no effect for TLS 1.3 connections.
      */
      virtual bool negotiate_encrypt_then_mac() const;

      /**
      * Require that TLS 1.2 / DTLS 1.2 handshakes use the Extended Master
      * Secret extension (RFC 7627). When true, both the server and the client
      * abort fresh handshakes whose peer did not negotiate EMS. RFC 9325 4.4
      * recommends requiring this extension.
      *
      * @note Has no effect for TLS 1.3 connections, where the equivalent
      *       binding is built in.
      */
      virtual bool require_extended_master_secret() const;

      /**
       * Defines the maximum TLS record length for TLS connections.
       * This is based on the Record Size Limit extension described in RFC 8449.
       * By default (i.e. if std::nullopt is returned), TLS clients will omit
       * this extension altogether.
       *
       * This value may be between 64 and 16385 (TLS 1.3) or 16384 (TLS 1.2).
       *
       * @note This is currently not implemented for TLS 1.2, hence the limit
       *       won't be negotiated by TLS 1.3 clients that support downgrading
       *       to TLS 1.2 (i.e. #allow_tls12() returning true).
       */
      virtual std::optional<uint16_t> record_size_limit() const;

      /**
       * Defines the number of padding octets added to a protected TLS 1.3
       * record that contains @p plaintext_bytes of plaintext. The plaintext
       * size is counted like the record size limit, i.e. per RFC 8449 4.:
       * "The value includes the content type and padding added in TLS 1.3
       * (that is, the complete length of TLSInnerPlaintext)."
       *
       * This may be used to reduce the amount of information leaked by the
       * length of TLS records.
       *
       * Padding that would grow a record beyond the negotiated record size
       * limit is truncated to reach exactly that limit.
       *
       * @note This feature is available in TLS 1.3 only (see RFC 9846 5.4).
       *
       * Default: 0 (records are not padded)
       */
      virtual size_t record_padding_bytes(size_t plaintext_bytes) const;

      /**
      * Indicates whether certificate status messages should be supported
      */
      virtual bool support_cert_status_message() const;

      /**
      * Indicate if client certificate authentication is required.
      * If true, then a cert will be requested and if the client does
      * not send a certificate the connection will be closed.
      *
      * Externally provided PSKs are not used while this is set, and a
      * session is only resumed if the client authenticated with a
      * certificate when the session was established.
      */
      virtual bool require_client_certificate_authentication() const;

      /**
      * Indicate if client certificate authentication is requested.
      * If true, then a cert will be requested, but the handshake also
      * succeeds without one.
      *
      * PSKs and session resumption are not restricted by this, so it is
      * the application's responsibility to check that the peer was
      * sufficiently authenticated, either by a client certificate or by
      * the PSK or resumed session.
      *
      * Default: the value of require_client_certificate_authentication()
      */
      virtual bool request_client_certificate_authentication() const;

      /**
      * Returns a list of accepted certificate types for client authentication
      * in order of preference. See RFC 7250 and RFC 8446 4.4.2 for details.
      * Defaults to X509 only.
      *
      * Note that it is the application's responsibility to provide public keys
      * and/or certificates according to the specification in this list via the
      * Credentials_Manager.
      */
      virtual std::vector<Certificate_Type> accepted_client_certificate_types() const;

      /**
      * Returns a list of accepted certificate types for server authentication
      * in order of preference. See RFC 7250 and RFC 8446 4.4.2 for details.
      * Defaults to X509 only.
      *
      * Note that it is the application's responsibility to provide public keys
      * and/or certificates according to the specification in this list via the
      * Credentials_Manager.
      */
      virtual std::vector<Certificate_Type> accepted_server_certificate_types() const;

      /**
      * If true, a DTLS server lets a client that has lost an association
      * replace it by starting a new handshake from the same address and port,
      * as described in RFC 6347 section 4.2.8.
      *
      * @warning This exists only for certain specialized deployment scenarios.
      * Do not enable it on a DTLS server exposed to the open internet.
      *
      * Default: false
      */
      virtual bool allow_dtls_epoch0_restart() const;

      /**
      * Decides what a DTLS server does once a client has completed the cookie
      * exchange for a restart (see allow_dtls_epoch0_restart).
      *
      * If true, the TLS::Server that held the old association also conducts
      * the new handshake, as servers did before Botan 3.15. The application
      * is not told and Callbacks::tls_dtls_peer_restarted is not called. Only
      * DTLS 1.2 can be negotiated this way.
      *
      * If false, the TLS::Server reports the restart through
      * Callbacks::tls_dtls_peer_restarted, which decides whether it closes,
      * and the application continues the handshake with a new TLS::Server.
      *
      * This will be removed in Botan 4, where a server always behaves as it
      * does here when this returns false.
      *
      * Default: true
      */
      virtual bool dtls_epoch0_restart_in_place() const;

      /**
      * Specify the lifetime of a cookie issued by the DTLS server
      *
      * The DTLS client reachability cookie embeds a timestamp (from
      * Callbacks::tls_current_timestamp), and cookies which seem to be too old
      * are rejected, which will result in a new HelloVerifyRequest being
      * issued for DTLS 1.2 and the connection being aborted in DTLS 1.3.
      *
      * This bounds how long a recorded ClientHello and cookie can be replayed.
      *
      * DTLS servers which share a cookie secret must have sufficiently well
      * synchronized clocks, or they will reject each others cookies.
      *
      * If this returns std::nullopt, cookies do not expire until the cookie
      * secret is changed. This is not recommended.
      *
      * Default: 60 seconds
      */
      virtual std::optional<std::chrono::seconds> dtls_cookie_lifetime() const;

      /**
      * DTLS defines an cookie exchange protocol which is used to ensure routability on
      * the path between the server and client. This is especially useful when using a
      * connectionless datagram layer like UDP, where a client's source address can
      * easily be spoofed.
      *
      * This cookie exchange prevents abusing the server for DoS amplification attacks,
      * and additionally provides assurance for the server that the client's purported
      * address is theirs, which can be helpful for attribution/logging purposes.
      *
      * The server creates cookies by hashing the original client hello and the peer's
      * source address along with a secret key. The cookie value is then sent back to
      * the client address. The client can then retry the connection, with their updated
      * client hello including the cookie value. So this cookie exchange implies one
      * extra round trip during the handshake.
      *
      * By default this function returns true. If this function returns true then the
      * DTLS session cookie `Credentials_Manager::dtls_cookie_secret` must be set, and
      * `TLS::Callbacks::tls_peer_network_identity` must return a non-empty string.
      *
      * It is unsafe to disable this cookie exchange if the server is exposed to
      * arbitrary Internet traffic.
      */
      virtual bool dtls_server_require_cookie_exchange() const;

      /**
      * Return allowed ciphersuites, in order of preference for the provided
      * protocol version.
      *
      * @param version  the exact protocol version to select supported and allowed
      *                 ciphersuites for
      */
      virtual std::vector<uint16_t> ciphersuite_list(Protocol_Version version) const;

      /**
      * @return the default MTU for DTLS
      */
      virtual size_t dtls_default_mtu() const;

      /**
      * @return the initial timeout for DTLS
      */
      virtual size_t dtls_initial_timeout() const;

      /**
      * @return the maximum timeout for DTLS
      */
      virtual size_t dtls_maximum_timeout() const;

      /**
      * @return the maximum time in milliseconds that a DTLS 1.3 interaction
      * may stall after we sent a flight: unless the peer completes its
      * response flight or acknowledges the flight that ends the interaction
      * within this time, the connection is abandoned. nullopt disables the
      * flight timeout.
      *
      * The timeout is armed when a flight is sent and is not reset by progress
      * afterwards (neither by retransmissions of the flight nor by partial
      * progress of the peer's next flight): it bounds the whole interaction.
      *
      * In DTLS 1.3, once a peer acknowledges all records of an outstanding
      * flight (explicitly via an ACK record or implicitly by sending part of
      * the next flight), retransmissions stop (RFC 9147 7.1/7.2). Without a
      * flight timeout, a peer that acknowledges a flight and never completes
      * its response can leave the handshake stuck indefinitely.
      *
      * By default, this returns the total duration of the retransmission
      * schedule implied by dtls_initial_timeout(), dtls_maximum_timeout(), and
      * dtls_maximum_retransmissions(), plus one more retransmission interval
      * as a margin. Returns nullopt if dtls_maximum_retransmissions() returns
      * nullopt or dtls_initial_timeout() is zero.
      *
      * @note Only applies for DTLS 1.3 associations.
      */
      virtual std::optional<size_t> dtls_flight_timeout() const;

      /**
      * DTLS 1.3 defines a record acknowledgement mechanism to allow the peer to
      * acknowledge incoming handshake message fragments. In order to coalesce
      * multiple incoming handshake records into a single acknowledgement, they
      * are sent with a delay started on the first incoming record. If the
      * peer's entire flight is received before the delay expires, no
      * acknowledgement is sent and our response flight implicitly acknowledges
      * the peer's flight.
      *
      * Default: 25% of dtls_initial_timeout (see RFC 9147 Section 7.1) or 25ms
      *          as a lower bound.
      *
      * @note Only applies for DTLS 1.3 associations.
      *
      * @return the delay in milliseconds from the first received handshake
      *         record until emitting an acknowledgement record.
      */
      virtual size_t dtls_acknowledgement_delay() const;

      /**
      * @return the maximum number of times a DTLS handshake flight will be
      * retransmitted on timeouts before the handshake is abandoned. After this
      * many timer-driven retransmissions without progress, timeout_check()
      * throws to signal the handshake has failed. Return nullopt to retransmit
      * indefinitely (the historical behavior).
      *
      * RFC 6347 4.2.4.1 gives the retransmission timer schedule but states no
      * condition for giving up, so this bound is local policy rather than a
      * protocol requirement.
      */
      virtual std::optional<size_t> dtls_maximum_retransmissions() const;

      /**
      * @return the number of HelloVerifyRequest messages a DTLS client will act
      * on within one handshake before abandoning it. Return nullopt to accept
      * them without limit; return 0 to reject any cookie exchange.
      *
      * RFC 6347 4.2.1 requires more than one to be tolerated: "This may result
      * in clients receiving multiple HelloVerifyRequest messages with different
      * cookies. Clients SHOULD handle this by sending a new ClientHello with a
      * cookie in response to the new HelloVerifyRequest." A HelloVerifyRequest
      * is unauthenticated and carries no retransmission state of its own, so
      * without a bound a forged stream of them makes a client re-send its
      * ClientHello indefinitely.
      */
      virtual std::optional<size_t> dtls_maximum_hello_verify_requests() const;

      /**
       * @return the maximum number of queued DTLS record acknowledgements.
       *
       * Dropping ACKs won't cause a connection to fail, but may result in
       * spurious retransmissions. This is used to cap the amount of consumed
       * memory for the stored ACK information.
       *
       * Default: 32
       *
       * @note Only applies for DTLS 1.3 associations.
       */
      virtual size_t dtls_maximum_queued_acknowledgements() const;

      /**
       * @return the maximum number of allowed record deprotection failures
       *
       * If a DTLS 1.3 association receives more than this many records which
       * fail deprotection in a single epoch, the association is terminated.
       *
       * TODO: enforce this in DTLS 1.2 as well
       */
      virtual size_t dtls_maximum_deprotection_failures() const;

      /**
      * @return the maximum size of a single handshake message, in bytes.
      * Messages larger than this will be rejected prior to processing.
      * Return 0 to disable this and accept any size.
      */
      virtual size_t maximum_handshake_message_size() const;

      /**
      * @return the maximum size of the certificate chain, in bytes.
      * Return 0 to disable this and accept any size.
      */
      virtual size_t maximum_certificate_chain_size() const;

      /**
      * @return the minimum number of milliseconds that must elapse between
      * two received KeyUpdate messages. If a KeyUpdate arrives sooner than
      * this interval after the previous one, the connection is terminated.
      * A KeyUpdate reciprocating one we sent with "update_requested" is
      * not counted. Return 0 to disable rate limiting.
      * @note Only applies to TLS 1.3 connections.
      */
      virtual uint64_t minimum_key_update_interval_ms() const;

      /**
      * @return the maximum number of records to encrypt with a single traffic
      * key before the channel initiates a KeyUpdate on its own. Such automatic
      * KeyUpdates request a reciprocal key update from the peer. Return 0 to
      * disable automatic key updates.
      * @note Only applies to TLS 1.3 connections.
      */
      virtual uint64_t records_per_traffic_key() const;

      /**
      * @return the maximum number of NewSessionTicket messages to accept
      * from a server on a single connection. Return 0 to disable the limit.
      * @note Only applies to TLS 1.3 client connections.
      */
      virtual size_t maximum_session_tickets_per_connection() const;

      /**
      * @return the maximum number of consecutive records received from the
      * peer which are dropped without any effect: empty records, warning
      * alerts other than close_notify, and in TLS 1.3 the compatibility mode
      * ChangeCipherSpec. If more than this many arrive
      * without some useful record in between, the connection is closed with
      * an unexpected_message alert. Return std::nullopt to disable the limit.
      * @note Unauthenticated DTLS records (epoch 0) are not counted.
      */
      virtual std::optional<size_t> max_useless_records() const;

      /**
      * @note Has no effect for TLS 1.3 connections.
      */
      virtual bool allow_resumption_for_renegotiation() const;

      /**
      * Defines whether or not the middlebox compatibility mode should be
      * used. Enabled by default.
      *
      * RFC 8446 Appendix D.4
      *    [This makes] the TLS 1.3 handshake resemble TLS 1.2 session resumption,
      *    which improves the chance of successfully connecting through middleboxes.
      *
      * Default: true
      *
      * @note Has an effect on TLS 1.3 connections, only.
      */
      virtual bool tls_13_middlebox_compatibility_mode() const;

      /**
       * Hash the RNG output for the client/server hello random. This is a pre-caution
       * to avoid writing "raw" RNG output to the wire.
       *
       * There's not normally a reason to disable this, except when deterministic output
       * is required for testing.
       *
       * Default: true
       */
      virtual bool hash_hello_random() const;

      /**
      * Convert this policy to a printable format.
      * @param o stream to be printed to
      */
      virtual void print(std::ostream& o) const;

      /**
      * Convert this policy to a printable format.
      * Same as calling `print` on a ostringstream and reading o.str()
      */
      std::string to_string() const;

      virtual ~Policy() = default;
};

typedef Policy Default_Policy;

/**
* NSA Suite B 128-bit security level (RFC 6460)
*
* @warning As of August 2015 NSA indicated only the 192-bit Suite B
* should be used for all classification levels.
*/
class BOTAN_PUBLIC_API(2, 0) NSA_Suite_B_128 : public Policy {
   public:
      BOTAN_DEPRECATED("This suite is no longer approved") NSA_Suite_B_128() = default;

      std::vector<std::string> allowed_ciphers() const override { return std::vector<std::string>({"AES-128/GCM"}); }

      std::vector<std::string> allowed_signature_hashes() const override {
         return std::vector<std::string>({"SHA-256"});
      }

      std::vector<std::string> allowed_macs() const override { return std::vector<std::string>({"AEAD"}); }

      std::vector<std::string> allowed_key_exchange_methods() const override {
         return std::vector<std::string>({"ECDH"});
      }

      std::vector<std::string> allowed_signature_methods() const override {
         return std::vector<std::string>({"ECDSA"});
      }

      std::vector<Group_Params> key_exchange_groups() const override { return {Group_Params::SECP256R1}; }

      size_t minimum_signature_strength() const override { return 128; }

      bool allow_tls12() const override { return true; }

      bool allow_tls13() const override { return false; }

      bool allow_dtls12() const override { return false; }

      bool allow_dtls13() const override { return false; }
};

/**
* NSA Suite B 192-bit security level (RFC 6460)
*/
class BOTAN_PUBLIC_API(2, 7) NSA_Suite_B_192 : public Policy {
   public:
      std::vector<std::string> allowed_ciphers() const override { return std::vector<std::string>({"AES-256/GCM"}); }

      std::vector<std::string> allowed_signature_hashes() const override {
         return std::vector<std::string>({"SHA-384"});
      }

      std::vector<std::string> allowed_macs() const override { return std::vector<std::string>({"AEAD"}); }

      std::vector<std::string> allowed_key_exchange_methods() const override {
         return std::vector<std::string>({"ECDH"});
      }

      std::vector<std::string> allowed_signature_methods() const override {
         return std::vector<std::string>({"ECDSA"});
      }

      std::vector<Group_Params> key_exchange_groups() const override { return {Group_Params::SECP384R1}; }

      size_t minimum_signature_strength() const override { return 192; }

      bool allow_tls12() const override { return true; }

      bool allow_tls13() const override { return false; }

      bool allow_dtls12() const override { return false; }

      bool allow_dtls13() const override { return false; }
};

/**
* BSI TR-02102-2 Policy
*/
class BOTAN_PUBLIC_API(2, 0) BSI_TR_02102_2 : public Policy {
   public:
      std::vector<std::string> allowed_ciphers() const override {
         return std::vector<std::string>(
            {"AES-256/GCM", "AES-128/GCM", "AES-256/CCM", "AES-128/CCM", "AES-256", "AES-128"});
      }

      std::vector<std::string> allowed_signature_hashes() const override {
         return std::vector<std::string>({"SHA-512", "SHA-384", "SHA-256"});
      }

      std::vector<std::string> allowed_macs() const override {
         return std::vector<std::string>({"AEAD", "SHA-384", "SHA-256"});
      }

      std::vector<std::string> allowed_key_exchange_methods() const override {
         return std::vector<std::string>({"ECDH", "DH", "ECDHE_PSK"});
      }

      std::vector<std::string> allowed_signature_methods() const override {
         return std::vector<std::string>({"ECDSA", "RSA", "DSA"});
      }

      std::vector<Group_Params> key_exchange_groups() const override {
         return std::vector<Group_Params>({Group_Params::BRAINPOOL512R1,
                                           Group_Params::BRAINPOOL512R1TLS13,
                                           Group_Params::BRAINPOOL384R1,
                                           Group_Params::BRAINPOOL384R1TLS13,
                                           Group_Params::BRAINPOOL256R1,
                                           Group_Params::BRAINPOOL256R1TLS13,
                                           Group_Params::SECP521R1,
                                           Group_Params::SECP384R1,
                                           Group_Params::SECP256R1,
                                           Group_Params::FFDHE_4096,
                                           Group_Params::FFDHE_3072});
      }

      size_t minimum_signature_strength() const override { return 120; }

      bool allow_insecure_renegotiation() const override { return false; }

      bool allow_server_initiated_renegotiation() const override { return true; }

      bool server_uses_own_ciphersuite_preferences() const override { return true; }

      bool negotiate_encrypt_then_mac() const override { return true; }

      size_t minimum_rsa_bits() const override { return 3000; }

      size_t minimum_dh_group_size() const override { return 3000; }

      size_t minimum_ecdh_group_size() const override { return 250; }

      size_t minimum_ecdsa_group_size() const override { return 250; }

      bool allow_tls12() const override { return true; }

      bool allow_tls13() const override { return true; }

      bool allow_dtls12() const override { return false; }

      bool allow_dtls13() const override { return true; }
};

/**
* Policy for DTLS. We require DTLS v1.2 or v1.3 and an AEAD mode.
*/
class BOTAN_PUBLIC_API(2, 0) Datagram_Policy : public Policy {
   public:
      std::vector<std::string> allowed_macs() const override { return std::vector<std::string>({"AEAD"}); }

      bool allow_tls12() const override { return false; }

      bool allow_tls13() const override { return false; }

      // We don't enable DTLS 1.2/1.3 explicitly because we assume that the
      // default policy (from which we inherit) always enables it when it is
      // available in the given build of the library.
};

/*
* This policy requires a secure version of TLS and disables all insecure
* algorithms. It is compatible with other botan TLSes (including those using the
* default policy) and with many other recent implementations. It is a great idea
* to use if you control both sides of the protocol and don't have to worry
* about ancient and/or bizarre TLS implementations.
*/
class BOTAN_PUBLIC_API(2, 0) Strict_Policy : public Policy {
   public:
      std::vector<std::string> allowed_ciphers() const override;

      std::vector<std::string> allowed_signature_hashes() const override;

      std::vector<std::string> allowed_macs() const override;

      std::vector<std::string> allowed_key_exchange_methods() const override;
};

class BOTAN_PUBLIC_API(2, 0) Text_Policy : public Policy {
   public:
      bool allow_ssl_key_log_file() const override;

      std::vector<std::string> allowed_ciphers() const override;

      std::vector<std::string> allowed_signature_hashes() const override;

      std::vector<std::string> allowed_macs() const override;

      std::vector<std::string> allowed_key_exchange_methods() const override;

      std::vector<std::string> allowed_signature_methods() const override;

      std::vector<Signature_Scheme> allowed_signature_schemes() const override;

      std::vector<Signature_Scheme> acceptable_signature_schemes() const override;

      std::vector<Group_Params> key_exchange_groups() const override;

      std::vector<Group_Params> key_exchange_groups_to_offer() const override;

      bool use_ecc_point_compression() const override;

      bool allow_tls12() const override;

      bool allow_tls13() const override;

      bool allow_dtls12() const override;

      bool allow_dtls13() const override;

      bool allow_insecure_renegotiation() const override;

      bool include_time_in_hello_random() const override;

      bool allow_client_initiated_renegotiation() const override;
      bool allow_server_initiated_renegotiation() const override;

      bool server_uses_own_ciphersuite_preferences() const override;

      bool negotiate_encrypt_then_mac() const override;

      bool require_extended_master_secret() const override;

      std::optional<uint16_t> record_size_limit() const override;

      size_t record_padding_bytes(size_t plaintext_bytes) const override;

      bool support_cert_status_message() const override;

      bool require_client_certificate_authentication() const override;

      std::vector<Certificate_Type> accepted_client_certificate_types() const override;
      std::vector<Certificate_Type> accepted_server_certificate_types() const override;

      size_t minimum_ecdh_group_size() const override;

      size_t minimum_ecdsa_group_size() const override;

      size_t minimum_dh_group_size() const override;

      size_t minimum_rsa_bits() const override;

      size_t minimum_signature_strength() const override;

      size_t dtls_default_mtu() const override;

      size_t dtls_initial_timeout() const override;

      size_t dtls_maximum_timeout() const override;

      std::optional<size_t> dtls_flight_timeout() const override;

      size_t dtls_acknowledgement_delay() const override;

      std::optional<size_t> dtls_maximum_hello_verify_requests() const override;

      std::optional<std::chrono::seconds> dtls_cookie_lifetime() const override;

      size_t dtls_maximum_queued_acknowledgements() const override;

      size_t dtls_maximum_deprotection_failures() const override;

      std::optional<size_t> max_useless_records() const override;

      bool require_cert_revocation_info() const override;

      bool hide_unknown_users() const override;

      size_t maximum_session_tickets_per_client_hello() const override;

      std::chrono::seconds session_ticket_lifetime() const override;

      bool reuse_session_tickets() const override;

      size_t new_session_tickets_upon_handshake_success() const override;

      uint64_t records_per_traffic_key() const override;

      bool tls_13_middlebox_compatibility_mode() const override;

      bool hash_hello_random() const override;

      std::vector<uint16_t> srtp_profiles() const override;

      void set(const std::string& key, const std::string& value);

      explicit Text_Policy(std::string_view s);

      explicit Text_Policy(std::istream& in);

   protected:
      std::vector<std::string> get_list(const std::string& key, const std::vector<std::string>& def) const;

      std::vector<Group_Params> read_group_list(std::string_view group_str) const;
      std::vector<Certificate_Type> read_cert_type_list(const std::string& cert_type_str) const;
      std::vector<Signature_Scheme> read_sig_scheme_list(std::string_view sig_scheme_str) const;

      size_t get_len(const std::string& key, size_t def) const;

      std::chrono::seconds get_duration(const std::string& key, std::chrono::seconds def) const;

      bool get_bool(const std::string& key, bool def) const;

      std::string get_str(const std::string& key, const std::string& def = "") const;

      bool set_value(const std::string& key, std::string_view val, bool overwrite);

   private:
      std::map<std::string, std::string> m_kv;
};

}  // namespace TLS

}  // namespace Botan

#endif
