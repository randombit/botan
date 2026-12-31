/*
* TLS Messages
* (C) 2021-2022 Jack Lloyd
*     2021 Elektrobit Automotive GmbH
*     2022 René Meusel, Hannes Rantzsch - neXenio GmbH
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_TLS_MESSAGES_13_H_
#define BOTAN_TLS_MESSAGES_13_H_

#include <botan/tls_ciphersuite.h>
#include <botan/tls_extensions.h>
#include <botan/tls_external_psk.h>
#include <botan/tls_messages.h>
#include <chrono>

namespace Botan {

enum class Usage_Type : uint8_t;
class X509_Certificate;

}  // namespace Botan

namespace Botan::TLS {

class Transcript_Hash_State;
class Client_Hello_12;

class BOTAN_UNSTABLE_API Client_Hello_13 final : public Client_Hello {
   public:
      /**
      * Creates a client hello which might optionally use the passed-in
      * @p session for resumption. In that case, this will "extract" the
      * master secret from the passed-in @p session.
      */
      Client_Hello_13(const Policy& policy,
                      Callbacks& cb,
                      RandomNumberGenerator& rng,
                      std::string_view hostname,
                      std::vector<std::string> next_protocols,
                      std::optional<Session_with_Handle>& session,
                      std::vector<ExternalPSK> psks,
                      TLS_Flavor flavor);

      static std::variant<Client_Hello_13, Client_Hello_12_Shim> parse(std::span<const uint8_t> buf, TLS_Flavor flavor);

      void retry(const Hello_Retry_Request& hrr,
                 const Transcript_Hash_State& transcript_hash_state,
                 Callbacks& cb,
                 RandomNumberGenerator& rng);

      /**
      * Select the highest protocol version from the list of versions
      * supported by the client. If no such version can be determined this
      * returns std::nullopt.
      */
      std::optional<Protocol_Version> highest_supported_version(const Policy& policy) const;

      /**
      * This validates that a Client Hello received after sending a Hello
      * Retry Request was updated in accordance with RFC 9846 4.2.2. If issues
      * are found, this method throws accordingly.
      *
      * @param new_ch Client Hello received after sending Hello Retry Request
      * @param hrr    Hello Retry Request that was sent to the peer
      */
      void validate_updates(const Client_Hello_13& new_ch, const Hello_Retry_Request& hrr) const;

   private:
      explicit Client_Hello_13(std::unique_ptr<Client_Hello_Internal> data);

#if defined(BOTAN_HAS_TLS_DOWNGRADE_SUPPORT)
      // This lets the TLS 1.2 implementation extract the internal data
      // from this Client Hello object for downgrade purposes.
      friend class Client_Hello_12;
#endif

      /**
      * If the Client Hello contains a PSK extensions with identities this will
      * generate the PSK binders as described in RFC 8446 4.2.11.2.
      * Note that the passed in \p transcript_hash_state might be virgin for
      * the initial Client Hello and should be primed with ClientHello1 and
      * HelloRetryRequest for an updated Client Hello.
      */
      void calculate_psk_binders(Transcript_Hash_State transcript_hash_state);
};

class Hello_Retry_Request;

class BOTAN_UNSTABLE_API Server_Hello_13 : public Server_Hello {
   public:
      /**
      * The negotiated crypto parameters a ServerHello or HelloRetryRequest is
      * built from, as determined by negotiate_cipher_parameters().
      */
      struct Negotiated_Cipher_Parameters /* NOLINT(*-member-init) */ {
            Ciphersuite ciphersuite;
            Named_Group key_exchange_group;
            /// true iff the client did not offer a key share for the selected group
            bool hello_retry_request_needed;
            /// true iff no HelloRetryRequest was sent to the client yet
            bool hello_retry_request_allowed;
      };

   protected:
      static const struct Server_Hello_Tag {
      } as_server_hello;

      static const struct Hello_Retry_Request_Tag {
      } as_hello_retry_request;

      static const struct Hello_Retry_Request_Creation_Tag {
      } as_new_hello_retry_request;

      // These constructors are meant for instantiating Server Hellos
      // after parsing a peer's message. They perform basic validation
      // and are therefore not suitable for constructing a message to
      // be sent to a client.
      explicit Server_Hello_13(std::unique_ptr<Server_Hello_Internal> data,
                               TLS_Flavor flavor,
                               Server_Hello_Tag tag = as_server_hello);
      explicit Server_Hello_13(std::unique_ptr<Server_Hello_Internal> data,
                               TLS_Flavor flavor,
                               Hello_Retry_Request_Tag tag);
      void basic_validation(TLS_Flavor flavor) const;

      // Instantiate a Server Hello as response to a client's Client Hello
      // (called from Server_Hello_13::create())
      Server_Hello_13(const Client_Hello_13& ch,
                      const Negotiated_Cipher_Parameters& params,
                      Session_Manager& session_mgr,
                      Credentials_Manager& credentials_mgr,
                      RandomNumberGenerator& rng,
                      Callbacks& cb,
                      const Policy& policy,
                      TLS_Flavor flavor);

      explicit Server_Hello_13(std::unique_ptr<Server_Hello_Internal> data, Hello_Retry_Request_Creation_Tag tag);

   public:
      /**
      * Determines the ciphersuite and key exchange group to be used in the
      * ServerHello or HelloRetryRequest responding to @p ch. If @p hrr is set,
      * the ciphersuite of that HelloRetryRequest is pinned (i.e. it was already
      * sent to the client in response to its initial ClientHello).
      *
      * @throws TLS_Exception if the ClientHello does not offer acceptable
      *                       parameters or does not comply with a previously
      *                       sent HelloRetryRequest
      */
      static Negotiated_Cipher_Parameters negotiate_cipher_parameters(const Client_Hello_13& ch,
                                                                      const Hello_Retry_Request* hrr,
                                                                      const Policy& policy,
                                                                      TLS_Flavor flavor);

      static std::variant<Hello_Retry_Request, Server_Hello_13> create(const Client_Hello_13& ch,
                                                                       const Negotiated_Cipher_Parameters& params,
                                                                       const Transcript_Hash_State& transcript_hash,
                                                                       Session_Manager& session_mgr,
                                                                       Credentials_Manager& credentials_mgr,
                                                                       RandomNumberGenerator& rng,
                                                                       const Policy& policy,
                                                                       Callbacks& cb,
                                                                       TLS_Flavor flavor);

      static std::variant<Hello_Retry_Request, Server_Hello_13, Server_Hello_12_Shim> parse(
         std::span<const uint8_t> buf, TLS_Flavor flavor);

      /**
       * Decline the PSK selected in this (not yet sent) Server Hello, so that
       * the handshake continues as a full handshake.
       */
      void decline_psk();

      /**
       * @returns the selected version as indicated by the supported_versions extension
       */
      Protocol_Version selected_version() const final;
};

class BOTAN_UNSTABLE_API Hello_Retry_Request final : public Server_Hello_13 {
   private:
      /**
      * Assembles the HelloRetryRequest wire message with exactly the given
      * parameters, keeping the message assembly separate from the policy-
      * and callback-driven effects of the stateful HelloRetryRequest
      * constructor below. Extensions are always added in the same order.
      */
      Hello_Retry_Request(TLS_Flavor flavor,
                          const Session_ID& session_id,
                          uint16_t ciphersuite,
                          std::optional<Named_Group> requested_key_share_group,
                          Transcript_Hash initial_client_hello_hash);

   protected:
      friend class Server_Hello_13;  // to allow construction by Server_Hello_13::parse() and ::create()

      /**
      * Constructor for HelloRetryRequests that were parsed off the wire. Note
      * that such messages never carry the initial ClientHello's hash.
      */
      Hello_Retry_Request(std::unique_ptr<Server_Hello_Internal> data, TLS_Flavor flavor);

      /**
      * Stateful HelloRetryRequest that requests a new key share from the client
      * and/or carries a DTLS 1.3 cookie. The application's
      * tls_modify_extensions() callback is invoked, hence the resulting message
      * may still carry custom extensions.
      */
      Hello_Retry_Request(const Client_Hello_13& ch,
                          const Negotiated_Cipher_Parameters& params,
                          Transcript_Hash initial_client_hello_hash,
                          const Policy& policy,
                          Credentials_Manager& credentials_manager,
                          Callbacks& cb,
                          TLS_Flavor flavor);

   public:
      Handshake_Type type() const override { return Handshake_Type::HelloRetryRequest; }

      Handshake_Type wire_type() const override { return Handshake_Type::ServerHello; }

      std::optional<std::span<const uint8_t>> initial_client_hello_hash() const {
         if(!m_initial_client_hello_hash.empty()) {
            return m_initial_client_hello_hash;
         } else {
            return std::nullopt;
         }
      }

   private:
      Transcript_Hash m_initial_client_hello_hash;
};

class BOTAN_UNSTABLE_API Encrypted_Extensions final : public Handshake_Message {
   public:
      explicit Encrypted_Extensions(std::span<const uint8_t> buf);
      Encrypted_Extensions(const Client_Hello_13& client_hello,
                           const Policy& policy,
                           Callbacks& cb,
                           bool is_resumption,
                           bool requesting_client_auth,
                           TLS_Flavor flavor);

      Handshake_Type type() const override { return Handshake_Type::EncryptedExtensions; }

      const Extensions& extensions() const { return m_extensions; }

      std::vector<uint8_t> serialize() const override;

   private:
      Extensions m_extensions;
};

class Certificate_Request_13;

/**
* Certificate Message of TLS 1.3
*/
class BOTAN_UNSTABLE_API Certificate_13 final : public Handshake_Message {
   public:
      class Certificate_Entry {
         public:
            Certificate_Entry(TLS_Data_Reader& reader, Connection_Side side, Certificate_Type cert_type, bool is_leaf);
            explicit Certificate_Entry(const X509_Certificate& cert);
            explicit Certificate_Entry(std::shared_ptr<Public_Key> raw_public_key);

            bool has_certificate() const { return m_certificate != nullptr; }

            const X509_Certificate& certificate() const;
            std::shared_ptr<const Public_Key> public_key() const;

            /**
             * DER encoded SubjectPublicKeyInfo of a raw public key entry
             */
            const std::vector<uint8_t>& raw_public_key_info() const;

            /**
             * The OID which the certificate or raw public key uses for the key
             */
            OID public_key_oid() const;

            std::vector<uint8_t> serialize() const;

            Extensions& extensions() { return m_extensions; }

            const Extensions& extensions() const { return m_extensions; }

            Certificate_Entry(const Certificate_Entry& other) = delete;
            Certificate_Entry& operator=(const Certificate_Entry& other) = delete;

            Certificate_Entry(Certificate_Entry&& other) noexcept;
            Certificate_Entry& operator=(Certificate_Entry&& other) noexcept;

            ~Certificate_Entry();

         private:
            std::unique_ptr<X509_Certificate> m_certificate;  // possibly null if raw public key in use
            std::shared_ptr<Public_Key> m_raw_public_key;     // only set for raw public keys and the peer's leaf
            std::vector<uint8_t> m_raw_public_key_info;       // only set for raw public keys
            Extensions m_extensions;
      };

   public:
      Handshake_Type type() const override { return Handshake_Type::Certificate; }

      std::vector<X509_Certificate> cert_chain() const;

      bool has_certificate_chain() const;
      bool is_raw_public_key() const;

      size_t count() const { return m_entries.size(); }

      bool empty() const { return m_entries.empty(); }

      std::shared_ptr<const Public_Key> public_key() const;
      const X509_Certificate& leaf() const;

      /**
       * DER encoded SubjectPublicKeyInfo, exactly as carried in the message,
       * if is_raw_public_key()
       */
      const std::vector<uint8_t>& raw_public_key_info() const;

      /**
       * The OID which the leaf certificate or raw public key uses for the key
       */
      OID public_key_oid() const;

      const std::vector<uint8_t>& request_context() const { return m_request_context; }

      /**
       * Create a Client Certificate message
       * ... in response to a Certificate Request message.
       */
      Certificate_13(const Certificate_Request_13& cert_request,
                     std::string_view hostname,
                     Credentials_Manager& credentials_manager,
                     Callbacks& callbacks,
                     Certificate_Type cert_type);

      /**
       * Create a Server Certificate message
       * ... in response to a Client Hello indicating the need to authenticate
       *     with a server certificate.
       */
      Certificate_13(const Client_Hello_13& client_hello,
                     Credentials_Manager& credentials_manager,
                     Callbacks& callbacks,
                     Certificate_Type cert_type);

      /**
      * Deserialize a Certificate message
      * @param buf the serialized message
      * @param policy the TLS policy
      * @param side is this a Connection_Side::Server or Connection_Side::Client certificate message
      * @param cert_type is the certificate type that was negotiated during the handshake
      */
      Certificate_13(std::span<const uint8_t> buf,
                     const Policy& policy,
                     Connection_Side side,
                     Certificate_Type cert_type);

      /**
      * Validate a Certificate message regarding what extensions are expected based on
      * previous handshake messages. Also call the tls_examine_extensions() callback
      * for each entry.
      *
      * @param requested_extensions Extensions of Client_Hello or Certificate_Request messages
      * @param cb Callback that will be called for each extension.
      */
      void validate_extensions(const std::set<Extension_Code>& requested_extensions, Callbacks& cb) const;

      /**
       * Verify the certificate chain
       *
       * @throws if verification fails.
       */
      void verify(Callbacks& callbacks,
                  const Policy& policy,
                  Credentials_Manager& creds,
                  std::string_view hostname,
                  bool use_ocsp) const;

      std::vector<uint8_t> serialize() const override;

   private:
      void setup_entries(std::vector<X509_Certificate> cert_chain,
                         const Certificate_Status_Request* csr,
                         Callbacks& callbacks);
      void setup_entry(std::shared_ptr<Public_Key> raw_public_key, Callbacks& callbacks);

      void verify_certificate_chain(Callbacks& callbacks,
                                    const Policy& policy,
                                    Credentials_Manager& creds,
                                    std::string_view hostname,
                                    bool use_ocsp,
                                    Usage_Type usage_type) const;

   private:
      std::vector<uint8_t> m_request_context;
      std::vector<Certificate_Entry> m_entries;
      Connection_Side m_side;
};

class BOTAN_UNSTABLE_API Certificate_Request_13 final : public Handshake_Message {
   public:
      Handshake_Type type() const override;

      Certificate_Request_13(std::span<const uint8_t> buf, Connection_Side side);

      //! Creates a Certificate_Request message if it is required by the configuration
      //! @return std::nullopt if configuration does not require client authentication
      static std::optional<Certificate_Request_13> maybe_create(const Client_Hello_13& sni_hostname,
                                                                Credentials_Manager& cred_mgr,
                                                                Callbacks& callbacks,
                                                                const Policy& policy);

      std::vector<X509_DN> acceptable_CAs() const;
      const std::vector<Signature_Scheme>& signature_schemes() const;
      const std::vector<Signature_Scheme>& certificate_signature_schemes() const;

      const Extensions& extensions() const { return m_extensions; }

      std::vector<uint8_t> serialize() const override;

      const std::vector<uint8_t>& context() const { return m_context; }

   private:
      Certificate_Request_13(std::vector<X509_DN> acceptable_CAs, const Policy& policy, Callbacks& callbacks);

   private:
      std::vector<uint8_t> m_context;
      Extensions m_extensions;
};

/**
* Certificate Verify Message
*/
class BOTAN_UNSTABLE_API Certificate_Verify_13 final : public Certificate_Verify {
   public:
      /**
      * Deserialize a Certificate message
      * @param buf the serialized message
      * @param side is this a Connection_Side::Server or Connection_Side::Client certificate message
      */
      Certificate_Verify_13(std::span<const uint8_t> buf, Connection_Side side);

      Certificate_Verify_13(const Certificate_13& certificate_message,
                            const std::vector<Signature_Scheme>& peer_allowed_schemes,
                            std::string_view hostname,
                            const Transcript_Hash& hash,
                            Connection_Side whoami,
                            Credentials_Manager& creds_mgr,
                            const Policy& policy,
                            Callbacks& callbacks,
                            RandomNumberGenerator& rng);

      bool verify(const Certificate_13& certificate_msg,
                  Callbacks& callbacks,
                  const Transcript_Hash& transcript_hash) const;

   private:
      Connection_Side m_side;
};

class BOTAN_UNSTABLE_API Finished_13 final : public Finished {
   public:
      using Finished::Finished;
      Finished_13(const Cipher_State& cipher_state, const Transcript_Hash& transcript_hash);

      bool verify(const Cipher_State& cipher_state, const Transcript_Hash& transcript_hash) const;
};

class BOTAN_UNSTABLE_API New_Session_Ticket_13 final : public Handshake_Message {
   public:
      Handshake_Type type() const override { return Handshake_Type::NewSessionTicket; }

      New_Session_Ticket_13(Ticket_Nonce nonce,
                            const Session& session,
                            const Session_Handle& handle,
                            Callbacks& callbacks);

      New_Session_Ticket_13(std::span<const uint8_t> buf, Connection_Side from);

      std::vector<uint8_t> serialize() const override;

      const Extensions& extensions() const { return m_extensions; }

      const Opaque_Session_Handle& handle() const { return m_handle; }

      const Ticket_Nonce& nonce() const { return m_ticket_nonce; }

      uint32_t ticket_age_add() const { return m_ticket_age_add; }

      std::chrono::seconds lifetime_hint() const { return m_ticket_lifetime_hint; }

      /**
       * @return  the number of bytes allowed for early data or std::nullopt
       *          when early data is not allowed at all
       */
      std::optional<uint32_t> early_data_byte_limit() const;

   private:
      // RFC 8446 4.6.1
      //    Clients MUST NOT cache tickets for longer than 7 days, regardless of
      //    the ticket_lifetime, and MAY delete tickets earlier based on local
      //    policy.  A server MAY treat a ticket as valid for a shorter period
      //    of time than what is stated in the ticket_lifetime.
      //
      // ... hence we call it 'lifetime hint'.
      std::chrono::seconds m_ticket_lifetime_hint{};
      uint32_t m_ticket_age_add;
      Ticket_Nonce m_ticket_nonce;
      Opaque_Session_Handle m_handle;
      Extensions m_extensions;
};

class BOTAN_UNSTABLE_API Key_Update final : public Handshake_Message {
   public:
      Handshake_Type type() const override { return Handshake_Type::KeyUpdate; }

      explicit Key_Update(bool request_peer_update);
      explicit Key_Update(std::span<const uint8_t> buf);

      std::vector<uint8_t> serialize() const override;

      bool expects_reciprocation() const { return m_update_requested; }

   private:
      bool m_update_requested;
};

namespace detail {
template <typename T>
struct as_wrapped_references {};

template <typename... AlternativeTs>
struct as_wrapped_references<std::variant<AlternativeTs...>> {
      using type = std::variant<std::reference_wrapper<AlternativeTs>...>;
};

template <typename T>
using as_wrapped_references_t = typename as_wrapped_references<T>::type;
}  // namespace detail

// Handshake message types from RFC 8446 4.
using Handshake_Message_13 = std::variant<Client_Hello_13,
                                          Client_Hello_12_Shim,  // downgrade trigger: (D)TLS 1.2 Client Hello
                                          Server_Hello_13,
                                          Server_Hello_12_Shim,  // downgrade trigger: (D)TLS 1.2 Server Hello
                                          Hello_Retry_Request,
                                          // End_Of_Early_Data,
                                          Encrypted_Extensions,
                                          Certificate_13,
                                          Certificate_Request_13,
                                          Certificate_Verify_13,
                                          Finished_13>;
using Handshake_Message_13_Ref = detail::as_wrapped_references_t<Handshake_Message_13>;

using Post_Handshake_Message_13 = std::variant<New_Session_Ticket_13, Key_Update>;

// Key_Update is handled generically by the Channel. The messages assigned
// to those variants are the ones that need to be handled by the specific
// client and/or server implementations.
using Server_Post_Handshake_13_Message = std::variant<New_Session_Ticket_13, Key_Update>;
using Client_Post_Handshake_13_Message = std::variant<Key_Update>;

using Server_Handshake_13_Message = std::variant<Server_Hello_13,
                                                 Server_Hello_12_Shim,  // indicates a (D)TLS version downgrade
                                                 Hello_Retry_Request,
                                                 Encrypted_Extensions,
                                                 Certificate_13,
                                                 Certificate_Request_13,
                                                 Certificate_Verify_13,
                                                 Finished_13>;
using Server_Handshake_13_Message_Ref = detail::as_wrapped_references_t<Server_Handshake_13_Message>;

using Client_Handshake_13_Message =
   std::variant<Client_Hello_13,
                Client_Hello_12_Shim,  // indicates a (D)TLS peer that does not offer TLS 1.3
                Certificate_13,
                Certificate_Verify_13,
                Finished_13>;
using Client_Handshake_13_Message_Ref = detail::as_wrapped_references_t<Client_Handshake_13_Message>;

}  // namespace Botan::TLS

#endif
