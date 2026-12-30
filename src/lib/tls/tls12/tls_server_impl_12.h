/*
* TLS Server - implementation for TLS 1.2
* (C) 2004-2011 Jack Lloyd
*     2016 Matthias Gierlings
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_TLS_SERVER_IMPL_12_H_
#define BOTAN_TLS_SERVER_IMPL_12_H_

#include <botan/credentials_manager.h>
#include <botan/internal/tls_channel_impl_12.h>
#include <vector>

namespace Botan::TLS {

class Policy;
class Server_Handshake_State;

/**
* SSL/TLS Server 1.2 implementation
*/
class Server_Impl_12 final : public Channel_Impl_12 {
   public:
      /**
      * Server initialization
      *
      * @param callbacks contains a set of callback function references
      *        required by the TLS server.
      *
      * @param session_manager manages session state
      *
      * @param creds manages application/user credentials
      *
      * @param policy specifies other connection policy information
      *
      * @param rng a random number generator
      *
      * @param flavor specifies the TLS flavor (TLS or DTLS)
      *
      * @param reserved_io_buffer_size This many bytes of memory will
      *        be preallocated for the read and write buffers. Smaller
      *        values just mean reallocations and copies are more likely.
      */
      static std::shared_ptr<Server_Impl_12> create(const std::shared_ptr<Callbacks>& callbacks,
                                                    const std::shared_ptr<CryptoOperations>& crypto,
                                                    const std::shared_ptr<Session_Manager>& session_manager,
                                                    const std::shared_ptr<Credentials_Manager>& creds,
                                                    const std::shared_ptr<const Policy>& policy,
                                                    const std::shared_ptr<RandomNumberGenerator>& rng,
                                                    TLS_Flavor flavor = TLS_Flavor::TLS,
                                                    size_t reserved_io_buffer_size = TLS::Channel::IO_BUF_DEFAULT_SIZE);

      Server_Impl_12([[maybe_unused]] Private dont_call_me,
                     const std::shared_ptr<Callbacks>& callbacks,
                     const std::shared_ptr<CryptoOperations>& crypto,
                     const std::shared_ptr<Session_Manager>& session_manager,
                     const std::shared_ptr<Credentials_Manager>& creds,
                     const std::shared_ptr<const Policy>& policy,
                     const std::shared_ptr<RandomNumberGenerator>& rng,
                     TLS_Flavor flavor = TLS_Flavor::TLS,
                     size_t reserved_io_buffer_size = TLS::Channel::IO_BUF_DEFAULT_SIZE) :
            Channel_Impl_12(callbacks, crypto, session_manager, rng, policy, true, flavor, reserved_io_buffer_size),
            m_creds(creds) {
         BOTAN_ASSERT_NONNULL(m_creds);
      }

#if defined(BOTAN_HAS_TLS_DOWNGRADE_SUPPORT)

      static std::shared_ptr<Server_Impl_12> create_for_downgrade(
         const Channel_Impl::Downgrade_Information& downgrade_info) {
         return std::make_shared<Server_Impl_12>(Private{}, downgrade_info);
      }

      Server_Impl_12([[maybe_unused]] Private dont_call_me, const Channel_Impl::Downgrade_Information& downgrade_info) :
            Channel_Impl_12(downgrade_info.callbacks,
                            downgrade_info.crypto,
                            downgrade_info.session_manager,
                            downgrade_info.rng,
                            downgrade_info.policy,
                            true /* is_server*/,
                            downgrade_info.flavor,
                            downgrade_info.io_buffer_size),
            m_creds(downgrade_info.creds) {
         BOTAN_ASSERT_NONNULL(m_creds);
      }

#endif

   private:
      /**
      * Return the protocol notification set by the client (using the
      * ALPN extension) for this connection, if any. This value is not
      * tied to the session and a later renegotiation of the same
      * session can choose a new protocol.
      */
      std::string application_protocol() const override {
         // A renegotiation in progress does not affect the active connection
         if(active_state().has_value()) {
            return active_state()->application_protocol();
         }
         return m_next_protocol;
      }

      std::string negotiated_application_protocol() const override { return m_next_protocol; }

      void initiate_handshake(Handshake_State& state, bool force_full_renegotiation) override;

      void process_handshake_msg(Handshake_State& pending_state,
                                 Handshake_Type type,
                                 const std::vector<uint8_t>& contents) override;

      void process_client_hello_msg(Server_Handshake_State& pending_state, const std::vector<uint8_t>& contents);

      void process_certificate_msg(Server_Handshake_State& pending_state, const std::vector<uint8_t>& contents);

      void process_client_key_exchange_msg(Server_Handshake_State& pending_state, const std::vector<uint8_t>& contents);

      void process_change_cipher_spec_msg(Server_Handshake_State& pending_state);

      void process_certificate_verify_msg(Server_Handshake_State& pending_state,
                                          Handshake_Type type,
                                          const std::vector<uint8_t>& contents);

      void process_finished_msg(Server_Handshake_State& pending_state,
                                Handshake_Type type,
                                const std::vector<uint8_t>& contents);

      void session_resume(Server_Handshake_State& pending_state, const Session_with_Handle& session_info);

      void session_create(Server_Handshake_State& pending_state);

      std::unique_ptr<Handshake_State> new_handshake_state(std::unique_ptr<Handshake_IO> io) override;

      bool process_dtls_epoch0_handshake_record(std::span<const uint8_t> record,
                                                uint64_t record_sequence,
                                                Protocol_Version record_version) override;

      std::shared_ptr<Channel_Impl> create_dtls_restart_successor(
         const std::shared_ptr<Callbacks>& callbacks,
         const std::shared_ptr<CryptoOperations>& crypto,
         const std::shared_ptr<Session_Manager>& session_manager,
         const std::shared_ptr<const Policy>& policy,
         const std::shared_ptr<RandomNumberGenerator>& rng,
         size_t reserved_io_buffer_size) const override;

      // The secret DTLS cookies are computed under, empty if there is none.
      // Read each time it is needed so that the application can rotate it.
      secure_vector<uint8_t> dtls_cookie_secret() const;

      std::shared_ptr<Credentials_Manager> m_creds;
      std::string m_next_protocol;

      // The random of the ClientHello last reported as a peer restart
      std::vector<uint8_t> m_dtls_restart_client_random;
};

}  // namespace Botan::TLS

#endif
