/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/tls_channel_impl.h>

#include <botan/tls_exceptn.h>
#include <botan/tls_policy.h>

namespace Botan::TLS {

void Channel_Impl::note_useless_record(const Policy& policy) {
   m_useless_records++;

   if(const auto limit = policy.max_useless_records()) {
      if(m_useless_records > *limit) {
         throw TLS_Exception(Alert::UnexpectedMessage, "Peer sent too many consecutive useless records");
      }
   }
}

#if defined(BOTAN_HAS_TLS_DOWNGRADE_SUPPORT)

void Channel_Impl::preserve_peer_transcript(std::span<const uint8_t> input) {
   BOTAN_STATE_CHECK(m_downgrade_info);

   if(input.empty()) {
      return;
   }

   auto& info = *m_downgrade_info;
   if(input.size() > info.peer_transcript_bytes_remaining) {
      throw TLS_Exception(Alert::HandshakeFailure, "Downgrade transcript buffer limit exceeded");
   }

   if(info.flavor.is_datagram() || info.peer_transcript.empty()) {
      info.peer_transcript.emplace_back(input.begin(), input.end());
   } else {
      BOTAN_ASSERT_NOMSG(info.peer_transcript.size() == 1);
      auto& buf = info.peer_transcript.back();
      buf.insert(buf.end(), input.begin(), input.end());
   }

   info.peer_transcript_bytes_remaining -= input.size();
}

#endif

}  // namespace Botan::TLS
