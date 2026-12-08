/*
* DTLS record layer implementation for DTLS 1.3
* (C) 2026 Jack Lloyd
*     2026 Amos Treiber, René Meusel - Rohde & Schwarz Networks and Cybersecurity GmbH
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/tls_record_layer_dtls13.h>

#include <algorithm>
#include <utility>

#include <botan/assert.h>
#include <botan/tls_alert.h>
#include <botan/tls_exceptn.h>
#include <botan/tls_magic.h>
#include <botan/tls_policy.h>
#include <botan/tls_version.h>
#include <botan/internal/buffer_slicer.h>
#include <botan/internal/concat_util.h>
#include <botan/internal/int_utils.h>
#include <botan/internal/stl_util.h>
#include <botan/internal/tls_cipher_state_dtls13.h>

namespace Botan::TLS {

namespace {

bool protection_desired(DTLS_Cipher_State* cipher_state, std::optional<EpochNumber> record_epoch) {
   // If the user provided a specific epoch, we protect (or not) based on that
   // wish. Otherwise, we protect if a cipher_state is provided.
   if(record_epoch.has_value()) {
      BOTAN_ASSERT_IMPLICATION(record_epoch->is_protected(),
                               cipher_state != nullptr,
                               "If the epoch indicates protection, a cipher state must be present");
      return record_epoch->is_protected();
   } else {
      return cipher_state != nullptr;
   }
}

}  // namespace

DTLS_Record_Layer::DTLS_Record_Layer(const Policy& policy) :
      m_deprotection_failure_limit(policy.dtls_maximum_deprotection_failures()) {}

bool DTLS_Record_Layer::copy_data(std::span<const uint8_t> data_from_peer, bool has_cryptographic_association) {
   try {
      return read_datagram(data_from_peer);
   } catch(const TLS_Exception& ex) {
      // RFC 9147 Section 4.5.2
      //    Unlike TLS, DTLS is resilient in the face of invalid records
      //    (e.g., invalid formatting, length, MAC, etc.). In general,
      //    invalid records SHOULD be silently discarded, thus preserving the
      //    association [...].
      //
      // If low-level record parsing failed (i.e., the incoming data looked
      // syntactically invalid, e.g. truncated), we discard the datagram
      // regardless of the status of the cryptographic association.
      //
      // When the records were syntactically valid, but semantically invalid
      // (e.g., unknown record type, epoch>0 in unprotected record, etc.), we
      // might still discard the record, if and only if this connection already
      // established a cryptographic association. Otherwise, there is nothing
      // to preserve in the sense of the RFC quote above and we rethrow.
      //
      // All of the above are checks that can be performed without access to the
      // cryptographic key material. Any further checks (e.g., MAC verification)
      // or checks on the deprotected plaintext are done in `next_record()` and
      // beyond.

      if(ex.type() == AlertType::DecodeError) {
         // The incoming data was syntactically invalid => discard.
         return false;
      }

      // Note that `has_cryptographic_association` might turn from true to false
      // when we close our write end on the connection. But once we received any
      // protected record from the peer, we always treat them as 'authenticated'.
      if(has_cryptographic_association || m_authenticated_protected_record_received) {
         // Any records recognizable as semantically invalid even before
         // deprotection are considered an active attack and discarded.
         return false;
      }

      // We don't have a cryptographic association yet and the incoming data was
      // syntactically valid but semantically invalid. So there is nothing
      // to preserve in the sense of the RFC quote above and we abort the
      // connection attempt.
      throw;
   }
}

bool DTLS_Record_Layer::read_datagram(std::span<const uint8_t> datagram) {
   BufferSlicer bs(datagram);
   std::vector<IncomingRecord> records_in_this_datagram;

   // RFC 9147 Section 4.3
   //    Multiple DTLS records MAY be placed in a single datagram. Records are
   //    encoded consecutively. [...] The first byte of the datagram payload
   //    MUST be the beginning of a record. Records MUST NOT span datagrams.
   while(!bs.empty()) {
      // RFC 9147 Section 4.1
      //    If the [...] leading bits of the first byte are 001 [...] the
      //    implementation MUST process the record as DTLSCiphertext; the true
      //    content type will be inside the protected portion.
      const bool is_protected_record = (bs.peek_byte() & 0b11100000) == 0b00100000;
      if(is_protected_record) {
         records_in_this_datagram.push_back(read_protected_record(bs));
      } else {
         records_in_this_datagram.push_back(read_plaintext_record(bs));
      }
   }

   BOTAN_DEBUG_ASSERT(bs.empty());

   // Only commit the records found in the passed-in datagram once the entire
   // datagram has been successfully processed. This way, records from a
   // datagram that included an invalid record (e.g., due to decoding error)
   // will not be added to the read buffer.
   m_incoming_records.insert(m_incoming_records.end(),
                             std::make_move_iterator(records_in_this_datagram.begin()),
                             std::make_move_iterator(records_in_this_datagram.end()));

   return true;
}

PlaintextRecord_DTLS DTLS_Record_Layer::read_plaintext_record(BufferSlicer& bs) {
   auto header = PlaintextHeader_DTLS::parse(bs);
   if(bs.remaining() < header.length) {
      throw TLS_Exception(AlertType::DecodeError, "Received DTLSPlaintext with truncated payload");
   }

   return {
      .header = header,
      .payload = bs.copy_as_secure_vector(header.length),
   };
}

ProtectedRecord_DTLS DTLS_Record_Layer::read_protected_record(BufferSlicer& bs) {
   auto unified_header = UnifiedHeader_DTLS::parse(bs, std::nullopt /* CID NYI */);

   // RFC 9147 Section 4.3
   //    The length field from DTLS records containing that field can be
   //    used to determine the boundaries between records. The final
   //    record in a datagram can omit the length field.
   //
   // RFC 9147 Section 4.
   //    The length field MAY be omitted [...], which means that the
   //    record consumes the entire rest of the datagram in the lower
   //    level transport.
   const auto fragment_length = unified_header.length.value_or(checked_cast_to<uint16_t>(bs.remaining()));

   // RFC 9147 Section 4.2.3
   //    [The sequence number deprotection procedure] requires the ciphertext
   //    length to be at least 16 bytes. Receivers MUST reject shorter records
   //    as if they had failed deprotection.
   //
   // We throw a DecodeError here, which will lead to the datagram being
   // discarded by the DTLS_Record_Layer (as if it failed deprotection).
   if(fragment_length < 16) {
      throw TLS_Exception(Alert::DecodeError, "Received an encrypted record that is too short");
   }

   // - - - - - -  - - - - - -  - - - - - -  - - - - - -  - - - - - -  - - - - -
   // After this point we're sure that the input buffer contained something that
   // roughly resembles a DTLSCiphertext record. Below we're checking the
   // semantics of the record header's fields as far as we can.
   //
   // * Any of the Decode_Errors above would lead to the input datagram being
   //   discarded by the DTLS_Record_Layer, and
   // * Any other errors below would lead to the connection being terminated
   //   with an alert.
   //

   // RFC 8449 Section 4
   //    a DTLS endpoint that receives a record larger than its advertised
   //    limit MAY either generate a fatal "record_overflow" alert or
   //    discard the record.
   //
   // We reject records that would exceed the maximum allowed size after
   // deprotection for sure (the AEAD can only add up to 255 bytes).
   if(fragment_length + unified_header.serialized_byte_length() >
      incoming_record_size_limit() + MAX_AEAD_EXPANSION_SIZE_TLS13) {
      throw TLS_Exception(Alert::RecordOverflow, "Received a datagram that exceeds maximum size");
   }

   return {
      .header = std::move(unified_header),
      .payload = bs.copy_as_secure_vector(fragment_length),
   };
}

DTLS_Record_Layer::IncomingRecord DTLS_Record_Layer::next_incoming_record() {
   BOTAN_STATE_CHECK(!m_incoming_records.empty());

   auto next_record = std::move(m_incoming_records.front());
   m_incoming_records.erase(m_incoming_records.begin());
   return next_record;
}

Replay_Window_13& DTLS_Record_Layer::replay_window_for_epoch(EpochNumber epoch) {
   auto it = m_replay_windows.find(epoch);
   if(it == m_replay_windows.end()) {
      it = m_replay_windows.emplace(epoch, Replay_Window_13()).first;
   }
   return it->second;
}

Record_Layer::ReadResult DTLS_Record_Layer::next_record(Cipher_State* cipher_state) {
   auto* cs = as_dtls_cipher_state(cipher_state);

   while(!m_incoming_records.empty()) {
      const auto current_read_epoch = cs != nullptr ? cs->current_read_epoch_number() : EpochNumber::unprotected();

      auto maybe_next_record = std::visit(  //
         overloaded{
            [&](PlaintextRecord_DTLS record) -> std::optional<Record> {
               // RFC 9147 4.2.1
               //    Implementations SHOULD discard records from earlier epochs
               //    [...].
               //
               // RFC 9147 7.
               //    During the handshake, ACK records MUST be sent with an
               //    epoch which is equal to or higher than the record which is
               //    being acknowledged.
               //
               // Until a protected record from the peer was successfully
               // deprotected, a plaintext ACK is therefore still legitimate,
               // e.g. an ACK of (fragmented) ServerHello records. Afterwards,
               // we no longer accept plaintext ACKs.
               const bool during_the_handshake = !current_read_epoch.is_application_traffic();
               const bool peer_never_sent_encrypted_records = !m_authenticated_protected_record_received;
               const bool is_tolerated_plaintext_ack =
                  record.header.type == Record_Type::ACK && during_the_handshake && peer_never_sent_encrypted_records;
               if(current_read_epoch.is_protected() && !is_tolerated_plaintext_ack) {
                  return std::nullopt;
               }

               // The unprotected sequence number of received records is tracked
               // rudimentarily. We pass the highest seen sequence number to the
               // DTLS 1.2 implementation during downgrade.
               m_unprotected_read_seq_no = std::max(m_unprotected_read_seq_no, record.header.sequence_number);

               return annotate_record_type({
                  .type = record.header.type,
                  .sequence_number = record.header.sequence_number,
                  .payload = std::move(record.payload),
                  .epoch = EpochNumber::unprotected(),  // ossified (RFC 9147 Section 4 Figure 2)
               });
            },
            [&](ProtectedRecord_DTLS record) -> std::optional<Record> {
               // RFC 9147 Section 4.5.2
               //     In general, invalid records SHOULD be silently discarded
               //     [...].
               //
               // We received a protected record but don't have a cryptographic
               // association yet, so we can't deprotect it.
               if(current_read_epoch.is_unprotected()) {
                  return std::nullopt;
               }

               return cs->deprotect_record(std::move(record), incoming_record_size_limit());
            },
         },
         next_incoming_record());

      if(!maybe_next_record.has_value()) {
         // RFC 9147 Section 4.5.3
         //    Implementations MUST count the number of received packets that
         //    fail authentication with each key. If the number of packets that
         //    fail authentication exceeds a limit that is specific to the AEAD
         //    in use, an implementation SHOULD immediately close the connection.
         //
         // The deprotection failure counter only grows on deprotection
         // failures. Hence, this check is a no-op for records discarded for
         // other reasons (e.g. replays).
         if(cs != nullptr && cs->max_read_epoch_deprotection_failures() > m_deprotection_failure_limit) {
            throw TLS_Exception(Alert::BadRecordMac, "Too many deprotection failures in a read epoch");
         }
      } else {
         std::visit(
            [&](const auto& record) {
               BOTAN_DEBUG_ASSERT(record.epoch.has_value() && record.sequence_number.has_value());

               // RFC 9147 Section 4.5.1
               //    For each received record, the receiver MUST verify that the
               //    record contains a sequence number that does not duplicate the
               //    sequence number of any other record received in that epoch during
               //    the lifetime of the association. This check SHOULD happen after
               //    deprotecting the record; otherwise, the record discard might
               //    itself serve as a timing channel for the record number.
               //
               // Unauthenticated (epoch-0) records deliberately do not advance
               // the replay window: one spoofed record with a high sequence
               // number would otherwise silently drop every later record from
               // the real peer. Duplicates are filtered by handshake reassembly.
               if(record.epoch->is_protected()) {
                  auto& window = replay_window_for_epoch(record.epoch.value());
                  if(!window.accept(record.sequence_number.value())) {
                     maybe_next_record.reset();
                  } else {
                     // A protected record that was successfully deprotected and
                     // passed the replay window proves that the peer holds keys.
                     m_authenticated_protected_record_received = true;
                  }
               }
            },
            *maybe_next_record);
      }

      // If `maybe_next_record` is still set, we return it. If it is not set,
      // the record might either have failed deprotection or was replayed, in
      // which case we discard it and continue with the next record.
      if(maybe_next_record.has_value()) {
         return generalize_to<ReadResult>(std::move(maybe_next_record).value());
      }
   }

   return BytesNeeded(0);
}

RecordNumber DTLS_Record_Layer::prepare_record(Record_Type type,
                                               std::span<const uint8_t> payload,
                                               const Policy& policy,
                                               Cipher_State* cipher_state,
                                               secure_vector<uint8_t>& out,
                                               std::optional<EpochNumber> epoch) {
   auto* cs = as_dtls_cipher_state(cipher_state);

   const bool protect = protection_desired(cs, epoch);

   // RFC 8449 4.
   //    When the "record_size_limit" extension is negotiated, an endpoint
   //    MUST NOT generate a protected record with plaintext that is larger
   //    than the RecordSizeLimit value it receives from its peer.
   //    Unprotected messages are not subject to this limit.
   //
   // The record size limit covers the complete TLSInnerPlaintext, i.e. the
   // payload plus the inner content type byte (and any padding).
   if(protect) {
      BOTAN_ARG_CHECK(payload.size() + CONTENT_TYPE_TAG_LENGTH <= outgoing_record_size_limit(),
                      "Record payload exceeds the negotiated record size limit");
   }

   // RFC 9846 5.1
   //    The length MUST NOT exceed 2^14 bytes.
   //
   // We deliberately do not check against record_payload_size_limit() here,
   // because this would take the configured MTU into account. We won't stop the
   // user from sending larger records than their configuration allows.
   BOTAN_ASSERT_NOMSG(payload.size() <= MAX_PLAINTEXT_SIZE);
   BOTAN_ASSERT_NOMSG(type != Record_Type::ChangeCipherSpec);

   // RFC 9846 5.1
   //    Application Data messages are always protected.
   BOTAN_ASSERT_IMPLICATION(type == Record_Type::ApplicationData,
                            cs != nullptr,
                            "Application Data records MUST NOT be written to the wire unprotected");

   // RFC 9846 5.1
   //    Implementations MUST NOT send zero-length fragments of Handshake types,
   //    even if those fragments contain padding. [...] a record with an Alert
   //    type MUST contain exactly one message. [...] Zero-length fragments of
   //    Application Data [...] MAY be sent, as they are potentially useful as a
   //    traffic analysis countermeasure.
   BOTAN_ASSERT_IMPLICATION(payload.empty(),
                            type == Record_Type::ApplicationData,
                            "Zero-length fragments are only allowed for Application Data");

   if(!protect) {
      // RFC 9147 Section 4 (3.)
      //    The sequence number is set to be the low order 48 bits of the 64 bit
      //    sequence number. Plaintext records MUST NOT be sent with sequence
      //    numbers that would exceed 2^48-1, so the upper 16 bits will always be 0.
      BOTAN_ASSERT_NOMSG(m_unprotected_write_seq_no < (uint64_t(1) << 48) - 1);

      const auto write_seq_no = m_unprotected_write_seq_no++;

      const auto header = PlaintextHeader_DTLS{
         .type = type,
         .legacy_version = Protocol_Version::DTLS_V12,  // TODO: perhaps use V10 for first message (compatibility)
         // .epoch = 0 (Unprotected), // ossified (RFC 9147 Section 4 Figure 2)
         .sequence_number = write_seq_no,
         .length = static_cast<uint16_t>(payload.size()),
      };

      append(out, header.serialize());
      append(out, payload);

      return {
         .epoch = EpochNumber::unprotected(),
         .sequence_number = write_seq_no,
      };
   } else {
      BOTAN_DEBUG_ASSERT(!epoch.has_value() || epoch->is_protected());

      // The payload's fitness for the negotiated record size limit was checked
      // at the top of this function.
      const size_t pt_size_with_type_tag = payload.size() + CONTENT_TYPE_TAG_LENGTH;
      const size_t max_record_size = outgoing_record_size_limit();

      // Don't even bother consulting the policy if we already filled the
      // record fully, because then we can't add any padding anyway.
      // If the user requests more padding than we can actually add, we will
      // truncate the padding to fill up the record entirely.
      auto padding_length =
         (pt_size_with_type_tag < max_record_size)
            ? std::min(policy.record_padding_bytes(pt_size_with_type_tag), max_record_size - pt_size_with_type_tag)
            : 0;

      // Padding must also not grow the record beyond the space that is left in
      // the datagram it will be sent in. Otherwise, a padded record could
      // exceed the configured MTU.
      const size_t payload_limit = record_payload_size_limit(policy, cipher_state, epoch);
      const size_t used = out.size() + payload.size();
      padding_length = std::min(padding_length, used < payload_limit ? payload_limit - used : size_t{0});

      BOTAN_ASSERT_NOMSG(pt_size_with_type_tag + padding_length <= max_record_size);

      return cs->protect_record(type, payload, padding_length, out, epoch);
   }
}

RecordNumber DTLS_Record_Layer::prepare_handshake_record(PackedHandshakeMessageFragments packed_fragments,
                                                         secure_vector<uint8_t>& out,
                                                         const Policy& policy,
                                                         Cipher_State* cipher_state,
                                                         std::optional<EpochNumber> epoch) {
   BOTAN_ASSERT_NOMSG(packed_fragments.size() <= record_payload_size_limit(policy, cipher_state, epoch));

   const auto record_number =
      prepare_record(Record_Type::Handshake, packed_fragments, policy, cipher_state, out, epoch);
   m_unacked_outgoing_handshake_records.push_back({
      .record_numbers = {record_number},
      .packed_fragments = std::move(packed_fragments),
   });

   return record_number;
}

std::vector<MarshalledRecord> DTLS_Record_Layer::prepare_unacknowledged_records(const Policy& policy,
                                                                                Cipher_State* cipher_state) {
   std::vector<MarshalledRecord> prepared_records;
   prepared_records.reserve(m_unacked_outgoing_handshake_records.size());

   for(auto& record_info : m_unacked_outgoing_handshake_records) {
      auto& out = prepared_records.emplace_back();
      record_info.record_numbers.push_back(prepare_record(Record_Type::Handshake,
                                                          record_info.packed_fragments,
                                                          policy,
                                                          cipher_state,
                                                          out.get(),
                                                          record_info.record_numbers.back().epoch));
   }

   return prepared_records;
}

uint16_t DTLS_Record_Layer::record_payload_size_limit(const Policy& policy,
                                                      Cipher_State* cipher_state,
                                                      std::optional<EpochNumber> epoch) const {
   auto* cs = as_dtls_cipher_state(cipher_state);

   const auto mtu = policy.dtls_default_mtu();
   const auto overhead = [&]() -> size_t {
      if(!protection_desired(cs, epoch)) {
         return DTLS_HEADER_SIZE;
      } else {
         constexpr size_t content_type_length = 1;
         const size_t tag_length = cs->encrypt_output_length(0);
         return UnifiedHeader_DTLS::expected_length(policy, std::nullopt /* TODO: support CID */) +
                content_type_length + tag_length;
      }
   }();

   // Cap the record payload at the specified hard limit if the user-provided MTU
   // is exorbitantly large.
   BOTAN_ARG_CHECK(mtu > overhead, "MTU must be larger than the record overhead");

   // RFC 8449 4.
   //    When the "record_size_limit" extension is negotiated, an endpoint
   //    MUST NOT generate a protected record with plaintext that is larger
   //    than the RecordSizeLimit value it receives from its peer.
   //    Unprotected messages are not subject to this limit.
   //
   // Note that the record size limit applies to the complete TLSInnerPlaintext,
   // i.e. including the inner content type byte (and any padding). Hence, the
   // payload capacity of a protected record is one byte below the negotiated
   // limit. Unprotected records are limited by the protocol's maximum plaintext
   // size alone.
   const size_t negotiated_size_limit =
      protection_desired(cs, epoch) ? outgoing_record_size_limit() - CONTENT_TYPE_TAG_LENGTH : MAX_PLAINTEXT_SIZE;

   return static_cast<uint16_t>(std::min<size_t>({MAX_PLAINTEXT_SIZE, negotiated_size_limit, mtu - overhead}));
}

void DTLS_Record_Layer::clear_read_buffer() {
   m_incoming_records.clear();
}

void DTLS_Record_Layer::acknowledge_handshake_record(RecordNumber record_number, const Policy& policy) {
   m_record_numbers_to_ack.emplace_back(record_number);

   // RFC 9147 Section 7.1
   //    If space is limited, implementations SHOULD favor including records
   //    which have not yet been acknowledged.
   //
   // Hence, we retain only the most recently received record numbers.
   if(m_record_numbers_to_ack.size() > policy.dtls_maximum_queued_acknowledgements()) {
      m_record_numbers_to_ack.erase(m_record_numbers_to_ack.begin());
   }
}

bool DTLS_Record_Layer::has_outstanding_acknowledgements() const {
   return !m_record_numbers_to_ack.empty();
}

ACKs DTLS_Record_Layer::acknowledgements() const {
   return ACKs(m_record_numbers_to_ack);
}

ACK_Effect DTLS_Record_Layer::handle_acknowledgements(const ACKs& acks) {
   const auto unacked_before = m_unacked_outgoing_handshake_records.size();

   std::erase_if(m_unacked_outgoing_handshake_records, [&](const auto& record_info) {
      return std::any_of(
         acks.record_numbers().begin(), acks.record_numbers().end(), [&](const auto& acked_record_number) {
            return value_exists(record_info.record_numbers, acked_record_number);
         });
   });

   if(m_unacked_outgoing_handshake_records.size() == unacked_before) {
      return ACK_Effect::ACKed_Nothing;
   }

   return m_unacked_outgoing_handshake_records.empty()  //
             ? ACK_Effect::ACKed_Everything
             : ACK_Effect::ACKed_Something;
}

bool DTLS_Record_Layer::has_unacknowledged_record(const RecordNumber& record_number) const {
   return std::any_of(m_unacked_outgoing_handshake_records.begin(),
                      m_unacked_outgoing_handshake_records.end(),
                      [&](const auto& record_info) { return value_exists(record_info.record_numbers, record_number); });
}

bool DTLS_Record_Layer::has_unacknowledged_records() const {
   return !m_unacked_outgoing_handshake_records.empty();
}

void DTLS_Record_Layer::clear_resend_buffer() {
   m_unacked_outgoing_handshake_records.clear();
}

void DTLS_Record_Layer::clear_outstanding_acknowledgements() {
   m_record_numbers_to_ack.clear();
}

void DTLS_Record_Layer::prune_replay_windows_older_than(EpochNumber epoch) {
   m_replay_windows.erase(m_replay_windows.begin(), m_replay_windows.lower_bound(epoch));
}

}  // namespace Botan::TLS
