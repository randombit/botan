/*
* DTLS 1.3 Acknowledgement message
* (C) 2026 Jack Lloyd
*     2026 Amos Treiber, René Meusel - Rohde & Schwarz Networks and Cybersecurity GmbH
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/tls_ack_record_dtls13.h>

#include <botan/tls_exceptn.h>
#include <botan/internal/buffer_slicer.h>
#include <botan/internal/buffer_stuffer.h>
#include <botan/internal/concat_util.h>
#include <botan/internal/int_utils.h>
#include <botan/internal/loadstor.h>
#include <algorithm>

namespace Botan::TLS {

namespace {

constexpr size_t length_field_size = sizeof(uint16_t);
constexpr size_t record_number_size = sizeof(uint64_t) * 2;  // epoch + sequence number

}  // namespace

ACKs::ACKs(std::vector<RecordNumber> record_numbers) : m_record_numbers(std::move(record_numbers)) {
   // RFC 9147 Section 7
   //    record_numbers: A list of the records containing handshake
   //    messages in the current flight which the endpoint has received
   //    and either processed or buffered, in numerically increasing order.
   std::sort(m_record_numbers.begin(), m_record_numbers.end());
}

ACKs::ACKs(std::span<const uint8_t> ack_record) {
   BufferSlicer bs(ack_record);

   if(bs.remaining() < length_field_size) {
      throw TLS_Exception(AlertType::DecodeError, "ACK record too short to contain length field");
   }

   const auto length = load_be(bs.take<length_field_size>());
   if(bs.remaining() != length) {
      throw TLS_Exception(AlertType::DecodeError, "ACK record length field does not match actual length");
   }

   if(bs.remaining() % record_number_size != 0) {
      throw TLS_Exception(AlertType::DecodeError, "ACK record length not a multiple of 16 bytes");
   }

   m_record_numbers.reserve(bs.remaining() / record_number_size);
   while(!bs.empty()) {
      m_record_numbers.push_back(RecordNumber{
         .epoch = EpochNumber::create(load_be<EpochNumber::value_type>(bs.take<sizeof(uint64_t)>())),
         .sequence_number = load_be(bs.take<sizeof(uint64_t)>()),
      });
   }
   BOTAN_ASSERT_NOMSG(m_record_numbers.size() == length / record_number_size);
}

std::vector<std::vector<uint8_t>> ACKs::serialize(size_t max_plaintext_length) const {
   BOTAN_ARG_CHECK(max_plaintext_length >= length_field_size + record_number_size,
                   "max_plaintext_length has to allow accommodating at least one ACKed record");

   const auto max_records_per_ack = (max_plaintext_length - length_field_size) / record_number_size;
   BOTAN_DEBUG_ASSERT(max_records_per_ack > 0);

   std::vector<std::vector<uint8_t>> result;
   std::span<const RecordNumber> remaining{m_record_numbers};
   while(!remaining.empty()) {
      // Use latest chunk first to prioritize acknowledging the most recent records (RFC 9147 Section 7.1),
      // since the caller may not send all ACKs in one datagram due to MTU limits.
      const auto chunk = remaining.last(std::min(max_records_per_ack, remaining.size()));
      remaining = remaining.first(remaining.size() - chunk.size());

      const auto ack_bytes = chunk.size() * record_number_size;
      std::vector<uint8_t> record(length_field_size + ack_bytes);
      BufferStuffer bs(record);

      store_be(bs.next<length_field_size>(), checked_cast_to<uint16_t>(ack_bytes));
      for(const auto& record_number : chunk) {
         store_be(bs.next<record_number_size>(), record_number.epoch.index(), record_number.sequence_number);
      }

      BOTAN_DEBUG_ASSERT(bs.full());
      BOTAN_ASSERT_NOMSG(record.size() <= max_plaintext_length);
      result.push_back(std::move(record));
   }

   return result;
}

bool ACKs::validate(EpochNumber recv_epoch_of_ack_record) const {
   // RFC 9147 Section 7
   //    During the handshake, ACK records MUST be sent with an epoch which is
   //    equal to or higher than the record which is being acknowledged.
   //
   // RFC 9147 Section 7.2 Errata 8108
   //    If any element of record_numbers in the ACK references an epoch that is
   //    higher than the epoch in which the ACK was received, the implementation
   //    MUST terminate the connection with an "illegal_parameter" alert.
   //
   // Note that this rule is scoped to the handshake. Post-handshake, the
   // receiver of a KeyUpdate does not advance its write epoch, so it
   // legitimately acknowledges records from epoch N with an ACK sent at an
   // epoch < N.
   if(!recv_epoch_of_ack_record.is_application_traffic()) {
      for(const auto& ack : m_record_numbers) {
         if(ack.epoch > recv_epoch_of_ack_record) {
            return false;
         }
      }
   }

   return true;
}

}  // namespace Botan::TLS
