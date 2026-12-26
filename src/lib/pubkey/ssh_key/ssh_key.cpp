/*
* SSH Public Keys
* (C) 2026 Botan contributors
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/ssh_key.h>

#include <botan/rsa.h>
#include <botan/internal/buffer_slicer.h>
#include <botan/internal/buffer_stuffer.h>
#include <botan/internal/loadstor.h>
#include <algorithm>
#include <array>

namespace Botan {

namespace {

constexpr std::array<uint8_t, 7> SSH_RSA = {'s', 's', 'h', '-', 'r', 's', 'a'};

std::span<const uint8_t> read_string(BufferSlicer& input) {
   if(input.remaining() < 4) {
      throw Decoding_Error("Missing SSH string length");
   }
   const auto length = load_be<uint32_t>(input.take<4>());
   if(length > input.remaining()) {
      throw Decoding_Error("Truncated SSH string");
   }
   return input.take(length);
}

BigInt read_positive_mpint(BufferSlicer& input) {
   const auto bytes = read_string(input);
   // RFC 4251 section 5 uses minimal two's complement. RSA requires positive values.
   if(bytes.empty() || (bytes.front() & 0x80) != 0) {
      throw Decoding_Error("Expected a positive SSH mpint");
   }
   if(bytes.front() == 0 && (bytes.size() == 1 || (bytes[1] & 0x80) == 0)) {
      throw Decoding_Error("Redundant leading zero in SSH mpint");
   }
   return BigInt::from_bytes(bytes);
}

size_t mpint_size(const BigInt& value) {
   // Include a sign byte when the most significant bit would otherwise be set.
   return value.bits() / 8 + 1;
}

void write_mpint(BufferStuffer& output, const BigInt& value) {
   const auto size = mpint_size(value);
   output.append(store_be(static_cast<uint32_t>(size)));
   value.serialize_to(output.next(size));
}

}  // namespace

SSH_PublicKey::SSH_PublicKey(std::span<const uint8_t> blob) {
   BufferSlicer input(blob);
   if(!std::ranges::equal(read_string(input), SSH_RSA)) {
      throw Decoding_Error("Unsupported SSH public key format");
   }

   const auto e = read_positive_mpint(input);
   const auto n = read_positive_mpint(input);
   if(!input.empty()) {
      throw Decoding_Error("Trailing data after SSH public key");
   }
   m_key = std::make_unique<RSA_PublicKey>(n, e);
}

std::vector<uint8_t> SSH_PublicKey::encode(const Public_Key& key) {
   const auto* rsa = dynamic_cast<const RSA_PublicKey*>(&key);
   if(rsa == nullptr) {
      throw Invalid_Argument("Unsupported SSH public key type");
   }

   const auto& e = rsa->get_e();
   const auto& n = rsa->get_n();
   std::vector<uint8_t> blob(4 + SSH_RSA.size() + 4 + mpint_size(e) + 4 + mpint_size(n));
   BufferStuffer output(blob);
   output.append(store_be(static_cast<uint32_t>(SSH_RSA.size())));
   output.append(SSH_RSA);
   write_mpint(output, e);
   write_mpint(output, n);
   return blob;
}

}  // namespace Botan
