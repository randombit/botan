/*
* SSH public key format tests
* (C) 2026 Botan contributors
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_SSH_KEY)

   #include <botan/hex.h>
   #include <botan/rsa.h>
   #include <botan/ssh_key.h>

namespace Botan_Tests {

namespace {

Test::Result test_ssh_public_key() {
   Test::Result result("SSH public keys");

   // Public key from x509/tls_chain_sig_scheme/rsa_root.pem converted with ssh-keygen -i -m PKCS8.
   const auto blob = Botan::hex_decode(
      "000000077373682D727361"  // ssh-rsa
      "00000003010001"          // public exponent
      "0000010100"              // 257 bytes including the sign byte
      "BE914FB4C958A68E25226848DC3826E9661C4D45FFD90C084E89B7FA6DD87311318E9D49D220EAD8"
      "A718AF0BFA68609371FFB6020FA48E50790B33FB384A724409EE68EE9304BE38816DE01DEFAD29C6"
      "6D0380C01C655C210F77525B2B205F3683D1E56B62EDC656F881C8D7A297025B94D4394335447F3F"
      "DA1E2213607A18E87AFCFBCEDD6A30720E4CD0274B9F0A9DB7771DFE855EF4610421FAE7A074721F"
      "C3672091E122F15046895AF1756BD1E29DBA42E69D6FE50A28CADA3E67FA33496629D99AFD9EE5F2"
      "F2405ACE1B3370D376B2E231AB88C0C11C7A24DDA7D5B11EB8EAAD5E378A858F459FE88D2E75B0B1"
      "2970EAE2AF6C14C4364DCFABF9618971");
   const Botan::SSH_PublicKey decoded(blob);
   const auto& key = decoded.public_key();
   result.test_str_eq("Key type", key.algo_name(), "RSA");
   result.test_sz_eq("Modulus bits", key.key_length(), 2048);
   result.test_is_true("Exponent", key.get_int_field("e") == 65537);
   result.test_bin_eq("OpenSSH public key", Botan::SSH_PublicKey::encode(key), blob);

   auto check_invalid = [&](std::string_view what, std::span<const uint8_t> input) {
      result.test_throws<Botan::Decoding_Error>(what, [&] { Botan::SSH_PublicKey invalid(input); });
   };

   check_invalid("Missing length", std::span(blob).first(3));
   check_invalid("Incomplete modulus", std::span(blob).first(blob.size() - 1));

   auto wrong_tag = blob;
   wrong_tag[4] = 'X';
   check_invalid("Unknown key format", wrong_tag);

   auto trailing = blob;
   trailing.push_back(0);
   check_invalid("Trailing data", trailing);

   // The exponent follows the 11-byte algorithm field and a four-byte length.
   constexpr size_t exponent_start = 11 + 4;
   auto negative = blob;
   negative[exponent_start] = 0x80;
   check_invalid("Negative exponent", negative);

   auto redundant_zero = blob;
   redundant_zero[exponent_start - 1] = 4;
   redundant_zero.insert(redundant_zero.begin() + exponent_start, 0);
   check_invalid("Redundant sign byte", redundant_zero);

   return result;
}

BOTAN_REGISTER_TEST_FN("pubkey", "ssh_key", test_ssh_public_key);

}  // namespace

}  // namespace Botan_Tests

#endif
