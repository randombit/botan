/**
* (C) 2019 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/argon2fmt.h>

#include <botan/base64.h>
#include <botan/exceptn.h>
#include <botan/pwdhash.h>
#include <botan/rng.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/fmt.h>
#include <botan/internal/parsing.h>

namespace Botan {

namespace {

std::string strip_padding(std::string s) {
   while(!s.empty() && s[s.size() - 1] == '=') {
      s.resize(s.size() - 1);
   }
   return s;
}

std::string argon2_family(uint8_t y) {
   if(y == 0) {
      return "Argon2d";
   } else if(y == 1) {
      return "Argon2i";
   } else if(y == 2) {
      return "Argon2id";
   } else {
      throw Not_Implemented("Unknown Argon2 family type");
   }
}

}  // namespace

std::string argon2_generate_pwhash(const char* password,
                                   size_t password_len,
                                   RandomNumberGenerator& rng,
                                   size_t p,
                                   size_t M,
                                   size_t t,
                                   uint8_t y,
                                   size_t salt_len,
                                   size_t output_len) {
   std::vector<uint8_t> salt(salt_len);
   rng.randomize(salt.data(), salt.size());

   std::vector<uint8_t> output(output_len);

   auto pwdhash_fam = PasswordHashFamily::create_or_throw(argon2_family(y));
   auto pwdhash = pwdhash_fam->from_params(M, t, p);

   pwdhash->derive_key(output.data(), output.size(), password, password_len, salt.data(), salt.size());

   const auto enc_salt = strip_padding(base64_encode(salt));
   const auto enc_output = strip_padding(base64_encode(output));

   const std::string argon2_mode = [&]() -> std::string {
      if(y == 0) {
         return "d";
      } else if(y == 1) {
         return "i";
      } else {
         return "id";
      }
   }();

   return fmt("$argon2{}$v=19$m={},t={},p={}${}${}", argon2_mode, M, t, p, enc_salt, enc_output);
}

bool argon2_check_pwhash(const char* password, size_t password_len, std::string_view input_hash) {
   try {
      // Accept only the format produced by argon2_generate_pwhash
      std::string_view rest = input_hash;

      const auto consume = [&](std::string_view literal) {
         if(!rest.starts_with(literal)) {
            return false;
         }
         rest.remove_prefix(literal.size());
         return true;
      };

      // Remove and return the non-empty text preceding delim, also consuming delim
      const auto field = [&](char delim) -> std::optional<std::string_view> {
         const auto end = rest.find(delim);
         if(end == 0 || end == std::string_view::npos) {
            return std::nullopt;
         }
         const auto f = rest.substr(0, end);
         rest.remove_prefix(end + 1);
         return f;
      };

      const auto param = [&](std::string_view prefix, char delim) -> std::optional<uint32_t> {
         if(!consume(prefix)) {
            return std::nullopt;
         }
         if(const auto f = field(delim)) {
            return parse_u32(*f, true);
         }
         return std::nullopt;
      };

      if(!consume("$argon2")) {
         return false;
      }

      const auto mode = field('$');
      uint8_t family = 0;
      if(mode == "d") {
         family = 0;
      } else if(mode == "i") {
         family = 1;
      } else if(mode == "id") {
         family = 2;
      } else {
         return false;
      }

      if(!consume("v=19$")) {
         return false;
      }

      const auto M = param("m=", ',');
      const auto t = param("t=", ',');
      const auto p = param("p=", '$');
      const auto salt_b64 = field('$');
      const std::string_view hash_b64 = rest;

      if(!M || !t || !p || !salt_b64 || hash_b64.empty()) {
         return false;
      }

      std::vector<uint8_t> salt(base64_decode_max_output(salt_b64->size()));
      salt.resize(base64_decode(salt.data(), *salt_b64, false));

      std::vector<uint8_t> hash(base64_decode_max_output(hash_b64.size()));
      hash.resize(base64_decode(hash.data(), hash_b64, false));

      if(hash.size() < 4) {
         return false;
      }

      std::vector<uint8_t> generated(hash.size());
      auto pwdhash_fam = PasswordHashFamily::create_or_throw(argon2_family(family));
      auto pwdhash = pwdhash_fam->from_params(*M, *t, *p);

      pwdhash->derive_key(generated.data(), generated.size(), password, password_len, salt.data(), salt.size());

      return CT::is_equal(generated.data(), hash.data(), generated.size()).as_bool();
   } catch(...) {
      return false;
   }
}

}  // namespace Botan
