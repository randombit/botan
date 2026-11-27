/*
* PEM Encoding/Decoding
* (C) 1999-2007 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/pem.h>

#include <botan/assert.h>
#include <botan/base64.h>
#include <botan/data_src.h>
#include <botan/exceptn.h>
#include <botan/mem_ops.h>
#include <botan/internal/filesystem.h>
#include <botan/internal/fmt.h>
#include <algorithm>
#include <array>
#include <optional>

namespace Botan::PEM_Code {

namespace {

std::string linewrap(size_t width, std::string_view in) {
   std::string out;
   for(size_t i = 0; i != in.size(); ++i) {
      if(i > 0 && i % width == 0) {
         out.push_back('\n');
      }
      out.push_back(in[i]);
   }
   if(!out.empty() && out[out.size() - 1] != '\n') {
      out.push_back('\n');
   }

   return out;
}

}  // namespace

/*
* PEM encode BER/DER-encoded objects
*/
std::string encode(const uint8_t der[], size_t length, std::string_view label, size_t width) {
   const std::string PEM_HEADER = fmt("-----BEGIN {}-----\n", label);
   const std::string PEM_TRAILER = fmt("-----END {}-----\n", label);

   return (PEM_HEADER + linewrap(width, base64_encode(der, length)) + PEM_TRAILER);
}

namespace {

secure_vector<uint8_t> decode_body(std::span<const char> b64) {
   try {
      return base64_decode(b64.data(), b64.size());
   } catch(const Invalid_Argument& e) {
      // Such as an invalid character, which base64_decode reports as Invalid_Argument
      throw Decoding_Error("PEM: Malformed body", e);
   }
}

/*
* Decode PEM down to raw BER/DER
*/
secure_vector<uint8_t> decode_lax(DataSource& source, std::string& label) {
   const size_t RANDOM_CHAR_LIMIT = 8;

   label.clear();

   const std::string PEM_HEADER1 = "-----BEGIN ";
   const std::string PEM_HEADER2 = "-----";
   size_t position = 0;

   while(position != PEM_HEADER1.length()) {
      auto b = source.read_byte();

      if(!b) {
         throw Decoding_Error("PEM: No PEM header found");
      }
      if(static_cast<char>(*b) == PEM_HEADER1[position]) {
         ++position;
      } else if(position >= RANDOM_CHAR_LIMIT) {
         throw Decoding_Error("PEM: Malformed PEM header");
      } else {
         position = 0;
      }
   }
   position = 0;
   while(position != PEM_HEADER2.length()) {
      auto b = source.read_byte();

      if(!b) {
         throw Decoding_Error("PEM: No PEM header found");
      }
      if(static_cast<char>(*b) == PEM_HEADER2[position]) {
         ++position;
      } else if(position > 0) {
         throw Decoding_Error("PEM: Malformed PEM header");
      }

      if(position == 0) {
         if(label.size() >= 128) {
            throw Decoding_Error("PEM: Label too long");
         }
         label += static_cast<char>(*b);
      }
   }

   std::vector<char> b64;

   const std::string PEM_TRAILER = fmt("-----END {}-----", label);
   position = 0;
   while(position != PEM_TRAILER.length()) {
      auto b = source.read_byte();

      if(!b) {
         throw Decoding_Error("PEM: No PEM trailer found");
      }
      if(static_cast<char>(*b) == PEM_TRAILER[position]) {
         ++position;
      } else if(position > 0) {
         throw Decoding_Error("PEM: Malformed PEM trailer");
      }

      if(position == 0) {
         b64.push_back(*b);
      }
   }

   return decode_body(b64);
}

secure_vector<uint8_t> decode_lax_check_label(DataSource& source, std::string_view label_want) {
   std::string label_got;
   secure_vector<uint8_t> ber = decode_lax(source, label_got);
   if(label_got != label_want) {
      throw Decoding_Error(fmt("PEM: Label mismatch, wanted '{}' got '{}'", label_want, label_got));
   }

   return ber;
}

/*
* Skip the text before the first encapsulation boundary. decode_lax skips text
* as well, but rejects text which starts like a boundary, such as
* "-----BEGINNING OF REPORT-----"
*/
std::string_view skip_to_first_boundary(std::string_view pem) {
   const size_t begin = pem.find("-----BEGIN ");
   if(begin == std::string_view::npos) {
      throw Decoding_Error("PEM: No PEM header found");
   }
   return pem.substr(begin);
}

}  // namespace

secure_vector<uint8_t> decode(DataSource& source, std::string& label) {
   return decode_lax(source, label);
}

secure_vector<uint8_t> decode_check_label(DataSource& source, std::string_view label_want) {
   return decode_lax_check_label(source, label_want);
}

secure_vector<uint8_t> decode_check_label(std::string_view pem, std::string_view label_want) {
   DataSource_Memory src(skip_to_first_boundary(pem));
   return decode_lax_check_label(src, label_want);
}

secure_vector<uint8_t> decode(std::string_view pem, std::string& label) {
   DataSource_Memory src(skip_to_first_boundary(pem));
   return decode_lax(src, label);
}

/*
* Search for a PEM signature
*/
// NOLINTNEXTLINE(*-const-correctness) TODO(Botan4) take a const DataSource&
bool matches(DataSource& source, std::string_view extra, size_t search_range) {
   const std::string PEM_HEADER = fmt("-----BEGIN {}", extra);

   std::array<uint8_t, 4096> stack_buf{};
   std::vector<uint8_t> heap_buf;
   uint8_t* search_buf = stack_buf.data();
   if(search_range > stack_buf.size()) {
      heap_buf.resize(search_range);
      search_buf = heap_buf.data();
   }

   const size_t got = source.peek(search_buf, search_range, 0);

   if(got < PEM_HEADER.length()) {
      return false;
   }

   return std::search(search_buf, search_buf + got, PEM_HEADER.begin(), PEM_HEADER.end()) != search_buf + got;
}

namespace {

struct PEM_Object {
      std::string_view label;
      // Unset if the object has no end boundary
      std::optional<std::string_view> body;
};

/*
* Find the next PEM object in text, and remove everything up to its end from
* text. If the object has no end then only its header is removed, so that the
* search can resume with whatever follows it.
*/
std::optional<PEM_Object> next_object(std::string_view& text) {
   const std::string_view begin_prefix = "-----BEGIN ";
   const std::string_view dashes = "-----";
   const size_t max_label_length = 128;

   while(true) {
      const size_t begin = text.find(begin_prefix);
      if(begin == std::string_view::npos) {
         return std::nullopt;
      }
      text.remove_prefix(begin + begin_prefix.size());

      // Text which only starts like a boundary is skipped like any other text
      const size_t label_length = text.substr(0, max_label_length + dashes.size()).find(dashes);
      if(label_length == std::string_view::npos ||
         text.substr(0, label_length).find_first_of("\r\n") != std::string_view::npos) {
         continue;
      }

      PEM_Object object{text.substr(0, label_length), std::nullopt};
      text.remove_prefix(label_length + dashes.size());

      // The body may be anything, such as the Proc-Type and DEK-Info headers of
      // RFC 1421, except that an object must end before the next one begins
      const auto body = text.substr(0, text.find(begin_prefix));
      const std::string end_boundary = fmt("-----END {}-----", object.label);
      const size_t body_length = body.find(end_boundary);
      if(body_length != std::string_view::npos) {
         object.body = body.substr(0, body_length);
         text.remove_prefix(body_length + end_boundary.size());
      }
      return object;
   }
}

}  // namespace

void decode_bundle(std::string_view pem,
                   const std::vector<std::string>& labels,
                   bool skip_malformed,
                   const std::function<void(std::string_view label, std::span<const uint8_t> contents)>& fn) {
   while(const auto object = next_object(pem)) {
      std::optional<secure_vector<uint8_t>> contents;

      try {
         if(!object->body.has_value()) {
            throw Decoding_Error(fmt("PEM: {} object with no end", object->label));
         }
         if(std::find(labels.begin(), labels.end(), object->label) != labels.end()) {
            contents = decode_body(*object->body);
         }
      } catch(const Decoding_Error&) {
         if(!skip_malformed) {
            throw;
         }
      }

      // Called outside of the try, so that exceptions from fn are never skipped
      if(contents.has_value()) {
         fn(object->label, *contents);
      }
   }
}

std::pair<std::string, secure_vector<uint8_t>> decode_single(std::string_view pem,
                                                             const std::vector<std::string>& labels,
                                                             std::string_view source) {
   BOTAN_ARG_CHECK(!labels.empty(), "No PEM labels given");

   std::optional<std::pair<std::string, secure_vector<uint8_t>>> found;
   decode_bundle(pem, labels, false, [&](std::string_view label, std::span<const uint8_t> contents) {
      if(found.has_value()) {
         throw Decoding_Error(fmt("PEM: {} contains more than one {} object", source, labels.front()));
      }
      found.emplace(std::string(label), secure_vector<uint8_t>(contents.begin(), contents.end()));
   });

   if(!found.has_value()) {
      throw Decoding_Error(fmt("PEM: {} contains no {} object", source, labels.front()));
   }
   return std::move(*found);
}

std::pair<std::string, secure_vector<uint8_t>> decode_der_or_pem(std::span<const uint8_t> contents,
                                                                 const std::vector<std::string>& labels,
                                                                 std::string_view source) {
   // The DER encoding of every object read this way is a SEQUENCE, so starts with 0x30
   if(!contents.empty() && contents[0] == 0x30) {
      return {std::string(), secure_vector<uint8_t>(contents.begin(), contents.end())};
   }

   return decode_single({cast_uint8_ptr_to_char(contents.data()), contents.size()}, labels, source);
}

std::pair<std::string, secure_vector<uint8_t>> decode_file(std::string_view path,
                                                           const std::vector<std::string>& labels,
                                                           Encoding_Format format) {
   const auto contents = read_file_contents(path);
   const auto source = fmt("'{}'", path);

   switch(format) {
      case Encoding_Format::Der:
         return {std::string(), contents};
      case Encoding_Format::Pem:
         return decode_single({cast_uint8_ptr_to_char(contents.data()), contents.size()}, labels, source);
      case Encoding_Format::DerOrPem:
         return decode_der_or_pem(contents, labels, source);
   }

   BOTAN_ASSERT_UNREACHABLE();
}

}  // namespace Botan::PEM_Code
