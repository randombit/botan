/*
* OpenPGP S2K
* (C) 1999-2007,2017 Jack Lloyd
* (C) 2018 Ribose Inc
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/pgp_s2k.h>

#include <botan/exceptn.h>
#include <botan/mem_ops.h>
#include <botan/internal/fmt.h>
#include <botan/internal/int_utils.h>
#include <botan/internal/mem_utils.h>
#include <botan/internal/time_utils.h>
#include <algorithm>
#include <array>

namespace Botan {

namespace {

void pgp_s2k(HashFunction& hash,
             std::span<uint8_t> output,
             std::string_view password,
             std::span<const uint8_t> salt,
             size_t iterations) {
   if(iterations > 1 && salt.empty()) {
      throw Invalid_Argument("OpenPGP S2K requires a salt in iterated mode");
   }

   const size_t input_len = add_or_throw(salt.size(), password.size(), "OpenPGP S2K salt and password are too large");
   secure_vector<uint8_t> input_buf(input_len);
   copy_mem(std::span(input_buf).first(salt.size()), salt);
   copy_mem(std::span(input_buf).subspan(salt.size()), as_span_of_bytes(password));

   secure_vector<uint8_t> hash_buf(hash.output_length());

   size_t pass = 0;
   size_t generated = 0;

   while(generated != output.size()) {
      const size_t output_this_pass = std::min(hash_buf.size(), output.size() - generated);

      // Preload some number of zero bytes (empty first iteration)
      std::vector<uint8_t> zero_padding(pass);
      hash.update(zero_padding);

      // The input is always fully processed even if iterations is very small
      if(!input_buf.empty()) {
         size_t left = std::max(iterations, input_buf.size());
         while(left > 0) {
            const size_t input_to_take = std::min(left, input_buf.size());
            hash.update(input_buf.data(), input_to_take);
            left -= input_to_take;
         }
      }

      hash.final(hash_buf.data());
      copy_mem(output.subspan(generated, output_this_pass), std::span(hash_buf).first(output_this_pass));
      generated += output_this_pass;
      ++pass;
   }
}

}  // namespace

size_t OpenPGP_S2K::pbkdf(uint8_t output_buf[],
                          size_t output_len,
                          std::string_view password,
                          const uint8_t salt[],
                          size_t salt_len,
                          size_t iterations,
                          std::chrono::milliseconds desired_msec) const {
   if(iterations == 0) {
      const RFC4880_S2K_Family s2k_params(m_hash->new_object());
      iterations = s2k_params.tune_params(output_len, desired_msec.count(), {}, 10)->iterations();
   }

   pgp_s2k(*m_hash, {output_buf, output_len}, password, {salt, salt_len}, iterations);

   return iterations;
}

std::string RFC4880_S2K_Family::name() const {
   return fmt("OpenPGP-S2K({})", m_hash->name());
}

std::unique_ptr<PasswordHash> RFC4880_S2K_Family::tune_params(size_t output_len,
                                                              uint64_t desired_msec,
                                                              std::optional<size_t> /*max_memory*/,
                                                              uint64_t tuning_msec) const {
   // Benchmark the real S2K, since hashing the salt and password in small
   // pieces has a large per-call cost that bulk hashing would not reflect
   constexpr size_t tuning_iterations = 1024 * 1024;
   constexpr std::string_view tuning_password = "password";
   const std::array<uint8_t, 8> tuning_salt{};

   auto tuning_hash = m_hash->new_object();
   std::vector<uint8_t> tuning_out(tuning_hash->output_length());

   const uint64_t measured_nsec = measure_cost(
      tuning_msec, [&]() { pgp_s2k(*tuning_hash, tuning_out, tuning_password, tuning_salt, tuning_iterations); });

   const double hash_bytes_per_second = (tuning_iterations * 1000000000.0) / measured_nsec;
   const uint64_t desired_nsec = desired_msec * 1000000;

   const size_t hash_size = m_hash->output_length();
   const size_t blocks_required = std::max<size_t>(1, (output_len / hash_size) + (output_len % hash_size != 0 ? 1 : 0));

   const double bytes_to_be_hashed = (hash_bytes_per_second * (desired_nsec / 1000000000.0)) / blocks_required;
   const size_t iterations = RFC4880_round_iterations(static_cast<size_t>(bytes_to_be_hashed));

   return std::make_unique<RFC4880_S2K>(m_hash->new_object(), iterations);
}

std::unique_ptr<PasswordHash> RFC4880_S2K_Family::from_params(size_t iterations,
                                                              size_t /*unused*/,
                                                              size_t /*unused*/) const {
   return std::make_unique<RFC4880_S2K>(m_hash->new_object(), iterations);
}

std::unique_ptr<PasswordHash> RFC4880_S2K_Family::default_params() const {
   return std::make_unique<RFC4880_S2K>(m_hash->new_object(), 50331648);
}

std::unique_ptr<PasswordHash> RFC4880_S2K_Family::from_iterations(size_t iterations) const {
   return std::make_unique<RFC4880_S2K>(m_hash->new_object(), iterations);
}

RFC4880_S2K::RFC4880_S2K(std::unique_ptr<HashFunction> hash, size_t iterations) :
      m_hash(std::move(hash)), m_iterations(iterations) {}

std::string RFC4880_S2K::to_string() const {
   return fmt("OpenPGP-S2K({},{})", m_hash->name(), m_iterations);
}

void RFC4880_S2K::perform_hash(std::span<uint8_t> out,
                               std::string_view password,
                               std::span<const uint8_t> salt,
                               std::span<const uint8_t> /*associated_data*/,
                               std::span<const uint8_t> /*key*/) const {
   pgp_s2k(*m_hash, out, password, salt, m_iterations);
}

}  // namespace Botan
