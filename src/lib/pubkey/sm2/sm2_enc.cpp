/*
* SM2 Encryption
* (C) 2017 Ribose Inc
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/sm2.h>

#include <botan/ber_dec.h>
#include <botan/der_enc.h>
#include <botan/ec_group.h>
#include <botan/hash.h>
#include <botan/kdf.h>
#include <botan/mem_ops.h>
#include <botan/pk_ops.h>
#include <botan/pk_options_readers.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/fmt.h>
#include <botan/internal/pk_options_impl.h>

namespace Botan {

namespace {

class SM2_Encryption_Operation final : public PK_Ops::Encryption {
   public:
      SM2_Encryption_Operation(const SM2_Encryption_PublicKey& key, std::string_view kdf_hash) :
            m_group(key.domain()), m_peer(key.public_ec_point()) {
         if(m_group.has_cofactor()) {
            throw Not_Implemented("SM2 does not support curves with cofactors");
         }
         m_hash = create_collision_resistant_hash(kdf_hash);
         m_kdf = KDF::create_or_throw(fmt("KDF2({})", kdf_hash));
      }

      size_t max_input_bits() const override {
         // This is arbitrary, but assumes SM2 is used for key encapsulation
         return 512;
      }

      size_t ciphertext_length(size_t ptext_len) const override {
         const size_t elem_size = m_group.get_order_bytes();
         const size_t der_overhead = 16;

         return der_overhead + 2 * elem_size + m_hash->output_length() + ptext_len;
      }

      std::vector<uint8_t> encrypt(std::span<const uint8_t> msg, RandomNumberGenerator& rng) override {
         const auto scope = CT::scoped_poison(msg);

         for(;;) {
            const auto k = EC_Scalar::random(m_group, rng);
            CT::poison(k);

            const EC_AffinePoint C1 = EC_AffinePoint::g_mul(k, rng);
            CT::unpoison(C1);

            const EC_AffinePoint kPB = m_peer.mul(k, rng);

            const auto x2_bytes = kPB.x_bytes();
            const auto y2_bytes = kPB.y_bytes();

            secure_vector<uint8_t> kdf_input;
            kdf_input += x2_bytes;
            kdf_input += y2_bytes;

            const auto kdf_output = m_kdf->derive_key(msg.size(), kdf_input);

            /*
            * According to GB/T 32918.4-2016 section 6.1 we must retry if the
            * KDF output is the all-zero string.
            */
            if(!msg.empty() && CT::all_zeros(kdf_output.data(), kdf_output.size()).as_bool()) {
               continue;
            }

            std::vector<uint8_t> masked_msg(msg.size());
            xor_buf(masked_msg, msg, kdf_output);

            m_hash->update(x2_bytes);
            m_hash->update(msg);
            m_hash->update(y2_bytes);
            const auto C3 = m_hash->final<std::vector<uint8_t>>();

            CT::unpoison_all(masked_msg, C3);

            std::vector<uint8_t> ctext;
            DER_Encoder(ctext)
               .start_sequence()
               .encode(BigInt(C1.x_bytes()))
               .encode(BigInt(C1.y_bytes()))
               .encode(C3, ASN1_Type::OctetString)
               .encode(masked_msg, ASN1_Type::OctetString)
               .end_cons();

            return ctext;
         }
      }

   private:
      const EC_Group m_group;
      const EC_AffinePoint m_peer;
      std::unique_ptr<HashFunction> m_hash;
      std::unique_ptr<KDF> m_kdf;
};

class SM2_Decryption_Operation final : public PK_Ops::Decryption {
   public:
      SM2_Decryption_Operation(const SM2_Encryption_PrivateKey& key,
                               RandomNumberGenerator& rng,
                               std::string_view kdf_hash) :
            m_group(key.domain()), m_x(key._private_key()), m_rng(rng) {
         m_hash = create_collision_resistant_hash(kdf_hash);

         const std::string kdf_name = fmt("KDF2({})", kdf_hash);
         m_kdf = KDF::create_or_throw(kdf_name);
      }

      size_t plaintext_length(size_t ptext_len) const override {
         /*
         * This ignores the DER encoding and so overestimates the
         * plaintext length by 12 bytes or so
         */
         const size_t elem_size = m_group.get_order_bytes();

         if(ptext_len < 2 * elem_size + m_hash->output_length()) {
            return 0;
         }

         return ptext_len - (2 * elem_size + m_hash->output_length());
      }

      size_t ciphertext_length(size_t ptext_len) const override {
         const size_t elem_size = m_group.get_order_bytes();
         const size_t der_overhead = 16;

         return der_overhead + 2 * elem_size + m_hash->output_length() + ptext_len;
      }

      size_t decrypt(uint8_t& valid_mask, std::span<uint8_t> ptext, std::span<const uint8_t> ctext) override {
         const size_t p_bytes = m_group.get_p_bytes();

         valid_mask = 0x00;

         // Too short to be valid - no timing problem from early return
         if(ctext.size() < 1 + p_bytes * 2 + m_hash->output_length()) {
            return 0;
         }

         BigInt x1;
         BigInt y1;
         secure_vector<uint8_t> C3;
         secure_vector<uint8_t> masked_msg;

         BER_Decoder(ctext, BER_Decoder::Limits::DER())
            .start_sequence()
            .decode(x1)
            .decode(y1)
            .decode(C3, ASN1_Type::OctetString)
            .decode(masked_msg, ASN1_Type::OctetString)
            .end_cons()
            .verify_end();

         // Wrong length so certainly invalid, reject immediately
         if(C3.size() != m_hash->output_length()) {
            return 0;
         }

         // Longer than any output of encryption (see plaintext_length), so also invalid
         if(masked_msg.size() > ptext.size()) {
            return 0;
         }

         auto C1 = EC_AffinePoint::from_bigint_xy(m_group, x1, y1);

         // Here C1 is publicly invalid, so no problem with early return:
         if(!C1) {
            return 0;
         }

         const auto scope = CT::scoped_poison(m_x);

         const auto dbC1 = C1->mul(m_x, m_rng);
         const auto x2_bytes = dbC1.x_bytes();
         const auto y2_bytes = dbC1.y_bytes();

         const auto kdf_output = m_kdf->derive_key(masked_msg.size(), dbC1.xy_bytes());

         /*
         * GB/T 32918.4-2016 section 7.1 requires we reject a message which
         * results in a KDF output which is the all-zero string.
         */
         const auto kdf_nonzero =
            masked_msg.empty() ? CT::Mask<uint8_t>::set() : ~CT::all_zeros(kdf_output.data(), kdf_output.size());

         xor_buf(masked_msg.data(), kdf_output.data(), kdf_output.size());

         m_hash->update(x2_bytes);
         m_hash->update(masked_msg);
         m_hash->update(y2_bytes);
         const auto u = m_hash->final();

         const auto mac_ok = CT::is_equal<uint8_t>(u, C3) & kdf_nonzero;
         valid_mask = mac_ok.if_set_return(0xFF);

         // Zero the plaintext if the MAC check failed
         (~mac_ok).if_set_zero_out(masked_msg.data(), masked_msg.size());
         copy_mem(ptext.first(masked_msg.size()), masked_msg);
         return CT::Mask<size_t>::expand(mac_ok).if_set_return(masked_msg.size());
      }

   private:
      const EC_Group m_group;
      const EC_Scalar m_x;
      RandomNumberGenerator& m_rng;
      std::unique_ptr<HashFunction> m_hash;
      std::unique_ptr<KDF> m_kdf;
};

}  // namespace

std::unique_ptr<PK_Ops::Encryption> SM2_PublicKey::_create_encryption_op(
   RandomNumberGenerator& rng, const PK_Encryption_Options_Reader& options) const {
   BOTAN_UNUSED(rng);

   require_software_provider(options, algo_name());

   // SM3 is the only hash specified for use with SM2, so it is the default
   return std::make_unique<SM2_Encryption_Operation>(*this, options.hash_function().value_or("SM3"));
}

std::unique_ptr<PK_Ops::Decryption> SM2_PrivateKey::_create_decryption_op(
   RandomNumberGenerator& rng, const PK_Encryption_Options_Reader& options) const {
   require_software_provider(options, algo_name());

   return std::make_unique<SM2_Decryption_Operation>(*this, rng, options.hash_function().value_or("SM3"));
}

}  // namespace Botan
