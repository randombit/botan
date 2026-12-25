/*
* SRP-6a (RFC 5054 compatible)
* (C) 2011,2012,2019,2020 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/srp6.h>

#include <botan/assert.h>
#include <botan/dl_group.h>
#include <botan/exceptn.h>
#include <botan/hash.h>
#include <botan/internal/big_rand.h>
#include <botan/internal/ct_utils.h>
#include <botan/internal/dl_element.h>
#include <botan/internal/fmt.h>
#include <botan/internal/mp_core.h>

namespace Botan {

namespace {

/*
* The hash function is a security parameter, and may well have been named by
* the peer (the client commonly learns the group and hash from the server).
*
* SRP6 needs k = H(N | g) to be nonzero, and u and x to be unpredictable. With
* a checksum or a short hash someone who does not know the verifier can search
* for a hash where k is zero, or simply enumerate x, and either defeats the
* protocol. So refuse such hashes outright.
*
* The bound is set so as to still allow SHA-1, which RFC 5054 specifies.
*/
std::unique_ptr<HashFunction> create_srp6_hash(std::string_view hash_id, const DL_Group& group) {
   constexpr size_t MinimumHashSecurityLevel = 60;

   auto hash_fn = HashFunction::create_or_throw(hash_id);

   if(hash_fn->security_level() < MinimumHashSecurityLevel) {
      throw Invalid_Argument(fmt("Hash function {} is too weak for use with SRP6", hash_fn->name()));
   }

   if(8 * hash_fn->output_length() >= group.p_bits()) {
      throw Invalid_Argument(fmt("Hash function {} too large for SRP6 with this group", hash_fn->name()));
   }

   return hash_fn;
}

BigInt hash_seq(HashFunction& hash_fn, size_t p_bytes, const BigInt& in1, const BigInt& in2) {
   hash_fn.update(in1.serialize(p_bytes));
   hash_fn.update(in2.serialize(p_bytes));

   return BigInt::from_bytes(hash_fn.final());
}

BigInt compute_x(HashFunction& hash_fn,
                 std::string_view identifier,
                 std::string_view password,
                 const std::vector<uint8_t>& salt) {
   hash_fn.update(identifier);
   hash_fn.update(":");
   hash_fn.update(password);

   secure_vector<uint8_t> inner_h = hash_fn.final();

   hash_fn.update(salt);
   hash_fn.update(inner_h);

   secure_vector<uint8_t> outer_h = hash_fn.final();

   return BigInt::from_bytes(outer_h);
}

}  // namespace

std::string srp6_group_identifier(const BigInt& N, const BigInt& g) {
   /*
   This function assumes that only one 'standard' SRP parameter set has
   been defined for a particular bitsize. As of this writing that is the case.
   */
   try {
      const std::string group_name = "modp/srp/" + std::to_string(N.bits());

      const auto group = DL_Group::from_name(group_name);

      if(group.get_p() == N && group.get_g() == g) {
         return group_name;
      }
   } catch(...) {}

   // If we didn't return, the group was unknown or did not match
   throw Invalid_Argument("Invalid or unknown SRP group parameters");
}

std::pair<BigInt, SymmetricKey> srp6_client_agree(std::string_view identifier,
                                                  std::string_view password,
                                                  std::string_view group_id,
                                                  std::string_view hash_id,
                                                  const std::vector<uint8_t>& salt,
                                                  const BigInt& B,
                                                  RandomNumberGenerator& rng) {
   const auto group = DL_Group::from_name(group_id);
   const size_t a_bits = group.exponent_bits();

   return srp6_client_agree(identifier, password, group, hash_id, salt, B, a_bits, rng);
}

std::pair<BigInt, SymmetricKey> srp6_client_agree(std::string_view identifier,
                                                  std::string_view password,
                                                  const DL_Group& group,
                                                  std::string_view hash_id,
                                                  const std::vector<uint8_t>& salt,
                                                  const BigInt& B,
                                                  const size_t a_bits,
                                                  RandomNumberGenerator& rng) {
   BOTAN_ARG_CHECK(a_bits <= group.p_bits(), "Invalid a_bits");

   const BigInt& g = group.get_g();
   const BigInt& p = group.get_p();

   const size_t p_bytes = group.p_bytes();

   if(B <= 0 || B >= p) {
      throw Decoding_Error("Invalid SRP parameter from server");
   }

   auto hash_fn = create_srp6_hash(hash_id, group);

   const BigInt k = hash_seq(*hash_fn, p_bytes, p, g);
   BOTAN_ASSERT_NOMSG(!k.is_zero());

   const BigInt a = random_bigint_of_length(rng, a_bits);
   CT::poison(a);

   const BigInt A = DL_Element::g_pow(group, a, a_bits).to_bigint();
   CT::unpoison(A);

   const BigInt u = hash_seq(*hash_fn, p_bytes, A, B);
   BOTAN_ASSERT_NOMSG(!u.is_zero());

   const BigInt x = compute_x(*hash_fn, identifier, password, salt);
   CT::poison(x);

   const auto g_x_p = DL_Element::g_pow(group, x, hash_fn->output_length() * 8);

   const auto B_k_g_x_p = DL_Element::from_bigint(group, B) - DL_Element::from_bigint(group, k) * g_x_p;

   // a + u*x, with lengths that depend only on the sizes of the inputs, not on their values
   secure_vector<word> a_ux_words(std::max(a.size(), u.size() + x.size()) + 1);
   bigint_mul(
      a_ux_words.data(), a_ux_words.size(), u._data(), u.size(), u.size(), x._data(), x.size(), x.size(), nullptr, 0);
   const word carry = bigint_add2(a_ux_words.data(), a_ux_words.size(), a._data(), a.size());
   BOTAN_ASSERT_NOMSG(CT::driveby_unpoison(carry == 0));
   const BigInt a_ux = BigInt::_from_words(a_ux_words);

   // a < 2^a_bits and u*x < 2^(2H) where H is the hash output bits, so
   // a + u*x < 2^(max(a_bits, 2H) + 1).
   const size_t max_aux_bits = std::max<size_t>(a_bits, 2 * 8 * hash_fn->output_length()) + 1;
   BOTAN_ASSERT_NOMSG(max_aux_bits >= a_ux.bits());

   const auto S = B_k_g_x_p.pow(a_ux, max_aux_bits);

   // Any further secret handling of the output is up to the caller
   CT::unpoison_all(a, x, S);

   const SymmetricKey Sk(S.serialize<secure_vector<uint8_t>>());

   return std::make_pair(A, Sk);
}

BigInt srp6_generate_verifier(std::string_view identifier,
                              std::string_view password,
                              const std::vector<uint8_t>& salt,
                              std::string_view group_id,
                              std::string_view hash_id) {
   const auto group = DL_Group::from_name(group_id);
   return srp6_generate_verifier(identifier, password, salt, group, hash_id);
}

BigInt srp6_generate_verifier(std::string_view identifier,
                              std::string_view password,
                              const std::vector<uint8_t>& salt,
                              const DL_Group& group,
                              std::string_view hash_id) {
   auto hash_fn = create_srp6_hash(hash_id, group);

   const BigInt x = compute_x(*hash_fn, identifier, password, salt);
   const auto scope = CT::scoped_poison(x);
   return CT::driveby_unpoison(DL_Element::g_pow(group, x, hash_fn->output_length() * 8).to_bigint());
}

BigInt SRP6_Server_Session::step1(const BigInt& v,
                                  std::string_view group_id,
                                  std::string_view hash_id,
                                  RandomNumberGenerator& rng) {
   const auto group = DL_Group::from_name(group_id);
   const size_t b_bits = group.exponent_bits();
   return this->step1(v, group, hash_id, b_bits, rng);
}

BigInt SRP6_Server_Session::step1(
   const BigInt& v, const DL_Group& group, std::string_view hash_id, size_t b_bits, RandomNumberGenerator& rng) {
   if(v.signum() <= 0 || v >= group.get_p()) {
      throw Invalid_Argument("SRP6_Server_Session: invalid verifier");
   }

   BOTAN_ARG_CHECK(b_bits >= 160 && b_bits <= group.p_bits(), "Invalid b_bits");

   BOTAN_STATE_CHECK(!m_group);
   m_group = std::make_unique<DL_Group>(group);
   m_b_bits = b_bits;

   const BigInt& g = m_group->get_g();
   const BigInt& p = m_group->get_p();

   m_v = v;
   m_b = random_bigint_of_length(rng, m_b_bits);
   m_hash_id = hash_id;

   auto hash_fn = create_srp6_hash(hash_id, *m_group);

   const BigInt k = hash_seq(*hash_fn, m_group->p_bytes(), p, g);
   BOTAN_ASSERT_NOMSG(!k.is_zero());

   const auto v_e = DL_Element::from_bigint(*m_group, m_v);
   const auto scope = CT::scoped_poison(v_e, m_b);
   m_B = (DL_Element::from_bigint(*m_group, k) * v_e + DL_Element::g_pow(*m_group, m_b, b_bits)).to_bigint();
   CT::unpoison(m_B);

   return m_B;
}

SymmetricKey SRP6_Server_Session::step2(const BigInt& A) {
   BOTAN_STATE_CHECK(m_group);

   if(A <= 0 || A >= m_group->get_p()) {
      throw Decoding_Error("Invalid SRP parameter from client");
   }

   auto hash_fn = create_srp6_hash(m_hash_id, *m_group);

   const BigInt u = hash_seq(*hash_fn, m_group->p_bytes(), A, m_B);
   BOTAN_ASSERT_NOMSG(!u.is_zero());

   const auto v_e = DL_Element::from_bigint(*m_group, m_v);
   const auto scope = CT::scoped_poison(v_e, m_b);

   // The maximum length of u is fixed based on the chosen hash function
   const size_t u_bits = hash_fn->output_length() * 8;
   const auto vup = v_e.pow(u, u_bits);

   // The size of b is chosen by either a formula or the application; either way it is public
   const auto S = (DL_Element::from_bigint(*m_group, A) * vup).pow(m_b, m_b_bits);

   // Any further secret handling of the output is up to the caller
   CT::unpoison(S);

   return SymmetricKey(S.serialize<secure_vector<uint8_t>>());
}

}  // namespace Botan
