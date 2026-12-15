/*
* Discrete Logarithm Parameters
* (C) 1999-2008,2015,2018 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/dl_group.h>

#include <botan/ber_dec.h>
#include <botan/der_enc.h>
#include <botan/mutex.h>
#include <botan/numthry.h>
#include <botan/pem.h>
#include <botan/internal/barrett.h>
#include <botan/internal/divide.h>
#include <botan/internal/dl_group_data.h>
#include <botan/internal/fmt.h>
#include <botan/internal/mod_inv.h>
#include <botan/internal/monty.h>
#include <botan/internal/monty_exp.h>
#include <botan/internal/primality.h>
#include <botan/internal/workfactor.h>
#include <algorithm>
#include <string_view>

namespace Botan {

namespace {

void check_dl_group_params(const BigInt& p, const BigInt& g) {
   if(p.signum() <= 0 || p.is_even() || p.bits() < 3 || p.bits() > 16384) {
      throw Decoding_Error("Invalid DL group prime");
   }
   if(g.signum() <= 0 || g < 2 || g >= p) {
      throw Decoding_Error("Invalid DL group generator");
   }
}

// Compute x*y mod p as a Montgomery multiplication followed by a multiplication by R^2
BigInt mul_mod(const Montgomery_Params& monty, const BigInt& x, const BigInt& y) {
   const auto& p = monty.p();
   BOTAN_ARG_CHECK(x.signum() >= 0 && x.is_less_than(p), "Invalid x param for modular multiply");
   BOTAN_ARG_CHECK(y.signum() >= 0 && y.is_less_than(p), "Invalid y param for modular multiply");
   secure_vector<word> ws;
   BigInt xy_r;
   monty.mul(xy_r, x, y, ws);
   BigInt z;
   monty.mul(z, xy_r, monty.R2(), ws);
   return z;
}

BigInt sqr_mod(const Montgomery_Params& monty, const BigInt& x) {
   const auto& p = monty.p();
   BOTAN_ARG_CHECK(x.signum() >= 0 && x.is_less_than(p), "Invalid x param for modular square");
   secure_vector<word> ws;
   BigInt x2_r;
   monty.sqr(x2_r, x, ws);
   BigInt z;
   monty.mul(z, x2_r, monty.R2(), ws);
   return z;
}

// For multiply_mod_q and square_mod_q when q has no Montgomery parameters
BigInt mul_mod_ct_modulo(const BigInt& m, const BigInt& x, const BigInt& y) {
   BOTAN_ARG_CHECK(x.signum() >= 0 && x.is_less_than(m), "Invalid x param for modular multiply");
   BOTAN_ARG_CHECK(y.signum() >= 0 && y.is_less_than(m), "Invalid y param for modular multiply");
   return ct_modulo(x * y, m);
}

// TODO(DSA) remove this once DSA is removed
std::optional<Montgomery_Params> dsa_monty_params_q(const BigInt& q, const Barrett_Reduction& mod_q) {
   // Only DSA needs fast arithmetic modulo q, and it requires q of at most 256 bits
   if(q.bits() <= 256) {
      return Montgomery_Params(q, mod_q);
   } else {
      return std::nullopt;
   }
}

void check_dl_group_params(const BigInt& p, const BigInt& q, const BigInt& g) {
   check_dl_group_params(p, g);
   if(q < 3 || q.is_even() || q.bits() >= p.bits()) {
      throw Decoding_Error("Invalid DL group subgroup order");
   }
}

std::optional<BigInt> inverse_of_g(const BigInt& p, const BigInt& g) {
   if(g == 2) {
      // p is odd and 2 * (p+1)/2 = p+1 = 1 mod p
      return (p + 1) >> 1;
   }
   return std::nullopt;
}

std::shared_ptr<const Montgomery_Exponentiation_State> monty_precompute_g(const Montgomery_Params& params,
                                                                          const BigInt& g) {
   // Most standardized groups use g = 2, which has a faster exponentiation
   if(g == 2) {
      return monty_precompute_base2(params);
   } else {
      return monty_precompute(params, g, /*window bits=*/4);
   }
}

}  // namespace

//static
std::shared_ptr<DL_Group_Data> DL_Group_Data::create(const BigInt& p,
                                                     const BigInt& q,
                                                     const BigInt& g,
                                                     DL_Group_Source source) {
   check_dl_group_params(p, q, g);
   return std::make_shared<DL_Group_Data>(p, q, g, source);
}

//static
std::shared_ptr<DL_Group_Data> DL_Group_Data::create(const BigInt& p, const BigInt& g, DL_Group_Source source) {
   check_dl_group_params(p, g);
   return std::make_shared<DL_Group_Data>(p, g, source);
}

DL_Group_Data::DL_Group_Data(const BigInt& p, const BigInt& q, const BigInt& g, DL_Group_Source source) :
      m_p(p),
      m_q(q),
      m_g(g),
      m_g_inv(inverse_of_g(m_p, m_g)),
      m_mod_p(Barrett_Reduction::for_public_modulus(p)),
      m_mod_q(Barrett_Reduction::for_public_modulus(q)),
      m_monty_params(m_p, m_mod_p),
      m_monty_q(dsa_monty_params_q(m_q, *m_mod_q)),
      m_p_bits(p.bits()),
      m_q_bits(q.bits()),
      // For DL crypto in a prime-order subgroup, security is bounded by
      // both the NFS cost in Z_p* and Pollard rho in the q-order subgroup.
      m_estimated_strength(std::min(dl_work_factor(m_p_bits), m_q_bits / 2)),
      m_exponent_bits(dl_exponent_size(m_p_bits)),
      m_source(source) {}

DL_Group_Data::DL_Group_Data(const BigInt& p, const BigInt& g, DL_Group_Source source) :
      m_p(p),
      m_g(g),
      m_g_inv(inverse_of_g(m_p, m_g)),
      m_mod_p(Barrett_Reduction::for_public_modulus(p)),
      m_monty_params(m_p, m_mod_p),
      m_p_bits(p.bits()),
      m_q_bits(0),
      m_estimated_strength(dl_work_factor(m_p_bits)),
      m_exponent_bits(dl_exponent_size(m_p_bits)),
      m_source(source) {}

const Montgomery_Exponentiation_State& DL_Group_Data::monty_g() const {
   const lock_guard_type<mutex_type> lock(m_monty_mutex);
   if(!m_monty) {
      m_monty = monty_precompute_g(m_monty_params, m_g);
   }
   return *m_monty;
}

Montgomery_Int DL_Group_Data::monty_power_g_p(std::span<const word> k, size_t max_k_bits) const {
   return monty_execute(monty_g(), k, max_k_bits);
}

BigInt DL_Group_Data::power_g_p(const BigInt& k, size_t max_k_bits) const {
   return monty_execute(monty_g(), k, max_k_bits).value();
}

BigInt DL_Group_Data::power_g_p_vartime(const BigInt& k) const {
   return monty_execute_vartime(monty_g(), k).value();
}

BigInt DL_Group_Data::power_b_p(const BigInt& b, const BigInt& k, size_t max_k_bits) const {
   return monty_exp(m_monty_params, b, k, max_k_bits).value();
}

BigInt DL_Group_Data::power_b_p_vartime(const BigInt& b, const BigInt& k) const {
   return monty_exp_vartime(m_monty_params, b, k).value();
}

void DL_Group_Data::assert_q_is_set(std::string_view function) const {
   if(!q_is_set()) {
      throw Invalid_State(fmt("DL_Group::{}: q is not set for this group", function));
   }
}

//static
std::shared_ptr<DL_Group_Data> DL_Group::DER_decode_DL_group(const std::span<const uint8_t> data,
                                                             DL_Group_Format format,
                                                             DL_Group_Source source) {
   BER_Decoder outer(data, BER_Decoder::Limits::DER());
   BER_Decoder inner = outer.start_sequence();
   outer.verify_end();

   if(format == DL_Group_Format::ANSI_X9_57) {
      /*
      This format is p, q, g with no additional data following
      */
      BigInt p;
      BigInt q;
      BigInt g;
      inner.decode(p).decode(q).decode(g).verify_end();
      return DL_Group_Data::create(p, q, g, source);
   } else if(format == DL_Group_Format::ANSI_X9_42) {
      /*
      This format is p, g, q with optional cofactor and seed following
      */
      BigInt p;
      BigInt g;
      BigInt q;
      std::optional<BigInt> j;
      inner.decode(p).decode(g).decode(q).decode_optional(j, ASN1_Type::Integer, ASN1_Class::Universal);

      // ValidationParms ::= SEQUENCE { seed BIT STRING, pgenCounter INTEGER }
      if(inner.more_items()) {
         ASN1_BitString seed;
         BigInt pgen_counter;
         inner.start_sequence().decode_bitstring(seed).decode(pgen_counter).end_cons();
      }

      inner.verify_end();

      // Bounds the sizes of p and q, which keeps the check of j below cheap
      auto group = DL_Group_Data::create(p, q, g, source);

      // RFC 3279 2.3.3: "j optionally specifies the value that satisfies the equation p=jq+1"
      if(j.has_value() && (j->bits() > p.bits() || *j * q + 1 != p)) {
         throw Decoding_Error("Invalid X9.42 DH parameters: p != jq+1");
      }

      return group;
   } else if(format == DL_Group_Format::PKCS_3) {
      /*
      This format is p, g followed by optional privateValueLength (recommended exponent size)
      */
      BigInt p;
      BigInt g;
      std::optional<BigInt> private_value_length;
      inner.decode(p).decode(g).decode_optional(private_value_length, ASN1_Type::Integer, ASN1_Class::Universal);
      inner.verify_end();
      return DL_Group_Data::create(p, g, source);
   } else {
      throw Invalid_Argument("Unknown DL_Group encoding");
   }
}

//static
std::shared_ptr<DL_Group_Data> DL_Group::load_DL_group_info(const char* p_str, const char* q_str, const char* g_str) {
   const BigInt p(p_str);
   const BigInt q(q_str);
   const BigInt g(g_str);

   if(q.is_zero()) {
      return DL_Group_Data::create(p, g, DL_Group_Source::Builtin);
   } else {
      return DL_Group_Data::create(p, q, g, DL_Group_Source::Builtin);
   }
}

//static
std::shared_ptr<DL_Group_Data> DL_Group::load_DL_group_info(const char* p_str, const char* g_str) {
   const BigInt p(p_str);
   const BigInt q = (p - 1) / 2;
   const BigInt g(g_str);

   return DL_Group_Data::create(p, q, g, DL_Group_Source::Builtin);
}

namespace {

DL_Group_Format pem_label_to_dl_format(std::string_view label) {
   if(label == "DH PARAMETERS") {
      return DL_Group_Format::PKCS_3;
   } else if(label == "DSA PARAMETERS") {
      return DL_Group_Format::ANSI_X9_57;
   } else if(label == "X942 DH PARAMETERS" || label == "X9.42 DH PARAMETERS") {
      return DL_Group_Format::ANSI_X9_42;
   } else {
      throw Decoding_Error(fmt("DL_Group: Unknown PEM label '{}'", label));
   }
}

}  // namespace

/*
* DL_Group Constructor
*/
DL_Group::DL_Group(std::string_view str) {
   // Either a name or a PEM block, try name first
   m_data = DL_group_info(str);

   if(m_data == nullptr) {
      try {
         std::string label;
         const std::vector<uint8_t> der = unlock(PEM_Code::decode(str, label));
         const DL_Group_Format format = pem_label_to_dl_format(label);

         m_data = DER_decode_DL_group(der, format, DL_Group_Source::ExternalSource);
      } catch(...) {}
   }

   if(m_data == nullptr) {
      throw Invalid_Argument(fmt("DL_Group: Unknown group '{}'", str));
   }
}

DL_Group DL_Group::from_name(std::string_view name) {
   const auto data = DL_group_info(name);

   if(!data) {
      throw Invalid_Argument(fmt("DL_Group: Unknown group '{}'", name));
   }

   return DL_Group(data);
}

//static
DL_Group DL_Group::from_PEM(std::string_view pem) {
   std::string label;
   const std::vector<uint8_t> ber = unlock(PEM_Code::decode(pem, label));
   const DL_Group_Format format = pem_label_to_dl_format(label);
   return DL_Group(ber, format);
}

namespace {

/*
* Create generator of the q-sized subgroup (DSA style generator)
*/
BigInt make_dsa_generator(const BigInt& p, const BigInt& q) {
   BigInt e;
   BigInt r;
   ct_divide(p - 1, q, e, r);

   if(e == 0 || r > 0) {
      throw Invalid_Argument("make_dsa_generator q does not divide p-1");
   }

   // TODO we compute these, then throw them away and recompute in DL_Group_Data
   const auto mod_p = Barrett_Reduction::for_public_modulus(p);
   const Montgomery_Params params(p, mod_p);

   for(size_t i = 0; i != PRIME_TABLE_SIZE; ++i) {
      BigInt g = monty_exp_vartime(params, BigInt::from_word(PRIMES[i]), e).value();
      if(g > 1) {
         return g;
      }
   }

   throw Internal_Error("DL_Group: Couldn't create a suitable generator");
}

}  // namespace

/*
* DL_Group Constructor
*/
DL_Group::DL_Group(RandomNumberGenerator& rng, PrimeType type, size_t pbits, size_t qbits) {
   if(pbits < 1024) {
      throw Invalid_Argument(fmt("DL_Group: requested prime size {} is too small", pbits));
   }

   if(qbits >= pbits) {
      throw Invalid_Argument(fmt("DL_Group: requested q size {} is too big for p {}", qbits, pbits));
   }

   if(type == Strong) {
      if(qbits != 0 && qbits != pbits - 1) {
         throw Invalid_Argument("Cannot create strong-prime DL_Group with specified q bits");
      }

      const BigInt p = random_safe_prime(rng, pbits);
      const BigInt q = (p - 1) / 2;

      /*
      Always choose a generator that is a quadratic residue mod p, this forces g
      to be a generator of the subgroup of size q.

      The safe prime is always generated with p == 7 (mod 8), so 2 is always a
      quadratic residue modulo p.
      */
      BOTAN_ASSERT_NOMSG(p % 8 == 7);
      const BigInt g = BigInt::from_word(2);

      BOTAN_DEBUG_ASSERT(jacobi(g, p) == 1);

      m_data = DL_Group_Data::create(p, q, g, DL_Group_Source::RandomlyGenerated);
   } else if(type == Prime_Subgroup) {
      if(qbits == 0) {
         qbits = dl_exponent_size(pbits);
      }

      const BigInt q = random_prime(rng, qbits);
      const BigInt q2 = q * 2;
      BigInt X;
      BigInt p;
      while(p.bits() != pbits || !is_prime_vartime(p, rng, 128, true)) {
         X.randomize(rng, pbits);
         // Variable time division is OK here since DH groups are public anyway
         p = X - (X % q2) + 1;
      }

      const BigInt g = make_dsa_generator(p, q);
      m_data = DL_Group_Data::create(p, q, g, DL_Group_Source::RandomlyGenerated);
   } else if(type == DSA_Kosherizer) {
      if(qbits == 0) {
         qbits = ((pbits <= 1024) ? 160 : 256);
      }

      BigInt p;
      BigInt q;
      generate_dsa_primes(rng, p, q, pbits, qbits);
      const BigInt g = make_dsa_generator(p, q);
      m_data = DL_Group_Data::create(p, q, g, DL_Group_Source::RandomlyGenerated);
   } else {
      throw Invalid_Argument("DL_Group unknown PrimeType");
   }
}

/*
* DL_Group Constructor
*/
DL_Group::DL_Group(RandomNumberGenerator& rng, const std::vector<uint8_t>& seed, size_t pbits, size_t qbits) {
   BigInt p;
   BigInt q;

   if(!generate_dsa_primes(rng, p, q, pbits, qbits, seed)) {
      throw Invalid_Argument("DL_Group: The seed given does not generate a DSA group");
   }

   const BigInt g = make_dsa_generator(p, q);

   m_data = DL_Group_Data::create(p, q, g, DL_Group_Source::RandomlyGenerated);
}

/*
* DL_Group Constructor
*/
DL_Group::DL_Group(const BigInt& p, const BigInt& g) {
   m_data = DL_Group_Data::create(p, g, DL_Group_Source::ExternalSource);
}

/*
* DL_Group Constructor
*/
DL_Group::DL_Group(const BigInt& p, const BigInt& q, const BigInt& g) {
   if(q.is_zero()) {
      m_data = DL_Group_Data::create(p, g, DL_Group_Source::ExternalSource);
   } else {
      m_data = DL_Group_Data::create(p, q, g, DL_Group_Source::ExternalSource);
   }
}

const DL_Group_Data& DL_Group::data() const {
   if(m_data) {
      return *m_data;
   }

   throw Invalid_State("DL_Group uninitialized");
}

const std::shared_ptr<const DL_Group_Data>& DL_Group::_data() const {
   if(m_data) {
      return m_data;
   }

   throw Invalid_State("DL_Group uninitialized");
}

bool DL_Group::verify_public_element(const BigInt& y) const {
   const BigInt& p = get_p();
   const BigInt& q = get_q();

   if(y <= 1 || y >= p - 1) {
      return false;
   }

   if(!q.is_zero()) {
      if(data().power_b_p_vartime(y, q) != 1) {
         return false;
      }
   }

   return true;
}

bool DL_Group::verify_private_element(const BigInt& x) const {
   const BigInt& p = get_p();
   const BigInt& q = get_q();

   if(x <= 1 || x >= p) {
      return false;
   }

   if(q > 0 && x >= q) {
      return false;
   }

   return true;
}

bool DL_Group::verify_element_pair(const BigInt& y, const BigInt& x) const {
   const BigInt& p = get_p();

   if(y <= 1 || y >= p || x <= 1 || x >= p) {
      return false;
   }

   if(y != this->power_g_p(x, x.bits())) {
      return false;
   }

   return true;
}

/*
* Verify the parameters
*/
bool DL_Group::verify_group(RandomNumberGenerator& rng, bool strong) const {
   const bool from_builtin = (source() == DL_Group_Source::Builtin);

   if(!strong && from_builtin) {
      return true;
   }

   const BigInt& p = get_p();
   const BigInt& q = get_q();
   const BigInt& g = get_g();

   if(g < 2 || p < 3 || q < 0) {
      return false;
   }

   const size_t test_prob = strong ? 128 : 12;
   const bool is_randomly_generated = (source() != DL_Group_Source::ExternalSource);

   if(!is_prime_vartime(p, rng, test_prob, is_randomly_generated)) {
      return false;
   }

   if(q != 0) {
      if((p - 1) % q != 0) {
         return false;
      }
      if(data().power_g_p_vartime(q) != 1) {
         return false;
      }
      if(!is_prime_vartime(q, rng, test_prob, is_randomly_generated)) {
         return false;
      }
   } else {
      if(!from_builtin && !is_randomly_generated) {
         // If we got this p,g from some unknown source, try to verify
         // that the group order is not too absurdly small.

         const size_t upper_bound = strong ? 1000 : 100;

         for(size_t i = 2; i != upper_bound; ++i) {
            if(data().power_g_p_vartime(BigInt::from_word(i)) == 1) {
               return false;
            }
         }
      }
   }

   return true;
}

/*
* Return the prime
*/
const BigInt& DL_Group::get_p() const {
   return data().p();
}

/*
* Return the generator
*/
const BigInt& DL_Group::get_g() const {
   return data().g();
}

/*
* Return the subgroup
*/
const BigInt& DL_Group::get_q() const {
   return data().q();
}

const Montgomery_Params& DL_Group::_monty_params_p() const {
   return data().monty_params_p();
}

bool DL_Group::has_q() const {
   return data().q_is_set();
}

size_t DL_Group::p_bits() const {
   return data().p_bits();
}

size_t DL_Group::p_bytes() const {
   return data().p_bytes();
}

size_t DL_Group::q_bits() const {
   data().assert_q_is_set("q_bits");
   return data().q_bits();
}

size_t DL_Group::q_bytes() const {
   data().assert_q_is_set("q_bytes");
   return data().q_bytes();
}

size_t DL_Group::estimated_strength() const {
   return data().estimated_strength();
}

size_t DL_Group::exponent_bits() const {
   return data().exponent_bits();
}

BigInt DL_Group::inverse_mod_p(const BigInt& x) const {
   // precompute??
   return inverse_mod_public_prime(x, get_p());
}

BigInt DL_Group::mod_p(const BigInt& x) const {
   return data().reducer_mod_p().reduce(x);
}

BigInt DL_Group::multiply_mod_p(const BigInt& x, const BigInt& y) const {
   return mul_mod(data().monty_params_p(), x, y);
}

const Barrett_Reduction& DL_Group::_reducer_mod_p() const {
   return data().reducer_mod_p();
}

BigInt DL_Group::inverse_mod_q(const BigInt& x) const {
   data().assert_q_is_set("inverse_mod_q");
   // precompute??
   return inverse_mod_public_prime(x, get_q());
}

BigInt DL_Group::mod_q(const BigInt& x) const {
   data().assert_q_is_set("mod_q");
   return data().reducer_mod_q().reduce(x);
}

BigInt DL_Group::multiply_mod_q(const BigInt& x, const BigInt& y) const {
   data().assert_q_is_set("multiply_mod_q");
   if(data().has_monty_params_q()) {
      return mul_mod(data().monty_params_q(), x, y);
   } else {
      return mul_mod_ct_modulo(get_q(), x, y);
   }
}

BigInt DL_Group::multiply_mod_q(const BigInt& x, const BigInt& y, const BigInt& z) const {
   data().assert_q_is_set("multiply_mod_q");
   return this->multiply_mod_q(this->multiply_mod_q(x, y), z);
}

BigInt DL_Group::square_mod_q(const BigInt& x) const {
   data().assert_q_is_set("square_mod_q");
   if(data().has_monty_params_q()) {
      return sqr_mod(data().monty_params_q(), x);
   } else {
      return mul_mod_ct_modulo(get_q(), x, x);
   }
}

BigInt DL_Group::multi_exponentiate(const BigInt& x, const BigInt& y, const BigInt& z) const {
   return monty_multi_exp(data().monty_params_p(), get_g(), x, y, z).value();
}

BigInt DL_Group::power_g_p(const BigInt& x) const {
   return power_g_p(x, x.bits());
}

BigInt DL_Group::power_g_p(const BigInt& x, size_t max_x_bits) const {
   return data().power_g_p(x, max_x_bits);
}

BigInt DL_Group::power_b_p(const BigInt& b, const BigInt& x) const {
   // This leaks information about x if x > p, but that is an exceptional case that
   // should not occur in normal usage
   return this->power_b_p(b, x, std::max(x.bits(), data().p_bits()));
}

BigInt DL_Group::power_b_p(const BigInt& b, const BigInt& x, size_t max_x_bits) const {
   return data().power_b_p(b, x, max_x_bits);
}

DL_Group_Source DL_Group::source() const {
   return data().source();
}

/*
* DER encode the parameters
*/
std::vector<uint8_t> DL_Group::DER_encode(DL_Group_Format format) const {
   if(get_q().is_zero() && (format != DL_Group_Format::PKCS_3)) {
      throw Encoding_Error("Cannot encode DL_Group in ANSI formats when q param is missing");
   }

   std::vector<uint8_t> output;
   DER_Encoder der(output);

   if(format == DL_Group_Format::ANSI_X9_57) {
      der.start_sequence().encode(get_p()).encode(get_q()).encode(get_g()).end_cons();
   } else if(format == DL_Group_Format::ANSI_X9_42) {
      der.start_sequence().encode(get_p()).encode(get_g()).encode(get_q()).end_cons();
   } else if(format == DL_Group_Format::PKCS_3) {
      der.start_sequence().encode(get_p()).encode(get_g()).end_cons();
   } else {
      throw Invalid_Argument("Unknown DL_Group encoding");
   }

   return output;
}

/*
* PEM encode the parameters
*/
std::string DL_Group::PEM_encode(DL_Group_Format format) const {
   const std::vector<uint8_t> encoding = DER_encode(format);

   if(format == DL_Group_Format::PKCS_3) {
      return PEM_Code::encode(encoding, "DH PARAMETERS");
   } else if(format == DL_Group_Format::ANSI_X9_57) {
      return PEM_Code::encode(encoding, "DSA PARAMETERS");
   } else if(format == DL_Group_Format::ANSI_X9_42) {
      return PEM_Code::encode(encoding, "X9.42 DH PARAMETERS");
   } else {
      throw Invalid_Argument("Unknown DL_Group encoding");
   }
}

DL_Group::DL_Group(std::span<const uint8_t> der, DL_Group_Format format) {
   m_data = DER_decode_DL_group(der, format, DL_Group_Source::ExternalSource);
}

}  // namespace Botan
