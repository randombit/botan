/*
* X.509 Certificate Options
* (C) 1999-2007 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/x509self.h>

#include <botan/exceptn.h>
#include <chrono>

namespace Botan {

/*
* Set when the certificate should become valid
*/
void X509_Cert_Options::not_before(std::string_view time_string) {
   start = X509_Time(time_string);
}

/*
* Set when the certificate should expire
*/
void X509_Cert_Options::not_after(std::string_view time_string) {
   end = X509_Time(time_string);
}

/*
* Set key constraint information
*/
void X509_Cert_Options::add_constraints(Key_Constraints usage) {
   constraints = usage;
}

/*
* Set key constraint information
*/
void X509_Cert_Options::add_ex_constraint(const OID& oid) {
   ex_constraints.push_back(oid);
}

/*
* Set key constraint information
*/
void X509_Cert_Options::add_ex_constraint(std::string_view oid_str) {
   ex_constraints.push_back(OID::from_string(oid_str));
}

/*
* Mark this certificate for CA usage
*/
void X509_Cert_Options::CA_key(size_t limit) {
   is_CA = true;
   path_limit = limit;
}

void X509_Cert_Options::set_padding_scheme(std::string_view scheme) {
   padding_scheme = scheme;
}

/*
* Initialize the certificate options
*/
X509_Cert_Options::X509_Cert_Options(std::string_view initial_opts, uint32_t expiration_time) {
   const auto now = std::chrono::system_clock::now();

   start = X509_Time(now);
   end = X509_Time(now + std::chrono::seconds(expiration_time));

   if(initial_opts.empty()) {
      return;
   }

   // Fields are positional, so an empty field leaves that name unset
   std::string_view rest = initial_opts;
   for(std::string* field : {&common_name, &country, &organization, &org_unit}) {
      const auto slash = rest.find('/');
      *field = rest.substr(0, slash);
      if(slash == std::string_view::npos) {
         return;
      }
      rest.remove_prefix(slash + 1);
   }

   throw Invalid_Argument("X.509 cert options: Too many names");
}

}  // namespace Botan
