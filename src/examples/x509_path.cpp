#include <botan/certstor_system.h>
#include <botan/x509cert.h>
#include <botan/x509path.h>

int main() {
   // Create a certificate store and add a locally trusted CA certificate
   Botan::Certificate_Store_In_Memory customStore;
   customStore.add_certificate(Botan::X509_Certificate::parse_file("root.crt"));

   // Additionally trust all system-specific CA certificates
   Botan::System_Certificate_Store systemStore;
   const std::vector<Botan::Certificate_Store*> trusted_roots{&customStore, &systemStore};

   // Load the end entity certificate and two untrusted intermediate CAs from file
   std::vector<Botan::X509_Certificate> end_certs;
   end_certs.emplace_back(
      Botan::X509_Certificate::parse_file("ee.crt"));  // The end-entity certificate, must come first
   end_certs.emplace_back(Botan::X509_Certificate::parse_file("int2.crt"));  // intermediate 2
   end_certs.emplace_back(Botan::X509_Certificate::parse_file("int1.crt"));  // intermediate 1

   // Optional: Customize the validation policy; any option not set keeps its default.
   // Here CA keys must provide 128 bit security, except that 2048 bit RSA is still accepted.
   const auto restrictions =
      Botan::Path_Validation_Options().with_minimum_key_strength(128).with_accepted_key_algorithm("RSA", 2048);

   // Optional: Specify usage type, compared against the key usage in end_certs[0]
   const Botan::Usage_Type usage = Botan::Usage_Type::UNSPECIFIED;

   // Optional: Specify hostname, if not empty, compared against the DNS name in end_certs[0]
   const std::string hostname;

   const Botan::Path_Validation_Result validationResult =
      Botan::x509_path_validate(end_certs, restrictions, trusted_roots, hostname, usage);

   if(!validationResult.successful_validation()) {
      // call validationResult.result() to get the overall status code
      return -1;
   }

   return 0;  // Verification succeeded
}
