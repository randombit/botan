/*
* (C) 2010,2014,2015,2018 Jack Lloyd
* (C) 2017 René Korthaus, Rohde & Schwarz Cybersecurity
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "cli.h"
#include <algorithm>
#include <memory>
#include <span>

#if defined(BOTAN_HAS_X509_CERTIFICATES) && defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)

   #include <botan/ber_dec.h>
   #include <botan/certstor.h>
   #include <botan/data_src.h>
   #include <botan/pk_keys.h>
   #include <botan/pkcs8.h>
   #include <botan/pkix_enums.h>
   #include <botan/pkix_types.h>
   #include <botan/x509_ca.h>
   #include <botan/x509_ext.h>
   #include <botan/x509_key.h>
   #include <botan/x509cert.h>
   #include <botan/x509path.h>
   #include <botan/x509self.h>

   #if defined(BOTAN_HAS_OCSP)
      #include <botan/ocsp.h>
   #endif

   #if defined(BOTAN_HAS_CERTSTOR_SYSTEM)
      #include <botan/certstor_system.h>
   #endif

   #include <fstream>

namespace Botan_CLI {

namespace {

std::unique_ptr<Botan::Private_Key> load_private_key(const std::string& key_file, const std::string& passphrase) {
   Botan::DataSource_Stream key_stream(key_file);
   auto key = Botan::PKCS8::load_key(key_stream, passphrase);

   if(!key) {
      throw CLI_Error("Failed to load key from " + key_file);
   }

   return key;
}

/*
* All of the certificates in a file, either PEM or a sequence of DER certificates
*/
std::vector<Botan::X509_Certificate> parse_certificates(std::span<const uint8_t> data) {
   if(!data.empty() && data[0] == 0x30) {
      std::vector<Botan::X509_Certificate> certs;
      Botan::BER_Decoder dec(data, Botan::BER_Decoder::Limits::DER());
      while(dec.more_items()) {
         Botan::X509_Certificate cert;
         dec.decode(cert);
         certs.push_back(std::move(cert));
      }
      return certs;
   }

   return Botan::X509_Certificate::parse_pem_bundle(std::string(data.begin(), data.end()));
}

void update_stateful_private_key(const Botan::Private_Key& key,
                                 Botan::RandomNumberGenerator& rng,
                                 const std::string& key_file,
                                 const std::string& pass) {
   if(!key.stateful_operation()) {
      return;
   }

   const std::string updated_key =
      pass.empty() ? Botan::PKCS8::PEM_encode(key) : Botan::PKCS8::PEM_encode(key, rng, pass);
   Command::replace_file_contents(key_file, updated_key, true);
}

   #if defined(BOTAN_HAS_CERTSTOR_SYSTEM)

class Trust_Root_Info final : public Command {
   public:
      Trust_Root_Info() : Command("trust_roots --dn --dn-only --display") {}

      std::string group() const override { return "x509"; }

      std::string description() const override { return "List certs in the system trust store"; }

      void go() override {
         const Botan::System_Certificate_Store trust_roots;

         const auto dn_list = trust_roots.all_subjects();

         if(flag_set("dn-only")) {
            for(const auto& dn : dn_list) {
               output() << dn << "\n";
            }
         } else {
            for(const auto& dn : dn_list) {
               // Some certstores have more than one cert with a particular DN
               for(const auto& cert : trust_roots.find_all_certs(dn, std::vector<uint8_t>())) {
                  if(flag_set("dn")) {
                     output() << "# " << dn << "\n";
                  }

                  if(flag_set("display")) {
                     output() << cert.to_string() << "\n";
                  }

                  output() << cert.PEM_encode() << "\n";
               }
            }
         }
      }
};

BOTAN_REGISTER_COMMAND("trust_roots", Trust_Root_Info);

   #endif

class Sign_Cert final : public Command {
   public:
      Sign_Cert() :
            Command("sign_cert --ca-key-pass= --hash= --padding= --emsa= --duration=365 ca_cert ca_key pkcs10_req") {}

      std::string group() const override { return "x509"; }

      std::string description() const override { return "Create a CA-signed X.509 certificate from a PKCS #10 CSR"; }

      void go() override {
         const auto ca_cert = Botan::X509_Certificate::parse_file(get_arg("ca_cert"));

         const std::string key_file = get_arg("ca_key");
         const std::string pass = get_passphrase_arg("Password for " + key_file, "ca-key-pass");

         // TODO(Botan4) remove --emsa option and this logic
         const std::string padding = [&]() {
            auto p = get_arg("padding");
            auto e = get_arg("emsa");
            if(e.empty() || p == e) {
               return p;
            } else if(p.empty()) {
               return e;
            } else {
               throw CLI_Usage_Error("Use either --padding or --emsa not both");
            }
         }();

         const std::string hash = get_arg("hash");

         const auto key = load_private_key(key_file, pass);

         const Botan::X509_CA ca(ca_cert, *key, hash, padding, rng());

         const auto req = Botan::PKCS10_Request::parse_file(get_arg("pkcs10_req"));

         const auto now = std::chrono::system_clock::now();

         const Botan::X509_Time start_time(now);

         typedef std::chrono::duration<int, std::ratio<86400>> days;

         const Botan::X509_Time end_time(now + days(get_arg_sz("duration")));

         const Botan::X509_Certificate new_cert = ca.sign_request(req, rng(), start_time, end_time);
         update_stateful_private_key(*key, rng(), key_file, pass);

         output() << new_cert.PEM_encode();
      }
};

BOTAN_REGISTER_COMMAND("sign_cert", Sign_Cert);

class Cert_Info final : public Command {
   public:
      Cert_Info() : Command("cert_info --fingerprint file") {}

      std::string group() const override { return "x509"; }

      std::string description() const override { return "Parse X.509 certificate and display data fields"; }

      void go() override {
         for(const auto& cert : parse_certificates(slurp_file(get_arg("file")))) {
            try {
               output() << cert.to_string() << "\n";
            } catch(Botan::Exception& e) {
               // to_string failed - report the exception and continue
               output() << "X509_Certificate::to_string failed: " << e.what() << "\n";
            }

            if(flag_set("fingerprint")) {
               output() << "Fingerprint: " << cert.fingerprint("SHA-256") << "\n";
            }
         }
      }
};

BOTAN_REGISTER_COMMAND("cert_info", Cert_Info);

   #if defined(BOTAN_HAS_OCSP) && defined(BOTAN_HAS_HTTP_UTIL)

class OCSP_Check final : public Command {
   public:
      OCSP_Check() : Command("ocsp_check --timeout=3000 subject issuer") {}

      std::string group() const override { return "x509"; }

      std::string description() const override {
         return "Verify an X.509 certificate against the issuers OCSP responder";
      }

      void go() override {
         const auto subject = Botan::X509_Certificate::parse_file(get_arg("subject"));
         const auto issuer = Botan::X509_Certificate::parse_file(get_arg("issuer"));
         const std::chrono::milliseconds timeout(get_arg_sz("timeout"));

         Botan::Certificate_Store_In_Memory cas;
         cas.add_certificate(issuer);
         const Botan::OCSP::Response resp = Botan::OCSP::online_check(issuer, subject, timeout);

         const auto ref_time = std::chrono::system_clock::now();
         const Botan::Path_Validation_Policy restrictions;
         const std::vector<Botan::Certificate_Store*> certstores = {&cas};
         const auto ocsp_status = Botan::PKIX::check_ocsp(std::vector{subject, issuer},
                                                          std::vector<std::optional<Botan::OCSP::Response>>{resp},
                                                          certstores,
                                                          ref_time,
                                                          restrictions);
         const auto status = Botan::PKIX::overall_status(ocsp_status);

         if(status == Botan::Certificate_Status_Code::OK &&
            ocsp_status.at(0).contains(Botan::Certificate_Status_Code::OCSP_RESPONSE_GOOD)) {
            output() << "OCSP check OK\n";
         } else {
            output() << "OCSP check failed " << Botan::Path_Validation_Result::status_string(status) << "\n";
            set_return_code(1);
         }
      }
};

BOTAN_REGISTER_COMMAND("ocsp_check", OCSP_Check);

   #endif  // OCSP && HTTP

class Cert_Verify final : public Command {
   public:
      Cert_Verify() : Command("cert_verify subject *ca_certs") {}

      std::string group() const override { return "x509"; }

      std::string description() const override {
         return "Verify if the passed X.509 certificate passes path validation";
      }

      void go() override {
         const auto subject_cert = Botan::X509_Certificate::parse_file(get_arg("subject"));
         Botan::Certificate_Store_In_Memory trusted;

         for(const auto& certfile : get_arg_list("ca_certs")) {
            for(const auto& cert : parse_certificates(slurp_file(certfile))) {
               trusted.add_certificate(cert);
            }
         }

         const Botan::Path_Validation_Policy restrictions;

         const Botan::Path_Validation_Result result = Botan::x509_path_validate(subject_cert, restrictions, trusted);

         if(result.successful_validation()) {
            output() << "Certificate passes validation checks\n";
         } else {
            output() << "Certificate did not validate - " << result.result_string() << "\n";
            set_return_code(1);
         }
      }
};

BOTAN_REGISTER_COMMAND("cert_verify", Cert_Verify);

class Gen_Self_Signed final : public Command {
   public:
      Gen_Self_Signed() :
            Command(
               "gen_self_signed key CN --country= --dns= "
               "--organization= --email= --path-limit=1 --days=365 --key-pass= --ca --hash= --padding= --emsa= --der") {
      }

      std::string group() const override { return "x509"; }

      std::string description() const override { return "Generate a self signed X.509 certificate"; }

      void go() override {
         const std::string key_file = get_arg("key");
         const std::string passphrase = get_passphrase_arg("Passphrase for " + key_file, "key-pass");
         const auto key = load_private_key(key_file, passphrase);

         const uint32_t lifetime = static_cast<uint32_t>(get_arg_sz("days") * 24 * 60 * 60);

         Botan::X509_Cert_Options opts("", lifetime);

         opts.common_name = get_arg("CN");
         opts.country = get_arg("country");
         opts.organization = get_arg("organization");
         opts.email = get_arg("email");
         opts.more_dns = Command::split_on(get_arg("dns"), ',');
         const bool der_format = flag_set("der");

         // TODO(Botan4) remove --emsa option and this logic
         const std::string padding = [&]() {
            auto p = get_arg("padding");
            auto e = get_arg("emsa");
            if(e.empty() || p == e) {
               return p;
            } else if(p.empty()) {
               return e;
            } else {
               throw CLI_Usage_Error("Use either --padding or --emsa not both");
            }
         }();

         if(padding.empty() == false) {
            opts.set_padding_scheme(padding);
         }

         if(flag_set("ca")) {
            opts.CA_key(get_arg_sz("path-limit"));
         }

         const Botan::X509_Certificate cert = Botan::X509::create_self_signed_cert(opts, *key, get_arg("hash"), rng());
         update_stateful_private_key(*key, rng(), key_file, passphrase);

         if(der_format) {
            auto der = cert.BER_encode();
            output().write(reinterpret_cast<const char*>(der.data()), der.size());
         } else {
            output() << cert.PEM_encode();
         }
      }
};

BOTAN_REGISTER_COMMAND("gen_self_signed", Gen_Self_Signed);

class Generate_PKCS10 final : public Command {
   public:
      Generate_PKCS10() :
            Command(
               "gen_pkcs10 key CN --country= --organization= "
               "--ca --path-limit=1 --email= --dns= --ext-ku= --key-pass= --hash= --padding= --emsa=") {}

      std::string group() const override { return "x509"; }

      std::string description() const override { return "Generate a PKCS #10 certificate signing request (CSR)"; }

      void go() override {
         const std::string key_file = get_arg("key");
         const std::string passphrase = get_passphrase_arg("Passphrase for " + key_file, "key-pass");

         const auto key = load_private_key(key_file, passphrase);

         Botan::X509_Cert_Options opts;

         opts.common_name = get_arg("CN");
         opts.country = get_arg("country");
         opts.organization = get_arg("organization");
         opts.email = get_arg("email");
         opts.more_dns = Command::split_on(get_arg("dns"), ',');

         if(flag_set("ca")) {
            opts.CA_key(get_arg_sz("path-limit"));
         }

         for(const std::string& ext_ku : Command::split_on(get_arg("ext-ku"), ',')) {
            opts.add_ex_constraint(ext_ku);
         }

         // TODO(Botan4) remove --emsa option and this logic
         const std::string padding = [&]() {
            auto p = get_arg("padding");
            auto e = get_arg("emsa");
            if(e.empty() || p == e) {
               return p;
            } else if(p.empty()) {
               return e;
            } else {
               throw CLI_Usage_Error("Use either --padding or --emsa not both");
            }
         }();

         if(padding.empty() == false) {
            opts.set_padding_scheme(padding);
         }

         const Botan::PKCS10_Request req = Botan::X509::create_cert_req(opts, *key, get_arg("hash"), rng());
         update_stateful_private_key(*key, rng(), key_file, passphrase);

         output() << req.PEM_encode();
      }
};

BOTAN_REGISTER_COMMAND("gen_pkcs10", Generate_PKCS10);

class Create_Cert_for_Key final : public Command {
   public:
      Create_Cert_for_Key() :
            Command(
               "create_cert_for_key client_public_key ca_cert ca_key CN --ca-key-pass= --duration=365  --country= --organization= "
               "--ca --path-limit=1 --email= --dns= --ext-ku= --hash= --padding=") {}

      std::string group() const override { return "x509"; }

      std::string description() const override {
         return "Generate a certificate by a CA for a given public key. This is for instance needed to issue ML-KEM certificates, for which PKCS#10 requests cannot be generated.";
      }

      void go() override {
         const std::string ca_key_file = get_arg("ca_key");
         const std::string passphrase = get_passphrase_arg("Passphrase for CA key " + ca_key_file, "ca-key-pass");

         const auto key = load_private_key(ca_key_file, passphrase);
         std::unique_ptr<Botan::Public_Key> client_pub_key = Botan::X509::load_key(get_arg("client_public_key"));

         const auto ca_cert = Botan::X509_Certificate::parse_file(get_arg("ca_cert"));

         const std::string hash = get_arg("hash");

         size_t path_limit = 0;
         const bool is_ca = flag_set("ca");
         if(is_ca) {
            path_limit = get_arg_sz("path-limit");
         }

         const std::string padding = get_arg("padding");
         Botan::X509_CA ca(ca_cert, *key, hash, padding, rng());

         Botan::Extensions extensions;
         extensions.add_new(std::make_unique<Botan::Cert_Extension::Basic_Constraints>(is_ca, path_limit));
         extensions.replace(create_alt_name_ext());

         add_key_usage_extension(extensions, *client_pub_key, is_ca);

         add_extended_key_usage_extension(extensions);

         extensions.replace(std::make_unique<Botan::Cert_Extension::Authority_Key_ID>(ca_cert.subject_key_id()));

         extensions.replace(std::make_unique<Botan::Cert_Extension::Subject_Key_ID>(
            client_pub_key->subject_public_key(), ca.hash_function()));

         Botan::X509_DN subject_dn;

         subject_dn.add_attribute("X520.CommonName", get_arg("CN"));
         subject_dn.add_attribute("X520.Country", get_arg("country"));
         subject_dn.add_attribute("X520.Organization", get_arg("organization"));

         const auto now = std::chrono::system_clock::now();

         const Botan::X509_Time start_time(now);

         typedef std::chrono::duration<int, std::ratio<86400>> days;

         const Botan::X509_Time end_time(now + days(get_arg_sz("duration")));

         const Botan::X509_Certificate new_cert = Botan::X509_CA::make_cert(ca.signature_op(),
                                                                            rng(),
                                                                            ca.algorithm_identifier(),
                                                                            client_pub_key->subject_public_key(),
                                                                            start_time,
                                                                            end_time,
                                                                            ca_cert.subject_dn(),
                                                                            subject_dn,
                                                                            extensions);
         update_stateful_private_key(*key, rng(), ca_key_file, passphrase);

         output() << new_cert.PEM_encode();
      }

   private:
      std::unique_ptr<Botan::Cert_Extension::Subject_Alternative_Name> create_alt_name_ext() {
         Botan::AlternativeName subject_alt;

         const auto more_dns = Command::split_on(get_arg("dns"), ',');
         for(const auto& nm : more_dns) {
            subject_alt.add_dns(nm);
         }
         subject_alt.add_email(get_arg("email"));

         return std::make_unique<Botan::Cert_Extension::Subject_Alternative_Name>(subject_alt);
      }

      void add_extended_key_usage_extension(Botan::Extensions& extensions) {
         std::vector<Botan::OID> ex_constraints;
         for(const std::string& ext_ku : Command::split_on(get_arg("ext-ku"), ',')) {
            ex_constraints.push_back(Botan::OID(ext_ku));
         }
         if(!ex_constraints.empty()) {
            extensions.add_new(std::make_unique<Botan::Cert_Extension::Extended_Key_Usage>(ex_constraints));
         }
      }

      void add_key_usage_extension(Botan::Extensions& extensions, const Botan::Public_Key& client_pub_key, bool is_ca) {
         const Botan::Key_Constraints constraints =
            is_ca ? Botan::Key_Constraints::ca_constraints() : Botan::Key_Constraints();

         if(!constraints.compatible_with(client_pub_key)) {
            throw Botan::Invalid_Argument("The requested key constraints are incompatible with the algorithm");
         }

         if(!constraints.empty()) {
            extensions.add_new(std::make_unique<Botan::Cert_Extension::Key_Usage>(constraints));
         }
      }
};

BOTAN_REGISTER_COMMAND("create_cert_for_key", Create_Cert_for_Key);

}  // namespace

}  // namespace Botan_CLI

#endif
