/*
* (C) 2026 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "cli.h"

#if defined(BOTAN_HAS_CMS) && defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)

   #include <botan/certstor.h>
   #include <botan/cms.h>
   #include <botan/data_src.h>
   #include <botan/pk_keys.h>
   #include <botan/pkcs8.h>
   #include <botan/x509cert.h>
   #include <botan/x509path.h>

namespace Botan_CLI {

namespace {

class CMS_Encrypt final : public Command {
   public:
      CMS_Encrypt() : Command("cms_encrypt --cipher=AES-256/GCM --derive-content-key recipient_cert file") {}

      std::string group() const override { return "cms"; }

      std::string description() const override { return "Encrypt a file as a CMS enveloped message"; }

      void go() override {
         const Botan::X509_Certificate cert(get_arg("recipient_cert"));
         const auto content = slurp_file(get_arg("file"));

         Botan::CMS::Enveloped_Data_Builder builder;
         builder.set_content_encryption(get_arg("cipher"));
         builder.set_content_key_derivation(flag_set("derive-content-key"));

         const auto key = cert.subject_public_key();
         if(key->algo_name() == "RSA") {
            builder.add_rsa_recipient(cert);
         } else if(key->supports_operation(Botan::PublicKeyOperation::KeyEncapsulation)) {
            builder.add_kem_recipient(cert);
         } else {
            throw CLI_Usage_Error("Cannot encrypt to a certificate with a " + key->algo_name() + " key");
         }

         write_output(builder.build(content, rng()));
      }
};

BOTAN_REGISTER_COMMAND("cms_encrypt", CMS_Encrypt);

class CMS_Decrypt final : public Command {
   public:
      CMS_Decrypt() : Command("cms_decrypt --key= --cert= --allow-unauthenticated --allow-pkcs1v15 file") {}

      std::string group() const override { return "cms"; }

      std::string description() const override { return "Decrypt a CMS enveloped message"; }

      void go() override {
         Botan::DataSource_Stream key_stream(get_arg("key"));
         const auto get_pass = [this]() { return get_passphrase("Passphrase"); };
         const auto key = Botan::PKCS8::load_key(key_stream, get_pass);

         const Botan::X509_Certificate cert(get_arg("cert"));
         const auto content_info = slurp_file(get_arg("file"));

         const auto options = Botan::CMS::Decryption_Options()
                                 .with_accepted_unauthenticated_content(flag_set("allow-unauthenticated"))
                                 .with_accepted_pkcs1v15_key_transport(flag_set("allow-pkcs1v15"));

         try {
            write_output(Botan::CMS::decrypt(content_info, *key, cert, rng(), options));
         } catch(Botan::Exception& e) {
            error_output() << e.what() << "\n";
            set_return_code(1);
         }
      }
};

BOTAN_REGISTER_COMMAND("cms_decrypt", CMS_Decrypt);

class CMS_Sign final : public Command {
   public:
      CMS_Sign() : Command("cms_sign --key= --cert= --hash= --detached file") {}

      std::string group() const override { return "cms"; }

      std::string description() const override { return "Create a CMS signed message"; }

      void go() override {
         Botan::DataSource_Stream key_stream(get_arg("key"));
         const auto get_pass = [this]() { return get_passphrase("Passphrase"); };
         const auto key = Botan::PKCS8::load_key(key_stream, get_pass);

         const Botan::X509_Certificate cert(get_arg("cert"));
         const auto content = slurp_file(get_arg("file"));

         Botan::CMS::Signed_Data_Builder builder;
         builder.add_signer(cert, *key, get_arg("hash")).detached(flag_set("detached"));

         write_output(builder.sign(content, rng()));
      }
};

BOTAN_REGISTER_COMMAND("cms_sign", CMS_Sign);

class CMS_Verify final : public Command {
   public:
      CMS_Verify() : Command("cms_verify --content= --trusted= --signatures-only file") {}

      std::string group() const override { return "cms"; }

      std::string description() const override { return "Verify a CMS signed message"; }

      void go() override {
         const auto content_info = slurp_file(get_arg("file"));

         std::optional<std::vector<uint8_t>> detached_content;
         if(!get_arg("content").empty()) {
            detached_content = slurp_file(get_arg("content"));
         }

         const bool signatures_only = flag_set("signatures-only");
         if(signatures_only != get_arg("trusted").empty()) {
            throw CLI_Usage_Error("Exactly one of --trusted and --signatures-only is required");
         }

         std::optional<Botan::Certificate_Store_In_Memory> trusted;
         if(!signatures_only) {
            const std::string path = get_arg("trusted");
            try {
               trusted.emplace();
               trusted->add_certificate(Botan::X509_Certificate(path));
            } catch(Botan::Exception&) {
               // Not a single certificate; treat as a directory
               trusted.emplace(path);
            }
         }

         try {
            const auto result = [&] {
               if(trusted.has_value()) {
                  return detached_content ? Botan::CMS::verify_detached(content_info, *detached_content, *trusted)
                                          : Botan::CMS::verify(content_info, *trusted);
               } else {
                  return detached_content ? Botan::CMS::verify_detached_signatures_only(content_info, *detached_content)
                                          : Botan::CMS::verify_signatures_only(content_info);
               }
            }();

            for(const auto& signer : result.signers()) {
               output() << "Signed by: " << signer.certificate().subject_dn() << "\n";
            }

            if(signatures_only) {
               output() << "The signer certificates were not validated\n";
            }
         } catch(Botan::Exception& e) {
            error_output() << e.what() << "\n";
            set_return_code(1);
         }
      }
};

BOTAN_REGISTER_COMMAND("cms_verify", CMS_Verify);

}  // namespace

}  // namespace Botan_CLI

#endif
