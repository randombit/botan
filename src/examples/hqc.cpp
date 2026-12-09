#include <botan/build.h>

#include <iostream>

#if defined(BOTAN_HAS_HQC)

   #include <botan/hqc.h>
   #include <botan/pubkey.h>
   #include <botan/system_rng.h>

int main() {
   Botan::System_RNG rng;

   // HQC is a key encapsulation mechanism (KEM): the sender derives a fresh
   // shared secret together with a ciphertext (the "encapsulated key") from the
   // public key of the recipient, and the recipient recovers the same shared
   // secret from the ciphertext with the private key.
   //
   // The module is not part of a default build. Botan has to be configured with
   // --enable-modules=hqc, which requires a Rust compiler.

   // Recipient: generate a key pair. The parameter sets HQC_1, HQC_3 and HQC_5
   // target the NIST security levels 1, 3 and 5.
   const Botan::HQC_PrivateKey priv_key(rng, Botan::HQC_Mode::HQC_3);

   // The private key is the 32 byte seed of the specification, the public key
   // is its raw encoding. Only the public key is handed to the sender.
   const auto pub_key_bits = priv_key.public_key_bits();

   // Sender: load the public key from its encoding. The parameter set is not
   // part of the raw encoding and must be known to the sender.
   const Botan::HQC_PublicKey pub_key(pub_key_bits, Botan::HQC_Mode::HQC_3);

   // The shared secret produced by HQC is passed through a key derivation
   // function, which also binds it to a salt agreed on by both sides. With
   // "Raw" instead of a KDF the 32 byte shared secret of HQC is returned
   // unmodified; then no salt can be used.
   const auto kem_options = Botan::PK_KEM_Options().with_kdf("HKDF(SHA-512)");
   const auto salt = rng.random_array<16>();
   const size_t shared_key_len = 32;

   // Sender: encapsulate. The result holds the ciphertext, which is sent to
   // the recipient, and the shared secret, which stays with the sender.
   Botan::PK_KEM_Encryptor enc(pub_key, kem_options);
   const auto kem_result = enc.encrypt(rng, shared_key_len, salt);

   // Recipient: decapsulate the received ciphertext.
   Botan::PK_KEM_Decryptor dec(priv_key, rng, kem_options);
   const auto dec_shared_key = dec.decrypt(kem_result.encapsulated_shared_key(), shared_key_len, salt);

   // Both sides now hold the same secret, for instance as a symmetric key.
   //
   // Decapsulation does not report a manipulated ciphertext. It then returns a
   // pseudo-random value that differs from the secret of the sender (implicit
   // rejection), so the mismatch only shows when the derived key is used.
   if(dec_shared_key != kem_result.shared_key()) {
      std::cerr << "Shared keys differ\n";
      return 1;
   }

   return 0;
}

#else

int main() {
   std::cerr << "HQC support not enabled in this build\n";
   return 1;
}

#endif
