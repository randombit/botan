#include <botan/bigint.h>
#include <botan/ec_apoint.h>
#include <botan/ec_group.h>
#include <botan/ecdsa.h>
#include <botan/hex.h>
#include <botan/x509_key.h>

#include <iostream>
#include <string>

int main() {
   const std::string curve_name = "secp384r1";
   const auto public_x_bytes = Botan::hex_decode(
      "458AE1C6847B8E9A6355ACA7F45A3906EF65943A17A038958B763B6A875EA0D25CC3EC47FF74C191DCD7B33E8B15A575");
   const auto public_y_bytes = Botan::hex_decode(
      "4A984EC5633D8FAB4E1F357159BE5BE68EB29CA1948B04AAB3FB0F5F2D17283498C02757C300A74A1544B75254E7F61B");

   const auto domain = Botan::EC_Group::from_name(curve_name);

   // This function will return nullopt if either coordinate is not in the
   // valid range for the group, or if (x,y) is not a point on the curve.
   const auto public_point = Botan::EC_AffinePoint::from_bigint_xy(
      domain, Botan::BigInt::from_bytes(public_x_bytes), Botan::BigInt::from_bytes(public_y_bytes));

   if(!public_point) {
      std::cerr << "Public key is invalid\n";
      return 1;
   }

   // This loads the public point into an ECDSA_PublicKey. Creating an
   // ECDH_PublicKey would work the same way.
   const auto public_key = Botan::ECDSA_PublicKey(domain, public_point.value());

   std::cout << "Public Key (PEM):\n\n" << Botan::X509::PEM_encode(public_key) << '\n';
   return 0;
}
