#!/usr/bin/env python3

"""
Generate the XMSS key encoding test data in src/tests/data/x509/xmss/

The files exercise the OID based selection of the key encoding in
XMSS_PublicKey and XMSS_PrivateKey (see src/tests/test_xmss.cpp):

  xmss_rfc9802_pubkey.pem                 RFC 9802 OID, raw public key (valid)
  xmss_rfc9802_pubkey_wrapped_invalid.pem RFC 9802 OID, OCTET STRING wrapped key (invalid)
  xmss_legacy_pubkey_raw_invalid.pem      draft-vangeest OID, raw public key (invalid)
  xmss_unknown_oid_pubkey_invalid.pem     pre-2.13 private arc OID, raw public key (invalid)
  xmss_legacy_privkey.pem                 PKCS #8, draft-vangeest OID, OCTET STRING payload
                                          as written by Botan 2.13 to 3.14 (valid)
  xmss_legacy_privkey_raw_invalid.pem     PKCS #8, draft-vangeest OID, raw payload (invalid)
  xmss_rfc9802_privkey_invalid.pem        PKCS #8, RFC 9802 OID, OCTET STRING payload
                                          (invalid, RFC 9802 defines no private key format)

All files are derived from one XMSS-SHA2_10_256 key pair. The key is read from
xmss_legacy_privkey.pem if that file exists, so re-running the script
reproduces the other files; otherwise a fresh key is generated. The encodings
are built here; the library is only used to generate a fresh key, and to check
that its own encodings agree.

Run from the repository root with the Python binding on the path, e.g.
  LD_LIBRARY_PATH=. PYTHONPATH=src/python python3 src/scripts/dev_tools/gen_xmss_encoding_testdata.py

(C) 2026 Falko Strenzke - MTG AG

Botan is released under the Simplified BSD License (see license.txt)
"""

import base64
import os
import sys

import botan3 as botan

OID_RFC9802 = "1.3.6.1.5.5.7.6.34"
OID_DRAFT_VANGEEST = "0.4.0.127.0.15.1.1.13.0"
OID_BOTAN_PRE_2_13 = "1.3.6.1.4.1.25258.1.8"
OID_XMSS_PRIVATE_KEY = "1.3.6.1.4.1.25258.1.20"

# XMSS-SHA2_10_256
XMSS_PARAMS_ID = b"\x00\x00\x00\x01"
N = 32
RAW_PUBLIC_KEY_SIZE = 4 + 2 * N
# OID || root || SEED || u32str(idx) || SK_PRF || S_XMSS || u8(WOTS+ derivation method)
RAW_LEGACY_PRIVATE_KEY_SIZE = 4 + 2 * N + 4 + 2 * N + 1

# --- minimal DER helpers ---------------------------------------------------

def der_len(n):
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body

def der_tlv(tag, content):
    return bytes([tag]) + der_len(len(content)) + content

def der_read_tlv(data, pos=0):
    """Return (tag, content, next_pos) of the TLV starting at pos"""
    tag = data[pos]
    pos += 1
    length = data[pos]
    pos += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    return tag, data[pos:pos + length], pos + length

def der_oid(dotted):
    arcs = [int(a) for a in dotted.split(".")]
    out = bytearray([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        enc = bytearray([arc & 0x7F])
        arc >>= 7
        while arc:
            enc.insert(0, 0x80 | (arc & 0x7F))
            arc >>= 7
        out += enc
    return der_tlv(0x06, bytes(out))

def alg_id(dotted):
    # AlgorithmIdentifier with absent parameters, as XMSS uses
    return der_tlv(0x30, der_oid(dotted))

def spki(oid, key_bits):
    return der_tlv(0x30, alg_id(oid) + der_tlv(0x03, b"\x00" + key_bits))

def pkcs8(oid, private_key_payload):
    return der_tlv(0x30, der_tlv(0x02, b"\x00") + alg_id(oid) + der_tlv(0x04, private_key_payload))

def pem(label, der):
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (label, "\n".join(lines), label)

def unpem(text):
    body = "".join(line for line in text.splitlines() if not line.startswith("-----"))
    return base64.b64decode(body)

# --- PKCS #8 parsing ---------------------------------------------------------

def parse_pkcs8(der):
    """Return (AlgorithmIdentifier encoding, privateKey OCTET STRING content)"""
    _, seq, _ = der_read_tlv(der)
    _, _, pos = der_read_tlv(seq)         # version
    alg_start = pos
    _, _, pos = der_read_tlv(seq, pos)    # AlgorithmIdentifier
    alg = seq[alg_start:pos]
    tag, payload, _ = der_read_tlv(seq, pos)
    assert tag == 0x04
    return alg, payload

def raw_private_key_from_legacy_pkcs8(der):
    alg, payload = parse_pkcs8(der)
    assert alg == alg_id(OID_DRAFT_VANGEEST)
    tag, raw, _ = der_read_tlv(payload)   # the OCTET STRING the raw key is wrapped in
    assert tag == 0x04
    return raw

def raw_private_key_from_current_pkcs8(der):
    alg, payload = parse_pkcs8(der)
    assert alg == alg_id(OID_XMSS_PRIVATE_KEY)
    # The current format starts with the fields of the legacy one
    return payload[:RAW_LEGACY_PRIVATE_KEY_SIZE]

def main(argv):
    out_dir = argv[1] if len(argv) > 1 else "src/tests/data/x509/xmss"
    priv_file = os.path.join(out_dir, "xmss_legacy_privkey.pem")

    if os.path.exists(priv_file):
        with open(priv_file, encoding="ascii") as f:
            sk_der = unpem(f.read())
        raw_sk = raw_private_key_from_legacy_pkcs8(sk_der)
        sk = botan.PrivateKey.load(sk_der)
    else:
        sk = botan.PrivateKey.create("XMSS", "XMSS-SHA2_10_256", botan.RandomNumberGenerator("system"))
        raw_sk = raw_private_key_from_current_pkcs8(sk.to_der())

    assert len(raw_sk) == RAW_LEGACY_PRIVATE_KEY_SIZE
    assert raw_sk[:4] == XMSS_PARAMS_ID
    raw_pk = raw_sk[:RAW_PUBLIC_KEY_SIZE]

    files = {
        "xmss_rfc9802_pubkey.pem": ("PUBLIC KEY", spki(OID_RFC9802, raw_pk)),
        "xmss_rfc9802_pubkey_wrapped_invalid.pem": ("PUBLIC KEY", spki(OID_RFC9802, der_tlv(0x04, raw_pk))),
        "xmss_legacy_pubkey_raw_invalid.pem": ("PUBLIC KEY", spki(OID_DRAFT_VANGEEST, raw_pk)),
        "xmss_unknown_oid_pubkey_invalid.pem": ("PUBLIC KEY", spki(OID_BOTAN_PRE_2_13, raw_pk)),
        "xmss_legacy_privkey.pem": ("PRIVATE KEY", pkcs8(OID_DRAFT_VANGEEST, der_tlv(0x04, raw_sk))),
        "xmss_legacy_privkey_raw_invalid.pem": ("PRIVATE KEY", pkcs8(OID_DRAFT_VANGEEST, raw_sk)),
        "xmss_rfc9802_privkey_invalid.pem": ("PRIVATE KEY", pkcs8(OID_RFC9802, der_tlv(0x04, raw_sk))),
    }

    # The library's own encodings must match the ones constructed here
    assert files["xmss_rfc9802_pubkey.pem"][1] == sk.get_public_key().to_der()
    assert raw_private_key_from_current_pkcs8(sk.to_der()) == raw_sk

    os.makedirs(out_dir, exist_ok=True)
    for name, (label, der) in files.items():
        with open(os.path.join(out_dir, name), "w", encoding="ascii") as f:
            f.write(pem(label, der))
        print("wrote", name)

    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
