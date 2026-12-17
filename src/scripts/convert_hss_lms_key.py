#!/usr/bin/env python3

"""
Convert an HSS-LMS private key written by Botan 3.14 or earlier to the format
used since Botan 3.15

The older format does not include the root of the top LMS tree, so loading such
a key requires computing that tree. The root is part of the public key, so given
both keys the conversion does not require computing anything.

If the public key is not available, it can be recovered using Botan 3.14 with
"botan pkcs8 --pub-out key.pem", which takes as long as loading the key does.

(C) 2026 Jack Lloyd

Botan is released under the Simplified BSD License (see license.txt)
"""

import argparse
import base64
import os
import re
import sys

# DER encodings of the AlgorithmIdentifiers, none of which have parameters
LEGACY_ALG_ID = bytes.fromhex("300c060a2b0601040181c52a010d")  # 1.3.6.1.4.1.25258.1.13
CURRENT_ALG_ID = bytes.fromhex("300c060a2b0601040181c52a0113")  # 1.3.6.1.4.1.25258.1.19
PUBLIC_ALG_ID = bytes.fromhex("300d060b2a864886f70d0109100311")  # 1.2.840.113549.1.9.16.3.17

IDENTIFIER_LEN = 16


class ConversionError(Exception):
    pass


def der_encode(tag, body):
    length = len(body)
    if length < 128:
        return bytes([tag, length]) + body
    length_bytes = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length_bytes)]) + length_bytes + body


def der_decode(data, tag, what):
    """Return the contents of the first object in data, and whatever follows it"""
    if len(data) < 2 or data[0] != tag:
        raise ConversionError(f"Unexpected encoding of {what}")
    length = data[1]
    offset = 2
    if length >= 128:
        offset += length - 128
        length = int.from_bytes(data[2:offset], "big")
    if len(data) < offset + length:
        raise ConversionError(f"The {what} is truncated")
    return data[offset:offset + length], data[offset + length:]


def read_key(path, label):
    """Read a file containing either PEM with the given label, or DER"""
    with open(path, "rb") as f:
        data = f.read()

    if b"-----BEGIN ENCRYPTED PRIVATE KEY-----" in data:
        raise ConversionError(f"{path} is encrypted, which is not supported")

    if b"-----BEGIN " not in data:
        return data

    pem = re.search(rf"-----BEGIN {label}-----(.*?)-----END {label}-----".encode(), data, re.DOTALL)
    if pem is None:
        raise ConversionError(f"{path} does not contain a {label}")
    return base64.b64decode(pem.group(1))


def decode_private_key(der):
    """Return the contents of a PKCS #8 key in the legacy format"""
    info, _ = der_decode(der, 0x30, "private key")
    _, rest = der_decode(info, 0x02, "private key version")
    if rest.startswith(CURRENT_ALG_ID):
        raise ConversionError("The private key is already in the current format")
    if not rest.startswith(LEGACY_ALG_ID):
        raise ConversionError("The private key is not an HSS-LMS key written by Botan")
    key, _ = der_decode(rest[len(LEGACY_ALG_ID):], 0x04, "private key contents")
    return key


def decode_public_key(der):
    """Return the contents of an HSS-LMS SubjectPublicKeyInfo"""
    info, _ = der_decode(der, 0x30, "public key")
    if not info.startswith(PUBLIC_ALG_ID):
        raise ConversionError("The public key is not an HSS-LMS key")
    key, _ = der_decode(info[len(PUBLIC_ALG_ID):], 0x03, "public key contents")
    return key[1:]  # skip the count of unused bits


def convert(private_key, public_key):
    """Convert the contents of a legacy private key to the current format"""

    # private_key is u32(L) || u64(index) || L * (u32(LMS type) || u32(LM-OTS type)) || seed || I
    # public_key is u32(L) || u32(LMS type) || u32(LM-OTS type) || I || root
    levels = int.from_bytes(private_key[:4], "big")
    if not 1 <= levels <= 8:
        raise ConversionError("The private key has an invalid number of levels")

    params_end = 12 + 8 * levels
    seed_len = len(private_key) - params_end - IDENTIFIER_LEN
    if seed_len not in (24, 32):
        raise ConversionError("The private key has an unexpected length")
    if len(public_key) != 12 + IDENTIFIER_LEN + seed_len:
        raise ConversionError("The public key does not belong to this private key")

    expected = private_key[:4] + private_key[12:20] + private_key[-IDENTIFIER_LEN:]
    if public_key[:-seed_len] != expected:
        raise ConversionError("The public key does not belong to this private key")

    root = public_key[-seed_len:]
    no_cached_trees = bytes(4)
    return private_key + root + no_cached_trees


def encode_private_key(key):
    der = der_encode(0x30, bytes.fromhex("020100") + CURRENT_ALG_ID + der_encode(0x04, key))
    b64 = base64.b64encode(der).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "\n".join(["-----BEGIN PRIVATE KEY-----", *lines, "-----END PRIVATE KEY-----", ""])


def main():
    parser = argparse.ArgumentParser(
        description="Convert an HSS-LMS private key from Botan 3.14 or earlier to the current format")
    parser.add_argument("private_key", help="unencrypted PKCS #8 private key (PEM or DER)")
    parser.add_argument("public_key", help="the matching public key (PEM or DER)")
    parser.add_argument("output", help="file to write the converted key to, which must not exist")
    args = parser.parse_args()

    try:
        private_key = decode_private_key(read_key(args.private_key, "PRIVATE KEY"))
        public_key = decode_public_key(read_key(args.public_key, "PUBLIC KEY"))
        pem = encode_private_key(convert(private_key, public_key))

        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(pem)
    except (ConversionError, OSError, ValueError) as ex:
        print(f"Error: {ex}", file=sys.stderr)
        return 1

    print(f"Wrote {args.output}\n"
          f"WARNING: do not use {args.private_key}, or any other copy of it, to sign again.\n"
          "Signing with both keys reuses one-time keys, which allows forging signatures.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
