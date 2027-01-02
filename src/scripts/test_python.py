#!/usr/bin/env python3

"""
(C) 2015,2017,2018,2019 Jack Lloyd

Botan is released under the Simplified BSD License (see license.txt)
"""

import argparse
import binascii
import copy
import functools
import gc
import hashlib
import operator
import os
import platform
import sys
import time
import unittest
from datetime import datetime
from itertools import permutations

# Starting with Python 3.8 DLL search locations are more restricted on Windows.
# Hence, we need to explicitly add the current working directory before trying
# to load the botan python wrapper.
# See: https://docs.python.org/3/whatsnew/3.8.html#bpo-36085-whatsnew
if platform.system() == "Windows" and hasattr(os, "add_dll_directory"):
    os.add_dll_directory(os.getcwd())

import botan3 as botan  # pylint: disable=wrong-import-position


def hex_encode(buf):
    return binascii.hexlify(buf).decode('ascii')

def hex_decode(buf):
    return binascii.unhexlify(buf.encode('ascii'))

# pylint: disable=global-statement

ARGS = None

def test_data(relpath):
    return os.path.join(ARGS.test_data_dir, relpath)

def library_at_least(major, minor):
    """Return True if the loaded library is at least the given version"""
    return (botan.version_major(), botan.version_minor()) >= (major, minor)

# The module can be loaded against a library older than the one it was written
# against; anything such a library does not provide should skip, not fail.
LIBRARY_IS_OLDER_THAN_MODULE = botan.ffi_api_version() < botan.BOTAN_FFI_VERSION

def skip_if_unsupported_by_older_library(cls):
    """Class decorator: when running against an older library, turn 'not implemented'
    errors (including FFI functions the library predates) into skips. Against a library
    matching the module's API version, such errors remain failures."""

    def wrap(test_fn):
        @functools.wraps(test_fn)
        def wrapper(self, *args, **kwargs):
            try:
                return test_fn(self, *args, **kwargs)
            except botan.BotanException as e:
                if LIBRARY_IS_OLDER_THAN_MODULE and e.error_code() == -40:
                    self.skipTest("Not supported by the loaded library: %s" % (e))
                raise
        return wrapper

    for name, fn in list(vars(cls).items()):
        if name.startswith('test_') and callable(fn):
            setattr(cls, name, wrap(fn))
    return cls

@skip_if_unsupported_by_older_library
class BotanPythonTests(unittest.TestCase):
    def test_version(self):
        version_str = botan.version_string()
        self.assertTrue(version_str.startswith('Botan '))

        self.assertEqual(botan.version_major(), 3)
        self.assertGreaterEqual(botan.version_minor(), 0)

        self.assertGreaterEqual(botan.ffi_api_version(), botan.BOTAN_MINIMUM_FFI_VERSION)
        self.assertLessEqual(botan.BOTAN_MINIMUM_FFI_VERSION, botan.BOTAN_FFI_VERSION)

    def test_unavailable_functions(self):
        # A library at (or beyond) the module's API version must provide every function
        # the module binds; an older library lacks some, and each is a raising stub.
        # The optional ffi_tls module is versioned separately, so a library built
        # without it, or with an older version of it, lacks some of the botan_tls_
        # functions while providing everything else this module binds
        unavailable = botan._DLL_RESOLVER.unavailable # pylint: disable=protected-access
        if botan.ffi_tls_api_version() >= botan.BOTAN_FFI_TLS_VERSION:
            required = unavailable
        else:
            required = [fn for fn in unavailable if not fn.startswith('botan_tls_')]

        if botan.ffi_api_version() >= botan.BOTAN_FFI_VERSION:
            self.assertEqual(required, [])
        else:
            self.assertNotEqual(unavailable, [])

        # botan_hash_security_level was added in Botan 3.13
        sha256 = botan.HashFunction('SHA-256')
        if library_at_least(3, 13):
            self.assertNotIn('botan_hash_security_level', unavailable)
            self.assertEqual(sha256.security_level(), 128)
        else:
            self.assertIn('botan_hash_security_level', unavailable)
            with self.assertRaises(botan.BotanFunctionUnavailable) as cm:
                sha256.security_level()
            self.assertIsInstance(cm.exception, botan.BotanException)
            self.assertEqual(cm.exception.error_code(), -40)
            self.assertEqual(cm.exception.function_name, 'botan_hash_security_level')
            self.assertIn('botan_hash_security_level failed: -40 (Not implemented)', str(cm.exception))

        # Even when a class cannot be constructed, its destructor must not complain
        if not library_at_least(3, 11):
            unraisable = []
            prev_hook = sys.unraisablehook
            sys.unraisablehook = unraisable.append
            try:
                with self.assertRaises(botan.BotanFunctionUnavailable):
                    botan.XOF('SHAKE-128')
                gc.collect()
            finally:
                sys.unraisablehook = prev_hook
            self.assertEqual(unraisable, [])

    def test_compare(self):

        x = "1234"
        y = "1234"
        z = "1233"
        self.assertTrue(botan.const_time_compare(x, y))
        self.assertFalse(botan.const_time_compare(x, z))
        self.assertFalse(botan.const_time_compare(x, x + z))

    def test_block_cipher(self):
        aes = botan.BlockCipher("AES-128")
        self.assertEqual(aes.algo_name(), "AES-128")
        self.assertEqual(aes.block_size(), 16)
        self.assertEqual(aes.minimum_keylength(), 16)
        self.assertEqual(aes.maximum_keylength(), 16)

        aes.set_key(hex_decode("000102030405060708090a0b0c0d0e0f"))
        ct = aes.encrypt(hex_decode("00112233445566778899aabbccddeeff"))

        self.assertEqual(hex_encode(ct), "69c4e0d86a7b0430d8cdb78070b4c55a")

        pt = aes.decrypt(ct)

        self.assertEqual(hex_encode(pt), "00112233445566778899aabbccddeeff")

    def test_kdf(self):

        secret = hex_decode('6FD4C3C0F38E5C7A6F83E99CD9BD')
        salt = hex_decode('DBB986')
        label = hex_decode('')
        expected = hex_decode('02AEB40A3D4B66FBA540F9D4B20006F2046E0F3A029DEAB201FC692B79EB27CEF7E16069046A')

        produced = botan.kdf('KDF2(SHA-1)', secret, 38, salt, label)

        self.assertEqual(hex_encode(produced), hex_encode(expected))

    def test_pbkdf(self):

        (salt, iterations, pbkdf) = botan.pbkdf('PBKDF2(SHA-1)', '', 32, 10000, hex_decode('0001020304050607'))

        self.assertEqual(iterations, 10000)
        self.assertEqual(hex_encode(pbkdf),
                         '59b2b1143b4cb1059ec58d9722fb1c72471e0d85c6f7543ba5228526375b0127')

        (salt, iterations, pbkdf) = botan.pbkdf_timed('PBKDF2(SHA-256)', 'xyz', 32, 200)

        cmp_pbkdf = botan.pbkdf('PBKDF2(SHA-256)', 'xyz', 32, iterations, salt)[2]

        self.assertEqual(pbkdf, cmp_pbkdf)

        for ms_to_run in [2**32, 2**32 + 10, -1]:
            with self.assertRaises(botan.BotanException):
                botan.pbkdf_timed('PBKDF2(SHA-256)', 'xyz', 32, ms_to_run)

        # These have parameters which pbkdf_timed does not return
        for algo in ['Scrypt', 'Argon2id']:
            with self.assertRaises(botan.BotanException):
                botan.pbkdf_timed(algo, 'xyz', 32, 10)

    def test_argon2i(self):
        m = 8
        p = 1
        passphrase = 'pass'
        salt = hex_decode('6161616161616161')
        out_len = 16

        output = botan.argon2('Argon2id', out_len, passphrase, salt, m, 1, p)
        self.assertEqual(hex_encode(output), '39cc496a60824ddea31a83b0aecdb7a1')

        output = botan.argon2('Argon2id', out_len, passphrase, salt, m, 2, p)
        self.assertEqual(hex_encode(output), 'dfc6f1993cb9f0090c1c6e25629e607b')

    def test_argon2id(self):
        # https://www.rfc-editor.org/info/rfc9106/#name-argon2id-test-vectors
        m = 32
        t = 3
        p = 4
        passphrase = hex_decode("01"*32)
        salt = hex_decode("02"*16)
        secret = hex_decode("03"*8)
        ad = hex_decode("04"*12)
        out_len = 32

        output = botan.argon2_ad("Argon2id", out_len, passphrase, salt, ad, secret, m, t, p)
        self.assertEqual(hex_encode(output), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")

    def test_scrypt(self):
        scrypt = botan.scrypt(10, '', '', 16, 1, 1)
        self.assertEqual(hex_encode(scrypt), "77d6576238657b203b19")

        scrypt = botan.scrypt(32, 'password', 'NaCl', 1024, 8, 16)
        self.assertEqual(hex_encode(scrypt), "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162")

    def test_bcrypt(self):
        r = botan.RandomNumberGenerator()
        phash = botan.bcrypt('testing', r)
        self.assertTrue(isinstance(phash, str))
        self.assertTrue(phash.startswith("$2a$"))

        self.assertTrue(botan.check_bcrypt('testing', phash))
        self.assertFalse(botan.check_bcrypt('live fire', phash))

        self.assertTrue(botan.check_bcrypt('test', '$2a$04$wjen1fAA.UW6UxthpKK.huyOoxvCR7ATRCVC4CBIEGVDOCtr8Oj1C'))

        with self.assertRaises(ValueError):
            botan.bcrypt('x\0-Acceptable-Password-42!', r, 4)

        with self.assertRaises(ValueError):
            botan.check_bcrypt('testing\0ignored', phash)

    def test_password_utf8(self):
        # The password-based interfaces must consume the full UTF-8 encoding of
        # a non-ASCII password, not a truncated character-count prefix. The
        # precomposed characters 'é' (U+00E9) and 'è' (U+00E8), each prefixed
        # with 'p', encode to UTF-8 as 70 c3 a9 and 70 c3 a8 respectively: they
        # share their first two bytes and differ only in the third, so a
        # wrapper that truncated to the character count would derive identical
        # keys for them.
        salt = hex_decode('0001020304050607')
        pw_a = 'pé'  # 70 c3 a9
        pw_b = 'pè'  # 70 c3 a8
        self.assertEqual(len(pw_a), 2)
        self.assertEqual(len(pw_a.encode('utf-8')), 3)

        # PBKDF2: cross-check against the stdlib reference over the full UTF-8
        # bytes, and confirm the two passwords do not collide.
        (_, _, key_a) = botan.pbkdf('PBKDF2(SHA-256)', pw_a, 32, 1000, salt)
        self.assertEqual(key_a, hashlib.pbkdf2_hmac('sha256', pw_a.encode('utf-8'), salt, 1000, 32))
        (_, _, key_b) = botan.pbkdf('PBKDF2(SHA-256)', pw_b, 32, 1000, salt)
        self.assertNotEqual(key_a, key_b)

        # pbkdf_timed derives over the same iterations must match pbkdf.
        (t_salt, iters, timed) = botan.pbkdf_timed('PBKDF2(SHA-256)', pw_a, 32, 10)
        self.assertEqual(timed, botan.pbkdf('PBKDF2(SHA-256)', pw_a, 32, iters, t_salt)[2])

        # Every length-taking pwdhash interface must treat a str password
        # identically to its explicit UTF-8 bytes (i.e. it passes the byte
        # length, not the character count) and must not collide pw_a with pw_b.
        def check(derive):
            self.assertEqual(derive(pw_a), derive(pw_a.encode('utf-8')))
            self.assertNotEqual(derive(pw_a), derive(pw_b))

        check(lambda p: botan.pbkdf('PBKDF2(SHA-256)', p, 32, 1000, salt)[2])
        check(lambda p: botan.scrypt(32, p, salt, 16, 1, 1))
        check(lambda p: botan.argon2('Argon2id', 32, p, salt, 8, 1, 1))

        # bcrypt passes a NUL-terminated string; a non-ASCII password must
        # round-trip through generate/verify and not match a different one.
        phash = botan.bcrypt(pw_a, botan.RandomNumberGenerator(), 4)
        self.assertTrue(botan.check_bcrypt(pw_a, phash))
        self.assertFalse(botan.check_bcrypt(pw_b, phash))

    def test_mac(self):

        hmac = botan.MsgAuthCode('HMAC(SHA-256)')
        self.assertEqual(hmac.algo_name(), 'HMAC(SHA-256)')
        self.assertEqual(hmac.minimum_keylength(), 0)
        self.assertEqual(hmac.maximum_keylength(), 8192 if library_at_least(3, 11) else 4096)

        expected = hex_decode('A21B1F5D4CF4F73A4DD939750F7A066A7F98CC131CB16A6692759021CFAB8181')

        hmac.set_key(hex_decode('0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20'))
        hmac.update(hex_decode('616263'))
        produced = hmac.final()
        self.assertEqual(hex_encode(expected), hex_encode(produced))

        hmac.update("abc")
        produced = hmac.final()
        self.assertEqual(hex_encode(expected), hex_encode(produced))

    def test_gmac(self):
        gmac = botan.MsgAuthCode('GMAC(AES-128)')
        self.assertEqual(gmac.algo_name(), 'GMAC(AES-128)')
        gmac.set_key(hex_decode('00000000000000000000000000000000'))
        gmac.set_nonce(hex_decode('000000000000000000000000'))

        expected = hex_decode('58E2FCCEFA7E3061367F1D57A4E7455A')

        produced = gmac.final()

        self.assertEqual(hex_encode(expected), hex_encode(produced))

    def test_rng(self):
        user_rng = botan.RandomNumberGenerator("user")

        output1 = user_rng.get(32)
        output2 = user_rng.get(32)

        self.assertEqual(len(output1), 32)
        self.assertEqual(len(output2), 32)
        self.assertNotEqual(output1, output2)

        output3 = user_rng.get(1021)
        self.assertEqual(len(output3), 1021)

        with self.assertRaisesRegex(botan.BotanException, r".*Unexpected arguments for RNG.*"):
            botan.RandomNumberGenerator("user", unexpected="unexpected")

        system_rng = botan.RandomNumberGenerator('system')

        user_rng.reseed_from_rng(system_rng, 256)

        user_rng.add_entropy('seed material...')

    def test_drbg(self):
        seed = bytes.fromhex(
            '000102030405060708090a0b0c0d0e0f'
            '101112131415161718191a1b1c1d1e1f'
            '2021222324252627')

        drbg = botan.RandomNumberGenerator.drbg('HMAC_DRBG(SHA-256)', seed)
        out = drbg.get(32)
        self.assertEqual(out.hex(),
                         '3f56de71d4c5155cea215d45b6a8a161e623ca06345ce68c29c8cb3326c64595')

        # generate_with_input mixes additional data before generating
        drbg2 = botan.RandomNumberGenerator.drbg('HMAC_DRBG(SHA-256)', seed)
        out2 = drbg2.generate_with_input(32, b'additional input')
        self.assertEqual(out2.hex(),
                         'e327411d65fd4004cd78ee6849177bc205a11a1ba1191c9d648890a7a3aa5dae')

        # add_entropy reseeds the DRBG state
        drbg3 = botan.RandomNumberGenerator.drbg('HMAC_DRBG(SHA-256)', seed)
        drbg3.add_entropy(bytes(32))
        out3 = drbg3.get(32)
        self.assertEqual(out3.hex(),
                         '404b055a2d802320c5a288e0f46559c554425d70938326bf408efb361c7424bf')

    def test_custom_rng(self):
        class CustomRngHandler:
            def __init__(self, hardcoded=False):
                self._entropy_pool = b''
                self._hardcoded = hardcoded

            @property
            def entropy_pool(self):
                return self._entropy_pool

            def get_entropy(self, length):
                if self._hardcoded:
                    return b'x' * length

                if length > len(self._entropy_pool):
                    raise botan.BotanException("Not enough entropy in pool", -10)

                entropy = self._entropy_pool[:length]
                self._entropy_pool = self._entropy_pool[length:]
                return entropy

            def add_entropy(self, data):
                self._entropy_pool += data

        # callback function validation
        self.assertRaises(botan.BotanException, lambda: botan.RandomNumberGenerator("custom"))
        self.assertRaises(botan.BotanException, lambda: botan.RandomNumberGenerator("custom", get_callback=None))
        self.assertRaises(botan.BotanException, lambda: botan.RandomNumberGenerator("custom", add_entropy_callback=lambda x: None))
        self.assertRaises(botan.BotanException, lambda: botan.RandomNumberGenerator("custom", get_callback=lambda x: b'x' * x, unexpected="unexpected"))

        my_custom_rng1 = CustomRngHandler()
        my_custom_rng2 = CustomRngHandler()
        my_custom_rng3 = CustomRngHandler(hardcoded=True)
        custom_rng1 = botan.RandomNumberGenerator("custom",
                                                 get_callback=my_custom_rng1.get_entropy,
                                                 add_entropy_callback=my_custom_rng1.add_entropy)
        custom_rng2 = botan.RandomNumberGenerator("custom",
                                                 get_callback=my_custom_rng2.get_entropy,
                                                 add_entropy_callback=my_custom_rng2.add_entropy)

        # omit the add_entropy_callback as it is optional
        custom_rng3 = botan.RandomNumberGenerator("custom", get_callback=my_custom_rng3.get_entropy)

        self.assertRaises(botan.BotanException, lambda: custom_rng1.get(32))
        self.assertEqual(len(my_custom_rng1.entropy_pool), 0)
        self.assertEqual(len(my_custom_rng2.entropy_pool), 0)

        custom_rng1.add_entropy(b'entropy')
        self.assertEqual(len(my_custom_rng1.entropy_pool), 7)
        self.assertEqual(len(my_custom_rng2.entropy_pool), 0)
        self.assertEqual(len(my_custom_rng3.entropy_pool), 0)

        custom_rng2.add_entropy(b'entropie')
        self.assertEqual(len(my_custom_rng1.entropy_pool), 7)
        self.assertEqual(len(my_custom_rng2.entropy_pool), 8)
        self.assertEqual(len(my_custom_rng3.entropy_pool), 0)

        custom_rng3.add_entropy(b'into the void')
        self.assertEqual(len(my_custom_rng1.entropy_pool), 7)
        self.assertEqual(len(my_custom_rng2.entropy_pool), 8)
        self.assertEqual(len(my_custom_rng3.entropy_pool), 0)

        self.assertEqual(custom_rng1.get(7), b'entropy')
        self.assertEqual(len(my_custom_rng1.entropy_pool), 0)
        self.assertEqual(len(my_custom_rng2.entropy_pool), 8)
        self.assertEqual(len(my_custom_rng3.entropy_pool), 0)

        self.assertEqual(custom_rng2.get(8), b'entropie')
        self.assertEqual(len(my_custom_rng1.entropy_pool), 0)
        self.assertEqual(len(my_custom_rng2.entropy_pool), 0)
        self.assertEqual(len(my_custom_rng3.entropy_pool), 0)

        self.assertEqual(custom_rng3.get(13), b'x' * 13)
        self.assertEqual(len(my_custom_rng1.entropy_pool), 0)
        self.assertEqual(len(my_custom_rng2.entropy_pool), 0)
        self.assertEqual(len(my_custom_rng3.entropy_pool), 0)

    def test_custom_rng_callback_failure(self):
        # Any exception from a callback must be reported as a failure, even
        # a BotanException without an error code
        for exn in [botan.BotanException("failed"),
                    botan.BotanException("failed", 0),
                    botan.BotanException("failed", -10),
                    ValueError("failed"),
                    KeyboardInterrupt()]:
            def fail(*_args, exn=exn):
                raise exn

            rng = botan.RandomNumberGenerator("custom", get_callback=fail)
            self.assertRaises(botan.BotanException, lambda rng=rng: rng.get(16))
            self.assertRaises(botan.BotanException, lambda rng=rng: botan.PrivateKey.create('Ed25519', '', rng))

            rng = botan.RandomNumberGenerator("custom", get_callback=lambda n: b'x' * n, add_entropy_callback=fail)
            self.assertRaises(botan.BotanException, lambda rng=rng: rng.add_entropy(b'entropy'))

    def test_custom_rng_callback_result_type(self):
        class Index:
            def __init__(self, v):
                self._v = v

            def __index__(self):
                return self._v

        # Anything accepted by bytes() as a length must be rejected
        for get_cb in [lambda n: n, lambda n: n == 1, Index]:
            rng = botan.RandomNumberGenerator("custom", get_callback=get_cb)
            self.assertRaises(botan.BotanException, lambda rng=rng: rng.get(1))
            self.assertRaises(botan.BotanException, lambda rng=rng: rng.get(16))
            self.assertRaises(botan.BotanException, lambda rng=rng: botan.PrivateKey.create('Ed25519', '', rng))

        for get_cb in [lambda n: b'x' * n, lambda n: bytearray(b'x' * n), lambda n: memoryview(b'x' * n)]:
            rng = botan.RandomNumberGenerator("custom", get_callback=get_cb)
            self.assertEqual(rng.get(16), b'x' * 16)

    def test_esdm_rng(self):
        try:
            esdm_rng = botan.RandomNumberGenerator("esdm-full")
        except botan.BotanException as ex:
            if ex.error_code() == -40: # Not Implemented
                self.skipTest("No ESDM support in this build")
            else:
                raise

        output1 = esdm_rng.get(32)
        output2 = esdm_rng.get(32)

        self.assertEqual(len(output1), 32)
        self.assertEqual(len(output2), 32)
        self.assertNotEqual(output1, output2)

    def test_tpm2_rng(self):
        if ARGS.tpm2_tcti_name is None or ARGS.tpm2_tcti_name == "disabled":
            self.skipTest("TPM2 runtime tests are disabled")

        try:
            tpm2_ctx = botan.TPM2Context(ARGS.tpm2_tcti_name, ARGS.tpm2_tcti_conf)
        except botan.BotanException as ex:
            if ex.error_code() == -40: # Not Implemented
                self.skipTest("No TPM2 support in this build")
            else:
                raise

        if tpm2_ctx.supports_botan_crypto_backend():
            user_rng = botan.RandomNumberGenerator("user")
            tpm2_ctx.enable_botan_crypto_backend(user_rng)

        session = botan.TPM2UnauthenticatedSession(tpm2_ctx)

        # no TPM context provided
        with self.assertRaisesRegex(botan.BotanException, r".*without a TPM2 context.*"):
            botan.RandomNumberGenerator("tpm2")

        # invalid session object provided
        with self.assertRaisesRegex(botan.BotanException, r".*0 to 3 TPM2Session objects.*"):
            botan.RandomNumberGenerator("tpm2", tpm2_context=tpm2_ctx,
                                                tpm2_sessions=0)

        # too many "sessions" provided
        with self.assertRaisesRegex(botan.BotanException, r".*0 to 3 TPM2Session objects.*"):
            botan.RandomNumberGenerator("tpm2", tpm2_context=tpm2_ctx,
                                                tpm2_sessions=[session, None, None, None])

        # unexpected kwarg provided
        with self.assertRaisesRegex(botan.BotanException, r".*Unexpected arguments for TPM2.*"):
            botan.RandomNumberGenerator("tpm2", tpm2_context=tpm2_ctx,
                                                unexpected_arg="unexpected")

        # session provided as a single session (not wrapped into an Iterable)
        tpm2_rng = botan.RandomNumberGenerator("tpm2", tpm2_context=tpm2_ctx, tpm2_sessions=session)

        output1 = tpm2_rng.get(32)
        output2 = tpm2_rng.get(32)

        self.assertEqual(len(output1), 32)
        self.assertEqual(len(output2), 32)
        self.assertNotEqual(output1, output2)
        tpm2_rng.add_entropy('xkcd #221: 4 - chosen by fair dice roll')

        # session provided wrapped into an Iterable
        tpm2_rng2 = botan.RandomNumberGenerator("tpm2", tpm2_context=tpm2_ctx, tpm2_sessions=[session])
        output3 = tpm2_rng2.get(32)

        self.assertEqual(len(output3), 32)
        self.assertNotEqual(output2, output3)

    def _tpm2_context(self):
        if ARGS.tpm2_tcti_name is None or ARGS.tpm2_tcti_name == "disabled":
            self.skipTest("TPM2 runtime tests are disabled")

        try:
            return botan.TPM2Context(ARGS.tpm2_tcti_name, ARGS.tpm2_tcti_conf)
        except botan.BotanException as ex:
            if ex.error_code() == -40: # Not Implemented
                self.skipTest("No TPM2 support in this build")
            raise

    def test_tpm2_sessions_are_released(self):
        tpm2_ctx = self._tpm2_context()

        # Exceeds the number of sessions a TPM can hold at once
        for _ in range(256):
            session = botan.TPM2UnauthenticatedSession(tpm2_ctx)
            del session
            gc.collect()

    def test_tpm2_failed_enable_retains_previous_rng(self):
        tpm2_ctx = self._tpm2_context()

        if not tpm2_ctx.supports_botan_crypto_backend():
            self.skipTest("No TPM2 crypto backend support in this build")

        requests = []

        def get_random(length):
            requests.append(length)
            return os.urandom(length)

        tpm2_ctx.enable_botan_crypto_backend(botan.RandomNumberGenerator("custom", get_callback=get_random))

        # The backend can only be enabled once
        with self.assertRaises(botan.BotanException):
            tpm2_ctx.enable_botan_crypto_backend(botan.RandomNumberGenerator("user"))
        gc.collect()

        requests.clear()
        session = botan.TPM2UnauthenticatedSession(tpm2_ctx)
        tpm2_rng = botan.RandomNumberGenerator("tpm2", tpm2_context=tpm2_ctx, tpm2_sessions=session)
        self.assertEqual(len(tpm2_rng.get(32)), 32)
        self.assertNotEqual(requests, [])

    def test_tpm2_context_outlived_by_rng(self):
        tpm2_ctx = self._tpm2_context()

        if tpm2_ctx.supports_botan_crypto_backend():
            tpm2_ctx.enable_botan_crypto_backend(botan.RandomNumberGenerator("user"))

        session = botan.TPM2UnauthenticatedSession(tpm2_ctx)
        tpm2_rng = botan.RandomNumberGenerator("tpm2", tpm2_context=tpm2_ctx, tpm2_sessions=session)
        del session
        del tpm2_ctx
        gc.collect()

        self.assertEqual(len(tpm2_rng.get(32)), 32)

    def test_hash(self):

        try:
            _h = botan.HashFunction('NoSuchHash')
        except botan.BotanException as e:
            self.assertEqual(str(e), "botan_hash_init failed: -40 (Not implemented)")

        sha256 = botan.HashFunction('SHA-256')
        self.assertEqual(sha256.algo_name(), 'SHA-256')
        self.assertEqual(sha256.output_length(), 32)
        self.assertEqual(sha256.block_size(), 64)

        sha256.update('ignore this please')
        sha256.clear()
        sha256.update('a')
        hash1 = sha256.final()

        self.assertEqual(hex_encode(hash1), "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb")

        sha256.update(hex_decode('61'))
        sha256_2 = sha256.copy_state()
        sha256.update(hex_decode('6263'))
        h2 = sha256.final()
        self.assertEqual(hex_encode(h2), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

        self.assertEqual(hex_encode(sha256_2.final()), hex_encode(hash1))

        sha256.update(hex_decode('C2AF5C5F28E38384295F2FC2AF'))
        self.assertEqual(hex_encode(sha256.final()),
                         "08bfce15fd2406114825ee6f770a06b1b00c129cb48fcddc54ef58b5de48bdf5")

        sha256.update(r'¯\_(ツ)_/¯')
        self.assertEqual(hex_encode(sha256.final()),
                         "08bfce15fd2406114825ee6f770a06b1b00c129cb48fcddc54ef58b5de48bdf5")

    def test_hash_security_level(self):
        sha1 = botan.HashFunction('SHA-1')
        self.assertEqual(sha1.security_level(), 61)

        sha256 = botan.HashFunction('SHA-256')
        self.assertEqual(sha256.security_level(), 128)

    def test_xof(self):
        shake128 = botan.XOF('SHAKE-128')

        try:
            _h = botan.XOF('NoSuchXof')
        except botan.BotanException as e:
            self.assertEqual(str(e), "botan_xof_init failed: -40 (Not implemented)")

        self.assertEqual(shake128.algo_name(), 'SHAKE-128')
        self.assertEqual(shake128.block_size(), 168)
        self.assertTrue(shake128.accepts_input())

        shake128.update('ignore this please')
        shake128.clear()
        shake128.update(hex_decode("32a36452a646beba4bf611e0bf2cfcb6"))

        shake128_2 = shake128.copy_state()
        self.assertTrue(shake128_2.accepts_input())

        self.assertEqual(hex_encode(shake128.output(8)), "3df0ccef456072f3")
        self.assertFalse(shake128.accepts_input())
        self.assertEqual(hex_encode(shake128.output(8)), "daa5642d4b02bd5f")

        self.assertEqual(hex_encode(shake128_2.output(4)), "3df0ccef")
        self.assertFalse(shake128_2.accepts_input())
        shake128_3 = shake128_2.copy_state()
        self.assertFalse(shake128_3.accepts_input())
        self.assertEqual(hex_encode(shake128_3.output(12)), "456072f3daa5642d4b02bd5f")

        with self.assertRaises(botan.BotanException):
            shake128.update('no more input accepted')

    def test_cipher(self):
        for mode in ['AES-128/CTR-BE', 'Serpent/GCM', 'ChaCha20Poly1305', 'AES-128/CBC/PKCS7']:
            try:
                enc = botan.SymmetricCipher(mode, encrypt=True)
            except botan.BotanException as e:
                raise RuntimeError("Failed to create encrypting cipher for " + mode) from e

            if mode == 'AES-128/CTR-BE':
                self.assertEqual(enc.algo_name(), 'CTR-BE(AES-128)')
                self.assertFalse(enc.is_authenticated())
                self.assertEqual(enc.update_granularity(), 1)
                self.assertGreater(enc.ideal_update_granularity(), 1)
            elif mode == 'Serpent/GCM':
                self.assertEqual(enc.algo_name(), 'Serpent/GCM(16)')
                self.assertTrue(enc.is_authenticated())
                self.assertEqual(enc.update_granularity(), 1 if library_at_least(3, 7) else 16)
                self.assertGreater(enc.ideal_update_granularity(), 16)
            elif mode == 'ChaCha20Poly1305':
                self.assertEqual(enc.algo_name(), 'ChaCha20Poly1305')
                self.assertTrue(enc.is_authenticated())
                self.assertEqual(enc.update_granularity(), 1)
                self.assertGreater(enc.ideal_update_granularity(), 1)
            elif mode == 'AES-128/CBC/PKCS7':
                self.assertEqual(enc.algo_name(), 'AES-128/CBC/PKCS7')
                self.assertFalse(enc.is_authenticated())
                self.assertEqual(enc.update_granularity(), 16)
                self.assertGreater(enc.ideal_update_granularity(), 16)

            (kmin, kmax) = enc.key_length()

            self.assertLessEqual(kmin, kmax)

            rng = botan.RandomNumberGenerator()
            iv = rng.get(enc.default_nonce_length())
            key = rng.get(kmax)
            pt = rng.get(21)

            enc.set_key(key)
            enc.start(iv)

            update_result = enc.update('')
            assert not update_result

            ct = enc.finish(pt)

            try:
                dec = botan.SymmetricCipher(mode, encrypt=False)
            except botan.BotanException as e:
                raise RuntimeError("Failed to create decrypting cipher for " + mode) from e
            dec.set_key(key)
            dec.start(iv)
            decrypted = dec.finish(ct)

            self.assertEqual(decrypted, pt)

    def test_cipher_split_message(self):
        if not library_at_least(3, 10):
            self.skipTest("Loaded library does not retain output if the buffer is too small")

        def process(mode, encrypt, key, msg, split):
            cipher = botan.SymmetricCipher(mode, encrypt=encrypt)
            cipher.set_key(key)
            cipher.start(bytes(cipher.default_nonce_length()))
            output = b''
            if split:
                granularity = cipher.update_granularity()
                # The final input must include the entire tag
                min_final = max(1, cipher.tag_length())
                while len(msg) >= granularity + min_final:
                    output += cipher.update(msg[:granularity])
                    msg = msg[granularity:]
            return output + cipher.finish(msg)

        for mode, key_len in [
                ('AES-128/GCM', 16),
                ('AES-128/OCB', 16),
                ('AES-128/CBC/PKCS7', 16),
                ('CBC(AES-128)', 16),
                # These produce no output until the end of the message
                ('AES-128/CCM', 16),
                ('AES-128/GCM-SIV', 16),
                ('AES-128/SIV', 32),
        ]:
            key = bytes(range(key_len))
            for pt_len in [32, 53, 64, 200]:
                with self.subTest(mode=mode, pt_len=pt_len):
                    pt = bytes(i % 251 for i in range(pt_len))
                    ct = process(mode, True, key, pt, split=False)
                    self.assertGreater(len(ct), len(pt))
                    self.assertEqual(process(mode, True, key, pt, split=True), ct)
                    self.assertEqual(process(mode, False, key, ct, split=False), pt)
                    self.assertEqual(process(mode, False, key, ct, split=True), pt)

    def test_cipher_unaligned_update(self):
        key = bytes(16)
        iv = bytes(16)
        pt = b'A' * 56

        cipher = botan.SymmetricCipher('AES-128/CBC/PKCS7')
        cipher.set_key(key)
        cipher.start(iv)
        ct = cipher.finish(pt)

        cipher.start(iv)
        for bad_len in [1, 15, 40]:
            with self.assertRaises(botan.BotanException):
                cipher.update(pt[:bad_len])

        # The rejected updates did not affect the cipher state
        self.assertEqual(cipher.update(pt[:32]) + cipher.finish(pt[32:]), ct)

    def test_mceliece(self):
        rng = botan.RandomNumberGenerator()
        mce_priv = botan.PrivateKey.create('McEliece', '2960,57', rng)
        mce_pub = mce_priv.get_public_key()
        self.assertEqual(mce_pub.estimated_strength(), 128)

    def test_rsa_load_store(self):

        rsa_priv_pem = """-----BEGIN PRIVATE KEY-----
MIICeAIBADANBgkqhkiG9w0BAQEFAASCAmIwggJeAgEAAoGBALWtiBjcofJW/4+r
CIjQZn2V3yCYsNIBpMdVkNPr36FZ3ZHGSv2ggmCe+IWy0fTcBVyP+fo3HC8zmOC2
EsYDFRExyB2zIsjRXlPrVrTfcyXwUEaInLJQId5CguFrmyj1y7K43ezg+OTop39n
TyaukrciCSCh++Q/UQOanHnR8ctrAgMBAAECgYBPfKySgBmk31ZyA7k4rsFgye01
JEkcoNZ41iGG7ujJffl4maLew9a3MmZ2jI3azVbVMDMFPA5rQm5tRowBMYEJ5oBc
LP4AP41Lujfa+vua6l3t94bAV+CufZiY0297FcPbGqNu+xSQ2Bol2uHh9mrcgQUs
fevA50KOLR9hv4zH6QJBAPCOKiExONtVhJn8qVPCBlJ8Vjjnt9Uno5EzMBAKMbZi
OySkGwo9/9LUWO03r7tjrGSy5jJk+iOrcLeDl6zETfkCQQDBV6PpD/3ccQ1IfWcw
jG8yik0bIuXgrD0uW4g8Cvj+05wrv7RYPHuFtj3Rtb94YjtgYn7QvjH7y88XmTC4
2k2DAkEA4E9Ae7kBUoz42/odDswyxwHICMIRyoJu5Ht9yscmufH5Ql6AFFnhzf9S
eMjfZfY4j6G+Q6mjElXQAl+DtIdMSQJBAJzdMkuBggI8Zv6NYA9voThsJSsDIWcr
12epM9sjO+nkXizQmM2OJNnThkyDHRna+Tm2MBXEemFEdn06+ODBnWkCQQChAbG4
255RiCuYdrfiTPF/WLtvRyGd1LRwHcYIW4mJFPzxYAMTwQKbppLAnxw73vyef/zC
2BgXEW02tjRBtgZ+
-----END PRIVATE KEY-----
"""

        rsa_pub_pem = """-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC1rYgY3KHyVv+PqwiI0GZ9ld8g
mLDSAaTHVZDT69+hWd2Rxkr9oIJgnviFstH03AVcj/n6NxwvM5jgthLGAxURMcgd
syLI0V5T61a033Ml8FBGiJyyUCHeQoLha5so9cuyuN3s4Pjk6Kd/Z08mrpK3Igkg
ofvkP1EDmpx50fHLawIDAQAB
-----END PUBLIC KEY-----
"""

        rsapriv = botan.PrivateKey.load(rsa_priv_pem)

        self.assertEqual(rsapriv.to_pem(), rsa_priv_pem)

        # RSA does not provide a dedicated raw encoding for its keys
        with self.assertRaisesRegex(botan.BotanException, r".*Not implemented.*"):
            rsapriv.to_raw()

        rsapub = rsapriv.get_public_key()
        self.assertEqual(rsapub.to_pem(), rsa_pub_pem)

        # RSA does not provide a dedicated raw encoding for its keys
        with self.assertRaisesRegex(botan.BotanException, r".*Not implemented.*"):
            rsapub.to_raw()

        rsapub = botan.PublicKey.load(rsa_pub_pem)
        self.assertEqual(rsapub.to_pem(), rsa_pub_pem)
        if library_at_least(3, 2):
            with self.assertRaisesRegex(botan.BotanException, r".*Only ECC keys.*"):
                rsapub.used_explicit_encoding()

        n = 0xB5AD8818DCA1F256FF8FAB0888D0667D95DF2098B0D201A4C75590D3EBDFA159DD91C64AFDA082609EF885B2D1F4DC055C8FF9FA371C2F3398E0B612C603151131C81DB322C8D15E53EB56B4DF7325F05046889CB25021DE4282E16B9B28F5CBB2B8DDECE0F8E4E8A77F674F26AE92B7220920A1FBE43F51039A9C79D1F1CB6B
        e = 0x10001

        rsapub2 = botan.PublicKey.load_rsa(n, e)
        self.assertEqual(rsapub2.to_pem(), rsa_pub_pem)

        self.assertEqual(rsapub2.get_field("n"), n)
        self.assertEqual(rsapub2.get_field("e"), e)

    def test_privkey_load_der(self):
        # Verify that PrivateKey.load() works with both PEM and DER
        rng = botan.RandomNumberGenerator()
        priv = botan.PrivateKey.create('RSA', '2048', rng)

        pem = priv.export(True)
        der = priv.export(False)

        priv_from_pem = botan.PrivateKey.load(pem)
        self.assertEqual(priv_from_pem.to_pem(), pem)

        priv_from_der = botan.PrivateKey.load(der)
        self.assertEqual(priv_from_der.to_pem(), pem)

    def test_key_crypto(self):
        rng = botan.RandomNumberGenerator()
        priv = botan.PrivateKey.create('RSA', '1024', rng)
        passphrase = "super secret tell noone"

        for is_pem in [True, False]:
            ref_val = priv.export(is_pem)

            enc1 = priv.export_encrypted(passphrase, rng, is_pem, msec=10)
            dec1 = botan.PrivateKey.load(enc1, passphrase)
            self.assertEqual(dec1.export(is_pem), ref_val)

            pem2 = priv.export_encrypted(passphrase, rng, is_pem, msec=10, cipher="AES-128/SIV")
            dec2 = botan.PrivateKey.load(pem2, passphrase)
            self.assertEqual(dec2.export(is_pem), ref_val)

            pem3 = priv.export_encrypted(passphrase, rng, is_pem, msec=10, cipher="AES-128/GCM", pbkdf="Scrypt")
            dec3 = botan.PrivateKey.load(pem3, passphrase)
            self.assertEqual(dec3.export(is_pem), ref_val)

    def test_stateful_operations(self):
        rng = botan.RandomNumberGenerator()
        priv1 = botan.PrivateKey.create('RSA', '1024', rng)
        self.assertEqual(priv1.stateful_operation(), False)

        try:
            remaining = priv1.remaining_operations()
        except botan.BotanException as e:
            self.assertEqual(str(e), "botan_privkey_remaining_operations failed: -3 (No value available)")

        priv2 = botan.PrivateKey.create('XMSS', 'XMSS-SHA2_10_256', rng)
        self.assertEqual(priv2.stateful_operation(), True)

        remaining = priv2.remaining_operations()
        self.assertEqual(remaining, 1024)

    def test_check_key(self):
        n = 0xc64bad5b1c8ec30ba72ed8b5374ef8989fefb771c7c9e68c3598d73170df75403f7571f5ebd2f69008741fcd04319a7f10a296b2fbd1038bbfc5e4d83ef17d6a495cfeef9d779b9910bfb48bd891860f85fa26ac9a420d2d3c6c2ec30636fea3fbdb5ef3a372e5f217b211deb59229b01d43ee71b1e87e5ffe185a9eb3ec696f
        e = 0x10001

        rng = botan.RandomNumberGenerator()

        rsapub = botan.PublicKey.load_rsa(n, e)
        self.assertTrue(rsapub.check_key(rng))

        # invalid
        try:
            rsapub = botan.PublicKey.load_rsa(n - 1, e)
        except botan.BotanException as e:
            self.assertRegex(str(e), r"botan_pubkey_load_rsa failed: -1 \(Invalid input\): Invalid RSA public key (modulus|parameters)")

    def _pksign_roundtrips(self, sk, pk, param_str):
        def verify_positive_and_negative(verifier, sig):
            self.assertTrue(verifier.check_signature(sig))
            invalid_sig = bytes(sig[0] ^ 0xFF) + sig[1:]
            self.assertFalse(verifier.check_signature(invalid_sig))

        rng = botan.RandomNumberGenerator()
        msg = "test message"
        raw_bytes = bytes.fromhex("8100112233445566778899AABBCCDDEEFF") # these bytes can't be decoded as UTF-8!

        # Check that update() takes UTF-8 data
        signer = botan.PKSign(sk, param_str)
        signer.update(msg[:3])
        signer.update(msg[3:])
        sig = signer.finish(rng)

        verify = botan.PKVerify(pk, param_str)
        verify.update(msg[:5])
        verify.update(msg[5:])
        verify_positive_and_negative(verify, sig)

        # Check that update() takes raw bytes
        signer = botan.PKSign(sk, param_str)
        signer.update(raw_bytes[:7])
        signer.update(raw_bytes[7:])
        sig = signer.finish(rng)

        verify = botan.PKVerify(pk, param_str)
        verify.update(raw_bytes)
        verify_positive_and_negative(verify, sig)

        # Check that update() can take both UTF-8 and raw bytes
        signer = botan.PKSign(sk, param_str)
        signer.update(msg)
        sig = signer.finish(rng)

        verify = botan.PKVerify(pk, param_str)
        verify.update(msg.encode("utf-8"))
        self.assertTrue(verify.check_signature(sig))

        # Check with an empty message
        signer = botan.PKSign(sk, param_str)
        sig = signer.finish(rng)

        verify = botan.PKVerify(pk, param_str)
        verify_positive_and_negative(verify, sig)

    def test_pksign_utf8_input(self):
        # A Python str's character count can be shorter than the length of its
        # UTF-8 encoding. PKSign must pass the encoded byte length to the FFI,
        # both for a single update and when the message is split across calls.
        rng = botan.RandomNumberGenerator()
        private_key = botan.PrivateKey.create('RSA', '1024', rng)
        public_key = private_key.get_public_key()
        unicode_msg = "sign this: café € 😀"

        for updates in [[unicode_msg], ["sign this: ", "café ", "€ ", "😀"]]:
            with self.subTest(updates=updates):
                signer = botan.PKSign(private_key, 'PKCS1v15(SHA-256)')
                for update in updates:
                    signer.update(update)
                signature = signer.finish(rng)

                verifier = botan.PKVerify(public_key, 'PKCS1v15(SHA-256)')
                verifier.update(unicode_msg.encode('utf-8'))
                self.assertTrue(verifier.check_signature(signature))

    @staticmethod
    def _ecc_sec1_convert_to_compressed(uncompressed_sec1):
        assert uncompressed_sec1[0] == 0x04
        is_odd = uncompressed_sec1[-1] & 0x01 != 0
        x = uncompressed_sec1[1:1 + (len(uncompressed_sec1) - 1) // 2]
        return (b"\x03" if is_odd else b"\x02") + x

    def test_rsa(self):
        rng = botan.RandomNumberGenerator()
        rsapriv = botan.PrivateKey.create('RSA', '1024', rng)
        self.assertEqual(rsapriv.algo_name(), 'RSA')

        priv_pem = rsapriv.to_pem()
        priv_der = rsapriv.to_der()

        self.assertEqual(priv_pem[0:28], "-----BEGIN PRIVATE KEY-----\n")
        self.assertGreater(len(priv_pem), len(priv_der))

        rsapub = rsapriv.get_public_key()
        self.assertEqual(rsapub.algo_name(), 'RSA')
        self.assertEqual(rsapub.estimated_strength(), 80)

        pub_pem = rsapub.to_pem()
        pub_der = rsapub.to_der()

        self.assertEqual(pub_pem[0:27], "-----BEGIN PUBLIC KEY-----\n")
        self.assertGreater(len(pub_pem), len(pub_der))

        enc = botan.PKEncrypt(rsapub, "OAEP(SHA-256)")
        dec = botan.PKDecrypt(rsapriv, "OAEP(SHA-256)")

        symkey = rng.get(32)
        ctext = enc.encrypt(symkey, rng)

        ptext = dec.decrypt(ctext)

        self.assertEqual(ptext, symkey)

        self._pksign_roundtrips(rsapriv, rsapub, "PSS(SHA-384)")

        salt = b'saltyseawater'
        kem_e = botan.KemEncrypt(rsapub, 'KDF2(SHA-256)')
        (shared_key, encap_key) = kem_e.create_shared_key(rng, salt, 32)
        self.assertEqual(len(shared_key), 32)
        self.assertEqual(len(encap_key), 1024//8)

        kem_d = botan.KemDecrypt(rsapriv, 'KDF2(SHA-256)')
        shared_key_d = kem_d.decrypt_shared_key(salt, 32, encap_key)
        self.assertEqual(shared_key, shared_key_d)

    # TODO(Botan4) remove this when Kyber R3 is dropped
    def test_kyber(self):
        rng = botan.RandomNumberGenerator()

        kyber_priv = botan.PrivateKey.create('Kyber', 'Kyber-1024-r3', rng)
        kyber_pub = kyber_priv.get_public_key()

        salt = rng.get(16)
        kem_e = botan.KemEncrypt(kyber_pub, 'KDF2(SHA-256)')
        (shared_key, encap_key) = kem_e.create_shared_key(rng, salt, 32)
        self.assertEqual(len(shared_key), 32)
        self.assertEqual(len(encap_key), 1568)

        kem_d = botan.KemDecrypt(kyber_priv, 'KDF2(SHA-256)')
        shared_key_d = kem_d.decrypt_shared_key(salt, 32, encap_key)
        self.assertEqual(shared_key, shared_key_d)

    def test_ecdsa(self):
        rng = botan.RandomNumberGenerator()

        hash_fn = 'SHA-256'
        group = 'secp256r1'
        msg = 'test message'

        if not botan.ECGroup.supports_named_group(group):
            self.skipTest("No secp256r1 group support in this build")
            return

        priv = botan.PrivateKey.create('ECDSA', group, rng)
        pub = priv.get_public_key()
        self.assertEqual(pub.get_field('public_x'), priv.get_field('public_x'))
        self.assertEqual(pub.get_field('public_y'), priv.get_field('public_y'))

        self._pksign_roundtrips(priv, pub, hash_fn)

        signer = botan.PKSign(priv, hash_fn, True)
        signer.update(msg)
        signature = signer.finish(rng)

        verifier = botan.PKVerify(pub, hash_fn)
        verifier.update(msg)
        #fails because DER/not-DER mismatch
        self.assertFalse(verifier.check_signature(signature))

        verifier = botan.PKVerify(pub, hash_fn, True)
        verifier.update(msg)
        self.assertTrue(verifier.check_signature(signature))

        # Load public key from components
        pub_x = pub.get_field('public_x')
        pub_y = priv.get_field('public_y')
        pub2 = botan.PublicKey.load_ecdsa(group, pub_x, pub_y)
        self._pksign_roundtrips(priv, pub2, hash_fn)

        # Load private key from component
        priv2 = botan.PrivateKey.load_ecdsa(group, priv.get_field('x'))
        self._pksign_roundtrips(priv2, pub, hash_fn)

        # Load public key from SEC.1 encoding
        uncompressed_sec1 = pub.to_raw()
        pub3 = botan.PublicKey.load_ecdsa_sec1(group, uncompressed_sec1)
        self._pksign_roundtrips(priv, pub3, hash_fn)

        compressed_sec1 = BotanPythonTests._ecc_sec1_convert_to_compressed(uncompressed_sec1)
        pub4 = botan.PublicKey.load_ecdsa_sec1(group, compressed_sec1)
        self._pksign_roundtrips(priv, pub4, hash_fn)

    def test_sm2(self):
        rng = botan.RandomNumberGenerator()

        hash_fn = 'SM3'
        group = 'sm2p256v1'

        if not botan.ECGroup.supports_named_group(group):
            self.skipTest("No sm2p256v1 group support in this build")
            return

        priv = botan.PrivateKey.create('SM2', group, rng)
        pub = priv.get_public_key()
        self.assertEqual(pub.get_field('public_x'), priv.get_field('public_x'))
        self.assertEqual(pub.get_field('public_y'), priv.get_field('public_y'))

        self._pksign_roundtrips(priv, pub, hash_fn)

        # Load public key from components
        pub_x = pub.get_field('public_x')
        pub_y = priv.get_field('public_y')
        pub2 = botan.PublicKey.load_sm2(group, pub_x, pub_y)
        self._pksign_roundtrips(priv, pub2, hash_fn)

        # Load private key from component
        priv2 = botan.PrivateKey.load_sm2(group, priv.get_field('x'))
        self._pksign_roundtrips(priv2, pub, hash_fn)

        # Load public key from SEC.1 encoding
        uncompressed_sec1 = pub.to_raw()
        pub3 = botan.PublicKey.load_sm2_sec1(group, uncompressed_sec1)
        self._pksign_roundtrips(priv, pub3, hash_fn)

        compressed_sec1 = BotanPythonTests._ecc_sec1_convert_to_compressed(uncompressed_sec1)
        pub4 = botan.PublicKey.load_sm2_sec1(group, compressed_sec1)
        self._pksign_roundtrips(priv, pub4, hash_fn)

        if library_at_least(3, 14):
            # demonstrate loading SM2 key from nothing but an ec point
            ec_point = botan.ECPoint.from_xy(botan.ECGroup.from_name(group), botan.MPI(pub_x), botan.MPI(pub_y))
            ec_group = ec_point.get_group()
            x, y = ec_point.to_mpi_xy()
            pub5 = botan.PublicKey.load_sm2(ec_group.get_curve_oid().to_name(), x, y)
            self._pksign_roundtrips(priv, pub5, hash_fn)

    def test_sm2_encryption(self):
        rng = botan.RandomNumberGenerator()
        key = botan.PrivateKey.create('SM2', 'sm2p256v1', rng)
        enc = botan.PKEncrypt(key.get_public_key(), 'SM3')
        dec = botan.PKDecrypt(key, 'SM3')

        # With the longer message the ciphertext exceeds the length estimated by the library
        for msg_len in [1, 32, 70000]:
            msg = b'A' * msg_len
            self.assertEqual(dec.decrypt(enc.encrypt(msg, rng)), msg)

    def test_ecdh(self):
        a_rng = botan.RandomNumberGenerator('user')
        b_rng = botan.RandomNumberGenerator('user')

        kdf = 'KDF2(SHA-384)'

        if botan.ECGroup.supports_application_specific_group():
            # This is a DER-encoded EC public key with an explicitly encoded group
            # that is almost like secp256r1 but with a different prime modulus.
            pub_almost_secp256r1 = bytes.fromhex("""308201333081ec06072a8648ce3d0201
                3081e0020101302c06072a8648ce3d0101022100fd091059a6893635f900e9449d63
                f572b2aebc4cff7b4e5e33f1b200e8bbc1453044042002f6efa55976c9cb06ff16bb
                629c0a8d4d5143b40084b1a1cc0e4dff17443eb704205ac635d8aa3a93e7b3ebbd55
                769886bc651d06b0cc53b0f63bce3c3e27d2604b0441040000000000000000000006
                597fa94b1fd90000000000000000000000000000021b8c7dd77f9a95627922eceefe
                a73f028f1ec95ba9b8fa95a3ad24bdf9fff414022100ffffffff00000000ffffffff
                ffffffffbce6faada7179e84f3b9cac2fc6325510201010342000400000000000000
                00000006597fa94b1fd90000000000000000000000000000021b8c7dd77f9a956279
                22eceefea73f028f1ec95ba9b8fa95a3ad24bdf9fff414""")

            with self.assertRaisesRegex(botan.BotanException, r".*Hasse bound.*"):
                botan.PublicKey.load(pub_almost_secp256r1)

        for grp in ['secp256r1', 'secp384r1', 'brainpool256r1']:
            if not botan.ECGroup.supports_named_group(grp):
                continue

            a_priv = botan.PrivateKey.create('ECDH', grp, a_rng)
            b_priv = botan.PrivateKey.create('ECDH', grp, b_rng)

            a_op = botan.PKKeyAgreement(a_priv, kdf)
            b_op = botan.PKKeyAgreement(b_priv, kdf)

            a_pubv = a_op.public_value()
            b_pubv = b_op.public_value()

            a_pub_pt = a_priv.get_public_key().get_public_point()
            b_pub_pt = b_priv.get_public_key().get_public_point()
            a_pub_raw = a_priv.get_public_key().to_raw()

            self.assertEqual(a_op.public_value(), a_pub_pt)
            self.assertEqual(b_op.public_value(), b_pub_pt)
            self.assertEqual(a_pub_raw, a_pubv)
            self.assertFalse(a_priv.get_public_key().used_explicit_encoding())
            self.assertFalse(b_priv.get_public_key().used_explicit_encoding())

            salt = a_rng.get(8) + b_rng.get(8)

            a_key = a_op.agree(b_pubv, 32, salt)
            b_key = b_op.agree(a_pubv, 32, salt)

            self.assertEqual(a_key, b_key)

            a_pem = a_priv.to_pem()

            a_priv_x = a_priv.get_field('x')

            new_a = botan.PrivateKey.load_ecdh(grp, a_priv_x)

            self.assertEqual(a_pem, new_a.to_pem())

            a_raw = hex_encode(a_priv.to_raw())
            self.assertEqual(int(a_raw, base=16), a_priv_x)

            uncompressed_sec1 = a_priv.get_public_key().to_raw()
            compressed_sec1 = BotanPythonTests._ecc_sec1_convert_to_compressed(uncompressed_sec1)
            new_a_pub1 = botan.PublicKey.load_ecdh_sec1(grp, uncompressed_sec1)
            new_a_pub2 = botan.PublicKey.load_ecdh_sec1(grp, compressed_sec1)
            self.assertEqual(new_a_pub1.to_raw(), new_a_pub2.to_raw())
            self.assertEqual(new_a_pub1.to_raw(), a_priv.get_public_key().to_raw())
            b_op2 = botan.PKKeyAgreement(b_priv, kdf)
            b_key2 = b_op2.agree(compressed_sec1, 32, salt)
            self.assertEqual(b_key2, b_key)


    def test_rfc7748_kex(self):
        rng = botan.RandomNumberGenerator()

        for alg in ['X25519', 'X448']:
            a_priv = botan.PrivateKey.create(alg, '', rng)
            b_priv = botan.PrivateKey.create(alg, '', rng)

            a_op = botan.PKKeyAgreement(a_priv, "Raw")
            b_op = botan.PKKeyAgreement(b_priv, "Raw")

            a_pubv = a_op.public_value()
            b_pubv = b_op.public_value()

            salt = b""

            a_key = a_op.agree(b_pubv, 0, salt)
            b_key = b_op.agree(a_pubv, 0, salt)

            self.assertEqual(a_key, b_key)
            self.assertEqual(len(a_key), a_op.underlying_output_length())

    def test_eddsa(self):
        rng = botan.RandomNumberGenerator()

        for alg in ['Ed25519', 'Ed448']:
            priv = botan.PrivateKey.create(alg, '', rng)
            pub = priv.get_public_key()
            self._pksign_roundtrips(priv, pub, "")

    def test_pubkey_load_der_pem(self):
        def read(name):
            with open(test_data("src/tests/data/x509/misc/parse_file/" + name), 'rb') as f:
                return f.read()

        der = read("pub.der")
        pem = read("pub.pem").decode('ascii')
        cert_pem = read("cert.pem").decode('ascii')

        self.assertEqual(botan.PublicKey.load_der(der).to_der(), der)
        self.assertEqual(botan.PublicKey.load_pem(pem).to_der(), der)
        self.assertEqual(botan.PublicKey.load_pem(pem.encode('utf-8')).to_der(), der)
        self.assertEqual(botan.PublicKey.load_pem(cert_pem + "Some text\n" + pem).to_der(), der)

        for fn, val in [(botan.PublicKey.load_pem, pem + pem),
                        (botan.PublicKey.load_pem, cert_pem),
                        (botan.PublicKey.load_pem, der),
                        (botan.PublicKey.load_der, pem.encode('utf-8')),
                        (botan.PublicKey.load_der, der + b'\x00')]:
            with self.assertRaises(botan.BotanException):
                fn(val)

    def test_x509_load_der_pem(self):
        def read(name):
            with open(test_data("src/tests/data/x509/" + name), 'rb') as f:
                return f.read()

        der = read("misc/parse_file/cert.der")
        pem = read("misc/parse_file/cert.pem").decode('ascii')
        chain_pem = read("misc/parse_file/chain.pem").decode('ascii')
        pub_pem = read("misc/parse_file/pub.pem").decode('ascii')

        def der_of(obj):
            return obj.binary_values(botan.X509ValueType.DER_ENCODING)[0]

        self.assertEqual(der_of(botan.X509Cert.load_der(der)), der)
        self.assertEqual(der_of(botan.X509Cert.load_pem(pem)), der)
        self.assertEqual(der_of(botan.X509Cert.load_pem(pem.encode('utf-8'))), der)
        self.assertEqual(der_of(botan.X509Cert.load_pem(pub_pem + "Some text\n" + pem)), der)

        for fn, val in [(botan.X509Cert.load_pem, chain_pem),
                        (botan.X509Cert.load_pem, pub_pem),
                        (botan.X509Cert.load_pem, der),
                        (botan.X509Cert.load_der, pem.encode('utf-8')),
                        (botan.X509Cert.load_der, der + b'\x00')]:
            with self.assertRaises(botan.BotanException):
                fn(val)

        crl_der = read("nist/test02/int.crl")
        crl = botan.X509CRL.load_der(crl_der)
        self.assertEqual(der_of(crl), crl_der)
        crl_pem = crl.string_values(botan.X509ValueType.PEM_ENCODING)[0]
        self.assertEqual(der_of(botan.X509CRL.load_pem(pub_pem + crl_pem)), crl_der)

        for fn, val in [(botan.X509CRL.load_pem, crl_pem + crl_pem),
                        (botan.X509CRL.load_pem, pem),
                        (botan.X509CRL.load_der, der),
                        (botan.X509CRL.load_der, crl_der + b'\x00')]:
            with self.assertRaises(botan.BotanException):
                fn(val)

    def test_certs(self):
        cert = botan.X509Cert(filename=test_data("src/tests/data/x509/ecc/isrg-root-x2.pem"))
        pubkey = cert.subject_public_key()

        self.assertEqual(len(cert.subject_public_key_bits()), 118)

        self.assertEqual(pubkey.algo_name(), 'ECDSA')
        self.assertEqual(pubkey.estimated_strength(), 192)

        self.assertEqual(cert.fingerprint("SHA-1"),
                         "BD:B1:B9:3C:D5:97:8D:45:C6:26:14:55:F8:DB:95:C7:5A:D1:53:AF")

        self.assertEqual(hex_encode(cert.serial_number()), "41d29dd172eaeea780c12c6ce92f8752")
        self.assertEqual(hex_encode(cert.subject_key_id()),
                         "7c4296aede4b483bfa92f89e8ccf6d8ba9723795")

        self.assertEqual(cert.subject_dn('Name', 0), 'ISRG Root X2')
        self.assertEqual(cert.subject_dn('Organization', 0), 'Internet Security Research Group')
        self.assertEqual(cert.subject_dn('Country', 0), 'US')

        self.assertTrue(cert.to_string().startswith("Version: 3"))

        self.assertEqual(cert.issuer_dn('Name', 0), 'ISRG Root X2')
        self.assertEqual(cert.issuer_dn('Organization', 0), 'Internet Security Research Group')
        self.assertEqual(cert.issuer_dn('Country', 0), 'US')

        self.assertEqual(cert.not_before(), 1599177600)
        self.assertEqual(cert.not_after(), 2231510400)

        self.assertTrue(cert.allowed_usage(["CRL_SIGN", "KEY_CERT_SIGN"]))
        self.assertTrue(cert.allowed_usage(["KEY_CERT_SIGN"]))
        self.assertFalse(cert.allowed_usage(["DIGITAL_SIGNATURE"]))
        self.assertFalse(cert.allowed_usage(["DIGITAL_SIGNATURE", "CRL_SIGN"]))

        # Repeating a usage has no effect
        self.assertTrue(cert.allowed_usage(["KEY_CERT_SIGN", "KEY_CERT_SIGN"]))
        self.assertFalse(cert.allowed_usage(["ENCIPHER_ONLY", "ENCIPHER_ONLY"]))

        root = botan.X509Cert(test_data("src/tests/data/x509/nist/root.crt"))

        int09 = botan.X509Cert(test_data("src/tests/data/x509/nist/test09/int.crt"))
        end09 = botan.X509Cert(test_data("src/tests/data/x509/nist/test09/end.crt"))
        self.assertEqual(end09.verify([int09], [root]), 2001)

        end04 = botan.X509Cert(test_data("src/tests/data/x509/nist/test04/end.crt"))
        int04_1 = botan.X509Cert(test_data("src/tests/data/x509/nist/test04/int1.crt"))
        int04_2 = botan.X509Cert(test_data("src/tests/data/x509/nist/test04/int2.crt"))
        self.assertEqual(end04.verify([int04_1, int04_2], [], test_data("src/tests/data/x509/nist/"), required_strength=80), 0)
        self.assertEqual(end04.verify([int04_1, int04_2], [], required_strength=80), 3000)
        self.assertEqual(end04.verify([int04_1, int04_2], [root], required_strength=80, hostname="User1-CP.02.01"), 0)
        self.assertEqual(end04.verify([int04_1, int04_2], [root], required_strength=80, hostname="invalid"), 4008)
        self.assertEqual(end04.verify([int04_1, int04_2], [root], required_strength=80, reference_time=1), 2000)

        self.assertEqual(botan.X509Cert.validation_status(0), 'Verified')
        self.assertEqual(botan.X509Cert.validation_status(3000), 'Certificate issuer not found')
        self.assertEqual(botan.X509Cert.validation_status(4008), 'Certificate does not match provided name')
        self.assertEqual(botan.X509Cert.validation_status(12345), 'Unknown error')
        self.assertEqual(botan.X509Cert.validation_status(-1), 'Unknown error')

        rootcrl = botan.X509CRL(test_data("src/tests/data/x509/nist/root.crl"))

        end01 = botan.X509Cert(test_data("src/tests/data/x509/nist/test01/end.crt"))
        self.assertEqual(end01.verify([], [root], required_strength=80, crls=[rootcrl]), 0)

        int20 = botan.X509Cert(test_data("src/tests/data/x509/nist/test20/int.crt"))
        end20 = botan.X509Cert(test_data("src/tests/data/x509/nist/test20/end.crt"))
        int20crl = botan.X509CRL(test_data("src/tests/data/x509/nist/test20/int.crl"))

        self.assertEqual(end20.verify([int20], [root], required_strength=80, crls=[int20crl, rootcrl]), 5000)
        self.assertEqual(botan.X509Cert.validation_status(5000), 'Certificate is revoked')

        int21 = botan.X509Cert(test_data("src/tests/data/x509/nist/test21/int.crt"))
        end21 = botan.X509Cert(test_data("src/tests/data/x509/nist/test21/end.crt"))
        int21crl = botan.X509CRL(test_data("src/tests/data/x509/nist/test21/int.crl"))
        self.assertEqual(end21.verify([int21], [root], required_strength=80, crls=[int21crl, rootcrl]), 5000)

        self.assertTrue(int20.is_revoked(rootcrl))
        self.assertFalse(int04_1.is_revoked(rootcrl))
        self.assertTrue(end21.is_revoked(int21crl))

    def test_x509_generic_values(self):
        vt = botan.X509ValueType
        cert = botan.X509Cert(filename=test_data("src/tests/data/x509/ecc/isrg-root-x2.pem"))
        crl = botan.X509CRL(filename=test_data("src/tests/data/x509/nist/root.crl"))

        if not library_at_least(3, 11):
            # The generic getters were added to the FFI in Botan 3.11
            for getter in [cert.binary_values, cert.string_values, crl.binary_values, crl.string_values]:
                with self.assertRaises(botan.BotanFunctionUnavailable):
                    getter(vt.DER_ENCODING)
            return

        # Singleton values of a self-signed root certificate
        self.assertEqual(cert.binary_values(vt.SERIAL_NUMBER), [cert.serial_number()])
        self.assertEqual(hex_encode(cert.binary_values(vt.SERIAL_NUMBER)[0]), "41d29dd172eaeea780c12c6ce92f8752")
        self.assertEqual(cert.binary_values(vt.SUBJECT_KEY_IDENTIFIER), [cert.subject_key_id()])
        self.assertEqual(cert.binary_values(vt.AUTHORITY_KEY_IDENTIFIER), [])

        [subject_dn] = cert.binary_values(vt.SUBJECT_DN_BITS)
        self.assertEqual(len(subject_dn), 81)
        self.assertEqual(subject_dn[0], 0x30)
        self.assertEqual(cert.binary_values(vt.ISSUER_DN_BITS), [subject_dn])

        # The "PKCS#8" value is the SubjectPublicKeyInfo, i.e. the public key bits in a SEQUENCE
        self.assertEqual(cert.binary_values(vt.PUBLIC_KEY_PKCS8_BITS), [b"\x30\x76" + cert.subject_public_key_bits()])

        # TBS data, signature algorithm and signature tile the DER encoding
        [tbs] = cert.binary_values(vt.TBS_DATA_BITS)
        [sig_scheme] = cert.binary_values(vt.SIGNATURE_SCHEME_BITS)
        [sig] = cert.binary_values(vt.SIGNATURE_BITS)
        [der] = cert.binary_values(vt.DER_ENCODING)
        self.assertEqual(hex_encode(sig_scheme), "300a06082a8648ce3d040303") # ecdsa-with-SHA384
        self.assertEqual(len(der), 543)
        self.assertEqual(der[4:4 + len(tbs)], tbs)
        self.assertEqual(der[4 + len(tbs):4 + len(tbs) + len(sig_scheme)], sig_scheme)
        self.assertTrue(der.endswith(sig))
        self.assertEqual(4 + len(tbs) + len(sig_scheme) + 3 + len(sig), len(der))

        # The PEM encoding matches the input file and decodes to the DER encoding
        [pem] = cert.string_values(vt.PEM_ENCODING)
        with open(test_data("src/tests/data/x509/ecc/isrg-root-x2.pem"), encoding='utf8') as pem_file:
            self.assertEqual(pem, pem_file.read())
        self.assertEqual(binascii.a2b_base64(''.join(pem.splitlines()[1:-1])), der)
        self.assertEqual(botan.X509Cert(buf=pem.encode()).fingerprint(), cert.fingerprint())

        # Values that are not available in the requested form, or not present at all
        self.assertEqual(cert.string_values(vt.SERIAL_NUMBER), [])
        self.assertEqual(cert.binary_values(vt.PEM_ENCODING), [])
        for url_type in [vt.CRL_DISTRIBUTION_URLS, vt.OCSP_RESPONDER_URLS, vt.CA_ISSUERS_URLS]:
            self.assertEqual(cert.string_values(url_type), [])
            self.assertEqual(cert.binary_values(url_type), [])

        # Multi-valued URL lists
        aia = botan.X509Cert(filename=test_data("src/tests/data/x509/misc/contains_authority_info_access.pem"))
        self.assertEqual(aia.string_values(vt.CRL_DISTRIBUTION_URLS), ["http://gp.symcb.com/gp.crl"])
        self.assertEqual(aia.string_values(vt.OCSP_RESPONDER_URLS), ["http://gp.symcd.com"])
        self.assertEqual(aia.string_values(vt.CA_ISSUERS_URLS), ["http://gp.symcb.com/gp.crt"])
        self.assertEqual(aia.binary_values(vt.CA_ISSUERS_URLS), [])

        aia2 = botan.X509Cert(
            filename=test_data("src/tests/data/x509/misc/contains_authority_info_access_with_two_ca_issuers.pem"))
        ldap_dn = "ldap://directory.d-trust.net/CN=Bdrive%20Test%20CA%201-2%202017,O=Bundesdruckerei%20GmbH,C=DE"
        self.assertEqual(aia2.string_values(vt.CRL_DISTRIBUTION_URLS), [
            "http://crl.d-trust.net/crl/bdrive_test_ca_1-2_2017.crl",
            ldap_dn + "?certificaterevocationlist",
        ])
        self.assertEqual(aia2.string_values(vt.OCSP_RESPONDER_URLS), ["http://staging.ocsp.d-trust.net"])
        self.assertEqual(aia2.string_values(vt.CA_ISSUERS_URLS), [
            "http://www.d-trust.net/cgi-bin/Bdrive_Test_CA_1-2_2017.crt",
            ldap_dn + "?cACertificate?base?",
        ])

        # CRL values; SERIAL_NUMBER is the CRL number. Since Botan 3.13 it is encoded
        # in as few bytes as it needs, earlier libraries used a fixed uint32
        if library_at_least(3, 13):
            self.assertEqual(crl.binary_values(vt.SERIAL_NUMBER), [b"\x01"])
        else:
            self.assertEqual(crl.binary_values(vt.SERIAL_NUMBER), [b"\x00\x00\x00\x01"])
        self.assertEqual(hex_encode(crl.binary_values(vt.AUTHORITY_KEY_IDENTIFIER)[0]), "ab9aebf9c2e7548f")
        [issuer_dn] = crl.binary_values(vt.ISSUER_DN_BITS)
        self.assertEqual(len(issuer_dn), 96)
        self.assertEqual(issuer_dn[0], 0x30)
        for absent in [vt.SUBJECT_DN_BITS, vt.SUBJECT_KEY_IDENTIFIER, vt.PUBLIC_KEY_PKCS8_BITS]:
            self.assertEqual(crl.binary_values(absent), [])
        self.assertEqual(hex_encode(crl.binary_values(vt.SIGNATURE_SCHEME_BITS)[0]),
                         "300d06092a864886f70d0101050500") # sha1WithRSAEncryption
        [crl_der] = crl.binary_values(vt.DER_ENCODING)
        self.assertEqual(len(crl_der), 371)
        [crl_pem] = crl.string_values(vt.PEM_ENCODING)
        self.assertTrue(crl_pem.startswith("-----BEGIN X509 CRL-----"))
        self.assertEqual(binascii.a2b_base64(''.join(crl_pem.splitlines()[1:-1])), crl_der)
        self.assertEqual(len(botan.X509CRL(buf=crl_pem.encode()).revoked()), 1)
        self.assertEqual(crl.string_values(vt.SERIAL_NUMBER), [])
        for url_type in [vt.CRL_DISTRIBUTION_URLS, vt.OCSP_RESPONDER_URLS, vt.CA_ISSUERS_URLS]:
            self.assertEqual(crl.string_values(url_type), [])

        # A CRL without a CRL number or an authority key identifier. Since Botan 3.13 a
        # missing number is reported as no value, earlier libraries returned a zero uint32
        bare_crl = botan.X509CRL(
            filename=test_data("src/tests/data/x509/misc/crl_without_nextupdate/valid_forever.crl"))
        if library_at_least(3, 13):
            self.assertEqual(bare_crl.binary_values(vt.SERIAL_NUMBER), [])
        else:
            self.assertEqual(bare_crl.binary_values(vt.SERIAL_NUMBER), [b"\x00\x00\x00\x00"])
        self.assertEqual(bare_crl.binary_values(vt.AUTHORITY_KEY_IDENTIFIER), [])
        self.assertEqual(hex_encode(bare_crl.binary_values(vt.SIGNATURE_SCHEME_BITS)[0]),
                         "300a06082a8648ce3d040304") # ecdsa-with-SHA512
        self.assertEqual(len(bare_crl.binary_values(vt.DER_ENCODING)[0]), 271)

    def test_x509_rejects_embedded_nul_strings(self):
        cert = botan.X509Cert(filename=test_data("src/tests/data/x509/ecc/isrg-root-x2.pem"))

        with self.assertRaises(ValueError):
            cert.hostname_match("example.com\0.attacker.invalid")

        with self.assertRaises(ValueError):
            cert.verify(hostname="example.com\0.attacker.invalid")

        with self.assertRaises(ValueError):
            cert.verify(trusted_path="/trusted/roots\0/attacker")

    def test_x509_validity_times(self):
        for file, starts, expires in [
                ("ecc/isrg-root-x2.pem", datetime(2020, 9, 4), datetime(2040, 9, 17, 16)),
                # UTCTime years in the 1950s
                ("nist/test07/end.crt", datetime(1950, 1, 1, 12, 1), datetime(2048, 1, 1, 12, 1)),
                ("nist/test11/end.crt", datetime(1998, 1, 1, 12, 1), datetime(1950, 7, 1, 12, 1)),
                # GeneralizedTime
                ("nist/test12/end.crt", datetime(1998, 1, 1, 12, 1), datetime(2050, 1, 1, 12, 1)),
        ]:
            cert = botan.X509Cert(filename=test_data("src/tests/data/x509/" + file))
            self.assertEqual(cert.time_starts(), starts)
            self.assertEqual(cert.time_expires(), expires)

    @unittest.skipUnless(hasattr(time, "tzset"), "Requires time.tzset")
    def test_x509_validity_times_ignore_local_timezone(self):
        cert = botan.X509Cert(filename=test_data("src/tests/data/x509/ecc/isrg-root-x2.pem"))

        prev_tz = os.environ.get("TZ")
        try:
            # Daylight savings starts just as the certificate becomes valid, so
            # 2020-09-04 00:00 does not exist in this timezone
            os.environ["TZ"] = "AAA0BBB,J247/0,J300/0"
            time.tzset()
            self.assertEqual(cert.time_starts(), datetime(2020, 9, 4))
        finally:
            if prev_tz is None:
                del os.environ["TZ"]
            else:
                os.environ["TZ"] = prev_tz
            time.tzset()

    def test_x509_non_ascii_names(self):
        for file, key, subject, issuer in [
                # UTF8String
                ("bde_v2.pem", "Name", "BANCO DE ESPAÑA-AC CORPORATIVA V2", "BANCO DE ESPAÑA-AC RAIZ V2"),
                # BMPString
                ("contains_bmpstring.pem", "Organization", "neχϵniω", "neχϵniω"),
                # TeletexString
                ("teletex_dn.der", "Name",
                 "neam Gesellschaft für Kommunikationslösungen mbH",
                 "neam Gesellschaft für Kommunikationslösungen mbH"),
        ]:
            cert = botan.X509Cert(filename=test_data("src/tests/data/x509/misc/" + file))
            self.assertEqual(cert.subject_dn(key, 0), subject)
            self.assertEqual(cert.issuer_dn(key, 0), issuer)
            self.assertIn(subject, cert.to_string())

    def test_x509_crl_issuer_with_embedded_nul(self):
        if not library_at_least(3, 14):
            self.skipTest("CRL issuer DN not supported by the loaded library")

        crl = botan.X509CRL(filename=test_data("src/tests/data/x509/misc/crl_issuer_embedded_nul.crl"))
        self.assertEqual(crl.issuer_dn("Name", 0), "Good CA\0 operated by Mallory")

    def test_non_ascii_exception_message(self):
        # The error message includes the unexpected PEM label
        for label in ["CERTIFICATÉ".encode(), b"CERTIFICATE\xff"]:
            pem = b"-----BEGIN %s-----\nAAAA\n-----END %s-----\n" % (label, label)
            with self.assertRaises(botan.BotanException) as cm:
                botan.X509Cert(buf=pem)
            self.assertNotEqual(cm.exception.error_code(), 0)
            self.assertIn(label.decode("utf-8", errors="backslashreplace"), str(cm.exception))

    def test_x509_extensions(self):
        no_ext_cert = botan.X509Cert(filename=test_data("src/tests/data/x509/x509test/root.pem"))
        ip_addr_blocks_cert = botan.X509Cert(filename=test_data("src/tests/data/x509/rfc3779/ip_safi.pem"))
        as_blocks_cert = botan.X509Cert(filename=test_data("src/tests/data/x509/rfc3779/as_inherit.pem"))

        rpki_accessors = [
            lambda cert: cert.ext_as_blocks_asnum(),
            lambda cert: cert.ext_as_blocks_rdi(),
            lambda cert: cert.ext_ip_addr_blocks(),
        ]

        if not library_at_least(3, 13):
            # The RFC 3779 FFI functions were added in Botan 3.13; against an older
            # library every accessor must fail with the "not available" error
            unavailable_msg = r"^botan_x509_ext_[a-z0-9_]+ failed: -40 \(Not implemented\): " \
                              r"not available in the loaded Botan library \(Botan \d+\.\d+\.\d+\)$"

            for cert in [no_ext_cert, ip_addr_blocks_cert, as_blocks_cert]:
                for accessor in rpki_accessors:
                    with self.assertRaisesRegex(botan.BotanFunctionUnavailable, unavailable_msg) as cm:
                        accessor(cert)
                    self.assertEqual(cm.exception.error_code(), -40)
                    self.assertTrue(cm.exception.function_name.startswith('botan_x509_ext_'))
            return

        for accessor in rpki_accessors:
            with self.assertRaisesRegex(botan.BotanException, r".*No value available.*"):
                accessor(no_ext_cert)

        v4, v6 = ip_addr_blocks_cert.ext_ip_addr_blocks()

        self.assertEqual(v4, [
            (None, None),
            (1, [((192, 168, 0, 0), (200, 0, 0, 0))]),
            (2, None)
        ])
        self.assertEqual(v6, [
            (None, [(
                (255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255),
                (255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255)
            )]),
            (1, None)
        ])

        asnum = as_blocks_cert.ext_as_blocks_asnum()
        rdi = as_blocks_cert.ext_as_blocks_rdi()

        self.assertEqual(asnum, None)
        self.assertEqual(rdi, [(1234, 5678), (32768, 32768)])

    def test_crls(self):
        rng = botan.RandomNumberGenerator()
        now = int(time.time())

        priv_pem = """
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgoVEKnWZw2Bfrf3MM
WLrfvRcAqq/sOf58jny37NLGQHShRANCAARageRLkKQEh1M86zvqeeesx2u9duLP
iWtHjIcunpiq6+IiB8IVu7Ncu6uPKoFS/mWzTvjgdNusmgNle9p3OAbE
-----END PRIVATE KEY-----"""

        ca_cert = botan.X509Cert(filename=test_data("src/tests/data/x509/crl/ca.crt"))
        ca_key = botan.PrivateKey.load(priv_pem)
        ca_pubkey = ca_key.get_public_key()

        sub1_cert = botan.X509Cert(filename=test_data("src/tests/data/x509/crl/sub1.crt"))
        sub2_cert = botan.X509Cert(filename=test_data("src/tests/data/x509/crl/sub2.crt"))

        crl = botan.X509CRL.create(rng, ca_cert, ca_key, now, 600)
        self.assertTrue(crl.verify(ca_pubkey))
        self.assertEqual(sub1_cert.verify(None, [ca_cert], crls=[crl]), 0)
        self.assertEqual(sub2_cert.verify(None, [ca_cert], crls=[crl]), 0)
        if library_at_least(3, 14):
            self.assertEqual(crl.issuer_dn("Name", 0), "Test CA/US/Botan Project/Testing")

        to_revoke = botan.X509CRLEntry.create(sub2_cert, botan.X509CRLReason.KEY_COMPROMISE)

        crl = crl.revoke(rng, ca_cert, ca_key, now, 86400, [to_revoke])
        self.assertTrue(crl.verify(ca_pubkey))
        self.assertEqual(sub1_cert.verify(None, [ca_cert], crls=[crl]), 0)
        self.assertEqual(sub2_cert.verify(None, [ca_cert], crls=[crl]), 5000)
        self.assertEqual(len(crl.revoked()), 1)
        revoked_entry = crl.revoked()[0]
        self.assertEqual(revoked_entry.reason(), botan.X509CRLReason.KEY_COMPROMISE)
        self.assertEqual(revoked_entry.serial_number(), botan.MPI("270431672985589325219914342203841486494"))
        self.assertTrue(now - 20 <= revoked_entry.revocation_date() <= now + 20)

        # Iterables of temporary wrappers are accepted and kept alive
        def ca_certs():
            yield botan.X509Cert(filename=test_data("src/tests/data/x509/crl/ca.crt"))

        def entries():
            yield botan.X509CRLEntry.create(sub1_cert, botan.X509CRLReason.SUPERSEDED)

        crl = crl.revoke(rng, ca_cert, ca_key, now, 86400, entries())
        self.assertEqual(len(crl.revoked()), 2)
        self.assertEqual(sub1_cert.verify(None, ca_certs(), crls=iter([crl])), 5000)

    def test_mpi(self):
        z = botan.MPI()
        self.assertEqual(z.bit_count(), 0)
        five = botan.MPI('5')
        self.assertEqual(five.bit_count(), 3)
        big = botan.MPI('0x85839682368923476892367235')
        self.assertEqual(big.bit_count(), 104)
        small = botan.MPI(0xDEADBEEF)
        radix = botan.MPI("DEADBEEF", 16)

        self.assertEqual(hex_encode(small.to_bytes()), "deadbeef")
        self.assertEqual(hex_encode(big.to_bytes()), "85839682368923476892367235")

        self.assertEqual(int(small), 0xDEADBEEF)
        self.assertEqual(int(radix), int(small))

        self.assertEqual(repr(small), "3735928559")
        self.assertEqual(repr(big), "10578070104470344071876527419957")

        self.assertEqual(int(small >> 16), 0xDEAD)

        small >>= 15

        self.assertEqual(int(small), 0x1BD5B)

        small <<= 15

        self.assertEqual(int(small), 0xDEAD8000)

        ten = botan.MPI(10)

        self.assertEqual(ten, five + five)
        self.assertNotEqual(ten, five)
        self.assertLess(five, ten)
        self.assertLessEqual(five, ten)

        x = botan.MPI(five)

        self.assertEqual(x, five)

        x += botan.MPI(1)
        self.assertNotEqual(x, five)

        self.assertEqual(int(x * five), 30)

        x *= five
        x *= five
        self.assertEqual(int(x), 150)

        self.assertTrue(not x.is_negative())

        x.flip_sign()
        self.assertTrue(x.is_negative())
        self.assertEqual(int(x), -150)

        x.flip_sign()

        x.set_bit(0)
        self.assertTrue(int(x), 151)
        self.assertTrue(x.get_bit(0))
        self.assertTrue(x.get_bit(4))
        self.assertFalse(x.get_bit(6))

        x.clear_bit(4)
        self.assertEqual(int(x), 135)

        rng = botan.RandomNumberGenerator()
        self.assertFalse(x.is_prime(rng))

        two = botan.MPI(2)

        x += two
        self.assertTrue(x.is_prime(rng))

        mod = x + two

        inv = x.inverse_mod(mod)
        self.assertEqual(int(inv), 69)
        self.assertEqual(int((inv * x) % mod), 1)

        p = inv.pow_mod(botan.MPI(46), mod)
        self.assertEqual(int(p), 42)

        one = botan.MPI(1)
        twelve = botan.MPI("C", 16)
        eight = botan.MPI(8)

        mul = twelve.mod_mul(eight, inv)
        self.assertEqual(int(mul), 27)

        gcd = one.gcd(one)
        self.assertEqual(one, gcd)
        gcd = one.gcd(twelve)
        self.assertEqual(one, gcd)
        gcd = twelve.gcd(eight)
        self.assertEqual(4, int(gcd))

    def test_comparison_with_other_types(self):
        for obj in [botan.MPI(5), botan.OID.from_string("1.2.3.4")]:
            for other in [5, "1.2.3.4", None]:
                self.assertFalse(obj == other)
                self.assertTrue(obj != other)
                self.assertFalse(other == obj)
                self.assertTrue(other != obj)

                for op in [operator.lt, operator.le, operator.gt, operator.ge]:
                    with self.assertRaises(TypeError):
                        op(obj, other)
                    with self.assertRaises(TypeError):
                        op(other, obj)

    def test_mpi_hash(self):
        for value in [0, 5, -5, 2**521 - 1]:
            self.assertEqual(hash(botan.MPI(value)), hash(botan.MPI(value)))

        table = {botan.MPI(5): 'five', botan.MPI(-5): 'negative five'}
        self.assertEqual(table[botan.MPI(5)], 'five')
        self.assertEqual(table[botan.MPI(-5)], 'negative five')
        self.assertNotIn(botan.MPI(6), table)

    def test_mpi_random(self):
        rng = botan.RandomNumberGenerator()

        upper = botan.MPI.random(rng, 512)
        self.assertEqual(upper.bit_count(), 512)

        lower = upper >> 32
        self.assertEqual(lower.bit_count(), 512-32)

        for _i in range(10):
            x = botan.MPI.random_range(rng, lower, upper)
            self.assertLess(x, upper)
            self.assertGreater(x, lower)

    def test_fpe(self):

        modulus = botan.MPI('1000000000')
        key = b'001122334455'

        fpe = botan.FormatPreservingEncryptionFE1(modulus, key)

        value = botan.MPI('392910392')
        tweak = 'tweak value'

        ctext = fpe.encrypt(value, tweak)

        ptext = fpe.decrypt(ctext, tweak)

        self.assertEqual(value, ptext)

    def test_keywrap(self):
        key = hex_decode('00112233445566778899aabbccddeeff')
        kek = hex_decode('000102030405060708090a0b0c0d0e0f')

        wrapped = botan.nist_key_wrap(kek, key)
        self.assertEqual(hex_encode(wrapped), '1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5')

        self.assertEqual(len(wrapped), 16+8)
        unwrapped = botan.nist_key_unwrap(kek, wrapped)
        self.assertEqual(hex_encode(unwrapped), '00112233445566778899aabbccddeeff')

    def test_hotp(self):

        hotp = botan.HOTP(b'12345678901234567890')

        self.assertEqual(hotp.generate(0), 755224)
        self.assertEqual(hotp.generate(1), 287082)
        self.assertEqual(hotp.generate(9), 520489)

        self.assertEqual(hotp.check(520489, 8), (False, 8))
        self.assertEqual(hotp.check(520489, 8, 1), (True, 10))
        self.assertEqual(hotp.check(520489, 7, 2), (True, 10))
        self.assertEqual(hotp.check(520489, 0, 9), (True, 10))

    def test_totp(self):

        totp = botan.TOTP(b'12345678901234567890', digest="SHA-1", digits=8)

        self.assertEqual(totp.generate(59), 94287082)
        self.assertEqual(totp.generate(1111111109), 7081804)
        self.assertEqual(totp.generate(1111111111), 14050471)
        self.assertEqual(totp.generate(1234567890), 89005924)
        self.assertEqual(totp.generate(1234567890), 89005924)
        self.assertEqual(totp.generate(2000000000), 69279037)

        self.assertTrue(totp.check(7081804, 1111111109))
        self.assertTrue(totp.check(7081804, 1111111109 - 29))
        self.assertFalse(totp.check(7081804, 1111111109 + 1))
        self.assertTrue(totp.check(7081804, 1111111109 + 30, 1))

    def test_srp6(self):
        identity = 'alice'
        password = 'password123'
        rng = botan.RandomNumberGenerator()
        group = 'modp/srp/1024'
        hash_fn = 'SHA-512'

        # Test successful authentication
        server = botan.Srp6ServerSession(group)
        salt = rng.get(24)
        verifier = botan.srp6_generate_verifier(identity, password, salt, group, hash_fn)
        b = server.step1(verifier, hash_fn, rng)
        (a, key_c) = botan.srp6_client_agree(identity, password, group, hash_fn, salt, b, rng)
        key_s = server.step2(a)
        self.assertEqual(key_c, key_s)

    def test_spake2p(self):
        prover_id = b'client'
        verifier_id = b'server'
        context = b'test_python.py'
        rng = botan.RandomNumberGenerator()

        with self.assertRaises(botan.BotanException):
            botan.Spake2pParams('P37-MD5')
        params = botan.Spake2pParams('P256-SHA256')

        share_size = params.share_size()
        self.assertEqual(share_size, 65)
        confirmation_size = params.confirmation_size()
        self.assertEqual(confirmation_size, 32)

        # Registration
        salt = rng.get(16)
        secret = botan.spake2p_derive_secret(params, 'tarnished rosebud', prover_id, verifier_id, salt)
        self.assertEqual(len(secret), 64)
        record = botan.spake2p_registration_record(params, secret, rng)
        self.assertEqual(len(record), 32 + share_size)

        # A successful exchange
        prover = botan.Spake2pProver(params, secret, prover_id, verifier_id, context)
        verifier = botan.Spake2pVerifier(params, record, prover_id, verifier_id, context)

        share_p = prover.generate_message(rng)
        self.assertEqual(len(share_p), share_size)
        verifier_msg = verifier.process_message(share_p, rng)
        self.assertEqual(len(verifier_msg), share_size + confirmation_size)
        confirmation = prover.process_message(verifier_msg, rng)
        self.assertEqual(len(confirmation), confirmation_size)
        verifier.verify_confirmation(confirmation)

        self.assertEqual(prover.shared_secret(), verifier.shared_secret())

        # An exchange where the verifier explicitly skips the prover's confirmation
        prover = botan.Spake2pProver(params, secret, prover_id, verifier_id, context)
        verifier = botan.Spake2pVerifier(params, record, prover_id, verifier_id, context)

        with self.assertRaises(botan.BotanException):
            verifier.skip_confirmation()

        verifier_msg = verifier.process_message(prover.generate_message(rng), rng)
        prover.process_message(verifier_msg, rng)
        verifier.skip_confirmation()

        self.assertEqual(prover.shared_secret(), verifier.shared_secret())

        # A prover with the wrong password fails during confirmation
        wrong_secret = botan.spake2p_derive_secret(params, 'tarnished rosebush', prover_id, verifier_id, salt)
        prover = botan.Spake2pProver(params, wrong_secret, prover_id, verifier_id, context)
        verifier = botan.Spake2pVerifier(params, record, prover_id, verifier_id, context)

        verifier_msg = verifier.process_message(prover.generate_message(rng), rng)
        with self.assertRaises(botan.BotanException):
            prover.process_message(verifier_msg, rng)

        # Custom system parameters over the same group, so the secret can be reused
        group = botan.ECGroup.from_name('secp256r1')
        try:
            cparams = botan.Spake2pParams.custom(group, b'test_python.py seed', 'SHA-256')
        except botan.BotanException as e:
            if e.error_code() == -40: # NotImplemented: no hash to curve support
                return
            raise

        crecord = botan.spake2p_registration_record(cparams, secret, rng)
        prover = botan.Spake2pProver(cparams, secret, prover_id, verifier_id, context)
        verifier = botan.Spake2pVerifier(cparams, crecord, prover_id, verifier_id, context)

        verifier_msg = verifier.process_message(prover.generate_message(rng), rng)
        confirmation = prover.process_message(verifier_msg, rng)
        verifier.verify_confirmation(confirmation)

        self.assertEqual(prover.shared_secret(), verifier.shared_secret())

    def test_srp6_server_sessions_are_independent(self):
        """An overlapping account must not replace another session's SRP state."""
        group = 'modp/srp/1024'
        hash_fn = 'SHA-256'
        victim_identity = 'victim@example.test'
        attacker_identity = 'attacker@example.test'
        victim_password = 'victim-password'
        attacker_password = 'attacker-password'
        victim_salt = bytes.fromhex('00112233445566778899aabbccddeeff')
        attacker_salt = bytes.fromhex('102132435465768798a9bacbdcedfe0f')
        rng = botan.RandomNumberGenerator()

        victim_verifier = botan.srp6_generate_verifier(
            victim_identity, victim_password, victim_salt, group, hash_fn)
        attacker_verifier = botan.srp6_generate_verifier(
            attacker_identity, attacker_password, attacker_salt, group, hash_fn)

        victim = botan.Srp6ServerSession(group)
        victim.step1(victim_verifier, hash_fn, rng)
        attacker = botan.Srp6ServerSession(group)
        attacker_b = attacker.step1(attacker_verifier, hash_fn, rng)
        attacker_a, attacker_key = botan.srp6_client_agree(
            attacker_identity, attacker_password, group, hash_fn,
            attacker_salt, attacker_b, rng)

        handle_name = '_Srp6ServerSession__obj'
        try:
            try:
                victim_key = victim.step2(attacker_a)
            except botan.BotanException:
                victim_key = None
            self.assertNotEqual(attacker_key, victim_key)
        finally:
            # On a vulnerable checkout both wrappers alias one native handle.
            # Detach it before assertion cleanup so the red regression cannot
            # exercise the separate duplicate-destruction UAF.
            if getattr(victim, handle_name) is getattr(attacker, handle_name):
                setattr(victim, handle_name, botan.c_void_p(0))
                setattr(attacker, handle_name, botan.c_void_p(0))

    def test_srp6_server_sessions_are_not_copyable(self):
        """A live owning wrapper must not gain a second destructor via copying."""
        session = botan.Srp6ServerSession('modp/srp/1024')
        duplicate = None
        try:
            with self.assertRaises(TypeError):
                duplicate = copy.copy(session)
            with self.assertRaises(TypeError):
                copy.deepcopy(session)
        finally:
            # Safe cleanup for the vulnerable red run, where copy.copy()
            # succeeds and aliases the original ctypes handle container.
            if duplicate is not None:
                duplicate._Srp6ServerSession__obj = botan.c_void_p(0)  # pylint: disable=protected-access

    def test_copying_wrappers(self):
        sha256 = botan.HashFunction('SHA-256')
        sha256.update('ab')
        for dup in [copy.copy(sha256), copy.deepcopy(sha256)]:
            dup.update('c')
            self.assertEqual(hex_encode(dup.final()),
                             'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')

        shake = botan.XOF('SHAKE-128')
        shake.update(b'')
        dup = copy.copy(shake)
        self.assertEqual(dup.output(8), shake.output(8))

        m = botan.MPI(5)
        for dup in [copy.copy(m), copy.deepcopy(m)]:
            dup += botan.MPI(1)
            self.assertEqual(int(dup), 6)
        self.assertEqual(int(m), 5)

        rng = botan.RandomNumberGenerator()
        for obj in [rng, botan.PrivateKey.create('ECDSA', 'secp256r1', rng), botan.OID.from_string('1.2.3')]:
            with self.assertRaises(TypeError):
                copy.copy(obj)
            with self.assertRaises(TypeError):
                copy.deepcopy(obj)

    def test_elgamal_load(self):
        rng = botan.RandomNumberGenerator()
        priv = botan.PrivateKey.create('ElGamal', 'modp/ietf/1024', rng)
        p = priv.get_field('p')
        g = priv.get_field('g')
        x = priv.get_field('x')
        y = priv.get_field('y')

        priv2 = botan.PrivateKey.load_elgamal(p, g, x)
        pub2 = botan.PublicKey.load_elgamal(p, g, y)
        for key in [priv2, pub2]:
            self.assertEqual(key.get_field('p'), p)
            self.assertEqual(key.get_field('g'), g)
            self.assertEqual(key.get_field('y'), y)
        self.assertEqual(priv2.get_field('x'), x)

        priv3 = botan.PrivateKey.load_elgamal(p, g, x + 1)
        self.assertNotEqual(priv3.get_field('y'), y)

        msg = rng.get(16)
        ctext = botan.PKEncrypt(pub2, 'PKCS1v15').encrypt(msg, rng)
        self.assertEqual(botan.PKDecrypt(priv2, 'PKCS1v15').decrypt(ctext), msg)

    # TODO(Botan4) remove this when Kyber R3 is dropped
    def test_kyber_raw_keys(self):
        a_pub_bits = hex_decode("38d4851e5c010da39a7470bc1c80916f78c7bd5891dcd3b1ea84b6f051b346b803c1b97c94604020b7279b27836c3049ea0b9a3758510b7559593237ade72587462206b709f365848c96559326a5fe6c6f4cf531fd1a18477267f66ba14af20163c41f1138a01995147f271ddfc2be5361b281e6029d210584b2859b7383667284f767bb32782baad10933da0138a3a0660a149531c03f9c8ffccb33e3c3a5a7984e21fab26aa72a8a6b942f265e52551a9c800e5a44805f0c0141a05554213387f105df56458496bd8f469051886da223cb9fe78e7b390bf94b0a937691af9550082b76d045cb4d29c23c67942608d078a1c80f24767a945d19f077d82c9b9b197073464abe69cf7c5626177308f384672d5263b0c4826db4470e1a70e4751e3918abe8fcbc3bc0531ae89e5512214b5cc94a16a014bcb3826c79fbf4add0825eeefbab88cb7cff37bb8d491f8de902578a1e961655565b7718782a23504fdc13c783f130e177925e305d1fbc63cc8c15c2c67f85500cca785de9f480490558ef71aaf0fb5b513914401269b309c4c59c64d2a757d8855f58465615925f1ea6812cb143fff383e1048e285118bf932944b86fbdf4b1b9e65685664a07775c46952aaada1168f54b47c7a231e7355c64637467b5a3c09cab67bb35f58640c2726283bb63530a15f66eca48a840c00ca8862e283c73bfbb413a2915b8d1159a043f12c59bfa828248249b76106faa61a127a0280c586350e7a42cb74ca49cabd606891ec7cb8e84affe4b2e14c71658332b755611bab7977fa76ce736b21ed34a17ac0ec3561ca9b282d4a2bc407697924b1cf918ba83d3a4fdc82564c95bd904bdeee91ed6ccb36baa88a05c80712901bf280aee6538ec2078c2a84ee5862fc137cd92e97968d69fc3453a1e1cb161c50c9f2473a0d09037b188a0fa01efc344c2ac8fe8592b0a58456662a95033659a158a2d90a6e50c253a87975785ce29c4570000a154d4b3b2c642205c8c7cf9ac6b1071fbb368ab950a744b88c95ba5243017831120a9048338d29847830d12a933a09abd21a46b828cb14e808cd35129c9dc6e5b931d4a126fefe07909618e2b4586e7b6b424963b7323ba505ba112bb9b834a7d1b78ad0df53d556a1c69369f09148b1dc9938df59223f087fd6833be5b2bc2651fe58911ac01467f9297dfdc22b41a0f1702718710b78cf35b1865813a896d45214d338155b6c043c532330c002d520739467a504a866637fb3451c849f8f83e6a94147f168da53acdf9d8affd968a84124a9abc09af960cd3b29f2344831bb41e67605eebf00df202857117399dd748b6514aed61bb2f6cb841d168d5f35e20054573a331cd4882a04b072c179158825bcf471266da0dcceab1a021c73254751d5a161c1a92062c220a217a69d9823314b4de996fe8d45f6db5af16c1561495a4c43090bc394c94e1b0ec738eb56267201c2ecd1c7b4993c0efc0284bdc9a091c294f95703a7178822c8a95b79b1e4591e0998d893875c1a879c08a073cc67df426bba792c18ae6c1feba879bec54812c2affa012973b700ad48e271078280864268600a7aa309eaa1098750a0f8a522eb929577b412f7855613688b72f9bc85c0a13b9d041586fd583feb12afd5a402dd33b43543f5fa4eb436c8d")
        b_priv_bits = hex_decode("9bc4986eec853ac90896c7300f914216773baa687f57f81f94e6b5a26515c0a74c73b19dc6b9888755a1d1db6a1128b02c5144ed9ba75e874a68a14dee3a9bf770b767121fbbdb292e097444757fe2f324a875b0a07a4fbdcc8fd6137fce80c69f412be103b01f8b3bed392600f830d1b20d73ca0b386666d16c5d96db10e309041890bfd4ab7bdec27191979abe7637e76153918cc2af1545724abfd95ca496281a0cc6ca63a87819b75aa86452e5027d429cad64a9c029112a3a7b9fb993c6a6d0671f6c9e24986b83f67cf1236d94c051559616826a947eaa15074025d1ab810c80220e8a8c2c222d4e8594bf35811b444a57e9bf94fb2479d174d6b38c8c3b4730437c244b2513232ec798adec4a8e597bca83bca5948468f93c022ba65311a91e3d95c299c70c3f1a43cd0c83dd500bd2211b9b385b82f2c003b10d295765b3e367563a5f19033fc1231db9620f835c95f5a261190a5da1c24ed528316f0a1520d223e208a8c99b24d28598ade74fc88370e7f45102c5a6411891c661b356b9a32e1cc0fafaa085d7670e8bcb5e768eb255204f2445b5b73b04079881903a553c865744343a925c7899777b1c9dd5579a481512f8157061606a9a67c041d38bc179048be17dd9e19dc0a572bce595afa3b68ff21bf78a63a7560636b6bb01ec3362e2aaabc8965818b7f2417ca8f66a5a2a67f72a3931e125d638a872862a7b680a54aa1f25d90dbd567635ec6664919e29517325a5c5048cc8d1c31af5e4866e85025b9184a7b75ed7f2c9c8d88259fa2ec5b05ed3751584f88308c67ff1a72fa2453305160baf404db7d4be56f1547b20bb7dec23f02b10db584b28ca40d8b39c1c3ab9f3d7bbda0822604ca48f26694d69810aa888ae3c0983c5ba4cb74211f7a5361ccdee694f4202aebe13a75b1b2dda1b3232376be213582afc4fde3474766671fe865e2fd98384eb65b2f349f1e24269b91bd9d08c80849735a9951304afd130b5c2211314630aed4b6ac3b1252a0999ff5a3ec26a283342389d219fd243706128b389eb2334fb2a6184a4eab6735d7428df5633ce030b8f853ee47c4401fc5d06b43c9b66b7aeeb23b5f000a30a6f88f027ee3994fe8b63e51b83bc24bb733a3773a35cbe138f6d9c91a3a3898bca6776030d740ac355176547d624719656a9a44e91c63faf7699dc6c2c45575718d48828828b39043c2fda2af416837efc38d17c56d4b63c63a5ab43434647d029f7b236b288958f06910763610f8b2f027a8dcd780039ab34a6871427476ff6500240e83b87c95dcfa45ac5315ef34b343fb609eb296e915c849bb8c57f57c69b177eaa8456377403fe8c6627a3282d45308f675d67085a15f0b1b55aa2a8f21afd6c05c3c00e9eb8c32418cb41963ce427b43e7545c58325c7b9368db2333de424dbeb3430f007d18a68d73b7dc67960b28206a68a1be400a770b5cd9d45a72824ca00345ac56491c1414fe5287a2eb2ad61f3bdcd0c84c335b04a703425d79dbd02b0a0e90de5b331c3c29f6562969e04cdf7095b2a7646b3d006b0b83cb68580b5ccb71de1b4d9f131bac133d6088e10613a00599d81d4818403a4bea83905304cc45ca645a9b2c6484cf9490f1755c744d9988ed60475e6ae44355ed15c7b549366f29581ec2721fd6704e0ca3f878812805675141c0a15a7b7ac35a9e3f8b2a010bc184981c57852895b2695d56131e32326717f6b101df1bc82b3ba0222d52656d118538c4ca3416be1c76ba37a9901a36e4883be6c541f2bbb561818cd2f136b98f658250545c1fa5bcfdc04374016db1c5132447fd6d568866451c25412f72967de868eaeb9c546fb40ea88cd84a1a586ca51c74bc9c3e56e104323afb658d1ac003151bdc35879a4b6762648bff0caa682f1b3319805d2326d5a46af832aacefbaa1ea820568ea3925870e9b6577eb93898e1b0cfbd1c995cb4cd6cabb979813819749b40a9952f50e97c4365e777dcfe9084219294c205acb350e07db9c98f53444546460962e2bf5aa1cc12273d882fcc215a7397b3f9b307c56b9a0429b30f88453a2376669b28b4bc4b84b51714b6652b7a1a0b53e9ec61b55ca51cdb38243239ee5f18243e515f178768a888f475b3d9060136bb22ee355b3da02c16ad83bdbb4aaa13809cb4bcd5bb53710737d3883632f9254e3336af61621a376720572450e3937c0d930e349adbfa7642ff822b9135e18f943e0178617604d10e0c09ffb3e09783c09d12cbe93311757af9857b77d1488ed39321ca97c3745c5bc176ca81274c8321bcb2029938b32bbd01aec137032f9760849701649120050b50d8353c36b8bb7724a67e7660fc93324065d63912c35a86d8fe60683067bbd2685c552ad8c65c77c57c937676fd61595c453174bf996e9d3a9ccb837b25464115c1ba3343ac097b80735aed3225091167cd8f841ffe49c5e698ef542124253084623179394433a4b61547b9ee09c98c2736ea086bd69d1bc7ae68a6ae5ce682a215860006b4604dee45a3e212f97643acb77a79a880382e483537c5198d4483a176d25aac9c3670a3f30956f18ad441904776bcd48131c7d6465bce0c133010f3176c92ec962f5c6b84d4c3ae949619cf48172997ca3b1ccf5c8cc7a67923e1295801048a3d40ac4f2c6467c750fc71314a0c1fc22637dd52e7ea50907ea973d765a6a9bb2b11aa405b9187f72026696710e61af3e41c33da1a05eb65e6523704f078e74e32f10e00247967aee3a8c6546889ef67cd613ad7236583f2104122ac6c6a40a84dc96d81c569e76a952c0a25f396e48337a4fe029a4c91cc7406872706a55573b75f160a4facad7c85fab141c63454bf48990729096ce9965604c7cc1e60ae6868dcc41bc3df71c3e5593f0488b0c6a3063e817f9f4bacb17599c8666ff3591126b4891fb7f5d29660bab60cf5007043a4311d41ab3b29787184f3d3c9ab7cc247f635145b67e970505ba44ad0e06b11ec5cda4175295199d19d660204cbdc17947cc66442d3a2cd408a20fe98174f31ee4e5bb3fa8bcd102bedc26527e9bae836442978a6ccbe510f93ab77569ab1f09d0e6312dd0cc0bcaf095fa8a52a7212d14714a7bf852416c9b026301bd965c30a43d24d97298346a46b2c4bc814ba4059653358b03c9456c60bf0193932eaa2f24ea8e4b010a5a4425ce4540fbab90d8e55c97ac2687f15ff5299278824a08d4743e1a62e1c6619cd3278cd75a97a5b4e3a38668b26c99bf8461495793bbb1b12ca369c825cb31d68731326bf4764b416bb3339ae9c9ce46d9da0e714c0bae8712a670d0e5dcfdd1dd0d045932c79c559b2ab3c7300e2d894b0eaa40a6ab254506d8c1176a33c4a1b2879604b1b80df48d31dd")
        b_pub_bits = hex_decode("f9490f1755c744d9988ed60475e6ae44355ed15c7b549366f29581ec2721fd6704e0ca3f878812805675141c0a15a7b7ac35a9e3f8b2a010bc184981c57852895b2695d56131e32326717f6b101df1bc82b3ba0222d52656d118538c4ca3416be1c76ba37a9901a36e4883be6c541f2bbb561818cd2f136b98f658250545c1fa5bcfdc04374016db1c5132447fd6d568866451c25412f72967de868eaeb9c546fb40ea88cd84a1a586ca51c74bc9c3e56e104323afb658d1ac003151bdc35879a4b6762648bff0caa682f1b3319805d2326d5a46af832aacefbaa1ea820568ea3925870e9b6577eb93898e1b0cfbd1c995cb4cd6cabb979813819749b40a9952f50e97c4365e777dcfe9084219294c205acb350e07db9c98f53444546460962e2bf5aa1cc12273d882fcc215a7397b3f9b307c56b9a0429b30f88453a2376669b28b4bc4b84b51714b6652b7a1a0b53e9ec61b55ca51cdb38243239ee5f18243e515f178768a888f475b3d9060136bb22ee355b3da02c16ad83bdbb4aaa13809cb4bcd5bb53710737d3883632f9254e3336af61621a376720572450e3937c0d930e349adbfa7642ff822b9135e18f943e0178617604d10e0c09ffb3e09783c09d12cbe93311757af9857b77d1488ed39321ca97c3745c5bc176ca81274c8321bcb2029938b32bbd01aec137032f9760849701649120050b50d8353c36b8bb7724a67e7660fc93324065d63912c35a86d8fe60683067bbd2685c552ad8c65c77c57c937676fd61595c453174bf996e9d3a9ccb837b25464115c1ba3343ac097b80735aed3225091167cd8f841ffe49c5e698ef542124253084623179394433a4b61547b9ee09c98c2736ea086bd69d1bc7ae68a6ae5ce682a215860006b4604dee45a3e212f97643acb77a79a880382e483537c5198d4483a176d25aac9c3670a3f30956f18ad441904776bcd48131c7d6465bce0c133010f3176c92ec962f5c6b84d4c3ae949619cf48172997ca3b1ccf5c8cc7a67923e1295801048a3d40ac4f2c6467c750fc71314a0c1fc22637dd52e7ea50907ea973d765a6a9bb2b11aa405b9187f72026696710e61af3e41c33da1a05eb65e6523704f078e74e32f10e00247967aee3a8c6546889ef67cd613ad7236583f2104122ac6c6a40a84dc96d81c569e76a952c0a25f396e48337a4fe029a4c91cc7406872706a55573b75f160a4facad7c85fab141c63454bf48990729096ce9965604c7cc1e60ae6868dcc41bc3df71c3e5593f0488b0c6a3063e817f9f4bacb17599c8666ff3591126b4891fb7f5d29660bab60cf5007043a4311d41ab3b29787184f3d3c9ab7cc247f635145b67e970505ba44ad0e06b11ec5cda4175295199d19d660204cbdc17947cc66442d3a2cd408a20fe98174f31ee4e5bb3fa8bcd102bedc26527e9bae836442978a6ccbe510f93ab77569ab1f09d0e6312dd0cc0bcaf095fa8a52a7212d14714a7bf852416c9b026301bd965c30a43d24d97298346a46b2c4bc814ba4059653358b03c9456c60bf0193932eaa2f24ea8e4b010a5a4425ce4540fbab90d8e55c97ac2687f15ff5299278824a08d4743e1a62e1c6619cd3278cd75a97a5b4e3a38668b26c99bf8461495793bbb1b12ca369c825cb31d68731326bf4764b416bb333")

        b_priv = botan.PrivateKey.load_kyber(b_priv_bits) #2400

        privkey_read = b_priv.view_kyber_raw_key()
        privkey_generic_raw = b_priv.to_raw()
        self.assertEqual(privkey_read, b_priv_bits)
        self.assertEqual(privkey_generic_raw, b_priv_bits)

        b_pub = b_priv.get_public_key()
        pubkey_read = b_pub.view_kyber_raw_key()
        pubkey_generic_raw = b_pub.to_raw()
        self.assertEqual(pubkey_read, b_pub_bits)
        self.assertEqual(pubkey_generic_raw, b_pub_bits)

        a_pub = botan.PublicKey.load_kyber(a_pub_bits) #1184
        pubkey_read = a_pub.view_kyber_raw_key()
        self.assertEqual(pubkey_read, a_pub_bits)

    def test_ml_kem_raw_keys(self):
        mlkem_mode = "ML-KEM-512"
        sk = botan.PrivateKey.create("ML-KEM", mlkem_mode, botan.RandomNumberGenerator("user"))
        pk = sk.get_public_key()

        sk_bits = sk.to_raw()
        pk_bits = pk.to_raw()

        sk_read = botan.PrivateKey.load_ml_kem(mlkem_mode, sk_bits)
        pk_read = botan.PublicKey.load_ml_kem(mlkem_mode, pk_bits)

        self.assertEqual(sk_read.to_raw(), sk_bits)
        self.assertEqual(pk_read.to_raw(), pk_bits)

    def test_ml_dsa_raw_keys(self):
        mldsa_mode = "ML-DSA-4x4"
        sk = botan.PrivateKey.create("ML-DSA", mldsa_mode, botan.RandomNumberGenerator("user"))
        pk = sk.get_public_key()

        sk_bits = sk.to_raw()
        pk_bits = pk.to_raw()

        sk_read = botan.PrivateKey.load_ml_dsa(mldsa_mode, sk_bits)
        pk_read = botan.PublicKey.load_ml_dsa(mldsa_mode, pk_bits)

        self.assertEqual(sk_read.to_raw(), sk_bits)
        self.assertEqual(pk_read.to_raw(), pk_bits)

    def test_pk_signature_options(self):
        rng = botan.RandomNumberGenerator("user")
        msg = b"PKSignatureOptions FFI mapping test"

        # Verify all options map through PKSignatureOptions and format via __str__
        opts = botan.PKSignatureOptions(
            hash_fn="SHA-256",
            padding="PSS",
            prehash=True,
            context=b"\x01\x00\x02",
            salt_size=32,
            deterministic=True,
            der_encoded=True,
            explicit_trailer=True,
            provider="base",
        )
        opts_str = str(opts)
        for expected in (
            "Hash='SHA-256'",
            "Padding='PSS'",
            "Provider='base'",
            "Prehash=default",
            "Context=010002",
            "SaltLen=32",
            "DerSignature",
            "Deterministic",
            "ExplicitTrailer",
        ):
            self.assertIn(expected, opts_str)

        ext_opts = botan.PKSignatureOptions(externally_computed_prehash="SHA-256", context=b"")
        self.assertIn("ExternalPrehash=SHA-256", str(ext_opts))
        self.assertIn("Prehash=SHA-256", str(botan.PKSignatureOptions(prehash="SHA-256")))
        self.assertIn("ExternalPrehash=unspecified", str(botan.PKSignatureOptions(externally_computed_prehash=True)))

        # Duplicate option setting propagates BotanException
        with self.assertRaises(botan.BotanException):
            opts.set_hash("SHA-384")

        # End-to-end ML-DSA sign/verify with default (None), binary context, and unsupported option
        sk = botan.PrivateKey.create("ML-DSA", "ML-DSA-4x4", rng)
        pk = sk.get_public_key()

        signer = botan.PKSign.with_options(sk, rng=rng)
        signer.update(msg)
        default_sig = signer.finish(rng)

        verifier = botan.PKVerify.with_options(pk)
        verifier.update(msg)
        self.assertTrue(verifier.check_signature(default_sig))

        ctx_opts = botan.PKSignatureOptions().set_context(b"composite\x00domain\xffseparator")
        ctx_signer = botan.PKSign.with_options(sk, ctx_opts, rng=rng)
        ctx_signer.update(msg)
        ctx_sig = ctx_signer.finish(rng)

        ctx_verifier = botan.PKVerify.with_options(pk, ctx_opts)
        ctx_verifier.update(msg)
        self.assertTrue(ctx_verifier.check_signature(ctx_sig))

        verifier_empty = botan.PKVerify.with_options(pk)
        verifier_empty.update(msg)
        self.assertFalse(verifier_empty.check_signature(ctx_sig))

        with self.assertRaises(botan.BotanException):
            botan.PKSign.with_options(sk, botan.PKSignatureOptions(der_encoded=True), rng=rng)

        with self.assertRaises(TypeError):
            botan.PKSignatureOptions(prehash=123)
        with self.assertRaises(TypeError):
            botan.PKSignatureOptions(externally_computed_prehash=123)
        with self.assertRaises(TypeError):
            botan.PKSign(sk)
        with self.assertRaises(TypeError):
            botan.PKVerify(pk)

        # RSA with default rng=None exercises temporary RNG lifetime safety across GC
        rsa_sk = botan.PrivateKey.create("RSA", "1024", rng)
        rsa_pk = rsa_sk.get_public_key()
        rsa_opts = botan.PKSignatureOptions(padding="PSS", hash_fn="SHA-256")
        rsa_signer = botan.PKSign.with_options(rsa_sk, rsa_opts)
        rsa_signer.update(msg)
        rsa_sig = rsa_signer.finish(rng)

        rsa_verifier = botan.PKVerify.with_options(rsa_pk, rsa_opts)
        rsa_verifier.update(msg)
        self.assertTrue(rsa_verifier.check_signature(rsa_sig))

    def test_slh_dsa_raw_keys(self):
        slhdsa_mode = "SLH-DSA-SHAKE-128f"
        sk = botan.PrivateKey.create("SLH-DSA", slhdsa_mode, botan.RandomNumberGenerator("user"))
        pk = sk.get_public_key()

        sk_bits = sk.to_raw()
        pk_bits = pk.to_raw()

        sk_read = botan.PrivateKey.load_slh_dsa(slhdsa_mode, sk_bits)
        pk_read = botan.PublicKey.load_slh_dsa(slhdsa_mode, pk_bits)

        self.assertEqual(sk_read.to_raw(), sk_bits)
        self.assertEqual(pk_read.to_raw(), pk_bits)

    def test_frodokem_raw_keys(self):
        frodo_mode = "FrodoKEM-640-SHAKE"
        sk = botan.PrivateKey.create("FrodoKEM", frodo_mode, botan.RandomNumberGenerator("user"))
        pk = sk.get_public_key()

        sk_bits = sk.to_raw()
        pk_bits = pk.to_raw()

        sk_read = botan.PrivateKey.load_frodokem(frodo_mode, sk_bits)
        pk_read = botan.PublicKey.load_frodokem(frodo_mode, pk_bits)

        self.assertEqual(sk_read.to_raw(), sk_bits)
        self.assertEqual(pk_read.to_raw(), pk_bits)

    def test_classic_mceliece_raw_keys(self):
        cmce_mode = "348864f"
        sk = botan.PrivateKey.create("ClassicMcEliece", cmce_mode, botan.RandomNumberGenerator("user"))
        pk = sk.get_public_key()

        sk_bits = sk.to_raw()
        pk_bits = pk.to_raw()

        sk_read = botan.PrivateKey.load_classic_mceliece(cmce_mode, sk_bits)
        pk_read = botan.PublicKey.load_classic_mceliece(cmce_mode, pk_bits)

        self.assertEqual(sk_read.to_raw(), sk_bits)
        self.assertEqual(pk_read.to_raw(), pk_bits)

    def test_oids(self):
        oid = botan.OID.from_string("1.2.3.4.5")
        self.assertEqual(oid.to_string(), "1.2.3.4.5")

        new_oid = botan.OID.from_string("1.2.3.4.5.6.7.8")
        new_oid.register("random-name-that-definitely-has-no-oid")
        new_oid_from_string = botan.OID.from_string("random-name-that-definitely-has-no-oid")
        self.assertEqual(new_oid, new_oid_from_string)
        self.assertEqual(new_oid.to_string(), new_oid_from_string.to_string())
        self.assertEqual(new_oid.to_name(), new_oid_from_string.to_name())

        oid_rsa = botan.OID.from_string("RSA")
        self.assertEqual(oid_rsa.to_string(), "1.2.840.113549.1.1.1")
        self.assertEqual(oid_rsa.to_name(), "RSA")

        oid_a = botan.OID.from_string("1.2.3.4.5.6")
        oid_b = botan.OID.from_string("1.2.3.4.5.6")
        oid_c = botan.OID.from_string("1.2.3.4")
        self.assertEqual(oid_a, oid_b)
        self.assertNotEqual(oid_a, oid_c)
        self.assertTrue(oid_a > oid_c)
        self.assertTrue(oid_a >= oid_c)
        self.assertTrue(oid_c < oid_a)
        self.assertTrue(oid_c <= oid_a)

        rng = botan.RandomNumberGenerator()
        priv = botan.PrivateKey.create("RSA", "1024", rng)
        oid_rsa_priv = priv.object_identifier()
        self.assertEqual(oid_rsa_priv, oid_rsa)
        self.assertEqual(oid_rsa_priv.to_string(), oid_rsa.to_string())
        self.assertEqual(oid_rsa_priv.to_name(), oid_rsa.to_name())

        pub = priv.get_public_key()
        oid_rsa_pub = pub.object_identifier()
        self.assertEqual(oid_rsa_pub, oid_rsa)
        self.assertEqual(oid_rsa_pub.to_string(), oid_rsa.to_string())
        self.assertEqual(oid_rsa_pub.to_name(), oid_rsa_pub.to_name())

    def test_ec_group(self):
        if not botan.ECGroup.supports_named_group("secp256r1"):
            self.skipTest("No secp256r1 group support in this build")
            return

        secp256r1_oid = botan.OID.from_string("1.2.840.10045.3.1.7")

        group_from_name = botan.ECGroup.from_name("secp256r1")
        group_from_oid = botan.ECGroup.from_oid(secp256r1_oid)

        self.assertEqual(secp256r1_oid, group_from_name.get_curve_oid())
        self.assertEqual(group_from_name, group_from_oid)

        rng = botan.RandomNumberGenerator()
        priv = botan.PrivateKey.create_ec("ECDSA", group_from_name, rng)
        self.assertEqual(priv.algo_name(), "ECDSA")

        self.assertEqual(group_from_name, botan.ECGroup.from_pem(group_from_name.to_pem()))
        self.assertEqual(group_from_name, botan.ECGroup.from_ber(group_from_name.to_der()))

        if botan.ECGroup.supports_application_specific_group():
            secp256r1_new_oid = botan.OID.from_string("1.3.6.1.4.1.25258.100.0")
            secp256r1_new_oid.register("secp256r1-but-manually-registered")

            p = botan.MPI("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
            a = botan.MPI("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC", 16)
            b = botan.MPI("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16)
            g_x = botan.MPI("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296", 16)
            g_y = botan.MPI("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5", 16)
            order = botan.MPI("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

            group_from_parameters = botan.ECGroup.from_params(secp256r1_new_oid, p, a, b, g_x, g_y, order)

            self.assertEqual(group_from_name, group_from_parameters)

            self.assertEqual(p, group_from_name.get_p())
            self.assertEqual(a, group_from_name.get_a())
            self.assertEqual(b, group_from_name.get_b())
            self.assertEqual(g_x, group_from_name.get_g_x())
            self.assertEqual(g_y, group_from_name.get_g_y())
            self.assertEqual(order, group_from_name.get_order())

            self.assertTrue(botan.ECGroup.unregister(secp256r1_new_oid))
            self.assertFalse(botan.ECGroup.unregister(secp256r1_new_oid))

        self.assertTrue(botan.ECGroup.unregister(secp256r1_oid))
        self.assertFalse(botan.ECGroup.unregister(secp256r1_oid))

    def test_ec_points(self):
        if not botan.ECGroup.supports_named_group("secp256r1"):
            self.skipTest("No secp256r1 group support in this build")
            return

        group = botan.ECGroup.from_name("secp256r1")
        rng = botan.RandomNumberGenerator()

        forty_two = botan.MPI(42)
        scalar_forty_two = botan.ECScalar.from_mpi(group, forty_two)
        self.assertEqual(forty_two, scalar_forty_two.to_mpi())

        identity = group.get_identity()
        generator = group.get_generator()
        one = botan.ECScalar.from_mpi(group, botan.MPI(1))
        self.assertTrue(identity == identity + identity)

        order_minus_one = group.get_order() - botan.MPI(1)
        order_minus_one_scalar = botan.ECScalar.from_mpi(group, order_minus_one)
        self.assertTrue(generator.mul(order_minus_one_scalar, rng) + generator == identity)
        self.assertTrue(generator == generator.mul(one, rng))
        self.assertTrue(identity == identity.mul(one, rng))
        self.assertTrue(generator.negate() == generator.mul(order_minus_one_scalar, rng))

        pkey = botan.PrivateKey.create_ec("ECDSA", group, rng)
        private_value = pkey.get_private_key()
        public_value = botan.ECPoint.from_bytes(group, pkey.get_public_key().get_public_point())

        self.assertEqual(pkey.get_group(), group)
        self.assertEqual(pkey.get_public_key().get_group(), group)

        result = generator.mul(private_value, rng) + public_value
        self.assertFalse(result.is_identity())

        x_bytes = result.to_x_bytes().hex()
        y_bytes = result.to_y_bytes().hex()
        xy_bytes = result.to_xy_bytes().hex()
        uncompressed_bytes = result.to_uncompressed().hex()
        compressed_bytes = result.to_compressed().hex()

        self.assertTrue(xy_bytes == x_bytes + y_bytes)
        self.assertTrue(uncompressed_bytes == "04" + xy_bytes)
        self.assertTrue(compressed_bytes.startswith(("02", "03")))
        self.assertTrue(compressed_bytes[2::] == x_bytes)

        self.assertTrue(result == botan.ECPoint.from_xy(group, botan.MPI(x_bytes, 16), botan.MPI(y_bytes, 16)))
        self.assertTrue(result == botan.ECPoint.from_bytes(group, result.to_uncompressed()))
        self.assertTrue(result == botan.ECPoint.from_bytes(group, result.to_compressed()))

        if library_at_least(3, 14):
            self.assertEqual(group, one.get_group())
            self.assertEqual(group, identity.get_group())
            x, y = result.to_mpi_xy()
            self.assertEqual(botan.ECPoint.from_xy(group, x, y), result)

    def test_tls_policy(self):
        if not botan.tls_available():
            self.skipTest("No TLS FFI support in this build")

        self.assertGreaterEqual(botan.ffi_tls_api_version(), 20260911)

        default = botan.TLSPolicy()
        self.assertIn("minimum_signature_strength = ", str(default))
        self.assertEqual(str(botan.TLSPolicy("default")), str(default))

        strict = botan.TLSPolicy("strict")
        self.assertNotEqual(strict.to_string(), default.to_string())
        self.assertIn("signature_hashes = SHA-512 SHA-384\n", strict.to_string())

        bsi = botan.TLSPolicy("bsi_tr_02102_2")
        self.assertIn("signature_hashes = SHA-512 SHA-384 SHA-256\n", bsi.to_string())

        with self.assertRaises(botan.BotanException) as cm:
            botan.TLSPolicy("nsa_suite_b_192")
        self.assertEqual(cm.exception.error_code(), -32) # Bad parameter

        self.assertIn("hash_hello_random = true\n", str(default))
        text = botan.TLSPolicy.from_text("hash_hello_random = false\nminimum_signature_strength = 128 # bits\n")
        self.assertIn("hash_hello_random = false\n", str(text))
        self.assertIn("minimum_signature_strength = 128\n", str(text))

        with self.assertRaises(botan.BotanException) as cm:
            botan.TLSPolicy.from_text("not a policy\n")
        self.assertEqual(cm.exception.error_code(), -1) # Invalid input

        with self.assertRaises(TypeError):
            copy.copy(default)

        with self.assertRaises(TypeError):
            botan.TLSPolicy(None)
        with self.assertRaises(ValueError):
            botan.TLSPolicy(botan.c_void_p(0))

    def test_tls_credentials(self):
        if botan.ffi_tls_api_version() < 20260916:
            self.skipTest("No TLS credentials support in this build")

        creds = botan.TLSCredentials()
        creds.add_trusted_cert(botan.X509Cert(test_data("src/tests/data/x509/nist/root.crt")))
        creds.add_crl(botan.X509CRL(test_data("src/tests/data/x509/nist/root.crl")))
        creds.add_trusted_dir(test_data("src/tests/data/x509/crl"))

        with self.assertRaises(botan.BotanException) as cm:
            creds.add_trusted_dir(test_data("src/tests/data/x509/does-not-exist"))
        self.assertEqual(cm.exception.error_code(), -32) # Bad parameter

        try:
            creds.use_system_store()
        except botan.BotanException as e:
            # The library may lack a system certificate store (-40), or the system
            # may not provide one; either way the call must fail cleanly
            self.assertLess(e.error_code(), 0)

        cert1 = botan.X509Cert(test_data("src/tests/data/x509/certstor/cert1.crt"))
        with open(test_data("src/tests/data/x509/certstor/key01.pem"), "rb") as f:
            key01 = botan.PrivateKey.load(f.read())
        with open(test_data("src/tests/data/x509/certstor/key03.pem"), "rb") as f:
            key03 = botan.PrivateKey.load(f.read())

        with self.assertRaises(botan.BotanException) as cm:
            creds.add_cert_chain([cert1], key03)
        self.assertEqual(cm.exception.error_code(), -32) # Bad parameter

        with self.assertRaises(botan.BotanException) as cm:
            creds.add_cert_chain([], key01)
        self.assertEqual(cm.exception.error_code(), -32) # Bad parameter

        creds.add_cert_chain([cert1], key01)

        with self.assertRaises(TypeError):
            copy.copy(creds)

    def test_tls_session_manager(self):
        if botan.ffi_tls_api_version() < 20260916:
            self.skipTest("No TLS session manager support in this build")

        mgr = botan.TLSSessionManager.in_memory()
        self.assertIsNotNone(mgr)

        rng = botan.RandomNumberGenerator("user")
        mgr = botan.TLSSessionManager.in_memory(rng, 10)
        self.assertIsNotNone(mgr)

        mgr = botan.TLSSessionManager.noop()
        self.assertIsNotNone(mgr)

        with self.assertRaises(TypeError):
            copy.copy(mgr)

        with self.assertRaises(TypeError):
            botan.TLSSessionManager(None)
        with self.assertRaises(ValueError):
            botan.TLSSessionManager(botan.c_void_p(0))


class BotanPythonZfecTests(unittest.TestCase):
    """
    Tests relating to the ZFEC bindings
    """

    def test_encode(self):
        """
        Simple encoder test.

        Could benefit from more variations
        """
        n = 3
        k = 2
        input_bytes = b"abcdefgh" + b"ijklmnop"
        output_shares = botan.zfec_encode(k, n, input_bytes)
        self.assertEqual(
            output_shares,
            [b'abcdefgh', b'ijklmnop', b'qrstuvwX']
        )

    def test_encode_rejects_bad_parameters(self):
        for k, n in [(0, 0), (0, 3), (-1, 3), (2, -1), (3, 2), (2, 256)]:
            with self.subTest(k=k, n=n), self.assertRaises(botan.BotanException):
                botan.zfec_encode(k, n, b"abcdefgh")

    def test_encode_decode(self):
        """
        Simple round-trip tests.
        """
        def byte_iter():
            b = 0
            while True:
                yield bytes([b])
                b = (b + 1) % 256

        random_bytes = byte_iter()

        for k in range(1, 5):
            for n in range(k, k + 5):
                for x in range(128, 256, 5):
                    input_bytes = b"".join([
                        next(random_bytes)
                        for _ in range(x * k)
                    ])
                    with self.subTest("encode_decode variant", n=n, k=k, size=x):
                        self._encode_decode_test(n, k, input_bytes)

    def _encode_decode_test(self, n, k, input_bytes):
        """
        one instance of a round-trip test
        """
        output_shares = botan.zfec_encode(k, n, input_bytes)
        # want to check that every permutation of the inputs decodes to the
        # correct input bytes

        for inputs in permutations(enumerate(output_shares), k):
            # "unzip" the enumerated permutation
            indexes, shares = zip(*inputs)
            decoded = botan.zfec_decode(k, n, indexes, shares)
            self.assertEqual(
                b"".join(decoded),
                input_bytes
            )

    def test_decode_extra_shares(self):
        # Supplying more than k shares is allowed; the extras are ignored.
        k, n = 3, 6
        input_bytes = bytes(range(96))  # 96 == 32 * k
        output_shares = botan.zfec_encode(k, n, input_bytes)
        all_indexes = list(range(n))

        # All n shares provided (out of order): still decodes.
        decoded = botan.zfec_decode(k, n, list(reversed(all_indexes)), list(reversed(output_shares)))
        self.assertEqual(b"".join(decoded), input_bytes)

        # k+1 shares provided: decodes.
        decoded = botan.zfec_decode(k, n, all_indexes[:k + 1], output_shares[:k + 1])
        self.assertEqual(b"".join(decoded), input_bytes)

    def test_decode_rejects_bad_input(self):
        k, n = 3, 5
        input_bytes = bytes(range(96))
        shares = botan.zfec_encode(k, n, input_bytes)
        for indexes, inputs in [
                ([0, 1], shares[:2]),          # fewer than k shares
                ([0, 1], shares[:3]),          # index/share count mismatch
                ([0, 1, n], shares[:3]),       # index out of range
                ([0, 1, 1], shares[:3]),       # duplicate index
        ]:
            with self.assertRaises(botan.BotanException):
                botan.zfec_decode(k, n, indexes, inputs)
        with self.assertRaises(botan.BotanException):
            botan.zfec_decode(k + n, n, list(range(k)), shares[:k])  # k > n


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--test-data-dir', default='.')
    parser.add_argument("--tpm2-tcti-name")
    parser.add_argument("--tpm2-tcti-conf")

    parser.add_argument('unittest_args', nargs='*')

    global ARGS
    ARGS = parser.parse_args()

    sys.argv[1:] = ARGS.unittest_args
    unittest.main()

if __name__ == '__main__':
    main()
