"""Tests for the QSPK binary wire format (backend/crypto/wire.py)."""

import copy
import json
import os
import unittest

from backend.crypto.envelope import TransferEnvelope
from backend.crypto.primitives import AuthenticationFailure, CryptoError
from backend.crypto.profiles import get_profile
from backend.crypto.wire import pack_package, unpack_package


class TestWireFormat(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = os.urandom(150_000)
        cls.keys = {}
        cls.pkgs = {}
        for pid in ("classical", "post-quantum", "hybrid"):
            p = get_profile(pid)
            a, b = p.generate_user_keys(), p.generate_user_keys()
            cls.keys[pid] = (a, b)
            cls.pkgs[pid] = TransferEnvelope.create_encrypted_package(
                cls.data, "f.bin", "alice", a[0], a[1], "bob", b[1], pid)

    def open(self, pid, pkg):
        (a_priv, a_pub), (b_priv, b_pub) = self.keys[pid]
        return TransferEnvelope.decrypt_and_validate_package(pkg, "bob", b_priv, a_pub, b_pub, pid)

    def test_round_trip_and_decrypt(self):
        for pid, pkg in self.pkgs.items():
            with self.subTest(profile=pid):
                blob = pack_package(pkg)
                self.assertEqual(pack_package(unpack_package(blob)), blob)   # canonical, lossless
                data, _ = self.open(pid, unpack_package(blob))
                self.assertEqual(data, self.data)

    def test_binary_is_about_half_of_json(self):
        pkg = self.pkgs["hybrid"]
        blob = pack_package(pkg)
        self.assertLess(len(blob), 0.55 * len(json.dumps(pkg)))
        self.assertLess(len(blob) - len(self.data), 0.05 * len(self.data))   # < 5% overhead

    def test_strict_parser(self):
        blob = pack_package(self.pkgs["classical"])
        for name, bad in {
            "bad magic": b"XXXX" + blob[4:],
            "bad version": blob[:4] + b"\x09" + blob[5:],
            "truncated": blob[:-10],
            "trailing bytes": blob + b"\x00",
            "empty": b"",
            "huge length": blob[:5] + b"\xff\xff\xff\xff" + blob[9:],
        }.items():
            with self.subTest(case=name):
                with self.assertRaises(CryptoError):
                    unpack_package(bad)

    def test_bit_flips_in_binary_are_rejected(self):
        blob = pack_package(self.pkgs["post-quantum"])
        for pos in (len(blob) // 3, len(blob) // 2, len(blob) - 20):
            with self.subTest(offset=pos):
                bad = bytearray(blob)
                bad[pos] ^= 0x01
                with self.assertRaises((CryptoError, AuthenticationFailure)):
                    self.open("post-quantum", unpack_package(bytes(bad)))

    def test_server_side_key_free_check(self):
        (a_priv, a_pub), _ = self.keys["hybrid"]
        pkg = copy.deepcopy(self.pkgs["hybrid"])
        TransferEnvelope.verify_without_keys(pkg, a_pub)          # genuine passes
        ct = bytearray.fromhex(pkg["chunks"][1]["ciphertext_hex"]); ct[0] ^= 1
        pkg["chunks"][1]["ciphertext_hex"] = ct.hex()
        with self.assertRaises(AuthenticationFailure):
            TransferEnvelope.verify_without_keys(pkg, a_pub)


if __name__ == "__main__":
    unittest.main()
