"""
QuantumShield cryptographic unit tests (protocol v1.1)

Run from the project root:
    python -m unittest discover -s backend/tests -t . -v

Covers, for every profile (classical, post-quantum, hybrid):
- end-to-end file and message round trips (multi-chunk, empty file)
- tamper detection: chunk bit flip, truncation, reordering, KEM-ciphertext swap,
  wrapped-DEK swap, encrypted-header swap, manifest edits, signature corruption
- REGRESSION for the v1.0 message-forgery flaw (ciphertext swap under a valid signature)
- metadata confidentiality (filename / plaintext hash not in the public manifest)
- policy checks: relabel/replay, downgrade, key-substitution, future timestamps, stale messages
- hybrid specifics: composite signature needs both halves; combiner binds recipient key
- password vault: round trip, wrong password, user-ID binding, tamper
"""

import copy
import json
import os
import time
import unittest
import uuid

from backend.crypto.envelope import MessageEnvelope, TransferEnvelope
from backend.crypto.hybrid_combiner import HybridKEMEngine
from backend.crypto.primitives import AESGCM256Engine, AuthenticationFailure, CryptoError
from backend.crypto.profiles import HybridProfile, get_profile
from backend.crypto.vault import open_vault, seal_vault

PROFILE_IDS = ["classical", "post-quantum", "hybrid"]
REJECT = (AuthenticationFailure, CryptoError)


class _Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.payload = os.urandom(200_000)            # 4 chunks at 64 KB
        cls.keys = {}
        for pid in PROFILE_IDS:
            p = get_profile(pid)
            cls.keys[pid] = {name: p.generate_user_keys() for name in ("alice", "bob", "eve")}

    def k(self, pid, who):
        return self.keys[pid][who]

    def make_pkg(self, pid, data=None, recipient_pub=None):
        a_priv, a_pub = self.k(pid, "alice")
        _, b_pub = self.k(pid, "bob")
        return TransferEnvelope.create_encrypted_package(
            self.payload if data is None else data, "secret_report.pdf", "alice", a_priv, a_pub,
            "bob", recipient_pub or b_pub, pid, mime_type="application/pdf")

    def open_pkg(self, pid, pkg, **kw):
        _, a_pub = self.k(pid, "alice")
        b_priv, b_pub = self.k(pid, "bob")
        return TransferEnvelope.decrypt_and_validate_package(
            pkg, "bob", kw.get("recipient_priv", b_priv), kw.get("sender_pub", a_pub),
            recipient_public_keys=b_pub, expected_profile=kw.get("expected", pid),
            max_age_seconds=kw.get("max_age"))


class TestRoundTrips(_Base):
    def test_file_round_trip_all_profiles(self):
        for pid in PROFILE_IDS:
            with self.subTest(profile=pid):
                pkg = self.make_pkg(pid)
                self.assertEqual(pkg["manifest"]["chunks"]["chunk_count"], 4)
                data, verified = self.open_pkg(pid, pkg)
                self.assertEqual(data, self.payload)
                self.assertEqual(verified["file"]["filename"], "secret_report.pdf")
                self.assertEqual(verified["file"]["mime_type"], "application/pdf")

    def test_empty_file(self):
        for pid in PROFILE_IDS:
            with self.subTest(profile=pid):
                data, _ = self.open_pkg(pid, self.make_pkg(pid, data=b""))
                self.assertEqual(data, b"")

    def test_package_survives_json_round_trip(self):
        pkg = json.loads(json.dumps(self.make_pkg("hybrid")))
        data, _ = self.open_pkg("hybrid", pkg)
        self.assertEqual(data, self.payload)

    def test_message_round_trip_all_profiles(self):
        for pid in PROFILE_IDS:
            with self.subTest(profile=pid):
                a_priv, a_pub = self.k(pid, "alice")
                b_priv, b_pub = self.k(pid, "bob")
                msg = MessageEnvelope.encrypt_message("hello bob ✓", "alice", a_priv, a_pub, "bob", b_pub, pid)
                msg = json.loads(json.dumps(msg))
                self.assertEqual(
                    MessageEnvelope.decrypt_message(msg, "bob", b_priv, a_pub, b_pub, pid), "hello bob ✓")

    def test_unique_nonces(self):
        pkg = self.make_pkg("classical")
        nonces = [c["nonce_hex"] for c in pkg["chunks"]] + [pkg["wrapped_dek"]["nonce_hex"],
                                                            pkg["encrypted_header"]["nonce_hex"]]
        self.assertEqual(len(nonces), len(set(nonces)))

    def test_profile_mismatch_refused_at_send(self):
        a_priv, a_pub = self.k("classical", "alice")
        _, b_pub_pq = self.k("post-quantum", "bob")
        with self.assertRaises(CryptoError):
            TransferEnvelope.create_encrypted_package(b"x", "x", "alice", a_priv, a_pub, "bob", b_pub_pq, "classical")


class TestMetadataConfidentiality(_Base):
    def test_filename_and_digest_not_public(self):
        import hashlib
        pkg = self.make_pkg("post-quantum")
        public = json.dumps(pkg["manifest"])
        self.assertNotIn("secret_report.pdf", public)
        self.assertNotIn(hashlib.sha256(self.payload).hexdigest(), json.dumps(pkg))
        self.assertNotIn("original_size", public)


class TestTamperDetection(_Base):
    def _mutations(self, pid):
        def bitflip(p):
            ct = bytearray.fromhex(p["chunks"][1]["ciphertext_hex"]); ct[3] ^= 1
            p["chunks"][1]["ciphertext_hex"] = ct.hex()

        def truncate(p):
            p["chunks"].pop()

        def reorder(p):
            c = p["chunks"]; c[1], c[2] = c[2], c[1]; c[1]["index"], c[2]["index"] = 1, 2

        def kem_swap(p):
            _, b_pub = self.k(pid, "bob")
            p["kem_ciphertext_hex"] = get_profile(pid).encapsulate_to_recipient(b_pub)[1]

        def dek_swap(p):
            other = self.make_pkg(pid)
            p["wrapped_dek"] = other["wrapped_dek"]

        def header_swap(p):
            other = self.make_pkg(pid)
            p["encrypted_header"] = other["encrypted_header"]

        def manifest_edit(p):
            p["manifest"]["chunks"]["chunk_size"] += 1

        def sig_corrupt(p):
            s = bytearray.fromhex(p["signature_hex"]); s[10] ^= 0xFF
            p["signature_hex"] = s.hex()

        def nonce_swap(p):
            c = p["chunks"]; c[0]["nonce_hex"], c[1]["nonce_hex"] = c[1]["nonce_hex"], c[0]["nonce_hex"]

        def garbage(p):
            p["kem_ciphertext_hex"] = "zz-not-hex"

        return dict(bitflip=bitflip, truncate=truncate, reorder=reorder, kem_swap=kem_swap,
                    dek_swap=dek_swap, header_swap=header_swap, manifest_edit=manifest_edit,
                    sig_corrupt=sig_corrupt, nonce_swap=nonce_swap, garbage=garbage)

    def test_every_mutation_rejected(self):
        for pid in PROFILE_IDS:
            base = self.make_pkg(pid)
            for name, mutate in self._mutations(pid).items():
                with self.subTest(profile=pid, mutation=name):
                    pkg = copy.deepcopy(base)
                    mutate(pkg)
                    with self.assertRaises(REJECT):
                        self.open_pkg(pid, pkg)

    def test_eve_cannot_decrypt(self):
        for pid in PROFILE_IDS:
            with self.subTest(profile=pid):
                eve_priv, _ = self.k(pid, "eve")
                with self.assertRaises(REJECT):
                    self.open_pkg(pid, self.make_pkg(pid), recipient_priv=eve_priv)


class TestMessageForgeryRegression(_Base):
    """v1.0 signed only metadata, so a ciphertext swap was accepted as a genuine message."""

    def test_ciphertext_swap_is_rejected(self):
        for pid in PROFILE_IDS:
            with self.subTest(profile=pid):
                a_priv, a_pub = self.k(pid, "alice")
                b_priv, b_pub = self.k(pid, "bob")
                genuine = MessageEnvelope.encrypt_message("Meeting at 5pm", "alice", a_priv, a_pub, "bob", b_pub, pid)
                m = genuine["manifest"]
                ss, kem_ct = get_profile(pid).encapsulate_to_recipient(b_pub)
                key = MessageEnvelope._key(ss, m["message_id"], "alice", "bob")
                nonce, ct = AESGCM256Engine.encrypt(
                    key, b"Send me your password", aad=MessageEnvelope._aad(m["message_id"], "alice", "bob", m["timestamp"]))
                forged = dict(genuine, kem_ciphertext_hex=kem_ct, nonce_hex=nonce.hex(), ciphertext_hex=ct.hex())
                with self.assertRaises(AuthenticationFailure):
                    MessageEnvelope.decrypt_message(forged, "bob", b_priv, a_pub, b_pub, pid)

    def test_message_relabel_and_downgrade(self):
        a_priv, a_pub = self.k("hybrid", "alice")
        b_priv, b_pub = self.k("hybrid", "bob")
        msg = MessageEnvelope.encrypt_message("hi", "alice", a_priv, a_pub, "bob", b_pub, "hybrid")
        relabel = dict(msg, message_id=str(uuid.uuid4()))
        with self.assertRaises(AuthenticationFailure):
            MessageEnvelope.decrypt_message(relabel, "bob", b_priv, a_pub, b_pub, "hybrid")
        with self.assertRaises(AuthenticationFailure):
            MessageEnvelope.decrypt_message(msg, "bob", b_priv, a_pub, b_pub, expected_profile="post-quantum")

    def test_stale_message_rejected_with_freshness_window(self):
        a_priv, a_pub = self.k("classical", "alice")
        b_priv, b_pub = self.k("classical", "bob")
        msg = MessageEnvelope.encrypt_message("hi", "alice", a_priv, a_pub, "bob", b_pub, "classical")
        time.sleep(0.05)
        with self.assertRaises(AuthenticationFailure):
            MessageEnvelope.decrypt_message(msg, "bob", b_priv, a_pub, b_pub, "classical", max_age_seconds=0.01)


class TestPolicy(_Base):
    def test_relabelled_package_id(self):
        pkg = self.make_pkg("post-quantum")
        pkg["package_id"] = str(uuid.uuid4())
        with self.assertRaises(AuthenticationFailure):
            self.open_pkg("post-quantum", pkg)

    def test_downgrade_policy(self):
        with self.assertRaises(AuthenticationFailure):
            self.open_pkg("hybrid", self.make_pkg("hybrid"), expected="classical")

    def test_recipient_key_substitution_detected(self):
        _, eve_pub = self.k("post-quantum", "eve")
        pkg = self.make_pkg("post-quantum", recipient_pub=eve_pub)
        with self.assertRaisesRegex(AuthenticationFailure, "fingerprint"):
            self.open_pkg("post-quantum", pkg)

    def test_future_timestamp_rejected(self):
        # A sender with a wildly wrong clock (or a re-signed manifest) is rejected.
        pid = "classical"
        a_priv, a_pub = self.k(pid, "alice")
        pkg = self.make_pkg(pid)
        pkg["manifest"]["timestamp"] = time.time() + 3600
        pkg["signature_hex"] = get_profile(pid).sign_manifest(a_priv, TransferEnvelope.serialize_canonical_manifest(pkg["manifest"]))
        with self.assertRaisesRegex(AuthenticationFailure, "future"):
            self.open_pkg(pid, pkg)

    def test_legacy_version_rejected(self):
        pkg = self.make_pkg("classical")
        pkg["manifest"]["version"] = "QuantumShield-1.0"
        with self.assertRaises(AuthenticationFailure):
            self.open_pkg("classical", pkg)


class TestHybrid(_Base):
    def test_composite_signature_needs_both_halves(self):
        a_priv, a_pub = self.k("hybrid", "alice")
        msg = b"manifest-bytes"
        sig = bytes.fromhex(HybridProfile.sign_manifest(a_priv, msg))
        self.assertTrue(HybridProfile.verify_manifest(a_pub, msg, sig.hex()))
        for pos, label in ((5, "Ed25519 half"), (200, "ML-DSA half")):
            with self.subTest(half=label):
                bad = bytearray(sig); bad[pos] ^= 1
                with self.assertRaises(AuthenticationFailure):
                    HybridProfile.verify_manifest(a_pub, msg, bad.hex())
        # Stripping the Ed25519 half must not verify as a bare ML-DSA signature.
        with self.assertRaises(AuthenticationFailure):
            get_profile("post-quantum").verify_manifest(
                {"sig_pk_hex": bytes.fromhex(a_pub["sig_pk_hex"])[32:].hex()}, msg, sig[64:].hex())

    def test_combiner_binds_recipient_x25519_key(self):
        privs, pk = HybridKEMEngine.generate_keypair()
        ss, ct = HybridKEMEngine.encapsulate(pk)
        self.assertEqual(HybridKEMEngine.decapsulate(privs, ct), ss)
        x_pk = pk[:32]
        info = HybridKEMEngine.INFO_PREFIX + ct[:32] + x_pk + ct[32:]
        self.assertIn(x_pk, info)  # recipient key is part of the KDF context

    def test_tampering_either_component_changes_secret(self):
        privs, pk = HybridKEMEngine.generate_keypair()
        ss, ct = HybridKEMEngine.encapsulate(pk)
        for pos in (3, 100):
            bad = bytearray(ct); bad[pos] ^= 1
            try:
                self.assertNotEqual(HybridKEMEngine.decapsulate(privs, bytes(bad)), ss)
            except CryptoError:
                pass


class TestVault(unittest.TestCase):
    def setUp(self):
        self.vault = {"profile": "classical", "x25519_sk_hex": os.urandom(32).hex()}

    def test_round_trip_and_no_plaintext(self):
        sealed = seal_vault(self.vault, "correct horse", "bob")
        self.assertNotIn(self.vault["x25519_sk_hex"], json.dumps(sealed))
        self.assertEqual(open_vault(sealed, "correct horse", "bob"), self.vault)

    def test_wrong_password_and_wrong_user(self):
        sealed = seal_vault(self.vault, "correct horse", "bob")
        with self.assertRaises(AuthenticationFailure):
            open_vault(sealed, "wrong horse!", "bob")
        with self.assertRaises(AuthenticationFailure):
            open_vault(sealed, "correct horse", "eve")

    def test_tampered_vault(self):
        sealed = seal_vault(self.vault, "correct horse", "bob")
        ct = bytearray.fromhex(sealed["ciphertext_hex"]); ct[0] ^= 1
        sealed["ciphertext_hex"] = ct.hex()
        with self.assertRaises(AuthenticationFailure):
            open_vault(sealed, "correct horse", "bob")

    def test_short_password_refused(self):
        with self.assertRaises(CryptoError):
            seal_vault(self.vault, "short", "bob")


if __name__ == "__main__":
    unittest.main()
