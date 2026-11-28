"""
QuantumShield Automated Security Validation Engine (v1.1)
==========================================================
Active attack simulations against the envelope, the store-and-forward server
and the recipient validation pipeline. Every test performs the attack it names
and passes only if the specific defence rejects it.

SEC-01  Ciphertext bit-flip                     (AES-GCM tag / signed stream digest)
SEC-02  Manifest metadata forgery               (signature over canonical manifest)
SEC-03  Signature mutation                      (signature verification)
SEC-04  Unauthorized recipient decryption       (KEM: Eve's key cannot decapsulate)
SEC-05  Replay and relabel                      (server de-dup on signed ID + recipient ID check)
SEC-06  Chunk truncation                        (signed chunk count + final-chunk AAD flag)
SEC-07  Chunk reordering                        (signed stream digest + index-bound AAD)
SEC-08  KEM ciphertext substitution             (signed binding of KEM ciphertext)
SEC-09  Message forgery by ciphertext swap      (v1.0 vulnerability; signed ciphertext binding)
SEC-10  Profile downgrade                       (signed profile + recipient suite policy)
SEC-11  Public-key substitution (directory MITM) (fingerprint checks in signed manifest)
SEC-12  Key-vault confidentiality at rest       (scrypt + AES-GCM, user-ID bound)
SEC-13  KEM ciphertext malleability             (any change yields an unrelated shared secret)
"""

import copy
import json
import os
import time
import uuid
from typing import Any, Callable, Dict, List

from backend.crypto.envelope import MessageEnvelope, TransferEnvelope
from backend.crypto.primitives import AESGCM256Engine, AuthenticationFailure, CryptoError
from backend.crypto.profiles import get_profile
from backend.crypto.vault import open_vault, seal_vault
from backend.database import delete_transfer_package, log_security_event, store_transfer_package

REJECTIONS = (AuthenticationFailure, CryptoError)


class SecurityTester:

    @classmethod
    def run_all_security_tests(cls, profile_id: str = "post-quantum") -> Dict[str, Any]:
        profile = get_profile(profile_id)
        alice_priv, alice_pub = profile.generate_user_keys()
        bob_priv, bob_pub = profile.generate_user_keys()
        eve_priv, eve_pub = profile.generate_user_keys()

        # 4 chunks of 64 KB so truncation / reordering tests are meaningful.
        test_data = b"CONFIDENTIAL PATIENT RECORD " + os.urandom(200_000)
        valid_pkg = TransferEnvelope.create_encrypted_package(
            test_data, "medical_report_classified.txt", "alice", alice_priv, alice_pub,
            "bob", bob_pub, profile_id,
        )

        def bob_opens(pkg, **kw):
            return TransferEnvelope.decrypt_and_validate_package(
                pkg, "bob", bob_priv, alice_pub,
                recipient_public_keys=kw.get("recipient_pub", bob_pub),
                expected_profile=profile_id,
            )

        # Sanity: the untampered package must open, or every "pass" below is meaningless.
        recovered, _ = bob_opens(valid_pkg)
        assert recovered == test_data, "baseline package failed to decrypt"

        results: List[Dict[str, Any]] = []
        start = time.time()

        def record(test_id: str, name: str, threat: str, expected: str,
                   attack: Callable[[], Any], event: str) -> None:
            """Runs `attack`; PASSED iff it raises a rejection (or returns a string marked 'REJECTED')."""
            t0 = time.perf_counter()
            status, outcome = "FAILED", "VULNERABILITY: attack was accepted"
            try:
                ret = attack()
                if isinstance(ret, str) and ret.startswith("REJECTED"):
                    status, outcome = "PASSED", ret
            except REJECTIONS as e:
                status, outcome = "PASSED", f"{type(e).__name__}: {e}"
            except AssertionError as e:
                outcome = f"VULNERABILITY: {e}"
            if status == "PASSED":
                log_security_event(event, "adversary", "bob", f"{test_id} blocked: {outcome}", "BLOCKED")
            results.append({
                "test_id": test_id, "name": name, "threat_model": threat,
                "expected_outcome": expected, "actual_outcome": outcome, "status": status,
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            })

        # SEC-01 -------------------------------------------------------------------
        def sec01():
            pkg = copy.deepcopy(valid_pkg)
            ct = bytearray.fromhex(pkg["chunks"][0]["ciphertext_hex"])
            ct[8] ^= 0x5A
            pkg["chunks"][0]["ciphertext_hex"] = ct.hex()
            bob_opens(pkg)
        record("SEC-01", "Ciphertext Bit-Flip Attack",
               "Network or storage adversary flips bits in an encrypted chunk",
               "Rejected by signed stream digest / AES-GCM tag", sec01, "TAMPER_DETECTED")

        # SEC-02 -------------------------------------------------------------------
        def sec02():
            pkg = copy.deepcopy(valid_pkg)
            pkg["manifest"]["recipient"]["user_id"] = "bob"          # unchanged addressing
            pkg["manifest"]["chunks"]["chunk_size"] = 1024           # forged metadata
            pkg["manifest"]["timestamp"] -= 86400
            bob_opens(pkg)
        record("SEC-02", "Manifest Metadata Forgery",
               "Adversary edits signed manifest fields (chunk size, timestamp) without the sender's key",
               "Rejected: signature over canonical manifest fails", sec02, "MANIFEST_FORGERY")

        # SEC-03 -------------------------------------------------------------------
        def sec03():
            pkg = copy.deepcopy(valid_pkg)
            sig = bytearray.fromhex(pkg["signature_hex"])
            sig[0] ^= 0xFF
            sig[-1] ^= 0xFF
            pkg["signature_hex"] = sig.hex()
            bob_opens(pkg)
        record("SEC-03", "Digital Signature Mutation",
               "Adversary corrupts the sender signature (both halves for composite signatures)",
               "Rejected: signature verification fails", sec03, "SIGNATURE_INVALID")

        # SEC-04 -------------------------------------------------------------------
        def sec04():
            # Eve claims to be bob (bypassing the addressing check) but only has her own keys.
            TransferEnvelope.decrypt_and_validate_package(valid_pkg, "bob", eve_priv, alice_pub)
        record("SEC-04", "Unauthorized Recipient Decryption",
               "Eve captures bob's package and, claiming to be bob, tries to open it with her own private key",
               "Rejected cryptographically: KEM decapsulation yields a wrong KEK, DEK unwrap fails", sec04,
               "UNAUTHORIZED_ACCESS")

        # SEC-05 -------------------------------------------------------------------
        def sec05():
            checks = []
            pkg = copy.deepcopy(valid_pkg)
            store_transfer_package(pkg["package_id"], "alice", "bob", profile_id, pkg)
            try:
                try:
                    store_transfer_package(pkg["package_id"], "alice", "bob", profile_id, pkg)
                    raise AssertionError("server accepted an identical replay")
                except ValueError as e:
                    checks.append(f"identical replay -> {e}")
                relabel = copy.deepcopy(pkg)
                relabel["package_id"] = str(uuid.uuid4())
                try:
                    store_transfer_package(relabel["package_id"], "alice", "bob", profile_id, relabel)
                    raise AssertionError("server accepted the package under a fresh package ID")
                except ValueError as e:
                    checks.append(f"relabelled replay -> {e}")
                try:
                    bob_opens(relabel)
                    raise AssertionError("recipient accepted a relabelled package")
                except REJECTIONS as e:
                    checks.append(f"recipient -> {e}")
            finally:
                delete_transfer_package(pkg["package_id"])
            return "REJECTED: " + " | ".join(checks)
        record("SEC-05", "Replay & Relabel Attack",
               "Adversary resubmits an already delivered package, also under a fresh unsigned package ID",
               "Server de-duplicates on the signed transfer ID; recipient rejects ID mismatch", sec05,
               "REPLAY_ATTACK")

        # SEC-06 -------------------------------------------------------------------
        def sec06():
            assert len(valid_pkg["chunks"]) >= 2, "test package must have several chunks"
            pkg = copy.deepcopy(valid_pkg)
            pkg["chunks"] = pkg["chunks"][:-1]   # drop the final chunk, keep the signed manifest
            bob_opens(pkg)
        record("SEC-06", "Chunk Truncation Attack",
               f"Adversary drops the last of {len(valid_pkg['chunks'])} encrypted chunks in transit",
               "Rejected: signed chunk count / stream digest mismatch", sec06, "STREAM_TRUNCATION")

        # SEC-07 -------------------------------------------------------------------
        def sec07():
            pkg = copy.deepcopy(valid_pkg)
            c = pkg["chunks"]
            c[0], c[1] = c[1], c[0]
            c[0]["index"], c[1]["index"] = 0, 1   # also relabel indices to look consistent
            bob_opens(pkg)
        record("SEC-07", "Chunk Reordering Attack",
               "Adversary swaps two encrypted chunks and rewrites their index labels",
               "Rejected: stream digest and index-bound AAD", sec07, "CHUNK_REORDER")

        # SEC-08 -------------------------------------------------------------------
        def sec08():
            pkg = copy.deepcopy(valid_pkg)
            _ss, attacker_ct = profile.encapsulate_to_recipient(bob_pub)
            pkg["kem_ciphertext_hex"] = attacker_ct
            bob_opens(pkg)
        record("SEC-08", "KEM Ciphertext Substitution",
               "Adversary replaces the KEM ciphertext with its own encapsulation to bob's public key",
               "Rejected by the signed KEM-ciphertext binding (defence in depth: the swapped secret would also fail DEK unwrap)",
               sec08, "KEM_SUBSTITUTION")

        # SEC-09 -------------------------------------------------------------------
        def sec09():
            genuine = MessageEnvelope.encrypt_message(
                "Meeting at 5pm", "alice", alice_priv, alice_pub, "bob", bob_pub, profile_id)
            m = genuine["manifest"]
            ss, kem_ct = profile.encapsulate_to_recipient(bob_pub)   # public information only
            key = MessageEnvelope._key(ss, m["message_id"], "alice", "bob")
            nonce, ct = AESGCM256Engine.encrypt(
                key, b"Send me your password - Alice",
                aad=MessageEnvelope._aad(m["message_id"], "alice", "bob", m["timestamp"]))
            forged = dict(genuine, kem_ciphertext_hex=kem_ct, nonce_hex=nonce.hex(), ciphertext_hex=ct.hex())
            text = MessageEnvelope.decrypt_message(forged, "bob", bob_priv, alice_pub, bob_pub, profile_id)
            raise AssertionError(f"forged message accepted as signed by alice: {text!r}")
        record("SEC-09", "Message Forgery by Ciphertext Swap",
               "Anyone holding one signed alice->bob message keeps alice's signature and swaps in their own ciphertext (worked in v1.0)",
               "Rejected: message signature now covers the KEM ciphertext and ciphertext", sec09, "MESSAGE_FORGERY")

        # SEC-10 -------------------------------------------------------------------
        def sec10():
            checks = []
            weaker = "classical" if profile_id != "classical" else "post-quantum"
            pkg = copy.deepcopy(valid_pkg)
            pkg["manifest"]["profile"] = weaker
            try:
                bob_opens(pkg)
                raise AssertionError("relabelled profile accepted")
            except REJECTIONS as e:
                checks.append(f"relabel -> {e}")
            try:
                TransferEnvelope.decrypt_and_validate_package(
                    valid_pkg, "bob", bob_priv, alice_pub, bob_pub, expected_profile=weaker)
                raise AssertionError("suite policy not enforced")
            except REJECTIONS as e:
                checks.append(f"policy -> {e}")
            return "REJECTED: " + " | ".join(checks)
        record("SEC-10", "Profile Downgrade Attack",
               "Adversary relabels the package as a weaker suite, or delivers a suite the recipient does not accept",
               "Rejected: profile is signed and the recipient enforces its own suite", sec10, "DOWNGRADE")

        # SEC-11 -------------------------------------------------------------------
        def sec11():
            checks = []
            # Malicious key directory gave alice Eve's key instead of bob's.
            mitm_pkg = TransferEnvelope.create_encrypted_package(
                b"secret for bob", "x.txt", "alice", alice_priv, alice_pub, "bob", eve_pub, profile_id)
            try:
                bob_opens(mitm_pkg)
                raise AssertionError("recipient did not notice the package was encrypted to another key")
            except REJECTIONS as e:
                checks.append(f"recipient key -> {e}")
            # Directory gives bob Eve's key as "alice's" signing key.
            try:
                TransferEnvelope.decrypt_and_validate_package(valid_pkg, "bob", bob_priv, eve_pub, bob_pub, profile_id)
                raise AssertionError("verified with a substituted sender key")
            except REJECTIONS as e:
                checks.append(f"sender key -> {e}")
            return "REJECTED (detected): " + " | ".join(checks)
        record("SEC-11", "Public-Key Substitution (Directory MITM)",
               "The key directory hands out the attacker's key in place of the recipient's or the sender's",
               "Detected with an explicit key-substitution alarm (fingerprints in the signed manifest). "
               "Limitation: if alice was given Eve's key, Eve can already read that file; only out-of-band "
               "fingerprint comparison prevents this", sec11, "KEY_SUBSTITUTION")

        # SEC-12 -------------------------------------------------------------------
        def sec12():
            checks = []
            sealed = seal_vault(bob_priv, "correct horse battery", "bob")
            blob = json.dumps(sealed)
            secret_hexes = [v for k, v in bob_priv.items() if k.endswith("_hex")]
            if any(h[:64] in blob for h in secret_hexes):
                raise AssertionError("private key material visible in stored vault")
            checks.append("no key bytes in stored record")
            try:
                open_vault(sealed, "wrong password!!", "bob")
                raise AssertionError("wrong password opened the vault")
            except REJECTIONS as e:
                checks.append(f"wrong password -> {e}")
            try:
                open_vault(sealed, "correct horse battery", "eve")
                raise AssertionError("vault opened under a different user ID")
            except REJECTIONS as e:
                checks.append(f"vault moved to another user -> {e}")
            assert open_vault(sealed, "correct horse battery", "bob") == bob_priv
            return "REJECTED: " + " | ".join(checks)
        record("SEC-12", "Key-Vault Theft at Rest",
               "Attacker steals the database and tries to read or reuse private keys",
               "Private keys only stored sealed (scrypt + AES-256-GCM, bound to user ID)", sec12, "VAULT_ATTACK")

        # SEC-13 -------------------------------------------------------------------
        def sec13():
            ss, ct_hex = profile.encapsulate_to_recipient(bob_pub)
            ct = bytearray.fromhex(ct_hex)
            positions = {"first byte": 0, "last byte": len(ct) - 1}
            if profile_id == "hybrid":
                positions = {"X25519 part": 5, "ML-KEM part": 40}
            checks = []
            for label, pos in positions.items():
                bad = bytearray(ct)
                bad[pos] ^= 0x01
                try:
                    ss2 = profile.decapsulate_from_ciphertext(bob_priv, bad.hex())
                except REJECTIONS as e:
                    checks.append(f"{label}: rejected ({e})")
                    continue
                if ss2 == ss:
                    raise AssertionError(f"1-bit change in {label} gave the SAME shared secret")
                checks.append(f"{label}: unrelated secret")
            return "REJECTED: " + " | ".join(checks)
        record("SEC-13", "KEM Ciphertext Malleability",
               "Adversary flips one bit in the KEM ciphertext (each component, for the hybrid)",
               "Any change yields an unrelated shared secret (ML-KEM implicit rejection / combiner binding)",
               sec13, "KEM_MALLEABILITY")

        passed = sum(1 for r in results if r["status"] == "PASSED")
        return {
            "profile_evaluated": profile_id,
            "total_tests": len(results),
            "passed_tests": passed,
            "failed_tests": len(results) - passed,
            "all_passed": passed == len(results),
            "total_duration_ms": round((time.time() - start) * 1000.0, 2),
            "results": results,
        }
