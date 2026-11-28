"""
QuantumShield API integration tests (uses a temporary database).

Run from the project root:
    python -m unittest discover -s backend/tests -t . -v
"""

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import backend.database as database


class TestAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        database.DB_PATH = Path(cls.tmp.name) / "test.db"
        from fastapi.testclient import TestClient
        from backend.app import app
        cls.client = TestClient(app)
        cls.client.__enter__()   # runs startup (init_db, corpus)
        for uid in ("alice", "bob"):
            r = cls.client.post("/api/users/generate", data={
                "user_id": uid, "display_name": uid.title(), "profile": "hybrid", "password": f"{uid}-password"})
            assert r.status_code == 200, r.text

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)
        cls.tmp.cleanup()

    def send_file(self, password="alice-password", corpus="sample_research_memo.txt"):
        return self.client.post("/api/transfers/encrypt-and-send", data={
            "sender_id": "alice", "recipient_id": "bob", "profile": "hybrid",
            "password": password, "corpus_filename": corpus})

    def test_no_plaintext_private_keys_in_database(self):
        conn = sqlite3.connect(str(database.DB_PATH))
        blob = json.dumps(conn.execute("SELECT * FROM client_vaults").fetchall())
        conn.close()
        self.assertIn("QS-Vault-1", blob)
        self.assertNotIn("_sk_hex", blob)

    def test_identity_cannot_be_overwritten(self):
        r = self.client.post("/api/users/generate", data={
            "user_id": "alice", "display_name": "Mallory", "profile": "classical", "password": "mallory-pass"})
        self.assertEqual(r.status_code, 409)

    def test_wrong_password_refused(self):
        self.assertEqual(self.send_file(password="not-the-password").status_code, 401)

    def test_send_list_decrypt(self):
        r = self.send_file()
        self.assertEqual(r.status_code, 200, r.text)
        pid = r.json()["package_id"]
        listing = self.client.get("/api/transfers").json()
        entry = next(t for t in listing if t["package_id"] == pid)
        self.assertNotIn("package_data", entry)                       # no ciphertext in listings
        self.assertNotIn("sample_research_memo", json.dumps(entry))  # filename is encrypted
        bad = self.client.post(f"/api/transfers/{pid}/decrypt", data={"active_user_id": "bob", "password": "wrong-password"})
        self.assertEqual(bad.status_code, 401)
        ok = self.client.post(f"/api/transfers/{pid}/decrypt", data={"active_user_id": "bob", "password": "bob-password"})
        self.assertEqual(ok.status_code, 200, ok.text)
        self.assertEqual(ok.json()["filename"], "sample_research_memo.txt")

    def test_alice_cannot_decrypt_bobs_package(self):
        pid = self.send_file().json()["package_id"]
        r = self.client.post(f"/api/transfers/{pid}/decrypt", data={"active_user_id": "alice", "password": "alice-password"})
        self.assertEqual(r.status_code, 400)

    def test_path_traversal_blocked(self):
        r = self.send_file(corpus="../quantumshield.db")
        self.assertEqual(r.status_code, 404)
        r = self.send_file(corpus="..\\quantumshield.db")
        self.assertEqual(r.status_code, 404)

    def test_every_live_attack_is_defended(self):
        pid = self.send_file(corpus="sample_transactions.csv").json()["package_id"]
        for attack in ("bit_flip", "manifest_edit", "signature_tamper", "wrong_key",
                       "chunk_reorder", "kem_swap", "relabel_replay", "downgrade"):
            with self.subTest(attack=attack):
                r = self.client.post("/api/transfers/tamper-attack-simulation", data={
                    "package_id": pid, "attack_type": attack, "password": "bob-password"})
                self.assertEqual(r.status_code, 200, r.text)
                self.assertTrue(r.json()["tamper_detected"], r.json())

    def test_messages_need_password_to_read(self):
        r = self.client.post("/api/messages/send", data={
            "sender_id": "alice", "recipient_id": "bob", "profile": "hybrid",
            "message_text": "hi bob", "password": "alice-password"})
        self.assertEqual(r.status_code, 200, r.text)
        locked = self.client.post("/api/messages/conversation", data={"user1": "bob", "user2": "alice"}).json()
        self.assertFalse(any(m["content"] == "hi bob" for m in locked))
        unlocked = self.client.post("/api/messages/conversation",
                                    data={"user1": "bob", "user2": "alice", "password": "bob-password"}).json()
        self.assertTrue(any(m["content"] == "hi bob" and m["verified"] for m in unlocked))

    def test_security_suite_endpoint(self):
        r = self.client.post("/api/security/run-tests", data={"profile": "hybrid"})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["all_passed"], r.json())


if __name__ == "__main__":
    unittest.main()
