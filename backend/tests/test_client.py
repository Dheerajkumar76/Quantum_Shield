"""
End-to-end tests for the client app (client/qs_client.py) against a live server.
Starts uvicorn on a free port with a temporary database.
"""

import io
import json
import os
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import backend.database as database


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TestClientEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import uvicorn
        cls.tmp = tempfile.TemporaryDirectory()
        database.DB_PATH = Path(cls.tmp.name) / "server.db"
        from backend.app import app
        cls.port = _free_port()
        cls.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=cls.port, log_level="error"))
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()
        for _ in range(100):
            if cls.server.started:
                break
            time.sleep(0.05)
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.home = Path(cls.tmp.name) / "client_home"
        os.environ["QS_PASSWORD"] = "client-test-password"
        assert cls.run_client("register", "carol", "--name", "Carol", "--profile", "hybrid")[0] == 0
        assert cls.run_client("register", "dave", "--name", "Dave", "--profile", "hybrid")[0] == 0

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(timeout=5)
        os.environ.pop("QS_PASSWORD", None)
        cls.tmp.cleanup()

    @classmethod
    def run_client(cls, *args):
        from client.qs_client import main
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["--server", cls.base, "--home", str(cls.home), *args])
        return code, out.getvalue(), err.getvalue()

    def _send(self, data: bytes, name="doc.bin", sender="carol", to="dave"):
        path = Path(self.tmp.name) / name
        path.write_bytes(data)
        code, out, err = self.run_client("send", sender, "--to", to, str(path))
        self.assertEqual(code, 0, err)
        return out.split("package id:")[1].strip()

    def test_file_round_trip(self):
        data = os.urandom(200_000)
        pid = self._send(data)
        outdir = Path(self.tmp.name) / "recv"
        code, out, err = self.run_client("receive", "dave", pid, "--out", str(outdir))
        self.assertEqual(code, 0, err)
        self.assertEqual((outdir / "doc.bin").read_bytes(), data)

    def test_server_never_holds_client_private_keys(self):
        conn = sqlite3.connect(str(database.DB_PATH))
        vaults = conn.execute("SELECT user_id FROM client_vaults").fetchall()
        users = dict(conn.execute("SELECT user_id, public_keys_json FROM users").fetchall())
        conn.close()
        self.assertNotIn(("carol",), vaults)
        local_secret = json.loads((self.home / "carol.vault.json").read_text())
        self.assertEqual(local_secret["version"], "QS-Vault-1")          # sealed locally too
        self.assertNotIn("_sk_", users["carol"])

    def test_messages(self):
        self.assertEqual(self.run_client("msg", "carol", "--to", "dave", "hi dave")[0], 0)
        code, out, _ = self.run_client("read", "dave", "--from", "carol")
        self.assertEqual(code, 0)
        self.assertIn("carol (signed): hi dave", out)

    def test_wrong_recipient_cannot_decrypt(self):
        pid = self._send(b"for dave only", name="x.txt")
        code, _, err = self.run_client("receive", "carol", pid, "--out", str(Path(self.tmp.name) / "c"))
        self.assertNotEqual(code, 0)

    def test_filename_cannot_escape_output_dir(self):
        from client.qs_client import _safe_output_path
        out = Path(self.tmp.name) / "safe"
        out.mkdir(exist_ok=True)
        for evil in ("../../evil.txt", "..\\..\\evil.txt", "/etc/passwd", "C:\\Windows\\x.dll"):
            self.assertEqual(_safe_output_path(out, evil).parent, out)

    def test_key_substitution_by_server_is_detected(self):
        # carol pins dave's key, then the server starts handing out Mallory's key.
        self._send(b"first contact", name="first.txt")
        from backend.crypto.profiles import get_profile
        _, mallory_pub = get_profile("hybrid").generate_user_keys()
        conn = sqlite3.connect(str(database.DB_PATH))
        original = conn.execute("SELECT public_keys_json FROM users WHERE user_id='dave'").fetchone()[0]
        conn.execute("UPDATE users SET public_keys_json=? WHERE user_id='dave'", (json.dumps(mallory_pub),))
        conn.commit()
        try:
            path = Path(self.tmp.name) / "second.txt"
            path.write_bytes(b"secret")
            code, _, err = self.run_client("send", "carol", "--to", "dave", str(path))
            self.assertNotEqual(code, 0)
            self.assertIn("KEY CHANGE DETECTED", err)
        finally:
            conn.execute("UPDATE users SET public_keys_json=? WHERE user_id='dave'", (original,))
            conn.commit()
            conn.close()

    def _post(self, path, body, ctype):
        req = urllib.request.Request(self.base + path, data=body, method="POST")
        req.add_header("Content-Type", ctype)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def test_server_rejects_forged_registration_and_tampered_upload(self):
        bad_reg = json.dumps({"user_id": "eve", "display_name": "Eve", "profile": "classical",
                              "kem_pk_hex": "11" * 32, "sig_pk_hex": "22" * 32,
                              "proof_signature_hex": "00" * 64}).encode()
        self.assertEqual(self._post("/api/users/register-public", bad_reg, "application/json"), 400)

        pid = self._send(os.urandom(100_000), name="t.bin")
        with urllib.request.urlopen(f"{self.base}/api/transfers/{pid}/download") as r:
            blob = bytearray(r.read())
        self.assertEqual(self._post("/api/transfers/upload", bytes(blob), "application/octet-stream"), 409)  # replay
        from backend.crypto.wire import pack_package, unpack_package
        pkg = unpack_package(bytes(blob))
        ct = bytearray.fromhex(pkg["chunks"][0]["ciphertext_hex"]); ct[0] ^= 1
        pkg["chunks"][0]["ciphertext_hex"] = ct.hex()
        pkg["package_id"] = pkg["manifest"]["transfer_id"]
        # Same signed ID would be a replay; delete the original so the integrity check is what rejects it.
        database.delete_transfer_package(pid)
        self.assertEqual(self._post("/api/transfers/upload", pack_package(pkg), "application/octet-stream"), 400)
        self.assertEqual(self._post("/api/transfers/upload", b"garbage", "application/octet-stream"), 400)

    def test_web_and_client_users_interoperate(self):
        # A web-demo identity (server vault) sends to a client-managed identity and vice versa.
        def form(path, data):
            body = "&".join(f"{k}={urllib.parse.quote(v)}" for k, v in data.items()).encode()
            req = urllib.request.Request(self.base + path, data=body, method="POST")
            req.add_header("Content-Type", "application/x-www-form-urlencoded")
            with urllib.request.urlopen(req) as r:
                return json.loads(r.read())
        import urllib.parse
        form("/api/users/generate", {"user_id": "webbob", "display_name": "Bob", "profile": "hybrid",
                                     "password": "webbob-password"})
        sent = form("/api/transfers/encrypt-and-send", {"sender_id": "webbob", "recipient_id": "dave",
                                                        "profile": "hybrid", "password": "webbob-password",
                                                        "corpus_filename": "sample_research_memo.txt"})
        code, out, err = self.run_client("receive", "dave", sent["package_id"], "--out", str(Path(self.tmp.name) / "w"))
        self.assertEqual(code, 0, err)
        pid = self._send(b"from the client app", name="to_web.txt", to="webbob")
        got = form(f"/api/transfers/{pid}/decrypt", {"active_user_id": "webbob", "password": "webbob-password"})
        self.assertEqual(got["filename"], "to_web.txt")


if __name__ == "__main__":
    unittest.main()
