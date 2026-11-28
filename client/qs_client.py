"""
QuantumShield Client: end-to-end encryption on the user's own machine
======================================================================
Everything secret stays here. The server only ever receives public keys and
ciphertext:

  * key generation      local          (private keys never leave this machine)
  * key storage         local file, sealed with your password (scrypt + AES-256-GCM)
  * encrypt + sign      local          (same envelope code as the server-side demo)
  * verify + decrypt    local
  * transport           QSPK binary packages over the REST API
  * contact keys        trust-on-first-use pinning: if the server ever hands out a
                        different key for a contact, the client refuses to continue

Usage (run from the project root, with the server running):

  python client/qs_client.py register carol --name "Carol" --profile hybrid
  python client/qs_client.py send carol --to dave report.pdf
  python client/qs_client.py inbox dave
  python client/qs_client.py receive dave <package_id> --out downloads
  python client/qs_client.py msg carol --to dave "hello"
  python client/qs_client.py read dave
  python client/qs_client.py fingerprint carol [--peer dave]

Options: --server URL (default http://127.0.0.1:8000), --home DIR (default ~/.quantumshield).
Set QS_PASSWORD to avoid the interactive prompt (useful for scripted demos/tests).
"""

import argparse
import getpass
import json
import mimetypes
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

# Allow "python client/qs_client.py" from the project root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.crypto.envelope import MessageEnvelope, TransferEnvelope, canonical_json  # noqa: E402
from backend.crypto.primitives import AuthenticationFailure, CryptoError, compute_key_fingerprint  # noqa: E402
from backend.crypto.profiles import PROFILES, get_profile  # noqa: E402
from backend.crypto.vault import open_vault, seal_vault  # noqa: E402
from backend.crypto.wire import pack_package, unpack_package  # noqa: E402

DEFAULT_SERVER = "http://127.0.0.1:8000"
DEFAULT_HOME = Path.home() / ".quantumshield"
REGISTRATION_PURPOSE = "QuantumShield-register-v1"


class ClientError(Exception):
    pass


# ==============================================================================
# HTTP
# ==============================================================================

class Api:
    def __init__(self, server: str):
        self.server = server.rstrip("/")

    def _request(self, method: str, path: str, body: Optional[bytes] = None,
                 content_type: Optional[str] = None) -> bytes:
        req = urllib.request.Request(self.server + path, data=body, method=method)
        if content_type:
            req.add_header("Content-Type", content_type)
        try:
            with urllib.request.urlopen(req, timeout=300) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            try:
                detail = json.loads(e.read().decode("utf-8")).get("detail")
            except Exception:
                detail = e.reason
            raise ClientError(f"Server refused ({e.code}): {detail}") from None
        except urllib.error.URLError as e:
            raise ClientError(f"Cannot reach server at {self.server}: {e.reason}") from None

    def get_json(self, path: str) -> Any:
        return json.loads(self._request("GET", path))

    def post_json(self, path: str, obj: Any) -> Any:
        return json.loads(self._request("POST", path, json.dumps(obj).encode(), "application/json"))

    def post_bytes(self, path: str, data: bytes) -> Any:
        return json.loads(self._request("POST", path, data, "application/octet-stream"))

    def get_bytes(self, path: str) -> bytes:
        return self._request("GET", path)


# ==============================================================================
# Local keystore and key pinning
# ==============================================================================

class Keystore:
    def __init__(self, home: Path):
        self.home = home
        self.home.mkdir(parents=True, exist_ok=True)
        self.pins_path = self.home / "pinned_keys.json"

    def _vault_path(self, user_id: str) -> Path:
        return self.home / f"{user_id}.vault.json"

    def _public_path(self, user_id: str) -> Path:
        return self.home / f"{user_id}.public.json"

    def exists(self, user_id: str) -> bool:
        return self._vault_path(user_id).exists()

    def save(self, user_id: str, sealed: Dict[str, Any], public: Dict[str, Any]) -> None:
        self._vault_path(user_id).write_text(json.dumps(sealed, indent=2))
        self._public_path(user_id).write_text(json.dumps(public, indent=2))
        try:
            os.chmod(self._vault_path(user_id), 0o600)
        except OSError:
            pass

    def public(self, user_id: str) -> Dict[str, Any]:
        path = self._public_path(user_id)
        if not path.exists():
            raise ClientError(f"No local identity '{user_id}' in {self.home}. Run 'register' first.")
        return json.loads(path.read_text())

    def unlock(self, user_id: str) -> Dict[str, Any]:
        path = self._vault_path(user_id)
        if not path.exists():
            raise ClientError(f"No local identity '{user_id}' in {self.home}. Run 'register' first.")
        sealed = json.loads(path.read_text())
        password = os.environ.get("QS_PASSWORD")
        attempts = 1 if password else 3
        for _ in range(attempts):
            if not password:
                password = getpass.getpass(f"Password for {user_id}: ")
            try:
                return open_vault(sealed, password, user_id)
            except AuthenticationFailure:
                print("  Wrong password.", file=sys.stderr)
                password = None
        raise ClientError("Could not unlock the key vault")

    # --- trust on first use -------------------------------------------------
    def _pins(self) -> Dict[str, Any]:
        return json.loads(self.pins_path.read_text()) if self.pins_path.exists() else {}

    def check_pin(self, owner: str, peer: str, peer_keys: Dict[str, Any], accept_new: bool = False) -> str:
        """Pins a contact's key on first use; refuses if it later changes."""
        kem_fp = compute_key_fingerprint(bytes.fromhex(peer_keys["kem_pk_hex"]))
        sig_fp = compute_key_fingerprint(bytes.fromhex(peer_keys["sig_pk_hex"]))
        pins = self._pins()
        mine = pins.setdefault(owner, {})
        known = mine.get(peer)
        if known and (known["kem_fingerprint"], known["sig_fingerprint"]) != (kem_fp, sig_fp):
            if not accept_new:
                raise ClientError(
                    f"\n  !!! KEY CHANGE DETECTED for '{peer}' !!!\n"
                    f"  pinned  KEM {known['kem_fingerprint'][:39]}\n"
                    f"  server  KEM {kem_fp[:39]}\n"
                    f"  The server is now handing out a different key for {peer}. This is what a\n"
                    f"  man-in-the-middle looks like. Verify the new fingerprint with {peer} in person,\n"
                    f"  then re-run with --accept-new-key if it is genuine."
                )
            status = "re-pinned (accepted new key)"
        elif known:
            return "pinned (matches)"
        else:
            status = "pinned on first use. Compare this fingerprint with the owner out-of-band"
        mine[peer] = {"kem_fingerprint": kem_fp, "sig_fingerprint": sig_fp, "pinned_at": time.time()}
        self.pins_path.write_text(json.dumps(pins, indent=2))
        return status


# ==============================================================================
# Commands
# ==============================================================================

def _peer_keys(api: Api, ks: Keystore, owner: str, peer: str, accept_new: bool) -> Dict[str, Any]:
    user = api.get_json(f"/api/users/{peer}")
    status = ks.check_pin(owner, peer, user["public_keys"], accept_new)
    print(f"  {peer}'s key: {status}")
    return user


def cmd_register(api: Api, ks: Keystore, a) -> None:
    if a.profile not in PROFILES:
        raise ClientError(f"Unknown profile '{a.profile}'")
    if ks.exists(a.user):
        raise ClientError(f"A local identity '{a.user}' already exists in {ks.home}")
    password = os.environ.get("QS_PASSWORD")
    if not password:
        password = getpass.getpass("Choose a password (min 8 chars): ")
        if getpass.getpass("Repeat password: ") != password:
            raise ClientError("Passwords do not match")
    profile = get_profile(a.profile)
    print(f"Generating {a.profile} keys locally...")
    priv, pub = profile.generate_user_keys()
    proof = profile.sign_manifest(priv, canonical_json({
        "purpose": REGISTRATION_PURPOSE, "user_id": a.user, "display_name": a.name,
        "profile": a.profile, "kem_pk_hex": pub["kem_pk_hex"], "sig_pk_hex": pub["sig_pk_hex"],
    }))
    sealed = seal_vault(priv, password, a.user)
    result = api.post_json("/api/users/register-public", {
        "user_id": a.user, "display_name": a.name, "profile": a.profile,
        "kem_pk_hex": pub["kem_pk_hex"], "sig_pk_hex": pub["sig_pk_hex"], "proof_signature_hex": proof,
    })
    ks.save(a.user, sealed, pub)
    print(f"Registered '{a.user}' ({a.profile}). Private keys stored only in {ks.home}")
    print(f"  KEM fingerprint: {result['public_keys']['kem_fingerprint']}")
    print(f"  SIG fingerprint: {result['public_keys']['sig_fingerprint']}")


def cmd_fingerprint(api: Api, ks: Keystore, a) -> None:
    if a.peer:
        user = api.get_json(f"/api/users/{a.peer}")
        print(f"{a.peer} ({user['profile']}) according to the server:")
        print(f"  KEM {user['public_keys']['kem_fingerprint']}")
        print(f"  SIG {user['public_keys']['sig_fingerprint']}")
        pin = ks._pins().get(a.user, {}).get(a.peer)
        print(f"  pinned by {a.user}: {'yes, matches' if pin and pin['kem_fingerprint'] == user['public_keys']['kem_fingerprint'] and pin['sig_fingerprint'] == user['public_keys']['sig_fingerprint'] else ('MISMATCH' if pin else 'not yet')}")
    else:
        pub = ks.public(a.user)
        print(f"{a.user} ({pub['profile']}), local keys:")
        print(f"  KEM {pub['kem_fingerprint']}")
        print(f"  SIG {pub['sig_fingerprint']}")


def cmd_send(api: Api, ks: Keystore, a) -> None:
    my_pub = ks.public(a.user)
    path = Path(a.file)
    if not path.is_file():
        raise ClientError(f"No such file: {path}")
    recipient = _peer_keys(api, ks, a.user, a.to, a.accept_new_key)
    if recipient["profile"] != my_pub["profile"]:
        raise ClientError(f"{a.to} uses '{recipient['profile']}', you use '{my_pub['profile']}'")
    priv = ks.unlock(a.user)
    data = path.read_bytes()
    t0 = time.perf_counter()
    pkg = TransferEnvelope.create_encrypted_package(
        data, path.name, a.user, priv, my_pub, a.to, recipient["public_keys"], my_pub["profile"],
        mime_type=mimetypes.guess_type(path.name)[0] or "application/octet-stream",
    )
    blob = pack_package(pkg)
    ms = (time.perf_counter() - t0) * 1000
    result = api.post_bytes("/api/transfers/upload", blob)
    print(f"Encrypted locally in {ms:.1f} ms, uploaded {len(blob):,} bytes (file {len(data):,} bytes).")
    print(f"  package id: {result['package_id']}")


def cmd_inbox(api: Api, ks: Keystore, a) -> None:
    transfers = api.get_json(f"/api/transfers?recipient_id={a.user}")
    messages = api.get_json(f"/api/messages/inbox/{a.user}")
    print(f"Files for {a.user}: {len(transfers)}")
    for t in transfers:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(t["created_at"]))
        print(f"  {t['package_id']}  from {t['sender_id']:<12} {t['package_size_bytes']:>12,} B  {when}")
    print(f"Messages for {a.user}: {len(messages)}  (use 'read' to decrypt)")


def _safe_output_path(out_dir: Path, filename: str) -> Path:
    # The filename comes from the (authenticated) sender, but never trust it as a path.
    name = Path(str(filename).replace("\\", "/")).name or "received.bin"
    name = "".join(ch for ch in name if ch not in '<>:"|?*\x00') or "received.bin"
    target = out_dir / name
    stem, suffix, n = target.stem, target.suffix, 1
    while target.exists():
        target = out_dir / f"{stem} ({n}){suffix}"
        n += 1
    return target


def cmd_receive(api: Api, ks: Keystore, a) -> None:
    my_pub = ks.public(a.user)
    blob = api.get_bytes(f"/api/transfers/{a.package_id}/download")
    pkg = unpack_package(blob)
    sender_id = pkg["manifest"]["sender"]["user_id"]
    sender = _peer_keys(api, ks, a.user, sender_id, a.accept_new_key)
    priv = ks.unlock(a.user)
    t0 = time.perf_counter()
    data, verified = TransferEnvelope.decrypt_and_validate_package(
        pkg, a.user, priv, sender["public_keys"],
        recipient_public_keys=my_pub,          # our OWN local key, not the server's copy
        expected_profile=my_pub["profile"],
    )
    ms = (time.perf_counter() - t0) * 1000
    out_dir = Path(a.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    target = _safe_output_path(out_dir, verified["file"]["filename"])
    target.write_bytes(data)
    print(f"Verified signature from {sender_id} ({verified['algorithms']['signature']}) and decrypted in {ms:.1f} ms.")
    print(f"  saved {len(data):,} bytes to {target}")


def cmd_msg(api: Api, ks: Keystore, a) -> None:
    my_pub = ks.public(a.user)
    recipient = _peer_keys(api, ks, a.user, a.to, a.accept_new_key)
    priv = ks.unlock(a.user)
    payload = MessageEnvelope.encrypt_message(
        a.text, a.user, priv, my_pub, a.to, recipient["public_keys"], my_pub["profile"])
    api.post_json("/api/messages/upload", payload)
    print(f"Message encrypted locally and sent to {a.to}.")


def cmd_read(api: Api, ks: Keystore, a) -> None:
    my_pub = ks.public(a.user)
    msgs = api.get_json(f"/api/messages/inbox/{a.user}")
    if a.sender:
        msgs = [m for m in msgs if m["sender_id"] == a.sender]
    if not msgs:
        print("No messages.")
        return
    priv = ks.unlock(a.user)
    senders: Dict[str, Dict[str, Any]] = {}
    for m in msgs:
        sid = m["sender_id"]
        when = time.strftime("%H:%M", time.localtime(m["timestamp"]))
        try:
            if sid not in senders:
                senders[sid] = _peer_keys(api, ks, a.user, sid, a.accept_new_key)
            text = MessageEnvelope.decrypt_message(
                m["payload"], a.user, priv, senders[sid]["public_keys"],
                recipient_public_keys=my_pub, expected_profile=my_pub["profile"])
            print(f"[{when}] {sid} (signed): {text}")
        except (AuthenticationFailure, CryptoError, ClientError) as e:
            print(f"[{when}] {sid}: REJECTED ({e})")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="QuantumShield end-to-end client")
    p.add_argument("--server", default=os.environ.get("QS_SERVER", DEFAULT_SERVER))
    p.add_argument("--home", default=os.environ.get("QS_HOME", str(DEFAULT_HOME)))
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("register", help="generate keys locally and register the public keys")
    s.add_argument("user"); s.add_argument("--name", required=True)
    s.add_argument("--profile", default="hybrid", choices=list(PROFILES))

    s = sub.add_parser("fingerprint", help="show your fingerprints, or a contact's (--peer)")
    s.add_argument("user"); s.add_argument("--peer")

    for name, help_ in (("send", "encrypt a file locally and upload it"),):
        s = sub.add_parser(name, help=help_)
        s.add_argument("user"); s.add_argument("--to", required=True); s.add_argument("file")
        s.add_argument("--accept-new-key", action="store_true")

    s = sub.add_parser("inbox", help="list packages and messages addressed to you")
    s.add_argument("user")

    s = sub.add_parser("receive", help="download a package and decrypt it locally")
    s.add_argument("user"); s.add_argument("package_id"); s.add_argument("--out", default="received")
    s.add_argument("--accept-new-key", action="store_true")

    s = sub.add_parser("msg", help="send an end-to-end encrypted message")
    s.add_argument("user"); s.add_argument("--to", required=True); s.add_argument("text")
    s.add_argument("--accept-new-key", action="store_true")

    s = sub.add_parser("read", help="decrypt your messages locally")
    s.add_argument("user"); s.add_argument("--from", dest="sender")
    s.add_argument("--accept-new-key", action="store_true")

    a = p.parse_args(argv)
    api, ks = Api(a.server), Keystore(Path(a.home))
    commands = {"register": cmd_register, "fingerprint": cmd_fingerprint, "send": cmd_send,
                "inbox": cmd_inbox, "receive": cmd_receive, "msg": cmd_msg, "read": cmd_read}
    try:
        commands[a.cmd](api, ks, a)
        return 0
    except (ClientError, AuthenticationFailure, CryptoError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
