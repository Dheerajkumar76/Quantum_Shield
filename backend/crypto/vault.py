"""
QuantumShield Password-Protected Key Vault
==========================================
Private keys are never written to disk in the clear. Each user's private-key
vault is sealed with a key derived from that user's password:

    salt  <- 16 random bytes
    KEK   =  scrypt(password, salt, N=2^15, r=8, p=1, dkLen=32)   (RFC 7914)
    nonce <- 12 random bytes
    blob  =  AES-256-GCM(KEK, nonce, vault_json, AAD = VERSION || user_id)

Binding the user_id in the AAD prevents a database attacker from swapping one
user's sealed vault into another user's row. A wrong password or any change to
the stored record makes AES-GCM authentication fail.

Scope / honest limitation: this protects keys AT REST (a stolen or leaked
quantumshield.db reveals no private keys). The demo server still receives the
password and handles unlocked keys while serving a request, so it does not
protect against a malicious *running* server. Moving encryption into the
client is the next step for full end-to-end zero trust.
"""

import json
import os
from typing import Any, Dict

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from backend.crypto.primitives import AuthenticationFailure, CryptoError

VAULT_VERSION = "QS-Vault-1"
SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1
MIN_PASSWORD_LENGTH = 8


def _derive_kek(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(password.encode("utf-8"))


def _aad(user_id: str) -> bytes:
    return f"{VAULT_VERSION}:{user_id}".encode("utf-8")


def validate_password(password: str) -> None:
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
        raise CryptoError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long")


def seal_vault(private_vault: Dict[str, Any], password: str, user_id: str) -> Dict[str, Any]:
    """Encrypt a private-key vault under a password. Returns a JSON-safe record."""
    validate_password(password)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    kek = _derive_kek(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    plaintext = json.dumps(private_vault, sort_keys=True).encode("utf-8")
    ciphertext = AESGCM(kek).encrypt(nonce, plaintext, _aad(user_id))
    return {
        "version": VAULT_VERSION,
        "kdf": "scrypt",
        "kdf_params": {"n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P},
        "salt_hex": salt.hex(),
        "aead": "AES-256-GCM",
        "nonce_hex": nonce.hex(),
        "ciphertext_hex": ciphertext.hex(),
    }


def open_vault(sealed: Dict[str, Any], password: str, user_id: str) -> Dict[str, Any]:
    """Decrypt a sealed vault. Raises AuthenticationFailure on a wrong password or tampering."""
    if not isinstance(sealed, dict) or sealed.get("version") != VAULT_VERSION:
        raise CryptoError("Unsupported or unencrypted key vault format")
    if not password:
        raise AuthenticationFailure("Password required to unlock private keys")
    try:
        params = sealed["kdf_params"]
        kek = _derive_kek(
            password, bytes.fromhex(sealed["salt_hex"]),
            int(params["n"]), int(params["r"]), int(params["p"]),
        )
        plaintext = AESGCM(kek).decrypt(
            bytes.fromhex(sealed["nonce_hex"]),
            bytes.fromhex(sealed["ciphertext_hex"]),
            _aad(user_id),
        )
    except InvalidTag as exc:
        raise AuthenticationFailure("Wrong password (or the stored vault was modified)") from exc
    except (KeyError, ValueError, TypeError) as exc:
        raise CryptoError(f"Corrupted key vault record: {exc}") from exc
    return json.loads(plaintext.decode("utf-8"))
