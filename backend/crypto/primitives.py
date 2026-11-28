"""Cryptographic primitives used by the QuantumShield research prototype."""

import hashlib
import os
from typing import Optional, Tuple

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    import oqs
except ImportError:
    oqs = None


class CryptoError(Exception):
    """Base exception for cryptographic failures."""


class AuthenticationFailure(CryptoError):
    """Raised when signature or AEAD verification fails."""


def pq_backend_available() -> bool:
    return oqs is not None


def _require_pq_backend() -> None:
    if oqs is None:
        raise CryptoError(
            "Post-quantum backend unavailable: install liboqs-python and its liboqs runtime"
        )


class MLKEM768Engine:
    ALGORITHM_NAME = "ML-KEM-768"
    NIST_SECURITY_CATEGORY = 3
    PUBLIC_KEY_SIZE = 1184
    CIPHERTEXT_SIZE = 1088
    SHARED_SECRET_SIZE = 32

    @staticmethod
    def generate_keypair() -> Tuple[bytes, bytes]:
        _require_pq_backend()
        kem = oqs.KeyEncapsulation("ML-KEM-768")
        public_key = kem.generate_keypair()
        return kem.export_secret_key(), public_key

    @staticmethod
    def encapsulate(pk_bytes: bytes) -> Tuple[bytes, bytes]:
        try:
            _require_pq_backend()
            kem = oqs.KeyEncapsulation("ML-KEM-768")
            ciphertext, shared_secret = kem.encap_secret(pk_bytes)
            return shared_secret, ciphertext
        except Exception as exc:
            raise CryptoError(f"ML-KEM-768 encapsulation failed: {exc}") from exc

    @staticmethod
    def decapsulate(sk_bytes: bytes, ct_bytes: bytes) -> bytes:
        try:
            _require_pq_backend()
            kem = oqs.KeyEncapsulation("ML-KEM-768", sk_bytes)
            return kem.decap_secret(ct_bytes)
        except Exception as exc:
            raise CryptoError(f"ML-KEM-768 decapsulation failed: {exc}") from exc


class MLKEM1024Engine:
    ALGORITHM_NAME = "ML-KEM-1024"
    NIST_SECURITY_CATEGORY = 5
    PUBLIC_KEY_SIZE = 1568
    CIPHERTEXT_SIZE = 1568
    SHARED_SECRET_SIZE = 32

    @staticmethod
    def generate_keypair() -> Tuple[bytes, bytes]:
        _require_pq_backend()
        kem = oqs.KeyEncapsulation("ML-KEM-1024")
        public_key = kem.generate_keypair()
        return kem.export_secret_key(), public_key

    @staticmethod
    def encapsulate(pk_bytes: bytes) -> Tuple[bytes, bytes]:
        try:
            _require_pq_backend()
            kem = oqs.KeyEncapsulation("ML-KEM-1024")
            ciphertext, shared_secret = kem.encap_secret(pk_bytes)
            return shared_secret, ciphertext
        except Exception as exc:
            raise CryptoError(f"ML-KEM-1024 encapsulation failed: {exc}") from exc

    @staticmethod
    def decapsulate(sk_bytes: bytes, ct_bytes: bytes) -> bytes:
        try:
            _require_pq_backend()
            kem = oqs.KeyEncapsulation("ML-KEM-1024", sk_bytes)
            return kem.decap_secret(ct_bytes)
        except Exception as exc:
            raise CryptoError(f"ML-KEM-1024 decapsulation failed: {exc}") from exc


class MLDSA65Engine:
    ALGORITHM_NAME = "ML-DSA-65"
    NIST_SECURITY_CATEGORY = 3
    PUBLIC_KEY_SIZE = 1952
    SIGNATURE_SIZE = 3309

    @staticmethod
    def generate_keypair() -> Tuple[bytes, bytes]:
        _require_pq_backend()
        signer = oqs.Signature("ML-DSA-65")
        public_key = signer.generate_keypair()
        return signer.export_secret_key(), public_key

    @staticmethod
    def sign(sk_bytes: bytes, message: bytes) -> bytes:
        try:
            _require_pq_backend()
            signer = oqs.Signature("ML-DSA-65", sk_bytes)
            return signer.sign(message)
        except Exception as exc:
            raise CryptoError(f"ML-DSA-65 signing failed: {exc}") from exc

    @staticmethod
    def verify(pk_bytes: bytes, signature: bytes, message: bytes) -> bool:
        try:
            _require_pq_backend()
            verifier = oqs.Signature("ML-DSA-65")
            if not verifier.verify(message, signature, pk_bytes):
                raise AuthenticationFailure("ML-DSA-65 signature verification failed")
            return True
        except AuthenticationFailure:
            raise
        except Exception as exc:
            raise AuthenticationFailure(f"ML-DSA-65 signature validation failed: {exc}") from exc


class X25519Engine:
    ALGORITHM_NAME = "X25519"
    PUBLIC_KEY_SIZE = 32
    PRIVATE_KEY_SIZE = 32
    SHARED_SECRET_SIZE = 32

    @staticmethod
    def generate_keypair() -> Tuple[bytes, bytes]:
        private_key = X25519PrivateKey.generate()
        return private_key.private_bytes_raw(), private_key.public_key().public_bytes_raw()

    @staticmethod
    def exchange(sk_raw: bytes, peer_pk_raw: bytes) -> bytes:
        try:
            private_key = X25519PrivateKey.from_private_bytes(sk_raw)
            peer_key = X25519PublicKey.from_public_bytes(peer_pk_raw)
            return private_key.exchange(peer_key)
        except Exception as exc:
            raise CryptoError(f"X25519 key exchange failed: {exc}") from exc


class Ed25519Engine:
    ALGORITHM_NAME = "Ed25519"
    PUBLIC_KEY_SIZE = 32
    PRIVATE_KEY_SIZE = 32
    SIGNATURE_SIZE = 64

    @staticmethod
    def generate_keypair() -> Tuple[bytes, bytes]:
        private_key = Ed25519PrivateKey.generate()
        return private_key.private_bytes_raw(), private_key.public_key().public_bytes_raw()

    @staticmethod
    def sign(sk_raw: bytes, message: bytes) -> bytes:
        try:
            return Ed25519PrivateKey.from_private_bytes(sk_raw).sign(message)
        except Exception as exc:
            raise CryptoError(f"Ed25519 signing failed: {exc}") from exc

    @staticmethod
    def verify(pk_raw: bytes, signature: bytes, message: bytes) -> bool:
        try:
            Ed25519PublicKey.from_public_bytes(pk_raw).verify(signature, message)
            return True
        except InvalidSignature as exc:
            raise AuthenticationFailure("Ed25519 signature verification failed") from exc
        except Exception as exc:
            raise AuthenticationFailure(f"Ed25519 signature validation failed: {exc}") from exc


class HKDFEngine:
    ALGORITHM_NAME = "HKDF-SHA-256"

    @staticmethod
    def derive_key(
        secret_material: bytes,
        salt: Optional[bytes] = None,
        info: bytes = b"",
        length: int = 32,
    ) -> bytes:
        try:
            return HKDF(
                algorithm=hashes.SHA256(),
                length=length,
                salt=salt if salt is not None else b"\x00" * 32,
                info=info,
            ).derive(secret_material)
        except Exception as exc:
            raise CryptoError(f"HKDF derivation failed: {exc}") from exc


class AESGCM256Engine:
    ALGORITHM_NAME = "AES-256-GCM"
    KEY_SIZE = 32
    NONCE_SIZE = 12
    TAG_SIZE = 16

    @staticmethod
    def generate_dek() -> bytes:
        return AESGCM.generate_key(bit_length=256)

    @staticmethod
    def encrypt(
        key: bytes,
        plaintext: bytes,
        aad: bytes = b"",
        nonce: Optional[bytes] = None,
    ) -> Tuple[bytes, bytes]:
        if len(key) != AESGCM256Engine.KEY_SIZE:
            raise CryptoError("Invalid AES key length; expected 32 bytes")
        iv = nonce if nonce is not None else os.urandom(AESGCM256Engine.NONCE_SIZE)
        try:
            return iv, AESGCM(key).encrypt(iv, plaintext, aad)
        except Exception as exc:
            raise CryptoError(f"AES-GCM encryption failed: {exc}") from exc

    @staticmethod
    def decrypt(
        key: bytes,
        nonce: bytes,
        ciphertext_with_tag: bytes,
        aad: bytes = b"",
    ) -> bytes:
        if len(key) != AESGCM256Engine.KEY_SIZE:
            raise CryptoError("Invalid AES key length; expected 32 bytes")
        if len(nonce) != AESGCM256Engine.NONCE_SIZE:
            raise CryptoError("Invalid nonce length; expected 12 bytes")
        try:
            return AESGCM(key).decrypt(nonce, ciphertext_with_tag, aad)
        except InvalidTag as exc:
            raise AuthenticationFailure("AES-256-GCM authentication failed") from exc
        except Exception as exc:
            raise CryptoError(f"AES-GCM decryption failed: {exc}") from exc


def compute_key_fingerprint(public_key_bytes: bytes) -> str:
    digest = hashlib.sha256(public_key_bytes).hexdigest()
    return ":".join(digest[index:index + 4] for index in range(0, len(digest), 4))


def compute_sha256_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
