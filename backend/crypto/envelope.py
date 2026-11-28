"""
QuantumShield File Encryption Envelope & Canonical Manifest  (protocol v1.1)
=============================================================================
Implements:
1. Canonical, deterministically serialised manifests for files and messages.
2. Chunked AES-256-GCM encryption with chunk binding (anti-reordering, anti-truncation).
3. Encrypted metadata header: filename, MIME type, size and plaintext digest are
   encrypted, so the server only sees ciphertext sizes.
4. HKDF-SHA-256 KEK derivation bound to protocol version, transfer id and both parties,
   plus HKDF subkeys (chunk key / header key) derived from the per-file DEK.
5. DEK wrapping and unwrapping.
6. Sender signatures that cover EVERY ciphertext component: the signed manifest
   carries SHA-256 bindings of the KEM ciphertext, wrapped DEK, encrypted header
   and chunk stream (files) or of the KEM ciphertext and message ciphertext
   (messages). This closes the v1.0 message-forgery flaw, where only metadata
   was signed and anyone could swap in their own ciphertext.
7. Recipient-side policy checks: protocol version, profile (anti-downgrade),
   package-id/transfer-id consistency (anti-relabel replay), key fingerprints
   (key-substitution detection) and timestamp freshness.
"""

import hashlib
import hmac
import json
import time
import uuid
from typing import Any, Dict, Optional, Tuple

from backend.crypto.primitives import (
    AESGCM256Engine,
    HKDFEngine,
    AuthenticationFailure,
    CryptoError,
    compute_key_fingerprint,
)
from backend.crypto.profiles import get_profile

DEFAULT_CHUNK_SIZE = 64 * 1024  # 64 KB per chunk
MAX_CLOCK_SKEW_SECONDS = 300    # reject manifests dated more than 5 min in the future


# ==============================================================================
# Shared helpers
# ==============================================================================

def canonical_json(obj: Dict[str, Any]) -> bytes:
    """Strict canonical JSON: sorted keys, no whitespace, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _ct_equal(a: Optional[str], b: Optional[str]) -> bool:
    """Constant-time comparison of two hex digests."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return hmac.compare_digest(a.encode("ascii", "ignore"), b.encode("ascii", "ignore"))


class _ChunkStreamHasher:
    """Length-prefixed running hash over (nonce || ciphertext) of every chunk."""

    def __init__(self) -> None:
        self._h = hashlib.sha256()

    def update(self, nonce: bytes, ct_with_tag: bytes) -> None:
        self._h.update(len(nonce).to_bytes(2, "big") + nonce)
        self._h.update(len(ct_with_tag).to_bytes(8, "big") + ct_with_tag)

    def hexdigest(self) -> str:
        return self._h.hexdigest()


def _check_party_policy(
    manifest: Dict[str, Any],
    profile,
    sender_public_keys: Dict[str, Any],
    recipient_public_keys: Optional[Dict[str, Any]],
    expected_profile: Optional[str],
    sender_fp: Dict[str, Any],
    recipient_fp: Dict[str, Any],
) -> None:
    """Anti-downgrade and key-substitution checks shared by files and messages."""
    profile_id = manifest.get("profile")

    # Downgrade protection: the recipient decides which suite it accepts.
    if expected_profile is not None and profile_id != expected_profile:
        raise AuthenticationFailure(
            f"Profile downgrade/mismatch rejected: package uses '{profile_id}', "
            f"recipient policy requires '{expected_profile}'"
        )
    if sender_public_keys.get("profile") != profile_id:
        raise AuthenticationFailure(
            f"Sender key profile '{sender_public_keys.get('profile')}' does not match package profile '{profile_id}'"
        )
    expected_algos = {
        "key_exchange": profile.KEY_EXCHANGE_ALGO,
        "signature": profile.SIGNATURE_ALGO,
        "aead": profile.AEAD_ALGO,
        "kdf": profile.KDF_ALGO,
    }
    if manifest.get("algorithms") != expected_algos:
        raise AuthenticationFailure("Algorithm list in manifest does not match the declared profile")

    # Key-substitution detection: fingerprints in the signed manifest must match
    # the keys we actually verify with / own.
    actual_sender_sig_fp = compute_key_fingerprint(bytes.fromhex(sender_public_keys["sig_pk_hex"]))
    if not _ct_equal(sender_fp.get("sig_fingerprint"), actual_sender_sig_fp):
        raise AuthenticationFailure(
            "Sender signature-key fingerprint mismatch: the key used for verification is not the one named in the manifest"
        )
    if recipient_public_keys is not None:
        actual_recipient_kem_fp = compute_key_fingerprint(bytes.fromhex(recipient_public_keys["kem_pk_hex"]))
        if not _ct_equal(recipient_fp.get("kem_fingerprint"), actual_recipient_kem_fp):
            raise AuthenticationFailure(
                "Recipient key fingerprint mismatch: the sender encrypted to a key that is not yours "
                "(possible key-substitution / man-in-the-middle by the key directory)"
            )


def _check_freshness(timestamp: Any, max_age_seconds: Optional[float]) -> None:
    if not isinstance(timestamp, (int, float)):
        raise AuthenticationFailure("Manifest timestamp missing or malformed")
    now = time.time()
    if timestamp > now + MAX_CLOCK_SKEW_SECONDS:
        raise AuthenticationFailure("Manifest timestamp is in the future beyond allowed clock skew")
    if max_age_seconds is not None and now - timestamp > max_age_seconds:
        raise AuthenticationFailure(
            f"Stale package rejected: older than freshness window of {max_age_seconds} s (possible replay)"
        )


def _require_equal_profiles(profile_id: str, sender_public_keys: Dict[str, Any],
                            recipient_public_keys: Dict[str, Any]) -> None:
    if sender_public_keys.get("profile") != profile_id or recipient_public_keys.get("profile") != profile_id:
        raise CryptoError(
            f"Profile mismatch: sender keys are '{sender_public_keys.get('profile')}', recipient keys are "
            f"'{recipient_public_keys.get('profile')}', requested '{profile_id}'. Both identities must use the same suite."
        )


# ==============================================================================
# File transfer envelope
# ==============================================================================

class TransferEnvelope:
    PROTOCOL_VERSION = "QuantumShield-1.1"
    KEK_SALT = b"QuantumShield-v1-KEK-Wrap-Salt"

    @classmethod
    def serialize_canonical_manifest(cls, manifest_dict: Dict[str, Any]) -> bytes:
        return canonical_json(manifest_dict)

    @classmethod
    def _subkeys(cls, dek: bytes, transfer_id: str) -> Tuple[bytes, bytes]:
        chunk_key = HKDFEngine.derive_key(dek, salt=None, info=f"{cls.PROTOCOL_VERSION}:chunk-key:{transfer_id}".encode(), length=32)
        header_key = HKDFEngine.derive_key(dek, salt=None, info=f"{cls.PROTOCOL_VERSION}:header-key:{transfer_id}".encode(), length=32)
        return chunk_key, header_key

    @classmethod
    def _kek(cls, shared_secret: bytes, transfer_id: str, sender_id: str, recipient_id: str) -> bytes:
        info = f"{cls.PROTOCOL_VERSION}:KEK:{transfer_id}:{sender_id}:{recipient_id}".encode("utf-8")
        return HKDFEngine.derive_key(shared_secret, salt=cls.KEK_SALT, info=info, length=32)

    @classmethod
    def _chunk_aad(cls, transfer_id: str, idx: int, total: int) -> bytes:
        return f"{cls.PROTOCOL_VERSION}:chunk:{transfer_id}:{idx}:{total}:{int(idx == total - 1)}".encode("utf-8")

    @classmethod
    def create_encrypted_package(
        cls,
        file_bytes: bytes,
        filename: str,
        sender_id: str,
        sender_private_vault: Dict[str, Any],
        sender_public_keys: Dict[str, Any],
        recipient_id: str,
        recipient_public_keys: Dict[str, Any],
        profile_id: str = "post-quantum",
        mime_type: str = "application/octet-stream",
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> Dict[str, Any]:
        """
        Sender-side pipeline:
        1. Fresh transfer id and 256-bit DEK; HKDF subkeys for chunks and header.
        2. Chunked AES-256-GCM with AAD binding (version, transfer id, index, count, final flag).
        3. Encrypted metadata header (filename, MIME type, size, plaintext SHA-256).
        4. KEM encapsulation to the recipient; KEK = HKDF(shared secret, transfer id, both parties).
        5. DEK wrapped under KEK.
        6. Manifest binding hashes of every ciphertext component, signed by the sender.
        """
        profile = get_profile(profile_id)
        _require_equal_profiles(profile_id, sender_public_keys, recipient_public_keys)
        if chunk_size <= 0:
            raise CryptoError("chunk_size must be positive")

        transfer_id = str(uuid.uuid4())
        original_size = len(file_bytes)
        plaintext_sha256 = _sha256_hex(file_bytes)

        # 1. DEK and subkeys
        dek = AESGCM256Engine.generate_dek()
        chunk_key, header_key = cls._subkeys(dek, transfer_id)

        # 2. Chunked encryption
        total_chunks = (original_size + chunk_size - 1) // chunk_size if original_size > 0 else 1
        stream_hasher = _ChunkStreamHasher()
        chunks_encrypted = []
        for idx in range(total_chunks):
            chunk_data = file_bytes[idx * chunk_size:(idx + 1) * chunk_size]
            nonce, ct_with_tag = AESGCM256Engine.encrypt(
                chunk_key, chunk_data, aad=cls._chunk_aad(transfer_id, idx, total_chunks)
            )
            stream_hasher.update(nonce, ct_with_tag)
            chunks_encrypted.append({
                "index": idx,
                "nonce_hex": nonce.hex(),
                "ciphertext_hex": ct_with_tag.hex(),
                "is_final": idx == total_chunks - 1,
            })

        # 3. Encrypted metadata header
        header = {
            "filename": filename,
            "mime_type": mime_type,
            "original_size": original_size,
            "sha256": plaintext_sha256,
        }
        header_nonce, header_ct = AESGCM256Engine.encrypt(
            header_key, canonical_json(header), aad=f"{cls.PROTOCOL_VERSION}:header:{transfer_id}".encode()
        )

        # 4. KEM + KEK
        shared_secret, kem_ciphertext_hex = profile.encapsulate_to_recipient(recipient_public_keys)
        kek = cls._kek(shared_secret, transfer_id, sender_id, recipient_id)

        # 5. Wrap DEK
        dek_nonce, wrapped_dek = AESGCM256Engine.encrypt(
            kek, dek, aad=f"{cls.PROTOCOL_VERSION}:WRAPPED_DEK:{transfer_id}".encode()
        )

        # 6. Manifest (public, signed). No filename / plaintext digest in the clear.
        manifest = {
            "version": cls.PROTOCOL_VERSION,
            "transfer_id": transfer_id,
            "timestamp": time.time(),
            "profile": profile_id,
            "algorithms": {
                "key_exchange": profile.KEY_EXCHANGE_ALGO,
                "signature": profile.SIGNATURE_ALGO,
                "aead": profile.AEAD_ALGO,
                "kdf": profile.KDF_ALGO,
            },
            "sender": {
                "user_id": sender_id,
                "kem_fingerprint": sender_public_keys.get("kem_fingerprint", ""),
                "sig_fingerprint": compute_key_fingerprint(bytes.fromhex(sender_public_keys["sig_pk_hex"])),
            },
            "recipient": {
                "user_id": recipient_id,
                "kem_fingerprint": compute_key_fingerprint(bytes.fromhex(recipient_public_keys["kem_pk_hex"])),
                "sig_fingerprint": recipient_public_keys.get("sig_fingerprint", ""),
            },
            "chunks": {
                "chunk_size": chunk_size,
                "chunk_count": total_chunks,
                "ciphertext_sha256": stream_hasher.hexdigest(),
            },
            "bindings": {
                "kem_ciphertext_sha256": _sha256_hex(bytes.fromhex(kem_ciphertext_hex)),
                "wrapped_dek_sha256": _sha256_hex(dek_nonce + wrapped_dek),
                "encrypted_header_sha256": _sha256_hex(header_nonce + header_ct),
            },
        }
        signature_hex = profile.sign_manifest(sender_private_vault, canonical_json(manifest))

        return {
            "package_id": transfer_id,
            "manifest": manifest,
            "signature_hex": signature_hex,
            "kem_ciphertext_hex": kem_ciphertext_hex,
            "wrapped_dek": {"nonce_hex": dek_nonce.hex(), "ciphertext_hex": wrapped_dek.hex()},
            "encrypted_header": {"nonce_hex": header_nonce.hex(), "ciphertext_hex": header_ct.hex()},
            "chunks": chunks_encrypted,
        }

    @classmethod
    def decrypt_and_validate_package(
        cls,
        package: Dict[str, Any],
        recipient_id: str,
        recipient_private_vault: Dict[str, Any],
        sender_public_keys: Dict[str, Any],
        recipient_public_keys: Optional[Dict[str, Any]] = None,
        expected_profile: Optional[str] = None,
        max_age_seconds: Optional[float] = None,
    ) -> Tuple[bytes, Dict[str, Any]]:
        """
        Recipient-side verification and decryption. Every check happens BEFORE any
        plaintext is released. Returns (file_bytes, verified_manifest) where
        verified_manifest is the signed manifest plus the decrypted "file" header.
        Raises AuthenticationFailure / CryptoError on any tampering or policy violation.
        """
        try:
            return cls._decrypt(package, recipient_id, recipient_private_vault, sender_public_keys,
                                recipient_public_keys, expected_profile, max_age_seconds)
        except (AuthenticationFailure, CryptoError):
            raise
        except (KeyError, ValueError, TypeError, AttributeError, IndexError) as exc:
            raise CryptoError(f"Malformed transfer package: {type(exc).__name__}: {exc}") from exc

    @classmethod
    def _check_bindings(cls, package, manifest):
        """Checks every ciphertext component against the SHA-256 bindings in the manifest.
        Needs no keys, so the server can run it on upload as well."""
        bindings = manifest["bindings"]
        kem_ct = bytes.fromhex(package["kem_ciphertext_hex"])
        if not _ct_equal(_sha256_hex(kem_ct), bindings["kem_ciphertext_sha256"]):
            raise AuthenticationFailure("KEM ciphertext does not match signed binding (substituted key encapsulation)")
        dek_nonce = bytes.fromhex(package["wrapped_dek"]["nonce_hex"])
        wrapped_dek = bytes.fromhex(package["wrapped_dek"]["ciphertext_hex"])
        if not _ct_equal(_sha256_hex(dek_nonce + wrapped_dek), bindings["wrapped_dek_sha256"]):
            raise AuthenticationFailure("Wrapped DEK does not match signed binding")
        header_nonce = bytes.fromhex(package["encrypted_header"]["nonce_hex"])
        header_ct = bytes.fromhex(package["encrypted_header"]["ciphertext_hex"])
        if not _ct_equal(_sha256_hex(header_nonce + header_ct), bindings["encrypted_header_sha256"]):
            raise AuthenticationFailure("Encrypted metadata header does not match signed binding")

        chunks = package.get("chunks", [])
        expected_count = manifest["chunks"]["chunk_count"]
        if not isinstance(expected_count, int) or expected_count < 1:
            raise CryptoError("Invalid chunk count in manifest")
        if len(chunks) != expected_count:
            raise AuthenticationFailure(
                f"Chunk count mismatch: expected {expected_count}, received {len(chunks)} (truncation or injection)"
            )
        stream_hasher = _ChunkStreamHasher()
        parsed_chunks = []
        for chunk in chunks:
            nonce = bytes.fromhex(chunk["nonce_hex"])
            ct_with_tag = bytes.fromhex(chunk["ciphertext_hex"])
            stream_hasher.update(nonce, ct_with_tag)
            parsed_chunks.append((chunk.get("index"), nonce, ct_with_tag))
        if not _ct_equal(stream_hasher.hexdigest(), manifest["chunks"]["ciphertext_sha256"]):
            raise AuthenticationFailure("Ciphertext stream digest mismatch: chunks modified, reordered, dropped or replaced")
        return kem_ct, dek_nonce, wrapped_dek, header_nonce, header_ct, parsed_chunks, expected_count

    @classmethod
    def verify_without_keys(cls, package: Dict[str, Any], sender_public_keys: Dict[str, Any]) -> None:
        """
        Everything a store-and-forward server can check without any private key:
        protocol version, package-ID binding, sender signature and all ciphertext
        bindings. Used on upload so tampered packages are refused early; the
        recipient still runs the full validation.
        """
        try:
            manifest = package["manifest"]
            if manifest.get("version") != cls.PROTOCOL_VERSION:
                raise AuthenticationFailure("Unsupported protocol version")
            if package.get("package_id") != manifest["transfer_id"]:
                raise AuthenticationFailure("Package ID does not match signed transfer ID")
            profile = get_profile(manifest["profile"])
            profile.verify_manifest(sender_public_keys, canonical_json(manifest), package["signature_hex"])
            cls._check_bindings(package, manifest)
        except (AuthenticationFailure, CryptoError):
            raise
        except (KeyError, ValueError, TypeError, AttributeError) as exc:
            raise CryptoError(f"Malformed transfer package: {exc}") from exc

    @classmethod
    def _decrypt(cls, package, recipient_id, recipient_private_vault, sender_public_keys,
                 recipient_public_keys, expected_profile, max_age_seconds):
        manifest = package.get("manifest")
        if not isinstance(manifest, dict):
            raise CryptoError("Package contains no manifest")

        # 1. Protocol version (rejects legacy v1.0 packages that lack ciphertext bindings)
        if manifest.get("version") != cls.PROTOCOL_VERSION:
            raise AuthenticationFailure(
                f"Unsupported protocol version '{manifest.get('version')}' (expected {cls.PROTOCOL_VERSION})"
            )
        transfer_id = manifest["transfer_id"]

        # 2. Relabel / replay: the unsigned package_id must equal the signed transfer_id
        if package.get("package_id") != transfer_id:
            raise AuthenticationFailure("Package ID does not match signed transfer ID (relabelled or replayed package)")

        # 3. Addressing
        claimed_sender = manifest["sender"]["user_id"]
        claimed_recipient = manifest["recipient"]["user_id"]
        if claimed_recipient != recipient_id:
            raise AuthenticationFailure(
                f"Recipient mismatch: package is addressed to '{claimed_recipient}', but current user is '{recipient_id}'"
            )

        # 4. Profile / downgrade / fingerprint policy
        profile = get_profile(manifest["profile"])
        _check_party_policy(manifest, profile, sender_public_keys, recipient_public_keys,
                            expected_profile, manifest["sender"], manifest["recipient"])
        _check_freshness(manifest.get("timestamp"), max_age_seconds)

        # 5. Signature over the canonical manifest
        signature_hex = package.get("signature_hex")
        if not signature_hex:
            raise AuthenticationFailure("Transfer package has no digital signature")
        profile.verify_manifest(sender_public_keys, canonical_json(manifest), signature_hex)

        # 6. Every ciphertext component must match its signed binding
        kem_ct, dek_nonce, wrapped_dek, header_nonce, header_ct, parsed_chunks, expected_count = \
            cls._check_bindings(package, manifest)

        # 7. Decapsulate, derive KEK, unwrap DEK
        shared_secret = profile.decapsulate_from_ciphertext(recipient_private_vault, package["kem_ciphertext_hex"])
        kek = cls._kek(shared_secret, transfer_id, claimed_sender, claimed_recipient)
        dek = AESGCM256Engine.decrypt(kek, dek_nonce, wrapped_dek,
                                      aad=f"{cls.PROTOCOL_VERSION}:WRAPPED_DEK:{transfer_id}".encode())
        chunk_key, header_key = cls._subkeys(dek, transfer_id)

        # 8. Header
        header = json.loads(AESGCM256Engine.decrypt(
            header_key, header_nonce, header_ct, aad=f"{cls.PROTOCOL_VERSION}:header:{transfer_id}".encode()
        ).decode("utf-8"))

        # 9. Chunks (AAD re-binds index, count and final flag)
        plaintext = bytearray()
        for idx, (claimed_idx, nonce, ct_with_tag) in enumerate(parsed_chunks):
            if claimed_idx != idx:
                raise AuthenticationFailure(f"Chunk order violation: expected index {idx}, got {claimed_idx}")
            plaintext.extend(AESGCM256Engine.decrypt(
                chunk_key, nonce, ct_with_tag, aad=cls._chunk_aad(transfer_id, idx, expected_count)
            ))

        # 10. End-to-end plaintext integrity
        if len(plaintext) != header["original_size"]:
            raise AuthenticationFailure("Recovered size does not match encrypted header")
        if not _ct_equal(_sha256_hex(bytes(plaintext)), header["sha256"]):
            raise AuthenticationFailure("Plaintext file integrity check failed")

        verified = dict(manifest)
        verified["file"] = header
        return bytes(plaintext), verified


# ==============================================================================
# Message envelope
# ==============================================================================

class MessageEnvelope:
    PROTOCOL_VERSION = "QuantumShield-Msg-1.1"
    MSG_SALT = b"QuantumShield-v1-Message-Key-Salt"

    @classmethod
    def _key(cls, shared_secret: bytes, message_id: str, sender_id: str, recipient_id: str) -> bytes:
        info = f"{cls.PROTOCOL_VERSION}:{message_id}:{sender_id}:{recipient_id}".encode("utf-8")
        return HKDFEngine.derive_key(shared_secret, salt=cls.MSG_SALT, info=info, length=32)

    @classmethod
    def _aad(cls, message_id: str, sender_id: str, recipient_id: str, timestamp: float) -> bytes:
        return f"{cls.PROTOCOL_VERSION}:{message_id}:{sender_id}:{recipient_id}:{timestamp!r}".encode("utf-8")

    @classmethod
    def encrypt_message(
        cls,
        message_text: str,
        sender_id: str,
        sender_private_vault: Dict[str, Any],
        sender_public_keys: Dict[str, Any],
        recipient_id: str,
        recipient_public_keys: Dict[str, Any],
        profile_id: str = "post-quantum",
    ) -> Dict[str, Any]:
        """Encrypts a message and signs a manifest that binds the ciphertext."""
        profile = get_profile(profile_id)
        _require_equal_profiles(profile_id, sender_public_keys, recipient_public_keys)
        message_id = str(uuid.uuid4())
        timestamp = time.time()

        shared_secret, kem_ciphertext_hex = profile.encapsulate_to_recipient(recipient_public_keys)
        msg_key = cls._key(shared_secret, message_id, sender_id, recipient_id)
        nonce, ct_with_tag = AESGCM256Engine.encrypt(
            msg_key, message_text.encode("utf-8"), aad=cls._aad(message_id, sender_id, recipient_id, timestamp)
        )

        manifest = {
            "version": cls.PROTOCOL_VERSION,
            "message_id": message_id,
            "timestamp": timestamp,
            "profile": profile_id,
            "algorithms": {
                "key_exchange": profile.KEY_EXCHANGE_ALGO,
                "signature": profile.SIGNATURE_ALGO,
                "aead": profile.AEAD_ALGO,
                "kdf": profile.KDF_ALGO,
            },
            "sender_id": sender_id,
            "recipient_id": recipient_id,
            "sender_sig_fingerprint": compute_key_fingerprint(bytes.fromhex(sender_public_keys["sig_pk_hex"])),
            "recipient_kem_fingerprint": compute_key_fingerprint(bytes.fromhex(recipient_public_keys["kem_pk_hex"])),
            # v1.1 FIX: the signature now covers the ciphertext itself.
            "bindings": {
                "kem_ciphertext_sha256": _sha256_hex(bytes.fromhex(kem_ciphertext_hex)),
                "ciphertext_sha256": _sha256_hex(nonce + ct_with_tag),
            },
        }
        signature_hex = profile.sign_manifest(sender_private_vault, canonical_json(manifest))

        return {
            "message_id": message_id,
            "manifest": manifest,
            "signature_hex": signature_hex,
            "kem_ciphertext_hex": kem_ciphertext_hex,
            "nonce_hex": nonce.hex(),
            "ciphertext_hex": ct_with_tag.hex(),
        }

    @classmethod
    def decrypt_message(
        cls,
        payload: Dict[str, Any],
        recipient_id: str,
        recipient_private_vault: Dict[str, Any],
        sender_public_keys: Dict[str, Any],
        recipient_public_keys: Optional[Dict[str, Any]] = None,
        expected_profile: Optional[str] = None,
        max_age_seconds: Optional[float] = None,
    ) -> str:
        try:
            return cls._decrypt(payload, recipient_id, recipient_private_vault, sender_public_keys,
                                recipient_public_keys, expected_profile, max_age_seconds)
        except (AuthenticationFailure, CryptoError):
            raise
        except (KeyError, ValueError, TypeError, AttributeError, UnicodeDecodeError) as exc:
            raise CryptoError(f"Malformed message payload: {type(exc).__name__}: {exc}") from exc

    @classmethod
    def _decrypt(cls, payload, recipient_id, recipient_private_vault, sender_public_keys,
                 recipient_public_keys, expected_profile, max_age_seconds):
        manifest = payload["manifest"]
        if manifest.get("version") != cls.PROTOCOL_VERSION:
            raise AuthenticationFailure(
                f"Unsupported message protocol version '{manifest.get('version')}' (expected {cls.PROTOCOL_VERSION})"
            )
        if payload.get("message_id") != manifest["message_id"]:
            raise AuthenticationFailure("Message ID does not match signed manifest (relabelled or replayed message)")
        if manifest["recipient_id"] != recipient_id:
            raise AuthenticationFailure("Message recipient mismatch")

        profile = get_profile(manifest["profile"])
        _check_party_policy(
            manifest, profile, sender_public_keys, recipient_public_keys, expected_profile,
            {"sig_fingerprint": manifest.get("sender_sig_fingerprint")},
            {"kem_fingerprint": manifest.get("recipient_kem_fingerprint")},
        )
        _check_freshness(manifest.get("timestamp"), max_age_seconds)

        # 1. Signature over canonical manifest (which includes the ciphertext bindings)
        profile.verify_manifest(sender_public_keys, canonical_json(manifest), payload["signature_hex"])

        # 2. Ciphertext must be exactly what the sender signed
        nonce = bytes.fromhex(payload["nonce_hex"])
        ct_with_tag = bytes.fromhex(payload["ciphertext_hex"])
        kem_ct = bytes.fromhex(payload["kem_ciphertext_hex"])
        bindings = manifest["bindings"]
        if not _ct_equal(_sha256_hex(kem_ct), bindings["kem_ciphertext_sha256"]):
            raise AuthenticationFailure("Message KEM ciphertext does not match the sender's signature (forgery attempt)")
        if not _ct_equal(_sha256_hex(nonce + ct_with_tag), bindings["ciphertext_sha256"]):
            raise AuthenticationFailure("Message ciphertext does not match the sender's signature (forgery attempt)")

        # 3. Decapsulate, derive key, decrypt
        shared_secret = profile.decapsulate_from_ciphertext(recipient_private_vault, payload["kem_ciphertext_hex"])
        msg_key = cls._key(shared_secret, manifest["message_id"], manifest["sender_id"], recipient_id)
        pt = AESGCM256Engine.decrypt(
            msg_key, nonce, ct_with_tag,
            aad=cls._aad(manifest["message_id"], manifest["sender_id"], recipient_id, manifest["timestamp"]),
        )
        return pt.decode("utf-8")
