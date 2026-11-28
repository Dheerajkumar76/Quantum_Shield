"""
QuantumShield FastAPI Backend Application
=========================================
REST API and Web UI Server for Hybrid Post-Quantum File Sharing & Messaging.
"""

import re
import copy
import uuid
import time
import base64
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Dict, Any, List, Optional

from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse

from backend.database import (
    init_db,
    create_user,
    create_public_user,
    UserExistsError,
    get_transfer_blob,
    get_messages_for_recipient,
    get_user,
    get_all_users,
    unlock_user_vault,
    store_transfer_package,
    get_transfers_for_recipient,
    get_all_transfers,
    get_transfer_package,
    store_encrypted_message,
    get_messages_between,
    log_security_event,
    get_security_logs,
    save_benchmark_result,
    get_latest_benchmark_result,
)
from backend.crypto.profiles import get_profile, PROFILES
from backend.crypto.envelope import TransferEnvelope, MessageEnvelope, canonical_json
from backend.crypto.primitives import compute_key_fingerprint
from backend.crypto.wire import unpack_package
from backend.crypto.primitives import (
    AuthenticationFailure,
    CryptoError,
    pq_backend_available,
)
from backend.corpus_generator import (
    ensure_corpus,
    list_corpus_files,
    get_corpus_file_bytes,
    resolve_corpus_path,
)
from backend.benchmark_runner import BenchmarkRunner
from backend.security_tester import SecurityTester
from backend.models import BenchmarkRequest, PublicKeyRegistration

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

@asynccontextmanager
async def lifespan(_app):
    initialize_backend()
    yield


app = FastAPI(
    lifespan=lifespan,
    title="QuantumShield API",
    description="Hybrid Post-Quantum Secure File-Sharing and Messaging Platform",
    version="1.1.0",
)

app.add_middleware(
    CORSMiddleware,
    # Local demo: only the app's own origin may call the API.
    allow_origins=["http://127.0.0.1:8000", "http://localhost:8000"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def initialize_backend():  # called from lifespan()
    """Initialize persistence and benchmark data without creating identities."""
    init_db()
    ensure_corpus()

USER_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{2,32}$")


def _unlock(user_id: str, password: str) -> Dict[str, Any]:
    """Unlocks a user's sealed private vault or raises a clean HTTP error."""
    try:
        vault = unlock_user_vault(user_id, password)
    except AuthenticationFailure:
        log_security_event("VAULT_UNLOCK_FAILED", user_id, None, f"Wrong password for '{user_id}'", "BLOCKED")
        raise HTTPException(status_code=401, detail=f"Wrong password for '{user_id}'")
    except CryptoError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if vault is None:
        raise HTTPException(
            status_code=400,
            detail=f"'{user_id}' is a client-managed identity: its private keys live only in the "
                   f"QuantumShield client app (client/qs_client.py), so the server cannot use them",
        )
    return vault


def _package_preview(pkg: Dict[str, Any]) -> Dict[str, Any]:
    """Inspector view of a package without shipping every ciphertext chunk."""
    first = pkg["chunks"][0]
    return {
        "package_id": pkg["package_id"],
        "manifest": pkg["manifest"],
        "signature_hex": pkg["signature_hex"],
        "kem_ciphertext_hex": pkg["kem_ciphertext_hex"],
        "wrapped_dek": pkg["wrapped_dek"],
        "encrypted_header": pkg["encrypted_header"],
        "chunk_count": len(pkg["chunks"]),
        "first_chunk": {
            "index": first["index"],
            "nonce_hex": first["nonce_hex"],
            "ciphertext_bytes": len(first["ciphertext_hex"]) // 2,
        },
    }




# ==============================================================================
# System & Status Endpoints
# ==============================================================================

@app.get("/api/status")
def get_system_status():
    return {
        "status": "online",
        "title": "QuantumShield: Hybrid Post-Quantum Secure File-Sharing and Messaging Platform",
        "standards": [
            "NIST FIPS 203 (ML-KEM-768 / ML-KEM-1024)",
            "NIST FIPS 204 (ML-DSA-65)",
            "RFC 7748 (X25519)",
            "RFC 8032 (Ed25519)",
            "RFC 5869 (HKDF with SHA-256)",
            "RFC 7914 (scrypt, key-vault sealing)",
            "NIST SP 800-38D (AES-256-GCM)",
            "IETF / RFC 9180 (Hybrid KEM Combiner)",
        ],
        "supported_profiles": [
            {
                "id": "classical",
                "name": "Classical Baseline",
                "kem": "X25519",
                "signature": "Ed25519",
                "aead": "AES-256-GCM",
                "kdf": "HKDF-SHA-256",
                "available": True,
            },
            {
                "id": "post-quantum",
                "name": "Post-Quantum",
                "kem": "ML-KEM-768",
                "signature": "ML-DSA-65",
                "aead": "AES-256-GCM",
                "kdf": "HKDF-SHA-256",
                "available": pq_backend_available(),
            },
            {
                "id": "hybrid",
                "name": "Classical-Post-Quantum Hybrid",
                "kem": "Hybrid (X25519 + ML-KEM-768)",
                "signature": "Composite (Ed25519 + ML-DSA-65)",
                "aead": "AES-256-GCM",
                "kdf": "HKDF-SHA-256",
                "available": pq_backend_available(),
            },
        ],
        "metadata": BenchmarkRunner.get_system_metadata(),
    }


# ==============================================================================
# User Identity & Key Management
# ==============================================================================

@app.get("/api/users")
def list_users():
    return get_all_users()


@app.get("/api/users/{user_id}")
def get_single_user(user_id: str):
    u = get_user(user_id)
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    return u


@app.post("/api/users/generate")
def generate_user_identity(
    user_id: str = Form(...),
    display_name: str = Form(...),
    profile: str = Form("post-quantum"),
    password: str = Form(...),
):
    if not USER_ID_RE.match(user_id):
        raise HTTPException(status_code=400, detail="user_id must be 2-32 characters: letters, digits, '_', '-' or '.'")
    display_name = display_name.strip()
    if not display_name or len(display_name) > 64:
        raise HTTPException(status_code=400, detail="display_name must be 1-64 characters")
    if profile not in PROFILES:
        raise HTTPException(status_code=400, detail=f"Unknown profile '{profile}'")
    if get_user(user_id):
        raise HTTPException(status_code=409, detail=f"Identity '{user_id}' already exists")
    try:
        p = get_profile(profile)
        priv, pub = p.generate_user_keys()
        create_user(user_id, display_name, profile, pub, priv, password)
    except UserExistsError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except CryptoError as e:
        raise HTTPException(status_code=400, detail=str(e))
    log_security_event("IDENTITY_CREATED", user_id, None,
                       f"New {profile} identity; private keys sealed with scrypt + AES-256-GCM", "SUCCESS")
    return {
        "user_id": user_id,
        "display_name": display_name,
        "profile": profile,
        "public_keys": pub,
    }


# ==============================================================================
# Client-side (end-to-end) API
# The QuantumShield client (client/qs_client.py) generates keys, encrypts,
# signs, verifies and decrypts on the user's own machine. These endpoints only
# ever see public keys and ciphertext.
# ==============================================================================

REGISTRATION_PURPOSE = "QuantumShield-register-v1"
EXPECTED_KEY_SIZES = {
    "classical": (32, 32),
    "post-quantum": (1184, 1952),
    "hybrid": (32 + 1184, 32 + 1952),
}


def registration_message(user_id: str, display_name: str, profile: str, kem_pk_hex: str, sig_pk_hex: str) -> bytes:
    """Bytes the client signs to prove it holds the signing key it registers."""
    return canonical_json({
        "purpose": REGISTRATION_PURPOSE, "user_id": user_id, "display_name": display_name,
        "profile": profile, "kem_pk_hex": kem_pk_hex, "sig_pk_hex": sig_pk_hex,
    })


@app.post("/api/users/register-public")
def register_public_identity(req: PublicKeyRegistration):
    """
    Registers a client-managed identity. The server receives public keys only and
    checks a proof-of-possession signature, so nobody can register a key pair
    they do not hold. Fingerprints are computed here, never trusted from the client.
    """
    if not USER_ID_RE.match(req.user_id):
        raise HTTPException(status_code=400, detail="user_id must be 2-32 characters: letters, digits, '_', '-' or '.'")
    display_name = req.display_name.strip()
    if not display_name or len(display_name) > 64:
        raise HTTPException(status_code=400, detail="display_name must be 1-64 characters")
    if req.profile not in PROFILES:
        raise HTTPException(status_code=400, detail=f"Unknown profile '{req.profile}'")
    try:
        kem_pk = bytes.fromhex(req.kem_pk_hex)
        sig_pk = bytes.fromhex(req.sig_pk_hex)
    except ValueError:
        raise HTTPException(status_code=400, detail="Public keys must be hex")
    if (len(kem_pk), len(sig_pk)) != EXPECTED_KEY_SIZES[req.profile]:
        raise HTTPException(status_code=400, detail=f"Public key sizes do not match the '{req.profile}' suite")
    public_keys = {
        "profile": req.profile,
        "kem_pk_hex": req.kem_pk_hex,
        "sig_pk_hex": req.sig_pk_hex,
        "kem_fingerprint": compute_key_fingerprint(kem_pk),
        "sig_fingerprint": compute_key_fingerprint(sig_pk),
    }
    try:
        get_profile(req.profile).verify_manifest(
            public_keys, registration_message(req.user_id, display_name, req.profile, req.kem_pk_hex, req.sig_pk_hex),
            req.proof_signature_hex,
        )
    except (AuthenticationFailure, CryptoError):
        raise HTTPException(status_code=400, detail="Proof-of-possession signature is invalid")
    if get_user(req.user_id):
        raise HTTPException(status_code=409, detail=f"Identity '{req.user_id}' already exists")
    try:
        create_public_user(req.user_id, display_name, req.profile, public_keys)
    except UserExistsError as e:
        raise HTTPException(status_code=409, detail=str(e))
    log_security_event("IDENTITY_REGISTERED", req.user_id, None,
                       f"Client-managed {req.profile} identity registered (public keys only)", "SUCCESS")
    return {"user_id": req.user_id, "profile": req.profile, "public_keys": public_keys, "client_managed": True}


def _verify_sender_signature(manifest: Dict[str, Any], signature_hex: str, sender: Dict[str, Any]) -> None:
    profile = get_profile(manifest.get("profile"))
    profile.verify_manifest(sender["public_keys"], canonical_json(manifest), signature_hex)


MAX_UPLOAD_BYTES = 400 * 1024 * 1024


@app.post("/api/transfers/upload")
async def upload_encrypted_package(request: Request):
    """
    Accepts a package that was encrypted and signed on the client, in QSPK binary
    form. The server checks structure, addressing and the sender's signature
    (so it only stores authentic packages) and de-duplicates on the signed ID.
    It cannot decrypt anything.
    """
    body = await request.body()
    if len(body) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Package too large")
    try:
        pkg = unpack_package(body)
        manifest = pkg["manifest"]
        if manifest.get("version") != TransferEnvelope.PROTOCOL_VERSION:
            raise CryptoError("Unsupported protocol version")
        sender_id = manifest["sender"]["user_id"]
        recipient_id = manifest["recipient"]["user_id"]
    except (CryptoError, KeyError, TypeError) as e:
        raise HTTPException(status_code=400, detail=f"Malformed package: {e}")
    sender, recipient = get_user(sender_id), get_user(recipient_id)
    if not sender or not recipient:
        raise HTTPException(status_code=404, detail="Sender or recipient not registered")
    if not (sender["profile"] == recipient["profile"] == manifest.get("profile")):
        raise HTTPException(status_code=400, detail="Profile mismatch between package and registered identities")
    try:
        # Signature + every ciphertext binding; needs no private keys.
        TransferEnvelope.verify_without_keys(pkg, sender["public_keys"])
    except (AuthenticationFailure, CryptoError, ValueError) as e:
        log_security_event("UPLOAD_REJECTED", sender_id, recipient_id, f"Upload failed integrity check: {e}", "BLOCKED")
        raise HTTPException(status_code=400, detail=f"Package failed integrity/signature check: {e}")
    try:
        store_transfer_package(pkg["package_id"], sender_id, recipient_id, manifest["profile"], pkg)
    except ValueError as e:
        log_security_event("REPLAY_ATTACK", sender_id, recipient_id, str(e), "BLOCKED")
        raise HTTPException(status_code=409, detail=str(e))
    log_security_event("TRANSFER_UPLOADED", sender_id, recipient_id,
                       f"Client-encrypted package {pkg['package_id']} stored ({len(body)} bytes, QSPK)", "SUCCESS")
    return {"status": "stored", "package_id": pkg["package_id"], "size_bytes": len(body)}


@app.get("/api/transfers/{package_id}/download")
def download_encrypted_package(package_id: str):
    """Returns the stored ciphertext package in QSPK binary form for client-side decryption."""
    blob = get_transfer_blob(package_id)
    if blob is None:
        raise HTTPException(status_code=404, detail="Transfer package not found")
    return Response(content=blob, media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{package_id}.qspk"'})


@app.post("/api/messages/upload")
async def upload_encrypted_message(request: Request):
    """Stores a message that was encrypted and signed on the client."""
    try:
        payload = await request.json()
        manifest = payload["manifest"]
        if manifest.get("version") != MessageEnvelope.PROTOCOL_VERSION:
            raise CryptoError("Unsupported message protocol version")
        sender_id, recipient_id = manifest["sender_id"], manifest["recipient_id"]
        if len(payload.get("ciphertext_hex", "")) > 2 * 64 * 1024:
            raise CryptoError("Message too large")
    except (CryptoError, KeyError, TypeError, ValueError) as e:
        raise HTTPException(status_code=400, detail=f"Malformed message: {e}")
    sender, recipient = get_user(sender_id), get_user(recipient_id)
    if not sender or not recipient:
        raise HTTPException(status_code=404, detail="Sender or recipient not registered")
    if not (sender["profile"] == recipient["profile"] == manifest.get("profile")):
        raise HTTPException(status_code=400, detail="Profile mismatch")
    try:
        _verify_sender_signature(manifest, payload["signature_hex"], sender)
    except (AuthenticationFailure, CryptoError, ValueError, KeyError):
        raise HTTPException(status_code=400, detail="Sender signature does not verify")
    try:
        store_encrypted_message(payload.get("message_id"), sender_id, recipient_id, manifest["profile"], payload)
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))
    return {"status": "stored", "message_id": payload.get("message_id")}


@app.get("/api/messages/inbox/{user_id}")
def message_inbox(user_id: str):
    """Encrypted messages addressed to user_id (ciphertext only; decrypt on the client)."""
    if not get_user(user_id):
        raise HTTPException(status_code=404, detail="User not found")
    return get_messages_for_recipient(user_id)


# ==============================================================================
# Test Corpus Endpoints
# ==============================================================================

@app.get("/api/corpus")
def list_corpus():
    return list_corpus_files()


@app.get("/api/corpus/{filename}/download")
def download_corpus_file(filename: str):
    ensure_corpus()
    try:
        path = resolve_corpus_path(filename)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(path, filename=path.name)


# ==============================================================================
# File Transfer Pipeline Endpoints
# ==============================================================================

@app.post("/api/transfers/encrypt-and-send")
async def encrypt_and_send_file(
    sender_id: str = Form(...),
    recipient_id: str = Form(...),
    profile: str = Form(...),
    password: str = Form(...),
    corpus_filename: Optional[str] = Form(None),
    custom_file: Optional[UploadFile] = File(None),
):
    sender = get_user(sender_id)
    recipient = get_user(recipient_id)
    if not sender or not recipient:
        raise HTTPException(status_code=404, detail="Sender or recipient not found")
    if not (sender["profile"] == recipient["profile"] == profile):
        raise HTTPException(
            status_code=400,
            detail=f"Profile mismatch: {sender_id} uses '{sender['profile']}', {recipient_id} uses "
                   f"'{recipient['profile']}', selected '{profile}'. Pick identities with the same suite.",
        )

    sender_vault = _unlock(sender_id, password)

    # Read file content
    if custom_file and custom_file.filename:
        file_bytes = await custom_file.read()
        filename = custom_file.filename
        mime_type = custom_file.content_type or "application/octet-stream"
    elif corpus_filename:
        try:
            file_bytes = get_corpus_file_bytes(corpus_filename)
        except FileNotFoundError:
            raise HTTPException(status_code=404, detail="Corpus file not found")
        filename = corpus_filename
        mime_type = "application/octet-stream"
    else:
        raise HTTPException(status_code=400, detail="No file provided")

    try:
        t0 = time.perf_counter()
        # Sender-side encryption
        pkg = TransferEnvelope.create_encrypted_package(
            file_bytes=file_bytes,
            filename=filename,
            sender_id=sender_id,
            sender_private_vault=sender_vault,
            sender_public_keys=sender["public_keys"],
            recipient_id=recipient_id,
            recipient_public_keys=recipient["public_keys"],
            profile_id=profile,
            mime_type=mime_type,
        )
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        # Store encrypted package on server (server only sees ciphertext, zero plaintext!)
        package_id = pkg["package_id"]
        store_transfer_package(package_id, sender_id, recipient_id, profile, pkg)

        log_security_event(
            "TRANSFER_CREATED",
            sender_id,
            recipient_id,
            f"Package {package_id} encrypted using {profile} in {duration_ms} ms (filename and size sealed in encrypted header)",
            "SUCCESS",
        )

        return {
            "status": "success",
            "package_id": package_id,
            "profile": profile,
            "filename": filename,
            "original_size": len(file_bytes),
            "encryption_duration_ms": duration_ms,
            "package": _package_preview(pkg),
        }
    except HTTPException:
        raise
    except Exception as e:
        log_security_event("TRANSFER_FAILED", sender_id, recipient_id, str(e), "ERROR")
        raise HTTPException(status_code=500, detail=f"Encryption failed: {e}")


@app.get("/api/transfers")
def list_transfers(recipient_id: Optional[str] = Query(None)):
    if recipient_id:
        return get_transfers_for_recipient(recipient_id)
    return get_all_transfers()


@app.get("/api/transfers/{package_id}")
def get_transfer_by_id(package_id: str):
    transfer = get_transfer_package(package_id)
    if not transfer:
        raise HTTPException(status_code=404, detail="Transfer package not found")
    return _package_preview(transfer["package_data"])


@app.post("/api/transfers/{package_id}/decrypt")
def decrypt_package_endpoint(package_id: str, active_user_id: str = Form(...), password: str = Form(...)):
    transfer = get_transfer_package(package_id)
    if not transfer:
        raise HTTPException(status_code=404, detail="Transfer package not found")

    sender = get_user(transfer["sender_id"])
    me = get_user(active_user_id)
    if not sender or not me:
        raise HTTPException(status_code=404, detail="Sender or active user not found")
    recipient_vault = _unlock(active_user_id, password)

    pkg_data = transfer["package_data"]
    try:
        t0 = time.perf_counter()
        recovered_bytes, manifest = TransferEnvelope.decrypt_and_validate_package(
            package=pkg_data,
            recipient_id=active_user_id,
            recipient_private_vault=recipient_vault,
            sender_public_keys=sender["public_keys"],
            recipient_public_keys=me["public_keys"],
            expected_profile=me["profile"],
        )
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        log_security_event(
            "TRANSFER_DECRYPTED",
            transfer["sender_id"],
            active_user_id,
            f"Package {package_id} verified & decrypted in {duration_ms} ms; plaintext digest verified",
            "VERIFIED",
        )

        # Base64 encode for client download/preview
        b64_content = base64.b64encode(recovered_bytes).decode("ascii")

        return {
            "status": "success",
            "package_id": package_id,
            "filename": manifest["file"]["filename"],
            "original_size": len(recovered_bytes),
            "sha256": manifest["file"]["sha256"],
            "mime_type": manifest["file"]["mime_type"],
            "decryption_duration_ms": duration_ms,
            "manifest": manifest,
            "file_base64": b64_content,
        }
    except (AuthenticationFailure, CryptoError) as e:
        log_security_event(
            "DECRYPTION_REJECTED",
            transfer["sender_id"],
            active_user_id,
            f"Package {package_id} rejected during validation: {e}",
            "BLOCKED",
        )
        raise HTTPException(status_code=400, detail=str(e))


ATTACK_TYPES = {
    "bit_flip", "manifest_edit", "signature_tamper", "wrong_key",
    "chunk_reorder", "kem_swap", "relabel_replay", "downgrade",
}


@app.post("/api/transfers/tamper-attack-simulation")
def simulate_attack_on_transfer(
    package_id: str = Form(...),
    attack_type: str = Form(...),
    password: str = Form(...),   # the package recipient's password
):
    """
    Live tampering demonstration: mutates a copy of a stored package in memory and
    shows that the legitimate recipient's validation pipeline rejects it.
    """
    if attack_type not in ATTACK_TYPES:
        raise HTTPException(status_code=400, detail=f"Unknown attack type '{attack_type}'")
    transfer = get_transfer_package(package_id)
    if not transfer:
        raise HTTPException(status_code=404, detail="Transfer package not found")

    sender = get_user(transfer["sender_id"])
    recipient = get_user(transfer["recipient_id"])
    recipient_id = recipient["user_id"]
    recipient_vault = _unlock(recipient_id, password)
    recipient_pub = recipient["public_keys"]
    tampered_pkg = copy.deepcopy(transfer["package_data"])
    profile = get_profile(transfer["profile"])
    mutation_description = ""
    decrypt_as_vault = recipient_vault

    if attack_type == "bit_flip":
        ct_bytes = bytearray.fromhex(tampered_pkg["chunks"][0]["ciphertext_hex"])
        ct_bytes[min(4, len(ct_bytes) - 1)] ^= 0x33
        tampered_pkg["chunks"][0]["ciphertext_hex"] = ct_bytes.hex()
        mutation_description = "Flipped bits in encrypted ciphertext chunk 0."

    elif attack_type == "manifest_edit":
        tampered_pkg["manifest"]["chunks"]["chunk_size"] += 1
        tampered_pkg["manifest"]["timestamp"] += 3600
        mutation_description = "Modified signed manifest fields (chunk size, timestamp)."

    elif attack_type == "signature_tamper":
        sig_bytes = bytearray.fromhex(tampered_pkg["signature_hex"])
        sig_bytes[0] ^= 0xFF
        sig_bytes[-1] ^= 0xFF
        tampered_pkg["signature_hex"] = sig_bytes.hex()
        mutation_description = "Corrupted sender signature bytes."

    elif attack_type == "wrong_key":
        eve_priv, _eve_pub = profile.generate_user_keys()
        decrypt_as_vault = eve_priv
        mutation_description = "Eavesdropper 'Eve' with her own freshly generated keys tries to open the recipient's package."

    elif attack_type == "chunk_reorder":
        chunks = tampered_pkg["chunks"]
        if len(chunks) >= 2:
            chunks[0], chunks[1] = chunks[1], chunks[0]
            chunks[0]["index"], chunks[1]["index"] = 0, 1
            mutation_description = "Swapped encrypted chunks 0 and 1 and relabelled their indices."
        else:
            chunks.append(copy.deepcopy(chunks[0]))
            chunks[1]["index"] = 1
            mutation_description = "Single-chunk file: injected a duplicated chunk at the end of the stream."

    elif attack_type == "kem_swap":
        _ss, attacker_ct = profile.encapsulate_to_recipient(recipient_pub)
        tampered_pkg["kem_ciphertext_hex"] = attacker_ct
        mutation_description = "Replaced the KEM ciphertext with an attacker's own encapsulation to the recipient's public key."

    elif attack_type == "relabel_replay":
        tampered_pkg["package_id"] = str(uuid.uuid4())
        mutation_description = "Replayed the package under a fresh, unsigned package ID."

    elif attack_type == "downgrade":
        weaker = "classical" if transfer["profile"] != "classical" else "post-quantum"
        tampered_pkg["manifest"]["profile"] = weaker
        mutation_description = f"Relabelled the manifest profile from '{transfer['profile']}' to '{weaker}'."

    t0 = time.perf_counter()
    try:
        TransferEnvelope.decrypt_and_validate_package(
            package=tampered_pkg,
            recipient_id=recipient_id,
            recipient_private_vault=decrypt_as_vault,
            sender_public_keys=sender["public_keys"],
            recipient_public_keys=recipient_pub,
            expected_profile=recipient["profile"],
        )
        return {
            "attack_type": attack_type,
            "mutation": mutation_description,
            "tamper_detected": False,
            "status": "SECURITY_FAILURE",
            "message": "VULNERABILITY: Attack succeeded without detection!",
        }
    except (AuthenticationFailure, CryptoError) as e:
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        log_security_event(
            "LIVE_ATTACK_BLOCKED",
            "adversary",
            recipient_id,
            f"Attack '{attack_type}' neutralized in {duration_ms} ms: {e}",
            "DEFENDED",
        )
        return {
            "attack_type": attack_type,
            "mutation": mutation_description,
            "tamper_detected": True,
            "defense_status": "DEFENDED",
            "rejection_reason": str(e),
            "exception_type": type(e).__name__,
            "verification_duration_ms": duration_ms,
        }


# ==============================================================================
# Encrypted Messaging Endpoints
# ==============================================================================

@app.post("/api/messages/send")
def send_encrypted_message(
    sender_id: str = Form(...),
    recipient_id: str = Form(...),
    profile: str = Form(...),
    message_text: str = Form(...),
    password: str = Form(...),
):
    sender = get_user(sender_id)
    recipient = get_user(recipient_id)
    if not sender or not recipient:
        raise HTTPException(status_code=404, detail="Sender or recipient not found")
    if not (sender["profile"] == recipient["profile"] == profile):
        raise HTTPException(
            status_code=400,
            detail=f"Profile mismatch: {sender_id} uses '{sender['profile']}', {recipient_id} uses "
                   f"'{recipient['profile']}', selected '{profile}'.",
        )
    if len(message_text) > 10000:
        raise HTTPException(status_code=400, detail="Message too long (max 10,000 characters)")

    sender_vault = _unlock(sender_id, password)

    try:
        t0 = time.perf_counter()
        enc_payload = MessageEnvelope.encrypt_message(
            message_text=message_text,
            sender_id=sender_id,
            sender_private_vault=sender_vault,
            sender_public_keys=sender["public_keys"],
            recipient_id=recipient_id,
            recipient_public_keys=recipient["public_keys"],
            profile_id=profile,
        )
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        store_encrypted_message(
            message_id=enc_payload["message_id"],
            sender_id=sender_id,
            recipient_id=recipient_id,
            profile=profile,
            payload=enc_payload,
        )

        return {
            "status": "success",
            "message_id": enc_payload["message_id"],
            "duration_ms": duration_ms,
            "profile": profile,
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Message encryption failed: {e}")


@app.post("/api/messages/conversation")
def get_conversation(
    user1: str = Form(...),          # the viewer
    user2: str = Form(...),          # the peer
    password: str = Form(""),        # viewer's password; without it messages stay encrypted
):
    """
    Returns the conversation between user1 and user2. Messages addressed to user1
    are decrypted only if user1's password unlocks their vault. (v1 was a GET that
    decrypted anyone's inbox for any caller.)
    """
    u1_data = get_user(user1)
    u2_data = get_user(user2)
    if not u1_data or not u2_data:
        raise HTTPException(status_code=404, detail="User not found")
    u1_vault = _unlock(user1, password) if password else None

    out = []
    for m in get_messages_between(user1, user2):
        payload = m["payload"]
        sender_id, recipient_id = m["sender_id"], m["recipient_id"]
        text_content = "[Encrypted - unlock to read]"
        verified = False
        rejected = False
        if recipient_id == user1 and u1_vault is not None:
            try:
                text_content = MessageEnvelope.decrypt_message(
                    payload=payload,
                    recipient_id=user1,
                    recipient_private_vault=u1_vault,
                    sender_public_keys=u2_data["public_keys"],
                    recipient_public_keys=u1_data["public_keys"],
                    expected_profile=u1_data["profile"],
                )
                verified = True
            except (AuthenticationFailure, CryptoError) as e:
                text_content = f"[REJECTED: {e}]"
                rejected = True
        elif sender_id == user1:
            text_content = "[Sent - encrypted to recipient; sender keeps no copy]"

        out.append({
            "message_id": m["message_id"],
            "sender_id": sender_id,
            "recipient_id": recipient_id,
            "profile": m["profile"],
            "timestamp": m["timestamp"],
            "content": text_content,
            "verified": verified,
            "rejected": rejected,
            "kem_ct_size": len(payload["kem_ciphertext_hex"]) // 2,
            "sig_size": len(payload["signature_hex"]) // 2,
        })
    return out


# ==============================================================================
# Benchmarking & Security Testing Endpoints
# ==============================================================================

@app.post("/api/benchmarks/run")
def run_benchmarks(req: BenchmarkRequest):
    size_to_file = {
        1: "test_1KB.bin",
        100: "test_100KB.bin",
        1024: "test_1MB.bin",
        10240: "test_10MB.bin",
        102400: "test_100MB.bin",
    }
    unknown_profiles = [p for p in req.profiles if p not in PROFILES]
    if unknown_profiles:
        raise HTTPException(status_code=400, detail=f"Unknown profiles: {unknown_profiles}")
    unsupported_sizes = [size for size in req.file_sizes_kb if size not in size_to_file]
    if unsupported_sizes:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported benchmark sizes in KB: {unsupported_sizes}. Supported: {sorted(size_to_file)}.",
        )
    return BenchmarkRunner.run_full_suite(
        profiles=req.profiles,
        test_files=[size_to_file[size] for size in req.file_sizes_kb],
        iterations=req.iterations,
        primitive_iterations=req.primitive_iterations,
        warmup=req.warmup,
        include_algorithms=req.include_algorithms,
        algorithm_iterations=req.algorithm_iterations,
    )


@app.post("/api/benchmarks/algorithms")
def run_algorithm_sweep(iterations: int = Form(200)):
    """Runs only the per-algorithm comparison (KEMs and signatures side by side)."""
    from backend.algorithm_comparison import run_algorithm_comparison
    if not 5 <= iterations <= 2000:
        raise HTTPException(status_code=400, detail="iterations must be between 5 and 2000")
    return run_algorithm_comparison(iterations=iterations)


@app.get("/api/benchmarks/latest")
def get_latest_benchmarks():
    res = get_latest_benchmark_result()
    if not res:
        # Quick baseline so the dashboard is never empty (small, fast workloads).
        res = BenchmarkRunner.run_full_suite(
            profiles=[p for p in ["classical", "post-quantum", "hybrid"] if p == "classical" or pq_backend_available()],
            test_files=["test_1KB.bin", "sample_transactions.csv", "sample_security_report.pdf"],
            iterations=5,
            primitive_iterations=100,
            warmup=10,
            include_algorithms=False,
        )
    return res


@app.post("/api/security/run-tests")
def run_security_test_suite(profile: str = Form("post-quantum")):
    return SecurityTester.run_all_security_tests(profile_id=profile)


@app.get("/api/security/logs")
def fetch_security_logs():
    return get_security_logs(limit=50)


# ==============================================================================
# Static Web Assets
# ==============================================================================

if STATIC_DIR.exists():
    app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")
