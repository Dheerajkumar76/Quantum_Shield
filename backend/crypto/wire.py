"""
QuantumShield Binary Wire Format ("QSPK", format version 1)
===========================================================
v1.1 shipped packages as JSON with every byte string hex-encoded, which doubles
the size of every ciphertext. QSPK carries the same fields as raw bytes:

    magic           4 B   b"QSPK"
    format_version  1 B   0x01
    manifest        u32 length || canonical JSON bytes (exactly the signed bytes)
    signature       u32 length || bytes
    kem_ciphertext  u32 length || bytes
    wrapped_dek     12 B nonce || u32 length || bytes
    enc_header      12 B nonce || u32 length || bytes
    chunk_count     u32
    chunk[i]        12 B nonce || u32 length || bytes        (i = 0 .. count-1)

All integers are big-endian. The chunk index and "final" flag are implied by
position, and the package ID is taken from the signed manifest, so they cannot be
relabelled on the wire. The format is a pure encoding: the cryptographic checks
in envelope.py are unchanged, and pack(unpack(x)) == x.

The parser is strict: bad magic/version, truncated fields, absurd lengths and
trailing bytes are all rejected before any cryptography runs.
"""

import json
import struct
from typing import Any, Dict

from backend.crypto.primitives import CryptoError

MAGIC = b"QSPK"
FORMAT_VERSION = 1
NONCE_LEN = 12
MAX_FIELD_LEN = 64 * 1024 * 1024        # 64 MiB per field (chunks are 64 KiB by default)
MAX_CHUNKS = 1_000_000

_U32 = struct.Struct(">I")


def _canonical(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def pack_package(pkg: Dict[str, Any]) -> bytes:
    """Encode an in-memory package (hex fields) into the QSPK binary format."""
    try:
        parts = [MAGIC, bytes([FORMAT_VERSION])]

        def field(b: bytes) -> None:
            parts.append(_U32.pack(len(b)))
            parts.append(b)

        def nonce_field(nonce_hex: str, data_hex: str) -> None:
            nonce = bytes.fromhex(nonce_hex)
            if len(nonce) != NONCE_LEN:
                raise CryptoError("Nonce must be 12 bytes")
            parts.append(nonce)
            field(bytes.fromhex(data_hex))

        field(_canonical(pkg["manifest"]))
        field(bytes.fromhex(pkg["signature_hex"]))
        field(bytes.fromhex(pkg["kem_ciphertext_hex"]))
        nonce_field(pkg["wrapped_dek"]["nonce_hex"], pkg["wrapped_dek"]["ciphertext_hex"])
        nonce_field(pkg["encrypted_header"]["nonce_hex"], pkg["encrypted_header"]["ciphertext_hex"])
        chunks = pkg["chunks"]
        parts.append(_U32.pack(len(chunks)))
        for c in chunks:
            nonce_field(c["nonce_hex"], c["ciphertext_hex"])
        return b"".join(parts)
    except CryptoError:
        raise
    except (KeyError, ValueError, TypeError) as exc:
        raise CryptoError(f"Cannot encode package: {exc}") from exc


class _Reader:
    def __init__(self, data: bytes):
        self.data = memoryview(data)
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise CryptoError("Truncated QSPK package")
        out = self.data[self.pos:self.pos + n].tobytes()
        self.pos += n
        return out

    def u32(self) -> int:
        return _U32.unpack(self.take(4))[0]

    def field(self) -> bytes:
        n = self.u32()
        if n > MAX_FIELD_LEN:
            raise CryptoError("QSPK field length exceeds limit")
        return self.take(n)


def unpack_package(blob: bytes) -> Dict[str, Any]:
    """Decode a QSPK package into the in-memory (hex) representation."""
    r = _Reader(blob)
    if r.take(4) != MAGIC:
        raise CryptoError("Not a QSPK package (bad magic)")
    version = r.take(1)[0]
    if version != FORMAT_VERSION:
        raise CryptoError(f"Unsupported QSPK format version {version}")
    try:
        manifest = json.loads(r.field().decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CryptoError(f"Malformed manifest in QSPK package: {exc}") from exc
    if not isinstance(manifest, dict) or "transfer_id" not in manifest:
        raise CryptoError("QSPK manifest has no transfer_id")
    signature = r.field()
    kem_ct = r.field()
    dek_nonce = r.take(NONCE_LEN)
    wrapped_dek = r.field()
    header_nonce = r.take(NONCE_LEN)
    header_ct = r.field()
    count = r.u32()
    if count > MAX_CHUNKS:
        raise CryptoError("QSPK chunk count exceeds limit")
    chunks = []
    for idx in range(count):
        nonce = r.take(NONCE_LEN)
        ct = r.field()
        chunks.append({
            "index": idx,
            "nonce_hex": nonce.hex(),
            "ciphertext_hex": ct.hex(),
            "is_final": idx == count - 1,
        })
    if r.pos != len(r.data):
        raise CryptoError("Trailing bytes after QSPK package")
    return {
        "package_id": manifest["transfer_id"],
        "manifest": manifest,
        "signature_hex": signature.hex(),
        "kem_ciphertext_hex": kem_ct.hex(),
        "wrapped_dek": {"nonce_hex": dek_nonce.hex(), "ciphertext_hex": wrapped_dek.hex()},
        "encrypted_header": {"nonce_hex": header_nonce.hex(), "ciphertext_hex": header_ct.hex()},
        "chunks": chunks,
    }


def is_qspk(blob: bytes) -> bool:
    return blob[:4] == MAGIC
