"""
QuantumShield SQLite Database Layer
===================================
Manages persistent storage for:
- User identities, public keys, and fingerprints
- Password-sealed private-key vaults (scrypt + AES-256-GCM, see crypto/vault.py);
  no private key is ever stored in plaintext
- Encrypted file packages & transfer state
- End-to-end encrypted messages
- Security event and tamper detection audit logs
- Historical benchmark runs
"""

import sqlite3
import json
import time
from typing import Dict, Any, List, Optional
from pathlib import Path

from backend.crypto.vault import seal_vault, open_vault
from backend.crypto.wire import pack_package, unpack_package

DB_PATH = Path(__file__).resolve().parent.parent / "quantumshield.db"
SCHEMA_VERSION = "2"   # v2: sealed vaults, manifest columns, replay-safe ids


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def _is_legacy_database() -> bool:
    """True if an existing DB predates schema v2 (e.g. contains plaintext key vaults)."""
    if not DB_PATH.exists():
        return False
    conn = sqlite3.connect(str(DB_PATH))
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not tables:
            return False
        if "schema_meta" not in tables:
            return True
        row = conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
        return row is None or row[0] != SCHEMA_VERSION
    finally:
        conn.close()


def init_db():
    # A v1 database stores private keys in plaintext and packages in the old
    # protocol format. Keep it as a backup and start a clean v2 database.
    if _is_legacy_database():
        backup = DB_PATH.with_name(f"quantumshield_v1_backup_{int(time.time())}.db")
        DB_PATH.rename(backup)
        print(f"[db] Legacy v1 database moved to {backup.name}; created a fresh v2 database.")

    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    cursor.execute("INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('schema_version', ?)", (SCHEMA_VERSION,))

    # Users Table (Public Directory)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            user_id TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            profile TEXT NOT NULL,
            public_keys_json TEXT NOT NULL,
            created_at REAL NOT NULL
        )
    """)

    # Client Vaults Table: password-SEALED private keys only (never plaintext)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS client_vaults (
            user_id TEXT PRIMARY KEY,
            sealed_vault_json TEXT NOT NULL,
            updated_at REAL NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(user_id)
        )
    """)

    # Transfer Packages Table (Store & Forward ciphertext, zero plaintext)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS transfers (
            package_id TEXT PRIMARY KEY,
            sender_id TEXT NOT NULL,
            recipient_id TEXT NOT NULL,
            profile TEXT NOT NULL,
            manifest_json TEXT NOT NULL,
            package_json TEXT NOT NULL,
            package_size_bytes INTEGER NOT NULL,
            status TEXT DEFAULT 'pending',
            created_at REAL NOT NULL
        )
    """)

    # Binary QSPK packages (v1.2). New transfers are stored here; v1.1 rows keep
    # their JSON in transfers.package_json and remain readable.
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS transfer_blobs (
            package_id TEXT PRIMARY KEY,
            package_blob BLOB NOT NULL,
            FOREIGN KEY (package_id) REFERENCES transfers(package_id)
        )
    """)

    # Encrypted Messages Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            message_id TEXT PRIMARY KEY,
            sender_id TEXT NOT NULL,
            recipient_id TEXT NOT NULL,
            profile TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            timestamp REAL NOT NULL
        )
    """)

    # Security & Tamper Audit Log Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            event_type TEXT NOT NULL,
            sender_id TEXT,
            recipient_id TEXT,
            details TEXT NOT NULL,
            status TEXT NOT NULL
        )
    """)

    # Benchmark History Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS benchmark_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            results_json TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


# ==============================================================================
# User & Vault Management
# ==============================================================================

class UserExistsError(ValueError):
    pass


def create_user(
    user_id: str,
    display_name: str,
    profile: str,
    public_keys: Dict[str, Any],
    private_vault: Dict[str, Any],
    password: str,
):
    """
    Registers a NEW identity. Refuses to overwrite an existing one (v1 silently
    replaced keys, which let anyone substitute another user's public key).
    The private vault is sealed with the user's password before storage.
    """
    sealed = seal_vault(private_vault, password, user_id)
    conn = get_db_connection()
    cursor = conn.cursor()
    now = time.time()
    try:
        cursor.execute("""
            INSERT INTO users (user_id, display_name, profile, public_keys_json, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (user_id, display_name, profile, json.dumps(public_keys), now))
    except sqlite3.IntegrityError:
        conn.close()
        raise UserExistsError(f"Identity '{user_id}' already exists; keys cannot be overwritten")
    cursor.execute("""
        INSERT INTO client_vaults (user_id, sealed_vault_json, updated_at) VALUES (?, ?, ?)
    """, (user_id, json.dumps(sealed), now))
    conn.commit()
    conn.close()


def _user_row(r) -> Dict[str, Any]:
    return {
        "user_id": r["user_id"],
        "display_name": r["display_name"],
        "profile": r["profile"],
        "public_keys": json.loads(r["public_keys_json"]),
        "created_at": r["created_at"],
        # Client-managed identities keep their private keys in the client app;
        # the server has no vault for them at all.
        "client_managed": r["has_vault"] == 0,
    }


_USER_SELECT = """
    SELECT u.*, CASE WHEN v.user_id IS NULL THEN 0 ELSE 1 END AS has_vault
    FROM users u LEFT JOIN client_vaults v ON v.user_id = u.user_id
"""


def get_user(user_id: str) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    row = conn.execute(_USER_SELECT + " WHERE u.user_id = ?", (user_id,)).fetchone()
    conn.close()
    return _user_row(row) if row else None


def get_all_users() -> List[Dict[str, Any]]:
    conn = get_db_connection()
    rows = conn.execute(_USER_SELECT + " ORDER BY u.created_at ASC").fetchall()
    conn.close()
    return [_user_row(r) for r in rows]


def create_public_user(user_id: str, display_name: str, profile: str, public_keys: Dict[str, Any]):
    """Registers a client-managed identity: public keys only, no private material on the server."""
    conn = get_db_connection()
    try:
        conn.execute("""
            INSERT INTO users (user_id, display_name, profile, public_keys_json, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (user_id, display_name, profile, json.dumps(public_keys), time.time()))
        conn.commit()
    except sqlite3.IntegrityError:
        raise UserExistsError(f"Identity '{user_id}' already exists; keys cannot be overwritten")
    finally:
        conn.close()


def get_sealed_vault(user_id: str) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    row = conn.execute("SELECT sealed_vault_json FROM client_vaults WHERE user_id = ?", (user_id,)).fetchone()
    conn.close()
    return json.loads(row["sealed_vault_json"]) if row else None


def unlock_user_vault(user_id: str, password: str) -> Optional[Dict[str, Any]]:
    """Returns the decrypted private vault, None if the user has none.
    Raises AuthenticationFailure on a wrong password."""
    sealed = get_sealed_vault(user_id)
    if sealed is None:
        return None
    return open_vault(sealed, password, user_id)


# ==============================================================================
# Transfers Management
# ==============================================================================

def store_transfer_package(
    package_id: str,
    sender_id: str,
    recipient_id: str,
    profile: str,
    package_data: Dict[str, Any]
):
    """
    Store-and-forward with replay protection keyed on the SIGNED transfer_id.
    v1 keyed on the unsigned package_id, so a replayed package with a fresh
    package_id was accepted as new.
    """
    manifest = package_data.get("manifest") or {}
    signed_id = manifest.get("transfer_id")
    if not signed_id or package_id != signed_id or package_data.get("package_id") != signed_id:
        raise ValueError("Package ID does not match the signed transfer ID")

    blob = pack_package(package_data)
    conn = get_db_connection()
    cursor = conn.cursor()
    existing = cursor.execute("SELECT package_id FROM transfers WHERE package_id = ?", (signed_id,)).fetchone()
    if existing:
        conn.close()
        raise ValueError(f"Replay detected: transfer ID '{signed_id}' has already been processed")

    cursor.execute("""
        INSERT INTO transfers (package_id, sender_id, recipient_id, profile, manifest_json,
                               package_json, package_size_bytes, status, created_at)
        VALUES (?, ?, ?, ?, ?, '', ?, 'available', ?)
    """, (signed_id, sender_id, recipient_id, profile, json.dumps(manifest), len(blob), time.time()))
    cursor.execute("INSERT INTO transfer_blobs (package_id, package_blob) VALUES (?, ?)", (signed_id, blob))
    conn.commit()
    conn.close()


def delete_transfer_package(package_id: str):
    conn = get_db_connection()
    conn.execute("DELETE FROM transfer_blobs WHERE package_id = ?", (package_id,))
    conn.execute("DELETE FROM transfers WHERE package_id = ?", (package_id,))
    conn.commit()
    conn.close()


def _summary_row(r) -> Dict[str, Any]:
    # Listing never ships ciphertext: only the public manifest and sizes.
    return {
        "package_id": r["package_id"],
        "sender_id": r["sender_id"],
        "recipient_id": r["recipient_id"],
        "profile": r["profile"],
        "manifest": json.loads(r["manifest_json"]),
        "package_size_bytes": r["package_size_bytes"],
        "status": r["status"],
        "created_at": r["created_at"],
    }


_SUMMARY_COLS = "package_id, sender_id, recipient_id, profile, manifest_json, package_size_bytes, status, created_at"


def get_transfers_for_recipient(recipient_id: str) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    rows = conn.execute(
        f"SELECT {_SUMMARY_COLS} FROM transfers WHERE recipient_id = ? ORDER BY created_at DESC",
        (recipient_id,)
    ).fetchall()
    conn.close()
    return [_summary_row(r) for r in rows]


def get_all_transfers() -> List[Dict[str, Any]]:
    conn = get_db_connection()
    rows = conn.execute(f"SELECT {_SUMMARY_COLS} FROM transfers ORDER BY created_at DESC LIMIT 50").fetchall()
    conn.close()
    return [_summary_row(r) for r in rows]


def get_transfer_package(package_id: str) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM transfers WHERE package_id = ?", (package_id,)).fetchone()
    blob_row = conn.execute("SELECT package_blob FROM transfer_blobs WHERE package_id = ?", (package_id,)).fetchone()
    conn.close()
    if not row:
        return None
    out = _summary_row(row)
    out["package_data"] = (unpack_package(bytes(blob_row["package_blob"])) if blob_row
                           else json.loads(row["package_json"]))
    return out


def get_transfer_blob(package_id: str) -> Optional[bytes]:
    """The stored package in QSPK binary form (v1.1 JSON rows are converted on the fly)."""
    conn = get_db_connection()
    blob_row = conn.execute("SELECT package_blob FROM transfer_blobs WHERE package_id = ?", (package_id,)).fetchone()
    row = conn.execute("SELECT package_json FROM transfers WHERE package_id = ?", (package_id,)).fetchone()
    conn.close()
    if blob_row:
        return bytes(blob_row["package_blob"])
    if row and row["package_json"]:
        return pack_package(json.loads(row["package_json"]))
    return None


# ==============================================================================
# Encrypted Messaging
# ==============================================================================

def store_encrypted_message(
    message_id: str,
    sender_id: str,
    recipient_id: str,
    profile: str,
    payload: Dict[str, Any]
):
    manifest = payload.get("manifest") or {}
    if message_id != manifest.get("message_id") or payload.get("message_id") != message_id:
        raise ValueError("Message ID does not match the signed manifest")
    conn = get_db_connection()
    cursor = conn.cursor()
    if cursor.execute("SELECT 1 FROM messages WHERE message_id = ?", (message_id,)).fetchone():
        conn.close()
        raise ValueError(f"Replay detected: message ID '{message_id}' has already been delivered")
    cursor.execute("""
        INSERT INTO messages (message_id, sender_id, recipient_id, profile, payload_json, timestamp)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (message_id, sender_id, recipient_id, profile, json.dumps(payload), time.time()))
    conn.commit()
    conn.close()


def get_messages_for_recipient(recipient_id: str) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT * FROM messages WHERE recipient_id = ? ORDER BY timestamp ASC", (recipient_id,)
    ).fetchall()
    conn.close()
    return [
        {
            "message_id": r["message_id"],
            "sender_id": r["sender_id"],
            "recipient_id": r["recipient_id"],
            "profile": r["profile"],
            "payload": json.loads(r["payload_json"]),
            "timestamp": r["timestamp"],
        }
        for r in rows
    ]


def get_messages_between(user1: str, user2: str) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    rows = cursor.execute("""
        SELECT * FROM messages
        WHERE (sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?)
        ORDER BY timestamp ASC
    """, (user1, user2, user2, user1)).fetchall()
    conn.close()
    return [
        {
            "message_id": r["message_id"],
            "sender_id": r["sender_id"],
            "recipient_id": r["recipient_id"],
            "profile": r["profile"],
            "payload": json.loads(r["payload_json"]),
            "timestamp": r["timestamp"],
        }
        for r in rows
    ]


# ==============================================================================
# Security Audit Logs
# ==============================================================================

def log_security_event(
    event_type: str,
    sender_id: Optional[str],
    recipient_id: Optional[str],
    details: str,
    status: str
):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO security_logs (timestamp, event_type, sender_id, recipient_id, details, status)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (time.time(), event_type, sender_id, recipient_id, details, status))
    conn.commit()
    conn.close()


def get_security_logs(limit: int = 50) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    rows = cursor.execute(
        "SELECT * FROM security_logs ORDER BY timestamp DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [
        {
            "id": r["id"],
            "timestamp": r["timestamp"],
            "event_type": r["event_type"],
            "sender_id": r["sender_id"],
            "recipient_id": r["recipient_id"],
            "details": r["details"],
            "status": r["status"],
        }
        for r in rows
    ]


# ==============================================================================
# Benchmark Persistence
# ==============================================================================

def save_benchmark_result(results: Dict[str, Any]):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO benchmark_runs (timestamp, results_json)
        VALUES (?, ?)
    """, (time.time(), json.dumps(results)))
    conn.commit()
    conn.close()


def get_latest_benchmark_result() -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    row = cursor.execute("SELECT results_json FROM benchmark_runs ORDER BY timestamp DESC LIMIT 1").fetchone()
    conn.close()
    if not row:
        return None
    return json.loads(row["results_json"])
