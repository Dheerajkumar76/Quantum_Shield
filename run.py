"""
QuantumShield Platform Launcher
===============================
Starts the QuantumShield server on http://127.0.0.1:8000
"""

import sys
import uvicorn
from pathlib import Path

# Add project root to sys.path
ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.database import init_db
from backend.corpus_generator import ensure_corpus


def main():
    print("==================================================================")
    print("  QUANTUMSHIELD: Hybrid Post-Quantum Secure File Sharing Platform")
    print("  Standards: NIST FIPS 203 (ML-KEM-768), NIST FIPS 204 (ML-DSA-65)")
    print("  Hybrid: X25519 + ML-KEM-768 (X-Wing-style combiner), Ed25519 + ML-DSA-65 composite")
    print("==================================================================")
    
    print("[1/3] Initializing SQLite database...")
    init_db()

    print("[2/3] Generating synthetic demo corpus...")
    ensure_corpus()

    print("[3/3] No demo identities created; create identities from the Key Registry...")

    print("\nStarting QuantumShield server on http://127.0.0.1:8000 ...")
    uvicorn.run("backend.app:app", host="127.0.0.1", port=8000, reload=False, log_level="info")


if __name__ == "__main__":
    main()
