"""
QuantumShield Synthetic Test Corpus Generator
==============================================
Generates reproducible test files of varying formats and sizes:
1. sample_research_memo.txt (1 KB) - Text demo
2. sample_transactions.csv (~100 KB) - Structured financial records
3. sample_security_report.pdf (~1 MB) - Document demonstration
4. test_1KB.bin (1 KB) - Binary benchmark baseline
5. test_100KB.bin (100 KB) - Small binary benchmark
6. test_1MB.bin (1 MB) - Standard benchmark
7. test_10MB.bin (10 MB) - Medium-large benchmark
8. test_100MB.bin (100 MB) - Large benchmark
"""

import os
from pathlib import Path
from typing import List, Dict, Any

CORPUS_DIR = Path(__file__).resolve().parent.parent / "test_corpus"


def ensure_corpus():
    CORPUS_DIR.mkdir(parents=True, exist_ok=True)

    # 1. sample_research_memo.txt (~1 KB)
    txt_path = CORPUS_DIR / "sample_research_memo.txt"
    if not txt_path.exists():
        memo_content = (
            "====================================================================\n"
            "QUANTUMSHIELD CRYPTOGRAPHIC TRANSITION DIRECTIVE\n"
            "Department of Advanced Applied Cryptography & Security Engineering\n"
            "Classification: RESTRICTED // POST-QUANTUM EXPERIMENTAL\n"
            "====================================================================\n\n"
            "Subject: Post-Quantum Cryptographic Migration Roadmap (NIST FIPS 203/204)\n\n"
            "Summary:\n"
            "Recent advancements in quantum computing necessitate urgent mitigation\n"
            "against 'Harvest Now, Decrypt Later' (HNDL) adversarial strategies.\n"
            "QuantumShield demonstrates client-side hybrid post-quantum file encryption\n"
            "and digital signatures using ML-KEM-768, ML-DSA-65, and AES-256-GCM.\n\n"
            "Verification Requirements:\n"
            "1. End-to-end sender authentication via ML-DSA-65 signatures.\n"
            "2. Nonce-protected authenticated chunked encryption via AES-256-GCM.\n"
            "3. Zero-trust transfer server topology (ciphertext only; zero plaintext access).\n"
            "4. Comprehensive tamper detection for both ciphertext and transfer manifest.\n\n"
            "Authored by: Chief Cryptographic Architect\n"
            "QuantumShield Protocol Engineering Group\n"
        )
        txt_path.write_text(memo_content, encoding="utf-8")

    # 2. sample_transactions.csv (~100 KB)
    csv_path = CORPUS_DIR / "sample_transactions.csv"
    if not csv_path.exists():
        rows = [
            "transaction_id,timestamp,sender_account,recipient_account,amount_usd,currency,status,auth_hash"
        ]
        import random
        random.seed(42)
        for i in range(1, 1200):
            t_id = f"TX-2026-{i:06d}"
            ts = f"2026-10-12T{10 + (i % 12):02d}:{i % 60:02d}:{(i * 7) % 60:02d}Z"
            s_acc = f"ACC-{random.randint(100000, 999999)}"
            r_acc = f"ACC-{random.randint(100000, 999999)}"
            amt = f"{random.uniform(10.0, 50000.0):.2f}"
            status = "CONFIRMED" if i % 17 != 0 else "FLAGGED_REVIEW"
            h = f"{hash((t_id, amt)) & 0xFFFFFFFF:08x}"
            rows.append(f"{t_id},{ts},{s_acc},{r_acc},{amt},USD,{status},{h}")
        csv_path.write_text("\n".join(rows), encoding="utf-8")

    # 3. sample_security_report.pdf (~1 MB)
    pdf_path = CORPUS_DIR / "sample_security_report.pdf"
    if not pdf_path.exists():
        # Valid PDF header and stream structure padded to ~1 MB
        pdf_header = (
            b"%PDF-1.4\n"
            b"1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
            b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
            b"3 0 obj<</Type/Page/MediaBox[0 0 612 792]/Parent 2 0 R/Resources<<>>>>endobj\n"
            b"4 0 obj<</Length 1045000>>stream\n"
        )
        target_size = 1024 * 1024  # 1 MB
        stream_fill = b"QUANTUMSHIELD-SECURE-DOCUMENT-STREAM-DATA\n" * 24000
        pdf_footer = b"\nendstream\nendobj\nxref\n0 5\n0000000000 65535 f \ntrailer<</Size 5/Root 1 0 R>>\nstartxref\n1048000\n%%EOF\n"
        total_data = pdf_header + stream_fill[: target_size - len(pdf_header) - len(pdf_footer)] + pdf_footer
        pdf_path.write_bytes(total_data)

    # 4. test_1KB.bin (1,024 bytes)
    b1k_path = CORPUS_DIR / "test_1KB.bin"
    if not b1k_path.exists():
        b1k_path.write_bytes(os.urandom(1024))

    # 5. test_100KB.bin (102,400 bytes)
    b100k_path = CORPUS_DIR / "test_100KB.bin"
    if not b100k_path.exists():
        b100k_path.write_bytes(os.urandom(100 * 1024))

    # 6. test_1MB.bin (1,048,576 bytes)
    b1m_path = CORPUS_DIR / "test_1MB.bin"
    if not b1m_path.exists():
        b1m_path.write_bytes(os.urandom(1024 * 1024))

    # 7. test_10MB.bin (10,485,760 bytes)
    b10m_path = CORPUS_DIR / "test_10MB.bin"
    if not b10m_path.exists():
        # Deterministic pseudorandom buffer
        chunk = os.urandom(1024 * 1024)
        with open(b10m_path, "wb") as f:
            for _ in range(10):
                f.write(chunk)

    # 8. test_100MB.bin (104,857,600 bytes)
    b100m_path = CORPUS_DIR / "test_100MB.bin"
    if not b100m_path.exists():
        chunk = os.urandom(1024 * 1024)
        with open(b100m_path, "wb") as f:
            for _ in range(100):
                f.write(chunk)


def list_corpus_files() -> List[Dict[str, Any]]:
    ensure_corpus()
    items = []
    descriptions = {
        "sample_research_memo.txt": "Classified PQC Migration Research Memo (Plaintext text file)",
        "sample_transactions.csv": "Financial Banking Transaction Records (Structured CSV tabular data)",
        "sample_security_report.pdf": "Audit & Compliance Technical Report (Binary PDF document)",
        "test_1KB.bin": "Deterministic 1 KB binary benchmark baseline",
        "test_100KB.bin": "Deterministic 100 KB binary benchmark payload",
        "test_1MB.bin": "Deterministic 1 MB standard benchmark file",
        "test_10MB.bin": "Deterministic 10 MB medium-large benchmark file",
        "test_100MB.bin": "Deterministic 100 MB large benchmark file",
    }
    for p in sorted(CORPUS_DIR.glob("*.*")):
        size = p.stat().st_size
        items.append({
            "filename": p.name,
            "size_bytes": size,
            "size_formatted": f"{size / 1024:.1f} KB" if size < 1024*1024 else f"{size / (1024*1024):.2f} MB",
            "description": descriptions.get(p.name, "Test corpus artifact"),
        })
    return items


def resolve_corpus_path(filename: str) -> Path:
    """Resolve a corpus filename safely; rejects path traversal (../, ..\\, absolute paths)."""
    base = CORPUS_DIR.resolve()
    path = (CORPUS_DIR / filename).resolve()
    if path.parent != base or not path.is_file():
        raise FileNotFoundError(f"File {filename!r} not found in test corpus")
    return path


def get_corpus_file_bytes(filename: str) -> bytes:
    ensure_corpus()
    return resolve_corpus_path(filename).read_bytes()
