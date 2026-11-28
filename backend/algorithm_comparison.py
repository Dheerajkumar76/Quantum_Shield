"""
QuantumShield Algorithm Comparison Sweep
========================================
Benchmarks individual KEMs and signature schemes side by side, independently of
the three application profiles, so that the choice of ML-KEM-768 / ML-DSA-65 can
be justified against the alternatives NIST standardised or selected:

KEMs:        X25519 (classical baseline), ML-KEM-512/768/1024 (FIPS 203),
             HQC-1/3 (code-based, selected by NIST in 2025 as backup KEM)
Signatures:  Ed25519 (classical baseline), ML-DSA-44/65/87 (FIPS 204),
             Falcon-512/1024 (FN-DSA, draft FIPS 206),
             SLH-DSA-SHA2-128f / 128s (FIPS 205, hash-based)

For each algorithm: key/ciphertext/signature sizes, NIST security category and
median timings with a distribution-free 95% CI. Each operation runs for at most
`iterations` repetitions or `time_budget_s` seconds (whichever comes first), so
slow schemes such as SLH-DSA-128s do not stall the sweep; the actual n is reported.
"""

import time
from typing import Any, Callable, Dict, List

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from backend.crypto.primitives import pq_backend_available

try:
    import oqs
except Exception:  # liboqs missing or failed to load
    oqs = None

# (liboqs name, display name, NIST category, standard / status, family)
KEM_ALGORITHMS = [
    ("ML-KEM-512", "ML-KEM-512", 1, "FIPS 203", "Module lattice"),
    ("ML-KEM-768", "ML-KEM-768", 3, "FIPS 203", "Module lattice"),
    ("ML-KEM-1024", "ML-KEM-1024", 5, "FIPS 203", "Module lattice"),
    ("HQC-1", "HQC-1", 1, "NIST selected (2025)", "Code-based"),
    ("HQC-3", "HQC-3", 3, "NIST selected (2025)", "Code-based"),
]
SIG_ALGORITHMS = [
    ("ML-DSA-44", "ML-DSA-44", 2, "FIPS 204", "Module lattice"),
    ("ML-DSA-65", "ML-DSA-65", 3, "FIPS 204", "Module lattice"),
    ("ML-DSA-87", "ML-DSA-87", 5, "FIPS 204", "Module lattice"),
    ("Falcon-512", "Falcon-512 (FN-DSA)", 1, "Draft FIPS 206", "NTRU lattice"),
    ("Falcon-1024", "Falcon-1024 (FN-DSA)", 5, "Draft FIPS 206", "NTRU lattice"),
    ("SLH_DSA_PURE_SHA2_128F", "SLH-DSA-SHA2-128f", 1, "FIPS 205", "Hash-based"),
    ("SLH_DSA_PURE_SHA2_128S", "SLH-DSA-SHA2-128s", 1, "FIPS 205", "Hash-based"),
]


def _measure(fn: Callable[[], Any], iterations: int, warmup: int, budget_s: float) -> List[float]:
    # Imported lazily to avoid a circular import with benchmark_runner.
    from backend.benchmark_runner import _time_ms
    for _ in range(warmup):
        fn()
    out: List[float] = []
    deadline = time.perf_counter() + budget_s
    while len(out) < iterations and (len(out) < 3 or time.perf_counter() < deadline):
        out.append(_time_ms(fn))
    return out


def _row(kind: str, name: str, category, standard: str, family: str, sizes: Dict[str, int],
         timings: Dict[str, List[float]]) -> Dict[str, Any]:
    from backend.benchmark_runner import calculate_stats
    return {
        "type": kind,
        "algorithm": name,
        "nist_category": category,
        "standard": standard,
        "family": family,
        "quantum_safe": category is not None,
        "sizes_bytes": sizes,
        "timings_ms": {op: calculate_stats(v) for op, v in timings.items()},
    }


def _bench_kem(oqs_name, display, cat, std, fam, iterations, warmup, budget):
    kem = oqs.KeyEncapsulation(oqs_name)
    pk = kem.generate_keypair()
    ct, _ss = kem.encap_secret(pk)
    sk = kem.export_secret_key()
    timings = {
        "keygen": _measure(lambda: oqs.KeyEncapsulation(oqs_name).generate_keypair(), iterations, warmup, budget),
        "encapsulate": _measure(lambda: kem.encap_secret(pk), iterations, warmup, budget),
        "decapsulate": _measure(lambda: kem.decap_secret(ct), iterations, warmup, budget),
    }
    return _row("KEM", display, cat, std, fam,
                {"public_key": len(pk), "secret_key": len(sk), "ciphertext": len(ct), "shared_secret": 32}, timings)


def _bench_sig(oqs_name, display, cat, std, fam, iterations, warmup, budget):
    signer = oqs.Signature(oqs_name)
    pk = signer.generate_keypair()
    msg = b"QuantumShield manifest " * 16
    sig = signer.sign(msg)
    verifier = oqs.Signature(oqs_name)
    timings = {
        "keygen": _measure(lambda: oqs.Signature(oqs_name).generate_keypair(), iterations, warmup, budget),
        "sign": _measure(lambda: signer.sign(msg), iterations, warmup, budget),
        "verify": _measure(lambda: verifier.verify(msg, sig, pk), iterations, warmup, budget),
    }
    return _row("Signature", display, cat, std, fam,
                {"public_key": len(pk), "secret_key": len(signer.export_secret_key()), "signature": len(sig)}, timings)


def _bench_x25519(iterations, warmup, budget):
    sk = X25519PrivateKey.generate()
    peer = X25519PrivateKey.generate().public_key()
    timings = {
        "keygen": _measure(lambda: X25519PrivateKey.generate().public_key(), iterations, warmup, budget),
        # "encapsulate" for DH-as-KEM = ephemeral keygen + DH
        "encapsulate": _measure(lambda: X25519PrivateKey.generate().exchange(peer), iterations, warmup, budget),
        "decapsulate": _measure(lambda: sk.exchange(peer), iterations, warmup, budget),
    }
    return _row("KEM", "X25519 (ECDH)", None, "RFC 7748", "Elliptic curve (not quantum-safe)",
                {"public_key": 32, "secret_key": 32, "ciphertext": 32, "shared_secret": 32}, timings)


def _bench_ed25519(iterations, warmup, budget):
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key()
    msg = b"QuantumShield manifest " * 16
    sig = sk.sign(msg)
    timings = {
        "keygen": _measure(lambda: Ed25519PrivateKey.generate().public_key(), iterations, warmup, budget),
        "sign": _measure(lambda: sk.sign(msg), iterations, warmup, budget),
        "verify": _measure(lambda: pk.verify(sig, msg), iterations, warmup, budget),
    }
    return _row("Signature", "Ed25519", None, "RFC 8032", "Elliptic curve (not quantum-safe)",
                {"public_key": 32, "secret_key": 32, "signature": 64}, timings)


def run_algorithm_comparison(iterations: int = 200, warmup: int = 10, time_budget_s: float = 2.0) -> Dict[str, Any]:
    started = time.time()
    rows: List[Dict[str, Any]] = [_bench_x25519(iterations, warmup, time_budget_s)]
    skipped: List[str] = []
    if pq_backend_available() and oqs is not None:
        enabled_kems = set(oqs.get_enabled_kem_mechanisms())
        for spec in KEM_ALGORITHMS:
            if spec[0] in enabled_kems:
                rows.append(_bench_kem(*spec, iterations, warmup, time_budget_s))
            else:
                skipped.append(spec[1])
    else:
        skipped += [s[1] for s in KEM_ALGORITHMS]

    rows.append(_bench_ed25519(iterations, warmup, time_budget_s))
    if pq_backend_available() and oqs is not None:
        enabled_sigs = set(oqs.get_enabled_sig_mechanisms())
        for spec in SIG_ALGORITHMS:
            if spec[0] in enabled_sigs:
                rows.append(_bench_sig(*spec, iterations, warmup, time_budget_s))
            else:
                skipped.append(spec[1])
    else:
        skipped += [s[1] for s in SIG_ALGORITHMS]

    return {
        "timestamp": started,
        "duration_s": round(time.time() - started, 2),
        "iterations_max": iterations,
        "time_budget_s_per_op": time_budget_s,
        "algorithms": rows,
        "skipped": skipped,
    }
