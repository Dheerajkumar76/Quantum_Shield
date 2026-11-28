"""
QuantumShield Benchmarking Engine
=================================
Repeatable performance evaluation comparing:
1. Classical Baseline:   X25519 + Ed25519 + AES-256-GCM
2. Post-Quantum:         ML-KEM-768 + ML-DSA-65 + AES-256-GCM
3. Classical-PQ Hybrid:  Hybrid (X25519 + ML-KEM-768) + composite (Ed25519 + ML-DSA-65) + AES-256-GCM

Methodology (v1.1):
- Separate iteration counts for primitives (default 300) and file workloads (default 10).
- Untimed warm-up iterations before every measured series.
- Garbage collector disabled inside each timed region; perf_counter_ns timer.
- Every primitive is timed in isolation (encapsulation always targets the same key pair,
  so key generation cost never leaks into encapsulation numbers).
- Workloads report cryptographic time separately from serialisation, for both the v1.1
  JSON+hex wire format and the v1.2 binary QSPK format (see crypto/wire.py).
- Reported statistics: n, mean, std, median with a distribution-free 95% confidence
  interval (order-statistic method), p5 / p95, min, max.
"""

import gc
import json
import math
import platform
import statistics
import time
from typing import Any, Callable, Dict, List

import cryptography
import psutil

from backend.crypto.envelope import TransferEnvelope
from backend.crypto.wire import pack_package, unpack_package
from backend.crypto.profiles import get_profile
from backend.crypto.primitives import pq_backend_available
from backend.corpus_generator import ensure_corpus, get_corpus_file_bytes
from backend.database import save_benchmark_result


# ==============================================================================
# Statistics
# ==============================================================================

def _percentile(sorted_vals: List[float], q: float) -> float:
    """Linear-interpolated percentile, q in [0, 100]."""
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    pos = (len(sorted_vals) - 1) * q / 100.0
    lo, hi = math.floor(pos), math.ceil(pos)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (pos - lo)


def calculate_stats(values: List[float], digits: int = 4) -> Dict[str, Any]:
    if not values:
        return {"n": 0, "mean": 0.0, "median": 0.0, "p5": 0.0, "p95": 0.0, "std": 0.0,
                "min": 0.0, "max": 0.0, "median_ci95": [0.0, 0.0], "ci95_halfwidth": 0.0}
    v = sorted(values)
    n = len(v)
    median = statistics.median(v)
    # Distribution-free CI for the median: ranks n/2 -/+ 1.96*sqrt(n)/2 (normal approx. to the binomial).
    if n >= 6:
        half = 1.96 * math.sqrt(n) / 2.0
        lo_idx = max(0, int(math.floor(n / 2.0 - half)))
        hi_idx = min(n - 1, int(math.ceil(n / 2.0 + half)) - 1)
        ci = [v[lo_idx], v[hi_idx]]
    else:
        ci = [v[0], v[-1]]
    r = lambda x: round(x, digits)
    return {
        "n": n,
        "mean": r(statistics.mean(v)),
        "median": r(median),
        "std": r(statistics.stdev(v)) if n > 1 else 0.0,
        "p5": r(_percentile(v, 5)),
        "p95": r(_percentile(v, 95)),
        "min": r(v[0]),
        "max": r(v[-1]),
        "median_ci95": [r(ci[0]), r(ci[1])],
        "ci95_halfwidth": r((ci[1] - ci[0]) / 2.0),
    }


def _time_ms(fn: Callable[[], Any]) -> float:
    """Times one call with the GC paused. Returns milliseconds."""
    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        t0 = time.perf_counter_ns()
        fn()
        return (time.perf_counter_ns() - t0) / 1e6
    finally:
        if gc_was_enabled:
            gc.enable()


# ==============================================================================
# Runner
# ==============================================================================

class BenchmarkRunner:

    @classmethod
    def get_system_metadata(cls) -> Dict[str, Any]:
        proc = psutil.Process()
        meta = {
            "os": platform.platform(),
            "cpu": platform.processor() or platform.machine(),
            "cpu_cores": psutil.cpu_count(logical=True),
            "ram_total_gb": round(psutil.virtual_memory().total / (1024 ** 3), 2),
            "python_version": platform.python_version(),
            "cryptography_version": cryptography.__version__,
            "pq_backend_available": pq_backend_available(),
            "process_rss_mb": round(proc.memory_info().rss / (1024 ** 2), 2),
        }
        try:
            import oqs  # noqa: F401
            meta["liboqs_version"] = oqs.oqs_version()
            meta["liboqs_python_version"] = oqs.oqs_python_version()
        except Exception:
            pass
        return meta

    @classmethod
    def run_primitive_benchmarks(cls, profile_id: str, iterations: int = 300, warmup: int = 20) -> Dict[str, Any]:
        profile = get_profile(profile_id)
        msg = b"QuantumShield-Benchmark-Manifest-Digest-2026" * 8   # ~350 B, manifest-sized

        # Fixed key pair for encaps/decaps/sign/verify so each op is isolated.
        priv, pub = profile.generate_user_keys()
        _ss, kem_ct = profile.encapsulate_to_recipient(pub)
        sig = profile.sign_manifest(priv, msg)

        ops: Dict[str, Callable[[], Any]] = {
            "keygen": lambda: profile.generate_user_keys(),
            "encapsulation": lambda: profile.encapsulate_to_recipient(pub),
            "decapsulation": lambda: profile.decapsulate_from_ciphertext(priv, kem_ct),
            "signing": lambda: profile.sign_manifest(priv, msg),
            "verification": lambda: profile.verify_manifest(pub, msg, sig),
        }
        raw: Dict[str, List[float]] = {}
        for name, fn in ops.items():
            for _ in range(warmup):
                fn()
            raw[name] = [_time_ms(fn) for _ in range(iterations)]

        handshake = [e + d + s + v for e, d, s, v in zip(
            raw["encapsulation"], raw["decapsulation"], raw["signing"], raw["verification"])]

        kem_pk = bytes.fromhex(pub["kem_pk_hex"])
        sig_pk = bytes.fromhex(pub["sig_pk_hex"])
        return {
            "profile_id": profile_id,
            "display_name": profile.DISPLAY_NAME,
            "algorithms": {"kem": profile.KEY_EXCHANGE_ALGO, "signature": profile.SIGNATURE_ALGO},
            "iterations": iterations,
            "warmup": warmup,
            "timings_ms": {
                **{name: calculate_stats(vals) for name, vals in raw.items()},
                "asymmetric_handshake_total": calculate_stats(handshake),
            },
            "artifact_sizes_bytes": {
                "kem_public_key": len(kem_pk),
                "signature_public_key": len(sig_pk),
                "total_public_identity": len(kem_pk) + len(sig_pk),
                "kem_ciphertext": len(bytes.fromhex(kem_ct)),
                "signature": len(bytes.fromhex(sig)),
            },
        }

    @classmethod
    def run_workload_benchmarks(cls, profile_id: str, test_files: List[str],
                                iterations: int = 10, warmup: int = 1) -> List[Dict[str, Any]]:
        ensure_corpus()
        profile = get_profile(profile_id)
        alice_priv, alice_pub = profile.generate_user_keys()
        bob_priv, bob_pub = profile.generate_user_keys()
        process = psutil.Process()
        results = []

        for filename in test_files:
            data = get_corpus_file_bytes(filename)
            size = len(data)
            size_mb = size / (1024 * 1024)

            def encrypt():
                return TransferEnvelope.create_encrypted_package(
                    data, filename, "alice", alice_priv, alice_pub, "bob", bob_pub, profile_id)

            def decrypt(pkg):
                return TransferEnvelope.decrypt_and_validate_package(
                    pkg, "bob", bob_priv, alice_pub, bob_pub, profile_id)

            for _ in range(warmup):
                decrypt(encrypt())

            enc_ms, dec_ms, ser_ms, deser_ms, e2e_ms, tput = [], [], [], [], [], []
            pack_ms, unpack_ms = [], []
            binary_size = 0
            wire_size = 0
            rss_before = process.memory_info().rss
            rss_peak = rss_before
            for _ in range(iterations):
                box: Dict[str, Any] = {}
                enc_ms.append(_time_ms(lambda: box.__setitem__("pkg", encrypt())))
                ser_ms.append(_time_ms(lambda: box.__setitem__("wire", json.dumps(box["pkg"]))))
                wire_size = len(box["wire"])
                deser_ms.append(_time_ms(lambda: box.__setitem__("pkg2", json.loads(box["wire"]))))
                pack_ms.append(_time_ms(lambda: box.__setitem__("bin", pack_package(box["pkg"]))))
                binary_size = len(box["bin"])
                unpack_ms.append(_time_ms(lambda: box.__setitem__("pkg3", unpack_package(box["bin"]))))
                dec_ms.append(_time_ms(lambda: box.__setitem__("out", decrypt(box["pkg2"]))))
                if box["out"][0] != data:
                    raise RuntimeError("Benchmark round-trip mismatch")
                rss_peak = max(rss_peak, process.memory_info().rss)
                total = enc_ms[-1] + dec_ms[-1]
                e2e_ms.append(total)
                tput.append(size_mb / (total / 1000.0) if total > 0 else 0.0)
                del box

            results.append({
                "filename": filename,
                "file_size_bytes": size,
                "file_size_formatted": f"{size/1024:.1f} KB" if size < 1024 * 1024 else f"{size/(1024*1024):.2f} MB",
                "iterations": iterations,
                "package_wire_size_bytes": wire_size,
                "binary_wire_size_bytes": binary_size,
                "overhead_bytes": wire_size - size,
                "overhead_pct": round((wire_size - size) / size * 100.0, 2) if size else 0.0,
                "binary_overhead_bytes": binary_size - size,
                "binary_overhead_pct": round((binary_size - size) / size * 100.0, 3) if size else 0.0,
                "encrypt_ms": calculate_stats(enc_ms),
                "decrypt_ms": calculate_stats(dec_ms),
                "serialize_ms": calculate_stats(ser_ms),
                "deserialize_ms": calculate_stats(deser_ms),
                "binary_pack_ms": calculate_stats(pack_ms),
                "binary_unpack_ms": calculate_stats(unpack_ms),
                "e2e_ms": calculate_stats(e2e_ms),
                "throughput_mb_s": calculate_stats(tput, digits=2),
                "memory_peak_delta_mb": round(max(0, rss_peak - rss_before) / (1024 * 1024), 2),
                # kept for older dashboards
                "memory_delta_mb": round(max(0, rss_peak - rss_before) / (1024 * 1024), 2),
            })
        return results

    @classmethod
    def run_full_suite(
        cls,
        profiles: List[str] = ("classical", "post-quantum", "hybrid"),
        test_files: List[str] = ("test_1KB.bin", "sample_transactions.csv", "sample_security_report.pdf", "test_10MB.bin"),
        iterations: int = 10,
        primitive_iterations: int = 300,
        warmup: int = 20,
        include_algorithms: bool = True,
        algorithm_iterations: int = 200,
    ) -> Dict[str, Any]:
        suite = {
            "timestamp": time.time(),
            "profiles_evaluated": list(profiles),
            "iterations": iterations,
            "primitive_iterations": primitive_iterations,
            "warmup": warmup,
            "methodology": "warm-up, GC paused per timed call, isolated primitives, median with distribution-free 95% CI",
            "primitive_benchmarks": {},
            "workload_benchmarks": {},
        }
        for pid in profiles:
            suite["primitive_benchmarks"][pid] = cls.run_primitive_benchmarks(
                pid, iterations=primitive_iterations, warmup=warmup)
            suite["workload_benchmarks"][pid] = cls.run_workload_benchmarks(
                pid, test_files=list(test_files), iterations=iterations)
        if include_algorithms:
            from backend.algorithm_comparison import run_algorithm_comparison
            suite["algorithm_comparison"] = run_algorithm_comparison(iterations=algorithm_iterations)
        suite["system_info"] = cls.get_system_metadata()   # captured after the run (peak RSS)
        save_benchmark_result(suite)
        return suite
