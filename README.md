# QuantumShield: A Hybrid Post-Quantum Secure File-Sharing and Messaging Platform

[![NIST Standards](https://img.shields.io/badge/NIST-FIPS%20203%20%7C%20FIPS%20204-00f2fe?style=flat-square)](https://csrc.nist.gov/pubs/fips/203/final)
[![Hybrid KEM](https://img.shields.io/badge/Hybrid%20KEM-RFC%209180%20%2F%20IETF-8b5cf6?style=flat-square)](https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/)
[![Symmetric AEAD](https://img.shields.io/badge/AEAD-AES--256--GCM%20%7C%20HKDF--SHA--256-10b981?style=flat-square)](https://csrc.nist.gov/pubs/sp/800/38/d/final)
[![Security Status](https://img.shields.io/badge/Security%20Tests-13%20attack%20tests-brightgreen?style=flat-square)](#security-validation-matrix)

---

## 1. Executive Summary & Project Abstract

Modern internet communication and secure storage protocols rely on public-key cryptographic mechanisms such as RSA and Elliptic-Curve Cryptography (ECC, ECDH, ECDSA). These mechanisms are vulnerable to polynomial-time cryptanalysis by cryptanalytically relevant quantum computers via Shor's Algorithm. This creates an immediate, severe confidentiality risk termed **Harvest Now, Decrypt Later (HNDL)**, where adversaries intercept and store encrypted data today to decrypt it once scalable quantum computers emerge.

**QuantumShield** is an applied cryptographic systems platform that implements and evaluates an end-to-end secure file-sharing and messaging prototype. It integrates standardized post-quantum cryptographic primitives with classical algorithms in a **reviewed classical–post-quantum hybrid architecture**:

1. **ML-KEM-768** (*NIST FIPS 203*): Module-Lattice-Based Key-Encapsulation Mechanism (Security Category 3).
2. **ML-DSA-65** (*NIST FIPS 204*): Module-Lattice-Based Digital Signature Algorithm for sender authentication; the hybrid suite uses a **composite Ed25519 + ML-DSA-65** signature (both must verify).
3. **Hybrid KEM Combiner** (*X-Wing style; NIST SP 800-227*): couples classical **X25519** with **ML-KEM-768** via HKDF-SHA-256, binding both ciphertexts **and the recipient's X25519 public key**.
4. **AES-256-GCM** (*NIST SP 800-38D*): Authenticated chunked encryption with unique per-chunk nonces and anti-reordering Additional Authenticated Data (AAD).
5. **HKDF-SHA-256** (*RFC 5869*): Context-bound subkey derivation preventing cross-protocol key reuse.

It runs in two modes: a **web demo** (keys sealed with the user's password on the server) and a true **end-to-end client app** (`client/qs_client.py`) where keys are generated, stored, and used only on the user's machine and the server sees nothing but public keys and ciphertext. Packages travel in a compact binary format (QSPK). The platform provides a signed cryptographic envelope with encrypted file metadata, a ciphertext-only store-and-forward service, a live adversarial mutation studio, and an automated benchmarking engine comparing **Classical**, **Post-Quantum**, and **Hybrid** configurations on identical workloads.

---

## 2. Cryptographic Architecture & Standards Conformance

```
+----------------------------------------------------------------------------------------------------+
|                                      SENDER CLIENT                                               |
|                                                                                                    |
|  [Plaintext File] --------> [AES-256-GCM Chunking] --------> [Ciphertext Chunks]                   |
|         |                     ^                                      |                             |
|    (Compute Hash)             | (Unique DEK)                         |                             |
|         v                     |                                      |                             |
|   [File Digest]      [HKDF-SHA-256 Wrap]                             |                             |
|         |                     ^                                      |                             |
|         v                     | (Shared Secret)                      |                             |
|  [Build Manifest]    [Hybrid KEM Encapsulate]                        |                             |
|         |               (X25519 + ML-KEM)                            |                             |
|         v                     |                                      |                             |
|   [ML-DSA Sign]               v                                      v                             |
|         |              [KEM Ciphertext]                     [Encrypted Chunks]                     |
|         +---------------------+--------------------------------------+                             |
|                               |                                                                    |
|                               v                                                                    |
|                   [Encrypted Transfer Package]                                                     |
+-------------------------------+--------------------------------------------------------------------+
                                | (HTTP REST API; use a TLS reverse proxy for deployment)
                                v
+----------------------------------------------------------------------------------------------------+
|                                 TRANSFER SERVER (ciphertext store)                                 |
|   - Stores & forwards encrypted transfer packages and public key fingerprints                      |
|   - Stores only ciphertext and password-sealed key vaults (see section 11 for limitations)        |
|   - Replay detection on the signed transfer ID & audit trail logging                              |
+-------------------------------+--------------------------------------------------------------------+
                                | (HTTP REST API; use a TLS reverse proxy for deployment)
                                v
+----------------------------------------------------------------------------------------------------+
|                                     RECIPIENT CLIENT                                               |
|                                                                                                    |
|  1. Policy: protocol version, package ID == signed transfer ID, recipient, expected suite         |
|     (anti-downgrade), key fingerprints (key-substitution detection), timestamp freshness           |
|  2. Verify sender signature over the canonical manifest                                            |
|  3. Check signed SHA-256 bindings of KEM ciphertext, wrapped DEK, encrypted header, chunk stream   |
|  4. Decapsulate KEM ciphertext, re-derive KEK via HKDF-SHA-256 context binding                     |
|  5. Unwrap & authenticate DEK; derive chunk-key and header-key subkeys                             |
|  6. Decrypt encrypted header (filename, MIME, size, plaintext digest)                              |
|  7. Decrypt & authenticate every chunk (index/count/final-flag bound in AAD), verify digest        |
+----------------------------------------------------------------------------------------------------+
```

### Mathematical Formulation of the Hybrid KEM Combiner

Following NIST SP 800-227 and the X-Wing construction (Barbosa et al., 2024):

$$\text{Recipient Public Key: } pk_{\text{hybrid}} = pk_{\text{X25519}} \,\|\, pk_{\text{ML-KEM-768}}$$

**Sender Encapsulation:**
1. Generate ephemeral classical keypair: $(sk_{\text{eph}}, pk_{\text{eph}}) \leftarrow \text{X25519.KeyGen}()$
2. Compute classical shared secret: $ss_{\text{classical}} = \text{X25519}(sk_{\text{eph}}, pk_{\text{X25519}})$
3. Encapsulate post-quantum shared secret: $(ss_{\text{pq}}, ct_{\text{ML-KEM}}) \leftarrow \text{ML-KEM-768.Encaps}(pk_{\text{ML-KEM-768}})$
4. Form composite ciphertext: $ct_{\text{hybrid}} = pk_{\text{eph}} \,\|\, ct_{\text{ML-KEM}}$
5. Derive hybrid shared secret (v1.1, X-Wing style: the recipient's X25519 key is bound into the KDF):
$$ss_{\text{hybrid}} = \text{HKDF-SHA-256}\Big(\text{IKM} = ss_{\text{pq}} \,\|\, ss_{\text{classical}}, \, \text{Salt} = S_{\text{domain}}, \, \text{Info} = I_{\text{context}} \,\|\, pk_{\text{eph}} \,\|\, pk_{\text{X25519}} \,\|\, ct_{\text{ML-KEM}}, \, L = 32\Big)$$

**Security Property:** The combined secret $ss_{\text{hybrid}}$ is indistinguishable from a random string in the random oracle model as long as **at least one** of the underlying problems (Diffie-Hellman on Curve25519 or Module Learning With Errors on lattices) remains computationally intractable.

---

## 3. Cryptographic Profiles Matrix

| Parameter / Layer | Classical Baseline | Post-Quantum Suite | Classical–PQ Hybrid Suite |
|---|---|---|---|
| **Key Establishment** | X25519 (ECDH) | ML-KEM-768 (*FIPS 203*) | Hybrid (X25519 + ML-KEM-768) |
| **Authentication** | Ed25519 (*RFC 8032*) | ML-DSA-65 (*FIPS 204*) | Composite Ed25519 + ML-DSA-65 (both must verify) |
| **Symmetric AEAD** | AES-256-GCM (*SP 800-38D*) | AES-256-GCM (*SP 800-38D*) | AES-256-GCM (*SP 800-38D*) |
| **Key Derivation** | HKDF-SHA-256 (*RFC 5869*) | HKDF-SHA-256 (*RFC 5869*) | HKDF-SHA-256 (*RFC 5869*) |
| **Public Key Size** | 32 B + 32 B = 64 B | 1,184 B + 1,952 B = 3,136 B | 1,216 B + 1,984 B = 3,200 B |
| **KEM Ciphertext Size** | 32 B | 1,088 B | 1,120 B (32 B + 1,088 B) |
| **Signature Size** | 64 B | 3,309 B | 3,373 B (64 B + 3,309 B) |
| **Quantum Resistance** | Broken by Shor's Algo | Category 3 Quantum Safe | Dual-Hardness Guaranteed |

---

## 4. Threat Model & Security Validation Matrix

**Adversary:** controls the network and the stored packages (can read, modify, drop, reorder, replay), can steal the database file, can run its own identities, and can obtain any public key and any signed package. **Out of scope / limitations:** see section 11.

The suite (`backend/security_tester.py`, button in the Attack Studio, `POST /api/security/run-tests`) performs each attack and passes only when it is rejected. Results are produced at runtime for the selected profile.

| Test ID | Attack | Defence that rejects it |
|---|---|---|
| **SEC-01** | Bit-flip in an encrypted chunk | Signed chunk-stream digest; AES-GCM tag |
| **SEC-02** | Edit signed manifest fields | Signature over canonical manifest |
| **SEC-03** | Corrupt the signature | Signature verification (both halves for composite) |
| **SEC-04** | Eve opens bob's package with her own key | KEM: wrong KEK, DEK unwrap fails |
| **SEC-05** | Replay, also under a fresh package ID | Server de-dup on **signed** transfer ID; recipient checks ID |
| **SEC-06** | Drop the final chunk | Signed chunk count / stream digest |
| **SEC-07** | Swap chunks and relabel indices | Stream digest; index-bound AAD |
| **SEC-08** | Replace the KEM ciphertext | Signed KEM-ciphertext binding (and DEK unwrap) |
| **SEC-09** | **Message forgery by ciphertext swap** (worked in v1.0) | Message signature covers KEM ciphertext + ciphertext |
| **SEC-10** | Relabel to a weaker suite | Signed profile + recipient suite policy |
| **SEC-11** | Key directory substitutes a public key | Fingerprints in signed manifest (detection only) |
| **SEC-12** | Steal the database to get private keys | Password-sealed vaults (scrypt + AES-256-GCM, user-ID bound) |
| **SEC-13** | Flip a bit in the KEM ciphertext | Unrelated shared secret (implicit rejection / combiner) |

The live Attack Studio additionally lets you run 8 of these against your own stored packages.

---

## 5. Performance Evaluation & Benchmarking Dataset

Benchmark results are generated at runtime for the current host; no fallback or placeholder numbers are displayed.

**Methodology (v1.1):** untimed warm-up iterations; garbage collector paused during each timed call; each primitive timed in isolation against a fixed key pair (key generation never leaks into encapsulation); 300 primitive iterations and 10 file-workload iterations by default; results reported as median with a distribution-free 95% confidence interval, plus mean, std, p5/p95, min/max. File workloads report cryptographic time **separately** from JSON/hex serialisation, and report both the actual wire size and the binary-equivalent size, because the hex-in-JSON wire format alone doubles the package size.

### Reproducing the benchmark

```bash
curl -X POST http://127.0.0.1:8000/api/benchmarks/run \
  -H 'Content-Type: application/json' \
  -d '{"profiles":["classical","post-quantum","hybrid"],"file_sizes_kb":[1024,10240],"iterations":10,"primitive_iterations":300,"warmup":20}'
```

Add `102400` to `file_sizes_kb` for the 100 MB workload (slow). Supported sizes: 1, 100, 1024, 10240, 102400 KB.

---

## 6. End-to-End Client App (v1.2)

The web UI is convenient for demos, but there the server performs the cryptography. The client app removes that trust:

| Step | Where it happens |
|---|---|
| Key generation | Your machine |
| Private-key storage | Your machine (`~/.quantumshield/<user>.vault.json`, sealed with scrypt + AES-256-GCM) |
| Encrypt + sign / verify + decrypt | Your machine (same envelope code as the server) |
| What the server receives | Public keys, a proof-of-possession signature, QSPK ciphertext packages |
| Contact keys | **Trust-on-first-use pinning**: if the server later hands out a different key for a contact, the client refuses to continue |

```bash
# with the server running (python run.py), from the project root:
python client/qs_client.py register carol --name "Carol" --profile hybrid
python client/qs_client.py register dave  --name "Dave"  --profile hybrid
python client/qs_client.py send carol --to dave path/to/report.pdf
python client/qs_client.py inbox dave
python client/qs_client.py receive dave <package_id> --out received
python client/qs_client.py msg carol --to dave "hello"
python client/qs_client.py read dave
python client/qs_client.py fingerprint carol --peer dave
```

Client identities appear in the Key Registry as **End-to-end (client app)**. Web and client identities with the same suite can exchange files in both directions.

Server-side guarantees for uploads (no private keys needed): strict QSPK parsing, sender signature, every ciphertext binding, replay de-duplication on the signed transfer ID. Registration requires a signature with the key being registered, so nobody can register a key pair they do not hold.

## 7. Binary Wire Format (QSPK)

v1.1 sent packages as JSON with hex strings, doubling every ciphertext. QSPK (`backend/crypto/wire.py`) stores the same fields as length-prefixed raw bytes: magic `QSPK`, format version, canonical signed manifest, signature, KEM ciphertext, wrapped DEK, encrypted header, chunks. The chunk index and package ID are implied by position and by the signed manifest, so they cannot be relabelled on the wire. The parser rejects bad magic, unknown versions, truncation, oversize fields and trailing bytes before any cryptography runs.

Measured on a test machine: a 10 MB file is **10.01 MB** as QSPK (+0.1%) vs **20.03 MB** as JSON+hex (+100%), and packing is about 3x faster. The Benchmarking tab shows this comparison for your machine.

## 8. Algorithm Comparison

`backend/algorithm_comparison.py` (button in the Benchmarking tab, or `POST /api/benchmarks/algorithms`) measures, side by side: X25519, ML-KEM-512/768/1024, HQC-1/3 (KEMs) and Ed25519, ML-DSA-44/65/87, Falcon-512/1024, SLH-DSA-SHA2-128f/128s (signatures): sizes, NIST category and median timings. It shows why ML-KEM-768 + ML-DSA-65 is a good default: Category 3 security with small, fast operations, while HQC is about 100x slower with 4-8x larger ciphertexts, Falcon has slow key generation, and SLH-DSA has very large signatures or very slow signing.

**Benchmark on a Release build of liboqs.** On Windows, `liboqs-python` builds liboqs in *Debug* mode by default, which makes every post-quantum algorithm look several times slower than it is. Rebuild in Release before collecting numbers for a report:

```powershell
cd $env:TEMP
git clone --depth 1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs
Remove-Item -Recurse -Force $HOME\_oqs
cmake -S liboqs -B liboqs\build -DBUILD_SHARED_LIBS=ON -DCMAKE_INSTALL_PREFIX=$HOME\_oqs
cmake --build liboqs\build --config Release --parallel
cmake --install liboqs\build --config Release
```

## 9. Project Structure

```
Project/
├── backend/
│   ├── app.py                 # FastAPI REST API & Static Web Server
│   ├── crypto/
│   │   ├── __init__.py
│   │   ├── primitives.py      # ML-KEM-768/1024, ML-DSA-65, X25519, Ed25519, AES-256-GCM, HKDF
│   │   ├── hybrid_combiner.py # X-Wing-style X25519 + ML-KEM-768 KDF combiner
│   │   ├── profiles.py        # Classical, Post-Quantum, and Hybrid profiles
│   │   ├── envelope.py        # Signed manifests with ciphertext bindings, encrypted header, chunked AES-GCM
│   │   ├── vault.py           # Password-sealed private-key vaults (scrypt + AES-256-GCM)
│   │   └── wire.py            # QSPK binary wire format (pack / strict unpack)
│   ├── database.py            # SQLite storage (transfers, users, messages, security audit logs)
│   ├── models.py              # Pydantic schemas
│   ├── corpus_generator.py    # Synthetic test files generator (TXT, CSV, PDF, BIN)
│   ├── benchmark_runner.py    # Performance benchmarking framework
│   ├── algorithm_comparison.py # Side-by-side sweep of 14 KEM / signature algorithms
│   ├── security_tester.py     # Automated attack suite (SEC-01 to SEC-13)
│   └── tests/
│       ├── __init__.py
│       ├── test_crypto.py     # Protocol unit tests (all profiles, tamper, regression, vault)
│       ├── test_api.py        # API integration tests against a temporary database
│       ├── test_wire.py       # Binary format: round trip, size, strict parser, tamper
│       └── test_client.py     # Client app end-to-end against a live server (incl. MITM key swap)
├── client/
│   └── qs_client.py           # End-to-end client app (local keys, TOFU pinning, QSPK upload)
├── static/
│   ├── index.html             # Single-Page Web Application
│   ├── css/
│   │   └── style.css          # Vanilla CSS design system (Dark Mode Glassmorphism)
│   └── js/
│       ├── app.js             # UI coordination, live attack execution, identity switching
│       └── charts.js          # Interactive SVG chart rendering library
├── test_corpus/               # Generated test files
├── run.py                     # Root launcher script
├── requirements.txt           # Python dependencies
└── README.md                  # Comprehensive technical documentation
```

---

## 10. Quickstart & Verification Guide

### Prerequisites
- Python 3.10+
- Git
- A working liboqs build (the `liboqs-python` binding can build it during installation)

### Installation
```bash
pip install -r requirements.txt
```

### Running the Tests
```bash
pip install httpx            # needed only for the API tests
python -m unittest discover -s backend/tests -t . -v
```

### Starting the Platform
```bash
python run.py
```
Open your browser at: **`http://127.0.0.1:8000/`**

### Live Demo Walkthrough
0. **Key Registry**: create at least two identities with the same suite and a password each (min 8 characters). Passwords are held only in the browser tab's memory; **Lock keys** forgets them.
1. **File Transfer**: pick the sender as active identity, select a recipient with the same suite, and click **Encrypt & Transfer Package** (you will be asked for the sender's password).
2. **Plaintext Recovery**: Select the recipient identity from the identity selector, open its inbox, and click **Verify & Decrypt** to inspect runtime signature and digest verification.
3. **Attack Studio**: run any of the 8 live attacks against a stored package (asks for the recipient's password, because the recipient's own validation is what rejects it), or run the full 13-test suite.
4. **Benchmarks**: Click the **Benchmarking Suite** tab to view comparative latency bar charts, artifact sizes, and throughput metrics.
5. **Messaging**: Switch to **Secure Messaging** to exchange authenticated post-quantum instant messages.

The launcher does not configure TLS certificates itself. For deployment, terminate TLS at a
properly configured reverse proxy or run Uvicorn with explicit certificate and key paths.

On first start after upgrading, an existing v1 `quantumshield.db` (which stored private keys in
plaintext) is renamed to `quantumshield_v1_backup_<time>.db` and a fresh database is created.
Delete the backup once you no longer need it.

---

## 11. Security Notes & Known Limitations

- **Web demo mode trusts the running server.** In the browser UI, encryption runs on the server, which briefly sees the password and unlocked keys during a request (vault sealing protects keys at rest only). **The client app removes this**: its keys never leave the user's machine. A browser version of the client (WebCrypto + a WASM ML-KEM/ML-DSA build) is future work.
- **No forward secrecy.** Every package is encapsulated to the recipient's long-term KEM key; compromising that key later exposes all past traffic to it. Signed, rotating prekeys (as in Signal's PQXDH) would fix this.
- **Self-certified keys.** The client app pins contact keys on first use and refuses changed keys, which stops a lying key directory *after* first contact; the very first contact still relies on comparing fingerprints out-of-band (as in Signal). The web demo only detects substitution after the fact.
- **Size leakage.** Filenames, MIME types, exact sizes and plaintext digests are encrypted, but chunk count and package size still reveal the approximate file size (padding would hide it).
- **Whole-file processing.** Files are encrypted in 64 KB chunks but held in memory as a whole; true streaming would cap memory for very large files.

See `CHANGES.md` for the full list of v1.1 changes and the vulnerabilities they fix.
