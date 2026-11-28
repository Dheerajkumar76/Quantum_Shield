# QuantumShield: Security Review & Changes

## v1.2 (end-to-end client, binary wire format, algorithm comparison)

| Change | Why it matters | Verified by |
|---|---|---|
| **End-to-end client app** (`client/qs_client.py`): keys generated, sealed and used only on the user's machine; server gets public keys + ciphertext | Removes the biggest v1.1 limitation (the server performed the crypto and saw passwords/unlocked keys) | `test_client.py`: round trip, server holds no client keys, wrong recipient fails |
| **Trust-on-first-use key pinning** in the client | A lying key directory (server swapping a contact's public key) is refused after first contact | `test_key_substitution_by_server_is_detected` |
| **Proof-of-possession registration** | Nobody can register a key pair they do not hold | `test_server_rejects_forged_registration_and_tampered_upload` |
| **Server-side key-free integrity check on upload** (`TransferEnvelope.verify_without_keys`) | Tampered or unsigned packages are refused before storage; recipient still re-verifies | same test, `test_server_side_key_free_check` |
| **QSPK binary wire format** (`crypto/wire.py`), binary storage in the DB, `/download` endpoint | Package size halves (+0.1-0.6% overhead instead of +100%), ~3x faster serialisation; strict parser | `test_wire.py` (round trip, size, 6 malformed inputs, bit flips) |
| **Safe output filenames** in the client | A sender-chosen filename like `..\\..\\evil.dll` cannot write outside the output folder | `test_filename_cannot_escape_output_dir` |
| **Algorithm comparison sweep** (`algorithm_comparison.py`): 14 KEMs / signatures with sizes, NIST level, timings | Justifies the choice of ML-KEM-768 + ML-DSA-65 with measured data | Benchmarking tab, `/api/benchmarks/algorithms` |
| Web and client identities interoperate | Same protocol on both paths | `test_web_and_client_users_interoperate` |

Database: additive only (new `transfer_blobs` table); v1.1 packages remain readable. Tests: 46 (was 33).

---

# v1.1: Security Review & Changes

This file records the problems found in v1.0, how each was fixed, and how each fix is verified.
Protocol version strings changed to `QuantumShield-1.1` / `QuantumShield-Msg-1.1`; v1.0 packages are rejected.

## 1. Vulnerabilities found and fixed

| # | Severity | v1.0 problem | Fix in v1.1 | Verified by |
|---|---|---|---|---|
| V1 | **Critical** | **Message forgery.** The message signature covered only metadata (id, sender, recipient, time), not the ciphertext. Anyone with one signed alice→bob message (e.g. the server) could keep alice's signature, encapsulate a new key to bob's *public* key and swap in any text. Bob saw it as "Signed" by alice. Demonstrated with a working exploit. | Message manifest now contains SHA-256 bindings of the KEM ciphertext and of nonce‖ciphertext; recipient checks them before decrypting. | SEC-09, `TestMessageForgeryRegression` (fails if the check is removed) |
| V2 | **Critical** | **Plaintext private keys in the database** (`client_vaults.private_vault_json`). Copying `quantumshield.db` gave every user's private keys. The real v1 DB held keys for 7 users. | `crypto/vault.py`: vaults sealed with scrypt (N=2^15, r=8, p=1) + AES-256-GCM, AAD bound to the user ID. Every key-using endpoint requires the owner's password. Old DB is auto-renamed to a backup. | SEC-12, `TestVault`, `test_no_plaintext_private_keys_in_database` |
| V3 | High | **Anyone could read anyone's messages.** `GET /api/messages?user1=bob&user2=alice` decrypted bob's inbox for any caller. Likewise, decrypt endpoints needed only a user ID. | Replaced by `POST /api/messages/conversation`; messages are decrypted only with the viewer's password. | `test_messages_need_password_to_read` |
| V4 | High | **Identity overwrite / key substitution.** `POST /api/users/generate` silently replaced an existing user's keys. | Identities are create-only (HTTP 409 on reuse); user IDs validated. | `test_identity_cannot_be_overwritten` |
| V5 | High | **Path traversal.** `corpus_filename` was joined to the corpus path unchecked: `../quantumshield.db` (or `..\` on Windows) would be read, encrypted and sent. | `resolve_corpus_path` resolves the path and requires it to stay inside `test_corpus/`. | `test_path_traversal_blocked` |
| V6 | High | **Stored XSS.** Filenames, display names, log details and error messages were inserted into the page with `innerHTML` unescaped; an uploaded file named `<img src=x onerror=...>` ran script in every viewer's browser. | All dynamic values escaped; inline `onclick` with JSON removed; downloads forced to `application/octet-stream`. | UI walkthrough (headless Chrome) |
| V7 | Medium | **Replay under a new ID.** Replay protection keyed on the *unsigned* `package_id`, so a replayed package with a fresh ID was stored again. SEC-05 only tested a duplicate primary key. | Server de-duplicates on the **signed** `transfer_id`; server and recipient reject `package_id ≠ transfer_id`; message IDs checked the same way. | SEC-05 (three checks) |
| V8 | Medium | **Unsigned KEM ciphertext / wrapped DEK.** Only metadata and the chunk hash were signed. | Manifest binds the KEM ciphertext, wrapped DEK, encrypted header and the full chunk stream (nonces included, length-prefixed). | SEC-08, `test_every_mutation_rejected` |
| V9 | Medium | **Metadata leakage.** Filename, MIME type, exact size and the **plaintext SHA-256** were public, so anyone could confirm whether a package contained a known file by hashing it. | These moved into an AES-GCM encrypted header (separate HKDF subkey). Public manifest has only chunk count/size and ciphertext digest. | `TestMetadataConfidentiality`, `test_send_list_decrypt` |
| V10 | Medium | **Hybrid was only half hybrid.** The hybrid suite signed with ML-DSA-65 alone. | Composite Ed25519 + ML-DSA-65 signature over a domain-separated message; both must verify (AND-composition). | `test_composite_signature_needs_both_halves` |
| V11 | Medium | **Combiner did not bind the recipient's X25519 key.** | HKDF info now = label ‖ ephemeral pk ‖ recipient X25519 pk ‖ ML-KEM ct (X-Wing style). | `TestHybrid`, SEC-13 |
| V12 | Low | **No downgrade / profile policy.** The recipient used whatever profile the manifest named; mismatched profiles crashed with `KeyError` (HTTP 500). | Recipient enforces its own suite (`expected_profile`), checks the algorithm list, sender key profile and fingerprints. Sender and recipient profiles must match at send time. | SEC-10, `test_downgrade_policy` |
| V13 | Low | **Malformed input crashed the server** (`ValueError`/`KeyError` → 500). | All parsing errors become `CryptoError` → clean 400. | `garbage` mutation in `test_every_mutation_rejected` |
| V14 | Low | **Fake numbers on the dashboard.** Charts fell back to hard-coded values (`|| 0.12`), and the four stat cards were static text. "Verified" badge was always shown. | Only measured values are shown; badge now says "Compare out-of-band". | UI walkthrough |
| V15 | Low | **Performance bug.** `/api/transfers` returned every full package (all chunks, hex) and the UI polled it every 4 s; with a 100 MB file this is ~200 MB per poll. | Listings return the manifest and sizes only; inspector fetches a preview. | `test_send_list_decrypt` |
| V16 | Low | Benchmark "Run" button requested 30 iterations of a 100 MB file per profile (very slow / memory-heavy). | UI runs 1 MB and 10 MB; 100 MB is opt-in. | - |

## 2. Benchmark methodology changes
- Separate iteration counts (primitives 300, files 10); untimed warm-up; GC paused per timed call; `perf_counter_ns`.
- Each primitive timed in isolation against a fixed key pair (v1 measured encapsulation right after key generation each time).
- Statistics: median with distribution-free 95% CI, mean, std, p5, p95, min, max, n.
- File workloads report crypto time separately from JSON/hex serialisation, plus wire size and binary-equivalent size.
- System info records liboqs / liboqs-python versions; RSS measured after the run.

**Observations from a test run (2-core Linux VM, Python 3.13, liboqs 0.16.0)**, useful for the report:
- ML-KEM-768 encapsulation (~0.02 ms) was faster than X25519 (~0.12 ms) in this implementation.
- The hybrid KEM costs roughly the sum of both; the composite signature adds Ed25519's cost to ML-DSA's.
- For a 1 MB file, the cryptographic overhead is ~0.2-0.6% of the size, but the hex-in-JSON wire format adds ~100%, and serialisation takes about as long as encryption. **The transport format, not post-quantum cryptography, is the dominant cost.**

Re-run on your own machines for the final numbers.

## 3. Test suite
- `backend/tests/test_crypto.py`: 24 tests (all profiles, 10 tamper mutations per profile, forgery regression, policy, hybrid, vault).
- `backend/tests/test_api.py`: 9 API tests on a temporary database (passwords, overwrite, traversal, all live attacks, messaging, security suite).
- Run: `python -m unittest discover -s backend/tests -t . -v` (API tests need `pip install httpx`).
- Security suite grew from 6 to 13 attacks. A negative-control run confirmed SEC-09 **fails** when the new check is removed. SEC-08 and SEC-11 still pass in that case, because a second layer (AES-GCM unwrap failure or the signature check) also catches those attacks; their descriptions say so.

## 4. Remaining limitations (honest scope)
1. The server performs the cryptography and briefly sees passwords and unlocked keys; vault sealing protects keys **at rest** only. Next step: client-side crypto.
2. No forward secrecy (long-term KEM keys). Next step: signed, rotating prekeys as in Signal PQXDH.
   (v1.2 note: item 1 is solved for the client app; item 5 is solved by QSPK; item 3 is mitigated by TOFU pinning in the client.)
3. Public keys are self-certified; fingerprint comparison is manual.
4. Approximate file size remains visible (chunk count). Next step: padding.
5. Hex-in-JSON wire format. Next step: binary framing.
