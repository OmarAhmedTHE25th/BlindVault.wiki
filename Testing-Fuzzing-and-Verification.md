# Testing, Fuzzing & Verification

This page documents BlindVault's automated test architecture, fault-injection harnesses, memory-wipe instrumentation, end-to-end TLS testing, libFuzzer targets, and CI/CD security gates.

---

## 1. GoogleTest Suite Breakdown (`128` Tests Across `20` Suites)

Run the entire suite:

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

| Test File | Suites & Key Security Verifications |
| --- | --- |
| `tests/test_vault_core.cpp` | **`VaultCrypto`**: `BVL3`/`BVL2` round-trip, blob-swap AAD rejection, tampered ciphertext/key detection, `WriteSecretFile0600AtomicPermissionsAndDurability`, `WriteSecretFile0600SimulatedSyscallFailures`, `Bvl3AtomicFileDecryptionDeletesTempOnMidStreamFailure`, `Bvl3AtomicFileDecryptionPermissionsAndSyscallFailures`, Windows `GetNamedSecurityInfoW` owner-only DACL tests.<br>**`Tokenizer`**: RFC 4180 multi-line quotes & escaped `""`, strict 8-column rejection, `CsvStreamParserEnforcesMemoryBounds`, `Token128BitAndDeterministicCollisionResolution`, `RejectsSpoofedAndUnknownTokPrefixBypass`, `SecureStringCleansesPlaintextOnFlushException`, `StreamingCsvRowBufCleansesFullCapacityAfterLargeThenSmallRow`.<br>**`VaultHardening`**: End-to-end exact-column token search, index/audit tamper detection, crash-safe KEK rotation & rollback, 2-of-3 shard recovery, `RejectsControlCharactersInAuditorQueryAndEscapesAuditLog`.<br>**`QuorumGate`**: Offline Ed25519 signing, replay/expiry/target-binding rejection.<br>**`S3ShardBackend`**: URL parsing, SigV4 test vectors, mock multi-bucket recovery, `TlsRejectsMismatchedServerHostnameAndAcceptsMatchingIp`.<br>**`ControlClient`**: `BVST` IPv4/IPv6 Ed25519 UDP reflection verification, `TlsRejectsMismatchedServerHostname`.<br>**`VaultHsm`**: Live SoftHSMv2 PKCS#11 round-trip & non-extractable KEK check. |
| `tests/test_e2e_trust.cpp` | Live mTLS 1.3 transfers, untrusted peer rejection, dynamic trust revocation. |
| `tests/test_tls_trust.cpp` | `tls_trust::judge_peer()` depth, expiry, revocation, and allowlist verdict matrix. |
| `tests/test_trust_store.cpp` | Fingerprint normalization, persistence, duplicate detection, peer removal. |
| `tests/test_identity.cpp` | EC P-256 generation, SHA-256 fingerprint derivation, encrypted private key loading. |
| `tests/test_validation.cpp` | Cross-OS filename sanitization, traversal rejection, Windows reserved names. |
| `tests/test_protocol.cpp` | 47-byte `PacketHeader` big-endian round-trip and malformed header rejection. |
| `tests/test_disk_budget.cpp` | Concurrent reservation accounting and 100 MiB safety floor enforcement. |
| `tests/test_hashing.cpp` | Streaming SHA-256 digest correctness. |

---

## 2. Specialized Security Test Harnesses

### 2.1 POSIX Syscall Fault Injection (`vault_crypto::detail::PosixFileOps`)
`test_vault_core.cpp` injects a custom `PosixFileOps` table (`open`, `write`, `fsync`, `close`, `rename`, `unlink`) with permissive `umask(0000)` to prove:
- `open()` is called with `O_CREAT | O_EXCL | O_WRONLY` and exact mode `0600`.
- Partial writes and `EINTR` are retried without data loss.
- Exact durability ordering: `open_tmp` → `write(s)` → `fsync_file` → `close_file` → `rename` → `open_dir` → `fsync_dir` → `close_dir`.
- Simulated failures (`EACCES`, `ENOSPC`, `EIO`, `EXDEV`) never clobber the original `errno`, always unlink the temp file, and leave the existing target untouched.

### 2.2 `SecureString` Wipe Observer Hook
`vault_crypto::detail::set_secure_string_wipe_observer_for_test()` intercepts every `SecureString::cleanse()` call during tests to verify:
- Exception unwinding inside `TokenVault::flush()` triggers `OPENSSL_cleanse()` and leaves every wiped byte `0x00`.
- After processing a 2 KiB CSV row followed by a ~110-byte row in `sanitize_csv_stream()` / `rehydrate_csv_stream()`, `row_buf` wipes `>= 2048` bytes (its full `.capacity()`), not just `.size()`.

### 2.3 In-Process Ephemeral TLS PKI Harness (`create_test_tls_pki`)
Generates ephemeral EC P-256 CA and server certificates with arbitrary `SAN` extensions (`DNS:attacker.example` vs `IP:127.0.0.1`) in memory via OpenSSL 3 `X509V3_EXT_conf_nid`, proving both `S3MultiBucketShardBackend` and `ControlClient` reject CA-signed hostname mismatches while accepting matching SANs.

---

## 3. End-to-End CLI, Sanitizers, Fuzzing & CI Gates

- **End-to-End CLI (`scripts/e2e_test.sh`):** Spawns 4 isolated node identities on localhost, testing byte-identical transfers (`big.bin`, `one.txt`, `empty.txt`, `with space.bin`), duplicate/reserved filename refusal (`CON.txt`), zero leftover `.part` files, live trust revocation without server restart, TLS 1.2 refusal, `HASH_MISMATCH` cleanup, and connection-limit enforcement.
- **Sanitizers:** `cmake -S . -B build-san -G Ninja -DCMAKE_BUILD_TYPE=Debug -DP2P_SANITIZE=ON` runs the entire unit + E2E suite under **ASan + UBSan** (`-fno-sanitize-recover=undefined`).
- **libFuzzer:** `fuzz/fuzz_validation.cpp` runs 60 seconds per CI build on wire header parsing and cross-OS filename validation, uploading any crash artifact on failure.
- **Continuous Security CI:** Every PR runs GCC, Clang, ASan/UBSan, libFuzzer, SoftHSMv2 PKCS#11, `cppcheck`, **CodeQL** (`security-extended,security-and-quality`), and **OpenSSF Scorecard**.
