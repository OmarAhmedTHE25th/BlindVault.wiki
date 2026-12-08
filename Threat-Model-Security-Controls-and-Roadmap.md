# Threat Model, Security Controls & Roadmap

This page consolidates BlindVault's trust boundaries, adversary model, CWE-mapped mitigations, residual risks, and prioritized security roadmap.

---

## 1. Trust Boundaries

```mermaid
flowchart TB
    T1["Tier 1 — Air-Gapped Compliance Officers<br/>Ed25519 Private Keys (*.priv)"]
    T2["Tier 2 — On-Premise Bank Gateway Perimeter<br/>BlindVault • PKCS#11 HSM / 0600 KEK • *.pub • vault_tokens.enc • vault_index.tsv • regtech_audit.log"]
    T3["Tier 3 — Untrusted Network & Control Plane<br/>Internet • S3 Endpoints • blindvault-control (WS / UDP / Relay)"]
    T4["Tier 4 — Untrusted Cloud Storage<br/>Remote ServerNode • 3x S3 Shard Buckets (64 KiB BVL3 Ciphertext Only)"]

    T1 -.->|"Detached Ed25519 Signatures"| T2
    T2 -->|"mTLS 1.3 / HTTPS+SigV4 / WSS"| T3
    T3 -->|"Opaque Ciphertext & Shards"| T4
```

---

## 2. CWE-Mapped Security Controls

| CWE / Threat Class | Implemented Control | Key Code Location |
| --- | --- | --- |
| **CWE-297** Improper Certificate Hostname Validation | `ssl::host_name_verification(...)` + SNI + `ssl::verify_peer` on all HTTPS S3 and WSS/HTTPS `ControlClient` streams (`OSS-2026-WSRYE5FT`, `OSS-2026-35BW9ZDZ`) | `s3_shard_backend.cpp`, `control_client.cpp` |
| **CWE-295 / CWE-327** Weak TLS / MITM | Mutual TLS 1.3 only (`TLS1_3_VERSION`), EC P-256 certs, SHA-256 fingerprint pinning (`TrustStore`), Ed25519-signed `BVST` UDP packets | `identity.cpp`, `tls_trust.cpp`, `control_client.cpp` |
| **CWE-117** Improper Output Neutralization for Logs | Control-character rejection (`< 0x20` / `0x7f`) in `auditor_query()` & `resolve_to_token()` + `sanitize_audit_field()` escaping in `append_chained_audit_unlocked()` (`OSS-2026-R535M5DV`) | `vault_gateway.cpp`, `vault_index.cpp` |
| **CWE-367 / CWE-732** TOCTOU Temp-File Permissions | Atomic `open(O_CREAT\|O_EXCL\|O_WRONLY\|O_NOFOLLOW, 0600)` + `fsync` + parent dir `fsync` (POSIX); protected owner+SYSTEM DACL via `CreateFileW(CREATE_NEW)` (Windows) | `at_rest_crypto.cpp` (`write_secret_file_0600`, `decrypt_stream_to_file_atomic`) |
| **CWE-244 / CWE-226** Residual Secrets in Heap / Core Dumps | Move-only `SecretKey`, `SecretBuffer`, `SecureString` wiping full `.capacity()` via `OPENSSL_cleanse()` even on exception unwind; `RLIMIT_CORE=0` | `at_rest_crypto.hpp/.cpp`, `tokenizer.cpp` |
| **CWE-400 / CWE-770** Unbounded Memory / Disk Exhaustion | `CsvParserLimits` (`64 KiB` field / `1 MiB` record / `64` cols), `O(1)` streaming BVL3, `DiskBudget` (`100 MiB` floor), `MAX_CONNECTIONS = 64`, idle timers | `tokenizer.cpp`, `disk_budget.hpp`, `server_node.cpp` |
| **CWE-22** Path Traversal | Cross-OS strict filename validator rejecting `/`, `\`, `..`, NUL, reserved Windows names (`CON`, `NUL`, `COM1`, ...), continuously fuzzed | `validation.hpp`, `fuzz_validation.cpp` |
| **CWE-345 / CWE-294** Replay, Tampering & Blob Swapping | Per-chunk AAD (`blob_name \|\| idx \|\| is_final`), HMAC `vault_index.tsv`, hash-chained `regtech_audit.log`, single-use CSPRNG quorum nonces + UTC expiry | `at_rest_crypto.cpp`, `vault_index.cpp` |
| **CWE-330 / CWE-328** Token Collision / Prefix Spoofing | 128-bit HMAC tokens (`TOK_<32-hex>`), deterministic collision rehashing, strict grammar + `reverse_map_` membership check | `tokenizer.cpp` |
| **CWE-119 / CWE-120 / CWE-134** Memory & Binary Hardening | `P2P_HARDENING=ON`: `-Wformat -Wformat-security -fstack-protector-strong -fno-delete-null-pointer-checks`, `-Wl,-z,relro,-z,now,-z,noexecstack`, MSVC `/GS /guard:cf /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA`, ASan/UBSan CI | `CMakeLists.txt`, `.github/workflows/ci.yml` |

---

## 3. Residual Risks & Prioritized Hardening Roadmap

The full prioritized checklist is maintained in [ROADMAP.md](https://github.com/OmarAhmedTHE25th/BlindVault/blob/main/ROADMAP.md). Highest-priority items:

### P0 — Fix First
1. **Authenticate Officer Public Key Roster:** Pin authorized `*.pub` keys via HSM-stored or root-key-signed manifest (currently `*.pub` files in `<state_dir>/officers/` are trusted by filesystem write access).
2. **Rollback & Audit Truncation Detection:** Anchor index generation counter and latest audit chain tip externally (TPM/HSM monotonic counter or write-once storage) to detect state rollback or trailing audit truncation.
3. **Inter-Process Exclusive Locking:** Add OS-level exclusive lock (`flock`/`fcntl` or `LockFileEx`) on `<state_dir>/.blindvault.lock` to prevent concurrent gateway processes from racing on challenge nonces or audit sequence numbers.
4. **Versioned Length-Prefixed Quorum Payload:** Add a fixed domain-separation prefix, length-prefixed fields, and explicit `auditor_id` / purpose binding to `build_release_payload()`.

### P1 — Medium Priority
- Lock key pages in RAM (`mlock`/`VirtualLock`) and wipe intermediate KEK hex/vector load buffers.
- Verify `hsm_master.kek` file permissions (`0600` / owner-only DACL) on load.
- Replace `BLINDVAULT_PKCS11_PIN` env var with TTY prompt / `--pkcs11-pin-fd` / hardware PIN pad.
- Encrypt offline officer Ed25519 private keys at rest (passphrase-protected PKCS#8 PEM or hardware token).
- Harden receiver `.part` file creation (`O_CREAT | O_EXCL | O_NOFOLLOW`) and no-clobber final rename.
- Add overall transfer deadline / minimum throughput guard alongside idle timeout.
- Keep old KEK durably staged until all rotation re-wraps and re-signatures finish.

### P2 — Polish
- Migrate subkey derivation to RFC 5869 HKDF-SHA256 (`EVP_PKEY_HKDF`).
- Return generic challenge denial responses externally while logging exact reasons internally.
- Expand libFuzzer targets to `CsvStreamParser`, `BVL3` decrypt, `MetadataIndex`/`audit` loaders, and wire protocol parser.
- Assert explicit PIE binaries in CI and document deterministic-token frequency leakage as an explicit trade-off for exact-match searchability.
