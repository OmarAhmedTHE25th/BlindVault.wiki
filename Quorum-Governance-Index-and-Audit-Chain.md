# Quorum Governance, Index & Audit Chain

This page details BlindVault's replay-proof offline Ed25519 2-of-3 Compliance Officer Quorum (`QuorumGate`), HMAC-authenticated metadata index (`vault_index.tsv`), and tamper-evident hash-chained audit log (`regtech_audit.log`) implemented in `include/vault/vault_index.hpp`, `src/vault/vault_index.cpp`, and `src/vault/vault_gateway.cpp`.

---

## 1. Separation of Duties: Offline Ed25519 2-of-3 Quorum

BlindVault enforces true separation of duties by ensuring the gateway host **never possesses officer private keys**:

```mermaid
sequenceDiagram
    participant Aud as Auditor / Operator
    participant GW as GatewayEngine (holds *.pub ONLY)
    participant O1 as Offline Officer 1 (*.priv)
    participant O2 as Offline Officer 2 (*.priv)

    Aud->>GW: prepare_release_challenge("Ahmed Hassan")
    GW->>GW: Mint 16B CSPRNG nonce + UTC expiry (+5 min)
    GW->>GW: Persist CHAL record under vault_index.tsv HMAC
    GW-->>Aud: Return {target_token, blob_name, wrapped_dek_hex, nonce, expires_utc}

    Aud->>O1: Deliver challenge tuple out-of-band
    O1->>O1: BlindVault officer-sign -> 64B Ed25519 sig1
    Aud->>O2: Deliver challenge tuple out-of-band
    O2->>O2: BlindVault officer-sign -> 64B Ed25519 sig2

    Aud->>GW: auditor_query(..., nonce, expires_utc, [sig1, sig2])
    GW->>GW: Verify nonce active, unconsumed, unexpired
    GW->>GW: Verify >= 2 distinct officer Ed25519 signatures via *.pub
    GW->>GW: Consume nonce single-use in vault_index.tsv
    GW->>GW: Decrypt matching BVL3 blobs, re-hydrate, log to regtech_audit.log
    GW-->>Aud: Return re-hydrated rows
```

### 1.1 Canonical Signing Payload (`build_release_payload`)
Each officer signs the exact UTF-8 byte string:
```text
officer_id|target_token|blob_name|wrapped_dek_hex|challenge_nonce_hex|expires_utc
```
- **Target binding:** A signature approved for `TOK_A` cannot be reused to unmask `TOK_B`.
- **Blob & DEK binding:** A signature approved for `blob_1.enc` cannot decrypt `blob_2.enc`.
- **Replay & expiry binding:** `challenge_nonce_hex` (16 random bytes = 32 hex chars) is single-use and `expires_utc` (`YYYY-MM-DDTHH:MM:SSZ`, default +300s) is checked against current UTC time via `is_utc_iso_expired()`.
- **Distinct officer enforcement:** `QuorumGate::verify_blob_release()` inserts verified officer IDs into a `std::unordered_set<std::string>`, preventing a single officer from submitting duplicate signatures to satisfy `threshold = 2`.

---

## 2. Authenticated Metadata Index (`vault_index.tsv`)

`MetadataIndex` maintains three canonical tables serialized in sorted deterministic order:

| Record Prefix | Columns | Purpose |
| --- | --- | --- |
| `BLOB` | `BLOB\t<blob_name>\t<wrapped_dek_hex>\t<record_count>\t<padded_bytes>\t<created_utc>` | Maps encrypted blob filename to its RFC 3394 wrapped DEK and telemetry |
| `MAP` | `MAP\t<token>\t<blob_name>` | Inverted index mapping each 128-bit token to candidate encrypted blobs |
| `CHAL` | `CHAL\t<nonce_hex>\t<target_token>\t<expires_utc>\t<0\|1>` | Tracks active and consumed single-use quorum challenges |
| `MAC` | `MAC\t<64-char-hmac-sha256-hex>` | Terminal record authenticating the entire canonical body above it |

### Integrity Guarantees
- Every save computes `kms_->hmac_index_hex(canonical_body)` (domain-separated `blindvault:index-auth:v1`) and writes atomically via `write_secret_file_0600()`.
- On load (`load_and_verify_index_unlocked`), `MetadataIndex` rejects duplicate `MAC` lines, trailing data after `MAC`, malformed column counts, or constant-time MAC mismatch (`constant_time_hex_equal`), throwing immediately before any query can proceed.

---

## 3. Hash-Chained Audit Log (`regtech_audit.log`)

Every security-relevant operation (`OFFLOAD_BATCH`, `QUORUM_DENIED`, `AUDITOR_QUERY_APPROVED`, `SHARD_RECOVERY`, `KEK_ROTATION`, etc.) is appended to `regtech_audit.log` as a 6-column TSV line:

```text
<seq>\t<utc_iso_timestamp>\t<safe_action>\t<safe_detail>\t<prev_mac>\t<entry_mac>\n
```

- **Genesis `prev_mac`:** `0000000000000000000000000000000000000000000000000000000000000000` (64 `'0'` hex chars) for `seq = 1`.
- **Per-entry MAC:**
  ```text
  body = seq + "|" + ts + "|" + safe_action + "|" + safe_detail + "|" + prev_mac
  entry_mac = kms_->hmac_audit_hex(body)   // domain-separated blindvault:audit-auth:v1
  ```
- **Verification (`verify_audit_file_internal`):** Replays the entire file from `seq = 1`, checking strictly consecutive sequence numbers, exact `prev_mac` linkage, and constant-time HMAC equality on every row. Any modification, insertion, or interior deletion causes `MetadataIndex` startup to throw `"MetadataIndex: tamper detected in regtech_audit.log hash chain!"`.

### 3.1 CWE-117 Log Injection Defense
To prevent crafted `auditor_id` or `TOK_*` inputs containing `\t`, `\r`, or `\n` from breaking the 6-column TSV layout and corrupting the audit chain:
1. **Gateway Boundary Rejection (`vault_gateway.cpp`):** `GatewayEngine::auditor_query()` and `GatewayEngine::resolve_to_token()` reject any ASCII control character (`c < 0x20 || c == 0x7f`) with `std::invalid_argument`.
2. **Audit Sink Defense-in-Depth (`vault_index.cpp`):** `sanitize_audit_field()` escapes `\t` → `\t`, `\n` → `\n`, `\r` → `\r`, and any other control byte → `\xHH` *before* computing `entry_mac` and writing to `regtech_audit.log`.
