# System Architecture Deep Dive

This page details BlindVault's build-time module decomposition, runtime threading model, end-to-end ingestion and audit query pipelines, and persistent state directory layout.

---

## 1. Library & Target Decomposition (`CMakeLists.txt`)

All core cryptographic, vault, security, and transport logic is compiled once into a single static library, **`blindvault_core`**, which is linked by every executable target:

```mermaid
graph TD
    Core["blindvault_core (Static C++20 Library)<br/>src/security/* • src/transport/* • src/vault/*"]
    Core --> CLI["BlindVault (CLI Binary)<br/>src/main.cpp"]
    Core --> GUI["BlindVault_GUI (Optional Qt 6 App)<br/>gui/main_gui.cpp • main_window • network_bridge"]
    Core --> Tests["unit_tests (GoogleTest)<br/>tests/test_*.cpp"]
    Core --> Fuzz["fuzz_validation (Clang libFuzzer)<br/>fuzz/fuzz_validation.cpp"]
    Core --> Bench["bench_vault (Google Benchmark)<br/>benchmarks/bench_vault.cpp"]
```

### Internal Subsystem Layers

| Layer | Headers (`include/`) | Sources (`src/`) | External Dependencies |
| --- | --- | --- | --- |
| **At-Rest Crypto** | `vault/at_rest_crypto.hpp` | `vault/at_rest_crypto.cpp` | OpenSSL 3 (`libcrypto`), POSIX/Win32 OS I/O |
| **KMS / PKCS#11 HSM** | `vault/kms_provider.hpp` | `vault/kms_provider.cpp` | OpenSSL 3, `dlopen` (`${CMAKE_DL_LIBS}`) on POSIX |
| **Tokenizer & CSV Parser** | `vault/tokenizer.hpp` | `vault/tokenizer.cpp` | OpenSSL 3, `at_rest_crypto`, `kms_provider` |
| **Index, Audit & Quorum** | `vault/vault_index.hpp` | `vault/vault_index.cpp` | OpenSSL 3 (Ed25519, HMAC), `at_rest_crypto`, `kms_provider` |
| **Erasure Sharding & S3** | `vault/erasure_shard_backend.hpp`, `vault/s3_shard_backend.hpp` | `vault/s3_shard_backend.cpp` | Boost.Asio, Boost.Beast, OpenSSL 3 |
| **Gateway Orchestrator** | `vault/vault_gateway.hpp` | `vault/vault_gateway.cpp` | All vault modules above |
| **Security & Validation** | `security/identity.hpp`, `trust_store.hpp`, `tls_trust.hpp`, `validation.hpp`, `disk_budget.hpp`, `cli_identity.hpp` | `security/identity.cpp`, `tls_trust.cpp`, `trust_store.cpp` | OpenSSL 3 |
| **mTLS 1.3 Transport** | `transport/common/{protocol,events,file_streaming}.hpp`, `transport/client/{client_node,p2p_node}.hpp`, `transport/server/{server_node,server_session}.hpp` | `transport/client_node.cpp`, `server_node.cpp`, `server_session.cpp` | Boost.Asio, OpenSSL 3 |
| **Control Plane Client** | `transport/control/control_client.hpp` | `transport/control/control_client.cpp` | Boost.Asio, Boost.Beast, Boost.JSON (header-only), OpenSSL 3 |

---

## 2. End-to-End Pipelines

### 2.1 Bank Egress Offload Pipeline (`GatewayEngine::prepare_encrypted_offload`)

```mermaid
sequenceDiagram
    participant CSV as Raw CSV File
    participant Pipe as Bvl3PipeBuf (O(1) RAM)
    participant Tok as TokenVault + CsvStreamParser
    participant AEAD as encrypt_stream_bvl3
    participant KMS as KeyManagementProvider
    participant Idx as MetadataIndex
    participant Shard as ErasureShardBackend

    CSV->>Tok: Stream chunks (RFC 4180 state machine)
    Tok->>Tok: Validate 8 columns, tokenize PII (128-bit HMAC), redact IP
    Tok->>Pipe: Emit sanitized CSV row into 64 KiB buffer
    Pipe->>AEAD: Flush 65,516B plaintext payload per frame
    AEAD->>AEAD: Pad with CSPRNG to 65,520B + AES-256-GCM (AAD = blob|idx|final)
    AEAD-->>CSV: Write BVL3 .enc blob to egress_staging/
    Tok->>Tok: Flush vault_tokens.enc (BVTK, atomic 0600 / DACL)
    KMS->>KMS: Wrap 32B DEK via RFC 3394 (40B wrapped_dek_hex)
    AEAD->>Shard: Split .enc into 3 XOR shards (S0, S1, S2 = S0 ^ S1)
    Idx->>Idx: Record BLOB + MAP entries, HMAC vault_index.tsv, append regtech_audit.log
```

**Memory invariant:** Neither the raw CSV nor the tokenized CSV is buffered completely in RAM. `TokenVault::sanitize_csv_stream()` writes each row into a custom `std::streambuf` bridge that feeds `encrypt_stream_bvl3()` in 64 KiB chunks. Total working memory is `O(1)` with respect to file size, bounded by `CsvParserLimits::max_record_bytes` (default `1 MiB`) plus one 64 KiB encryption frame.

### 2.2 Quorum-Gated Auditor Query Pipeline (`GatewayEngine::auditor_query`)

1. **Input Sanitization:** Rejects ASCII control characters (`< 0x20` or `0x7f`) in `auditor_id` and `TOK_*` identifiers (`std::invalid_argument`) before any audit write occurs.
2. **Officer Key Reload & Threshold Check:** Reloads `*.pub` from `<state_dir>/officers/` and ensures at least `quorum_threshold` (default `2`) officers are registered.
3. **Challenge Validation:** Verifies `challenge_nonce_hex` exists in `MetadataIndex`, matches `target_token`, matches `expires_utc`, is not expired, and has not been consumed.
4. **Candidate Blob Lookup:** Queries `MetadataIndex::find_candidate_blobs(token)` (`O(1)` map lookup).
5. **Ed25519 Quorum Verification:** Calls `QuorumGate::verify_blob_release()` for each candidate blob; requires ≥ 2 distinct valid officer Ed25519 signatures over the canonical release payload.
6. **Single-Use Challenge Consumption:** Marks the challenge consumed in `vault_index.tsv` (persisted atomically under HMAC).
7. **Stream Decryption + Automatic 2-of-3 Shard Failover:**
   - Unwraps the blob's DEK via `kms_->unwrap_dek()` into a move-only `SecretKey`.
   - Attempts streaming decryption (`decrypt_and_filter_blob_stream`) from the primary cloud `.enc` blob.
   - If the primary blob is missing or fails GCM tag verification, automatically fetches any 2 surviving shards from `shard_backend_` (local or 3x S3 buckets), reconstructs the exact `.enc` ciphertext via XOR parity, verifies GCM tags, and logs a `SHARD_RECOVERY` audit event.
8. **Exact-Column Filtering & Re-Hydration:** Parses decrypted tokenized rows via `CsvStreamParser`, matches exact token equality on columns `2` (customer), `3` (national ID), or `4` (IBAN), re-hydrates matching rows via `TokenVault::detokenize()`, cleanses temporary buffers, and appends an `AUDITOR_QUERY_APPROVED` entry to `regtech_audit.log`.

---

## 3. Threading & Concurrency Model

- **`ServerNode` (`src/transport/server_node.cpp`):** Runs a Boost.Asio `io_context` accept loop enforcing `MAX_CONNECTIONS = 64` via an atomic counter. Each accepted TLS 1.3 connection spawns an asynchronous `ServerSession` (`std::enable_shared_from_this`) guarded by per-operation idle timers (`steady_timer`) and a shared mutex-protected `DiskBudget`.
- **`TokenVault` & `MetadataIndex`:** Guard internal maps and disk flushes with `std::mutex`.
- **`RelayTcpBridge::LocalRelayProxy` (`src/transport/control/control_client.cpp`):** Runs a dedicated worker `std::thread` pumping bidirectional 64 KiB binary WebSocket frames between a localhost TCP loopback socket and the remote `wss://` relay, allowing `ClientNode` / `ServerNode` to establish an unmodified end-to-end mTLS 1.3 session through NATs.
- **Qt 6 GUI (`gui/network_bridge.hpp/.cpp`):** Strictly separates the Qt UI thread from network/crypto work:
  - One Boost.Asio `io_context` thread handles mTLS 1.3 networking (`ServerNode` / `ClientNode`).
  - A `boost::asio::thread_pool` runs CPU-heavy `GatewayEngine` operations (CSV offload, quorum query, KEK rotation) serialized by `gateway_mutex_`.
  - All UI updates cross back to the Qt main thread exclusively via Qt signals (`emit ...`).

---

## 4. On-Disk State Directory Layout (`<state_dir>`)

```text
<state_dir>/
├── hsm_master.kek          # 0600 / owner-only DACL (Software KMS only; omitted when using PKCS#11 HSM)
├── vault_tokens.enc        # BVTK AES-256-GCM encrypted bidirectional token map (0600 / DACL)
├── vault_index.tsv         # HMAC-SHA256 authenticated BLOB / MAP / CHAL index (0600 / DACL)
├── regtech_audit.log       # Append-only HMAC hash-chained 6-column TSV audit log
├── officers/               # Offline Compliance Officer Ed25519 public keys ONLY (*.pub)
│   ├── CBE-Officer-1.pub
│   ├── CBE-Officer-2.pub
│   └── CBE-Officer-3.pub
├── egress_staging/         # Local staging directory for 64 KiB-aligned BVL3 .enc blobs
├── erasure_shards/         # Local 2-of-3 XOR erasure shards (*.enc.shard{0,1,2}) when S3 is not configured
├── rotation.journal        # Transient crash-recovery journal (present only during active KEK rotation)
└── .rotation_backup/       # Transient pre-rotation snapshot (removed after successful rotation commit)
```
