# Transport Protocol, mTLS 1.3 & Control Plane

This page documents BlindVault's mutual-TLS 1.3 peer-to-peer transfer engine (`include/transport/`, `src/transport/`, `include/security/`, `src/security/`) and its integration with the companion [blindvault-control](https://github.com/OmarAhmedTHE25th/BlindVault-Control) signaling and encrypted relay plane.

---

## 1. Binary Wire Protocol (`include/transport/common/protocol.hpp`)

All peer-to-peer file transfers run inside a mutually authenticated TLS 1.3 stream using a fixed **47-byte `PacketHeader`** followed by variable-length metadata and chunked file bytes:

### 1.1 `PacketHeader` Layout (`47` bytes, Big-Endian)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `4` | `magic` | Protocol magic identifier |
| `4` | `1` | `version` | Wire protocol version |
| `5` | `2` | `filename_len` | UTF-8 filename length (`1 .. MAX_FILENAME_LEN`) |
| `7` | `8` | `file_size` | Exact payload size in bytes (`uint64_t`) |
| `15` | `32` | `sha256` | Expected SHA-256 digest of the file payload |

### 1.2 Transfer State Machine (`ClientNode` ↔ `ServerSession`)

```mermaid
sequenceDiagram
    participant C as ClientNode (Sender)
    participant S as ServerSession (Receiver)

    C->>S: TCP Connect + Mutual TLS 1.3 Handshake
    Note over C,S: Both sides verify peer cert SHA-256 against TrustStore
    C->>S: 47B PacketHeader + filename bytes
    S->>S: Validate header & filename (no path traversal / reserved names)
    S->>S: Reserve file_size in DiskBudget (100 MiB safety floor)
    S-->>C: ACCEPT (or REFUSE: duplicate / invalid / disk full)
    C->>S: Stream file chunks + compute streaming SHA-256
    S->>S: Write chunks to <filename>.part + compute streaming SHA-256
    S->>S: Compare computed SHA-256 == header.sha256
    S->>S: Atomic rename <filename>.part -> <filename> (or delete on HASH_MISMATCH)
    S-->>C: VERIFIED_OK (or HASH_MISMATCH)
```

---

## 2. Mutual TLS 1.3 & Fingerprint Pinning (`identity.cpp`, `trust_store.cpp`, `tls_trust.cpp`)

- **TLS 1.3 Only:** Both client and server SSL contexts call `SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION)` and `SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION)`. Any TLS 1.2 or older client/server is unconditionally rejected at handshake time.
- **Per-Node Identity (`identity.cpp`):** Each node generates a unique EC P-256 (`secp256r1`) keypair and self-signed X.509 certificate (`identity.key`, `identity.crt`), with optional AES-256-CBC private-key passphrase encryption.
- **Canonical Peer Fingerprint:** Uppercase colon-separated SHA-256 digest of the DER-encoded X.509 certificate (`XX:XX:...:XX`).
- **Trust Verdict (`tls_trust::judge_peer`):**
  - Only depth `0` (leaf certificate) is accepted; intermediate chains (`depth > 0`) return `PeerVerdict::BadCertificate`.
  - OpenSSL errors other than `X509_V_OK` or `X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT` (such as expired, revoked, or bad signature) return `PeerVerdict::BadCertificate`.
  - The leaf fingerprint must exist in `TrustStore` (`trusted_peers.txt`); otherwise returns `PeerVerdict::UnknownPeer`.
- **Resilient Early TLS Alert Draining (`client_node.cpp`):** In TLS 1.3, server-side client-certificate rejection (`unknown ca` alert) arrives asynchronously *after* the client believes the handshake succeeded. If a write fails early (e.g., `Broken pipe`), `ClientNode` drains the pending TLS alert from the socket so the operator sees `"tlsv1 alert unknown ca — The receiver may not trust you yet"` instead of a generic socket error.

---

## 3. Input Validation & Disk Exhaustion Guards

- **Cross-OS Filename Validation (`include/security/validation.hpp`):** Rejects empty names, names exceeding max length, path separators (`/` and `\`), `..` traversal, NUL/control bytes, trailing dots/spaces, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, with or without extensions — e.g., `CON.txt`). Continuously fuzzed by `fuzz/fuzz_validation.cpp`.
- **Disk Budget (`include/security/disk_budget.hpp`):** `DiskBudget` tracks in-flight reserved bytes across all concurrent `ServerSession` instances under a mutex, rejecting any upload that would drop free filesystem space below a **100 MiB safety margin** and releasing reservations automatically via RAII guards when a session completes or fails.
- **Connection Cap & Idle Timeouts (`server_node.cpp`, `server_session.cpp`):** `ServerNode::MAX_CONNECTIONS = 64` bounds concurrent sessions; silent peers are disconnected automatically by per-operation `steady_timer` deadlines.

---

## 4. Control-Plane Rendezvous & Relay (`control_client.hpp/.cpp`)

`ControlClient` and `RelayTcpBridge` connect BlindVault to [blindvault-control](https://github.com/OmarAhmedTHE25th/BlindVault-Control) for NAT traversal and encrypted relay fallback:

1. **HTTPS Server Info (`GET /api/v1/info`) & WSS Control (`WS /ws/control`):**
   - For `https://` and `wss://` endpoints, `configure_client_ssl_ctx()` enables `ssl::verify_peer` with system CAs + optional `ca_file`, sets TLS SNI, and enforces `ssl::host_name_verification(host)` (CWE-297) on every TLS stream.
   - Authenticates using ECDSA-SHA256 over a server-issued single-use 32-byte nonce (`HELLO` → `CHALLENGE` → `AUTH` → `AUTH_OK`).
2. **Ed25519-Signed UDP Endpoint Reflection (`BVST`):**
   - Sends a 20-byte UDP probe (`"BVST"` + 16B CSPRNG nonce) to the reflector port (`:3478`).
   - Verifies the response packet (`verify_udp_reflection_packet`): exact length (`99B` for IPv4, `111B` for IPv6), magic `"BVST"`, constant-time nonce match (`CRYPTO_memcmp`), and 64-byte Ed25519 signature over `[0 .. body_len-1]` using the server's base64 public key from `/api/v1/info`.
3. **Opaque Binary Relay (`RelayTcpBridge`):**
   - Authenticates to `WS /ws/relay/{session_id}` via `Authorization: Bearer <token>` header.
   - Bridges 64 KiB binary WebSocket frames directly to a localhost TCP socket (`LocalRelayProxy` on sender, `bridge_to_local_server` on receiver), preserving BlindVault's end-to-end **mutual TLS 1.3** session inside the relay tunnel so the relay server sees only opaque ciphertext.
