# Erasure Sharding & S3 Backend

This page documents BlindVault's 2-of-3 XOR erasure coding (`at_rest_crypto.cpp`), pluggable shard storage interface (`include/vault/erasure_shard_backend.hpp`), and AWS SigV4 multi-bucket S3 backend (`include/vault/s3_shard_backend.hpp`, `src/vault/s3_shard_backend.cpp`).

---

## 1. 2-of-3 XOR Erasure Coding

Every 64 KiB-aligned `BVL3` `.enc` ciphertext blob $C$ of length $L$ is split into three shards $(S_0, S_1, S_2)$ before cloud offload:

- Let $H = \lceil L / 2 \rceil$ (half-size).
- **$S_0$ (Data Shard 0):** Bytes $C[0 .. H-1]$ (length $H$).
- **$S_1$ (Data Shard 1):** Bytes $C[H .. L-1]$, zero-padded by 1 byte if $L$ is odd (length $H$).
- **$S_2$ (Parity Shard 2):** Byte-wise XOR $S_2[i] = S_0[i] \oplus S_1[i]$ for $0 \le i < H$ (length $H$).

### Reconstruction Matrix (`reconstruct_two_of_three_shards`)
Any **2 of the 3** shards reconstruct the exact original ciphertext $C$ of length `original_size`:

| Surviving Shards | Recovery Formula |
| --- | --- |
| $S_0, S_1$ | Concatenate $S_0 \mathbin{\|} S_1$, truncate to `original_size` |
| $S_0, S_2$ | Compute $S_1 = S_0 \oplus S_2$, concatenate $S_0 \mathbin{\|} S_1$, truncate to `original_size` |
| $S_1, S_2$ | Compute $S_0 = S_1 \oplus S_2$, concatenate $S_0 \mathbin{\|} S_1$, truncate to `original_size` |

**Security property:** A single compromised shard bucket reveals zero plaintext (the underlying blob is already `BVL3` AES-256-GCM ciphertext), and a single offline, corrupted, or ransomware-deleted bucket still allows 100% lossless recovery.

---

## 2. `ErasureShardBackend` Abstraction

```cpp
class ErasureShardBackend {
public:
    virtual ~ErasureShardBackend() = default;
    virtual void write_shard(const std::filesystem::path& blob_name,
                             std::size_t shard_index,
                             const std::vector<uint8_t>& shard) = 0;
    virtual std::optional<std::vector<uint8_t>> read_shard(
                             const std::filesystem::path& blob_name,
                             std::size_t shard_index) = 0;
    virtual bool head_shard(const std::filesystem::path& blob_name,
                            std::size_t shard_index) = 0;
};
```

- **`LocalErasureShardBackend`:** Stores `<state_dir>/erasure_shards/<blob_name>.shard{0,1,2}` on local disk.
- **`S3MultiBucketShardBackend`:** Distributes shard `0`, `1`, and `2` across three independent S3-compatible buckets (MinIO, AWS S3, Cloudflare R2, Ceph RGW).

---

## 3. `S3MultiBucketShardBackend` Internals

### 3.1 URL Parsing (`parse_s3_endpoint_url`)
Accepts `http://` and `https://` URLs with optional embedded credentials, IPv6 bracketed hosts, custom ports, bucket name, and optional key prefix:
```text
https://[access:secret@]host[:port]/<bucket>[/<key_prefix>]
```
Object key for shard `i`: `<blob_filename>.shard<i>`, URI-encoded per RFC 3986 (`uri_encode_path`).

### 3.2 AWS Signature Version 4 (`sign_aws_v4`)
Signs every `PUT`, `GET`, and `HEAD` request using pure OpenSSL 3 SHA-256 and HMAC-SHA256 (zero AWS SDK dependency):
1. `content_sha256_hex = SHA256(body)`
2. Canonical headers signed: `host;x-amz-content-sha256;x-amz-date`
3. Credential scope: `<YYYYMMDD>/<region>/s3/aws4_request`
4. Key schedule:
   ```text
   kDate    = HMAC("AWS4" + secret_key, date_stamp)
   kRegion  = HMAC(kDate, region)
   kService = HMAC(kRegion, "s3")
   kSigning = HMAC(kService, "aws4_request")
   sig      = hex(HMAC(kSigning, string_to_sign))
   ```

### 3.3 Async HTTP/HTTPS Transport & TLS Hostname Verification (CWE-297)
`perform_s3_request()` executes asynchronously over Boost.Asio + Boost.Beast with per-stage timeouts (`cfg.timeout_ms`, default `5000 ms`):
- For `https://` endpoints:
  - Loads system CA trust store (`ssl_ctx.set_default_verify_paths()`) plus optional custom CA (`BLINDVAULT_S3_CA_FILE`).
  - Sets `ssl::verify_peer`.
  - Sets TLS SNI via `SSL_set_tlsext_host_name(stream.native_handle(), cfg.host.c_str())`.
  - Enforces RFC 2818 server hostname / IP SAN verification via `stream.set_verify_callback(ssl::host_name_verification(cfg.host))`, rejecting CA-signed certificates issued for any other hostname.
- For `HEAD` requests, `head_parser.skip(true)` instructs Boost.Beast not to wait for a response body.
- `read_shard()` and `head_shard()` catch network/TLS failures and return `std::nullopt` / `false`, allowing `GatewayEngine` to degrade gracefully to the remaining 2 healthy shard buckets and log a `SHARD_RECOVERY` audit entry.
