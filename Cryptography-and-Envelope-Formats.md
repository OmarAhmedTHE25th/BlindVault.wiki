# Cryptography & Envelope Formats

This page specifies the exact cryptographic primitives, binary layouts, nonce/AAD constructions, transactional decryption guarantees, and memory-cleansing invariants implemented in `include/vault/at_rest_crypto.hpp` and `src/vault/at_rest_crypto.cpp`.

---

## 1. Cryptographic Primitives (OpenSSL 3.0+)

| Purpose | Primitive / OpenSSL API | Parameters |
| --- | --- | --- |
| At-rest bulk encryption | `EVP_aes_256_gcm()` | 256-bit key (`32B`), 96-bit IV (`12B`), 128-bit auth tag (`16B`) |
| Key wrapping (KEK → DEK) | `EVP_aes_256_wrap()` / `CKM_AES_KEY_WRAP` | RFC 3394, 256-bit KEK wraps 32B DEK → 40B ciphertext (`80` hex chars) |
| HMAC authentication & KDF | `HMAC(EVP_sha256(), ...)` | 256-bit MAC (`64` hex chars), domain-separated labels |
| PII tokenization | `HMAC(EVP_sha256(), pepper, raw)` | Truncated to 128 bits (`16B` → `TOK_<32-hex>`) |
| Compliance quorum & UDP reflection | `EVP_PKEY_ED25519` | 32B public key, 64B detached signature |
| Peer identity & mTLS 1.3 | EC P-256 (`NID_X9_62_prime256v1`) + `TLS1_3_VERSION` | SHA-256 DER cert fingerprint pinning |
| CSPRNG | `RAND_bytes()` | Throws `std::runtime_error` on any return value `!= 1` |
| Constant-time comparison | `CRYPTO_memcmp()` | Used in `vault_crypto::constant_time_hex_equal()` |
| Memory zeroization | `OPENSSL_cleanse()` | Guaranteed in destructors and moves of `SecretKey`, `SecretBuffer`, `SecureString` |

---

## 2. `BVL3` Chunked Streaming AEAD Format

`BVL3` is BlindVault's primary at-rest format. It provides **traffic-analysis padding** (every frame is exactly 64 KiB) while maintaining **`O(1)` streaming memory** regardless of batch size.

### 2.1 File Header (`BVL3_HEADER_LEN = 16` bytes)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `4` | `magic` | ASCII `BVL3` (`0x42 0x56 0x4C 0x33`) |
| `4` | `12` | `base_iv` | 96-bit CSPRNG base nonce (`RAND_bytes(12)`) |

### 2.2 Encrypted Frames (`BVL3_FRAME_BYTES = 65,536` bytes each)

Every frame `i = 0, 1, 2, ...` is fixed-size:

| Plaintext Block Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `4` | `payload_len` | Big-endian `uint32_t` (`0 <= payload_len <= 65,516`) |
| `4` | `payload_len` | `payload` | Tokenized CSV bytes for this chunk |
| `4 + payload_len` | `65,516 - payload_len` | `random_pad` | CSPRNG bytes filling the block to `BVL3_PLAIN_BLOCK_BYTES = 65,520` |

Encrypting the 65,520-byte plaintext block with AES-256-GCM produces:
- `65,520` bytes of ciphertext
- `16` bytes of GCM authentication tag (`BVL3_TAG_LEN = 16`)
- **Total on-disk frame size:** `65,536` bytes (`64 KiB`).

### 2.3 Per-Chunk Nonce & AAD Construction

To prevent nonce reuse, frame reordering, stream truncation, and cross-blob swapping:

1. **Per-Chunk Nonce (`12` bytes):**
   ```text
   chunk_iv[0..3]  = base_iv[0..3]
   chunk_iv[4..11] = base_iv[4..11] XOR uint64_be(chunk_index)
   ```
   Since `chunk_index` strictly increments from `0`, every frame within a blob receives a unique 96-bit IV (supporting up to $2^{64}$ frames per blob, and fresh CSPRNG `base_iv` + fresh DEK per blob).

2. **Additional Authenticated Data (`AAD`):**
   ```text
   AAD = blob_name_bytes || uint64_be(chunk_index) || uint8(is_final ? 1 : 0)
   ```
   - **`blob_name_bytes`:** Prevents a compromised cloud node from swapping `batch_A.enc` into `batch_B.enc`'s index slot.
   - **`chunk_index`:** Prevents reordering, duplicating, or dropping interior frames.
   - **`is_final`:** Set to `1` strictly on the last frame and `0` on all prior frames, preventing silent truncation of trailing frames.

### 2.4 Transactional Streaming Decryption Semantics

> **Security Invariant:** `decrypt_stream_bvl3(in, total_len, dek, blob_name, on_chunk)` authenticates each 64 KiB frame's GCM tag *before* invoking `on_chunk(...)`, which means chunks `0 .. N-2` are delivered before the final frame `N-1` (`is_final = 1`) is verified.

If a stream is truncated or corrupted in its final frame, earlier chunks would already have been delivered to `on_chunk(...)`. Therefore:
- **In-memory search (`GatewayEngine::decrypt_and_filter_blob_stream`):** Accumulates matched rows into an in-memory buffer and discards the entire result if `decrypt_stream_bvl3()` throws.
- **File output (`vault_crypto::decrypt_stream_to_file_atomic`):**
  1. Creates a private staging file (`<dst>.tmp.<pid>.<rand>`) with atomic `0600` (`O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW` on POSIX) or owner-only protected DACL (`CREATE_NEW` on Windows).
  2. Streams authenticated chunks directly via checked low-level writes (handling partial writes and `EINTR`).
  3. Only after `decrypt_stream_bvl3()` succeeds through the final frame (`is_final = 1`), flushes (`fsync` / `FlushFileBuffers`), closes, and atomically renames to the final destination (plus parent directory `fsync` on POSIX).
  4. On **any** creation, write, auth, flush, or rename failure, unlinks/deletes the staging file and propagates the error so partial plaintext is never left on disk.

---

## 3. Legacy `BVL2` Envelope Format (Read-Compatible)

`decrypt_stream_bvl3()` inspects the first 4 bytes of any input stream and automatically dispatches `BVL2` blobs to the legacy single-shot AEAD decryptor:

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `4` | `magic` | ASCII `BVL2` (`0x42 0x56 0x4C 0x32`) |
| `4` | `12` | `iv` | 96-bit CSPRNG nonce |
| `16` | `16` | `tag` | 128-bit AES-256-GCM authentication tag |
| `32` | `N` | `ciphertext` | Encrypted 64 KiB-padded payload (`uint64_be(orig_len) \|\| plaintext \|\| csprng_pad`), AAD = `blob_name` |

---

## 4. `BVTK` Encrypted Token Vault Format

`vault_tokens.enc` wraps the bank's bidirectional `token <-> raw_value` dictionary:

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `4` | `magic` | ASCII `BVTK` (`0x42 0x56 0x54 0x4B`) |
| `4` | `80` | `wrapped_dek_hex` | 40-byte RFC 3394 KMS-wrapped DEK encoded as 80 lowercase hex chars |
| `84` | *variable* | `bvl2_envelope` | `BVL2` AES-256-GCM envelope with AAD `"vault_tokens.enc"` encrypting `token\traw_value\n` lines |

---

## 5. RAII Memory Hygiene & Process Hardening

BlindVault uses three move-only RAII types in `vault_crypto` so plaintext secrets and PII are wiped even when C++ exceptions unwind the stack:

1. **`SecretKey`:** Fixed 32-byte `std::array<uint8_t, 32>` wrapper; `cleanse()` calls `OPENSSL_cleanse(bytes_.data(), bytes_.size())` on destruction and move-assignment.
2. **`SecretBuffer`:** Dynamic `std::vector<uint8_t>` wrapper; wipes `data()` across full `capacity()` on `cleanse()` and destruction.
3. **`SecureString`:** Holds a `std::string` whose `cleanse()` and destructor overwrite **every byte up to `capacity()`** (not merely `size()`) with `OPENSSL_cleanse()`. This prevents residual PII from lingering in unused heap capacity when a short CSV row overwrites a longer previous row inside `row_buf`.
4. **Core-Dump Lock:** `harden_process_memory()` sets `RLIMIT_CORE = 0` on POSIX at startup.
