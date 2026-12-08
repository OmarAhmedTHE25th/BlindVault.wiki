# KMS, PKCS#11 HSM & KEK Rotation

This page covers BlindVault's pluggable Key Management Service (`include/vault/kms_provider.hpp`, `src/vault/kms_provider.cpp`), crash-safe Master KEK rotation (`src/vault/vault_gateway.cpp`), and atomic secret file creation (`src/vault/at_rest_crypto.cpp`).

---

## 1. `KeyManagementProvider` Interface

All key-custody operations flow through `vault_kms::KeyManagementProvider`:

| Method | Purpose |
| --- | --- |
| `wrap_dek(const SecretKey& dek)` | Wraps a 32-byte batch DEK under the Master KEK via RFC 3394 → 40-byte ciphertext |
| `unwrap_dek(const std::vector<uint8_t>& wrapped)` | Unwraps a 40-byte RFC 3394 wrapped DEK → `SecretKey` |
| `hmac_index_hex(std::string_view body)` | Domain-separated HMAC-SHA256 (`blindvault:index-auth:v1`) for `vault_index.tsv` |
| `hmac_audit_hex(std::string_view body)` | Domain-separated HMAC-SHA256 (`blindvault:audit-auth:v1`) for `regtech_audit.log` |
| `derive_tokenizer_pepper()` | Derives 32-byte tokenizer pepper (`blindvault:token-pepper:v1`) |
| `rotate_master_kek(const SecretKey& new_kek)` | Rotates software Master KEK (hardware HSM rejects software-supplied KEK injection) |
| `backend_name()` | Returns `"PKCS#11 HSM"` or `"Local Software KMS"` |

### Provider Selection (`create_default_kms`)
- If `BLINDVAULT_PKCS11_MODULE` is set (POSIX/Linux), BlindVault instantiates `Pkcs11HsmProvider`.
- Otherwise, it instantiates `LocalSoftwareKmsProvider` backed by `<state_dir>/hsm_master.kek`.

---

## 2. `Pkcs11HsmProvider` (Zero-SDK PKCS#11 v2.40 Driver)

Rather than requiring vendor-specific C headers at build time, `src/vault/kms_provider.cpp` embeds the minimal OASIS PKCS#11 v2.40 ABI definitions and dynamically loads the vendor shared library via `dlopen()` / `dlsym(..., "C_GetFunctionList")`.

### Required HSM Token Objects

| CKA_LABEL | Key Type | Size | Required Attributes |
| --- | --- | --- | --- |
| `blindvault-master-kek` | `CKK_AES` | 256-bit | `CKA_TOKEN=TRUE`, `CKA_WRAP=TRUE`, `CKA_UNWRAP=TRUE`, **`CKA_EXTRACTABLE=FALSE`** |
| `blindvault-index-hmac` | `CKK_GENERIC_SECRET` | 256-bit | `CKA_TOKEN=TRUE`, `CKA_SIGN=TRUE`, `CKA_EXTRACTABLE=FALSE` |
| `blindvault-audit-hmac` | `CKK_GENERIC_SECRET` | 256-bit | `CKA_TOKEN=TRUE`, `CKA_SIGN=TRUE`, `CKA_EXTRACTABLE=FALSE` |

### Key-Wrapping Mechanics inside the HSM
- **`wrap_dek()`:** Creates a transient session AES key object (`CKA_TOKEN=FALSE`, `CKA_EXTRACTABLE=TRUE`) holding the ephemeral DEK, invokes `C_WrapKey(CKM_AES_KEY_WRAP)` under `blindvault-master-kek`, and immediately destroys the session object (`C_DestroyObject`).
- **`unwrap_dek()`:** Invokes `C_UnwrapKey(CKM_AES_KEY_WRAP)` into a transient session key, reads `CKA_VALUE` into a `SecretKey`, and destroys the session object.
- **Non-Extractability Enforcement:** On initialization, `Pkcs11HsmProvider` queries `CKA_EXTRACTABLE` on `blindvault-master-kek` and throws if the HSM key is extractable.

---

## 3. Crash-Safe Master KEK Rotation (`GatewayEngine::rotate_master_kek`)

Rotating the Master KEK touches five interrelated artifacts (`hsm_master.kek`, `vault_tokens.enc`, `vault_index.tsv`, `regtech_audit.log`, and all wrapped DEKs). To prevent partial rotation from stranding encrypted batches:

```mermaid
sequenceDiagram
    participant GW as GatewayEngine
    participant Backup as .rotation_backup/
    participant Journal as rotation.journal
    participant State as Bank State Files

    GW->>GW: Verify index HMAC & audit chain before touching anything
    GW->>GW: Reject early if KMS backend does not support software rotation
    GW->>Backup: Copy hsm_master.kek, vault_tokens.enc, vault_index.tsv, regtech_audit.log, staging, shards
    GW->>Journal: Write rotation.journal = "IN_PROGRESS" (atomic 0600)
    GW->>State: Unwrap all DEKs under old KEK -> rotate KEK -> re-wrap DEKs under new KEK
    GW->>State: Re-encrypt vault_tokens.enc, re-HMAC vault_index.tsv, re-sign regtech_audit.log
    GW->>Journal: Delete rotation.journal & .rotation_backup/
```

**Crash Recovery (`recover_incomplete_rotation_if_needed`):** Invoked automatically at the start of `GatewayEngine`'s constructor. If `rotation.journal` is present on startup, BlindVault restores the entire pre-rotation snapshot from `.rotation_backup/`, verifies integrity, and deletes the journal before normal operations resume.

---

## 4. Atomic, Durable, Owner-Only Secret File Creation (`write_secret_file_0600`)

Creating a temp file with `std::ofstream` and calling `chmod(0600)` afterward introduces a **TOCTOU permission window** where local processes can open the file while it is world-readable. BlindVault eliminates this window on both POSIX and Windows:

### 4.1 POSIX Implementation (`write_secret_file_0600_posix`)
1. Generate unique sibling temp path `<target>.tmp.<pid>.<csprng>`.
2. `open(tmp, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600)` — restrictive mode `0600` is enforced atomically by the kernel at inode creation time (unaffected by permissive `umask(0000)` and immune to symlink attacks).
3. Write loop handling partial writes and `EINTR`, checking every return value without clobbering `errno`.
4. `fsync(fd)` — flush file data and metadata to durable storage.
5. `close(fd)` — checked explicitly (NFS/delayed-write errors).
6. `rename(tmp, target)` — atomic POSIX directory entry replacement.
7. `open(parent_dir, O_RDONLY | O_DIRECTORY)` → `fsync(dir_fd)` → `close(dir_fd)` — guarantee rename durability across power loss.
8. On **any** intermediate failure, capture the original `errno` first, close `fd` if open, `unlink(tmp)`, and throw with the exact failing syscall and `errno`.

### 4.2 Windows Implementation
1. Query the current process token user SID via `OpenProcessToken()` + `GetTokenInformation(..., TokenUser)`.
2. Build a well-known `SECURITY_NT_AUTHORITY` `SYSTEM` SID (`AllocateAndInitializeSid`).
3. Construct an explicit ACL (`SetEntriesInAclW`) granting `GENERIC_READ | GENERIC_WRITE` **exclusively** to the current user SID and `SYSTEM`, and attach it to a `SECURITY_DESCRIPTOR` with `SE_DACL_PROTECTED` (blocking inherited parent-directory ACEs).
4. Pass `SECURITY_ATTRIBUTES` directly to `CreateFileW(..., CREATE_NEW, FILE_ATTRIBUTE_NORMAL, ...)` so owner-only DACL permissions exist atomically at file creation time.
5. Write all bytes via `WriteFile()` loop, flush via `FlushFileBuffers()`, close handle, and atomically replace target via `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`. Delete temp file on any error.
