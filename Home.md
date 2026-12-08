# BlindVault Technical Wiki

Welcome to the **BlindVault** technical documentation wiki. While the repository [README](https://github.com/OmarAhmedTHE25th/BlindVault/blob/main/README.md) provides a high-level overview, this wiki serves as the **authoritative deep technical reference** covering BlindVault's internal architecture, cryptographic constructions, binary wire formats, state machines, syscall-level durability guarantees, threat model, and operator runbooks.

---

## What BlindVault Solves

**BlindVault** is a C++20 zero-knowledge RegTech storage gateway and mutual-TLS 1.3 transfer engine built on **OpenSSL 3.0+**, **Boost.Asio / Boost.Beast / Boost.JSON**, and optional **Qt 6**. It enforces a strict cryptographic boundary between:

1. **The Trusted On-Premise Bank Perimeter** — where core banking CSV batches are parsed in bounded memory, PII is tokenized with 128-bit HMAC-SHA256, source IPs are redacted, payloads are sealed into fixed 64 KiB `BVL3` AES-256-GCM frames, per-batch DEKs are wrapped under a PKCS#11 HSM or `0600` software Master KEK via RFC 3394, and offline Ed25519 2-of-3 Compliance Officer Quorum approvals govern any re-hydration.
2. **Untrusted Commodity Cloud Storage & Networks** — which receive only 64 KiB-aligned ciphertext blobs and 2-of-3 XOR erasure shards, revealing zero customer identities, zero IP metadata, zero batch-size signals, and zero decryption keys.

```mermaid
flowchart LR
    subgraph Officers["Air-Gapped Compliance Officers"]
        O1["Officer 1 (.priv)"]
        O2["Officer 2 (.priv)"]
        O3["Officer 3 (.priv)"]
    end

    subgraph Perimeter["Trusted On-Premise Perimeter (BlindVault)"]
        CSV["Raw Banking CSV"] --> Parser["CsvStreamParser<br/>RFC 4180 • O(1) RAM"]
        Parser --> Tok["TokenVault<br/>128-bit HMAC • BVTK"]
        Tok --> AEAD["AtRestCrypto<br/>BVL3 64 KiB AES-256-GCM"]
        AEAD --> KMS["KMS / PKCS#11 HSM<br/>RFC 3394 KEK Wrap"]
        KMS --> Idx["MetadataIndex & QuorumGate<br/>HMAC Index • Chained Audit"]
        AEAD --> Shards["2-of-3 XOR Erasure Shards<br/>Local or 3x S3 SigV4"]
    end

    O1 & O2 -.->|"Detached Ed25519<br/>Nonce + TTL Signatures"| Idx
    AEAD --> Net["ClientNode / ControlClient<br/>mTLS 1.3 • Relay Bridge"]
    Net -->|"64 KiB-Aligned Ciphertext Only"| Cloud["Untrusted Cloud Node<br/>(ServerNode / S3 Buckets)"]
```

---

## Reading Guide by Role

| Role | Recommended Pages |
| --- | --- |
| **Systems / Security Architect** | [[System-Architecture-Deep-Dive]] → [[Cryptography-and-Envelope-Formats]] → [[Threat-Model-Security-Controls-and-Roadmap]] |
| **Cryptography & Security Auditor** | [[Cryptography-and-Envelope-Formats]] → [[Streaming-CSV-Parser-and-Tokenization]] → [[Quorum-Governance-Index-and-Audit-Chain]] → [[KMS-PKCS11-HSM-and-KEK-Rotation]] |
| **C++ Core / Transport Engineer** | [[System-Architecture-Deep-Dive]] → [[Transport-Protocol-mTLS-and-Control-Plane]] → [[Erasure-Sharding-and-S3-Backend]] → [[Testing-Fuzzing-and-Verification]] |
| **Platform / RegTech Operator** | [[Operations-Deployment-and-HSM-Runbook]] → [[Quorum-Governance-Index-and-Audit-Chain]] → [[Erasure-Sharding-and-S3-Backend]] |

---

## Wiki Index

1. **[[System-Architecture-Deep-Dive]]** — Module dependency graph, threading/async architecture, Qt 6 GUI bridge, and on-disk state layout.
2. **[[Cryptography-and-Envelope-Formats]]** — Exact byte layouts for `BVL3`, `BVL2`, and `BVTK`, nonce/AAD derivations, transactional decryption, and RAII memory zeroization.
3. **[[Streaming-CSV-Parser-and-Tokenization]]** — `CsvStreamParser` RFC 4180 state machine, `CsvParserLimits`, 128-bit collision-resolved tokenization, and anti-spoofing `TOK_` validation.
4. **[[KMS-PKCS11-HSM-and-KEK-Rotation]]** — PKCS#11 v2.40 `dlopen` HSM driver, crash-safe journaled Master KEK rotation, and POSIX/Windows atomic `0600` / DACL file creation.
5. **[[Quorum-Governance-Index-and-Audit-Chain]]** — Offline Ed25519 2-of-3 quorum ceremony, single-use challenge nonces, `vault_index.tsv` HMAC, and `regtech_audit.log` hash chain + CWE-117 escaping.
6. **[[Erasure-Sharding-and-S3-Backend]]** — 2-of-3 XOR erasure math, AWS SigV4 canonical signing, HTTPS hostname verification, and automatic shard failover.
7. **[[Transport-Protocol-mTLS-and-Control-Plane]]** — 47-byte `PacketHeader` wire protocol, TLS 1.3 fingerprint allowlisting, `DiskBudget`, `ControlClient` (`wss://`/`https://`), and `BVST` UDP reflection.
8. **[[Threat-Model-Security-Controls-and-Roadmap]]** — Trust boundaries, adversary matrix, CWE coverage, residual risks, and prioritized roadmap.
9. **[[Operations-Deployment-and-HSM-Runbook]]** — Hardened builds, Docker/GHCR, Cosign & SLSA verification, SoftHSMv2/HSM provisioning, and quorum runbooks.
10. **[[Testing-Fuzzing-and-Verification]]** — GoogleTest suites, syscall fault-injection shims, Windows DACL checks, `e2e_test.sh`, ASan/UBSan, libFuzzer, CodeQL, and `cppcheck`.
