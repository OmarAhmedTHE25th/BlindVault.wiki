# Operations, Deployment & HSM Runbook

This runbook provides production deployment procedures, artifact verification commands, PKCS#11 HSM provisioning, offline officer quorum ceremonies, and multi-bucket S3 setup.

---

## 1. Hardened Build from Source (Ubuntu 24.04 LTS)

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build libboost-dev libboost-system-dev libssl-dev

git clone https://github.com/OmarAhmedTHE25th/BlindVault.git
cd BlindVault
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DP2P_HARDENING=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

`P2P_HARDENING=ON` (enabled by default) activates:
- **GCC/Clang:** `-fPIC`, `-Wformat -Wformat-security`, `-fstack-protector-strong`, `-fno-delete-null-pointer-checks`, and Linux linker `-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack`.
- **MSVC:** `/W4 /GS /guard:cf` and linker `/DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /GUARD:CF`.

---

## 2. Verifying Signed Releases & Container Images

Every tagged release (`v2.2.2+`) publishes:
- `BlindVault-Linux-x86_64.AppImage`
- `BlindVault-Windows-x64.msi` & `BlindVault-Windows-x64.zip`
- `SHA256SUMS.txt`
- Keyless **Sigstore Cosign** `.sigstore.json` bundles for every asset
- **GitHub SLSA Build Provenance** attestations
- Multi-stage, non-root, digest-pinned container image at `ghcr.io/omarahmedthe25th/blindvault:<tag>`

```bash
# 1. Verify SHA-256 digests
sha256sum -c SHA256SUMS.txt

# 2. Verify Sigstore Cosign keyless signature
cosign verify-blob \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp "^https://github\.com/OmarAhmedTHE25th/BlindVault/" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS.txt

# 3. Verify SLSA provenance attestation
gh attestation verify BlindVault-Linux-x86_64.AppImage --repo OmarAhmedTHE25th/BlindVault

# 4. Pull & verify container image
docker pull ghcr.io/omarahmedthe25th/blindvault:v2.2.2
docker run --rm ghcr.io/omarahmedthe25th/blindvault:v2.2.2 --help
```

---

## 3. Provisioning PKCS#11 Hardware HSM (SoftHSMv2 Lab / Production HSM)

```bash
# Example using SoftHSMv2 (replace module path with AWS CloudHSM / Thales Luna / Utimaco in prod)
sudo apt-get install -y softhsm2 opensc
mkdir -p /var/lib/blindvault/softhsm2/tokens
cat << 'EOF' > /var/lib/blindvault/softhsm2/softhsm2.conf
directories.tokendir = /var/lib/blindvault/softhsm2/tokens
objectstore.backend = file
log.level = INFO
EOF

export SOFTHSM2_CONF=/var/lib/blindvault/softhsm2/softhsm2.conf
softhsm2-util --init-token --slot 0 --label "BlindVault-HSM" --so-pin <SO_PIN> --pin <USER_PIN>

# Provision 3 non-extractable keys (CKA_EXTRACTABLE=FALSE)
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --pin <USER_PIN> \
  --token-label "BlindVault-HSM" --keygen --key-type aes:32 \
  --label "blindvault-master-kek" --id 01 --usage-wrap

dd if=/dev/urandom bs=32 count=1 2>/dev/null | pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so \
  --login --pin <USER_PIN> --token-label "BlindVault-HSM" --write-object /dev/stdin \
  --type secrkey --key-type generic:32 --label "blindvault-index-hmac" --id 02

dd if=/dev/urandom bs=32 count=1 2>/dev/null | pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so \
  --login --pin <USER_PIN> --token-label "BlindVault-HSM" --write-object /dev/stdin \
  --type secrkey --key-type generic:32 --label "blindvault-audit-hmac" --id 03

export BLINDVAULT_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so
export BLINDVAULT_PKCS11_PIN="<USER_PIN>"
```

---

## 4. End-to-End RegTech Offload & Offline Quorum Ceremony

```bash
# Step 1 — Generate officer keypairs OFFLINE on separate devices
./build/BlindVault officer-keygen CBE-Officer-1 ./offline_officers
./build/BlindVault officer-keygen CBE-Officer-2 ./offline_officers
./build/BlindVault officer-keygen CBE-Officer-3 ./offline_officers

# Install ONLY *.pub on the gateway host
mkdir -p ./bank_state/officers
cp ./offline_officers/*.pub ./bank_state/officers/

# Step 2 — Stream CSV -> 128-bit Tokenizer -> 64 KiB BVL3 AEAD -> 2-of-3 Shards
./build/BlindVault vault offload batch.csv --state-dir ./bank_state --cloud-dir ./cloud_bucket

# Step 3 — Issue single-use 5-minute quorum challenge
./build/BlindVault vault challenge "Ahmed Hassan" --state-dir ./bank_state

# Step 4 — Each officer signs OFFLINE using their *.priv key
SIG1=$(./build/BlindVault officer-sign ./offline_officers/CBE-Officer-1.priv CBE-Officer-1 <TOKEN> <BLOB> <WDEK> <NONCE> <EXPIRES>)
SIG2=$(./build/BlindVault officer-sign ./offline_officers/CBE-Officer-2.priv CBE-Officer-2 <TOKEN> <BLOB> <WDEK> <NONCE> <EXPIRES>)

# Step 5 — Execute authorized quorum query & re-hydration
./build/BlindVault vault query "Ahmed Hassan" ./cloud_bucket \
  --nonce <NONCE> --expires <EXPIRES> \
  --approval "CBE-Officer-1:$SIG1" \
  --approval "CBE-Officer-2:$SIG2" \
  --state-dir ./bank_state
```

---

## 5. Multi-Bucket S3 Erasure Configuration

```bash
# Local 3-node MinIO test stack
docker compose -f docker-compose.vault.yml up -d

# Production HTTPS S3 buckets (all 3 must be set)
export BLINDVAULT_SHARD0_URL=https://s3-az1.example.com/blindvault-shard0
export BLINDVAULT_SHARD1_URL=https://s3-az2.example.com/blindvault-shard1
export BLINDVAULT_SHARD2_URL=https://s3-az3.example.com/blindvault-shard2
export BLINDVAULT_S3_CA_FILE=/etc/ssl/certs/ca-certificates.crt
export AWS_ACCESS_KEY_ID="<access-key>"
export AWS_SECRET_ACCESS_KEY="<secret-key>"
export AWS_REGION="us-east-1"
```
