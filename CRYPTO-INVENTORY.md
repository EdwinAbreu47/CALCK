# Cryptographic Bill of Materials (CBOM) & KMS/FIPS Deployment Guide

This document provides the **Cryptographic Bill of Materials (CBOM)** for **CAP Auth Lock (CALCK) v1 (`0.3.1`)**, key-lifecycle controls, and guidance for **PCI-DSS v4.0.1** (Requirements **3.6** and **12.3.3**), **KMS/HSM** integration, and **FIPS 140-3** environments.

---

## 1. Cryptographic Inventory (CBOM)

| Primitive | Standard / RFC | Key / Digest Size | Purpose in CALCK v1 |
| :--- | :--- | :--- | :--- |
| **X25519** | RFC 7748 | 256-bit curve (32-byte raw keys) | Ephemeral Diffie-Hellman key agreement during session handshake |
| **HKDF-SHA256** | RFC 5869 (NIST SP 800-56C) | 256-bit IKM & derived keys | Derives `K_req` (`info="calck-v1-req"`), `K_epoch` (`info="calck-v1-epoch"`), and rotated epoch keys (`info="calck-v1-epoch-<N>"`) |
| **HMAC-SHA256** | RFC 2104 / FIPS 198-1 | 256-bit key (`K_req`), 256-bit MAC (Base64URL unpadded) | Contextual request signature over 10-line `canonical_payload` |
| **SHA-256** | FIPS 180-4 | 256-bit digest (64-char lowercase hex) | Request body integrity (`body_sha256_hex`) and sequence chaining (`prev_sig_sha256_hex`) |

### Cryptographic Providers by SDK (`0.3.1`)

| Ecosystem | Package | Cryptographic Backend |
| :--- | :--- | :--- |
| **Rust** | `calck-core` | `x25519-dalek` (`2.0`), `hkdf` (`0.12`), `hmac` (`0.12`), `sha2` (`0.10`), `rand_core` (`0.6`) |
| **Python** | `calck-auth` | `cryptography` (`>=42.0.0`, OpenSSL-backed) |
| **TypeScript / Browser** | `calck-core` | `@noble/curves` (`^1.8.1`), `@noble/hashes` (`^1.7.1`), and WebCrypto `CryptoKey` (`extractable: false`) |
| **.NET 10** | `Calck.Auth` | `System.Security.Cryptography` (`HMACSHA256`, `SHA256`, `HKDF`, OS CNG/OpenSSL; X25519 handshake via platform/BC) |
| **Java 17+** | `io.github.edwinabreu47:calck-auth` | Standard JCA (`javax.crypto.Mac`, `java.security.MessageDigest`, `KeyAgreement("X25519")`) |

---

## 2. Key Lifecycle & Protection (PCI-DSS v4.0.1 Req. 3.6)

- **Ephemeral Session Keys:** Each session derives dedicated `K_req` (request signing) and `K_epoch` (epoch rotation) keys from an ephemeral X25519 shared secret salted with `challenge_nonce`.
- **Epoch Key Rotation:** Rotating to `epoch + 1` derives a fresh `K_req_next` via `HKDF-SHA256(ikm=K_epoch, salt=session_id, info="calck-v1-epoch-<N>")`.
- **Bounded Grace Window:** Previous-epoch keys (`prev_epoch`) are strictly bounded by both request count (`epoch_grace_window = 5`) and wall-clock TTL (`epoch_grace_ttl_seconds = 60` by default). Once either limit is reached, `prev_epoch` is cleared.
- **Replay & State Bounding:** `seen_seqs`, `recent_sigs`, and `pending_prev_hashes` are pruned to `O(window_size)` (`window_size = 5`).
- **Immediate Revocation & CAS:** `RedisCalckStore` uses `SET ... NX` for initial creation and an atomic Lua CAS script (`_SAVE_CAS_LUA`) that refuses updates if a session key was revoked or expired.
- **Browser XSS Hardening:** The TypeScript SDK provides `importNonExtractableHmacKey()` and `signRequestWithCryptoKey()` so `K_req` remains non-extractable inside WebCrypto `CryptoKey` handles.

---

## 3. KMS / HSM Deployment Architecture

In production and regulated environments, avoid storing plaintext `K_epoch`, `K_req`, or server handshake signing keys unprotected in application memory or Redis:

1. **Envelope Encryption for Redis Session State (`K_epoch` / `K_req`):**
   - Generate a Data Encryption Key (DEK) or wrap `K_epoch` / serialized session payloads using a Customer Managed Key (CMK) in **AWS KMS**, **Azure Key Vault**, **GCP Cloud KMS**, or **HashiCorp Vault Transit**.
   - Store only the KMS-encrypted session blob (or KMS-wrapped `K_epoch`) in Redis with a bounded TTL (`ttl_seconds`, e.g., `43200` / 12h).
2. **HSM-Backed Handshake Identity:**
   - Sign handshake responses (e.g., server ephemeral public key + `challenge_nonce` + `server_time`) using an asymmetric key stored inside an **HSM / KMS** to prevent MITM key substitution without exposing private signing keys to application hosts.
3. **Key Rotation & Auditability:**
   - Enable automatic annual CMK rotation in your KMS and log all KMS `Decrypt`/`Sign` and `RedisCalckStore.revoke_session()` events to an immutable audit trail (SIEM).

---

## 4. FIPS 140-3 & Regulated Mode Guidance (PCI-DSS v4.0.1 Req. 12.3.3)

| Algorithm | FIPS 140-3 Status | Production Guidance |
| :--- | :--- | :--- |
| **HMAC-SHA256** | Approved (FIPS 198-1) | Compliant when backed by a FIPS-validated provider (OpenSSL 3 FIPS, Windows CNG FIPS, BouncyCastle FIPS, or `aws-lc-rs` FIPS). |
| **SHA-256** | Approved (FIPS 180-4) | Compliant under the same FIPS-validated crypto providers. |
| **HKDF-SHA256** | Approved (NIST SP 800-56C / SP 800-108) | Compliant when executed via a FIPS-validated HMAC/KDF module. |
| **X25519** | **Not FIPS 140-3 approved** | FIPS 140-3 mandates **ECDH P-256 / P-384** for key agreement. For strict FIPS 140-3 boundaries, terminate **TLS 1.3 / mTLS** using FIPS-validated ECDH P-256/P-384 cipher suites and treat CALCK's handshake + `HMAC-SHA256` request signing as an application-layer integrity control inside the FIPS-validated TLS tunnel (or provision `K_req`/`K_epoch` via a FIPS-validated KMS/ECDH P-256 channel). |
