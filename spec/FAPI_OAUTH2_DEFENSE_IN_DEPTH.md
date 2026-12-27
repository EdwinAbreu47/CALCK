# Defense in Depth: CALCK v1 over OAuth 2.0 & FAPI 2.0 (Fintech / Banking)

In regulated financial ecosystems (**Open Banking**, **PSD2**, **FAPI 2.0**, **PCI-DSS**), **CALCK** is designed to **complement—not replace—OAuth 2.0 / OIDC / FAPI 2.0**. Pairing regulatory authorization with CALCK's contextual request-signing layer delivers end-to-end **Defense in Depth**.

---

## 1. Three-Layer Security Architecture

| Layer | Standard / Protocol | Responsibility |
| :--- | :--- | :--- |
| **Layer 1: Transport** | **TLS 1.3 / mTLS** | Channel confidentiality, server/client certificate authentication (FAPI 2.0 sender-constrained transport). |
| **Layer 2: Regulatory Authorization** | **OAuth 2.0 / OIDC / FAPI 2.0** (`Bearer` / `DPoP`) | User consent, identity claims (`sub`), fine-grained `scope`s, and issuer-signed authorization grants. |
| **Layer 3: Application Request Integrity** | **CALCK v1** (`X-Calck-Token`, `X-Calck-Ts`, `X-Calck-Body-Hash`) | Cryptographic binding of HTTP method, canonical path, RFC 3986 sorted query, SHA-256 body hash, monotonic/windowed `seq` anti-replay, and `epoch` key rotation. |

```mermaid
sequenceDiagram
    autonumber
    participant C as Client App
    participant AS as OAuth 2.0 / FAPI AS
    participant API as Resource Server (API Gateway + CALCK)

    Note over C,AS: Layer 1 & 2 — mTLS + OAuth 2.0 / FAPI 2.0
    C->>AS: Token Request (mTLS / PAR / DPoP)
    AS-->>C: OAuth Access Token (scopes + consent)

    Note over C,API: Layer 3 — CALCK Session Handshake (bound to OAuth session)
    C->>API: Handshake Init (client_x25519_pub + OAuth Bearer)
    API-->>C: session_id + server_x25519_pub + challenge_nonce + server_time
    Note over C,API: Both derive K_req & K_epoch via HKDF-SHA256

    Note over C,API: Protected API Call (Defense in Depth)
    C->>API: POST /api/v1/transfers<br/>Authorization: Bearer <oauth_token><br/>X-Calck-Token: CALCK1.<sid>.<ep>.<seq>.<sig><br/>X-Calck-Ts: <utc_unix> | X-Calck-Body-Hash: <sha256>
    API->>API: 1. Validate mTLS & OAuth scopes<br/>2. Verify CALCK HMAC, body hash, clock skew & sliding window
    API-->>C: 200 OK
```

---

## 2. Why Layer CALCK Over OAuth 2.0 / FAPI 2.0?

| Threat / Requirement | OAuth 2.0 Bearer | FAPI 2.0 (mTLS / DPoP) | CALCK v1 Layer |
| :--- | :--- | :--- | :--- |
| **User Consent & Scopes** | Yes | Yes | Delegates to OAuth/FAPI |
| **Stolen Token Replay** | Vulnerable | Mitigated (sender-constrained) | **Blocked** (`seq` + sliding window `window_size=5` + `prev_sig` chaining) |
| **HTTP Body Tampering** | Not covered | Not covered (unless JWS/HTTP Message Sig) | **Blocked** (`body_sha256_hex` + `X-Calck-Body-Hash`) |
| **Path / Query / Method Tampering** | Not covered | Partial (`htu`/`htm` in DPoP, no query/body) | **Blocked** (10-line `canonical_payload`) |
| **In-Session Key Rotation** | Re-auth / Refresh token | Re-auth / Refresh token | **Zero-downtime `epoch` rotation** (grace window + TTL) |
| **Instant Per-Session Revocation** | Introspection / short TTL | Introspection / short TTL | **Immediate** (`RedisCalckStore.revoke_session()` + CAS guard) |

---

## 3. Header Coexistence Pattern

When `Authorization` is already used by OAuth 2.0 (`Bearer <jwt>` or `DPoP <jwt>`), send the CALCK compact token in a dedicated header so both layers validate independently:

- `Authorization: Bearer <oauth2_access_token>` *(validated by OAuth2/FAPI middleware)*
- `X-Calck-Token: CALCK1.<session_id>.<epoch>.<seq>.<sig>` *(validated by CALCK middleware)*
- `X-Calck-Ts: <timestamp_utc_unix>`
- `X-Calck-Body-Hash: <body_sha256_hex>`
- `X-Calck-Prev-Hash: <prev_sig_sha256_hex>` *(optional, for concurrent out-of-order requests)*

### Binding CALCK Sessions to the OAuth Principal
During the CALCK handshake, store the OAuth `sub` / `client_id` / `jti` inside `RedisCalckStore`'s `extra` metadata (`create_session(session, extra={"sub": claims["sub"]})`), and reject requests if the authenticated OAuth `sub` does not match the CALCK session owner.
