# CALCK v1 — Architecture Overview

## End-to-End Protocol Flow

```mermaid
sequenceDiagram
    autonumber
    participant C as Client (TS / Rust / .NET / Java / Python)
    participant S as Server (Rust / DRF / .NET / Java)

    Note over C,S: 1. Handshake (X25519 + HKDF-SHA256)
    C->>S: Client X25519 Public Key
    S-->>C: Server X25519 Public Key + session_id + challenge_nonce (32B)
    Note over C,S: Both derive shared_secret -> K_req, K_epoch

    Note over C,S: 2. Chained Request Signing (Epoch 1)
    C->>C: seq=1, prev_hash=sha256(session_id)
    C->>S: Authorization: CALCK1.<session_id>.1.1.<sig1>
    S->>S: Verify HMAC(K_req, canonical_payload) + sliding window
    S-->>C: 200 OK

    C->>C: seq=2, prev_hash=sha256(sig1)
    C->>S: Authorization: CALCK1.<session_id>.1.2.<sig2>
    S-->>C: 200 OK

    Note over C,S: 3. Epoch Rotation
    Note over C,S: K_req_next = HKDF-SHA256(K_epoch, session_id, "calck-v1-epoch-2")
    C->>S: Authorization: CALCK1.<session_id>.2.1.<sig_ep2>
    S-->>C: 200 OK
```

## Design Principles
1. **Zero FFI / Zero Shared Binaries:** Every language implements the cryptographic primitives natively using its standard or ecosystem-idiomatic libraries.
2. **Single Source of Truth:** `calck-core` (Rust) generates `vectors/vectors_v1.json`, and all other ecosystems must pass 100% of those vectors.
3. **Contextual Binding:** Every signature binds method, path, RFC 3986 sorted query string, body SHA-256, timestamp, and previous signature hash.
