# calck-core

Reference Rust implementation of **CAP Auth Lock (CALCK) v1** — contextual HTTP request signing and stateful session authentication (`X25519` + `HKDF-SHA256` + `HMAC-SHA256` + sliding window + graceful epoch rotation).

## Installation

```bash
cargo add calck-core
```

## Quick Start

```rust
use calck_core::{CalckSession, derive_initial_keys, x25519_shared_secret};

let shared = x25519_shared_secret(&client_priv, &server_pub);
let (k_req, k_epoch) = derive_initial_keys(&shared, &challenge_nonce);
let mut session = CalckSession::new("sess_001", k_req, k_epoch);

let (token, _payload) = session.sign_request(1700000001, "POST", "/api/v1/session", "", b"{}");
println!("Authorization: {}", token.to_compact_string());
```
