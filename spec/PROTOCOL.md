# CAP Auth Lock (CALCK) v1 — Protocol Specification

## 1. Overview
**CAP Auth Lock (CALCK)** is a stateful session authentication and contextual HTTP request-signing protocol. Every request is bound to:
- An established **X25519** session keypair.
- A **HKDF-SHA256** derived request key (`K_req`) and epoch key (`K_epoch`).
- A strict **canonical payload** covering method, path, sorted query string, body SHA-256, timestamp, and previous signature hash.
- A **sliding window** (`window_size = 5`) to tolerate concurrent in-flight requests while preventing replay attacks.
- **Epoch rotation** to periodically refresh `K_req` without re-running the X25519 handshake.

---

## 2. Cryptographic Primitives (Mandatory)
All implementations (Rust, Python, .NET, TypeScript, Java) MUST use these exact primitives:

| Primitive | Algorithm / Format |
| :--- | :--- |
| Key Exchange | **X25519** (32-byte raw public/private keys) |
| Key Derivation | **HKDF-SHA256** (RFC 5869) |
| Hashing | **SHA-256** encoded as 64-character lowercase hexadecimal |
| Request MAC | **HMAC-SHA256** over UTF-8 `canonical_payload` |
| Signature Encoding | **Base64URL without padding** (`=` omitted, `-` and `_` alphabet) |

---

## 3. Handshake & Key Derivation
1. **Authenticated Caller Requirement:** The handshake endpoint MUST authenticate the caller (e.g. via a verified Bearer/session token, OIDC assertion, or mutual TLS) before binding a `session_id` to a user/principal. Unauthenticated user identifiers (such as raw `user_id` in the request body) MUST NOT be trusted.
2. **Optional Channel-Independent Server Authentication (Ed25519):** To protect against TLS-terminating MITM proxies, the server MAY include `server_sig_b64` — an Ed25519 signature over `b"calck-v1-hs|" || session_id || client_public_key || server_public_key || challenge_nonce` — verified by the client against a pinned server Ed25519 public key.
3. Client and Server exchange 32-byte raw **X25519** public keys.
4. Both compute the 32-byte shared secret:
   `shared_secret = X25519(local_private_key, remote_public_key)`
5. Server provides a 32-byte `challenge_nonce`, `session_id` (UTF-8 string), and optionally `server_time_unix` (UTC Unix seconds) so clients with skewed local clocks can compute `clock_offset = server_time_unix - local_unix` for subsequent request timestamps.
6. Both derive the initial keys using **HKDF-SHA256** with `ikm = shared_secret` and `salt = challenge_nonce`:
   - `K_req   = HKDF-SHA256(ikm=shared_secret, salt=challenge_nonce, info=b"calck-v1-req",   len=32)`
   - `K_epoch = HKDF-SHA256(ikm=shared_secret, salt=challenge_nonce, info=b"calck-v1-epoch", len=32)`

---

## 4. Token Format & HTTP Headers

### 4.1 Compact Token
```text
CALCK1.<session_id>.<epoch>.<seq>.<sig>
```
Used in the HTTP `Authorization` header:
```http
Authorization: CALCK1.<session_id>.<epoch>.<seq>.<sig>
```
- `CALCK1`: Fixed protocol version prefix.
- `session_id`: Session identifier (must not contain `.`).
- `epoch`: Unsigned integer (`u64`, starting at `1`).
- `seq`: Unsigned integer (`u64`, starting at `1` per epoch).
- `sig`: Base64URL-no-pad encoded 32-byte HMAC-SHA256 signature.

### 4.2 Explicit HTTP Headers (Alternative / Companion)
| Header | Description |
| :--- | :--- |
| `X-Calck-Session` | `session_id` |
| `X-Calck-Epoch` | `epoch` (decimal string) |
| `X-Calck-Seq` | `seq` (decimal string) |
| `X-Calck-Ts` | `timestamp_utc_unix` (seconds since Unix epoch) |
| `X-Calck-Body-Hash` | `body_sha256_hex` (64 lowercase hex chars) |
| `X-Calck-Prev-Hash` | `prev_sig_sha256_hex` (64 lowercase hex chars) |
| `X-Calck-Sig` | `sig` (Base64URL without padding) |

---

## 5. Continuity, Sliding Window & Replay Protection
- Each epoch starts with `seq = 1`.
- For `seq == 1`, `prev_sig_sha256_hex = sha256_hex(session_id_utf8)`.
- For `seq > 1`, `prev_sig_sha256_hex = sha256_hex(prev_sig_utf8)`, where `prev_sig_utf8` is the Base64URL signature string of the preceding request (`seq - 1`).
- **Sliding Window (`window_size = 5` by default):**
  - The server tracks `highest_seq` and prunes `seen_seqs` to retain only values within `[highest_seq - window_size + 1, highest_seq]` (bounded $O(\text{window\_size})$ memory per session).
  - If `seq` has already been seen -> reject with `REPLAY_DETECTED`.
  - If `highest_seq >= window_size` and `seq <= highest_seq - window_size` -> reject with `OUT_OF_WINDOW`.
- **Out-of-Order `prev_sig` Ring Buffer:**
  - The server maintains a bounded ring buffer `recent_sigs` mapping `seq -> sig` for the active window (plus `highest_seq`) and `pending_prev_hashes` mapping `seq -> expected_sha256_hex`.
  - If `seq == 1` or `seq - 1` is present in `recent_sigs`, the server MUST compute `prev_sig_sha256_hex` from `session_id` or `recent_sigs[seq - 1]` and ignore any client-supplied `X-Calck-Prev-Hash`.
  - If `seq > 1` arrives out of order before `seq - 1` (and `seq - 1` is within the active window and not yet seen), the server may use a valid 64-char hex `X-Calck-Prev-Hash` provisionally to verify the HMAC, recording `pending_prev_hashes[seq - 1] = prev_sig_sha256_hex`. When `seq - 1` subsequently arrives, its verified signature MUST satisfy `sha256_hex(sig_{seq-1}) == pending_prev_hashes[seq - 1]`, otherwise `INVALID_SIGNATURE`.
- **Timestamp & Body Hash Validation:**
  - When a clock-skew tolerance `max_skew_seconds` (recommended default `60`s) is configured, `|now_utc_unix - timestamp_utc_unix| > max_skew_seconds` MUST be rejected with `TIMESTAMP_EXPIRED`.
  - If `X-Calck-Body-Hash` is provided, it MUST match `sha256_hex(raw_body)`, otherwise reject with `BODY_HASH_MISMATCH`.

---

## 6. Epoch Rotation & Synchronization
When rotating from `epoch` to `epoch_number = epoch + 1`:
```text
K_req_next = HKDF-SHA256(
    ikm  = K_epoch,
    salt = session_id.encode("utf-8"),
    info = ("calck-v1-epoch-" + str(epoch_number)).encode("utf-8"),
    len  = 32
)
```
Upon rotation:
- `epoch` increments to `epoch_number`.
- `seq` resets to `1` (`prev_sig_sha256_hex` anchored to `sha256_hex(session_id)`).
- `K_req` is replaced by `K_req_next`.
- **Graceful Transition & Auto-Promotion:**
  - **Auto-Promotion:** If the server receives a valid request with `token.epoch == session.epoch + 1` and `token.seq == 1`, it derives `K_req_next`, verifies the HMAC against `K_req_next`, and if valid, snapshots `(prev_epoch = epoch, prev_k_req = k_req, prev_highest_seq = highest_seq, prev_seen_seqs = seen_seqs, prev_recent_sigs = recent_sigs)` into a bounded grace window before promoting to `epoch + 1`.
  - **In-Flight Grace Window:** While within the grace window (up to `epoch_grace_window` requests, e.g. `5`, or configurable TTL), in-flight requests from `prev_epoch` are verified against `prev_k_req` and `prev_seen_seqs` without triggering `EPOCH_MISMATCH`. Once the grace window expires, `prev_k_req` is zeroed/cleared.
