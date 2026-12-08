# CALCK v1 — Standard Error Codes

All CALCK implementations MUST map protocol failures to these canonical error codes:

| Error Code | Trigger Condition | HTTP Status (Recommended) |
| :--- | :--- | :--- |
| `INVALID_TOKEN_FORMAT` | Token does not match `CALCK1.<session_id>.<epoch>.<seq>.<sig>` or has invalid integer/Base64URL fields. | `400` / `401` |
| `INVALID_SIGNATURE` | Computed HMAC-SHA256 does not match `sig` (constant-time comparison). | `401` |
| `REPLAY_DETECTED` | `seq` has already been processed within the current epoch's sliding window. | `401` |
| `OUT_OF_WINDOW` | `seq` is older than `highest_seq - window_size` (stale request outside sliding window). | `401` |
| `EPOCH_MISMATCH` | Token `epoch` does not match the active session epoch. | `401` |
| `BODY_HASH_MISMATCH` | `X-Calck-Body-Hash` (if provided) does not match `sha256_hex(raw_body)`. | `400` / `401` |
| `TIMESTAMP_EXPIRED` | `timestamp_utc_unix` is outside the allowed clock-skew tolerance. | `401` |
