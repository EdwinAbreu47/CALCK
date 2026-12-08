# CALCK v1 — Canonicalization Specification

## 1. Canonical Payload Structure
The `canonical_payload` is a UTF-8 string composed of **10 fields** joined by `\n` (LF, `0x0A`), with **no trailing newline**:

```text
calck-v1
{session_id}
{epoch}
{seq}
{timestamp_utc_unix}
{HTTP_METHOD_UPPERCASE}
{canonical_path}
{sorted_query_string}
{body_sha256_hex}
{prev_sig_sha256_hex}
```

### Field Definitions
1. **Protocol tag**: Literal `"calck-v1"`.
2. **`session_id`**: Exact UTF-8 session identifier.
3. **`epoch`**: Base-10 unsigned integer (e.g. `"1"`).
4. **`seq`**: Base-10 unsigned integer (e.g. `"1"`).
5. **`timestamp_utc_unix`**: Base-10 Unix timestamp in seconds (e.g. `"1700000000"`).
6. **`HTTP_METHOD_UPPERCASE`**: Uppercase HTTP method (e.g. `"GET"`, `"POST"`, `"PUT"`, `"DELETE"`).
7. **`canonical_path`**: URL path starting with `/` (e.g. `"/api/v1/orders"`). Must not include the query string or fragment. If empty, defaults to `"/"`.
8. **`sorted_query_string`**: RFC 3986 percent-encoded and sorted query parameters (empty string `""` if there are no query parameters).
9. **`body_sha256_hex`**: Lowercase 64-character hex SHA-256 of the raw request body bytes. For an empty body (`b""`), this is `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
10. **`prev_sig_sha256_hex`**:
    - If `seq == 1`: `sha256_hex(session_id.encode("utf-8"))`.
    - If `seq > 1`: `sha256_hex(prev_sig.encode("utf-8"))`, where `prev_sig` is the Base64URL signature of the previous request.

---

## 2. RFC 3986 Query String Canonicalization
1. Parse raw query parameters into `(key, value)` pairs.
   - If a parameter has no `=`, `value` is `""`.
2. Percent-encode both `key` and `value` according to **RFC 3986** unreserved characters:
   - Unreserved: `A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`.
   - All other bytes MUST be percent-encoded using **uppercase** hex digits (e.g. `%20`, `%2F`, `%3A`). Space MUST be `%20` (never `+`).
3. Sort all `(encoded_key, encoded_value)` pairs lexicographically by `encoded_key` first, then by `encoded_value` (byte-order / ASCII code point order).
4. Join each pair as `encoded_key=encoded_value` and join pairs with `&`.
5. If there are no query parameters, `sorted_query_string` is `""` (empty line in the 10-line payload).
