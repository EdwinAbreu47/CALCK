# CAP Auth Lock (CALCK) v1

**CAP Auth Lock (CALCK)** is a stateful session authentication and contextual HTTP request-signing protocol. It follows a **"Clean Native Implementation per Language + Shared JSON Test Vectors"** architecture across 5 ecosystems, with Rust serving as the official reference implementation.

---

## Core Cryptographic Primitives
- **Key Exchange:** X25519 (32-byte raw keys)
- **Key Derivation:** HKDF-SHA256 (`salt = challenge_nonce`, `info = "calck-v1-req"` / `"calck-v1-epoch"`)
- **Hashing:** SHA-256 (64-char lowercase hex)
- **Request Signature:** HMAC-SHA256 over UTF-8 `canonical_payload`, encoded as Base64URL without padding
- **Replay & Concurrency:** Sliding window (`window_size = 64` default, configurable) + epoch key rotation

---

## Monorepo Structure

| Path | Description |
| :--- | :--- |
| [`/spec`](spec/PROTOCOL.md) | Formal protocol specification (`PROTOCOL.md`, `CANONICALIZATION.md`, `ERRORS.md`, `ARCHITECTURE.md`) |
| [`/docs/index.html`](docs/index.html) | Interactive `jwt.io`-style debugger (100% local WebCrypto) |
| [`/vectors`](vectors/vectors_v1.json) | Rust test vector generator and official `vectors_v1.json` |
| [`/packages/rust`](packages/rust) | Reference crate `calck-core` |
| [`/packages/python`](packages/python) | `calck-auth` + Django REST Framework (`CalckAuthentication`) |
| [`/packages/typescript`](packages/typescript) | `calck-core` + Ionic/Angular `HttpInterceptor` |
| [`/packages/dotnet`](packages/dotnet) | `Calck.Auth` (.NET 10 / `System.Security.Cryptography`) |
| [`/packages/java`](packages/java) | `io.github.edwinabreu47:calck-auth` (Java 17+ / `javax.crypto` & `java.security`) |
| [`/scripts/verify_all.ps1`](scripts/verify_all.ps1) | Global verification script for all 5 ecosystems |
| [`SECURITY.md`](SECURITY.md) | Vulnerability disclosure policy & supported versions |
| [`CRYPTO-INVENTORY.md`](CRYPTO-INVENTORY.md) | Cryptographic Bill of Materials (CBOM), KMS/HSM & FIPS 140-3 guide |
| [`/spec/FAPI_OAUTH2_DEFENSE_IN_DEPTH.md`](spec/FAPI_OAUTH2_DEFENSE_IN_DEPTH.md) | Defense-in-depth architecture (CALCK over OAuth 2.0 / FAPI 2.0) |

---

## Running Tests

```powershell
# Run all available ecosystem test suites
./scripts/verify_all.ps1
```

Or individually:
- **Rust:** `cargo test --workspace`
- **TypeScript:** `cd packages/typescript && npm test`
- **.NET:** `dotnet test packages/dotnet/tests/Calck.Auth.Tests/Calck.Auth.Tests.csproj`
- **Python:** `cd packages/python && pytest`
- **Java:** `cd packages/java && mvn test`

---

## Production SPA / PWA & Query Canonicalization Notes

- **Sliding Window (`window_size >= 64`):** SPAs (Angular, React, Vue) and mobile apps routinely fire 10–25+ concurrent requests during route transitions. CALCK defaults to `window_size = 64` across all 5 SDKs (configurable down for strict sequential endpoints).
- **Raw Query Canonicalization (`canonicalize_raw_query`):** Backends receiving raw URL-encoded query strings should use `canonicalize_raw_query` / `canonicalizeRawQuery` / `CanonicalizeRawQuery` so `%XX` UTF-8 and `+` decoding matches browser `URL.searchParams` 1:1.
- **Service Workers (e.g. Angular `ngsw-worker.js`):** Exclude authenticated API routes from the Service Worker or send `ngsw-bypass: true` in your HTTP interceptor so the Service Worker does not intercept signed requests or return cached `401 (from service worker)` responses.

---

## License
MIT — see [LICENSE](LICENSE).
