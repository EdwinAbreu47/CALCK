# Calck.Auth

.NET 10 implementation of **CAP Auth Lock (CALCK) v1** — contextual HTTP request signing and stateful session authentication (`X25519` + `HKDF-SHA256` + `HMAC-SHA256` + sliding window + graceful epoch rotation).

## Installation

```bash
dotnet add package Calck.Auth
```

## Quick Start

```csharp
using Calck.Auth;

var (kReq, kEpoch) = CalckCrypto.DeriveInitialKeys(sharedSecret, challengeNonce);
var session = new CalckSession("sess_001", kReq, kEpoch, maxClockSkew: 60);

var (token, _) = session.SignRequest(1700000001, "POST", "/api/v1/session", "", Array.Empty<byte>());
```
