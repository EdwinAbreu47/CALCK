# calck-auth

Python implementation of **CAP Auth Lock (CALCK) v1** — contextual HTTP request signing and stateful session authentication (X25519 + HKDF-SHA256 + HMAC-SHA256 + sliding window), with Django REST Framework integration.

## Installation

```bash
pip install calck-auth
```

## Quick Start

```python
from calck_auth import CalckSession, derive_initial_keys

k_req, k_epoch = derive_initial_keys(shared_secret, challenge_nonce)
session = CalckSession("sess_001", k_req, k_epoch)
token, payload = session.sign_request(1700000001, "POST", "/api/v1/session", "", b"{}")
```
