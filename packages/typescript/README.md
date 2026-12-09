# @calck/core

TypeScript / Browser / Node implementation of **CAP Auth Lock (CALCK) v1** using `@noble/curves` and `@noble/hashes` (no `node:crypto` dependency).

## Installation

```bash
npm install @calck/core
```

## Quick Start

```ts
import { CalckSession, deriveInitialKeys } from '@calck/core';

const { kReq, kEpoch } = deriveInitialKeys(sharedSecret, challengeNonce);
const session = new CalckSession('sess_001', kReq, kEpoch);
const { token } = session.signRequest(1700000001, 'POST', '/api/v1/session', '', new Uint8Array());
```
