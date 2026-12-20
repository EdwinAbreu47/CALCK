# io.github.edwinabreu47:calck-auth

Java 17+ implementation of **CAP Auth Lock (CALCK) v1** — contextual HTTP request signing and stateful session authentication (`X25519` + `HKDF-SHA256` + `HMAC-SHA256` + sliding window + graceful epoch rotation) using only standard `javax.crypto` & `java.security` APIs.

## Installation

### Maven

```xml
<dependency>
  <groupId>io.github.edwinabreu47</groupId>
  <artifactId>calck-auth</artifactId>
  <version>0.3.0</version>
</dependency>
```

### Gradle

```groovy
implementation 'io.github.edwinabreu47:calck-auth:0.3.0'
```

## Quick Start

```java
import io.calck.auth.*;

var keys = CalckCrypto.deriveInitialKeys(sharedSecret, challengeNonce);
var session = new CalckSession("sess_001", keys.kReq(), keys.kEpoch(), 5, 60L);
var signed = session.signRequest(1700000001L, "POST", "/api/v1/session", "", new byte[0]);
```
