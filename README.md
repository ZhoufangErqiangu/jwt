# JWT

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-007677.svg)](LICENSE)

JSON Web Token

## Reference

> https://jwt.io/
>
> https://datatracker.ietf.org/doc/html/rfc7519

## How to use

```bash
npm install --save @liuhlightning/jwt
# or
yarn add @liuhlightning/jwt
```

```typescript
import JWT from "@liuhlightning/jwt";

// An HMAC secret must be at least 32 bytes.
const jwt = new JWT("a-string-secret-at-least-256-bits-long");
```

### Sign a token

```typescript
const token = jwt.sign({
  uid: 1234,
  username: "alex",
  exp: jwt.now + 3600, // optional, but recommended
});
```

`exp` is optional. A token without `exp` never expires, so production tokens
should normally set it. The `expirationTime` option is an alternative way to set
it. Set `requireExpiration: true` on the instance (or per call) to reject tokens
that do not have an expiration time.

### Verify a token and use payload

```typescript
const payload = jwt.verify("input token");
```

`verify` throws a `JWTError` subclass (e.g. `JWTErrorInvalidSignature`, `JWTErrorExpired`) when the token is not valid.

```typescript
import { JWTError } from "@liuhlightning/jwt";

try {
  const payload = jwt.verify("input token");
} catch (err) {
  if (err instanceof JWTError) {
    // invalid token
  }
}
```

## Algorithms

| Algorithm                        | Key                              |
| -------------------------------- | -------------------------------- |
| `HS256` `HS384` `HS512`          | secret (string / Buffer, >= 32B) |
| `RS256` `RS384` `RS512`          | RSA private / public key         |
| `PS256` `PS384` `PS512`          | RSA private / public key         |
| `ES256` `ES256K` `ES384` `ES512` | EC private / public key          |

The default is `HS256` for a secret, `RS256` (or `PS256` for an RSA-PSS key) for
an RSA key, and the matching `ES*` algorithm for an EC key. The `alg` in the
token header must be the same as the algorithm of the instance.

### Use RSA key

```typescript
// sign and verify, the public key is derived from the private key
const signer = new JWT({ privateKey: "-----BEGIN PRIVATE KEY-----..." });
const token = signer.sign({ uid: 1234, exp: signer.now + 3600 });

// verify only
const verifier = new JWT(
  { publicKey: "-----BEGIN PUBLIC KEY-----..." },
  { algorithm: "RS256" },
);
const payload = verifier.verify(token);
```

A PEM string passed directly (`new JWT(pemString)`) is rejected instead of
being silently used as an HMAC secret. RSA keys must be at least 2048 bits, and
EC keys must use the curve required by the selected algorithm.

A JWK is also supported.

```typescript
const verifier = new JWT({ publicKey: { format: "jwk", key: jwk } });
```

## Options

### Constructor

```typescript
const jwt = new JWT("a-string-secret-at-least-256-bits-long", {
  algorithm: "HS512",
  issuer: "my-service",
});
```

| Option              | Claim | Description                                                   |
| ------------------- | ----- | ------------------------------------------------------------- |
| `algorithm`         |       | The algorithm used to sign and verify                         |
| `issuer`            | `iss` | Set when sign, and must be the same when verify               |
| `subject`           | `sub` | Set when sign, and must be the same when verify               |
| `audience`          | `aud` | `string` or `string[]`, set when sign and matched when verify |
| `kid`               | `kid` | Key id, set when sign and must be the same when verify        |
| `jwtID`             | `jti` | Set when sign, and must be the same when verify               |
| `expirationTime`    | `exp` | Unix timestamp in seconds, set when sign                      |
| `notBefore`         | `nbf` | Unix timestamp in seconds, set when sign                      |
| `issuedAt`          | `iat` | Unix timestamp in seconds, set when sign, default is now      |
| `requireExpiration` |       | Require `exp`, default `false`                                |
| `clockTolerance`    |       | Clock tolerance in seconds, default `0`                       |
| `maxTokenAge`       |       | Maximum age in seconds measured from `iat`, verify only       |

`expirationTime`, `notBefore` and `issuedAt` are absolute timestamps, not durations.
To make every token expire after a period, set `exp` in the payload.

```typescript
const token = jwt.sign({ uid: 1234, exp: jwt.now + 3600 });
```

### Sign and verify

`sign(payload, options)` accepts `issuer`, `subject`, `audience`, `kid`, `jwtID`, `expirationTime`, `notBefore`, `issuedAt` and `requireExpiration`.

`verify(token, options)` accepts `issuer`, `subject`, `audience`, `kid`, `jwtID`, `requireExpiration`, `clockTolerance`, `maxTokenAge`, and `currentTime` (in milliseconds, default is `Date.now()`). A `currentTime` that is not a finite number is a mistake of the caller, so `verify` throws a `TypeError` for it.

Tokens are parsed strictly: exactly three parts, canonical unpadded base64url
segments, and `exp`/`nbf`/`iat` must be finite numbers. The signature is checked
before any claim in the payload is read.

For registered claim values (`issuer`, `subject`, `audience`, `jwtID`,
`expirationTime`, `notBefore`, `issuedAt`), the instance options take precedence
over the options of `sign` / `verify`.
`requireExpiration`, `allowNoExpiration`, `clockTolerance`, `maxTokenAge` and
`kid` can be overridden per call: a value passed to `sign` / `verify` takes
precedence over the instance setting. The claims in the payload take precedence
over both when sign.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) © 2026 Alex Liu.
