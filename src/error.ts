/**
 * Error class for JWT
 */
export abstract class JWTError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

/**
 * The maximum absolute value accepted by `Date`, in milliseconds.
 *
 * `new Date(ms).toISOString()` throws a `RangeError` outside of this range.
 */
const MAX_DATE_MS = 8.64e15;

/**
 * Format a Unix timestamp in seconds without throwing for out-of-range values.
 */
function formatTimestamp(seconds: number): string {
  if (!Number.isFinite(seconds)) return String(seconds);
  const ms = seconds * 1000;
  if (!Number.isFinite(ms) || Math.abs(ms) > MAX_DATE_MS) {
    return `${seconds} (out of range)`;
  }
  return new Date(ms).toISOString();
}

export class JWTErrorAlgorithmNotSupport extends JWTError {
  constructor(algorithm: string) {
    super(`Algorithm \`${algorithm}\` is not supported`);
  }
}

export class JWTErrorSecretNotFound extends JWTError {
  constructor() {
    super("Secret not found");
  }
}

export class JWTErrorPrivateKeyNotFound extends JWTError {
  constructor() {
    super("Private key not found");
  }
}

export class JWTErrorInvalidKey extends JWTError {
  constructor(reason: string) {
    super(`Invalid key, ${reason}`);
  }
}

export class JWTErrorExpirationRequired extends JWTError {
  constructor() {
    super("Token expiration (`exp`) is required");
  }
}

export class JWTErrorInvalidType extends JWTError {
  constructor(type: string) {
    super(`Invalid type \`${type}\`, the \`typ\` must be \`JWT\``);
  }
}

export class JWTErrorInvalidIssuer extends JWTError {
  constructor(issuer: unknown, expect: string) {
    super(
      `Invalid issuer \`${String(issuer)}\`, the \`iss\` must be \`${expect}\``,
    );
  }
}

export class JWTErrorInvalidSubject extends JWTError {
  constructor(subject: unknown, expect: string) {
    super(
      `Invalid subject \`${String(subject)}\`, the \`sub\` must be \`${expect}\``,
    );
  }
}

export class JWTErrorInvalidAudience extends JWTError {
  constructor(audience: unknown, expect: string | string[]) {
    const expected = Array.isArray(expect) ? expect.join(", ") : expect;
    const actual =
      typeof audience === "string"
        ? audience
        : (JSON.stringify(audience) ?? String(audience));
    super(
      `Invalid audience \`${actual}\`, the \`aud\` must be one of \`${expected}\``,
    );
  }
}

export class JWTErrorExpired extends JWTError {
  constructor(expiredAt: number) {
    super(`Token expired at ${formatTimestamp(expiredAt)}`);
  }
}

export class JWTErrorNotBefore extends JWTError {
  constructor(notBefore: number) {
    super(`Token not before ${formatTimestamp(notBefore)}`);
  }
}

export class JWTErrorTokenTooOld extends JWTError {
  constructor(issuedAt: number, maxTokenAge: number) {
    super(
      `Token issued at ${formatTimestamp(issuedAt)} is older than the maximum token age of ${maxTokenAge} seconds`,
    );
  }
}

export class JWTErrorInvalidJwtId extends JWTError {
  constructor(jwtId: unknown, expect: string) {
    super(
      `Invalid jwt id \`${String(jwtId)}\`, the \`jti\` must be \`${expect}\``,
    );
  }
}

export class JWTErrorInvalidSignature extends JWTError {
  constructor() {
    super("Invalid signature");
  }
}

export class JWTErrorPublicKeyNotFound extends JWTError {
  constructor() {
    super("Public key not found");
  }
}

export class JWTErrorInvalidTokenLength extends JWTError {
  constructor(len: number) {
    super(
      `Invalid token parts length \`${len}\`, the token parts length must be \`3\``,
    );
  }
}

export class JWTErrorInvalidAlgorithm extends JWTError {
  constructor(algorithm: unknown, expect: string) {
    super(
      `Invalid algorithm \`${String(algorithm)}\`, the \`alg\` must be \`${expect}\``,
    );
  }
}

export class JWTErrorInvalidToken extends JWTError {
  constructor(reason: string) {
    super(`Invalid token, ${reason}`);
  }
}

/**
 * A token that could not be decoded or parsed.
 *
 * This is a subclass of {@link JWTErrorInvalidToken} so callers that already
 * catch `JWTErrorInvalidToken` keep working.
 */
export class JWTErrorMalformed extends JWTErrorInvalidToken {
  constructor(reason: string) {
    super(reason);
  }
}
