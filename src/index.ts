import {
  constants,
  createHmac,
  createPrivateKey,
  createPublicKey,
  createSecretKey,
  createSign,
  createVerify,
  JsonWebKeyInput,
  KeyObject,
  PrivateKeyInput,
  PublicKeyInput,
  timingSafeEqual,
} from "crypto";
import {
  JWTErrorAlgorithmNotSupport,
  JWTErrorExpirationRequired,
  JWTErrorExpired,
  JWTErrorInvalidAlgorithm,
  JWTErrorInvalidAudience,
  JWTErrorInvalidIssuer,
  JWTErrorInvalidJwtId,
  JWTErrorInvalidKey,
  JWTErrorMalformed,
  JWTErrorInvalidSignature,
  JWTErrorInvalidSubject,
  JWTErrorInvalidToken,
  JWTErrorInvalidTokenLength,
  JWTErrorInvalidType,
  JWTErrorNotBefore,
  JWTErrorPrivateKeyNotFound,
  JWTErrorPublicKeyNotFound,
  JWTErrorSecretNotFound,
  JWTErrorTokenTooOld,
} from "./error";

/**
 * A symmetric secret, or an asymmetric key.
 *
 * A PEM string is only accepted when it is passed through
 * `{ privateKey }` or `{ publicKey }`. Passing a PEM string directly is
 * rejected, because it would otherwise silently be used as an HMAC secret.
 */
export type JWTKeySecret = string | Buffer | KeyObject;

export interface JWTKeySecretObject {
  secret: JWTKeySecret;
}

export interface JWTKeyPrivateKey {
  privateKey: PrivateKeyInput | string | Buffer | JsonWebKeyInput | KeyObject;
}

export interface JWTKeyPublicKey {
  publicKey: PublicKeyInput | string | Buffer | JsonWebKeyInput | KeyObject;
}

/**
 * The key used to sign and verify the token.
 *
 * Use one of:
 *
 * - a string / Buffer / secret `KeyObject`
 * - `{ secret }`
 * - `{ privateKey }`
 * - `{ publicKey }`
 * - `{ privateKey, publicKey }`
 */
export type JWTKey =
  | JWTKeySecret
  | JWTKeySecretObject
  | JWTKeyPrivateKey
  | JWTKeyPublicKey
  | (JWTKeyPrivateKey & JWTKeyPublicKey);

/**
 * The algorithm used to sign the token
 *
 * HS - HMAC with SHA
 *
 * PS - RSA (RSASSA-PSS) with SHA
 *
 * RS - RSA (RSASSA-PKCS1-v1_5) with SHA
 *
 * ES - ECDSA with SHA
 */
export type JWTAlgorithm =
  | "HS256"
  | "HS384"
  | "HS512"
  | "PS256"
  | "PS384"
  | "PS512"
  | "RS256"
  | "RS384"
  | "RS512"
  | "ES256"
  | "ES256K"
  | "ES384"
  | "ES512";

/**
 * Options for the JWT class
 */
export interface JWTOptions {
  /**
   * The algorithm used to sign the token
   */
  algorithm?: JWTAlgorithm | string;
  /**
   * Issuer
   *
   * If set, the token `iss` will be set to this value when sign.
   *
   * If set, the token `iss` must be same value
   */
  issuer?: string;
  /**
   * Subject
   *
   * If set, the token `sub` will be set to this value when sign.
   *
   * If set, the token `sub` must be same value
   */
  subject?: string;
  /**
   * Audience
   *
   * If set, the token `aud` will be set to this value when sign.
   *
   * If set, the token `aud` must contain at least one of these values
   */
  audience?: string | string[];
  /**
   * Key ID
   *
   * If set, the token `kid` will be set to this value when sign.
   *
   * If set, the token `kid` must be same value
   */
  kid?: string;
  /**
   * Expiration time, in seconds
   *
   * If set, the token `exp` will be set to the value
   */
  expirationTime?: number;
  /**
   * Not before, in seconds
   *
   * If set, the token `nbf` will be set to the value
   */
  notBefore?: number;
  /**
   * Issued at, in seconds
   *
   * If set, the token `iat` will be set to the value
   */
  issuedAt?: number;
  /**
   * JWT ID
   *
   * If set, the token `jti` will be set to this value when sign.
   *
   * If set, the token `jti` must be same value
   */
  jwtID?: string;
  /**
   * Require the `exp` claim when signing and verifying.
   *
   * Defaults to `false`; `exp` is optional. Set to `true` to reject tokens
   * without an expiration time.
   */
  requireExpiration?: boolean;
  /**
   * Alias for `requireExpiration: false` when set to `true`.
   */
  allowNoExpiration?: boolean;
  /**
   * Clock tolerance, in seconds, applied to `exp`, `nbf` and `iat`.
   *
   * Defaults to `0`.
   */
  clockTolerance?: number;
  /**
   * Maximum token age, in seconds, measured from `iat`.
   *
   * If set, `iat` is required when verifying.
   */
  maxTokenAge?: number;
}

export interface JWTHeader {
  typ?: string;
  alg: JWTAlgorithm | string;
  kid?: string;
}

/**
 * Registered claims for a JWT
 */
export interface JWTPayloadRegisteredClaims {
  /**
   * Issuer
   */
  iss?: string | undefined;
  /**
   * Subject
   */
  sub?: string | undefined;
  /**
   * Audience
   */
  aud?: string | string[] | undefined;
  /**
   * Expiration Time, in seconds
   */
  exp?: number | undefined;
  /**
   * Not Before, in seconds
   */
  nbf?: number | undefined;
  /**
   * Issued At, in seconds
   */
  iat?: number | undefined;
  /**
   * JWT ID
   */
  jti?: string | undefined;
}

/**
 * The payload of a JWT
 *
 * If you want to use private claims, you should crypto it by yourself.
 */
export type JWTPayload = JWTPayloadRegisteredClaims & Record<string, unknown>;

export interface JWTSignOptions {
  /**
   * Issuer
   *
   * If set, the token `iss` will be set to this value when sign.
   */
  issuer?: string;
  /**
   * Subject
   *
   * If set, the token `sub` will be set to this value when sign.
   */
  subject?: string;
  /**
   * Audience
   *
   * If set, the token `aud` will be set to this value when sign.
   */
  audience?: string | string[];
  /**
   * Key ID
   *
   * If set, the token `kid` will be set to this value when sign.
   */
  kid?: string;
  /**
   * Expiration time, in seconds
   *
   * If set, the token `exp` will be set to the value
   */
  expirationTime?: number;
  /**
   * Not before, in seconds
   *
   * If set, the token `nbf` will be set to the value
   */
  notBefore?: number;
  /**
   * Issued at, in seconds
   *
   * If set, the token `iat` will be set to the value
   */
  issuedAt?: number;
  /**
   * JWT ID
   *
   * If set, the token `jti` will be set to this value when sign.
   */
  jwtID?: string;
  /**
   * Override whether the `exp` claim is required for this call.
   *
   * Defaults to the value configured on the instance.
   */
  requireExpiration?: boolean;
  /**
   * Alias for `requireExpiration: false` when set to `true`.
   */
  allowNoExpiration?: boolean;
}

export interface JWTVerifyOptions {
  /**
   * Issuer
   *
   * If set, the token `iss` must be same value
   */
  issuer?: string;
  /**
   * Subject
   *
   * If set, the token `sub` must be same value
   */
  subject?: string;
  /**
   * Audience
   *
   * If set, the token `aud` must contain at least one of these values
   */
  audience?: string | string[];
  /**
   * Key ID
   *
   * If set, the token `kid` must be same value
   */
  kid?: string;
  /**
   * Current time, in milliseconds
   *
   * If set, the token will check if the current time is less than the expiration time
   *
   * If not set, the current time will be set to `Date.now()`
   */
  currentTime?: number;
  /**
   * JWT ID
   *
   * If set, the token `jti` must be same value
   */
  jwtID?: string;
  /**
   * Override whether the `exp` claim is required for this call.
   *
   * Defaults to the value configured on the instance.
   */
  requireExpiration?: boolean;
  /**
   * Alias for `requireExpiration: false` when set to `true`.
   */
  allowNoExpiration?: boolean;
  /**
   * Clock tolerance, in seconds, applied to `exp`, `nbf` and `iat`.
   *
   * Defaults to the value configured on the instance, or `0`.
   */
  clockTolerance?: number;
  /**
   * Maximum token age, in seconds, measured from `iat`.
   *
   * If set, `iat` is required.
   */
  maxTokenAge?: number;
}

type JWTAlgorithmFamily = "hmac" | "rsa" | "pss" | "ec";

interface JWTAlgorithmInfo {
  readonly family: JWTAlgorithmFamily;
  readonly hash: string;
  readonly curve?: string;
  readonly signatureLength?: number;
}

const JWT_ALGORITHM_MAP: Record<string, JWTAlgorithmInfo | undefined> = {
  HS256: { family: "hmac", hash: "sha256" },
  HS384: { family: "hmac", hash: "sha384" },
  HS512: { family: "hmac", hash: "sha512" },
  RS256: { family: "rsa", hash: "sha256" },
  RS384: { family: "rsa", hash: "sha384" },
  RS512: { family: "rsa", hash: "sha512" },
  PS256: { family: "pss", hash: "sha256" },
  PS384: { family: "pss", hash: "sha384" },
  PS512: { family: "pss", hash: "sha512" },
  ES256: {
    family: "ec",
    hash: "sha256",
    curve: "prime256v1",
    signatureLength: 64,
  },
  ES256K: {
    family: "ec",
    hash: "sha256",
    curve: "secp256k1",
    signatureLength: 64,
  },
  ES384: {
    family: "ec",
    hash: "sha384",
    curve: "secp384r1",
    signatureLength: 96,
  },
  ES512: {
    family: "ec",
    hash: "sha512",
    curve: "secp521r1",
    signatureLength: 132,
  },
};

const JWT_REGISTERED_CLAIMS = [
  "iss",
  "sub",
  "aud",
  "exp",
  "nbf",
  "iat",
  "jti",
] as const;

const JWT_PEM_MARKER = Buffer.from("-----BEGIN");

const JWT_MIN_SECRET_BYTES = 32;
const JWT_MIN_RSA_MODULUS_BITS = 2048;

/**
 * A class to create and verify JSON Web Tokens
 *
 * https://jwt.io/
 *
 * https://datatracker.ietf.org/doc/html/rfc7519
 */
export class JWT {
  /**
   * The secret used to sign the token
   *
   * Secret is for HS256, HS384, HS512
   */
  private readonly secret?: KeyObject | undefined;

  /**
   * The private key used to sign the token
   *
   * Private key is for RS256, RS384, RS512, ES256, ES384, ES512, PS256, PS384, PS512
   */
  private readonly privateKey?: KeyObject | undefined;
  /**
   * The public key used to verify the token
   *
   * Public key is for RS256, RS384, RS512, ES256, ES384, ES512, PS256, PS384, PS512
   */
  public readonly publicKey?: KeyObject | undefined;

  /**
   * The algorithm used to sign the token
   *
   * Set in header
   */
  public algorithm: JWTAlgorithm | string;

  /**
   * Returns the current Unix timestamp in seconds.
   * @returns The current Unix timestamp in seconds.
   */
  public get now(): number {
    return JWT.ms2s(Date.now());
  }

  public issuer?: string | undefined;
  public subject?: string | undefined;
  public audience?: string | string[] | undefined;
  public kid?: string | undefined;
  public expirationTime?: number | undefined;
  public notBefore?: number | undefined;
  public issuedAt?: number | undefined;
  public jwtID?: string | undefined;
  public requireExpiration: boolean;
  public clockTolerance: number;
  public maxTokenAge?: number | undefined;

  /**
   * Create a new JWT instance
   * @param key The secret or key used to sign and verify the token
   * @param options Options for the token
   */
  constructor(key: JWTKey, options: JWTOptions = {}) {
    let secret: KeyObject | undefined;
    let privateKey: KeyObject | undefined;
    let publicKey: KeyObject | undefined;

    if (
      typeof key === "string" ||
      Buffer.isBuffer(key) ||
      key instanceof KeyObject
    ) {
      secret = JWT.toSecretKey(key);
    } else if (typeof key === "object" && key !== null) {
      const input = key as {
        secret?: JWTKeySecret;
        privateKey?: JWTKeyPrivateKey["privateKey"];
        publicKey?: JWTKeyPublicKey["publicKey"];
      };
      const hasSecret = input.secret !== undefined;
      const hasPrivateKey = input.privateKey !== undefined;
      const hasPublicKey = input.publicKey !== undefined;

      if (hasSecret && (hasPrivateKey || hasPublicKey)) {
        throw new JWTErrorInvalidKey(
          "provide either `secret` or `privateKey` / `publicKey`, not both",
        );
      }

      if (hasSecret) {
        secret = JWT.toSecretKey(input.secret as JWTKeySecret);
      } else if (hasPrivateKey) {
        privateKey = JWT.toPrivateKey(
          input.privateKey as JWTKeyPrivateKey["privateKey"],
        );
        // derive the public key from the private key
        let derivedPublicKey: KeyObject;
        try {
          derivedPublicKey = createPublicKey(privateKey);
        } catch (error) {
          throw new JWTErrorInvalidKey(
            `invalid private key: ${JWT.errorMessage(error)}`,
          );
        }
        if (hasPublicKey) {
          const providedPublicKey = JWT.toPublicKey(
            input.publicKey as JWTKeyPublicKey["publicKey"],
          );
          let matches: boolean;
          try {
            matches = derivedPublicKey.equals(providedPublicKey);
          } catch {
            matches = false;
          }
          if (!matches) {
            throw new JWTErrorInvalidKey(
              "the provided `publicKey` does not match `privateKey`",
            );
          }
          publicKey = providedPublicKey;
        } else {
          publicKey = derivedPublicKey;
        }
      } else if (hasPublicKey) {
        publicKey = JWT.toPublicKey(
          input.publicKey as JWTKeyPublicKey["publicKey"],
        );
      } else {
        throw new JWTErrorInvalidKey(
          "the key must be a secret, a private key, or a public key",
        );
      }
    } else {
      throw new JWTErrorInvalidKey(
        "the key must be a secret, a private key, or a public key",
      );
    }

    const keyObject = secret ?? privateKey ?? publicKey;
    if (!keyObject) {
      throw new JWTErrorInvalidKey(
        "the key must be a secret, a private key, or a public key",
      );
    }

    const algorithm = options.algorithm ?? JWT.defaultAlgorithm(keyObject);
    const info = JWT.algorithmInfo(algorithm);

    if (info.family === "hmac") {
      if (!secret) {
        throw new JWTErrorInvalidKey(
          `algorithm \`${algorithm}\` requires a secret`,
        );
      }
      JWT.assertSecretKey(secret);
    } else {
      if (secret) {
        throw new JWTErrorInvalidKey(
          `algorithm \`${algorithm}\` requires an asymmetric key`,
        );
      }
      if (privateKey) JWT.assertAsymmetricKey(privateKey, algorithm);
      if (publicKey) JWT.assertAsymmetricKey(publicKey, algorithm);
    }

    this.secret = secret;
    this.privateKey = privateKey;
    this.publicKey = publicKey;
    this.algorithm = algorithm;

    this.issuer = options.issuer;
    this.subject = options.subject;
    this.audience = options.audience;
    this.kid = options.kid;
    this.expirationTime = options.expirationTime;
    this.notBefore = options.notBefore;
    this.issuedAt = options.issuedAt;
    this.jwtID = options.jwtID;
    this.requireExpiration = JWT.resolveRequireExpiration(false, options);
    this.clockTolerance = JWT.assertNonNegativeNumber(
      options.clockTolerance === undefined ? 0 : options.clockTolerance,
      "clockTolerance",
    );
    this.maxTokenAge =
      options.maxTokenAge === undefined
        ? undefined
        : JWT.assertNonNegativeNumber(options.maxTokenAge, "maxTokenAge");

    if (this.expirationTime !== undefined) {
      JWT.assertNumericDate(this.expirationTime, "expirationTime");
    }
    if (this.notBefore !== undefined) {
      JWT.assertNumericDate(this.notBefore, "notBefore");
    }
    if (this.issuedAt !== undefined) {
      JWT.assertNumericDate(this.issuedAt, "issuedAt");
    }
    if (this.audience !== undefined) {
      JWT.assertAudience(this.audience, "audience");
    }
    for (const [name, value] of [
      ["issuer", this.issuer],
      ["subject", this.subject],
      ["jwtID", this.jwtID],
      ["kid", this.kid],
    ] as const) {
      if (value !== undefined && typeof value !== "string") {
        throw new JWTErrorInvalidToken(`the \`${name}\` must be a string`);
      }
    }
  }

  /**
   * @returns The header of the token
   */
  private buildHeader(options: JWTSignOptions = {}): JWTHeader {
    const kid = options.kid ?? this.kid;
    if (kid !== undefined) JWT.assertString(kid, "kid");

    const header: JWTHeader = {
      alg: this.algorithm,
      typ: "JWT",
    };
    if (kid !== undefined) header.kid = kid;

    return header;
  }

  private buildPayload(
    input: JWTPayload,
    options: JWTSignOptions = {},
  ): JWTPayload {
    if (typeof input !== "object" || input === null || Array.isArray(input)) {
      throw new JWTErrorInvalidToken("the payload must be a JSON object");
    }

    const rc: JWTPayloadRegisteredClaims = {
      iss: this.issuer ?? options.issuer,
      sub: this.subject ?? options.subject,
      aud: this.audience ?? options.audience,
      exp: this.expirationTime ?? options.expirationTime,
      nbf: this.notBefore ?? options.notBefore,
      iat: this.issuedAt ?? options.issuedAt ?? this.now,
      jti: this.jwtID ?? options.jwtID,
    };

    const payload: Record<string, unknown> = { ...rc };
    // `undefined` means "not provided", it must not override a registered
    // claim with `undefined` (JSON.stringify would silently drop it).
    for (const [name, value] of Object.entries(input)) {
      if (value !== undefined) payload[name] = value;
    }
    for (const claim of JWT_REGISTERED_CLAIMS) {
      if (payload[claim] === undefined) delete payload[claim];
    }

    this.checkSignPayload(payload, options);

    return payload as JWTPayload;
  }

  private checkSignPayload(
    payload: Record<string, unknown>,
    options: JWTSignOptions = {},
  ): void {
    const requireExpiration = JWT.resolveRequireExpiration(
      this.requireExpiration,
      options,
    );
    if (payload.exp === undefined) {
      if (requireExpiration) throw new JWTErrorExpirationRequired();
    } else {
      JWT.assertNumericDate(payload.exp, "exp");
    }

    if (payload.nbf !== undefined) JWT.assertNumericDate(payload.nbf, "nbf");
    if (payload.iat !== undefined) JWT.assertNumericDate(payload.iat, "iat");

    for (const claim of ["iss", "sub", "jti"] as const) {
      if (payload[claim] !== undefined) {
        JWT.assertString(payload[claim], claim);
      }
    }
    if (payload.aud !== undefined) JWT.assertAudience(payload.aud, "aud");

    const kid = options.kid ?? this.kid;
    if (kid !== undefined) JWT.assertString(kid, "kid");
  }

  private buildSignature(
    input: string,
    algorithm: JWTAlgorithm | string,
    encoding: BufferEncoding,
  ): string {
    const info = JWT.algorithmInfo(algorithm);
    switch (info.family) {
      case "hmac":
        return this.buildSignatureHmac(input, algorithm, encoding);
      case "rsa":
      case "pss":
      case "ec":
        return this.buildSignatureAsymmetric(input, algorithm, encoding);
    }
  }

  private buildSignatureHmac(
    input: string,
    algorithm: JWTAlgorithm | string,
    encoding: BufferEncoding,
  ): string {
    if (!this.secret) throw new JWTErrorSecretNotFound();

    const hmac = createHmac(JWT.hashAlgorithm(algorithm), this.secret);
    hmac.update(input, encoding);

    return hmac.digest("base64url");
  }

  private buildSignatureAsymmetric(
    input: string,
    algorithm: JWTAlgorithm | string,
    encoding: BufferEncoding,
  ): string {
    if (!this.privateKey) throw new JWTErrorPrivateKeyNotFound();

    const info = JWT.algorithmInfo(algorithm);
    const sign = createSign(info.hash);
    sign.update(input, encoding);
    sign.end();

    switch (info.family) {
      case "ec":
        return sign.sign(
          { key: this.privateKey, dsaEncoding: "ieee-p1363" },
          "base64url",
        );
      case "pss":
        return sign.sign(
          {
            key: this.privateKey,
            padding: constants.RSA_PKCS1_PSS_PADDING,
            saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
          },
          "base64url",
        );
      default:
        return sign.sign(this.privateKey, "base64url");
    }
  }

  /**
   * @param input The payload of the token
   * @returns The signed token
   */
  public sign(input: JWTPayload, options: JWTSignOptions = {}): string {
    const h = JWT.encode(this.buildHeader(options));
    const p = JWT.encode(this.buildPayload(input, options));

    const hp = `${h}.${p}`;

    const s = this.buildSignature(hp, this.algorithm, "utf-8");

    return `${hp}.${s}`;
  }

  private checkHeader(input: JWTHeader, options: JWTVerifyOptions = {}) {
    // the header is not trusted, check the types before use
    const typ: unknown = input.typ;
    if (typ !== undefined && typeof typ !== "string") {
      throw new JWTErrorInvalidToken("the `typ` must be a string");
    }
    if (typ !== undefined && typ !== "JWT") {
      throw new JWTErrorInvalidType(typ);
    }

    const alg: unknown = input.alg;
    if (typeof alg !== "string") {
      throw new JWTErrorInvalidToken("the `alg` must be a string");
    }
    // the token must be signed by the algorithm of this instance
    if (alg !== this.algorithm) {
      throw new JWTErrorInvalidAlgorithm(alg, this.algorithm);
    }
    // the algorithm must be supported, even if the instance was mutated
    JWT.algorithmInfo(alg);

    const kid: unknown = input.kid;
    if (kid !== undefined && typeof kid !== "string") {
      throw new JWTErrorInvalidToken("the `kid` must be a string");
    }
    const expectedKid = options.kid ?? this.kid;
    if (expectedKid !== undefined && kid !== expectedKid) {
      throw new JWTErrorInvalidToken(`the \`kid\` must be \`${expectedKid}\``);
    }
  }

  private checkPayload(input: JWTPayload, options: JWTVerifyOptions = {}) {
    const payload = input as Record<string, unknown>;

    // check issuer
    const iss = this.issuer ?? options.issuer;
    if (
      iss !== undefined &&
      (typeof payload.iss !== "string" || payload.iss !== iss)
    ) {
      throw new JWTErrorInvalidIssuer(payload.iss, iss);
    }

    // check subject
    const sub = this.subject ?? options.subject;
    if (
      sub !== undefined &&
      (typeof payload.sub !== "string" || payload.sub !== sub)
    ) {
      throw new JWTErrorInvalidSubject(payload.sub, sub);
    }

    // check audience
    const aud = this.audience ?? options.audience;
    if (aud !== undefined) {
      const expect = Array.isArray(aud) ? aud : [aud];
      let actual: string[];
      if (payload.aud === undefined) {
        actual = [];
      } else if (typeof payload.aud === "string") {
        actual = [payload.aud];
      } else if (
        Array.isArray(payload.aud) &&
        payload.aud.every((item) => typeof item === "string")
      ) {
        actual = payload.aud as string[];
      } else {
        throw new JWTErrorInvalidAudience(payload.aud, aud);
      }
      if (!expect.some((item) => actual.includes(item))) {
        throw new JWTErrorInvalidAudience(payload.aud, aud);
      }
    }

    // check jwt id
    const jti = this.jwtID ?? options.jwtID;
    if (
      jti !== undefined &&
      (typeof payload.jti !== "string" || payload.jti !== jti)
    ) {
      throw new JWTErrorInvalidJwtId(payload.jti, jti);
    }

    const currentTime =
      options.currentTime === undefined ? Date.now() : options.currentTime;
    if (typeof currentTime !== "number" || !Number.isFinite(currentTime)) {
      throw new TypeError("The `currentTime` must be a finite number");
    }
    const now = JWT.ms2s(currentTime);
    const clockTolerance =
      options.clockTolerance === undefined
        ? this.clockTolerance
        : JWT.assertNonNegativeNumber(options.clockTolerance, "clockTolerance");
    const maxTokenAge =
      options.maxTokenAge === undefined
        ? this.maxTokenAge
        : options.maxTokenAge;
    const maxAge =
      maxTokenAge === undefined
        ? undefined
        : JWT.assertNonNegativeNumber(maxTokenAge, "maxTokenAge");

    // check expiration time, the current time must be before `exp`
    const requireExpiration = JWT.resolveRequireExpiration(
      this.requireExpiration,
      options,
    );
    if (payload.exp === undefined) {
      if (requireExpiration) throw new JWTErrorExpirationRequired();
    } else {
      const exp = JWT.assertNumericDate(payload.exp, "exp");
      if (exp <= now - clockTolerance) throw new JWTErrorExpired(exp);
    }

    // check not before
    if (payload.nbf !== undefined) {
      const nbf = JWT.assertNumericDate(payload.nbf, "nbf");
      if (nbf > now + clockTolerance) throw new JWTErrorNotBefore(nbf);
    }

    // check issued at
    let issuedAt: number | undefined;
    if (payload.iat !== undefined) {
      issuedAt = JWT.assertNumericDate(payload.iat, "iat");
    }

    // check maximum token age
    if (maxAge !== undefined) {
      if (issuedAt === undefined) {
        throw new JWTErrorInvalidToken(
          "the `iat` is required when `maxTokenAge` is set",
        );
      }
      if (now - issuedAt > maxAge + clockTolerance) {
        throw new JWTErrorTokenTooOld(issuedAt, maxAge);
      }
    }
  }

  private checkSignature(
    signature: string,
    input: string,
    algorithm: JWTAlgorithm | string,
    encoding: BufferEncoding = "utf-8",
  ) {
    let sig: Buffer;
    try {
      sig = JWT.decodeBase64Url(signature);
    } catch {
      throw new JWTErrorInvalidSignature();
    }

    const info = JWT.algorithmInfo(algorithm);
    if (info.family === "hmac") {
      return this.checkSignatureHmac(sig, input, algorithm, encoding);
    }
    return this.checkSignatureAsymmetric(sig, input, algorithm, encoding);
  }

  private checkSignatureHmac(
    signature: Buffer,
    input: string,
    algorithm: JWTAlgorithm | string,
    encoding: BufferEncoding = "utf-8",
  ) {
    const expect = Buffer.from(
      this.buildSignatureHmac(input, algorithm, encoding),
      "base64url",
    );
    // compare in constant time
    if (
      expect.length !== signature.length ||
      !timingSafeEqual(expect, signature)
    ) {
      throw new JWTErrorInvalidSignature();
    }
  }

  private checkSignatureAsymmetric(
    signature: Buffer,
    input: string,
    algorithm: JWTAlgorithm | string,
    encoding: BufferEncoding = "utf-8",
  ) {
    if (!this.publicKey) {
      throw new JWTErrorPublicKeyNotFound();
    }

    const info = JWT.algorithmInfo(algorithm);
    if (
      info.family === "ec" &&
      info.signatureLength !== undefined &&
      signature.length !== info.signatureLength
    ) {
      throw new JWTErrorInvalidSignature();
    }

    const verify = createVerify(info.hash);
    verify.update(input, encoding);
    verify.end();

    let valid: boolean;
    try {
      switch (info.family) {
        case "ec":
          valid = verify.verify(
            { key: this.publicKey, dsaEncoding: "ieee-p1363" },
            signature,
          );
          break;
        case "pss":
          valid = verify.verify(
            {
              key: this.publicKey,
              padding: constants.RSA_PKCS1_PSS_PADDING,
              saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
            },
            signature,
          );
          break;
        default:
          valid = verify.verify(this.publicKey, signature);
          break;
      }
    } catch {
      // Node may throw for malformed signatures instead of returning false.
      throw new JWTErrorInvalidSignature();
    }

    if (!valid) {
      throw new JWTErrorInvalidSignature();
    }
  }

  /**
   * @param input The token to verify
   * @returns The payload of the token
   */
  public verify<T extends JWTPayload = JWTPayload>(
    input: string,
    options: JWTVerifyOptions = {},
  ): T {
    if (typeof input !== "string") {
      throw new JWTErrorInvalidToken("the token must be a string");
    }
    // the token must be exactly 3 parts, limit the split for a huge input
    const parts = input.split(".", 4);
    if (parts.length !== 3) {
      throw new JWTErrorInvalidTokenLength(parts.length);
    }
    const [header, payload, signature] = parts as [string, string, string];

    // decode the header only to learn the algorithm, never trust it before
    // the signature is verified
    const h = JWT.decodeObject<JWTHeader>(header, "header");
    this.checkHeader(h, options);

    // check signature, before anything in payload is trusted
    const hp = `${header}.${payload}`;
    this.checkSignature(signature, hp, h.alg);

    // check payload
    const p = JWT.decodeObject<T>(payload, "payload");
    this.checkPayload(p, options);

    return p;
  }

  /**
   * Decode a token part, which must be a JSON object
   * @param data The base64 url encoded data
   * @param part The name of the part, used in error message
   * @returns The decoded object
   */
  private static decodeObject<T>(data: string, part: string): T {
    let r: unknown;
    try {
      r = JWT.decode(data);
    } catch {
      throw new JWTErrorMalformed(`the ${part} is not valid base64url or JSON`);
    }
    if (typeof r !== "object" || r === null || Array.isArray(r)) {
      throw new JWTErrorMalformed(`the ${part} must be a JSON object`);
    }
    return r as T;
  }

  /**
   * Read hash algorithm
   * @param algorithm jwt algorithm
   * @returns hash algorithm
   */
  public static hashAlgorithm(algorithm: JWTAlgorithm | string): string {
    return JWT.algorithmInfo(algorithm).hash;
  }

  private static algorithmInfo(
    algorithm: JWTAlgorithm | string,
  ): JWTAlgorithmInfo {
    if (
      typeof algorithm !== "string" ||
      !Object.prototype.hasOwnProperty.call(JWT_ALGORITHM_MAP, algorithm)
    ) {
      throw new JWTErrorAlgorithmNotSupport(String(algorithm));
    }
    const info = JWT_ALGORITHM_MAP[algorithm];
    if (!info) {
      throw new JWTErrorAlgorithmNotSupport(algorithm);
    }
    return info;
  }

  private static defaultAlgorithm(key: KeyObject): JWTAlgorithm {
    if (key.type === "secret") return "HS256";

    switch (key.asymmetricKeyType) {
      case "rsa":
        return "RS256";
      case "rsa-pss":
        return "PS256";
      case "ec": {
        const curve = JWT.normalizeCurve(key.asymmetricKeyDetails?.namedCurve);
        switch (curve) {
          case "prime256v1":
            return "ES256";
          case "secp384r1":
            return "ES384";
          case "secp521r1":
            return "ES512";
          case "secp256k1":
            return "ES256K";
          default:
            throw new JWTErrorInvalidKey(
              `unsupported EC curve \`${String(curve)}\``,
            );
        }
      }
      default:
        throw new JWTErrorInvalidKey(
          `unsupported key type \`${String(key.asymmetricKeyType)}\``,
        );
    }
  }

  private static normalizeCurve(curve: string | undefined): string | undefined {
    switch (curve) {
      case "P-256":
      case "prime256v1":
      case "secp256r1":
        return "prime256v1";
      case "P-384":
      case "secp384r1":
        return "secp384r1";
      case "P-521":
      case "secp521r1":
        return "secp521r1";
      case "secp256k1":
        return "secp256k1";
      default:
        return curve;
    }
  }

  private static toSecretKey(input: JWTKeySecret): KeyObject {
    if (input instanceof KeyObject) {
      if (input.type !== "secret") {
        throw new JWTErrorInvalidKey(
          "an asymmetric key must be passed as `privateKey` or `publicKey`",
        );
      }
      JWT.assertSecretKey(input);
      return input;
    }

    let buf: Buffer;
    if (typeof input === "string") {
      buf = Buffer.from(input, "utf-8");
    } else if (Buffer.isBuffer(input)) {
      buf = input;
    } else {
      throw new JWTErrorInvalidKey(
        "the secret must be a string, a Buffer, or a secret KeyObject",
      );
    }

    if (buf.includes(JWT_PEM_MARKER)) {
      throw new JWTErrorInvalidKey(
        "a PEM key must be passed as `privateKey` or `publicKey`",
      );
    }

    let key: KeyObject;
    try {
      key = createSecretKey(buf);
    } catch (error) {
      throw new JWTErrorInvalidKey(
        `invalid secret: ${JWT.errorMessage(error)}`,
      );
    }
    JWT.assertSecretKey(key);
    return key;
  }

  private static toPrivateKey(
    input: JWTKeyPrivateKey["privateKey"],
  ): KeyObject {
    if (input instanceof KeyObject) {
      if (input.type !== "private") {
        throw new JWTErrorInvalidKey("`privateKey` must be a private key");
      }
      return input;
    }
    try {
      return createPrivateKey(input);
    } catch (error) {
      throw new JWTErrorInvalidKey(
        `invalid private key: ${JWT.errorMessage(error)}`,
      );
    }
  }

  private static toPublicKey(input: JWTKeyPublicKey["publicKey"]): KeyObject {
    if (input instanceof KeyObject) {
      if (input.type === "public") return input;
      if (input.type === "private") {
        try {
          return createPublicKey(input);
        } catch (error) {
          throw new JWTErrorInvalidKey(
            `invalid public key: ${JWT.errorMessage(error)}`,
          );
        }
      }
      throw new JWTErrorInvalidKey(
        "`publicKey` must be a public or private key",
      );
    }
    try {
      return createPublicKey(input);
    } catch (error) {
      throw new JWTErrorInvalidKey(
        `invalid public key: ${JWT.errorMessage(error)}`,
      );
    }
  }

  private static assertSecretKey(key: KeyObject): void {
    if (key.type !== "secret") {
      throw new JWTErrorInvalidKey("the secret must be a symmetric key");
    }
    if ((key.symmetricKeySize ?? 0) < JWT_MIN_SECRET_BYTES) {
      throw new JWTErrorInvalidKey(
        `the secret must be at least ${JWT_MIN_SECRET_BYTES} bytes`,
      );
    }
  }

  private static assertAsymmetricKey(
    key: KeyObject,
    algorithm: JWTAlgorithm | string,
  ): void {
    const info = JWT.algorithmInfo(algorithm);
    const type = key.asymmetricKeyType;
    const details = key.asymmetricKeyDetails;

    if (info.family === "rsa" || info.family === "pss") {
      if (type !== "rsa" && !(info.family === "pss" && type === "rsa-pss")) {
        throw new JWTErrorInvalidKey(
          `algorithm \`${algorithm}\` requires an RSA key`,
        );
      }
      const modulusLength = details?.modulusLength ?? 0;
      if (modulusLength < JWT_MIN_RSA_MODULUS_BITS) {
        throw new JWTErrorInvalidKey(
          `the RSA modulus must be at least ${JWT_MIN_RSA_MODULUS_BITS} bits`,
        );
      }
      return;
    }

    if (info.family === "ec") {
      if (type !== "ec") {
        throw new JWTErrorInvalidKey(
          `algorithm \`${algorithm}\` requires an EC key`,
        );
      }
      const curve = JWT.normalizeCurve(details?.namedCurve);
      if (curve !== info.curve) {
        throw new JWTErrorInvalidKey(
          `algorithm \`${algorithm}\` requires the \`${String(info.curve)}\` curve`,
        );
      }
      return;
    }

    throw new JWTErrorInvalidKey(
      `algorithm \`${algorithm}\` requires a secret`,
    );
  }

  private static errorMessage(error: unknown): string {
    return error instanceof Error ? error.message : String(error);
  }

  private static resolveRequireExpiration(
    defaultValue: boolean,
    options: { requireExpiration?: boolean; allowNoExpiration?: boolean },
  ): boolean {
    if (options.requireExpiration !== undefined) {
      if (typeof options.requireExpiration !== "boolean") {
        throw new TypeError("The `requireExpiration` must be a boolean");
      }
      return options.requireExpiration;
    }
    if (options.allowNoExpiration !== undefined) {
      if (typeof options.allowNoExpiration !== "boolean") {
        throw new TypeError("The `allowNoExpiration` must be a boolean");
      }
      return !options.allowNoExpiration;
    }
    return defaultValue;
  }

  private static assertNumericDate(value: unknown, claim: string): number {
    if (typeof value !== "number" || !Number.isFinite(value)) {
      throw new JWTErrorInvalidToken(
        `the \`${claim}\` must be a finite number`,
      );
    }
    return value;
  }

  private static assertNonNegativeNumber(value: unknown, name: string): number {
    if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
      throw new TypeError(
        `The \`${name}\` must be a non-negative finite number`,
      );
    }
    return value;
  }

  private static assertString(value: unknown, claim: string): string {
    if (typeof value !== "string") {
      throw new JWTErrorInvalidToken(`the \`${claim}\` must be a string`);
    }
    return value;
  }

  private static assertAudience(
    value: unknown,
    claim: string,
  ): string | string[] {
    if (typeof value === "string") return value;
    if (
      Array.isArray(value) &&
      value.every((item) => typeof item === "string")
    ) {
      return value as string[];
    }
    throw new JWTErrorInvalidToken(
      `the \`${claim}\` must be a string or an array of strings`,
    );
  }

  /**
   * Decode base64 url data
   * @param data The base64 encoded data
   * @returns The decoded data
   */
  public static decode<T = unknown>(
    data: string,
    encoding: BufferEncoding = "utf-8",
  ): T {
    const text = JWT.decodeBase64Url(data).toString(encoding);
    try {
      return JSON.parse(text) as T;
    } catch {
      throw new JWTErrorMalformed("the token is not valid JSON");
    }
  }

  /**
   * Decode a base64url segment, rejecting anything that is not the canonical
   * unpadded encoding. This prevents multiple valid serializations of the same
   * token from bypassing exact-string checks.
   */
  private static decodeBase64Url(data: string): Buffer {
    if (typeof data !== "string" || !/^[A-Za-z0-9_-]*$/.test(data)) {
      throw new JWTErrorMalformed("the token is not valid base64url");
    }
    const decoded = Buffer.from(data, "base64url");
    if (decoded.toString("base64url") !== data) {
      throw new JWTErrorMalformed("the token is not canonical base64url");
    }
    return decoded;
  }

  /**
   * Encode data to base64 url
   * @param data The data to encode
   * @returns The base64 encoded data
   */
  public static encode(
    data: unknown,
    encoding: BufferEncoding = "utf-8",
  ): string {
    return Buffer.from(JSON.stringify(data), encoding).toString("base64url");
  }

  /**
   * Parse the token
   * @param input The token to parse
   * @returns The header, payload, and signature of the token
   */
  public static parse(input: string): [string, string, string] {
    if (typeof input !== "string") {
      throw new JWTErrorInvalidToken("the token must be a string");
    }
    const r = input.split(".", 4);
    if (r.length !== 3) {
      throw new JWTErrorInvalidTokenLength(r.length);
    }
    for (const part of r) {
      if (part.length === 0) {
        throw new JWTErrorMalformed("the token has an empty part");
      }
      JWT.decodeBase64Url(part);
    }

    return r as [string, string, string];
  }

  /**
   * Converts a time in milliseconds to seconds.
   * @param ms The time in milliseconds.
   * @returns The time in seconds.
   */
  public static ms2s(ms: number): number {
    return Math.floor(ms / 1000.0);
  }
}

export * from "./error";

export default JWT;
