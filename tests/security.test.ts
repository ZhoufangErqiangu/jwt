import { strictEqual, throws } from "node:assert";
import { createHmac, generateKeyPairSync } from "node:crypto";
import { describe, test } from "node:test";
import JWT, {
  JWTError,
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
  JWTErrorNotBefore,
  JWTErrorTokenTooOld,
  JWTHeader,
} from "../src";

// Test fixture only: this is not a real credential.
// gitleaks:allow
// trufflehog:ignore
const SECRET = "a-string-secret-at-least-256-bits-long"; // pragma: allowlist secret
const FUTURE = 4102444800;

const RSA_2048 = generateKeyPairSync("rsa", { modulusLength: 2048 });
const RSA_1024 = generateKeyPairSync("rsa", { modulusLength: 1024 });
const EC_P256 = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const EC_P384 = generateKeyPairSync("ec", { namedCurve: "secp384r1" });
const EC_P521 = generateKeyPairSync("ec", { namedCurve: "secp521r1" });
const EC_K1 = generateKeyPairSync("ec", { namedCurve: "secp256k1" });

const RSA_PUBLIC_PEM = RSA_2048.publicKey
  .export({ type: "spki", format: "pem" })
  .toString();

function signRaw(
  payload: unknown,
  secret: string | Buffer = SECRET,
  header: Record<string, unknown> = { alg: "HS256", typ: "JWT" },
): string {
  const h = JWT.encode(header);
  const p = JWT.encode(payload);
  const algorithm = String(header.alg);
  const hash =
    algorithm === "HS384"
      ? "sha384"
      : algorithm === "HS512"
        ? "sha512"
        : "sha256";
  const s = createHmac(hash, secret).update(`${h}.${p}`).digest("base64url");
  return `${h}.${p}.${s}`;
}

function decodeHeader(token: string): JWTHeader {
  return JWT.decode<JWTHeader>(JWT.parse(token)[0]);
}

describe("J1 expiration is optional but must be a finite number when present", () => {
  const jwt = new JWT(SECRET);

  test("exp is optional by default", () => {
    const token = jwt.sign({ a: 1 });
    strictEqual(jwt.verify(token).a, 1);
    strictEqual(jwt.sign({ a: 1, exp: undefined }).split(".").length, 3);
  });

  test("requireExpiration: true opts in", () => {
    const strict = new JWT(SECRET, { requireExpiration: true });
    throws(() => strict.sign({ a: 1 }), JWTErrorExpirationRequired);
    throws(
      () => strict.sign({ a: 1, exp: undefined }),
      JWTErrorExpirationRequired,
    );

    const token = strict.sign({ a: 1, exp: FUTURE });
    strictEqual(strict.verify(token).a, 1);
    throws(() => strict.verify(jwt.sign({ a: 1 })), JWTErrorExpirationRequired);
    strictEqual(
      strict.verify(jwt.sign({ a: 1 }), { requireExpiration: false }).a,
      1,
    );
  });

  test("allowNoExpiration can override an instance that requires exp", () => {
    const strict = new JWT(SECRET, { requireExpiration: true });
    const token = strict.sign({ a: 1 }, { allowNoExpiration: true });
    strictEqual(strict.verify(token, { allowNoExpiration: true }).a, 1);
  });

  test("malformed options cannot disable an explicit requirement", () => {
    const strict = new JWT(SECRET, { requireExpiration: true });
    const token = strict.sign({ exp: FUTURE });
    throws(
      () => strict.verify(token, { requireExpiration: null as never }),
      TypeError,
    );
    throws(
      () => strict.verify(token, { currentTime: null as never }),
      TypeError,
    );
  });

  test("invalid exp values cannot be signed", () => {
    for (const value of ["0", null, NaN, Infinity, -Infinity]) {
      throws(() => jwt.sign({ exp: value } as never), JWTError);
    }
    throws(() => jwt.sign({ a: 1 }, { expirationTime: Infinity }), JWTError);
  });

  test("undefined input exp does not override a configured expirationTime", () => {
    const token = jwt.sign({ a: 1, exp: undefined }, { expirationTime: 100 });
    strictEqual(jwt.verify(token, { currentTime: 0 }).exp, 100);
  });

  test("invalid exp values cannot be verified", () => {
    for (const value of [null, "0", NaN, Infinity]) {
      throws(() => jwt.verify(signRaw({ exp: value })), JWTErrorInvalidToken);
    }
    strictEqual(jwt.verify(signRaw({ a: 1 })).a, 1);
  });
});

describe("J2 key type confusion is rejected", () => {
  test("PEM strings are never treated as HMAC secrets", () => {
    throws(() => new JWT(RSA_PUBLIC_PEM as never), JWTErrorInvalidKey);
    throws(() => new JWT({ secret: RSA_PUBLIC_PEM }), JWTErrorInvalidKey);
    throws(() => new JWT(Buffer.from(RSA_PUBLIC_PEM)), JWTErrorInvalidKey);
  });

  test("invalid key material is reported as JWTErrorInvalidKey", () => {
    throws(() => new JWT({ privateKey: "not a key" }), JWTErrorInvalidKey);
    throws(() => new JWT({ publicKey: "not a key" }), JWTErrorInvalidKey);
  });

  test("HMAC secrets must be symmetric and at least 32 bytes", () => {
    throws(() => new JWT("short"), JWTErrorInvalidKey);
    throws(() => new JWT(Buffer.from("short")), JWTErrorInvalidKey);
    throws(() => new JWT({ secret: RSA_2048.publicKey }), JWTErrorInvalidKey);
    strictEqual(new JWT(SECRET).algorithm, "HS256");
    strictEqual(new JWT({ secret: SECRET }).algorithm, "HS256");
  });

  test("privateKey and publicKey are accepted only when they match", () => {
    const signer = new JWT({
      privateKey: RSA_2048.privateKey,
      publicKey: RSA_2048.publicKey,
    });
    strictEqual(signer.verify(signer.sign({ exp: FUTURE })).exp, FUTURE);

    throws(
      () =>
        new JWT({
          privateKey: RSA_2048.privateKey,
          publicKey: RSA_1024.publicKey,
        }),
      JWTErrorInvalidKey,
    );
    throws(
      () =>
        new JWT({
          privateKey: RSA_2048.privateKey,
          publicKey: "not a key",
        }),
      JWTErrorInvalidKey,
    );
  });

  test("RS256 and HS256 tokens are not interchangeable", () => {
    const rsa = new JWT(
      { privateKey: RSA_2048.privateKey },
      { algorithm: "RS256" },
    );
    const rsaToken = rsa.sign({ exp: 100 });

    const hs = new JWT(SECRET);
    throws(() => hs.verify(rsaToken), JWTErrorInvalidAlgorithm);

    const hsToken = hs.sign({ exp: 100 });
    throws(
      () =>
        new JWT(
          { publicKey: RSA_2048.publicKey },
          { algorithm: "RS256" },
        ).verify(hsToken),
      JWTErrorInvalidAlgorithm,
    );

    // classic alg-confusion payload, HMAC signed with the public PEM
    const forged = signRaw(
      { uid: "attacker", role: "admin", exp: 100 },
      RSA_PUBLIC_PEM,
    );
    throws(
      () =>
        new JWT(
          { publicKey: RSA_2048.publicKey },
          { algorithm: "RS256" },
        ).verify(forged),
      JWTErrorInvalidAlgorithm,
    );
  });
});

describe("J3 claims are only checked after the signature", () => {
  const jwt = new JWT(SECRET);

  test("an unsigned token with an extreme exp throws JWTError, not RangeError", () => {
    const header = JWT.encode({ alg: "HS256", typ: "JWT" });
    const payload = JWT.encode({ iss: "iss", sub: "user", exp: -1e20 });
    throws(() => jwt.verify(`${header}.${payload}.AAAA`), JWTError);
  });

  test("a signed token with an extreme exp throws JWTErrorExpired", () => {
    throws(() => jwt.verify(signRaw({ exp: -1e20 })), JWTErrorExpired);
    throws(
      () => jwt.verify(signRaw({ exp: 1e20, nbf: 1e20 })),
      JWTErrorNotBefore,
    );
  });

  test("non-object payloads are rejected", () => {
    for (const payload of [null, "payload", 1, true, [1, 2]]) {
      throws(() => jwt.verify(signRaw(payload)), JWTErrorInvalidToken);
    }
    throws(() => jwt.verify(signRaw(null)), JWTErrorMalformed);
  });

  test("malformed header/payload are wrapped as JWTError", () => {
    throws(() => jwt.verify("!!!.e30.x"), JWTErrorInvalidToken);
    throws(() => jwt.verify(`${JWT.encode(null)}.e30.x`), JWTErrorInvalidToken);
    const h = JWT.encode({ alg: "HS256", typ: "JWT" });
    const p = "!!!";
    const s = createHmac("sha256", SECRET)
      .update(`${h}.${p}`)
      .digest("base64url");
    throws(() => jwt.verify(`${h}.${p}.${s}`), JWTErrorInvalidToken);
  });
});

describe("J4 header alg must match the instance", () => {
  const hs = new JWT(SECRET);
  const rs = new JWT(
    { privateKey: RSA_2048.privateKey },
    { algorithm: "RS256" },
  );

  test("HS256 instance rejects other algorithms", () => {
    for (const alg of ["HS512", "RS256", "none", undefined, 123]) {
      throws(
        () =>
          hs.verify(
            `${JWT.encode({ alg, typ: "JWT" })}.${JWT.encode({ exp: 100 })}.x`,
          ),
        JWTError,
      );
    }
  });

  test("RS256 instance rejects other algorithms", () => {
    const token = rs.sign({ exp: 100 });
    const [h, p, s] = JWT.parse(token);
    const header = JWT.decode<JWTHeader>(h);
    for (const alg of ["RS512", "HS256", "none"]) {
      const forged = JWT.encode({ ...header, alg });
      throws(() => rs.verify(`${forged}.${p}.${s}`), JWTError);
    }
  });
});

describe("J5 PS and ES algorithms", () => {
  test("EC keys default to a matching ES algorithm", () => {
    const cases = [
      [EC_P256, "ES256", 64],
      [EC_P384, "ES384", 96],
      [EC_P521, "ES512", 132],
      [EC_K1, "ES256K", 64],
    ] as const;

    for (const [pair, algorithm, signatureLength] of cases) {
      const signer = new JWT({ privateKey: pair.privateKey });
      strictEqual(signer.algorithm, algorithm);
      const token = signer.sign({ exp: FUTURE });
      strictEqual(decodeHeader(token).alg, algorithm);
      strictEqual(
        Buffer.from(JWT.parse(token)[2], "base64url").length,
        signatureLength,
      );

      const verifier = new JWT({ publicKey: pair.publicKey });
      strictEqual(verifier.algorithm, algorithm);
      strictEqual(verifier.verify(token).exp, FUTURE);
    }
  });

  test("EC curve must match the algorithm", () => {
    throws(
      () => new JWT({ privateKey: EC_P384.privateKey }, { algorithm: "ES256" }),
      JWTErrorInvalidKey,
    );
    throws(
      () =>
        new JWT({ privateKey: RSA_2048.privateKey }, { algorithm: "ES256" }),
      JWTErrorInvalidKey,
    );
    throws(
      () => new JWT({ privateKey: EC_P256.privateKey }, { algorithm: "RS256" }),
      JWTErrorInvalidKey,
    );
  });

  test("malformed ECDSA signatures throw JWTErrorInvalidSignature", () => {
    const cases = [
      [EC_P256, "ES256"],
      [EC_P384, "ES384"],
      [EC_P521, "ES512"],
      [EC_K1, "ES256K"],
    ] as const;

    for (const [pair, algorithm] of cases) {
      const signer = new JWT({ privateKey: pair.privateKey }, { algorithm });
      const verifier = new JWT({ publicKey: pair.publicKey }, { algorithm });
      const [h, p] = JWT.parse(signer.sign({ exp: FUTURE }));
      for (const signature of ["", "AA", "AAAA"]) {
        throws(
          () => verifier.verify(`${h}.${p}.${signature}`),
          JWTErrorInvalidSignature,
        );
      }
    }
  });

  test("malformed signatures only throw JWTError subclasses", () => {
    const cases = [
      [new JWT(SECRET), "HS256"],
      [
        new JWT({ publicKey: RSA_2048.publicKey }, { algorithm: "RS256" }),
        "RS256",
      ],
      [
        new JWT({ publicKey: RSA_2048.publicKey }, { algorithm: "PS256" }),
        "PS256",
      ],
      [
        new JWT({ publicKey: EC_P256.publicKey }, { algorithm: "ES256" }),
        "ES256",
      ],
    ] as const;

    for (const [verifier, algorithm] of cases) {
      const h = JWT.encode({ alg: algorithm, typ: "JWT" });
      const p = JWT.encode({ exp: FUTURE });
      throws(() => verifier.verify(`${h}.${p}.AA`), JWTError);
    }
  });

  test("PS256 round trips and is not accepted as RS256", () => {
    const signer = new JWT(
      { privateKey: RSA_2048.privateKey },
      { algorithm: "PS256" },
    );
    const token = signer.sign({ exp: FUTURE });
    strictEqual(decodeHeader(token).alg, "PS256");

    const verifier = new JWT(
      { publicKey: RSA_2048.publicKey },
      { algorithm: "PS256" },
    );
    strictEqual(verifier.verify(token).exp, FUTURE);

    throws(
      () =>
        new JWT(
          { publicKey: RSA_2048.publicKey },
          { algorithm: "RS256" },
        ).verify(token),
      JWTErrorInvalidAlgorithm,
    );
  });
});

describe("J6 HMAC signature comparison", () => {
  const jwt = new JWT(SECRET);
  const token = jwt.sign({ exp: 100 });
  const [h, p, s] = JWT.parse(token);

  test("a different signature of the same length is rejected", () => {
    const changed = s[0] === "A" ? `B${s.slice(1)}` : `A${s.slice(1)}`;
    throws(() => jwt.verify(`${h}.${p}.${changed}`), JWTErrorInvalidSignature);
  });

  test("a shorter or longer signature is rejected", () => {
    throws(
      () => jwt.verify(`${h}.${p}.${s.slice(0, -1)}`),
      JWTErrorInvalidSignature,
    );
    throws(() => jwt.verify(`${h}.${p}.${s}A`), JWTErrorInvalidSignature);
  });
});

describe("J7 token parsing is canonical and strict", () => {
  const jwt = new JWT(SECRET);
  const token = jwt.sign({ exp: 100 });
  const [h, p, s] = JWT.parse(token);

  test("extra parts are rejected", () => {
    throws(() => jwt.verify(`${token}.junk`), JWTErrorInvalidTokenLength);
    throws(() => JWT.parse(`${token}.junk`), JWTErrorInvalidTokenLength);
  });

  test("non-canonical header/payload encodings are rejected", () => {
    const paddedPayload = `${p}==`;
    const paddedSignature = createHmac("sha256", SECRET)
      .update(`${h}.${paddedPayload}`)
      .digest("base64url");
    throws(
      () => jwt.verify(`${h}.${paddedPayload}.${paddedSignature}`),
      JWTErrorInvalidToken,
    );
    throws(() => JWT.decode(`${h}=`), JWTErrorInvalidToken);
    throws(() => JWT.decode("AB"), JWTErrorInvalidToken);
  });

  test("non-canonical signature encodings are rejected", () => {
    throws(() => jwt.verify(`${h}.${p}.${s}=`), JWTErrorInvalidSignature);
    const standard = s.replace(/-/g, "+").replace(/_/g, "/");
    if (standard !== s) {
      throws(
        () => jwt.verify(`${h}.${p}.${standard}`),
        JWTErrorInvalidSignature,
      );
    }
    throws(() => jwt.verify(`${h}.${p}.${s}!`), JWTErrorInvalidSignature);
    throws(() => jwt.verify(`${h}.${p}.${s} `), JWTErrorInvalidSignature);
  });

  test("parse requires exactly three canonical parts", () => {
    throws(() => JWT.parse(".."), JWTErrorInvalidToken);
    throws(() => JWT.parse("a.b.c"), JWTErrorInvalidToken);
    throws(() => JWT.parse("e30.e30."), JWTErrorInvalidToken);
  });
});

describe("J8 clock tolerance and maximum token age", () => {
  const jwt = new JWT(SECRET);

  test("clockTolerance applies to exp", () => {
    const token = jwt.sign({ exp: 100 });
    throws(() => jwt.verify(token, { currentTime: 100_000 }), JWTErrorExpired);
    strictEqual(
      jwt.verify(token, { currentTime: 100_000, clockTolerance: 1 }).exp,
      100,
    );
    throws(
      () => jwt.verify(token, { currentTime: 101_000, clockTolerance: 1 }),
      JWTErrorExpired,
    );
  });

  test("clockTolerance applies to nbf", () => {
    const token = jwt.sign({ exp: 200, nbf: 100 });
    throws(() => jwt.verify(token, { currentTime: 99_000 }), JWTErrorNotBefore);
    strictEqual(
      jwt.verify(token, { currentTime: 99_000, clockTolerance: 1 }).exp,
      200,
    );
  });

  test("maxTokenAge checks iat", () => {
    const token = jwt.sign({ exp: 10_000, iat: 100 });
    strictEqual(
      jwt.verify(token, { currentTime: 200_000, maxTokenAge: 100 }).iat,
      100,
    );
    throws(
      () => jwt.verify(token, { currentTime: 200_000, maxTokenAge: 99 }),
      JWTErrorTokenTooOld,
    );
    throws(
      () =>
        jwt.verify(token, {
          currentTime: 200_000,
          clockTolerance: 1,
          maxTokenAge: 98,
        }),
      JWTErrorTokenTooOld,
    );
  });

  test("maxTokenAge requires iat", () => {
    throws(
      () => jwt.verify(signRaw({ exp: FUTURE }), { maxTokenAge: 100 }),
      JWTErrorInvalidToken,
    );
  });

  test("instance-level clockTolerance and maxTokenAge are applied", () => {
    const tolerant = new JWT(SECRET, { clockTolerance: 1 });
    const token = tolerant.sign({ exp: 100 });
    strictEqual(tolerant.verify(token, { currentTime: 100_000 }).exp, 100);

    const limited = new JWT(SECRET, { maxTokenAge: 100 });
    const old = limited.sign({ exp: 10_000, iat: 100 });
    strictEqual(limited.verify(old, { currentTime: 200_000 }).iat, 100);
    throws(
      () => limited.verify(old, { currentTime: 201_000 }),
      JWTErrorTokenTooOld,
    );
  });

  test("negative tolerance or maxTokenAge is a caller error", () => {
    const token = jwt.sign({ exp: FUTURE });
    throws(() => jwt.verify(token, { clockTolerance: -1 }), TypeError);
    throws(() => jwt.verify(token, { maxTokenAge: -1 }), TypeError);
  });
});

describe("J9 key strength", () => {
  test("HMAC secrets need at least 32 bytes", () => {
    throws(() => new JWT("a".repeat(31)), JWTErrorInvalidKey);
    strictEqual(new JWT("a".repeat(32)).algorithm, "HS256");
    strictEqual(new JWT(Buffer.alloc(32)).algorithm, "HS256");
    throws(() => new JWT(Buffer.alloc(31)), JWTErrorInvalidKey);
  });

  test("RSA keys need at least 2048 bits", () => {
    throws(
      () =>
        new JWT({ privateKey: RSA_1024.privateKey }, { algorithm: "RS256" }),
      JWTErrorInvalidKey,
    );
    throws(
      () => new JWT({ publicKey: RSA_1024.publicKey }, { algorithm: "RS256" }),
      JWTErrorInvalidKey,
    );
    strictEqual(
      new JWT({ privateKey: RSA_2048.privateKey }, { algorithm: "RS256" })
        .algorithm,
      "RS256",
    );
  });
});

describe("J10 claims, types and kid", () => {
  const jwt = new JWT(SECRET);

  test("aud supports string arrays", () => {
    const token = jwt.sign({ exp: FUTURE, aud: ["a", "b"] });
    strictEqual(
      jwt.verify(token, { audience: "b" }).aud instanceof Array,
      true,
    );
    strictEqual(jwt.verify(token, { audience: ["c", "b"] }).exp, FUTURE);
    throws(() => jwt.verify(token, { audience: "c" }), JWTErrorInvalidAudience);

    const single = jwt.sign({ exp: FUTURE, aud: "a" });
    strictEqual(jwt.verify(single, { audience: ["a", "b"] }).exp, FUTURE);
  });

  test("claim types are only enforced when the claim is expected", () => {
    for (const claims of [{ sub: 123 }, { iss: 123 }, { jti: 7 }, { aud: 5 }]) {
      strictEqual(jwt.verify(signRaw({ exp: FUTURE, ...claims })).exp, FUTURE);
    }

    throws(
      () => jwt.verify(signRaw({ exp: FUTURE, sub: 123 }), { subject: "123" }),
      JWTErrorInvalidSubject,
    );
    throws(
      () => jwt.verify(signRaw({ exp: FUTURE, iss: 123 }), { issuer: "123" }),
      JWTErrorInvalidIssuer,
    );
    throws(
      () => jwt.verify(signRaw({ exp: FUTURE, jti: 7 }), { jwtID: "7" }),
      JWTErrorInvalidJwtId,
    );
    throws(
      () => jwt.verify(signRaw({ exp: FUTURE, aud: 5 }), { audience: "5" }),
      JWTErrorInvalidAudience,
    );
  });

  test("kid is signed and checked", () => {
    const signer = new JWT(SECRET, { kid: "key-1" });
    const token = signer.sign({ exp: FUTURE });
    strictEqual(decodeHeader(token).kid, "key-1");
    strictEqual(signer.verify(token, { kid: "key-1" }).exp, FUTURE);
    throws(() => signer.verify(token, { kid: "key-2" }), JWTError);

    const overridden = signer.sign({ exp: FUTURE }, { kid: "key-2" });
    strictEqual(decodeHeader(overridden).kid, "key-2");
    throws(() => signer.verify(overridden), JWTError);
  });
});
