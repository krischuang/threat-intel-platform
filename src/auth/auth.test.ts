import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT, type JWTVerifyGetKey } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import { AuthError, hasRole, verifyToken } from "./auth.js";

const ISSUER = "http://localhost:8081/realms/threat-intel";
const AUDIENCE = "threat-intel-api";

let privateKey: CryptoKey;
let resolver: JWTVerifyGetKey;

async function sign(claims: Record<string, unknown>, kid = "test-key") {
  return new SignJWT(claims)
    .setProtectedHeader({ alg: "RS256", kid })
    .sign(privateKey);
}

beforeAll(async () => {
  const { privateKey: priv, publicKey } = await generateKeyPair("RS256");
  privateKey = priv;
  const jwk = await exportJWK(publicKey);
  jwk.kid = "test-key";
  jwk.alg = "RS256";
  resolver = createLocalJWKSet({ keys: [jwk] });
});

function baseClaims(overrides: Record<string, unknown> = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: ISSUER,
    aud: AUDIENCE,
    sub: "service-account-analyst-service",
    iat: now,
    exp: now + 300,
    realm_access: { roles: ["analyst"] },
    ...overrides,
  };
}

describe("verifyToken", () => {
  it("accepts a valid token and extracts roles", async () => {
    const token = await sign(baseClaims());
    const subject = await verifyToken(token, resolver);

    expect(subject.subject).toBe("service-account-analyst-service");
    expect(hasRole(subject, "analyst")).toBe(true);
    expect(hasRole(subject, "admin")).toBe(false);
  });

  it("rejects an expired token", async () => {
    const now = Math.floor(Date.now() / 1000);
    const token = await sign(baseClaims({ iat: now - 600, exp: now - 1 }));

    await expect(verifyToken(token, resolver)).rejects.toThrow(AuthError);
  });

  it("rejects a token with the wrong audience", async () => {
    const token = await sign(baseClaims({ aud: "some-other-api" }));
    await expect(verifyToken(token, resolver)).rejects.toThrow(AuthError);
  });

  it("rejects a token with the wrong issuer", async () => {
    const token = await sign(baseClaims({ iss: "http://attacker.example/realms/fake" }));
    await expect(verifyToken(token, resolver)).rejects.toThrow(AuthError);
  });

  it("rejects a token signed by a different key than the one in the JWKS", async () => {
    const { privateKey: otherPrivateKey } = await generateKeyPair("RS256");
    const now = Math.floor(Date.now() / 1000);
    const token = await new SignJWT(baseClaims())
      .setProtectedHeader({ alg: "RS256", kid: "test-key" })
      .sign(otherPrivateKey);

    await expect(verifyToken(token, resolver)).rejects.toThrow(AuthError);
  });

  it("rejects a token with no 'sub' claim", async () => {
    const claims = baseClaims();
    delete (claims as { sub?: unknown }).sub;
    const token = await sign(claims);

    await expect(verifyToken(token, resolver)).rejects.toThrow(AuthError);
  });

  it("treats a missing realm_access as no roles, not an error", async () => {
    const claims = baseClaims();
    delete (claims as { realm_access?: unknown }).realm_access;
    const token = await sign(claims);

    const subject = await verifyToken(token, resolver);
    expect(subject.roles).toEqual([]);
  });
});
