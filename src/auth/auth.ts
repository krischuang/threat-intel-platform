/**
 * OIDC bearer-token verification against a real Keycloak issuer —
 * signature (via the issuer's own JWKS, cached by `jose`), issuer,
 * audience, and expiry are all checked by `jwtVerify`. Nothing here
 * trusts an unverified claim.
 */
import { createRemoteJWKSet, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from "jose";

const issuer = process.env.OIDC_ISSUER ?? "http://localhost:8081/realms/threat-intel";
const jwksUrl = process.env.OIDC_JWKS_URL ?? `${issuer}/protocol/openid-connect/certs`;
const audience = process.env.OIDC_AUDIENCE ?? "threat-intel-api";

const defaultJwks = createRemoteJWKSet(new URL(jwksUrl));

export interface AuthenticatedSubject {
  subject: string;
  roles: string[];
  claims: JWTPayload;
}

export class AuthError extends Error {}

/**
 * keyResolver defaults to the real remote Keycloak JWKS; tests pass a
 * `createLocalJWKSet`-backed resolver instead so verification runs with
 * no network call and no running Keycloak, against a keypair the test
 * generates itself.
 */
export async function verifyToken(
  token: string,
  keyResolver: JWTVerifyGetKey = defaultJwks,
  options: { issuer?: string; audience?: string } = {},
): Promise<AuthenticatedSubject> {
  let payload: JWTPayload;
  try {
    ({ payload } = await jwtVerify(token, keyResolver, {
      issuer: options.issuer ?? issuer,
      audience: options.audience ?? audience,
    }));
  } catch (err) {
    throw new AuthError(`token verification failed: ${(err as Error).message}`);
  }

  const subject = payload.sub;
  if (!subject) {
    throw new AuthError("token has no 'sub' claim");
  }

  const realmAccess = payload["realm_access"];
  const roles =
    realmAccess && typeof realmAccess === "object" && Array.isArray((realmAccess as { roles?: unknown }).roles)
      ? ((realmAccess as { roles: unknown[] }).roles.filter((r): r is string => typeof r === "string"))
      : [];

  return { subject, roles, claims: payload };
}

export function hasRole(subject: AuthenticatedSubject, role: string): boolean {
  return subject.roles.includes(role);
}
