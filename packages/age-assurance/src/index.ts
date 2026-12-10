export type AgeBand = "u13" | "u16" | "u18" | "adult";
export type AgeAssuranceMethod = "photo_id" | "digital_id" | "banking" | "facial_age_estimation";
export interface AgeAssuranceClaims {
  readonly iss: string; readonly aud: string | readonly string[];
  readonly sub: string; readonly iat: number; readonly exp: number; readonly jti: string; readonly nonce: string;
  readonly jurisdiction: string; readonly age_band: AgeBand; readonly method: AgeAssuranceMethod;
  readonly assurance_profile: string; readonly policy_version: string;
}
export interface AgeAssuranceProvider {
  readonly issuer: string; readonly audience: string; readonly keys: ReadonlyMap<string, JsonWebKey>;
  readonly maxTokenLifetimeSeconds?: number; readonly clockSkewSeconds?: number;
}
export interface ReplayProtectionStore {
  consume(input: { issuer: string; tokenId: string; expiresAt: number }): Promise<boolean>;
}
export interface VerifyAgeAssertionInput {
  readonly token: string; readonly expectedNonce: string; readonly expectedJurisdiction: string; readonly now?: number;
}
export type AgeAssuranceErrorCode = "MALFORMED_TOKEN" | "UNTRUSTED_ISSUER" | "UNKNOWN_SIGNING_KEY"
  | "UNSUPPORTED_ALGORITHM" | "INVALID_SIGNATURE" | "INVALID_CLAIMS" | "WRONG_AUDIENCE"
  | "WRONG_NONCE" | "WRONG_JURISDICTION" | "ASSERTION_EXPIRED" | "ASSERTION_NOT_YET_VALID"
  | "ASSERTION_LIFETIME_TOO_LONG" | "ASSERTION_REPLAYED";
export class AgeAssuranceError extends Error {
  constructor(readonly code: AgeAssuranceErrorCode) { super(code); this.name = "AgeAssuranceError"; }
}
function fail(code: AgeAssuranceErrorCode): never { throw new AgeAssuranceError(code); }
function decodeBase64Url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) fail("MALFORMED_TOKEN");
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  try { return Uint8Array.from(atob(base64), c => c.charCodeAt(0)); } catch { return fail("MALFORMED_TOKEN"); }
}
function decodeJson<T>(value: string): T {
  try { return JSON.parse(new TextDecoder().decode(decodeBase64Url(value))) as T; }
  catch { return fail("MALFORMED_TOKEN"); }
}
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function isBand(value: unknown): value is AgeBand {
  return value === "u13" || value === "u16" || value === "u18" || value === "adult";
}
function isMethod(value: unknown): value is AgeAssuranceMethod {
  return value === "photo_id" || value === "digital_id" || value === "banking" || value === "facial_age_estimation";
}
/** Verify a short-lived, nonce-bound EdDSA JWT. This verifies the provider assertion, not its real-world age-check quality. */
export async function verifyAgeAssertion(
  provider: AgeAssuranceProvider, replayStore: ReplayProtectionStore, input: VerifyAgeAssertionInput
): Promise<AgeAssuranceClaims> {
  if (!provider.issuer.trim() || !provider.audience.trim()) fail("UNTRUSTED_ISSUER");
  if (!input.expectedNonce.trim() || !input.expectedJurisdiction.trim()) fail("INVALID_CLAIMS");
  const parts = input.token.split(".");
  if (parts.length !== 3 || parts.some(p => !p)) fail("MALFORMED_TOKEN");
  const [h, p, s] = parts as [string, string, string];
  const header = decodeJson<Record<string, unknown>>(h);
  const claims = decodeJson<unknown>(p);
  if (header.alg !== "EdDSA") fail("UNSUPPORTED_ALGORITHM");
  if (header.typ !== "JWT" || typeof header.kid !== "string" || !header.kid) fail("MALFORMED_TOKEN");
  const jwk = provider.keys.get(header.kid);
  if (!jwk || jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || jwk.use === "enc"
    || (jwk.key_ops && !jwk.key_ops.includes("verify"))) fail("UNKNOWN_SIGNING_KEY");
  let key: CryptoKey;
  try { key = await crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, ["verify"]); }
  catch { return fail("UNKNOWN_SIGNING_KEY"); }
  let valid = false;
  const signature = decodeBase64Url(s);
  const signatureBuffer = signature.buffer.slice(signature.byteOffset, signature.byteOffset + signature.byteLength) as ArrayBuffer;
  try { valid = await crypto.subtle.verify({ name: "Ed25519" }, key, signatureBuffer, new TextEncoder().encode(h + "." + p)); }
  catch { fail("INVALID_SIGNATURE"); }
  if (!valid) fail("INVALID_SIGNATURE");
  if (!isRecord(claims) || typeof claims.iss !== "string"
    || !(typeof claims.aud === "string" || (Array.isArray(claims.aud) && claims.aud.every(x => typeof x === "string")))
    || typeof claims.sub !== "string" || !claims.sub.trim() || claims.sub.length > 256
    || !Number.isSafeInteger(claims.iat) || !Number.isSafeInteger(claims.exp)
    || typeof claims.jti !== "string" || !claims.jti.trim() || claims.jti.length > 256
    || typeof claims.nonce !== "string" || !claims.nonce
    || typeof claims.jurisdiction !== "string" || !claims.jurisdiction
    || !isBand(claims.age_band) || !isMethod(claims.method)
    || typeof claims.assurance_profile !== "string" || !claims.assurance_profile.trim()
    || typeof claims.policy_version !== "string" || !claims.policy_version.trim()) fail("INVALID_CLAIMS");
  if (claims.iss !== provider.issuer) fail("UNTRUSTED_ISSUER");
  const audiences = typeof claims.aud === "string" ? [claims.aud] : claims.aud;
  if (!audiences.includes(provider.audience)) fail("WRONG_AUDIENCE");
  if (claims.nonce !== input.expectedNonce) fail("WRONG_NONCE");
  if (claims.jurisdiction !== input.expectedJurisdiction) fail("WRONG_JURISDICTION");
  const now = input.now ?? Math.floor(Date.now() / 1000);
  const skew = provider.clockSkewSeconds ?? 60;
  const maxLifetime = provider.maxTokenLifetimeSeconds ?? 600;
  const issuedAt = claims.iat as number;
  const expiresAt = claims.exp as number;
  if (expiresAt <= now) fail("ASSERTION_EXPIRED");
  if (issuedAt > now + skew) fail("ASSERTION_NOT_YET_VALID");
  if (expiresAt <= issuedAt || expiresAt - issuedAt > maxLifetime) fail("ASSERTION_LIFETIME_TOO_LONG");
  if (!await replayStore.consume({ issuer: claims.iss, tokenId: claims.jti, expiresAt })) fail("ASSERTION_REPLAYED");
  return Object.freeze({
    iss: claims.iss, aud: claims.aud, sub: claims.sub, iat: issuedAt, exp: expiresAt, jti: claims.jti,
    nonce: claims.nonce, jurisdiction: claims.jurisdiction, age_band: claims.age_band, method: claims.method,
    assurance_profile: claims.assurance_profile, policy_version: claims.policy_version
  });
}

export * from "./durable-object-store.js";
