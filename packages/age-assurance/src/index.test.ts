import { webcrypto } from "node:crypto";
import { describe, expect, it } from "vitest";
import { AgeAssuranceError, verifyAgeAssertion, type AgeAssuranceClaims, type ReplayProtectionStore } from "./index.js";
const issuer = "https://provider.example", audience = "lockout-customer-app", now = 1_800_000_000;
function b64(bytes: Uint8Array): string {
  let binary = ""; for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function encode(value: unknown): string { return b64(new TextEncoder().encode(JSON.stringify(value))); }
async function fixture(overrides: Partial<AgeAssuranceClaims> = {}) {
  const pair = await webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]) as CryptoKeyPair;
  const jwk = await webcrypto.subtle.exportKey("jwk", pair.publicKey);
  const claims: AgeAssuranceClaims = {
    iss: issuer, aud: audience, sub: "tenant-subject-pseudonym", iat: now - 5, exp: now + 300,
    jti: "assertion-unique-001", nonce: "signup-nonce-123", jurisdiction: "GB", age_band: "u18",
    method: "digital_id", assurance_profile: "provider-profile-v1", policy_version: "provider-policy-v1", ...overrides
  };
  const h = encode({ alg: "EdDSA", typ: "JWT", kid: "provider-key-1" }), p = encode(claims);
  const sig = new Uint8Array(await webcrypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, new TextEncoder().encode(h + "." + p)));
  const consumed = new Set<string>();
  const replayStore: ReplayProtectionStore = { consume: async ({ issuer: iss, tokenId }) => {
    const id = iss + ":" + tokenId; if (consumed.has(id)) return false; consumed.add(id); return true;
  }};
  return { token: h + "." + p + "." + b64(sig), claims, replayStore, provider: { issuer, audience, keys: new Map([["provider-key-1", jwk]]) } };
}
const input = (token: string) => ({ token, expectedNonce: "signup-nonce-123", expectedJurisdiction: "GB", now });
describe("signed age assurance assertions", () => {
  it("verifies trusted provider assertion and returns minimal frozen age-band claims", async () => {
    const f = await fixture(), result = await verifyAgeAssertion(f.provider, f.replayStore, input(f.token));
    expect(result).toMatchObject({ age_band: "u18", jurisdiction: "GB", method: "digital_id", sub: "tenant-subject-pseudonym" });
    expect(result).not.toHaveProperty("date_of_birth"); expect(Object.isFrozen(result)).toBe(true);
  });
  it("rejects replay", async () => {
    const f = await fixture(); await verifyAgeAssertion(f.provider, f.replayStore, input(f.token));
    await expect(verifyAgeAssertion(f.provider, f.replayStore, input(f.token)))
      .rejects.toMatchObject<Partial<AgeAssuranceError>>({ code: "ASSERTION_REPLAYED" });
  });
  it("rejects expired, future-issued and long-lived assertions", async () => {
    for (const patch of [{ exp: now - 1 }, { iat: now + 120 }, { iat: now - 1000, exp: now + 1000 }]) {
      const f = await fixture(patch);
      await expect(verifyAgeAssertion(f.provider, f.replayStore, input(f.token))).rejects.toBeInstanceOf(AgeAssuranceError);
    }
  });
  it("rejects wrong audience, nonce and jurisdiction", async () => {
    const f = await fixture();
    await expect(verifyAgeAssertion({ ...f.provider, audience: "other-app" }, f.replayStore, input(f.token)))
      .rejects.toMatchObject({ code: "WRONG_AUDIENCE" });
    await expect(verifyAgeAssertion(f.provider, f.replayStore, { ...input(f.token), expectedNonce: "wrong" }))
      .rejects.toMatchObject({ code: "WRONG_NONCE" });
    await expect(verifyAgeAssertion(f.provider, f.replayStore, { ...input(f.token), expectedJurisdiction: "US" }))
      .rejects.toMatchObject({ code: "WRONG_JURISDICTION" });
  });
  it("rejects tampering and unknown provider keys", async () => {
    const f = await fixture(), parts = f.token.split(".");
    const tampered = parts[0] + "." + encode({ ...f.claims, age_band: "adult" }) + "." + parts[2];
    await expect(verifyAgeAssertion(f.provider, f.replayStore, input(tampered)))
      .rejects.toMatchObject({ code: "INVALID_SIGNATURE" });
    await expect(verifyAgeAssertion({ ...f.provider, keys: new Map() }, f.replayStore, input(f.token)))
      .rejects.toMatchObject({ code: "UNKNOWN_SIGNING_KEY" });
  });
  it("rejects malformed tokens and unsupported unknown age bands", async () => {
    const f = await fixture();
    await expect(verifyAgeAssertion(f.provider, f.replayStore, input("not-a-jwt")))
      .rejects.toMatchObject({ code: "MALFORMED_TOKEN" });
    const bad = await fixture({ age_band: "unknown" as "u18" });
    await expect(verifyAgeAssertion(bad.provider, bad.replayStore, input(bad.token)))
      .rejects.toMatchObject({ code: "INVALID_CLAIMS" });
  });
});
