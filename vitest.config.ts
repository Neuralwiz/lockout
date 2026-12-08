import { webcrypto } from "node:crypto";
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

const signerKeys = new Map<string, CryptoKeyPair>();
const custodyKeys = new Map<string, CryptoKeyPair>();
const custodyIdempotency = new Map<string, string>();
for (const tenantId of ["integration-tenant", "integration-tenant-b"]) {
  signerKeys.set(tenantId, await webcrypto.subtle.generateKey(
    { name: "Ed25519" },
    true,
    ["sign", "verify"]
  ) as CryptoKeyPair);
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

const signerPublicKeys = new Map<string, string>();
for (const [tenantId, keyPair] of signerKeys) {
  signerPublicKeys.set(tenantId, toHex(new Uint8Array(await webcrypto.subtle.exportKey("raw", keyPair.publicKey))));
}

const integrationPolicy = {
  policyId: "integration-policy",
  version: "v1",
  defaultEffect: "deny" as const,
  defaultReasonCode: "DEFAULT_DENY",
  rules: [{
    id: "adult-chat",
    priority: 10,
    feature: "chat",
    ageBands: ["adult" as const],
    effect: "allow" as const,
    reasonCode: "ADULT_CHAT_ALLOWED"
  }]
};
function canonicalFixture(value: unknown): string {
  if (value === null || typeof value === "string" || typeof value === "boolean" || typeof value === "number") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalFixture).join(",")}]`;
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record).sort().map((key) => `${JSON.stringify(key)}:${canonicalFixture(record[key])}`).join(",")}}`;
  }
  throw new TypeError("Invalid fixture JSON value");
}
const policyBytes = new TextEncoder().encode(
  `LOCKOUT:POLICY:V1\0${canonicalFixture(integrationPolicy)}`
);
const integrationPolicyHash = toHex(new Uint8Array(
  await webcrypto.subtle.digest("SHA-256", policyBytes)
));

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        bindings: {
          KEY_CUSTODY_TOKEN: "integration-custody-token",
          TEST_SIGNER_PUBLIC_KEY_A: signerPublicKeys.get("integration-tenant")!,
          TEST_SIGNER_PUBLIC_KEY_B: signerPublicKeys.get("integration-tenant-b")!
        },
        serviceBindings: {
          AUTH_SERVICE: async (request: Request) => {
            const authorization = request.headers.get("authorization");
            const adminMatch = authorization?.match(/^Bearer (.+)-policy-(author|reviewer|publisher)$/);
            const keyAdminMatch = authorization?.match(/^Bearer (.+)-key-admin$/);
            const evidenceExportMatch = authorization?.match(/^Bearer (.+)-evidence-export$/);
            if (new URL(request.url).pathname === "/v1/admin-principal") {
              if (keyAdminMatch) return Response.json({
                tenantId: keyAdminMatch[1], actorId: "integration-key-admin", roles: ["key:admin"]
              });
              if (evidenceExportMatch) return Response.json({
                tenantId: evidenceExportMatch[1], actorId: "integration-evidence-exporter", roles: ["evidence:export"]
              });
              if (!adminMatch) return new Response(null, { status: 401 });
              return Response.json({
                tenantId: adminMatch[1],
                actorId: `integration-${adminMatch[2]}`,
                roles: ["policy:admin"]
              });
            }
            if (authorization !== "Bearer integration-user-token"
              && authorization !== "Bearer integration-tenant-b-token"
              && authorization !== "Bearer integration-mismatch-signer-token") {
              return new Response(null, { status: 401 });
            }
            const tenantId = authorization === "Bearer integration-tenant-b-token"
              ? "integration-tenant-b"
              : authorization === "Bearer integration-mismatch-signer-token"
                ? "integration-tenant-mismatch" : "integration-tenant";
            return Response.json({ tenantId, subjectId: "integration-subject" });
          },
          KEY_CUSTODY: async (request: Request) => {
            if (request.headers.get("authorization") !== "Bearer integration-custody-token") {
              return new Response(null, { status: 401 });
            }
            const path = new URL(request.url).pathname;
            if (path === "/v1/keys/create") {
              const input = await request.json() as { tenantId: string; idempotencyKey: string };
              const operation = `${input.tenantId}:${input.idempotencyKey}`;
              let keyId = custodyIdempotency.get(operation);
              if (!keyId) {
                keyId = `custody-${input.tenantId}-${input.idempotencyKey}`;
                const pair = await webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]) as CryptoKeyPair;
                custodyKeys.set(keyId, pair);
                custodyIdempotency.set(operation, keyId);
              }
              const pair = custodyKeys.get(keyId);
              if (!pair) return new Response(null, { status: 410 });
              return Response.json({
                tenantId: input.tenantId, keyId, algorithm: "Ed25519",
                publicKeyHex: toHex(new Uint8Array(await webcrypto.subtle.exportKey("raw", pair.publicKey)))
              });
            }
            if (path === "/v1/keys/revoke") {
              const input = await request.json() as { tenantId: string; keyId: string };
              custodyKeys.delete(input.keyId);
              return Response.json({ revoked: true });
            }
            if (path !== "/v1/sign") return new Response(null, { status: 404 });
            const input = await request.json() as { tenantId: string; keyId: string; hash: string };
            if (!input.tenantId || !/^[0-9a-f]{64}$/.test(input.hash)) {
              return new Response(null, { status: 400 });
            }
            const signingTenant = input.keyId === "mismatch-custody-key"
              ? "integration-tenant-b" : input.tenantId;
            const keyPair = custodyKeys.get(input.keyId) ?? signerKeys.get(signingTenant);
            if (!keyPair) return new Response(null, { status: 404 });
            const domain = new TextEncoder().encode("LOCKOUT:SIGNATURE:V1\0");
            const message = new TextEncoder().encode(input.hash);
            const payload = new Uint8Array(domain.length + message.length);
            payload.set(domain);
            payload.set(message, domain.length);
            const signature = await webcrypto.subtle.sign(
              { name: "Ed25519" }, keyPair.privateKey, payload
            );
            return Response.json({ signature: toHex(new Uint8Array(signature)) });
          }
        }
      }
    })
  ],
  test: {
    include: ["packages/**/*.test.ts"],
    testTimeout: 30_000,
    hookTimeout: 30_000,
    coverage: { reporter: ["text", "html"] }
  }
});
