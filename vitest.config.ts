import { webcrypto } from "node:crypto";
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

const signerKeys = new Map<string, CryptoKeyPair>();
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

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        bindings: {
          POLICY_SERVICE_TOKEN: "integration-policy-token",
          SIGNER_SERVICE_TOKEN: "integration-signer-token",
          TEST_SIGNER_PUBLIC_KEY_A: signerPublicKeys.get("integration-tenant")!,
          TEST_SIGNER_PUBLIC_KEY_B: signerPublicKeys.get("integration-tenant-b")!
        },
        serviceBindings: {
          AUTH_SERVICE: async (request: Request) => {
            const authorization = request.headers.get("authorization");
            if (authorization !== "Bearer integration-user-token"
              && authorization !== "Bearer integration-tenant-b-token") {
              return new Response(null, { status: 401 });
            }
            const tenantId = authorization === "Bearer integration-tenant-b-token"
              ? "integration-tenant-b" : "integration-tenant";
            return Response.json({ tenantId, subjectId: "integration-subject" });
          },
          POLICY_SERVICE: async (request: Request) => {
            if (request.headers.get("authorization") !== "Bearer integration-policy-token") {
              return new Response(null, { status: 401 });
            }
            const input = await request.json() as { tenantId: string; policyId: string };
            if (!input.tenantId || input.policyId !== "integration-policy") {
              return new Response(null, { status: 404 });
            }
            return Response.json({
              tenantId: input.tenantId,
              releaseId: "integration-release-v1",
              status: "published",
              document: {
                policyId: "integration-policy",
                version: "v1",
                defaultEffect: "deny",
                defaultReasonCode: "DEFAULT_DENY",
                rules: [{
                  id: "adult-chat",
                  priority: 10,
                  feature: "chat",
                  ageBands: ["adult"],
                  effect: "allow",
                  reasonCode: "ADULT_CHAT_ALLOWED"
                }]
              }
            });
          },
          SIGNER_SERVICE: async (request: Request) => {
            if (request.headers.get("authorization") !== "Bearer integration-signer-token") {
              return new Response(null, { status: 401 });
            }
            const url = new URL(request.url);
            if (url.pathname === "/v1/active-key") {
              const input = await request.json() as { tenantId: string };
              if (!input.tenantId) return new Response(null, { status: 403 });
              return Response.json({ keyId: `${input.tenantId}-ed25519-v1` });
            }
            if (url.pathname === "/v1/sign") {
              const input = await request.json() as { tenantId: string; keyId: string; hash: string };
              if (!input.tenantId || input.keyId !== `${input.tenantId}-ed25519-v1`
                || !/^[0-9a-f]{64}$/.test(input.hash)) {
                return new Response(null, { status: 403 });
              }
              const domain = new TextEncoder().encode("LOCKOUT:SIGNATURE:V1\0");
              const message = new TextEncoder().encode(input.hash);
              const payload = new Uint8Array(domain.length + message.length);
              payload.set(domain);
              payload.set(message, domain.length);
              const tenantKeyPair = signerKeys.get(input.tenantId);
              if (!tenantKeyPair) return new Response(null, { status: 403 });
              const signature = await webcrypto.subtle.sign(
                { name: "Ed25519" },
                tenantKeyPair.privateKey,
                payload
              );
              return Response.json({ signature: toHex(new Uint8Array(signature)) });
            }
            return new Response(null, { status: 404 });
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
