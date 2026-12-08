import { webcrypto } from "node:crypto";
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

const pair = await webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]) as CryptoKeyPair;
const publicKey = Array.from(new Uint8Array(await webcrypto.subtle.exportKey("raw", pair.publicKey)))
  .map((byte) => byte.toString(16).padStart(2, "0")).join("");

function canonical(value: unknown): string {
  if (value === null || typeof value === "string" || typeof value === "boolean" || typeof value === "number") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record).sort().map((key) => `${JSON.stringify(key)}:${canonical(record[key])}`).join(",")}}`;
  }
  throw new TypeError("INVALID_CANONICAL_JSON");
}

export default defineConfig({
  plugins: [cloudflareTest({
    wrangler: { configPath: "./packages/checkpoint-service/wrangler.jsonc" },
    miniflare: {
      bindings: {
        CHECKPOINT_SERVICE_TOKEN: "test-checkpoint-token",
        CHECKPOINT_CUSTODY_TOKEN: "test-custody-token",
        CHECKPOINT_SIGNING_KEY_ID: "checkpoint-test-key-v1",
        TEST_CHECKPOINT_PUBLIC_KEY: publicKey
      },
      serviceBindings: {
        CHECKPOINT_CUSTODY: async (request: Request) => {
          if (request.headers.get("authorization") !== "Bearer test-custody-token") {
            return new Response(null, { status: 401 });
          }
          if (new URL(request.url).pathname !== "/v1/checkpoints/sign") {
            return new Response(null, { status: 404 });
          }
          const input = await request.json() as { checkpoint: Record<string, unknown> };
          const domain = new TextEncoder().encode("LOCKOUT:CHECKPOINT:V1\\0");
          const payload = new TextEncoder().encode(canonical(input.checkpoint));
          const bytes = new Uint8Array(domain.length + payload.length);
          bytes.set(domain);
          bytes.set(payload, domain.length);
          const signature = await webcrypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, bytes);
          return Response.json({
            keyId: "checkpoint-test-key-v1",
            signature: Array.from(new Uint8Array(signature)).map((byte) => byte.toString(16).padStart(2, "0")).join("")
          });
        }
      }
    }
  })],
  test: {
    include: ["packages/checkpoint-service/tests/**/*.test.ts"],
    testTimeout: 30_000,
    hookTimeout: 30_000
  }
});
