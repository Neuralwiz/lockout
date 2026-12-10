import { describe, expect, it } from "vitest";
import { env, exports } from "cloudflare:workers";
import { importRawPublicKey, verifyEvidenceCheckpointSignature } from "@lockout/proof-core";

const worker = exports.default as unknown as { fetch(request: Request): Promise<Response> };
const testEnv = env as unknown as { TEST_CHECKPOINT_PUBLIC_KEY: string };
const token = "Bearer test-checkpoint-token";

function request(path: string, body: unknown, authorization = token): Request {
  return new Request(`https://checkpoints.test${path}`, {
    method: "POST",
    headers: { authorization, "content-type": "application/json" },
    body: JSON.stringify(body)
  });
}
function input(tenantId: string, recordCount: number, headHash: string) {
  return { tenantId, streamId: "events", recordCount, headHash };
}
const hashA = "a".repeat(64);
const hashB = "b".repeat(64);
const hashC = "c".repeat(64);

describe("independent checkpoint Worker", () => {
  it("authenticates service callers and validates checkpoint inputs", async () => {
    const unauthenticated = await worker.fetch(request("/v1/checkpoints/publish", input("tenant-auth", 1, hashA), ""));
    expect(unauthenticated.status).toBe(401);
    const malformed = await worker.fetch(request("/v1/checkpoints/publish", input("tenant-auth", 0, hashA)));
    expect(malformed.status).toBe(400);
  });

  it("persists a signed checkpoint and returns the identical envelope on idempotent retry", async () => {
    const body = input("tenant-idempotent", 1, hashA);
    const published = await worker.fetch(request("/v1/checkpoints/publish", body));
    expect(published.status).toBe(200);
    const first = await published.json() as {
      checkpoint: { tenantId: string; streamId: string; recordCount: number; headHash: string };
      signature: { algorithm: "Ed25519"; keyId: string; value: string };
    };
    expect(first).toMatchObject({
      checkpoint: { tenantId: "tenant-idempotent", streamId: "events", recordCount: 1, headHash: hashA },
      signature: { algorithm: "Ed25519", keyId: "checkpoint-test-key-v1" }
    });
    const publicKey = await importRawPublicKey(testEnv.TEST_CHECKPOINT_PUBLIC_KEY);
    await expect(verifyEvidenceCheckpointSignature(first.checkpoint as never, first.signature.value, publicKey))
      .resolves.toBe(true);

    const retry = await worker.fetch(request("/v1/checkpoints/publish", body));
    expect(retry.status).toBe(200);
    expect(await retry.json()).toEqual(first);

    const latest = await worker.fetch(request("/v1/checkpoints/latest", {
      tenantId: "tenant-idempotent", streamId: "events"
    }));
    expect(latest.status).toBe(200);
    expect(await latest.json()).toEqual(first);
  });

  it("rejects rollback and conflicting heads at the same sequence", async () => {
    expect((await worker.fetch(request("/v1/checkpoints/publish", input("tenant-monotonic", 2, hashB)))).status).toBe(200);
    const rollback = await worker.fetch(request("/v1/checkpoints/publish", input("tenant-monotonic", 1, hashA)));
    expect(rollback.status).toBe(409);
    const conflict = await worker.fetch(request("/v1/checkpoints/publish", input("tenant-monotonic", 2, hashC)));
    expect(conflict.status).toBe(409);
    const latest = await worker.fetch(request("/v1/checkpoints/latest", {
      tenantId: "tenant-monotonic", streamId: "events"
    }));
    await expect(latest.json()).resolves.toMatchObject({
      checkpoint: { recordCount: 2, headHash: hashB }
    });
  });

  it("isolates tenants and streams", async () => {
    expect((await worker.fetch(request("/v1/checkpoints/publish", input("tenant-scope-a", 1, hashA)))).status).toBe(200);
    const otherTenant = await worker.fetch(request("/v1/checkpoints/latest", {
      tenantId: "tenant-scope-b", streamId: "events"
    }));
    expect(otherTenant.status).toBe(404);
    const otherStream = await worker.fetch(request("/v1/checkpoints/latest", {
      tenantId: "tenant-scope-a", streamId: "another-stream"
    }));
    expect(otherStream.status).toBe(404);
  });


  it("keeps the highest checkpoint when concurrent publishers race", async () => {
    const [lower, higher] = await Promise.all([
      worker.fetch(request("/v1/checkpoints/publish", input("tenant-race", 2, hashB))),
      worker.fetch(request("/v1/checkpoints/publish", input("tenant-race", 3, hashC)))
    ]);
    expect([200, 409]).toContain(lower.status);
    expect([200, 409]).toContain(higher.status);
    const latest = await worker.fetch(request("/v1/checkpoints/latest", {
      tenantId: "tenant-race", streamId: "events"
    }));
    expect(latest.status).toBe(200);
    await expect(latest.json()).resolves.toMatchObject({
      checkpoint: { recordCount: 3, headHash: hashC }
    });
  });

  it("advances the checkpoint head without mutating the prior signed value", async () => {
    const firstResponse = await worker.fetch(request("/v1/checkpoints/publish", input("tenant-advance", 1, hashA)));
    const first = await firstResponse.json() as { checkpoint: { recordCount: number; headHash: string } };
    const secondResponse = await worker.fetch(request("/v1/checkpoints/publish", input("tenant-advance", 2, hashB)));
    expect(secondResponse.status).toBe(200);
    const second = await secondResponse.json() as { checkpoint: { recordCount: number; headHash: string } };
    expect(first.checkpoint).toMatchObject({ recordCount: 1, headHash: hashA });
    expect(second.checkpoint).toMatchObject({ recordCount: 2, headHash: hashB });
  });
});
