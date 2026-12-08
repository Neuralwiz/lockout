import { describe, expect, it } from "vitest";
import { env, exports } from "cloudflare:workers";
import { importRawPublicKey, verifyEvidenceSignature } from "@lockout/proof-core";

interface WorkerResponse {
  decision?: { effect: string };
  evidence: {
    tenantId: string;
    streamId: string;
    sequence: number;
    hash: string;
    signature: { algorithm: string; keyId: string; value: string };
  };
}

const worker = exports.default as unknown as {
  fetch(request: Request): Promise<Response>;
};
const testEnv = env as unknown as {
  TEST_SIGNER_PUBLIC_KEY_A: string;
  TEST_SIGNER_PUBLIC_KEY_B: string;
};

function decisionRequest(token: string, idempotencyKey: string, streamId: string): Request {
  return new Request("https://lockout.test/v1/decisions", {
    method: "POST",
    headers: {
      authorization: token,
      "content-type": "application/json"
    },
    body: JSON.stringify({
      tenantId: "must-be-ignored",
      streamId,
      idempotencyKey,
      policyId: "integration-policy",
      context: { feature: "chat", jurisdiction: "GB", ageBand: "adult" }
    })
  });
}

describe("Cloudflare Workers integration", () => {
  it("executes a full decision and enforcement lifecycle through a real SQLite Durable Object", async () => {
    const firstResponse = await worker.fetch(decisionRequest("Bearer integration-user-token", "integration-decision-1", "lifecycle-events"));
    expect(firstResponse.status).toBe(200);
    const first = await firstResponse.json() as WorkerResponse;
    expect(first.decision?.effect).toBe("allow");
    expect(first.evidence).toMatchObject({
      tenantId: "integration-tenant",
      streamId: "lifecycle-events",
      sequence: 1,
      signature: { algorithm: "Ed25519", keyId: "integration-tenant-ed25519-v1" }
    });

    const publicKey = await importRawPublicKey(testEnv.TEST_SIGNER_PUBLIC_KEY_A);
    await expect(verifyEvidenceSignature(
      first.evidence.hash,
      first.evidence.signature.value,
      publicKey
    )).resolves.toBe(true);

    const retryResponse = await worker.fetch(decisionRequest("Bearer integration-user-token", "integration-decision-1", "lifecycle-events"));
    expect(retryResponse.status).toBe(200);
    const retry = await retryResponse.json() as WorkerResponse;
    expect(retry.evidence.hash).toBe(first.evidence.hash);
    expect(retry.evidence.sequence).toBe(1);

    const acknowledgementResponse = await worker.fetch(new Request("https://lockout.test/v1/enforcement-acknowledgements", {
      method: "POST",
      headers: {
        authorization: "Bearer integration-user-token",
        "content-type": "application/json"
      },
      body: JSON.stringify({
        streamId: "lifecycle-events",
        idempotencyKey: "integration-ack-1",
        decisionHash: first.evidence.hash,
        outcome: "enforced",
        integrationRef: "gateway-request-1"
      })
    }));
    expect(acknowledgementResponse.status).toBe(200);
    const acknowledgement = await acknowledgementResponse.json() as WorkerResponse;
    expect(acknowledgement.evidence.sequence).toBe(2);
    expect(acknowledgement.evidence.tenantId).toBe("integration-tenant");
  });

  it("fails closed when the signer returns key metadata for a different tenant", async () => {
    const response = await worker.fetch(decisionRequest(
      "Bearer integration-mismatch-signer-token",
      "mismatched-signer-key",
      "mismatched-signer-events"
    ));
    expect(response.status).toBe(502);
    await expect(response.json()).resolves.toEqual({ error: "UPSTREAM_INVALID_RESPONSE" });
  });

  it("keeps identical stream names isolated across authenticated tenants", async () => {
    const aResponse = await worker.fetch(decisionRequest("Bearer integration-user-token", "tenant-isolation-key", "tenant-isolation-events"));
    const bResponse = await worker.fetch(decisionRequest("Bearer integration-tenant-b-token", "tenant-isolation-key", "tenant-isolation-events"));
    expect(aResponse.status).toBe(200);
    expect(bResponse.status).toBe(200);
    const a = await aResponse.json() as WorkerResponse;
    const b = await bResponse.json() as WorkerResponse;
    expect(a.evidence.tenantId).toBe("integration-tenant");
    expect(b.evidence.tenantId).toBe("integration-tenant-b");
    expect(a.evidence.sequence).toBe(1);
    expect(b.evidence.sequence).toBe(1);
    expect(a.evidence.hash).not.toBe(b.evidence.hash);
    expect(a.evidence.signature.keyId).not.toBe(b.evidence.signature.keyId);
    const tenantBPublicKey = await importRawPublicKey(testEnv.TEST_SIGNER_PUBLIC_KEY_B);
    await expect(verifyEvidenceSignature(
      b.evidence.hash,
      b.evidence.signature.value,
      tenantBPublicKey
    )).resolves.toBe(true);
  });
});
