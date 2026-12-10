import { describe, expect, it } from "vitest";
import { env, exports } from "cloudflare:workers";
import {
  exportRawPublicKey, generateEphemeralEd25519KeyPair,
  importRawPublicKey, verifyEvidenceCheckpointSignature, verifyEvidenceSignature
} from "@lockout/proof-core";
import { createPolicyDraft, approvePolicyRelease, publishPolicyRelease } from "@lockout/policy-engine";
import { registerTenantKey } from "@lockout/key-management";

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
interface RegistryStub {
  createDraft(release: Awaited<ReturnType<typeof createPolicyDraft>>): Promise<boolean>;
  getRelease(tenantId: string, releaseId: string): Promise<Awaited<ReturnType<typeof createPolicyDraft>> | null>;
  getPublishedPolicy(tenantId: string, policyId: string): Promise<Awaited<ReturnType<typeof createPolicyDraft>> | null>;
  transitionRelease(tenantId: string, releaseId: string, expectedStatus: "draft" | "approved" | "published" | "retired",
    next: Awaited<ReturnType<typeof createPolicyDraft>>, actorId: string): Promise<boolean>;
  listPolicyAudit(tenantId: string): Promise<Array<{ sequence: number; action: string; actorId: string }>>;
  registerKey(record: ReturnType<typeof registerTenantKey>, actorId: string): Promise<boolean>;
  getActiveKey(tenantId: string): Promise<ReturnType<typeof registerTenantKey> | null>;
  getKey(tenantId: string, keyId: string): Promise<ReturnType<typeof registerTenantKey> | null>;
  rotateKey(input: { tenantId: string; currentKeyId: string; next: ReturnType<typeof registerTenantKey>;
    changedAt: string; actorId: string }): Promise<boolean>;
  listKeyAudit(tenantId: string): Promise<Array<{ sequence: number; action: string; actorId: string }>>;
  revokeKey(input: { tenantId: string; keyId: string; revokedAt: string; reason: string; actorId: string }): Promise<boolean>;
}
interface RegistryNamespace {
  idFromName(name: string): unknown;
  get(id: unknown): RegistryStub;
}
const testEnv = env as unknown as {
  TEST_SIGNER_PUBLIC_KEY_A: string;
  TEST_SIGNER_PUBLIC_KEY_B: string;
  TEST_CHECKPOINT_PUBLIC_KEY: string;
  POLICY_REGISTRIES: RegistryNamespace;
  KEY_REGISTRIES: RegistryNamespace;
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

async function registryObjectName(tenantId: string): Promise<string> {
  const bytes = new TextEncoder().encode(`LOCKOUT:TENANT-REGISTRY:V1\0${tenantId}`);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return `lockout-registry-v1-${Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

async function seedRuntimeTenant(tenantId: string, publicKeyHex: string, keyId = `${tenantId}-ed25519-v1`): Promise<void> {
  const registryName = await registryObjectName(tenantId);
  const keyRegistry = testEnv.KEY_REGISTRIES.get(testEnv.KEY_REGISTRIES.idFromName(registryName));
  const document = {
    policyId: "integration-policy",
    version: "v1",
    defaultEffect: "deny" as const,
    defaultReasonCode: "DEFAULT_DENY",
    rules: [{
      id: "adult-chat", priority: 10, feature: "chat", ageBands: ["adult" as const],
      effect: "allow" as const, reasonCode: "ADULT_CHAT_ALLOWED"
    }]
  };
  const policyRegistry = testEnv.POLICY_REGISTRIES.get(testEnv.POLICY_REGISTRIES.idFromName(registryName));
  const existingPublished = await policyRegistry.getPublishedPolicy(tenantId, "integration-policy");
  const adminHeaders = (actor: "author" | "reviewer" | "publisher") => ({
    authorization: `Bearer ${tenantId}-policy-${actor}`,
    "content-type": "application/json"
  });
  if (!existingPublished) {
    const draftResponse = await worker.fetch(new Request("https://lockout.test/v1/policies/drafts", {
      method: "POST", headers: adminHeaders("author"),
      body: JSON.stringify({ tenantId: "attacker-tenant", createdBy: "attacker", releaseId: `integration-release-${tenantId}`, document })
    }));
    if (draftResponse.status !== 201) throw new Error(`INTEGRATION_POLICY_DRAFT_FAILED_${draftResponse.status}`);
    const createdDraft = await draftResponse.json() as { tenantId: string; createdBy: string };
    if (createdDraft.tenantId !== tenantId || createdDraft.createdBy !== "integration-author") {
      throw new Error("INTEGRATION_POLICY_PRINCIPAL_SPOOFING");
    }
    const selfApproval = await worker.fetch(new Request(
      `https://lockout.test/v1/policies/releases/integration-release-${tenantId}/approve`,
      { method: "POST", headers: adminHeaders("author"), body: "{}" }
    ));
    if (selfApproval.status !== 409) throw new Error("INTEGRATION_POLICY_SELF_APPROVAL_NOT_BLOCKED");
    const approveResponse = await worker.fetch(new Request(
      `https://lockout.test/v1/policies/releases/integration-release-${tenantId}/approve`,
      { method: "POST", headers: adminHeaders("reviewer"), body: "{}" }
    ));
    if (!approveResponse.ok) throw new Error(`INTEGRATION_POLICY_APPROVAL_FAILED_${approveResponse.status}`);
    const publishResponse = await worker.fetch(new Request(
      `https://lockout.test/v1/policies/releases/integration-release-${tenantId}/publish`,
      { method: "POST", headers: adminHeaders("publisher"), body: "{}" }
    ));
    if (!publishResponse.ok) throw new Error(`INTEGRATION_POLICY_PUBLISH_FAILED_${publishResponse.status}`);
  
  }
  const existingKey = await keyRegistry.getActiveKey(tenantId);
  if (!existingKey) {
    const key = registerTenantKey({
      tenantId, keyId, publicKeyHex, createdAt: "2026-12-08T10:00:00.000Z"
    });
    if (!await keyRegistry.registerKey(key, "integration-key-admin")) {
      throw new Error("INTEGRATION_KEY_REGISTRATION_FAILED");
    }
  } else if (existingKey.keyId !== keyId) {
    throw new Error("INTEGRATION_ACTIVE_KEY_MISMATCH");
  }
}

describe("Cloudflare Workers integration", () => {
  it("executes a full decision and enforcement lifecycle through tenant registries and external custody", async () => {
    await seedRuntimeTenant("integration-tenant", testEnv.TEST_SIGNER_PUBLIC_KEY_A);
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

  it("fails closed when external custody returns a signature for the wrong registered public key", async () => {
    await seedRuntimeTenant("integration-tenant-mismatch", testEnv.TEST_SIGNER_PUBLIC_KEY_A, "mismatch-custody-key");
    const response = await worker.fetch(decisionRequest(
      "Bearer integration-mismatch-signer-token",
      "mismatched-custody-signature",
      "mismatched-signer-events"
    ));
    expect(response.status).toBe(503);
    await expect(response.json()).resolves.toEqual({ error: "UPSTREAM_UNAVAILABLE" });
  });

  it("persists policy releases and their audit chain in a SQLite-backed Durable Object", async () => {
    const registry = testEnv.POLICY_REGISTRIES.get(
      testEnv.POLICY_REGISTRIES.idFromName("integration-policy-tenant")
    );
    const document = {
      policyId: "durable-policy",
      version: "v1",
      defaultEffect: "deny" as const,
      defaultReasonCode: "DEFAULT_DENY",
      rules: [{
        id: "allow-adults", priority: 1, feature: "chat", ageBands: ["adult" as const],
        effect: "allow" as const, reasonCode: "ADULT_ALLOWED"
      }]
    };
    const draft = await createPolicyDraft({
      tenantId: "integration-policy-tenant", releaseId: "durable-release",
      document, createdBy: "author", createdAt: "2026-12-08T10:00:00.000Z"
    });
    expect(await registry.createDraft(draft)).toBe(true);
    expect(await registry.createDraft(draft)).toBe(false);
    const approved = await approvePolicyRelease(draft, "reviewer", "2026-12-08T10:01:00.000Z");
    expect(await registry.transitionRelease(
      "integration-policy-tenant", draft.releaseId, "draft", approved, "reviewer"
    )).toBe(true);
    const published = await publishPolicyRelease(approved, "2026-12-08T10:02:00.000Z");
    expect(await registry.transitionRelease(
      "integration-policy-tenant", draft.releaseId, "approved", published, "publisher"
    )).toBe(true);
    expect(await registry.getPublishedPolicy("integration-policy-tenant", "durable-policy"))
      .toMatchObject({ status: "published", releaseId: "durable-release" });
    const audit = await registry.listPolicyAudit("integration-policy-tenant");
    expect(audit.map((event) => event.action)).toEqual([
      "draft.created", "release.approved", "release.published"
    ]);
    expect(audit.map((event) => event.actorId)).toEqual(["author", "reviewer", "publisher"]);
  });

  it("persists key registration and atomic rotation in a separate SQLite-backed Durable Object", async () => {
    const registry = testEnv.KEY_REGISTRIES.get(
      testEnv.KEY_REGISTRIES.idFromName("integration-key-tenant")
    );
    const firstPair = await generateEphemeralEd25519KeyPair();
    const nextPair = await generateEphemeralEd25519KeyPair();
    const first = registerTenantKey({
      tenantId: "integration-key-tenant", keyId: "durable-key-1",
      publicKeyHex: await exportRawPublicKey(firstPair.publicKey),
      createdAt: "2026-12-08T10:00:00.000Z"
    });
    const next = registerTenantKey({
      tenantId: "integration-key-tenant", keyId: "durable-key-2",
      publicKeyHex: await exportRawPublicKey(nextPair.publicKey),
      createdAt: "2026-12-08T11:00:00.000Z"
    });
    expect(await registry.registerKey(first, "key-admin")).toBe(true);
    expect(await registry.getActiveKey("integration-key-tenant")).toMatchObject({ keyId: "durable-key-1" });
    expect(await registry.rotateKey({
      tenantId: "integration-key-tenant", currentKeyId: "durable-key-1", next,
      changedAt: "2026-12-08T11:00:00.000Z", actorId: "key-rotator"
    })).toBe(true);
    expect(await registry.getActiveKey("integration-key-tenant")).toMatchObject({ keyId: "durable-key-2" });
    expect(await registry.getKey("integration-key-tenant", "durable-key-1"))
      .toMatchObject({ status: "verify_only" });
    const audit = await registry.listKeyAudit("integration-key-tenant");
    expect(audit.map((event) => event.action)).toEqual(["key.registered", "key.rotated"]);
    expect(audit.map((event) => event.actorId)).toEqual(["key-admin", "key-rotator"]);
  });

  it("publishes and returns an independently signed monotonic checkpoint", async () => {
    await seedRuntimeTenant("integration-tenant", testEnv.TEST_SIGNER_PUBLIC_KEY_A);
    const decision = await worker.fetch(decisionRequest(
      "Bearer integration-user-token", "anchor-decision-idem", "anchored-events"
    ));
    expect(decision.status).toBe(200);
    const publish = () => worker.fetch(new Request("https://lockout.test/v1/evidence/checkpoints/publish", {
      method: "POST",
      headers: {
        authorization: "Bearer integration-tenant-evidence-anchor",
        "content-type": "application/json"
      },
      body: JSON.stringify({ streamId: "anchored-events" })
    }));
    const anchored = await publish();
    expect(anchored.status).toBe(200);
    const first = await anchored.json() as {
      status: string;
      checkpoint: { checkpoint: { recordCount: number; headHash: string }; signature: { algorithm: string; keyId: string; value: string } };
    };
    expect(first.status).toBe("anchored");
    expect(first.checkpoint.checkpoint.recordCount).toBe(1);
    expect(first.checkpoint.signature).toMatchObject({
      algorithm: "Ed25519", keyId: "integration-checkpoint-key-v1"
    });
    const checkpointPublicKey = await importRawPublicKey(testEnv.TEST_CHECKPOINT_PUBLIC_KEY);
    await expect(verifyEvidenceCheckpointSignature(
      first.checkpoint.checkpoint as import("@lockout/proof-core").EvidenceCheckpointBody,
      first.checkpoint.signature.value, checkpointPublicKey
    )).resolves.toBe(true);
    const repeated = await publish();
    expect(repeated.status).toBe(200);
    await expect(repeated.json()).resolves.toEqual(first);

    const secondDecision = await worker.fetch(decisionRequest(
      "Bearer integration-user-token", "anchor-decision-idem-2", "anchored-events"
    ));
    expect(secondDecision.status).toBe(200);
    const staleExport = await worker.fetch(new Request("https://lockout.test/v1/evidence/exports", {
      method: "POST",
      headers: {
        authorization: "Bearer integration-tenant-evidence-export",
        "content-type": "application/json"
      },
      body: JSON.stringify({ streamId: "anchored-events" })
    }));
    const staleBundle = await staleExport.json() as {
      checkpoint: { recordCount: number };
      anchoredCheckpoint: typeof first.checkpoint;
    };
    expect(staleBundle.checkpoint.recordCount).toBe(2);
    expect(staleBundle.anchoredCheckpoint.checkpoint.recordCount).toBe(1);

    const refreshed = await publish();
    expect(refreshed.status).toBe(200);
    const refreshedEnvelope = await refreshed.json() as typeof first;
    expect(refreshedEnvelope.checkpoint.checkpoint.recordCount).toBe(2);
    const exported = await worker.fetch(new Request("https://lockout.test/v1/evidence/exports", {
      method: "POST",
      headers: {
        authorization: "Bearer integration-tenant-evidence-export",
        "content-type": "application/json"
      },
      body: JSON.stringify({ streamId: "anchored-events" })
    }));
    expect(exported.status).toBe(200);
    const bundle = await exported.json() as {
      checkpoint: { recordCount: number; headHash: string };
      anchoredCheckpoint: typeof first.checkpoint;
    };
    expect(bundle.anchoredCheckpoint.checkpoint.recordCount).toBe(bundle.checkpoint.recordCount);
    expect(bundle.anchoredCheckpoint.checkpoint.headHash).toBe(bundle.checkpoint.headHash);

    const denied = await worker.fetch(new Request("https://lockout.test/v1/evidence/checkpoints/publish", {
      method: "POST",
      headers: { authorization: "Bearer integration-user-token", "content-type": "application/json" },
      body: JSON.stringify({ streamId: "anchored-events" })
    }));
    expect(denied.status).toBe(401);
  });

  it("exports a complete tenant-scoped evidence bundle for an authorized evidence exporter", async () => {
    await seedRuntimeTenant("integration-tenant", testEnv.TEST_SIGNER_PUBLIC_KEY_A);
    const decision = await worker.fetch(decisionRequest(
      "Bearer integration-user-token", "export-decision-idem", "export-events"
    ));
    expect(decision.status).toBe(200);
    const exported = await worker.fetch(new Request("https://lockout.test/v1/evidence/exports", {
      method: "POST",
      headers: {
        authorization: "Bearer integration-tenant-evidence-export",
        "content-type": "application/json"
      },
      body: JSON.stringify({ streamId: "export-events" })
    }));
    expect(exported.status).toBe(200);
    await expect(exported.json()).resolves.toMatchObject({
      format: "lockout-evidence-bundle/v1",
      tenantId: "integration-tenant",
      streamId: "export-events",
      checkpoint: { tenantId: "integration-tenant", streamId: "export-events", recordCount: 1 }
    });
    const denied = await worker.fetch(new Request("https://lockout.test/v1/evidence/exports", {
      method: "POST",
      headers: { authorization: "Bearer integration-user-token", "content-type": "application/json" },
      body: JSON.stringify({ streamId: "export-events" })
    }));
    expect(denied.status).toBe(401);
  });

  it("creates, rotates and revokes keys through authenticated Worker routes and custody", async () => {
    const tenantId = "integration-key-admin-tenant";
    const registryName = await registryObjectName(tenantId);
    const registry = testEnv.KEY_REGISTRIES.get(testEnv.KEY_REGISTRIES.idFromName(registryName));
    const adminHeaders = {
      authorization: `Bearer ${tenantId}-key-admin`,
      "content-type": "application/json"
    };
    const createdResponse = await worker.fetch(new Request("https://lockout.test/v1/keys", {
      method: "POST", headers: adminHeaders,
      body: JSON.stringify({ idempotencyKey: "create-key-operation-1" })
    }));
    expect(createdResponse.status).toBe(201);
    const created = await createdResponse.json() as { keyId: string; status: string };
    expect(created.status).toBe("active");
    expect(await registry.getActiveKey(tenantId)).toMatchObject({ keyId: created.keyId, status: "active" });

    const rotatedResponse = await worker.fetch(new Request(`https://lockout.test/v1/keys/${created.keyId}/rotate`, {
      method: "POST", headers: adminHeaders,
      body: JSON.stringify({ idempotencyKey: "rotate-key-operation-1" })
    }));
    expect(rotatedResponse.status).toBe(200);
    const rotated = await rotatedResponse.json() as { activeKeyId: string };
    expect(rotated.activeKeyId).not.toBe(created.keyId);
    expect(await registry.getKey(tenantId, created.keyId)).toMatchObject({ status: "verify_only" });
    expect(await registry.getActiveKey(tenantId)).toMatchObject({ keyId: rotated.activeKeyId, status: "active" });

    const revokedResponse = await worker.fetch(new Request(`https://lockout.test/v1/keys/${rotated.activeKeyId}/revoke`, {
      method: "POST", headers: adminHeaders,
      body: JSON.stringify({ reason: "integration test revocation" })
    }));
    expect(revokedResponse.status).toBe(200);
    expect(await registry.getKey(tenantId, rotated.activeKeyId)).toMatchObject({ status: "revoked" });
    expect(await registry.getActiveKey(tenantId)).toBeNull();

    const denied = await worker.fetch(new Request("https://lockout.test/v1/keys", {
      method: "POST",
      headers: { authorization: "Bearer integration-user-token", "content-type": "application/json" },
      body: JSON.stringify({ idempotencyKey: "unauthorized-key-create" })
    }));
    expect(denied.status).toBe(401);
  });

  it("keeps identical stream names isolated across authenticated tenants", async () => {
    await seedRuntimeTenant("integration-tenant", testEnv.TEST_SIGNER_PUBLIC_KEY_A);
    await seedRuntimeTenant("integration-tenant-b", testEnv.TEST_SIGNER_PUBLIC_KEY_B);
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
