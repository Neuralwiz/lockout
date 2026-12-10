import { describe, expect, it } from "vitest";
import { generateEphemeralEd25519KeyPair, signEvidenceHash } from "@lockout/proof-core";
import { createPolicyDraft, approvePolicyRelease, publishPolicyRelease } from "@lockout/policy-engine";
import type { PolicyDocument, PolicyRelease } from "@lockout/policy-engine";
import { InMemoryEvidenceStore, LockoutRuntime } from "./index.js";

const policy: PolicyDocument = {
  policyId: "social-controls", version: "v1", defaultEffect: "deny",
  defaultReasonCode: "DEFAULT_DENY",
  rules: [{ id: "adult-chat", priority: 10, feature: "chat", ageBands: ["adult"], effect: "allow", reasonCode: "ADULT_CHAT_ALLOWED" }]
};

async function published(tenantId: string): Promise<PolicyRelease> {
  const draft = await createPolicyDraft({
    tenantId, releaseId: `release-${tenantId}`, document: policy,
    createdBy: "policy-author", createdAt: "2026-12-08T10:00:00Z"
  });
  const approved = await approvePolicyRelease(draft, "independent-reviewer", "2026-12-08T10:01:00Z");
  return publishPolicyRelease(approved, "2026-12-08T10:02:00Z");
}

async function setup() {
  const store = new InMemoryEvidenceStore();
  const keyPairs = new Map<string, CryptoKeyPair>();
  const signerCalls = { count: 0 };
  const policyCalls = { count: 0 };
  for (const tenantId of ["tenant-a", "tenant-b"]) {
    keyPairs.set(tenantId, await generateEphemeralEd25519KeyPair());
  }
  const releases = new Map<string, PolicyRelease>([
    ["tenant-a", await published("tenant-a")],
    ["tenant-b", await published("tenant-b")]
  ]);
  const runtime = new LockoutRuntime(
    { getPublishedPolicy: async (tenantId, policyId) => {
      policyCalls.count += 1;
      const release = releases.get(tenantId);
      return release?.document.policyId === policyId ? release : null;
    } },
    { getActiveSigner: async (tenantId) => {
      signerCalls.count += 1;
      const pair = keyPairs.get(tenantId);
      if (!pair) throw new Error("TENANT_KEY_NOT_FOUND");
      return { keyId: `key-${tenantId}`, sign: (hash: string) => signEvidenceHash(hash, pair.privateKey) };
    } },
    store,
    () => new Date("2026-12-08T12:00:00Z")
  );
  return { runtime, store, keyPairs, signerCalls, policyCalls, releases };
}

const principal = (tenantId: string) => ({ tenantId, subjectId: "authenticated-user-1" });
const request = (idempotencyKey: string, feature = "chat") => ({
  streamId: "policy-events",
  idempotencyKey,
  policyId: "social-controls",
  context: { feature, jurisdiction: "GB", ageBand: "adult" as const }
});

describe("tenant runtime", () => {
  it("derives tenant scope from authenticated principal and denies missing tenant policy", async () => {
    const { runtime } = await setup();
    await expect(runtime.decide(principal("tenant-a"), request("req-1"))).resolves.toMatchObject({
      decision: { effect: "allow", policyVersion: "v1" }
    });
    await expect(runtime.decide(principal("tenant-unknown"), request("req-2"))).rejects.toThrow("PUBLISHED_POLICY_NOT_FOUND");
  });

  it("rejects a published policy whose content no longer matches its approved fingerprint", async () => {
    const { runtime, releases, store } = await setup();
    const original = releases.get("tenant-a")!;
    releases.set("tenant-a", {
      ...original,
      document: { ...original.document, defaultEffect: "allow" }
    });
    await expect(runtime.decide(principal("tenant-a"), request("tampered-policy")))
      .rejects.toThrow("INVALID_PUBLISHED_POLICY_RELEASE");
    expect(await store.listForTest("tenant-a", "policy-events")).toHaveLength(0);
  });

  it("rejects a published policy without an independent approval record", async () => {
    const { runtime, releases, store } = await setup();
    const original = releases.get("tenant-a")!;
    releases.set("tenant-a", { ...original, approval: null });
    await expect(runtime.decide(principal("tenant-a"), request("unapproved-policy")))
      .rejects.toThrow("INVALID_PUBLISHED_POLICY_RELEASE");
    expect(await store.listForTest("tenant-a", "policy-events")).toHaveLength(0);
  });

  it("allocates a gap-free ordered sequence under concurrent appends", async () => {
    const { runtime, store } = await setup();
    await Promise.all(Array.from({ length: 24 }, (_, i) =>
      runtime.decide(principal("tenant-a"), request(`concurrent-${i}`, "unknown-feature"))
    ));
    const records = await store.listForTest("tenant-a", "policy-events");
    expect(records.map((record) => record.sequence)).toEqual(Array.from({ length: 24 }, (_, i) => i + 1));
    expect(new Set(records.map((record) => record.hash)).size).toBe(24);
    for (let i = 1; i < records.length; i += 1) expect(records[i]?.previousHash).toBe(records[i - 1]?.hash);
  });

  it("returns the original record for a retry and rejects idempotency-key reuse with changed input", async () => {
    const { runtime, store, signerCalls, policyCalls, releases } = await setup();
    const first = await runtime.decide(principal("tenant-a"), request("stable-key"));
    releases.delete("tenant-a");
    const retry = await runtime.decide(principal("tenant-a"), request("stable-key"));
    expect(retry.evidence.hash).toBe(first.evidence.hash);
    expect(retry.decision).toEqual(first.decision);
    expect(signerCalls.count).toBe(1);
    expect(policyCalls.count).toBe(1);
    await expect(runtime.decide(principal("tenant-a"), request("stable-key", "other-feature"))).rejects.toThrow("IDEMPOTENCY_CONFLICT");
    await expect(runtime.decide({ ...principal("tenant-a"), subjectId: "different-authenticated-user" }, request("stable-key")))
      .rejects.toThrow("IDEMPOTENCY_CONFLICT");
    expect(signerCalls.count).toBe(1);
    expect(policyCalls.count).toBe(1);
    expect((await store.listForTest("tenant-a", "policy-events"))).toHaveLength(1);
  });

  it("isolates tenant streams even when stream ids and sequence numbers match", async () => {
    const { runtime, store } = await setup();
    const a = await runtime.decide(principal("tenant-a"), request("same-key"));
    const b = await runtime.decide(principal("tenant-b"), request("same-key"));
    expect(a.evidence.sequence).toBe(1);
    expect(b.evidence.sequence).toBe(1);
    expect(a.evidence.hash).not.toBe(b.evidence.hash);
    expect(await store.findByHash("tenant-b", "policy-events", a.evidence.hash)).toBeNull();
  });

  it("records enforcement acknowledgement separately from the policy decision", async () => {
    const { runtime, store } = await setup();
    const decision = await runtime.decide(principal("tenant-a"), request("decision-1"));
    const acknowledgement = await runtime.acknowledgeEnforcement(principal("tenant-a"), {
      streamId: "policy-events", idempotencyKey: "ack-1", decisionHash: decision.evidence.hash,
      outcome: "enforced", integrationRef: "gateway-request-42"
    });
    expect(decision.evidence.eventType).toBe("policy.decision");
    expect(acknowledgement.evidence.eventType).toBe("policy.enforced");
    expect(acknowledgement.evidence.sequence).toBe(2);
    expect(acknowledgement.evidence.payload).toMatchObject({
      kind: "policy.enforced", decisionHash: decision.evidence.hash, outcome: "enforced"
    });
    await expect(runtime.acknowledgeEnforcement(principal("tenant-b"), {
      streamId: "policy-events", idempotencyKey: "ack-cross-tenant",
      decisionHash: decision.evidence.hash, outcome: "enforced"
    })).rejects.toThrow("DECISION_EVIDENCE_NOT_FOUND");
    expect(await store.listForTest("tenant-a", "policy-events")).toHaveLength(2);
  });
});
