import { describe, expect, it } from "vitest";
import { canonicalize, sha256, type JsonValue } from "@lockout/proof-core";
import {
  createPolicyDraft, approvePolicyRelease, publishPolicyRelease,
  DurablePolicyReleaseRepository, type PolicyDurableStorage
} from "./index.js";

class MemoryDurableStorage implements PolicyDurableStorage {
  private values = new Map<string, unknown>();
  async get<T>(key: string): Promise<T | undefined> { return this.values.get(key) as T | undefined; }
  async transaction<T>(closure: (tx: {
    get<U>(key: string): Promise<U | undefined>;
    put<U>(key: string, value: U): Promise<void>;
  }) => Promise<T>): Promise<T> {
    const staged = new Map(this.values);
    const tx = {
      get: async <U>(key: string) => staged.get(key) as U | undefined,
      put: async <U>(key: string, value: U) => { staged.set(key, structuredClone(value)); }
    };
    const result = await closure(tx);
    this.values = staged;
    return result;
  }
  corrupt(key: string, value: unknown): void { this.values.set(key, value); }
}

const policy = {
  policyId: "content-safety",
  version: "v1",
  defaultEffect: "deny" as const,
  defaultReasonCode: "DEFAULT_DENY",
  rules: [{
    id: "adult-chat",
    priority: 1,
    feature: "chat",
    ageBands: ["adult" as const],
    effect: "allow" as const,
    reasonCode: "ADULT_CHAT_ALLOWED"
  }]
};

describe("durable policy repository", () => {
  it("commits release state and a hash-chained audit event atomically", async () => {
    const storage = new MemoryDurableStorage();
    const repository = new DurablePolicyReleaseRepository(storage, "tenant-a");
    const draft = await createPolicyDraft({
      tenantId: "tenant-a", releaseId: "release-1", document: policy,
      createdBy: "author", createdAt: "2026-12-08T10:00:00.000Z"
    });
    expect(await repository.create(draft)).toBe(true);
    expect(await repository.create(draft)).toBe(false);
    const events = await repository.listAudit("tenant-a");
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ sequence: 1, action: "draft.created", actorId: "author", previousHash: null });
    expect(events[0]?.hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("atomically activates one published release and retires it from runtime lookup", async () => {
    const storage = new MemoryDurableStorage();
    const repository = new DurablePolicyReleaseRepository(storage, "tenant-a");
    const draft = await createPolicyDraft({
      tenantId: "tenant-a", releaseId: "release-1", document: policy,
      createdBy: "author", createdAt: "2026-12-08T10:00:00.000Z"
    });
    await repository.create(draft);
    const approved = await approvePolicyRelease(draft, "reviewer", "2026-12-08T10:01:00.000Z");
    expect(await repository.transition("tenant-a", "release-1", "draft", approved, "reviewer")).toBe(true);
    const published = await publishPolicyRelease(approved, "2026-12-08T10:02:00.000Z");
    expect(await repository.transition("tenant-a", "release-1", "approved", published, "publisher")).toBe(true);
    expect(await repository.getPublished("tenant-a", "content-safety")).toMatchObject({ status: "published" });
    const retired = { ...published, status: "retired" as const, retiredAt: "2026-12-08T10:03:00.000Z" };
    expect(await repository.transition("tenant-a", "release-1", "published", retired, "retirer")).toBe(true);
    expect(await repository.getPublished("tenant-a", "content-safety")).toBeNull();
    const events = await repository.listAudit("tenant-a");
    expect(events.map((event) => event.action)).toEqual([
      "draft.created", "release.approved", "release.published", "release.retired"
    ]);
    expect(events.map((event) => event.actorId)).toEqual(["author", "reviewer", "publisher", "retirer"]);
  });

  it("rejects forged draft fingerprints and skipped lifecycle transitions", async () => {
    const storage = new MemoryDurableStorage();
    const repository = new DurablePolicyReleaseRepository(storage, "tenant-a");
    const draft = await createPolicyDraft({
      tenantId: "tenant-a", releaseId: "forged-release", document: policy,
      createdBy: "author", createdAt: "2026-12-08T10:00:00.000Z"
    });
    await expect(repository.create({ ...draft, contentHash: "00".repeat(32) }))
      .rejects.toThrow("POLICY_DRAFT_INVALID");
    expect(await repository.create(draft)).toBe(true);
    const forgedPublished = {
      ...draft, status: "published" as const,
      approval: { approverId: "reviewer", approvedAt: "2026-12-08T10:01:00.000Z", contentHash: draft.contentHash },
      publishedAt: "2026-12-08T10:02:00.000Z"
    };
    expect(await repository.transition(
      "tenant-a", draft.releaseId, "draft", forgedPublished, "publisher"
    )).toBe(false);
    expect(await repository.getPublished("tenant-a", "content-safety")).toBeNull();
    expect((await repository.listAudit("tenant-a")).map((event) => event.action))
      .toEqual(["draft.created"]);
  });

  it("prevents two concurrent releases from becoming active for the same policy", async () => {
    const storage = new MemoryDurableStorage();
    const repository = new DurablePolicyReleaseRepository(storage, "tenant-a");
    const first = await createPolicyDraft({
      tenantId: "tenant-a", releaseId: "release-1", document: policy,
      createdBy: "author-1", createdAt: "2026-12-08T10:00:00.000Z"
    });
    const second = await createPolicyDraft({
      tenantId: "tenant-a", releaseId: "release-2", document: policy,
      createdBy: "author-2", createdAt: "2026-12-08T10:00:00.000Z"
    });
    await repository.create(first);
    await repository.create(second);
    const firstApproved = await approvePolicyRelease(first, "reviewer-1", "2026-12-08T10:01:00.000Z");
    const secondApproved = await approvePolicyRelease(second, "reviewer-2", "2026-12-08T10:01:00.000Z");
    await repository.transition("tenant-a", "release-1", "draft", firstApproved, "reviewer-1");
    await repository.transition("tenant-a", "release-2", "draft", secondApproved, "reviewer-2");
    const firstPublished = await publishPolicyRelease(firstApproved, "2026-12-08T10:02:00.000Z");
    const secondPublished = await publishPolicyRelease(secondApproved, "2026-12-08T10:02:00.000Z");
    expect(await repository.transition("tenant-a", "release-1", "approved", firstPublished, "publisher-1")).toBe(true);
    expect(await repository.transition("tenant-a", "release-2", "approved", secondPublished, "publisher-2")).toBe(false);
    expect(await repository.getPublished("tenant-a", "content-safety")).toMatchObject({ releaseId: "release-1" });
  });

  it("rejects cross-tenant access and detects audit event tampering", async () => {
    const storage = new MemoryDurableStorage();
    const repository = new DurablePolicyReleaseRepository(storage, "tenant-a");
    const draft = await createPolicyDraft({
      tenantId: "tenant-a", releaseId: "release-1", document: policy,
      createdBy: "author", createdAt: "2026-12-08T10:00:00.000Z"
    });
    await repository.create(draft);
    await expect(repository.get("tenant-b", "release-1")).rejects.toThrow("POLICY_TENANT_SCOPE_MISMATCH");
    const eventKey = "policy:audit:event:0000000000000001";
    const event = (await repository.listAudit("tenant-a"))[0]!;
    storage.corrupt(eventKey, { ...event, actorId: "tampered" });
    await expect(repository.listAudit("tenant-a")).rejects.toThrow("POLICY_AUDIT");
  });
});
