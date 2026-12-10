import { describe, expect, it } from "vitest";
import {
  createPolicyService,
  type PolicyReleaseRepository
} from "./index.js";
import type { PolicyRelease, PolicyReleaseStatus } from "./lifecycle.js";

const policy = {
  policyId: "social-controls",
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

class MemoryPolicyRepository implements PolicyReleaseRepository {
  readonly releases = new Map<string, PolicyRelease>();
  allowTransition = true;

  async create(release: PolicyRelease): Promise<boolean> {
    const key = `${release.tenantId}:${release.releaseId}`;
    if (this.releases.has(key)) return false;
    this.releases.set(key, release);
    return true;
  }
  async get(tenantId: string, releaseId: string): Promise<PolicyRelease | null> {
    return this.releases.get(`${tenantId}:${releaseId}`) ?? null;
  }
  async getPublished(tenantId: string, policyId: string): Promise<PolicyRelease | null> {
    return [...this.releases.values()].find((release) =>
      release.tenantId === tenantId
      && release.document.policyId === policyId
      && release.status === "published"
    ) ?? null;
  }
  async transition(
    tenantId: string,
    releaseId: string,
    expectedStatus: PolicyReleaseStatus,
    next: PolicyRelease
  ): Promise<boolean> {
    const key = `${tenantId}:${releaseId}`;
    const current = this.releases.get(key);
    if (!this.allowTransition || !current || current.status !== expectedStatus) return false;
    this.releases.set(key, next);
    return true;
  }
}

function request(path: string, value: unknown = {}, token = "admin-token"): Request {
  return new Request(`https://policy.test${path}`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify(value)
  });
}

describe("tenant policy service boundary", () => {
  it("derives tenant and author from authenticated admin, not caller JSON", async () => {
    const repository = new MemoryPolicyRepository();
    const service = createPolicyService({
      authenticateAdmin: async () => ({ tenantId: "trusted-tenant", actorId: "policy-author" }),
      authorizeRuntimeService: async () => false,
      repository,
      now: () => new Date("2026-12-08T10:00:00.000Z")
    });
    const response = await service.fetch(request("/v1/drafts", {
      tenantId: "attacker-tenant",
      releaseId: "release-1",
      createdBy: "attacker-author",
      document: policy
    }));
    expect(response.status).toBe(201);
    const release = await response.json() as PolicyRelease;
    expect(release.tenantId).toBe("trusted-tenant");
    expect(release.createdBy).toBe("policy-author");
    expect(release.status).toBe("draft");
    expect(await repository.get("attacker-tenant", "release-1")).toBeNull();
  });

  it("prevents an author from approving their own draft", async () => {
    const repository = new MemoryPolicyRepository();
    const service = createPolicyService({
      authenticateAdmin: async () => ({ tenantId: "tenant-a", actorId: "same-author" }),
      authorizeRuntimeService: async () => false,
      repository,
      now: () => new Date("2026-12-08T10:00:00.000Z")
    });
    await service.fetch(request("/v1/drafts", { releaseId: "release-2", document: policy }));
    const response = await service.fetch(request("/v1/releases/release-2/approve"));
    expect(response.status).toBe(409);
    expect(await repository.get("tenant-a", "release-2")).toMatchObject({ status: "draft", approval: null });
  });

  it("requires independent approval before publish and exposes only the published tenant policy", async () => {
    const repository = new MemoryPolicyRepository();
    let actorId = "policy-author";
    const service = createPolicyService({
      authenticateAdmin: async () => ({ tenantId: "tenant-a", actorId }),
      authorizeRuntimeService: async (_request, tenantId) => tenantId === "tenant-a",
      repository,
      now: () => new Date("2026-12-08T10:00:00.000Z")
    });

    await service.fetch(request("/v1/drafts", { releaseId: "release-3", document: policy }));
    const prematurePublish = await service.fetch(request("/v1/releases/release-3/publish"));
    expect(prematurePublish.status).toBe(409);

    actorId = "independent-reviewer";
    const approval = await service.fetch(request("/v1/releases/release-3/approve"));
    expect(approval.status).toBe(200);
    const publish = await service.fetch(request("/v1/releases/release-3/publish"));
    expect(publish.status).toBe(200);
    const published = await publish.json() as PolicyRelease;
    expect(published.status).toBe("published");
    expect(published.approval?.approverId).toBe("independent-reviewer");

    const lookup = await service.fetch(request("/v1/published-policy", {
      tenantId: "tenant-a", policyId: "social-controls"
    }, "worker-service-token"));
    expect(lookup.status).toBe(200);
    await expect(lookup.json()).resolves.toMatchObject({ tenantId: "tenant-a", status: "published" });

    const crossTenant = await service.fetch(request("/v1/published-policy", {
      tenantId: "tenant-b", policyId: "social-controls"
    }, "worker-service-token"));
    expect(crossTenant.status).toBe(401);

    const retire = await service.fetch(request("/v1/releases/release-3/retire"));
    expect(retire.status).toBe(200);
    await expect(retire.json()).resolves.toMatchObject({ status: "retired" });
    const afterRetirement = await service.fetch(request("/v1/published-policy", {
      tenantId: "tenant-a", policyId: "social-controls"
    }, "worker-service-token"));
    expect(afterRetirement.status).toBe(404);
  });

  it("fails closed when the repository compare-and-swap loses a race", async () => {
    const repository = new MemoryPolicyRepository();
    const service = createPolicyService({
      authenticateAdmin: async () => ({ tenantId: "tenant-a", actorId: "author" }),
      authorizeRuntimeService: async () => false,
      repository,
      now: () => new Date("2026-12-08T10:00:00.000Z")
    });
    await service.fetch(request("/v1/drafts", { releaseId: "release-4", document: policy }));
    repository.allowTransition = false;
    const response = await service.fetch(request("/v1/releases/release-4/approve"));
    expect(response.status).toBe(409);
    expect(await repository.get("tenant-a", "release-4")).toMatchObject({ status: "draft" });
  });

  it("rejects unauthenticated admin operations", async () => {
    const service = createPolicyService({
      authenticateAdmin: async () => null,
      authorizeRuntimeService: async () => false,
      repository: new MemoryPolicyRepository()
    });
    const response = await service.fetch(request("/v1/drafts", { releaseId: "x", document: policy }));
    expect(response.status).toBe(401);
  });
});
