import { describe, expect, it } from "vitest";
import { approvePolicyRelease, createPolicyDraft, fingerprintPolicy, publishPolicyRelease, retirePolicyRelease } from "./lifecycle.js";
import type { PolicyDocument } from "./types.js";
const document: PolicyDocument = {
  policyId: "social-safety", version: "2026-12-08.1", defaultEffect: "deny",
  defaultReasonCode: "UNCONFIGURED",
  rules: [{ id: "allow-adult-feed", priority: 10, feature: "personalized_feed", ageBands: ["adult"], effect: "allow", reasonCode: "ADULT_ALLOWED" }]
};
async function draft() {
  return createPolicyDraft({ tenantId: "tenant-a", releaseId: "release-001", document, createdBy: "author-1", createdAt: "2026-12-08T12:00:00Z" });
}
describe("policy release lifecycle", () => {
  it("requires a different approver and explicit approval before publication", async () => {
    const initial = await draft();
    expect(Object.isFrozen(initial.document)).toBe(true);
    expect(Object.isFrozen(initial.document.rules)).toBe(true);
    await expect(approvePolicyRelease(initial, "author-1", "2026-12-08T12:01:00Z")).rejects.toThrow(/own release/);
    await expect(publishPolicyRelease(initial, "2026-12-08T12:02:00Z")).rejects.toThrow(/approved/);
    const approved = await approvePolicyRelease(initial, "reviewer-2", "2026-12-08T12:01:00Z");
    const published = await publishPolicyRelease(approved, "2026-12-08T12:02:00Z");
    expect(published.status).toBe("published");
    expect(published.approval?.contentHash).toBe(published.contentHash);
  });
  it("detects mutation between draft and approval", async () => {
    const initial = await draft();
    const altered = { ...initial, document: { ...initial.document, defaultEffect: "allow" as const } };
    await expect(approvePolicyRelease(altered, "reviewer-2", "2026-12-08T12:01:00Z")).rejects.toThrow(/changed/);
  });
  it("keeps the previous release immutable when retiring it", async () => {
    const initial = await draft();
    const approved = await approvePolicyRelease(initial, "reviewer-2", "2026-12-08T12:01:00Z");
    const published = await publishPolicyRelease(approved, "2026-12-08T12:02:00Z");
    const retired = retirePolicyRelease(published, "2026-12-08T13:00:00Z");
    expect(retired.status).toBe("retired");
    expect(published.status).toBe("published");
    expect(retired.contentHash).toBe(published.contentHash);
  });
  it("fingerprints a policy independently of object key insertion order", async () => {
    const reversed = { rules: document.rules, defaultReasonCode: document.defaultReasonCode, defaultEffect: document.defaultEffect, version: document.version, policyId: document.policyId } as PolicyDocument;
    expect(await fingerprintPolicy(reversed)).toBe(await fingerprintPolicy(document));
  });
});
