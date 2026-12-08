import { canonicalize, sha256 } from "@lockout/proof-core";
import { validatePolicyDocument } from "./evaluate.js";
import type { JsonValue } from "@lockout/proof-core";
import type { PolicyDocument } from "./types.js";

export type PolicyReleaseStatus = "draft" | "approved" | "published" | "retired";
export interface PolicyApproval {
  readonly approverId: string;
  readonly approvedAt: string;
  readonly contentHash: string;
}
export interface PolicyRelease {
  readonly tenantId: string;
  readonly releaseId: string;
  readonly status: PolicyReleaseStatus;
  readonly document: PolicyDocument;
  readonly contentHash: string;
  readonly createdBy: string;
  readonly createdAt: string;
  readonly approval: PolicyApproval | null;
  readonly publishedAt: string | null;
  readonly retiredAt: string | null;
}

function validActor(value: string, label: string): void {
  if (!value.trim()) throw new TypeError(`${label} must be non-empty`);
}
function normalizedTime(value: string, label: string): string {
  const time = new Date(value);
  if (!Number.isFinite(time.getTime())) throw new TypeError(`${label} must be a valid timestamp`);
  return time.toISOString();
}
function policyAsJson(policy: PolicyDocument): JsonValue {
  return JSON.parse(JSON.stringify(policy)) as JsonValue;
}
function deepFreeze<T>(value: T): T {
  if (value && typeof value === "object" && !Object.isFrozen(value)) {
    for (const child of Object.values(value as Record<string, unknown>)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}

export async function fingerprintPolicy(policy: PolicyDocument): Promise<string> {
  validatePolicyDocument(policy);
  return sha256(new TextEncoder().encode(
    `LOCKOUT:POLICY:V1\0${canonicalize(policyAsJson(policy))}`
  ));
}
export async function createPolicyDraft(input: {
  tenantId: string; releaseId: string; document: PolicyDocument; createdBy: string; createdAt: string;
}): Promise<PolicyRelease> {
  validActor(input.tenantId, "tenantId");
  validActor(input.releaseId, "releaseId");
  validActor(input.createdBy, "createdBy");
  const document = deepFreeze(structuredClone(input.document));
  const contentHash = await fingerprintPolicy(document);
  return Object.freeze({
    tenantId: input.tenantId, releaseId: input.releaseId, status: "draft", document, contentHash,
    createdBy: input.createdBy, createdAt: normalizedTime(input.createdAt, "createdAt"),
    approval: null, publishedAt: null, retiredAt: null
  });
}
export async function approvePolicyRelease(
  release: PolicyRelease, approverId: string, approvedAt: string
): Promise<PolicyRelease> {
  validActor(approverId, "approverId");
  if (release.status !== "draft") throw new Error("Only a draft policy release can be approved");
  if (approverId === release.createdBy) throw new Error("Policy author cannot approve their own release");
  const currentHash = await fingerprintPolicy(release.document);
  if (currentHash !== release.contentHash) throw new Error("Policy content changed after draft creation");
  return Object.freeze({
    ...release, status: "approved",
    approval: Object.freeze({ approverId, approvedAt: normalizedTime(approvedAt, "approvedAt"), contentHash: currentHash })
  });
}
export async function publishPolicyRelease(release: PolicyRelease, publishedAt: string): Promise<PolicyRelease> {
  if (release.status !== "approved" || !release.approval) throw new Error("Only an approved policy release can be published");
  const currentHash = await fingerprintPolicy(release.document);
  if (currentHash !== release.contentHash || currentHash !== release.approval.contentHash) {
    throw new Error("Approved policy content no longer matches the release fingerprint");
  }
  return Object.freeze({ ...release, status: "published", publishedAt: normalizedTime(publishedAt, "publishedAt") });
}
export function retirePolicyRelease(release: PolicyRelease, retiredAt: string): PolicyRelease {
  if (release.status !== "published") throw new Error("Only a published policy release can be retired");
  return Object.freeze({ ...release, status: "retired", retiredAt: normalizedTime(retiredAt, "retiredAt") });
}
