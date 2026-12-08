import { canonicalize, sha256, type JsonValue } from "@lockout/proof-core";
import {
  approvePolicyRelease, fingerprintPolicy, publishPolicyRelease, retirePolicyRelease
} from "./lifecycle.js";
import type { PolicyRelease, PolicyReleaseStatus } from "./lifecycle.js";
import type { PolicyReleaseRepository } from "./policy-service.js";

interface TransactionLike {
  get<T>(key: string): Promise<T | undefined>;
  put<T>(key: string, value: T): Promise<void>;
}
export interface PolicyDurableStorage {
  get<T>(key: string): Promise<T | undefined>;
  transaction<T>(closure: (transaction: TransactionLike) => Promise<T>): Promise<T>;
}
export interface PolicyAuditEvent {
  readonly sequence: number;
  readonly tenantId: string;
  readonly action: "draft.created" | "release.approved" | "release.published" | "release.retired";
  readonly releaseId: string;
  readonly actorId: string;
  readonly occurredAt: string;
  readonly contentHash: string;
  readonly previousHash: string | null;
  readonly hash: string;
}
interface AuditHead { readonly sequence: number; readonly hash: string; }

function jsonValue(value: unknown): JsonValue {
  return JSON.parse(JSON.stringify(value)) as JsonValue;
}
async function appendAudit(
  tx: TransactionLike,
  input: Omit<PolicyAuditEvent, "sequence" | "previousHash" | "hash">
): Promise<PolicyAuditEvent> {
  const head = await tx.get<AuditHead>("policy:audit:head");
  const sequence = (head?.sequence ?? 0) + 1;
  const previousHash = head?.hash ?? null;
  const body = {
    sequence, tenantId: input.tenantId, action: input.action, releaseId: input.releaseId,
    actorId: input.actorId, occurredAt: input.occurredAt, contentHash: input.contentHash, previousHash
  };
  const hash = await sha256(new TextEncoder().encode(
    `LOCKOUT:POLICY-AUDIT:V1${String.fromCharCode(0)}${canonicalize(jsonValue(body))}`
  ));
  const event: PolicyAuditEvent = Object.freeze({ ...body, hash });
  await tx.put(`policy:audit:event:${sequence.toString().padStart(16, "0")}`, event);
  await tx.put("policy:audit:head", { sequence, hash } satisfies AuditHead);
  return event;
}

/**
 * Durable Object storage adapter. Release state, active-policy pointer and its
 * hash-chained audit event commit in one SQLite-backed storage transaction.
 */
export class DurablePolicyReleaseRepository implements PolicyReleaseRepository {
  constructor(private readonly storage: PolicyDurableStorage, private readonly boundTenantId: string) {
    if (!boundTenantId.trim()) throw new TypeError("Policy repository tenant scope is required");
  }

  private assertTenant(tenantId: string): void {
    if (tenantId !== this.boundTenantId) throw new Error("POLICY_TENANT_SCOPE_MISMATCH");
  }
  private releaseKey(releaseId: string): string { return `policy:release:${releaseId}`; }
  private activeKey(policyId: string): string { return `policy:active:${policyId}`; }

  async create(release: PolicyRelease): Promise<boolean> {
    this.assertTenant(release.tenantId);
    if (release.status !== "draft" || release.approval !== null
      || release.publishedAt !== null || release.retiredAt !== null
      || !release.releaseId.trim() || !release.createdBy.trim()
      || !Number.isFinite(new Date(release.createdAt).getTime())
      || new Date(release.createdAt).toISOString() !== release.createdAt
      || await fingerprintPolicy(release.document) !== release.contentHash) {
      throw new Error("POLICY_DRAFT_INVALID");
    }
    return this.storage.transaction(async (tx) => {
      const key = this.releaseKey(release.releaseId);
      if (await tx.get<PolicyRelease>(key)) return false;
      await tx.put(key, release);
      await appendAudit(tx, {
        tenantId: release.tenantId, action: "draft.created", releaseId: release.releaseId,
        actorId: release.createdBy, occurredAt: release.createdAt, contentHash: release.contentHash
      });
      return true;
    });
  }

  async get(tenantId: string, releaseId: string): Promise<PolicyRelease | null> {
    this.assertTenant(tenantId);
    return (await this.storage.get<PolicyRelease>(this.releaseKey(releaseId))) ?? null;
  }

  async getPublished(tenantId: string, policyId: string): Promise<PolicyRelease | null> {
    this.assertTenant(tenantId);
    const releaseId = await this.storage.get<string>(this.activeKey(policyId));
    if (!releaseId) return null;
    const release = await this.get(tenantId, releaseId);
    if (!release || release.status !== "published" || release.document.policyId !== policyId) return null;
    if (!release.approval || release.approval.contentHash !== release.contentHash
      || await fingerprintPolicy(release.document) !== release.contentHash) {
      throw new Error("PUBLISHED_POLICY_INTEGRITY_FAILURE");
    }
    return release;
  }

  async transition(
    tenantId: string,
    releaseId: string,
    expectedStatus: PolicyReleaseStatus,
    next: PolicyRelease,
    actorId: string
  ): Promise<boolean> {
    this.assertTenant(tenantId);
    if (next.tenantId !== tenantId || next.releaseId !== releaseId) {
      throw new Error("POLICY_TENANT_SCOPE_MISMATCH");
    }
    if (!actorId.trim() || actorId.length > 256) throw new TypeError("POLICY_AUDIT_ACTOR_REQUIRED");
    return this.storage.transaction(async (tx) => {
      const key = this.releaseKey(releaseId);
      const current = await tx.get<PolicyRelease>(key);
      if (!current || current.status !== expectedStatus) return false;
      if (current.contentHash !== next.contentHash || current.document.policyId !== next.document.policyId
        || await fingerprintPolicy(current.document) !== current.contentHash) {
        throw new Error("POLICY_RELEASE_IMMUTABLE_FIELDS_CHANGED");
      }
      let validated: PolicyRelease;
      try {
        if (expectedStatus === "draft" && next.status === "approved" && next.approval) {
          validated = await approvePolicyRelease(current, actorId, next.approval.approvedAt);
        } else if (expectedStatus === "approved" && next.status === "published" && next.publishedAt) {
          validated = await publishPolicyRelease(current, next.publishedAt);
        } else if (expectedStatus === "published" && next.status === "retired" && next.retiredAt) {
          validated = retirePolicyRelease(current, next.retiredAt);
        } else {
          return false;
        }
      } catch {
        return false;
      }
      if (canonicalize(jsonValue(validated)) !== canonicalize(jsonValue(next))) return false;
      const policyId = current.document.policyId;
      if (next.status === "published") {
        const activeRelease = await tx.get<string>(this.activeKey(policyId));
        if (activeRelease && activeRelease !== releaseId) return false;
        if (!next.approval || next.approval.contentHash !== next.contentHash) return false;
        await tx.put(this.activeKey(policyId), releaseId);
      } else if (next.status === "retired") {
        const activeRelease = await tx.get<string>(this.activeKey(policyId));
        if (activeRelease === releaseId) await tx.put(this.activeKey(policyId), null);
      }
      await tx.put(key, next);
      const action = next.status === "approved" ? "release.approved"
        : next.status === "published" ? "release.published" : "release.retired";
            const occurredAt = next.status === "approved" ? next.approval?.approvedAt ?? next.createdAt
        : next.status === "published" ? next.publishedAt ?? next.createdAt : next.retiredAt ?? next.createdAt;
      await appendAudit(tx, {
        tenantId, action, releaseId, actorId, occurredAt, contentHash: next.contentHash
      });
      return true;
    });
  }

  async listAudit(tenantId: string): Promise<PolicyAuditEvent[]> {
    this.assertTenant(tenantId);
    const head = await this.storage.get<AuditHead>("policy:audit:head");
    const events: PolicyAuditEvent[] = [];
    for (let sequence = 1; sequence <= (head?.sequence ?? 0); sequence += 1) {
      const event = await this.storage.get<PolicyAuditEvent>(
        `policy:audit:event:${sequence.toString().padStart(16, "0")}`
      );
      if (!event || event.tenantId !== tenantId) throw new Error("POLICY_AUDIT_CHAIN_INCOMPLETE");
      const { hash, ...body } = event;
      const expectedPreviousHash = events.at(-1)?.hash ?? null;
      if (event.sequence !== sequence || event.previousHash !== expectedPreviousHash) {
        throw new Error("POLICY_AUDIT_CHAIN_INVALID");
      }
      const expectedHash = await sha256(new TextEncoder().encode(
        `LOCKOUT:POLICY-AUDIT:V1${String.fromCharCode(0)}${canonicalize(jsonValue(body))}`
      ));
      if (hash !== expectedHash) throw new Error("POLICY_AUDIT_HASH_MISMATCH");
      events.push(event);
    }
    return events;
  }
}
