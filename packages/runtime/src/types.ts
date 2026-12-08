import type { EvidenceRecord, JsonValue } from "@lockout/proof-core";
import type { PolicyDocument, PolicyDecision, PolicyContext } from "@lockout/policy-engine";
import type { PolicyRelease } from "@lockout/policy-engine";

export interface AuthenticatedPrincipal {
  /** Set only by verified authentication middleware; never copied from request JSON. */
  readonly tenantId: string;
  readonly subjectId: string;
}

export interface PublishedPolicyProvider {
  getPublishedPolicy(tenantId: string, policyId: string): Promise<PolicyRelease | null>;
}

export interface TenantSigningKeyProvider {
  getActiveSigningKey(tenantId: string): Promise<{ keyId: string; privateKey: CryptoKey }>;
}

export interface AppendContext {
  readonly sequence: number;
  readonly previousHash: string | null;
}

export interface AtomicAppendResult {
  readonly record: EvidenceRecord;
  readonly duplicate: boolean;
}

export interface EvidenceAppendStore {
  /**
   * Must be a single atomic transaction per (tenantId, streamId).
   * It must persist the idempotency key, requestHash, record, and new stream head
   * together. Reusing a key with a different requestHash must throw.
   */
  appendAtomically(input: {
    tenantId: string;
    streamId: string;
    idempotencyKey: string;
    requestHash: string;
    create: (context: AppendContext) => Promise<EvidenceRecord>;
  }): Promise<AtomicAppendResult>;
  findByHash(tenantId: string, streamId: string, hash: string): Promise<EvidenceRecord | null>;
}

export interface DecisionRequest {
  readonly streamId: string;
  readonly idempotencyKey: string;
  readonly policyId: string;
  readonly context: PolicyContext;
}

export interface DecisionResult {
  readonly decision: PolicyDecision;
  readonly policyHash: string;
  readonly evidence: EvidenceRecord;
}

export interface EnforcementAcknowledgement {
  readonly streamId: string;
  readonly idempotencyKey: string;
  readonly decisionHash: string;
  readonly outcome: "enforced" | "not_enforced" | "unknown";
  readonly integrationRef?: string;
}

export interface RuntimeEvidencePayload extends Record<string, JsonValue> {
  readonly kind: "policy.decision" | "policy.enforced";
}
