import { canonicalize, createEvidenceRecordWithSigner, sha256 } from "@lockout/proof-core";
import { evaluatePolicy, fingerprintPolicy } from "@lockout/policy-engine";
import type { JsonValue } from "@lockout/proof-core";
import type { EvidenceInput } from "@lockout/proof-core";
import type { AuthenticatedPrincipal, DecisionRequest, DecisionResult, EnforcementAcknowledgement, EvidenceAppendStore, PublishedPolicyProvider, RuntimeEvidencePayload, TenantSigningKeyProvider } from "./types.js";

function requireText(value: string, label: string): void {
  if (typeof value !== "string" || value.trim().length === 0 || value.length > 256) {
    throw new TypeError(`${label} must be a non-empty string of at most 256 characters`);
  }
}
function toJson(value: unknown): JsonValue {
  const serialized = JSON.stringify(value);
  if (serialized === undefined) throw new TypeError("Evidence payload must be JSON serializable");
  return JSON.parse(serialized) as JsonValue;
}

export class LockoutRuntime {
  constructor(
    private readonly policies: PublishedPolicyProvider,
    private readonly keys: TenantSigningKeyProvider,
    private readonly store: EvidenceAppendStore,
    private readonly now: () => Date = () => new Date()
  ) {}

  async decide(principal: AuthenticatedPrincipal, request: DecisionRequest): Promise<DecisionResult> {
    requireText(principal.tenantId, "authenticated tenant");
    requireText(principal.subjectId, "authenticated subject");
    requireText(request.streamId, "streamId");
    requireText(request.idempotencyKey, "idempotencyKey");
    requireText(request.policyId, "policyId");
    const release = await this.policies.getPublishedPolicy(principal.tenantId, request.policyId);
    if (!release || release.tenantId !== principal.tenantId || release.status !== "published") {
      throw new Error("PUBLISHED_POLICY_NOT_FOUND");
    }
    const decision = evaluatePolicy(release.document, request.context);
    const policyHash = await fingerprintPolicy(release.document);
    const payload: RuntimeEvidencePayload = {
      kind: "policy.decision",
      policyHash,
      decision: toJson(decision),
      context: toJson(request.context),
      enforcementClaim: "decision_only"
    };
    return this.append(principal.tenantId, principal.subjectId, request.streamId, request.idempotencyKey,
      release.document.policyId, release.document.version, payload)
      .then(({ evidence }) => ({ decision, policyHash, evidence }));
  }

  async acknowledgeEnforcement(
    principal: AuthenticatedPrincipal,
    request: EnforcementAcknowledgement
  ): Promise<{ evidence: import("@lockout/proof-core").EvidenceRecord }> {
    requireText(principal.tenantId, "authenticated tenant");
    requireText(principal.subjectId, "authenticated subject");
    requireText(request.streamId, "streamId");
    requireText(request.idempotencyKey, "idempotencyKey");
    requireText(request.decisionHash, "decisionHash");
    if (!["enforced", "not_enforced", "unknown"].includes(request.outcome)) {
      throw new TypeError("Invalid enforcement acknowledgement outcome");
    }
    if (request.integrationRef !== undefined) requireText(request.integrationRef, "integrationRef");
    const decisionRecord = await this.store.findByHash(principal.tenantId, request.streamId, request.decisionHash);
    if (!decisionRecord || decisionRecord.eventType !== "policy.decision") throw new Error("DECISION_EVIDENCE_NOT_FOUND");
    const payload: RuntimeEvidencePayload = {
      kind: "policy.enforced",
      decisionHash: request.decisionHash,
      outcome: request.outcome,
      ...(request.integrationRef ? { integrationRef: request.integrationRef } : {})
    };
    const result = await this.append(
      principal.tenantId, principal.subjectId, request.streamId, request.idempotencyKey,
      decisionRecord.policyId, decisionRecord.policyVersion, payload
    );
    return { evidence: result.evidence };
  }

  private async append(
    tenantId: string, subjectId: string, streamId: string, idempotencyKey: string,
    policyId: string, policyVersion: string, payload: RuntimeEvidencePayload
  ): Promise<{ evidence: import("@lockout/proof-core").EvidenceRecord }> {
    const actorFingerprint = await sha256(new TextEncoder().encode(
      `LOCKOUT:IDEMPOTENCY-SUBJECT:V1\\0${tenantId}\\0${subjectId}`
    ));
    const requestHash = await sha256(new TextEncoder().encode(canonicalize(toJson({
      tenantId, actorFingerprint, streamId, policyId, policyVersion, payload
    }))));
    const eventType = payload.kind;
    const input: Omit<EvidenceInput, "recordedAt"> = {
      tenantId, streamId, eventType, policyId, policyVersion, payload
    };
    const result = await this.store.appendAtomically({
      tenantId, streamId, idempotencyKey, requestHash,
      create: async ({ sequence, previousHash }) => {
        // Resolve a signer only for a genuinely new append. Idempotent retries
        // must still return their original receipt during a signer outage.
        const signer = await this.keys.getActiveSigner(tenantId);
        requireText(signer.keyId, "signing key id");
        return createEvidenceRecordWithSigner({
          ...input, recordedAt: this.now().toISOString()
        }, { sequence, previousHash, signer });
      }
    });
    return { evidence: result.record };
  }
}
