import { canonicalize, createEvidenceRecordWithSigner, sha256 } from "@lockout/proof-core";
import { evaluatePolicy, fingerprintPolicy } from "@lockout/policy-engine";
import type { JsonValue } from "@lockout/proof-core";
import type { EvidenceInput } from "@lockout/proof-core";
import type { PolicyDecision } from "@lockout/policy-engine";
import type {
  AuthenticatedPrincipal,
  DecisionRequest,
  DecisionResult,
  EnforcementAcknowledgement,
  EvidenceAppendStore,
  PublishedPolicyProvider,
  RuntimeEvidencePayload,
  TenantSigningKeyProvider
} from "./types.js";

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
function isObject(value: unknown): value is Record<string, JsonValue> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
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

    // Idempotency is based on the authenticated caller's intent, not the current
    // policy version. A retry returns its original receipt after policy changes
    // or an upstream policy/signer outage.
    const actorFingerprint = await sha256(new TextEncoder().encode(
      `LOCKOUT:IDEMPOTENCY-SUBJECT:V1\0${principal.tenantId}\0${principal.subjectId}`
    ));
    const requestHash = await sha256(new TextEncoder().encode(canonicalize(toJson({
      kind: "policy.decision.request",
      tenantId: principal.tenantId,
      actorFingerprint,
      streamId: request.streamId,
      policyId: request.policyId,
      context: request.context
    }))));

    const result = await this.store.appendAtomically({
      tenantId: principal.tenantId,
      streamId: request.streamId,
      idempotencyKey: request.idempotencyKey,
      requestHash,
      create: async ({ sequence, previousHash }) => {
        // This only runs for a genuinely new append. Existing idempotency keys
        // are resolved before touching external policy or signing services.
        const release = await this.policies.getPublishedPolicy(principal.tenantId, request.policyId);
        if (!release || release.tenantId !== principal.tenantId || release.status !== "published") {
          throw new Error("PUBLISHED_POLICY_NOT_FOUND");
        }

        // Treat the policy service as an upstream trust boundary, not as an
        // authority whose response is safe merely because it says "published".
        // Recompute the immutable content fingerprint and verify the approval
        // linkage before any decision can be signed or appended.
        const approval = release.approval;
        if (
          release.document.policyId !== request.policyId
          || !release.releaseId
          || !release.createdBy
          || !approval
          || !approval.approverId
          || approval.approverId === release.createdBy
          || !release.publishedAt
          || release.retiredAt !== null
        ) {
          throw new Error("INVALID_PUBLISHED_POLICY_RELEASE");
        }
        const policyHash = await fingerprintPolicy(release.document);
        if (
          !/^[0-9a-f]{64}$/i.test(release.contentHash)
          || release.contentHash !== policyHash
          || approval.contentHash !== policyHash
          || !Number.isFinite(Date.parse(approval.approvedAt))
          || !Number.isFinite(Date.parse(release.publishedAt))
        ) {
          throw new Error("INVALID_PUBLISHED_POLICY_RELEASE");
        }
        const decision = evaluatePolicy(release.document, request.context);
        const payload: RuntimeEvidencePayload = {
          kind: "policy.decision",
          policyHash,
          decision: toJson(decision),
          context: toJson(request.context),
          enforcementClaim: "decision_only"
        };
        const signer = await this.keys.getActiveSigner(principal.tenantId);
        requireText(signer.keyId, "signing key id");
        const input: EvidenceInput = {
          tenantId: principal.tenantId,
          streamId: request.streamId,
          eventType: "policy.decision",
          policyId: release.document.policyId,
          policyVersion: release.document.version,
          recordedAt: this.now().toISOString(),
          payload
        };
        return createEvidenceRecordWithSigner(input, { sequence, previousHash, signer });
      }
    });

    const payload = result.record.payload;
    if (!isObject(payload) || typeof payload.policyHash !== "string" || !isObject(payload.decision)) {
      throw new Error("STORED_DECISION_EVIDENCE_INVALID");
    }
    return {
      decision: payload.decision as unknown as PolicyDecision,
      policyHash: payload.policyHash,
      evidence: result.record
    };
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
      `LOCKOUT:IDEMPOTENCY-SUBJECT:V1\0${tenantId}\0${subjectId}`
    ));
    const requestHash = await sha256(new TextEncoder().encode(canonicalize(toJson({
      tenantId, actorFingerprint, streamId, policyId, policyVersion, payload
    }))));
    const input: Omit<EvidenceInput, "recordedAt"> = {
      tenantId, streamId, eventType: payload.kind, policyId, policyVersion, payload
    };
    const result = await this.store.appendAtomically({
      tenantId, streamId, idempotencyKey, requestHash,
      create: async ({ sequence, previousHash }) => {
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
