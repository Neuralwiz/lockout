import { DurableObject } from "cloudflare:workers";
import type { PolicyContext, PolicyRelease, PolicyReleaseStatus } from "@lockout/policy-engine";
import { createPolicyService } from "@lockout/policy-engine";
import type { PolicyReleaseRepository, PolicyAdminPrincipal } from "@lockout/policy-engine";
import { createSignerService, createKeyAdminService } from "@lockout/key-management";
import type { EvidenceHashSigner } from "@lockout/proof-core";
import { DurableObjectReplayProtectionStore, type ReplayDurableStorage } from "@lockout/age-assurance";
import { LockoutRuntime } from "@lockout/runtime";
import type { AuthenticatedPrincipal, DecisionRequest, EnforcementAcknowledgement } from "@lockout/runtime";
import { DurableObjectEvidenceStore, type DurableObjectStorageLike } from "@lockout/runtime";
import {
  DurablePolicyReleaseRepository,
  type PolicyDurableStorage,
  type PolicyAuditEvent
} from "@lockout/policy-engine";
import {
  DurableTenantKeyRegistry,
  type KeyDurableStorage,
  type TenantKeyRecord,
  type KeyAuditEvent,
  type SignerKeyRegistry,
  type TenantPrivateKeyCustody
} from "@lockout/key-management";

interface ServiceBinding {
  fetch(input: Request | string, init?: RequestInit): Promise<Response>;
}
interface DurableObjectIdLike {}
interface DurableObjectStubLike {
  decide(principal: AuthenticatedPrincipal, request: DecisionRequest): Promise<unknown>;
  acknowledgeEnforcement(principal: AuthenticatedPrincipal, request: EnforcementAcknowledgement): Promise<unknown>;
  createDraft(release: PolicyRelease): Promise<boolean>;
  getRelease(tenantId: string, releaseId: string): Promise<PolicyRelease | null>;
  getPublishedPolicy(tenantId: string, policyId: string): Promise<PolicyRelease | null>;
  transitionRelease(tenantId: string, releaseId: string, expectedStatus: PolicyReleaseStatus,
    next: PolicyRelease, actorId: string): Promise<boolean>;
  listPolicyAudit(tenantId: string): Promise<PolicyAuditEvent[]>;
  getActiveKey(tenantId: string): Promise<TenantKeyRecord | null>;
  getKey(tenantId: string, keyId: string): Promise<TenantKeyRecord | null>;
  registerKey(record: TenantKeyRecord, actorId: string): Promise<boolean>;
  rotateKey(input: { tenantId: string; currentKeyId: string; next: TenantKeyRecord; changedAt: string; actorId: string }): Promise<boolean>;
  revokeKey(input: { tenantId: string; keyId: string; revokedAt: string; reason: string; actorId: string }): Promise<boolean>;
  listKeyAudit(tenantId: string): Promise<KeyAuditEvent[]>;
  exportEvidence(tenantId: string, streamId: string): Promise<{ records: import("@lockout/proof-core").EvidenceRecord[]; checkpoint: { tenantId: string; streamId: string; recordCount: number; headHash: string } }>;
}
interface DurableObjectNamespaceLike {
  idFromName(name: string): DurableObjectIdLike;
  get(id: DurableObjectIdLike): DurableObjectStubLike;
}
interface DurableObjectStateLike {
  readonly storage: DurableObjectStorageLike;
}
export interface LockoutWorkerEnv {
  readonly EVIDENCE_STREAMS: DurableObjectNamespaceLike;
  readonly POLICY_REGISTRIES: DurableObjectNamespaceLike;
  readonly KEY_REGISTRIES: DurableObjectNamespaceLike;
  readonly AGE_ASSERTION_REPLAYS: DurableObjectNamespaceLike;
  readonly AUTH_SERVICE: ServiceBinding;
  readonly KEY_CUSTODY: ServiceBinding;
  readonly KEY_CUSTODY_TOKEN: string;
  readonly CHECKPOINT_SERVICE: ServiceBinding;
  readonly CHECKPOINT_SERVICE_TOKEN: string;
}

const MAX_BODY_BYTES = 32 * 1024;
const AGE_BANDS = new Set(["u13", "u16", "u18", "adult", "unknown"]);

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
  });
}
function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function text(value: unknown, label: string, max = 256): string {
  if (typeof value !== "string" || value.trim().length === 0 || value.length > max) {
    throw new TypeError(`INVALID_${label.toUpperCase()}`);
  }
  return value;
}
async function readJson(request: Request): Promise<Record<string, unknown>> {
  if (!request.headers.get("content-type")?.toLowerCase().includes("application/json")) {
    throw new TypeError("JSON_CONTENT_TYPE_REQUIRED");
  }
  const declared = Number(request.headers.get("content-length") ?? "0");
  if (declared > MAX_BODY_BYTES) throw new RangeError("REQUEST_TOO_LARGE");
  if (!request.body) throw new TypeError("JSON_BODY_REQUIRED");
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      total += part.value.byteLength;
      if (total > MAX_BODY_BYTES) {
        await reader.cancel();
        throw new RangeError("REQUEST_TOO_LARGE");
      }
      chunks.push(part.value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  let value: unknown;
  try { value = JSON.parse(new TextDecoder().decode(bytes)); } catch { throw new TypeError("INVALID_JSON"); }
  if (!isObject(value)) throw new TypeError("JSON_OBJECT_REQUIRED");
  return value;
}
async function authenticate(request: Request, env: LockoutWorkerEnv): Promise<AuthenticatedPrincipal> {
  const authorization = request.headers.get("authorization");
  if (!authorization) throw new AuthError("UNAUTHENTICATED");
  let response: Response;
  try {
    response = await env.AUTH_SERVICE.fetch(new Request("https://auth.internal/v1/principal", {
      headers: { authorization }
    }));
  } catch {
    throw new Error("AUTH_SERVICE_UNAVAILABLE");
  }
  if (response.status === 401 || response.status === 403) throw new AuthError("UNAUTHENTICATED");
  if (!response.ok) throw new Error("AUTH_SERVICE_UNAVAILABLE");
  let value: unknown;
  try { value = await response.json(); } catch { throw new AuthError("INVALID_AUTH_PRINCIPAL"); }
  if (!isObject(value)) throw new AuthError("INVALID_AUTH_PRINCIPAL");
  try {
    return {
      tenantId: text(value.tenantId, "authenticated_tenant"),
      subjectId: text(value.subjectId, "authenticated_subject")
    };
  } catch {
    throw new AuthError("INVALID_AUTH_PRINCIPAL");
  }
}
class AuthError extends Error {}

async function tenantRegistryName(tenantId: string): Promise<string> {
  const bytes = new TextEncoder().encode(`LOCKOUT:TENANT-REGISTRY:V1\0${tenantId}`);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return `lockout-registry-v1-${Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

function policyRepository(env: LockoutWorkerEnv): PolicyReleaseRepository {
  const stubFor = async (tenantId: string): Promise<DurableObjectStubLike> => {
    const name = await tenantRegistryName(tenantId);
    return env.POLICY_REGISTRIES.get(env.POLICY_REGISTRIES.idFromName(name));
  };
  return {
    create: async (release) => (await stubFor(release.tenantId)).createDraft(release),
    get: async (tenantId, releaseId) => (await stubFor(tenantId)).getRelease(tenantId, releaseId),
    getPublished: async (tenantId, policyId) => (await stubFor(tenantId)).getPublishedPolicy(tenantId, policyId),
    transition: async (tenantId, releaseId, expectedStatus, next, actorId) =>
      (await stubFor(tenantId)).transitionRelease(tenantId, releaseId, expectedStatus, next, actorId)
  };
}

function createAdminKeyService(env: LockoutWorkerEnv): { fetch(request: Request): Promise<Response> } {
  const registryFor = async (tenantId: string): Promise<DurableObjectStubLike> => {
    const name = await tenantRegistryName(tenantId);
    return env.KEY_REGISTRIES.get(env.KEY_REGISTRIES.idFromName(name));
  };
  return createKeyAdminService({
    authenticateAdmin: async (request) => {
      const authorization = request.headers.get("authorization");
      if (!authorization) return null;
      let response: Response;
      try {
        response = await env.AUTH_SERVICE.fetch(new Request("https://auth.internal/v1/admin-principal", {
          headers: { authorization }
        }));
      } catch {
        throw new Error("AUTH_SERVICE_UNAVAILABLE");
      }
      if (!response.ok) {
        if (response.status === 401 || response.status === 403) return null;
        throw new Error("AUTH_SERVICE_UNAVAILABLE");
      }
      let principal: unknown;
      try { principal = await response.json(); } catch { throw new Error("AUTH_SERVICE_UNAVAILABLE"); }
      if (!isObject(principal) || !Array.isArray(principal.roles)
        || !principal.roles.includes("key:admin")) return null;
      try {
        return {
          tenantId: text(principal.tenantId, "admin_tenant"),
          actorId: text(principal.actorId, "admin_actor")
        };
      } catch {
        return null;
      }
    },
    repository: {
      getActive: async (tenantId) => (await registryFor(tenantId)).getActiveKey(tenantId) as Promise<TenantKeyRecord | null>,
      get: async (tenantId, keyId) => (await registryFor(tenantId)).getKey(tenantId, keyId) as Promise<TenantKeyRecord | null>,
      register: async (record, actorId) => (await registryFor(record.tenantId)).registerKey(record, actorId),
      rotate: async (input) => (await registryFor(input.tenantId)).rotateKey(input),
      revoke: async (input) => (await registryFor(input.tenantId)).revokeKey(input)
    },
    custody: {
      createKey: async (tenantId, idempotencyKey) => {
        const response = await env.KEY_CUSTODY.fetch(new Request("https://custody.internal/v1/keys/create", {
          method: "POST",
          headers: { "content-type": "application/json", authorization: `Bearer ${env.KEY_CUSTODY_TOKEN}` },
          body: JSON.stringify({ tenantId, idempotencyKey })
        }));
        if (!response.ok) throw new Error("KEY_CUSTODY_UNAVAILABLE");
        const result: unknown = await response.json();
        if (!isObject(result) || typeof result.tenantId !== "string" || typeof result.keyId !== "string"
          || typeof result.algorithm !== "string" || typeof result.publicKeyHex !== "string") {
          throw new Error("INVALID_CUSTODY_KEY_RESPONSE");
        }
        return {
          tenantId: result.tenantId, keyId: result.keyId,
          algorithm: result.algorithm, publicKeyHex: result.publicKeyHex
        };
      },
      revokeKey: async (tenantId, keyId) => {
        const response = await env.KEY_CUSTODY.fetch(new Request("https://custody.internal/v1/keys/revoke", {
          method: "POST",
          headers: { "content-type": "application/json", authorization: `Bearer ${env.KEY_CUSTODY_TOKEN}` },
          body: JSON.stringify({ tenantId, keyId })
        }));
        if (!response.ok) throw new Error("KEY_CUSTODY_UNAVAILABLE");
      }
    }
  });
}

function createAdminPolicyService(env: LockoutWorkerEnv): { fetch(request: Request): Promise<Response> } {
  return createPolicyService({
    authenticateAdmin: async (request): Promise<PolicyAdminPrincipal | null> => {
      const authorization = request.headers.get("authorization");
      if (!authorization) return null;
      let response: Response;
      try {
        response = await env.AUTH_SERVICE.fetch(new Request("https://auth.internal/v1/admin-principal", {
          headers: { authorization }
        }));
      } catch {
        throw new Error("AUTH_SERVICE_UNAVAILABLE");
      }
      if (!response.ok) return null;
      const principal: unknown = await response.json();
      if (!isObject(principal) || !Array.isArray(principal.roles)
        || !principal.roles.includes("policy:admin")) return null;
      try {
        return {
          tenantId: text(principal.tenantId, "admin_tenant"),
          actorId: text(principal.actorId, "admin_actor")
        };
      } catch {
        return null;
      }
    },
    authorizeRuntimeService: async () => false,
    repository: policyRepository(env)
  });
}

async function streamObjectName(tenantId: string, streamId: string): Promise<string> {
  const bytes = new TextEncoder().encode(`LOCKOUT:STREAM:V1\0${tenantId}\0${streamId}`);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  const hex = Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `lockout-v1-${hex}`;
}
type CheckpointEnvelope = {
  checkpoint: {
    protocol: "lockout-checkpoint/v1"; checkpointId: string; tenantId: string; streamId: string;
    recordCount: number; headHash: string; issuedAt: string;
  };
  signature: { algorithm: "Ed25519"; keyId: string; value: string };
};
function parseCheckpointEnvelope(value: unknown, tenantId: string, streamId: string): CheckpointEnvelope {
  if (!isObject(value) || !isObject(value.checkpoint) || !isObject(value.signature)) throw new Error("INVALID_CHECKPOINT_SERVICE_RESPONSE");
  const cp = value.checkpoint; const sig = value.signature;
  if (cp.protocol !== "lockout-checkpoint/v1" || cp.tenantId !== tenantId || cp.streamId !== streamId
    || typeof cp.checkpointId !== "string" || !cp.checkpointId
    || !Number.isSafeInteger(cp.recordCount) || (cp.recordCount as number) < 1
    || typeof cp.headHash !== "string" || !/^[0-9a-f]{64}$/i.test(cp.headHash)
    || typeof cp.issuedAt !== "string" || !Number.isFinite(Date.parse(cp.issuedAt))
    || sig.algorithm !== "Ed25519" || typeof sig.keyId !== "string" || !sig.keyId
    || typeof sig.value !== "string" || !/^(?:[0-9a-f]{2}){64}$/i.test(sig.value)) {
    throw new Error("INVALID_CHECKPOINT_SERVICE_RESPONSE");
  }
  return value as unknown as CheckpointEnvelope;
}
async function publishIndependentCheckpoint(
  env: LockoutWorkerEnv,
  checkpoint: { tenantId: string; streamId: string; recordCount: number; headHash: string }
): Promise<CheckpointEnvelope> {
  let response: Response;
  try {
    response = await env.CHECKPOINT_SERVICE.fetch(new Request("https://checkpoint.internal/v1/checkpoints/publish", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${env.CHECKPOINT_SERVICE_TOKEN}` },
      body: JSON.stringify(checkpoint)
    }));
  } catch { throw new Error("CHECKPOINT_SERVICE_UNAVAILABLE"); }
  if (!response.ok) throw new Error(response.status === 409 ? "CHECKPOINT_CONFLICT" : "CHECKPOINT_SERVICE_UNAVAILABLE");
  let value: unknown;
  try { value = await response.json(); } catch { throw new Error("INVALID_CHECKPOINT_SERVICE_RESPONSE"); }
  return parseCheckpointEnvelope(value, checkpoint.tenantId, checkpoint.streamId);
}
async function latestIndependentCheckpoint(
  env: LockoutWorkerEnv, tenantId: string, streamId: string
): Promise<CheckpointEnvelope | null> {
  let response: Response;
  try {
    response = await env.CHECKPOINT_SERVICE.fetch(new Request("https://checkpoint.internal/v1/checkpoints/latest", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${env.CHECKPOINT_SERVICE_TOKEN}` },
      body: JSON.stringify({ tenantId, streamId })
    }));
  } catch { throw new Error("CHECKPOINT_SERVICE_UNAVAILABLE"); }
  if (response.status === 404) return null;
  if (!response.ok) throw new Error("CHECKPOINT_SERVICE_UNAVAILABLE");
  let value: unknown;
  try { value = await response.json(); } catch { throw new Error("INVALID_CHECKPOINT_SERVICE_RESPONSE"); }
  return parseCheckpointEnvelope(value, tenantId, streamId);
}

function decisionRequest(value: Record<string, unknown>): DecisionRequest {
  const context = value.context;
  if (!isObject(context)) throw new TypeError("INVALID_CONTEXT");
  const ageBand = text(context.ageBand, "age_band", 16);
  if (!AGE_BANDS.has(ageBand)) throw new TypeError("INVALID_AGE_BAND");
  const policyContext: PolicyContext = {
    feature: text(context.feature, "feature"),
    jurisdiction: text(context.jurisdiction, "jurisdiction", 32),
    ageBand: ageBand as PolicyContext["ageBand"]
  };
  return {
    streamId: text(value.streamId, "stream_id"),
    idempotencyKey: text(value.idempotencyKey, "idempotency_key"),
    policyId: text(value.policyId, "policy_id"),
    context: policyContext
  };
}
function acknowledgementRequest(value: Record<string, unknown>): EnforcementAcknowledgement {
  const outcome = text(value.outcome, "outcome", 32);
  if (outcome !== "enforced" && outcome !== "not_enforced" && outcome !== "unknown") {
    throw new TypeError("INVALID_OUTCOME");
  }
  return {
    streamId: text(value.streamId, "stream_id"),
    idempotencyKey: text(value.idempotencyKey, "idempotency_key"),
    decisionHash: text(value.decisionHash, "decision_hash", 128),
    outcome,
    ...(value.integrationRef === undefined ? {} : { integrationRef: text(value.integrationRef, "integration_ref") })
  };
}

export class LockoutAgeAssertionReplayDurableObject extends DurableObject<LockoutWorkerEnv> {
  async consume(input: { issuer: string; tokenId: string; expiresAt: number }): Promise<boolean> {
    if (!input.issuer.trim()) throw new TypeError("INVALID_REPLAY_ISSUER");
    const storage = this.ctx.storage as DurableObjectStorageLike;
    await storage.transaction(async transaction => {
      const currentIssuer = await transaction.get<string>("__lockout_replay_issuer");
      if (currentIssuer && currentIssuer !== input.issuer) throw new Error("REPLAY_STORE_ISSUER_SCOPE_MISMATCH");
      if (!currentIssuer) await transaction.put("__lockout_replay_issuer", input.issuer);
    });
    return new DurableObjectReplayProtectionStore(
      storage as DurableObjectStorageLike & ReplayDurableStorage,
      input.issuer
    ).consume(input);
  }
}

abstract class TenantScopedDurableObject extends DurableObject<LockoutWorkerEnv> {
  protected async bindTenant(tenantId: string): Promise<void> {
    if (!tenantId.trim() || tenantId.length > 256) throw new TypeError("INVALID_TENANT_ID");
    await (this.ctx.storage as DurableObjectStorageLike).transaction(async (tx) => {
      const current = await tx.get<string>("__lockout_tenant_scope");
      if (current && current !== tenantId) throw new Error("DURABLE_OBJECT_SCOPE_MISMATCH");
      if (!current) await tx.put("__lockout_tenant_scope", tenantId);
    });
  }
}

export class LockoutPolicyRegistryDurableObject extends TenantScopedDurableObject {
  async createDraft(release: PolicyRelease): Promise<boolean> {
    await this.bindTenant(release.tenantId);
    return new DurablePolicyReleaseRepository(
      this.ctx.storage as DurableObjectStorageLike & PolicyDurableStorage, release.tenantId
    ).create(release);
  }
  async getRelease(tenantId: string, releaseId: string): Promise<PolicyRelease | null> {
    await this.bindTenant(tenantId);
    return new DurablePolicyReleaseRepository(
      this.ctx.storage as DurableObjectStorageLike & PolicyDurableStorage, tenantId
    ).get(tenantId, releaseId);
  }
  async getPublishedPolicy(tenantId: string, policyId: string): Promise<PolicyRelease | null> {
    await this.bindTenant(tenantId);
    return new DurablePolicyReleaseRepository(
      this.ctx.storage as DurableObjectStorageLike & PolicyDurableStorage, tenantId
    ).getPublished(tenantId, policyId);
  }
  async transitionRelease(
    tenantId: string, releaseId: string, expectedStatus: PolicyReleaseStatus,
    next: PolicyRelease, actorId: string
  ): Promise<boolean> {
    await this.bindTenant(tenantId);
    return new DurablePolicyReleaseRepository(
      this.ctx.storage as DurableObjectStorageLike & PolicyDurableStorage, tenantId
    ).transition(tenantId, releaseId, expectedStatus, next, actorId);
  }
  async listPolicyAudit(tenantId: string): Promise<PolicyAuditEvent[]> {
    await this.bindTenant(tenantId);
    return new DurablePolicyReleaseRepository(
      this.ctx.storage as DurableObjectStorageLike & PolicyDurableStorage, tenantId
    ).listAudit(tenantId);
  }
}

export class LockoutKeyRegistryDurableObject extends TenantScopedDurableObject {
  private registry(tenantId: string): DurableTenantKeyRegistry {
    return new DurableTenantKeyRegistry(
      this.ctx.storage as DurableObjectStorageLike & KeyDurableStorage, tenantId
    );
  }
  async getActiveKey(tenantId: string): Promise<TenantKeyRecord | null> {
    await this.bindTenant(tenantId);
    return this.registry(tenantId).getActiveKey(tenantId);
  }
  async getKey(tenantId: string, keyId: string): Promise<TenantKeyRecord | null> {
    await this.bindTenant(tenantId);
    return this.registry(tenantId).getKey(tenantId, keyId);
  }
  async registerKey(record: TenantKeyRecord, actorId: string): Promise<boolean> {
    await this.bindTenant(record.tenantId);
    return this.registry(record.tenantId).register(record, actorId);
  }
  async rotateKey(input: {
    tenantId: string; currentKeyId: string; next: TenantKeyRecord;
    changedAt: string; actorId: string;
  }): Promise<boolean> {
    await this.bindTenant(input.tenantId);
    return this.registry(input.tenantId).rotate(input);
  }
  async revokeKey(input: {
    tenantId: string; keyId: string; revokedAt: string; reason: string; actorId: string;
  }): Promise<boolean> {
    await this.bindTenant(input.tenantId);
    return this.registry(input.tenantId).revoke(input);
  }
  async listKeyAudit(tenantId: string): Promise<KeyAuditEvent[]> {
    await this.bindTenant(tenantId);
    return this.registry(tenantId).listAudit(tenantId);
  }
}

export class LockoutEvidenceDurableObject extends DurableObject<LockoutWorkerEnv> {
  constructor(ctx: DurableObjectStateLike, env: LockoutWorkerEnv) {
    super(ctx, env);
  }

  private async bindScope(tenantId: string, streamId: string): Promise<void> {
    await (this.ctx.storage as DurableObjectStorageLike).transaction(async (tx) => {
      const current = await tx.get<{ tenantId: string; streamId: string }>("__lockout_scope");
      if (current && (current.tenantId !== tenantId || current.streamId !== streamId)) {
        throw new Error("DURABLE_OBJECT_SCOPE_MISMATCH");
      }
      if (!current) await tx.put("__lockout_scope", { tenantId, streamId });
    });
  }

  private async tenantRegistryName(tenantId: string): Promise<string> {
    const bytes = new TextEncoder().encode(`LOCKOUT:TENANT-REGISTRY:V1\0${tenantId}`);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    return `lockout-registry-v1-${Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
  }

  private runtime(tenantId: string, streamId: string): LockoutRuntime {
    const policies = {
      getPublishedPolicy: async (requestedTenant: string, policyId: string): Promise<PolicyRelease | null> => {
        if (requestedTenant !== tenantId) throw new Error("DURABLE_OBJECT_SCOPE_MISMATCH");
        const name = await this.tenantRegistryName(tenantId);
        const registry = this.env.POLICY_REGISTRIES.get(this.env.POLICY_REGISTRIES.idFromName(name));
        const release = await registry.getPublishedPolicy(tenantId, policyId) as PolicyRelease | null;
        if (!release) return null;
        if (release.tenantId !== tenantId || release.document.policyId !== policyId || release.status !== "published") {
          throw new Error("INVALID_PUBLISHED_POLICY_RESPONSE");
        }
        return release;
      }
    };
    const namePromise = this.tenantRegistryName(tenantId);
    const registry: SignerKeyRegistry = {
      getActiveKey: async (requestedTenant) => {
        if (requestedTenant !== tenantId) throw new Error("DURABLE_OBJECT_SCOPE_MISMATCH");
        const name = await namePromise;
        const stub = this.env.KEY_REGISTRIES.get(this.env.KEY_REGISTRIES.idFromName(name));
        return await stub.getActiveKey(tenantId) as TenantKeyRecord | null;
      },
      getKey: async (requestedTenant, keyId) => {
        if (requestedTenant !== tenantId) throw new Error("DURABLE_OBJECT_SCOPE_MISMATCH");
        const name = await namePromise;
        const stub = this.env.KEY_REGISTRIES.get(this.env.KEY_REGISTRIES.idFromName(name));
        return await stub.getKey(tenantId, keyId) as TenantKeyRecord | null;
      }
    };
    const custody: TenantPrivateKeyCustody = {
      sign: async (input) => {
        if (input.tenantId !== tenantId) throw new Error("CUSTODY_TENANT_SCOPE_MISMATCH");
        const response = await this.env.KEY_CUSTODY.fetch(new Request("https://custody.internal/v1/sign", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${this.env.KEY_CUSTODY_TOKEN}`
          },
          body: JSON.stringify(input)
        }));
        if (!response.ok) throw new Error("KEY_CUSTODY_UNAVAILABLE");
        const result: unknown = await response.json();
        if (!isObject(result) || typeof result.signature !== "string") {
          throw new Error("INVALID_CUSTODY_RESPONSE");
        }
        return result.signature;
      }
    };
    const signer = createSignerService({
      // This service instance is private to the evidence Durable Object. Its only
      // caller is this runtime adapter; customer requests cannot reach it directly.
      authorizeServiceRequest: async () => true,
      registry,
      custody
    });
    const keys = {
      getActiveSigner: async (requestedTenant: string): Promise<EvidenceHashSigner> => {
        if (requestedTenant !== tenantId) throw new Error("DURABLE_OBJECT_SCOPE_MISMATCH");
        const activeResponse = await signer.fetch(new Request("https://signer.internal/v1/active-key", {
          method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify({ tenantId })
        }));
        if (!activeResponse.ok) throw new Error(`SIGNER_ACTIVE_KEY_UNAVAILABLE_${activeResponse.status}`);
        const active: unknown = await activeResponse.json();
        if (!isObject(active) || active.tenantId !== tenantId || active.algorithm !== "Ed25519" || active.status !== "active") {
          throw new Error("INVALID_SIGNER_RESPONSE");
        }
        const keyId = text(active.keyId, "signing_key_id");
        return {
          keyId,
          sign: async (hash: string) => {
            const response = await signer.fetch(new Request("https://signer.internal/v1/sign", {
              method: "POST", headers: { "content-type": "application/json" },
              body: JSON.stringify({ tenantId, keyId, hash })
            }));
            if (!response.ok) throw new Error(`SIGNER_SIGN_UNAVAILABLE_${response.status}`);
            const result: unknown = await response.json();
            if (!isObject(result) || result.tenantId !== tenantId || result.keyId !== keyId
              || result.algorithm !== "Ed25519") throw new Error("INVALID_SIGNER_RESPONSE");
            return text(result.signature, "signature", 128).toLowerCase();
          }
        };
      }
    };
    const store = new DurableObjectEvidenceStore(this.ctx.storage as DurableObjectStorageLike, tenantId, streamId);
    return new LockoutRuntime(policies, keys, store);
  }

  async exportEvidence(tenantId: string, streamId: string): Promise<{
    records: import("@lockout/proof-core").EvidenceRecord[];
    checkpoint: { tenantId: string; streamId: string; recordCount: number; headHash: string };
  }> {
    await this.bindScope(tenantId, streamId);
    const storage = this.ctx.storage as DurableObjectStorageLike;
    const head = await storage.get<{ sequence: number; hash: string }>("head");
    if (!head || head.sequence < 1 || !/^[0-9a-f]{64}$/i.test(head.hash)) {
      throw new Error("EVIDENCE_STREAM_EMPTY_OR_INVALID");
    }
    if (head.sequence > 5000) throw new Error("EVIDENCE_EXPORT_TOO_LARGE");
    const records: import("@lockout/proof-core").EvidenceRecord[] = [];
    let exportedBytes = 0;
    for (let sequence = 1; sequence <= head.sequence; sequence += 1) {
      const record = await storage.get<import("@lockout/proof-core").EvidenceRecord>(
        `record:${sequence.toString().padStart(16, "0")}`
      );
      if (!record || record.tenantId !== tenantId || record.streamId !== streamId || record.sequence !== sequence) {
        throw new Error("EVIDENCE_STREAM_INCOMPLETE");
      }
      exportedBytes += new TextEncoder().encode(JSON.stringify(record)).byteLength;
      if (exportedBytes > 8 * 1024 * 1024) throw new Error("EVIDENCE_EXPORT_TOO_LARGE");
      records.push(record);
    }
    const last = records.at(-1);
    if (!last || last.hash !== head.hash) throw new Error("EVIDENCE_STREAM_HEAD_MISMATCH");
    return {
      records,
      checkpoint: { tenantId, streamId, recordCount: head.sequence, headHash: head.hash }
    };
  }

  async decide(principal: AuthenticatedPrincipal, request: DecisionRequest): Promise<unknown> {
    await this.bindScope(principal.tenantId, request.streamId);
    return this.runtime(principal.tenantId, request.streamId).decide(principal, request);
  }

  async acknowledgeEnforcement(
    principal: AuthenticatedPrincipal,
    request: EnforcementAcknowledgement
  ): Promise<unknown> {
    await this.bindScope(principal.tenantId, request.streamId);
    return this.runtime(principal.tenantId, request.streamId).acknowledgeEnforcement(principal, request);
  }
}

export default {
  async fetch(request: Request, env: LockoutWorkerEnv): Promise<Response> {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return json({ status: "ok", service: "lockout-edge", protocol: "lockout-evidence/v1" });
    }
    if (request.method === "POST" && url.pathname === "/v1/evidence/checkpoints/publish") {
      try {
        const authorization = request.headers.get("authorization");
        if (!authorization) throw new AuthError("UNAUTHENTICATED");
        const authResponse = await env.AUTH_SERVICE.fetch(new Request("https://auth.internal/v1/admin-principal", { headers: { authorization } }));
        if (authResponse.status === 401 || authResponse.status === 403) throw new AuthError("UNAUTHENTICATED");
        if (!authResponse.ok) throw new Error("AUTH_SERVICE_UNAVAILABLE");
        const admin: unknown = await authResponse.json();
        if (!isObject(admin) || !Array.isArray(admin.roles) || !admin.roles.includes("evidence:anchor")) throw new AuthError("UNAUTHENTICATED");
        const tenantId = text(admin.tenantId, "anchor_tenant");
        const streamId = text((await readJson(request)).streamId, "stream_id");
        const name = await streamObjectName(tenantId, streamId);
        const stub = env.EVIDENCE_STREAMS.get(env.EVIDENCE_STREAMS.idFromName(name));
        const exported = await stub.exportEvidence(tenantId, streamId);
        const anchored = await publishIndependentCheckpoint(env, exported.checkpoint);
        if (anchored.checkpoint.recordCount !== exported.checkpoint.recordCount || anchored.checkpoint.headHash !== exported.checkpoint.headHash) {
          throw new Error("INVALID_CHECKPOINT_SERVICE_RESPONSE");
        }
        return json({ status: "anchored", checkpoint: anchored });
      } catch (error) {
        if (error instanceof AuthError) return json({ error: error.message }, 401);
        if (error instanceof TypeError || error instanceof RangeError) return json({ error: error.message }, 400);
        if (error instanceof Error && error.message === "EVIDENCE_STREAM_EMPTY_OR_INVALID") return json({ error: "EVIDENCE_STREAM_NOT_FOUND" }, 404);
        if (error instanceof Error && error.message === "EVIDENCE_EXPORT_TOO_LARGE") return json({ error: error.message }, 413);
        if (error instanceof Error && error.message === "CHECKPOINT_CONFLICT") return json({ error: error.message }, 409);
        if (error instanceof Error && /UNAVAILABLE/.test(error.message)) return json({ error: "UPSTREAM_UNAVAILABLE" }, 503);
        if (error instanceof Error && error.message === "INVALID_CHECKPOINT_SERVICE_RESPONSE") return json({ error: error.message }, 502);
        return json({ error: "CHECKPOINT_PUBLICATION_FAILED" }, 500);
      }
    }
    if (request.method === "POST" && url.pathname === "/v1/evidence/exports") {
      try {
        const authorization = request.headers.get("authorization");
        if (!authorization) throw new AuthError("UNAUTHENTICATED");
        const authResponse = await env.AUTH_SERVICE.fetch(new Request("https://auth.internal/v1/admin-principal", {
          headers: { authorization }
        }));
        if (authResponse.status === 401 || authResponse.status === 403) throw new AuthError("UNAUTHENTICATED");
        if (!authResponse.ok) throw new Error("AUTH_SERVICE_UNAVAILABLE");
        const admin: unknown = await authResponse.json();
        if (!isObject(admin) || !Array.isArray(admin.roles) || !admin.roles.includes("evidence:export")) {
          throw new AuthError("UNAUTHENTICATED");
        }
        const tenantId = text(admin.tenantId, "export_tenant");
        const streamId = text((await readJson(request)).streamId, "stream_id");
        const name = await streamObjectName(tenantId, streamId);
        const stub = env.EVIDENCE_STREAMS.get(env.EVIDENCE_STREAMS.idFromName(name));
        const exported = await stub.exportEvidence(tenantId, streamId);
        const anchoredCheckpoint = await latestIndependentCheckpoint(env, tenantId, streamId);
        return json({
          format: "lockout-evidence-bundle/v1", tenantId, streamId,
          exportedAt: new Date().toISOString(), records: exported.records,
          checkpoint: exported.checkpoint, anchoredCheckpoint
        });
      } catch (error) {
        if (error instanceof AuthError) return json({ error: error.message }, 401);
        if (error instanceof TypeError || error instanceof RangeError) return json({ error: error.message }, 400);
        if (error instanceof Error && error.message === "EVIDENCE_STREAM_EMPTY_OR_INVALID") return json({ error: "EVIDENCE_STREAM_NOT_FOUND" }, 404);
        if (error instanceof Error && error.message === "EVIDENCE_EXPORT_TOO_LARGE") return json({ error: error.message }, 413);
        if (error instanceof Error && /UNAVAILABLE/.test(error.message)) return json({ error: "UPSTREAM_UNAVAILABLE" }, 503);
        return json({ error: "EVIDENCE_EXPORT_FAILED" }, 500);
      }
    }
    const keyAdminRoute = request.method === "POST" && (
      url.pathname === "/v1/keys"
      || /^\/v1\/keys\/[^/]+\/(rotate|revoke)$/.test(url.pathname)
    );
    if (keyAdminRoute) return createAdminKeyService(env).fetch(request);
    const policyAdminRoute = request.method === "POST" && (
      url.pathname === "/v1/policies/drafts"
      || /^\/v1\/policies\/releases\/[^/]+\/(approve|publish|retire)$/.test(url.pathname)
    );
    if (policyAdminRoute) {
      const policyPath = url.pathname.replace(/^\/v1\/policies/, "/v1");
      return createAdminPolicyService(env).fetch(new Request(new URL(policyPath, request.url), request));
    }
    if (request.method !== "POST"
      || (url.pathname !== "/v1/decisions" && url.pathname !== "/v1/enforcement-acknowledgements")) {
      return json({ error: "NOT_FOUND" }, 404);
    }
    try {
      const principal = await authenticate(request, env);
      const body = await readJson(request);
      const acknowledgement = url.pathname === "/v1/enforcement-acknowledgements";
      const parsed = acknowledgement ? acknowledgementRequest(body) : decisionRequest(body);
      const name = await streamObjectName(principal.tenantId, parsed.streamId);
      const stub = env.EVIDENCE_STREAMS.get(env.EVIDENCE_STREAMS.idFromName(name));
      const result = acknowledgement
        ? await stub.acknowledgeEnforcement(principal, parsed as EnforcementAcknowledgement)
        : await stub.decide(principal, parsed as DecisionRequest);
      return json(result);
    } catch (error) {
      if (error instanceof AuthError) return json({ error: error.message }, 401);
      if (error instanceof TypeError || error instanceof RangeError) {
        const status = error.message === "REQUEST_TOO_LARGE" ? 413 : 400;
        return json({ error: error.message }, status);
      }
      if (error instanceof Error && error.message === "IDEMPOTENCY_CONFLICT") {
        return json({ error: error.message }, 409);
      }
      if (error instanceof Error && (
        error.message === "PUBLISHED_POLICY_NOT_FOUND" || error.message === "DECISION_EVIDENCE_NOT_FOUND"
      )) {
        return json({ error: error.message }, 404);
      }
      if (error instanceof Error && error.message === "DURABLE_OBJECT_SCOPE_MISMATCH") {
        return json({ error: error.message }, 403);
      }
      if (error instanceof Error && (
        error.message === "INVALID_SIGNER_RESPONSE"
        || error.message === "INVALID_PUBLISHED_POLICY_RESPONSE"
        || error.message === "INVALID_PUBLISHED_POLICY_RELEASE"
      )) {
        return json({ error: "UPSTREAM_INVALID_RESPONSE" }, 502);
      }
      if (error instanceof Error && /UNAVAILABLE/.test(error.message)) {
        return json({ error: "UPSTREAM_UNAVAILABLE" }, 503);
      }
      return json({ error: "INTERNAL_ERROR" }, 500);
    }
  }
};
