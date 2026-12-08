import { DurableObject } from "cloudflare:workers";
import type { SignedEvidenceCheckpoint } from "@lockout/proof-core";
import { canonicalize } from "@lockout/proof-core";

interface ServiceBinding {
  fetch(input: Request | string, init?: RequestInit): Promise<Response>;
}
interface DurableStorage {
  get<T>(key: string): Promise<T | undefined>;
  put<T>(key: string, value: T): Promise<void>;
  transaction<T>(callback: (transaction: DurableStorage) => Promise<T>): Promise<T>;
}
interface DurableState {
  readonly storage: DurableStorage;
}
interface DurableId {}
interface DurableStub {
  publish(input: CheckpointInput): Promise<SignedEvidenceCheckpoint>;
  latest(): Promise<SignedEvidenceCheckpoint | null>;
}
interface DurableNamespace {
  idFromName(name: string): DurableId;
  get(id: DurableId): DurableStub;
}

interface CheckpointInput {
  readonly tenantId: string;
  readonly streamId: string;
  readonly recordCount: number;
  readonly headHash: string;
}
interface CheckpointBody {
  readonly protocol: "lockout-checkpoint/v1";
  readonly checkpointId: string;
  readonly tenantId: string;
  readonly streamId: string;
  readonly recordCount: number;
  readonly headHash: string;
  readonly issuedAt: string;
}
interface CheckpointCustodyResponse {
  readonly keyId: string;
  readonly signature: string;
}
export interface CheckpointServiceEnv {
  readonly CHECKPOINT_REGISTRIES: DurableNamespace;
  readonly CHECKPOINT_SERVICE_TOKEN: string;
  readonly CHECKPOINT_CUSTODY: ServiceBinding;
  readonly CHECKPOINT_CUSTODY_TOKEN: string;
  readonly CHECKPOINT_SIGNING_KEY_ID: string;
}

const STORAGE_KEY = "lockout:latest-checkpoint:v1";
const MAX_BODY_BYTES = 8 * 1024;
const HASH_PATTERN = /^[0-9a-f]{64}$/;
const SIGNATURE_PATTERN = /^(?:[0-9a-f]{2}){64}$/;

function json(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
  });
}
function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function isCheckpointInput(value: unknown): value is CheckpointInput {
  if (!isObject(value)) return false;
  return typeof value.tenantId === "string" && value.tenantId.trim().length > 0 && value.tenantId.length <= 256
    && typeof value.streamId === "string" && value.streamId.trim().length > 0 && value.streamId.length <= 256
    && Number.isSafeInteger(value.recordCount) && (value.recordCount as number) > 0
    && typeof value.headHash === "string" && HASH_PATTERN.test(value.headHash);
}
async function readJson(request: Request): Promise<unknown> {
  if (!request.headers.get("content-type")?.toLowerCase().includes("application/json")) {
    throw new TypeError("JSON_CONTENT_TYPE_REQUIRED");
  }
  const declared = Number(request.headers.get("content-length") ?? "0");
  if (declared > MAX_BODY_BYTES) throw new RangeError("REQUEST_TOO_LARGE");
  const reader = request.body?.getReader();
  if (!reader) throw new TypeError("JSON_BODY_REQUIRED");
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
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return JSON.parse(new TextDecoder().decode(bytes)) as unknown;
  } catch {
    throw new TypeError("INVALID_JSON");
  }
}
async function registryName(tenantId: string, streamId: string): Promise<string> {
  const input = new TextEncoder().encode(`LOCKOUT:CHECKPOINT-REGISTRY:V1\0${tenantId}\0${streamId}`);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", input));
  return `lockout-checkpoint-v1-${Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}
function sameCheckpoint(a: CheckpointInput, b: CheckpointInput): boolean {
  return a.tenantId === b.tenantId && a.streamId === b.streamId
    && a.recordCount === b.recordCount && a.headHash === b.headHash;
}
function validateSignedCheckpoint(value: unknown, expectedKeyId: string): SignedEvidenceCheckpoint {
  if (!isObject(value) || !isObject(value.checkpoint) || !isObject(value.signature)) {
    throw new Error("INVALID_CHECKPOINT_CUSTODY_RESPONSE");
  }
  const cp = value.checkpoint;
  const signature = value.signature;
  if (cp.protocol !== "lockout-checkpoint/v1"
    || typeof cp.checkpointId !== "string" || !cp.checkpointId
    || typeof cp.tenantId !== "string" || typeof cp.streamId !== "string"
    || !Number.isSafeInteger(cp.recordCount) || (cp.recordCount as number) < 1
    || typeof cp.headHash !== "string" || !HASH_PATTERN.test(cp.headHash)
    || typeof cp.issuedAt !== "string" || !Number.isFinite(Date.parse(cp.issuedAt))
    || signature.algorithm !== "Ed25519" || signature.keyId !== expectedKeyId
    || typeof signature.value !== "string" || !SIGNATURE_PATTERN.test(signature.value)) {
    throw new Error("INVALID_CHECKPOINT_CUSTODY_RESPONSE");
  }
  return value as unknown as SignedEvidenceCheckpoint;
}

export class LockoutCheckpointRegistryDurableObject extends DurableObject<CheckpointServiceEnv> {
  constructor(ctx: DurableObjectState, env: CheckpointServiceEnv) {
    super(ctx, env);
  }

  async latest(): Promise<SignedEvidenceCheckpoint | null> {
    return (await this.ctx.storage.get<SignedEvidenceCheckpoint>(STORAGE_KEY)) ?? null;
  }

  async publish(input: CheckpointInput): Promise<SignedEvidenceCheckpoint> {
    // A DO identity is derived from tenant + stream, and the persisted value is
    // checked on every read so a routing mistake cannot cross tenant boundaries.
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const previous = await this.latest();
      if (previous) {
        const old = previous.checkpoint;
        if (old.tenantId !== input.tenantId || old.streamId !== input.streamId) {
          throw new Error("CHECKPOINT_SCOPE_MISMATCH");
        }
        if (input.recordCount < old.recordCount) throw new Error("CHECKPOINT_ROLLBACK_REJECTED");
        if (input.recordCount === old.recordCount) {
          if (input.headHash !== old.headHash) throw new Error("CHECKPOINT_CONFLICT");
          return previous;
        }
      }

      const checkpoint: CheckpointBody = {
        protocol: "lockout-checkpoint/v1",
        checkpointId: `cp-${input.recordCount}-${input.headHash.slice(0, 24)}`,
        tenantId: input.tenantId,
        streamId: input.streamId,
        recordCount: input.recordCount,
        headHash: input.headHash,
        issuedAt: new Date().toISOString()
      };
      const signed = await this.sign(checkpoint);
      const committed = await this.ctx.storage.transaction(async (transaction) => {
        const current = await transaction.get<SignedEvidenceCheckpoint>(STORAGE_KEY);
        if (current) {
          const old = current.checkpoint;
          if (old.tenantId !== input.tenantId || old.streamId !== input.streamId) {
            throw new Error("CHECKPOINT_SCOPE_MISMATCH");
          }
          if (input.recordCount < old.recordCount) throw new Error("CHECKPOINT_ROLLBACK_REJECTED");
          if (input.recordCount === old.recordCount) {
            if (input.headHash !== old.headHash) throw new Error("CHECKPOINT_CONFLICT");
            return current;
          }
          if (!previous || old.recordCount !== previous.checkpoint.recordCount
            || old.headHash !== previous.checkpoint.headHash) return null;
        } else if (previous) {
          return null;
        }
        await transaction.put(STORAGE_KEY, signed);
        return signed;
      });
      if (committed) return committed;
    }
    throw new Error("CHECKPOINT_CONTENTION_RETRY_EXHAUSTED");
  }

  private async sign(checkpoint: CheckpointBody): Promise<SignedEvidenceCheckpoint> {
    const response = await this.env.CHECKPOINT_CUSTODY.fetch(new Request(
      "https://checkpoint-custody.internal/v1/checkpoints/sign",
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${this.env.CHECKPOINT_CUSTODY_TOKEN}`
        },
        body: JSON.stringify({ checkpoint })
      }
    ));
    if (!response.ok) throw new Error("CHECKPOINT_CUSTODY_UNAVAILABLE");
    let value: unknown;
    try {
      value = await response.json();
    } catch {
      throw new Error("INVALID_CHECKPOINT_CUSTODY_RESPONSE");
    }
    if (!isObject(value) || value.keyId !== this.env.CHECKPOINT_SIGNING_KEY_ID
      || typeof value.signature !== "string" || !SIGNATURE_PATTERN.test(value.signature)) {
      throw new Error("INVALID_CHECKPOINT_CUSTODY_RESPONSE");
    }
    // The signing service receives the canonical checkpoint and applies the
    // LOCKOUT:CHECKPOINT:V1\0 domain separator before Ed25519 signing.
    return {
      checkpoint,
      signature: { algorithm: "Ed25519", keyId: value.keyId, value: value.signature }
    };
  }
}

export default {
  async fetch(request: Request, env: CheckpointServiceEnv): Promise<Response> {
    const supplied = request.headers.get("authorization");
    if (!supplied || supplied !== `Bearer ${env.CHECKPOINT_SERVICE_TOKEN}`) {
      return json({ error: "UNAUTHENTICATED" }, 401);
    }
    const url = new URL(request.url);
    if (request.method !== "POST"
      || (url.pathname !== "/v1/checkpoints/publish" && url.pathname !== "/v1/checkpoints/latest")) {
      return json({ error: "NOT_FOUND" }, 404);
    }
    let input: unknown;
    try {
      input = await readJson(request);
    } catch (error) {
      const message = error instanceof Error ? error.message : "INVALID_REQUEST";
      return json({ error: message }, message === "REQUEST_TOO_LARGE" ? 413 : 400);
    }
    if (!isObject(input)
      || typeof input.tenantId !== "string" || !input.tenantId.trim() || input.tenantId.length > 256
      || typeof input.streamId !== "string" || !input.streamId.trim() || input.streamId.length > 256) {
      return json({ error: "INVALID_CHECKPOINT_SCOPE" }, 400);
    }
    const publish = url.pathname.endsWith("/publish");
    if (publish && !isCheckpointInput(input)) return json({ error: "INVALID_CHECKPOINT_INPUT" }, 400);
    try {
      const name = await registryName(input.tenantId, input.streamId);
      const stub = env.CHECKPOINT_REGISTRIES.get(env.CHECKPOINT_REGISTRIES.idFromName(name));
      if (!publish) {
        const latest = await stub.latest();
        return latest ? json(latest) : json({ error: "CHECKPOINT_NOT_FOUND" }, 404);
      }
      return json(await stub.publish(input));
    } catch (error) {
      const message = error instanceof Error ? error.message : "CHECKPOINT_SERVICE_FAILURE";
      if (message === "CHECKPOINT_ROLLBACK_REJECTED" || message === "CHECKPOINT_CONFLICT") {
        return json({ error: message }, 409);
      }
      if (message === "CHECKPOINT_CUSTODY_UNAVAILABLE") return json({ error: message }, 503);
      return json({ error: "CHECKPOINT_SERVICE_FAILURE" }, 503);
    }
  }
};
