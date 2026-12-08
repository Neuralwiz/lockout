import { canonicalize } from "./canonical.js";
import { hashEvidence, signEvidenceHash } from "./crypto.js";
import type { EvidenceBody, EvidenceInput, EvidenceRecord, JsonValue } from "./types.js";

function freezeJson<T extends JsonValue>(value: T): T {
  if (value && typeof value === "object") {
    for (const child of Object.values(value)) freezeJson(child);
    Object.freeze(value);
  }
  return value;
}

export interface CreateEvidenceOptions {
  readonly sequence: number;
  readonly previousHash: string | null;
  readonly keyId: string;
  readonly privateKey: CryptoKey;
}

export async function createEvidenceRecord(
  input: EvidenceInput,
  options: CreateEvidenceOptions
): Promise<EvidenceRecord> {
  if (!input.tenantId || !input.streamId || !input.eventType || !input.policyId || !input.policyVersion) {
    throw new TypeError("Evidence identifiers and policy references must be non-empty");
  }
  if (!Number.isSafeInteger(options.sequence) || options.sequence < 1) {
    throw new TypeError("Evidence sequence must be a positive safe integer");
  }
  if (!options.keyId) throw new TypeError("Evidence signing key id must be non-empty");
  if (Number.isNaN(Date.parse(input.recordedAt))) throw new TypeError("recordedAt must be a valid timestamp");

  // Detach and freeze caller-owned payload before hashing and returning it.
  const payload = freezeJson(JSON.parse(canonicalize(input.payload)) as JsonValue);
  const body: EvidenceBody = {
    protocol: "lockout-evidence/v1",
    tenantId: input.tenantId,
    streamId: input.streamId,
    sequence: options.sequence,
    recordedAt: new Date(input.recordedAt).toISOString(),
    eventType: input.eventType,
    policyId: input.policyId,
    policyVersion: input.policyVersion,
    payload,
    previousHash: options.previousHash
  };
  const hash = await hashEvidence(canonicalize(body as unknown as import("./types.js").JsonValue));
  const signature = await signEvidenceHash(hash, options.privateKey);

  return Object.freeze({
    ...body,
    hash,
    signature: Object.freeze({ algorithm: "Ed25519", keyId: options.keyId, value: signature })
  });
}
