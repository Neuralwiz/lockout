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

/** A narrow signing capability. The caller never receives private key material. */
export interface EvidenceHashSigner {
  readonly keyId: string;
  sign(hash: string): Promise<string>;
}

export interface CreateEvidenceOptions {
  readonly sequence: number;
  readonly previousHash: string | null;
  readonly keyId: string;
  readonly privateKey: CryptoKey;
}

export interface CreateEvidenceWithSignerOptions {
  readonly sequence: number;
  readonly previousHash: string | null;
  readonly signer: EvidenceHashSigner;
}

async function createEvidenceRecordUsing(
  input: EvidenceInput,
  options: { sequence: number; previousHash: string | null; keyId: string; sign: (hash: string) => Promise<string> }
): Promise<EvidenceRecord> {
  if (!input.tenantId || !input.streamId || !input.eventType || !input.policyId || !input.policyVersion) {
    throw new TypeError("Evidence identifiers and policy references must be non-empty");
  }
  if (!Number.isSafeInteger(options.sequence) || options.sequence < 1) {
    throw new TypeError("Evidence sequence must be a positive safe integer");
  }
  if (!options.keyId) throw new TypeError("Evidence signing key id must be non-empty");
  if (Number.isNaN(Date.parse(input.recordedAt))) throw new TypeError("recordedAt must be a valid timestamp");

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
  const hash = await hashEvidence(canonicalize(body as unknown as JsonValue));
  const signature = await options.sign(hash);
  if (!/^(?:[0-9a-f]{2}){64}$/i.test(signature)) throw new TypeError("Signer returned an invalid Ed25519 signature");
  return Object.freeze({
    ...body,
    hash,
    signature: Object.freeze({ algorithm: "Ed25519", keyId: options.keyId, value: signature })
  });
}

/** Preferred API for runtimes backed by a remote or isolated signing service. */
export function createEvidenceRecordWithSigner(
  input: EvidenceInput,
  options: CreateEvidenceWithSignerOptions
): Promise<EvidenceRecord> {
  return createEvidenceRecordUsing(input, {
    sequence: options.sequence,
    previousHash: options.previousHash,
    keyId: options.signer.keyId,
    sign: (hash) => options.signer.sign(hash)
  });
}

/** Local-key helper retained for tests and controlled local fixtures. */
export function createEvidenceRecord(
  input: EvidenceInput,
  options: CreateEvidenceOptions
): Promise<EvidenceRecord> {
  return createEvidenceRecordUsing(input, {
    sequence: options.sequence,
    previousHash: options.previousHash,
    keyId: options.keyId,
    sign: (hash) => signEvidenceHash(hash, options.privateKey)
  });
}
