import {
  verifyEvidenceChain, verifyEvidenceCheckpointSignature
} from "@lockout/proof-core";
import type {
  EvidenceCheckpoint, EvidenceCheckpointBody, EvidenceRecord, SignedEvidenceCheckpoint,
  TrustedPublicKeys, VerificationReport
} from "@lockout/proof-core";

export interface EvidenceBundle {
  readonly format: "lockout-evidence-bundle/v1";
  readonly tenantId: string;
  readonly streamId: string;
  readonly exportedAt: string;
  readonly records: readonly EvidenceRecord[];
  /** A same-store snapshot; useful for export consistency, not an independent trust anchor. */
  readonly checkpoint: EvidenceCheckpoint;
  /** Optional independently signed checkpoint fetched from the separate anchor service. */
  readonly anchoredCheckpoint?: SignedEvidenceCheckpoint | null;
}

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function parseEvidenceBundle(value: unknown): EvidenceBundle {
  if (!object(value)) throw new TypeError("Evidence bundle must be an object");
  if (value.format !== "lockout-evidence-bundle/v1") throw new TypeError("Unsupported evidence bundle format");
  if (typeof value.tenantId !== "string" || !value.tenantId.trim()
    || typeof value.streamId !== "string" || !value.streamId.trim()) {
    throw new TypeError("Bundle tenant and stream are required");
  }
  if (typeof value.exportedAt !== "string" || !Number.isFinite(Date.parse(value.exportedAt))) {
    throw new TypeError("Bundle export timestamp is invalid");
  }
  if (!Array.isArray(value.records)) throw new TypeError("Bundle records must be an array");
  if (!object(value.checkpoint)) throw new TypeError("Bundle checkpoint is required");
  const checkpoint = value.checkpoint;
  if (typeof checkpoint.tenantId !== "string" || typeof checkpoint.streamId !== "string"
    || !Number.isSafeInteger(checkpoint.recordCount) || (checkpoint.recordCount as number) < 1
    || typeof checkpoint.headHash !== "string" || !/^[0-9a-f]{64}$/i.test(checkpoint.headHash)) {
    throw new TypeError("Bundle checkpoint is malformed");
  }
  if (value.anchoredCheckpoint !== undefined && value.anchoredCheckpoint !== null
    && !object(value.anchoredCheckpoint)) {
    throw new TypeError("Anchored checkpoint is malformed");
  }
  return value as unknown as EvidenceBundle;
}

function invalid(
  code: NonNullable<VerificationReport["failure"]>["code"],
  message: string
): VerificationReport {
  return { status: "invalid", recordsChecked: 0, headHash: null, failure: { code, message } };
}

export function parseSignedEvidenceCheckpoint(value: unknown): SignedEvidenceCheckpoint {
  if (!object(value) || !object(value.checkpoint) || !object(value.signature)) {
    throw new TypeError("Signed checkpoint envelope is malformed");
  }
  const checkpoint = value.checkpoint;
  const signature = value.signature;
  if (checkpoint.protocol !== "lockout-checkpoint/v1"
    || typeof checkpoint.checkpointId !== "string" || !checkpoint.checkpointId.trim()
    || typeof checkpoint.tenantId !== "string" || !checkpoint.tenantId.trim()
    || typeof checkpoint.streamId !== "string" || !checkpoint.streamId.trim()
    || !Number.isSafeInteger(checkpoint.recordCount) || (checkpoint.recordCount as number) < 1
    || typeof checkpoint.headHash !== "string" || !/^[0-9a-f]{64}$/i.test(checkpoint.headHash)
    || typeof checkpoint.issuedAt !== "string" || !Number.isFinite(Date.parse(checkpoint.issuedAt))) {
    throw new TypeError("Signed checkpoint payload is invalid");
  }
  if (signature.algorithm !== "Ed25519" || typeof signature.keyId !== "string" || !signature.keyId.trim()
    || typeof signature.value !== "string" || !/^(?:[0-9a-f]{2}){64}$/i.test(signature.value)) {
    throw new TypeError("Signed checkpoint signature is invalid");
  }
  return value as unknown as SignedEvidenceCheckpoint;
}

/**
 * Verify a checkpoint against keys distributed through a separate trust channel.
 * A key supplied alongside an untrusted export is not a trusted checkpoint key.
 */
export async function verifySignedEvidenceCheckpoint(
  value: unknown,
  trustedCheckpointKeys: TrustedPublicKeys
): Promise<{ valid: true; checkpoint: EvidenceCheckpointBody } | { valid: false; failure: VerificationReport["failure"] }> {
  let signed: SignedEvidenceCheckpoint;
  try {
    signed = parseSignedEvidenceCheckpoint(value);
  } catch (error) {
    return { valid: false, failure: {
      code: "CHECKPOINT_PROTOCOL_INVALID",
      message: error instanceof Error ? error.message : "Signed checkpoint is malformed."
    } };
  }
  const key = trustedCheckpointKeys.get(signed.signature.keyId);
  if (!key) return { valid: false, failure: {
    code: "UNKNOWN_CHECKPOINT_KEY", message: "No independently trusted public key is configured for this checkpoint signer."
  } };
  const valid = await verifyEvidenceCheckpointSignature(signed.checkpoint, signed.signature.value, key);
  if (!valid) return { valid: false, failure: {
    code: "CHECKPOINT_SIGNATURE_INVALID", message: "Checkpoint signature is invalid."
  } };
  return { valid: true, checkpoint: signed.checkpoint };
}

/**
 * Verifies the anchor signature first, then verifies every evidence record against
 * that independently signed count and head. Evidence keys and checkpoint keys are
 * separate trust inputs and should be provisioned independently.
 */
export async function verifyEvidenceBundleWithSignedCheckpoint(
  bundleInput: unknown,
  trustedEvidenceKeys: TrustedPublicKeys,
  signedCheckpointInput: unknown,
  trustedCheckpointKeys: TrustedPublicKeys
): Promise<VerificationReport> {
  const bundle = parseEvidenceBundle(bundleInput);
  const anchor = await verifySignedEvidenceCheckpoint(signedCheckpointInput, trustedCheckpointKeys);
  if (!anchor.valid) return invalid(
    anchor.failure?.code ?? "CHECKPOINT_PROTOCOL_INVALID",
    anchor.failure?.message ?? "Signed checkpoint verification failed."
  );
  const checkpoint = anchor.checkpoint;
  if (checkpoint.tenantId !== bundle.tenantId || checkpoint.streamId !== bundle.streamId) {
    return invalid("CHECKPOINT_SCOPE_MISMATCH", "Signed checkpoint scope differs from the evidence bundle.");
  }
  if (bundle.checkpoint.tenantId !== checkpoint.tenantId || bundle.checkpoint.streamId !== checkpoint.streamId
    || bundle.checkpoint.recordCount !== checkpoint.recordCount || bundle.checkpoint.headHash !== checkpoint.headHash) {
    return invalid("CHECKPOINT_HEAD_MISMATCH", "Export snapshot differs from the independently signed checkpoint.");
  }
  return verifyEvidenceChain(bundle.records, trustedEvidenceKeys, checkpoint);
}

/**
 * Legacy API for callers that already obtained a checkpoint independently.
 * Prefer verifyEvidenceBundleWithSignedCheckpoint when a signed anchor is available.
 */
export async function verifyEvidenceBundle(
  bundleInput: unknown,
  trustedKeys: TrustedPublicKeys,
  independentlyTrustedCheckpoint: EvidenceCheckpoint
): Promise<VerificationReport> {
  const bundle = parseEvidenceBundle(bundleInput);
  if (bundle.tenantId !== independentlyTrustedCheckpoint.tenantId
    || bundle.streamId !== independentlyTrustedCheckpoint.streamId) {
    return invalid("CHECKPOINT_SCOPE_MISMATCH", "Bundle scope differs from independently trusted checkpoint.");
  }
  if (bundle.records.some((record) => record.tenantId !== bundle.tenantId || record.streamId !== bundle.streamId)) {
    return invalid("INVALID_RECORD", "Bundle contains a record outside its declared tenant or stream.");
  }
  return verifyEvidenceChain(bundle.records, trustedKeys, independentlyTrustedCheckpoint);
}
