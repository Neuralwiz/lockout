import { verifyEvidenceChain } from "@lockout/proof-core";
import type { EvidenceRecord, TrustedPublicKeys, VerificationReport } from "@lockout/proof-core";
import type { EvidenceCheckpoint } from "@lockout/proof-core";

export interface EvidenceBundle {
  readonly format: "lockout-evidence-bundle/v1";
  readonly tenantId: string;
  readonly streamId: string;
  readonly exportedAt: string;
  readonly records: readonly EvidenceRecord[];
  /** Must be compared with a checkpoint obtained from a separate trusted channel. */
  readonly checkpoint: EvidenceCheckpoint;
}

export function parseEvidenceBundle(value: unknown): EvidenceBundle {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new TypeError("Evidence bundle must be an object");
  const candidate = value as Record<string, unknown>;
  if (candidate.format !== "lockout-evidence-bundle/v1") throw new TypeError("Unsupported evidence bundle format");
  if (typeof candidate.tenantId !== "string" || typeof candidate.streamId !== "string") throw new TypeError("Bundle tenant and stream are required");
  if (typeof candidate.exportedAt !== "string" || !Number.isFinite(Date.parse(candidate.exportedAt))) throw new TypeError("Bundle export timestamp is invalid");
  if (!Array.isArray(candidate.records)) throw new TypeError("Bundle records must be an array");
  if (!candidate.checkpoint || typeof candidate.checkpoint !== "object") throw new TypeError("Bundle checkpoint is required");
  const checkpoint = candidate.checkpoint as Record<string, unknown>;
  if (typeof checkpoint.tenantId !== "string" || typeof checkpoint.streamId !== "string"
    || !Number.isSafeInteger(checkpoint.recordCount) || (checkpoint.recordCount as number) < 1
    || typeof checkpoint.headHash !== "string") {
    throw new TypeError("Bundle checkpoint is malformed");
  }
  return value as EvidenceBundle;
}

/**
 * Verify cryptographic integrity and compare against a checkpoint supplied
 * independently of the export. A checkpoint copied from the same untrusted
 * bundle does not protect against coordinated truncation or rollback.
 */
export async function verifyEvidenceBundle(
  bundleInput: unknown,
  trustedKeys: TrustedPublicKeys,
  independentlyTrustedCheckpoint: EvidenceCheckpoint
): Promise<VerificationReport> {
  const bundle = parseEvidenceBundle(bundleInput);
  if (bundle.tenantId !== independentlyTrustedCheckpoint.tenantId
    || bundle.streamId !== independentlyTrustedCheckpoint.streamId) {
    return {
      status: "invalid", recordsChecked: 0, headHash: null,
      failure: { code: "CHECKPOINT_SCOPE_MISMATCH", message: "Bundle scope differs from independently trusted checkpoint." }
    };
  }
  if (bundle.records.some((record) => record.tenantId !== bundle.tenantId || record.streamId !== bundle.streamId)) {
    return {
      status: "invalid", recordsChecked: 0, headHash: null,
      failure: { code: "INVALID_RECORD", message: "Bundle contains a record outside its declared tenant or stream." }
    };
  }
  return verifyEvidenceChain(bundle.records, trustedKeys, independentlyTrustedCheckpoint);
}
