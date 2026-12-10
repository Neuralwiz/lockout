import { canonicalize } from "./canonical.js";
import { hashEvidence, verifyEvidenceSignature } from "./crypto.js";
import type { EvidenceBody, EvidenceRecord, TrustedPublicKeys, VerificationReport } from "./types.js";

export interface EvidenceCheckpoint {
  readonly tenantId: string;
  readonly streamId: string;
  readonly recordCount: number;
  readonly headHash: string;
}

/**
 * expectedCheckpoint must come from an independently trusted/anchored source.
 * Without it, a valid prefix of a longer chain is indistinguishable from a complete chain.
 */
export async function verifyEvidenceChain(
  records: readonly EvidenceRecord[],
  trustedKeys: TrustedPublicKeys,
  expectedCheckpoint?: EvidenceCheckpoint
): Promise<VerificationReport> {
  if (records.length === 0) {
    return { status: "invalid", recordsChecked: 0, headHash: null, failure: {
      code: "EMPTY_CHAIN", message: "No evidence records were supplied."
    } };
  }

  const first = records[0]!;
  const tenantId = first.tenantId;
  const streamId = first.streamId;
  if (expectedCheckpoint && (expectedCheckpoint.tenantId !== tenantId || expectedCheckpoint.streamId !== streamId)) {
    return { status: "invalid", recordsChecked: 0, headHash: null, failure: {
      code: "CHECKPOINT_SCOPE_MISMATCH", message: "Evidence does not match the independently trusted checkpoint scope."
    } };
  }
  let previousHash: string | null = null;

  const fail = (
    code: NonNullable<VerificationReport["failure"]>["code"],
    message: string,
    sequence?: number,
    recordsChecked = 0
  ): VerificationReport => ({
    status: "invalid",
    recordsChecked,
    headHash: previousHash,
    failure: { code, message, ...(sequence === undefined ? {} : { sequence }) }
  });

  for (let index = 0; index < records.length; index += 1) {
    const record = records[index]!;
    const expectedSequence = index + 1;
    if (!record || record.protocol !== "lockout-evidence/v1" || !record.signature) {
      return fail("INVALID_RECORD", "Record does not match the supported evidence envelope.", expectedSequence, index);
    }
    if (record.tenantId !== tenantId) return fail("TENANT_MISMATCH", "Tenant changed inside one evidence stream.", expectedSequence, index);
    if (record.streamId !== streamId) return fail("STREAM_MISMATCH", "Stream changed inside one evidence chain.", expectedSequence, index);
    if (record.sequence !== expectedSequence) return fail("SEQUENCE_GAP", "Evidence sequence is missing, duplicated, or reordered.", expectedSequence, index);
    if (record.previousHash !== previousHash) return fail("PREVIOUS_HASH_MISMATCH", "Previous hash does not match the preceding record.", expectedSequence, index);

    const publicKey = trustedKeys.get(record.signature.keyId);
    if (!publicKey) return fail("UNKNOWN_KEY", `No trusted public key is configured for key id '${record.signature.keyId}'.`, expectedSequence, index);

    const { hash, signature, ...body } = record;
    const calculatedHash = await hashEvidence(canonicalize(body as EvidenceBody as unknown as import("./types.js").JsonValue));
    if (calculatedHash !== hash) return fail("HASH_MISMATCH", "Record content does not match its claimed hash.", expectedSequence, index);
    if (signature.algorithm !== "Ed25519" || !(await verifyEvidenceSignature(hash, signature.value, publicKey))) {
      return fail("SIGNATURE_INVALID", "Record signature is invalid for the configured public key.", expectedSequence, index);
    }
    previousHash = hash;
  }

  if (expectedCheckpoint && expectedCheckpoint.recordCount !== records.length) {
    return fail("CHECKPOINT_COUNT_MISMATCH", "Evidence record count does not match the independently trusted checkpoint.", undefined, records.length);
  }
  if (expectedCheckpoint && expectedCheckpoint.headHash !== previousHash) {
    return fail("CHECKPOINT_HEAD_MISMATCH", "Evidence head does not match the independently trusted checkpoint.", undefined, records.length);
  }
  return { status: "verified", recordsChecked: records.length, headHash: previousHash };
}
