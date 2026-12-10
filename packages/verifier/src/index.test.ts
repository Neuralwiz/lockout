import { describe, expect, it } from "vitest";
import {
  createEvidenceRecord, generateEphemeralEd25519KeyPair, signEvidenceCheckpoint
} from "@lockout/proof-core";
import type { EvidenceCheckpointBody } from "@lockout/proof-core";
import { verifyEvidenceBundleWithSignedCheckpoint } from "./index.js";

describe("signed independent checkpoint verification", () => {
  it("verifies the evidence chain only when both evidence and checkpoint keys are trusted", async () => {
    const evidencePair = await generateEphemeralEd25519KeyPair();
    const checkpointPair = await generateEphemeralEd25519KeyPair();
    const record = await createEvidenceRecord({
      tenantId: "tenant-a", streamId: "policy-events",
      recordedAt: "2026-12-08T20:00:00.000Z",
      eventType: "policy.decision", policyId: "policy-a", policyVersion: "v1",
      payload: { effect: "allow" }
    }, { sequence: 1, previousHash: null, keyId: "evidence-key-v1", privateKey: evidencePair.privateKey });
    const checkpoint: EvidenceCheckpointBody = {
      protocol: "lockout-checkpoint/v1",
      checkpointId: "anchor-tenant-a-policy-events-1",
      tenantId: "tenant-a", streamId: "policy-events",
      recordCount: 1, headHash: record.hash, issuedAt: "2026-12-08T20:01:00.000Z"
    };
    const signedCheckpoint = {
      checkpoint,
      signature: {
        algorithm: "Ed25519" as const,
        keyId: "checkpoint-key-v1",
        value: await signEvidenceCheckpoint(checkpoint, checkpointPair.privateKey)
      }
    };
    const bundle = {
      format: "lockout-evidence-bundle/v1" as const,
      tenantId: "tenant-a", streamId: "policy-events",
      exportedAt: "2026-12-08T20:02:00.000Z",
      records: [record],
      checkpoint: {
        tenantId: "tenant-a", streamId: "policy-events", recordCount: 1, headHash: record.hash
      },
      anchoredCheckpoint: signedCheckpoint
    };
    const verified = await verifyEvidenceBundleWithSignedCheckpoint(
      bundle,
      new Map([["evidence-key-v1", evidencePair.publicKey]]),
      signedCheckpoint,
      new Map([["checkpoint-key-v1", checkpointPair.publicKey]])
    );
    expect(verified).toMatchObject({ status: "verified", recordsChecked: 1, headHash: record.hash });

    const untrustedAnchor = await verifyEvidenceBundleWithSignedCheckpoint(
      bundle, new Map([["evidence-key-v1", evidencePair.publicKey]]),
      signedCheckpoint, new Map()
    );
    expect(untrustedAnchor.failure?.code).toBe("UNKNOWN_CHECKPOINT_KEY");

    const tampered = {
      ...signedCheckpoint,
      checkpoint: { ...checkpoint, headHash: "0".repeat(64) }
    };
    const rejected = await verifyEvidenceBundleWithSignedCheckpoint(
      bundle, new Map([["evidence-key-v1", evidencePair.publicKey]]),
      tampered, new Map([["checkpoint-key-v1", checkpointPair.publicKey]])
    );
    expect(rejected.failure?.code).toBe("CHECKPOINT_SIGNATURE_INVALID");
  });

  it("rejects an independently signed checkpoint from a different tenant or stream", async () => {
    const evidencePair = await generateEphemeralEd25519KeyPair();
    const checkpointPair = await generateEphemeralEd25519KeyPair();
    const record = await createEvidenceRecord({
      tenantId: "tenant-a", streamId: "policy-events",
      recordedAt: "2026-12-08T20:00:00.000Z",
      eventType: "policy.decision", policyId: "policy-a", policyVersion: "v1",
      payload: { effect: "deny" }
    }, { sequence: 1, previousHash: null, keyId: "evidence-key-v1", privateKey: evidencePair.privateKey });
    const checkpoint: EvidenceCheckpointBody = {
      protocol: "lockout-checkpoint/v1", checkpointId: "anchor-other-tenant",
      tenantId: "tenant-b", streamId: "policy-events", recordCount: 1,
      headHash: record.hash, issuedAt: "2026-12-08T20:01:00.000Z"
    };
    const signed = {
      checkpoint,
      signature: {
        algorithm: "Ed25519" as const, keyId: "checkpoint-key-v1",
        value: await signEvidenceCheckpoint(checkpoint, checkpointPair.privateKey)
      }
    };
    const result = await verifyEvidenceBundleWithSignedCheckpoint({
      format: "lockout-evidence-bundle/v1", tenantId: "tenant-a", streamId: "policy-events",
      exportedAt: "2026-12-08T20:02:00.000Z", records: [record],
      checkpoint: { tenantId: "tenant-a", streamId: "policy-events", recordCount: 1, headHash: record.hash }
    }, new Map([["evidence-key-v1", evidencePair.publicKey]]), signed,
    new Map([["checkpoint-key-v1", checkpointPair.publicKey]]));
    expect(result.failure?.code).toBe("CHECKPOINT_SCOPE_MISMATCH");
  });
});
