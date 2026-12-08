import { describe, expect, it } from "vitest";
import { createEvidenceRecord, generateEphemeralEd25519KeyPair } from "@lockout/proof-core";
import type { EvidenceInput } from "@lockout/proof-core";
import { parseEvidenceBundle, verifyEvidenceBundle } from "./index.js";

const event: EvidenceInput = {
  tenantId: "tenant-a", streamId: "stream-a", recordedAt: "2026-12-08T12:00:00Z",
  eventType: "policy.decision", policyId: "policy", policyVersion: "v1",
  payload: { kind: "policy.decision", effect: "deny" }
};

describe("portable evidence verifier", () => {
  it("verifies an exported bundle against a separately supplied checkpoint", async () => {
    const pair = await generateEphemeralEd25519KeyPair();
    const record = await createEvidenceRecord(event, {
      sequence: 1, previousHash: null, keyId: "tenant-a-key-1", privateKey: pair.privateKey
    });
    const checkpoint = {
      tenantId: "tenant-a", streamId: "stream-a", recordCount: 1, headHash: record.hash
    };
    const bundle = {
      format: "lockout-evidence-bundle/v1" as const,
      tenantId: "tenant-a", streamId: "stream-a", exportedAt: "2026-12-08T12:05:00Z",
      records: [record], checkpoint
    };
    const result = await verifyEvidenceBundle(bundle, new Map([["tenant-a-key-1", pair.publicKey]]), checkpoint);
    expect(result.status).toBe("verified");
    expect(result.recordsChecked).toBe(1);
  });

  it("detects truncated exports even if the remaining prefix is cryptographically valid", async () => {
    const pair = await generateEphemeralEd25519KeyPair();
    const first = await createEvidenceRecord(event, {
      sequence: 1, previousHash: null, keyId: "key", privateKey: pair.privateKey
    });
    const second = await createEvidenceRecord({ ...event, eventType: "policy.enforced" }, {
      sequence: 2, previousHash: first.hash, keyId: "key", privateKey: pair.privateKey
    });
    const bundle = {
      format: "lockout-evidence-bundle/v1" as const,
      tenantId: "tenant-a", streamId: "stream-a", exportedAt: "2026-12-08T12:05:00Z",
      records: [first], checkpoint: {
        tenantId: "tenant-a", streamId: "stream-a", recordCount: 1, headHash: first.hash
      }
    };
    const result = await verifyEvidenceBundle(bundle, new Map([["key", pair.publicKey]]), {
      tenantId: "tenant-a", streamId: "stream-a", recordCount: 2, headHash: second.hash
    });
    expect(result.status).toBe("invalid");
    expect(result.failure?.code).toBe("CHECKPOINT_COUNT_MISMATCH");
  });

  it("rejects malformed or mixed-scope bundles", async () => {
    expect(() => parseEvidenceBundle({ format: "wrong" })).toThrow("Unsupported");
    const pair = await generateEphemeralEd25519KeyPair();
    const record = await createEvidenceRecord(event, {
      sequence: 1, previousHash: null, keyId: "key", privateKey: pair.privateKey
    });
    const bundle = {
      format: "lockout-evidence-bundle/v1" as const,
      tenantId: "tenant-a", streamId: "stream-a", exportedAt: "2026-12-08T12:05:00Z",
      records: [{ ...record, tenantId: "tenant-b" }],
      checkpoint: { tenantId: "tenant-a", streamId: "stream-a", recordCount: 1, headHash: record.hash }
    };
    const result = await verifyEvidenceBundle(bundle, new Map([["key", pair.publicKey]]), bundle.checkpoint);
    expect(result.failure?.code).toBe("INVALID_RECORD");
  });
});
