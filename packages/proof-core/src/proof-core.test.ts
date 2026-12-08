import { describe, expect, it } from "vitest";
import {
  canonicalize,
  createEvidenceRecord,
  exportRawPublicKey,
  generateEphemeralEd25519KeyPair,
  importRawPublicKey,
  verifyEvidenceChain,
  type EvidenceInput
} from "./index.js";

const event = (eventType = "policy.decision"): EvidenceInput => ({
  tenantId: "tenant_test",
  streamId: "stream_test",
  recordedAt: "2026-12-08T12:00:00.000Z",
  eventType,
  policyId: "age-safety",
  policyVersion: "v1",
  payload: { feature: "direct_messages", effect: "deny", ageBand: "u16" }
});

describe("canonicalize", () => {
  it("sorts object keys recursively and normalizes negative zero", () => {
    expect(canonicalize({ z: -0, a: { y: 2, x: 1 } })).toBe('{"a":{"x":1,"y":2},"z":0}');
  });
  it("rejects unsupported and ambiguous JavaScript values", () => {
    expect(() => canonicalize({ value: Number.NaN })).toThrow();
    expect(() => canonicalize({ value: undefined } as never)).toThrow();
    const circular: { self?: unknown } = {};
    circular.self = circular;
    expect(() => canonicalize(circular as never)).toThrow();
  });
});

describe("signed evidence chain", () => {
  it("creates and independently verifies a two-record Ed25519 chain", async () => {
    const pair = await generateEphemeralEd25519KeyPair();
    const publicHex = await exportRawPublicKey(pair.publicKey);
    const publicKey = await importRawPublicKey(publicHex);
    const first = await createEvidenceRecord(event(), {
      sequence: 1, previousHash: null, keyId: "key-2026-01", privateKey: pair.privateKey
    });
    const second = await createEvidenceRecord(event("policy.enforced"), {
      sequence: 2, previousHash: first.hash, keyId: "key-2026-01", privateKey: pair.privateKey
    });
    const report = await verifyEvidenceChain([first, second], new Map([["key-2026-01", publicKey]]));
    expect(report.status).toBe("verified");
    expect(report.recordsChecked).toBe(2);
    expect(report.headHash).toBe(second.hash);
  });

  it("detects a truncated but otherwise valid chain when an external checkpoint is supplied", async () => {
    const pair = await generateEphemeralEd25519KeyPair();
    const first = await createEvidenceRecord(event(), {
      sequence: 1, previousHash: null, keyId: "key-a", privateKey: pair.privateKey
    });
    const second = await createEvidenceRecord(event("policy.enforced"), {
      sequence: 2, previousHash: first.hash, keyId: "key-a", privateKey: pair.privateKey
    });
    const trustedKeys = new Map([["key-a", pair.publicKey]]);
    const withoutCheckpoint = await verifyEvidenceChain([first], trustedKeys);
    expect(withoutCheckpoint.status).toBe("verified");
    const truncated = await verifyEvidenceChain([first], trustedKeys, {
      tenantId: "tenant_test", streamId: "stream_test", recordCount: 2, headHash: second.hash
    });
    expect(truncated.status).toBe("invalid");
    expect(truncated.failure?.code).toBe("CHECKPOINT_COUNT_MISMATCH");
  });

  it("rejects a checkpoint for a different tenant or stream", async () => {
    const pair = await generateEphemeralEd25519KeyPair();
    const record = await createEvidenceRecord(event(), {
      sequence: 1, previousHash: null, keyId: "key-a", privateKey: pair.privateKey
    });
    const report = await verifyEvidenceChain([record], new Map([["key-a", pair.publicKey]]), {
      tenantId: "tenant_other", streamId: "stream_test", recordCount: 1, headHash: record.hash
    });
    expect(report.failure?.code).toBe("CHECKPOINT_SCOPE_MISMATCH");
  });

  it("detects payload tampering", async () => {
    const pair = await generateEphemeralEd25519KeyPair();
    const record = await createEvidenceRecord(event(), {
      sequence: 1, previousHash: null, keyId: "key-a", privateKey: pair.privateKey
    });
    const tampered = { ...record, payload: { feature: "all_features", effect: "allow" } };
    const report = await verifyEvidenceChain([tampered], new Map([["key-a", pair.publicKey]]));
    expect(report.status).toBe("invalid");
    expect(report.failure?.code).toBe("HASH_MISMATCH");
  });

  it("rejects gaps and untrusted signing keys", async () => {
    const pair = await generateEphemeralEd25519KeyPair();
    const record = await createEvidenceRecord(event(), {
      sequence: 2, previousHash: null, keyId: "key-a", privateKey: pair.privateKey
    });
    const gap = await verifyEvidenceChain([record], new Map([["key-a", pair.publicKey]]));
    expect(gap.failure?.code).toBe("SEQUENCE_GAP");
    const unknown = await verifyEvidenceChain([{ ...record, sequence: 1 }], new Map());
    expect(unknown.failure?.code).toBe("UNKNOWN_KEY");
  });
});
