import { describe, expect, it } from "vitest";
import { createEvidenceRecord, generateEphemeralEd25519KeyPair } from "@lockout/proof-core";
import type { DurableObjectStorageLike } from "./durable-object-store.js";
import { DurableObjectEvidenceStore } from "./durable-object-store.js";

class FakeDurableStorage implements DurableObjectStorageLike {
  private values = new Map<string, unknown>();
  private queue: Promise<void> = Promise.resolve();
  private activeTransactions = 0;
  get transactionActive(): boolean { return this.activeTransactions > 0; }
  async get<T>(key: string): Promise<T | undefined> { return this.values.get(key) as T | undefined; }
  async put<T>(key: string, value: T): Promise<void> { this.values.set(key, value); }
  async transaction<T>(closure: (transaction: { get<U>(key: string): Promise<U | undefined>; put<U>(key: string, value: U): Promise<void> }) => Promise<T>): Promise<T> {
    let release!: () => void;
    const previous = this.queue;
    this.queue = new Promise<void>((resolve) => { release = resolve; });
    await previous;
    this.activeTransactions += 1;
    const draft = new Map(this.values);
    const transaction = {
      get: async <U>(key: string) => draft.get(key) as U | undefined,
      put: async <U>(key: string, value: U) => { draft.set(key, value); }
    };
    try {
      const result = await closure(transaction);
      this.values = draft;
      return result;
    } finally { this.activeTransactions -= 1; release(); }
  }
}

describe("Durable Object evidence store", () => {
  it("atomically sequences concurrent writes and preserves idempotency", async () => {
    const storage = new FakeDurableStorage();
    const store = new DurableObjectEvidenceStore(storage, "tenant-a", "stream-a");
    const keys = await generateEphemeralEd25519KeyPair();
    const append = (id: number) => store.appendAtomically({
      tenantId: "tenant-a", streamId: "stream-a", idempotencyKey: `key-${id}`, requestHash: `request-${id}`,
      create: ({ sequence, previousHash }) => createEvidenceRecord({
        tenantId: "tenant-a", streamId: "stream-a", recordedAt: "2026-12-08T12:00:00Z",
        eventType: "test.event", policyId: "policy", policyVersion: "v1", payload: { index: id }
      }, { sequence, previousHash, keyId: "test-key", privateKey: keys.privateKey })
    });
    const results = await Promise.all(Array.from({ length: 16 }, (_, index) => append(index)));
    expect(results.map((result) => result.record.sequence).sort((a, b) => a - b))
      .toEqual(Array.from({ length: 16 }, (_, index) => index + 1));
    const retry = await append(0);
    expect(retry.duplicate).toBe(true);
    expect(retry.record.hash).toBe(results[0]?.record.hash);
    await expect(store.appendAtomically({
      tenantId: "tenant-a", streamId: "stream-a", idempotencyKey: "key-0", requestHash: "different",
      create: async () => { throw new Error("must not create"); }
    })).rejects.toThrow("IDEMPOTENCY_CONFLICT");
    await expect(store.findByHash("tenant-b", "stream-a", "x")).rejects.toThrow("DURABLE_OBJECT_SCOPE_MISMATCH");
  });

  it("runs record creation and remote signing outside storage transactions", async () => {
    const storage = new FakeDurableStorage();
    const store = new DurableObjectEvidenceStore(storage, "tenant-a", "stream-a");
    const result = await store.appendAtomically({
      tenantId: "tenant-a", streamId: "stream-a", idempotencyKey: "outside-tx", requestHash: "outside-tx",
      create: async ({ sequence, previousHash }) => {
        expect(storage.transactionActive).toBe(false);
        const keys = await generateEphemeralEd25519KeyPair();
        return createEvidenceRecord({
          tenantId: "tenant-a", streamId: "stream-a", recordedAt: "2026-12-08T12:00:00Z",
          eventType: "test.event", policyId: "policy", policyVersion: "v1", payload: {}
        }, { sequence, previousHash, keyId: "test-key", privateKey: keys.privateKey });
      }
    });
    expect(result.record.sequence).toBe(1);
  });

  it("rolls back all writes when record creation fails", async () => {
    const storage = new FakeDurableStorage();
    const store = new DurableObjectEvidenceStore(storage, "tenant-a", "stream-a");
    await expect(store.appendAtomically({
      tenantId: "tenant-a", streamId: "stream-a", idempotencyKey: "fail", requestHash: "hash",
      create: async () => { throw new Error("signing unavailable"); }
    })).rejects.toThrow("signing unavailable");
    const keys = await generateEphemeralEd25519KeyPair();
    const next = await store.appendAtomically({
      tenantId: "tenant-a", streamId: "stream-a", idempotencyKey: "next", requestHash: "next",
      create: ({ sequence, previousHash }) => createEvidenceRecord({
        tenantId: "tenant-a", streamId: "stream-a", recordedAt: "2026-12-08T12:00:00Z",
        eventType: "test.event", policyId: "policy", policyVersion: "v1", payload: {}
      }, { sequence, previousHash, keyId: "test-key", privateKey: keys.privateKey })
    });
    expect(next.record.sequence).toBe(1);
    expect(next.record.previousHash).toBeNull();
  });
});
