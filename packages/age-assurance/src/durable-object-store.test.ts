import { describe, expect, it } from "vitest";
import { DurableObjectReplayProtectionStore, type ReplayDurableStorage } from "./durable-object-store.js";

class TransactionalMemoryStorage implements ReplayDurableStorage {
  private values = new Map<string, unknown>();
  private tail: Promise<void> = Promise.resolve();
  get<T>(key: string): Promise<T | undefined> { return Promise.resolve(this.values.get(key) as T | undefined); }
  put<T>(key: string, value: T): Promise<void> { this.values.set(key, value); return Promise.resolve(); }
  async transaction<T>(closure: (tx: { get<U>(key: string): Promise<U | undefined>; put<U>(key: string, value: U): Promise<void> }) => Promise<T>): Promise<T> {
    let release!: () => void;
    const previous = this.tail;
    this.tail = new Promise<void>(resolve => { release = resolve; });
    await previous;
    try {
      return await closure({
        get: async <U>(key: string) => this.values.get(key) as U | undefined,
        put: async <U>(key: string, value: U) => { this.values.set(key, value); }
      });
    } finally { release(); }
  }
}

describe("Durable Object age assertion replay store", () => {
  it("atomically allows only one concurrent consume for the same issuer and token id", async () => {
    const storage = new TransactionalMemoryStorage();
    const store = new DurableObjectReplayProtectionStore(storage, "https://provider.example", () => 100);
    const input = { issuer: "https://provider.example", tokenId: "jti-one", expiresAt: 200 };
    const results = await Promise.all(Array.from({ length: 20 }, () => store.consume(input)));
    expect(results.filter(Boolean)).toHaveLength(1);
  });

  it("allows an expired replay record to be replaced and rejects issuer scope changes", async () => {
    const storage = new TransactionalMemoryStorage();
    let now = 100;
    const store = new DurableObjectReplayProtectionStore(storage, "https://provider.example", () => now);
    const input = { issuer: "https://provider.example", tokenId: "jti-one", expiresAt: 150 };
    expect(await store.consume(input)).toBe(true);
    now = 151;
    expect(await store.consume({ ...input, expiresAt: 250 })).toBe(true);
    await expect(store.consume({ ...input, issuer: "https://attacker.example" }))
      .rejects.toThrow("REPLAY_STORE_ISSUER_SCOPE_MISMATCH");
  });

  it("rejects expired or malformed entries before writing", async () => {
    const storage = new TransactionalMemoryStorage();
    const store = new DurableObjectReplayProtectionStore(storage, "https://provider.example", () => 100);
    await expect(store.consume({ issuer: "https://provider.example", tokenId: "jti", expiresAt: 100 }))
      .rejects.toThrow("INVALID_REPLAY_ENTRY");
  });
});
