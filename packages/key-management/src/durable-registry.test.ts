import { describe, expect, it } from "vitest";
import {
  DurableTenantKeyRegistry, registerTenantKey,
  type KeyDurableStorage
} from "./index.js";

class MemoryDurableStorage implements KeyDurableStorage {
  private values = new Map<string, unknown>();
  async get<T>(key: string): Promise<T | undefined> { return this.values.get(key) as T | undefined; }
  async transaction<T>(closure: (tx: {
    get<U>(key: string): Promise<U | undefined>;
    put<U>(key: string, value: U): Promise<void>;
  }) => Promise<T>): Promise<T> {
    const staged = new Map(this.values);
    const tx = {
      get: async <U>(key: string) => staged.get(key) as U | undefined,
      put: async <U>(key: string, value: U) => { staged.set(key, structuredClone(value)); }
    };
    const result = await closure(tx);
    this.values = staged;
    return result;
  }
  corrupt(key: string, value: unknown): void { this.values.set(key, value); }
}

function key(keyId: string, hex: string) {
  return registerTenantKey({
    tenantId: "tenant-a", keyId, publicKeyHex: hex.repeat(32),
    createdAt: "2026-12-08T10:00:00.000Z"
  });
}

describe("durable tenant key registry", () => {
  it("persists one active key and records registration in its audit chain", async () => {
    const storage = new MemoryDurableStorage();
    const registry = new DurableTenantKeyRegistry(storage, "tenant-a");
    const first = key("key-1", "11");
    expect(await registry.register(first, "security-admin")).toBe(true);
    expect(await registry.register(key("key-duplicate", "22"), "security-admin")).toBe(false);
    expect(await registry.getActiveKey("tenant-a")).toMatchObject({ keyId: "key-1", status: "active" });
    await expect(registry.listAudit("tenant-a")).resolves.toMatchObject([
      { sequence: 1, action: "key.registered", actorId: "security-admin", keyId: "key-1" }
    ]);
  });

  it("rejects malformed public key records at the durable boundary", async () => {
    const storage = new MemoryDurableStorage();
    const registry = new DurableTenantKeyRegistry(storage, "tenant-a");
    await expect(registry.register({
      ...key("bad-key", "11"),
      publicKeyHex: "11".repeat(31)
    }, "security-admin")).rejects.toThrow("Ed25519 public key must be 32 bytes");
    expect(await registry.getActiveKey("tenant-a")).toBeNull();
    expect(await registry.listAudit("tenant-a")).toEqual([]);
  });

  it("rotates active key and retains the previous public key as verify-only atomically", async () => {
    const storage = new MemoryDurableStorage();
    const registry = new DurableTenantKeyRegistry(storage, "tenant-a");
    const first = key("key-1", "11");
    const next = key("key-2", "22");
    await registry.register(first, "security-admin");
    expect(await registry.rotate({
      tenantId: "tenant-a", currentKeyId: "key-1", next,
      changedAt: "2026-12-08T11:00:00.000Z", actorId: "key-rotator"
    })).toBe(true);
    expect(await registry.getActiveKey("tenant-a")).toMatchObject({ keyId: "key-2", status: "active" });
    expect(await registry.getKey("tenant-a", "key-1")).toMatchObject({ status: "verify_only" });
    await expect(registry.listAudit("tenant-a")).resolves.toMatchObject([
      { action: "key.registered" },
      { action: "key.rotated", keyId: "key-2", previousKeyId: "key-1", actorId: "key-rotator" }
    ]);
  });

  it("refuses stale rotation and clears active pointer when the active key is revoked", async () => {
    const storage = new MemoryDurableStorage();
    const registry = new DurableTenantKeyRegistry(storage, "tenant-a");
    await registry.register(key("key-1", "11"), "security-admin");
    expect(await registry.rotate({
      tenantId: "tenant-a", currentKeyId: "stale-key", next: key("key-2", "22"),
      changedAt: "2026-12-08T11:00:00.000Z", actorId: "key-rotator"
    })).toBe(false);
    expect(await registry.revoke({
      tenantId: "tenant-a", keyId: "key-1", revokedAt: "2026-12-08T12:00:00.000Z",
      reason: "Suspected compromise", actorId: "security-admin"
    })).toBe(true);
    expect(await registry.getActiveKey("tenant-a")).toBeNull();
    expect(await registry.getKey("tenant-a", "key-1")).toMatchObject({ status: "revoked" });
    const audit = await registry.listAudit("tenant-a");
    expect(audit[1]).toMatchObject({ action: "key.revoked", actorId: "security-admin" });
    expect(audit[1]?.reasonFingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(audit)).not.toContain("Suspected compromise");
  });

  it("rejects cross-tenant access and detects audit tampering", async () => {
    const storage = new MemoryDurableStorage();
    const registry = new DurableTenantKeyRegistry(storage, "tenant-a");
    await registry.register(key("key-1", "11"), "security-admin");
    await expect(registry.getActiveKey("tenant-b")).rejects.toThrow("KEY_TENANT_SCOPE_MISMATCH");
    const event = (await registry.listAudit("tenant-a"))[0]!;
    storage.corrupt("key:audit:event:0000000000000001", { ...event, actorId: "attacker" });
    await expect(registry.listAudit("tenant-a")).rejects.toThrow("KEY_AUDIT_HASH_MISMATCH");
  });
});
