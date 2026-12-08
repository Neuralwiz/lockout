import { describe, expect, it } from "vitest";
import { createKeyAdminService } from "./key-admin-service.js";
import type { TenantKeyRecord } from "./index.js";

function fixture() {
  const keys = new Map<string, TenantKeyRecord>();
  let active: string | null = null;
  let created = 0;
  const revoked: string[] = [];
  let custodyRevokeFailure = false;
  const repository = {
    getActive: async () => active ? keys.get(active) ?? null : null,
    get: async (_tenant: string, keyId: string) => keys.get(keyId) ?? null,
    register: async (record: TenantKeyRecord) => {
      if (active || keys.has(record.keyId)) return false;
      keys.set(record.keyId, record); active = record.keyId; return true;
    },
    rotate: async (input: { currentKeyId: string; next: TenantKeyRecord }) => {
      if (active !== input.currentKeyId || keys.has(input.next.keyId)) return false;
      const previous = keys.get(input.currentKeyId)!;
      keys.set(input.currentKeyId, { ...previous, status: "verify_only" });
      keys.set(input.next.keyId, input.next); active = input.next.keyId; return true;
    },
    revoke: async (input: { keyId: string; revokedAt: string; reason: string }) => {
      const current = keys.get(input.keyId);
      if (!current) return false;
      keys.set(input.keyId, { ...current, status: "revoked", revokedAt: input.revokedAt, revocationReason: input.reason });
      if (active === input.keyId) active = null;
      return true;
    }
  };
  const custody = {
    createKey: async (tenantId: string, _idempotencyKey: string) => {
      created += 1;
      return { tenantId, keyId: `custody-key-${created}`, algorithm: "Ed25519", publicKeyHex: "11".repeat(32) };
    },
    revokeKey: async (_tenant: string, keyId: string) => {
      if (custodyRevokeFailure) throw new Error("custody unavailable");
      revoked.push(keyId);
    }
  };
  const service = createKeyAdminService({
    authenticateAdmin: async (request) => request.headers.get("authorization") === "Bearer key-admin"
      ? { tenantId: "tenant-a", actorId: "operator-1" } : null,
    repository, custody, now: () => new Date("2026-12-08T12:00:00.000Z")
  });
  const call = (path: string, body: unknown = { idempotencyKey: "key-op-1" }, authorization = "Bearer key-admin") => service.fetch(new Request(`https://lockout.test${path}`, {
    method: "POST", headers: { authorization, "content-type": "application/json" },
    body: JSON.stringify(body)
  }));
  return { call, keys, revoked, repository, setCustodyRevokeFailure: (value: boolean) => { custodyRevokeFailure = value; } };
}

describe("authenticated key custody lifecycle orchestration", () => {
  it("creates the key in custody before atomically registering its public key", async () => {
    const f = fixture();
    const response = await f.call("/v1/keys");
    expect(response.status).toBe(201);
    await expect(response.json()).resolves.toMatchObject({ keyId: "custody-key-1", algorithm: "Ed25519", status: "active" });
    expect(f.keys.get("custody-key-1")?.publicKeyHex).toBe("11".repeat(32));
    expect(f.revoked).toEqual([]);
  });

  it("rotates by creating custody key first and atomically switching active metadata", async () => {
    const f = fixture();
    await f.call("/v1/keys");
    const response = await f.call("/v1/keys/custody-key-1/rotate", { idempotencyKey: "key-op-2" });
    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toMatchObject({ previousKeyId: "custody-key-1", activeKeyId: "custody-key-2" });
    expect(f.keys.get("custody-key-1")?.status).toBe("verify_only");
    expect(f.keys.get("custody-key-2")?.status).toBe("active");
    expect(f.revoked).toEqual([]);
  });

  it("revokes registry trust before custody and supports safe retry after custody outage", async () => {
    const f = fixture();
    await f.call("/v1/keys");
    f.setCustodyRevokeFailure(true);
    const firstAttempt = await f.call("/v1/keys/custody-key-1/revoke", { reason: "suspected compromise" });
    expect(firstAttempt.status).toBe(503);
    expect(f.keys.get("custody-key-1")?.status).toBe("revoked");
    f.setCustodyRevokeFailure(false);
    const retry = await f.call("/v1/keys/custody-key-1/revoke", { reason: "suspected compromise" });
    expect(retry.status).toBe(200);
    expect(f.revoked).toEqual(["custody-key-1"]);
  });

  it("rejects callers without an authenticated key administrator", async () => {
    const f = fixture();
    const denied = await f.call("/v1/keys", {}, "");
    expect(denied.status).toBe(401);
  });
});
