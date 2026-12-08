import { describe, expect, it } from "vitest";
import { exportRawPublicKey, generateEphemeralEd25519KeyPair } from "@lockout/proof-core";
import { buildTenantVerificationKeys, registerTenantKey, revokeTenantKey, rotateTenantKey } from "./index.js";

describe("tenant key lifecycle", () => {
  it("rotates signing authority while retaining the previous public key for verification", async () => {
    const first = await generateEphemeralEd25519KeyPair();
    const second = await generateEphemeralEd25519KeyPair();
    const oldKey = registerTenantKey({
      tenantId: "tenant-a", keyId: "key-1", publicKeyHex: await exportRawPublicKey(first.publicKey),
      createdAt: "2026-12-08T10:00:00Z"
    });
    const newKey = registerTenantKey({
      tenantId: "tenant-a", keyId: "key-2", publicKeyHex: await exportRawPublicKey(second.publicKey),
      createdAt: "2026-12-08T11:00:00Z"
    });
    const rotation = rotateTenantKey(oldKey, newKey, "2026-12-08T11:01:00Z");
    expect(rotation.previous.status).toBe("verify_only");
    expect(rotation.active.status).toBe("active");
    const trusted = await buildTenantVerificationKeys("tenant-a", [rotation.previous, rotation.active]);
    expect(trusted.has("key-1")).toBe(true);
    expect(trusted.has("key-2")).toBe(true);
  });

  it("rejects cross-tenant rotation and removes revoked keys from verification trust", async () => {
    const first = await generateEphemeralEd25519KeyPair();
    const key = registerTenantKey({
      tenantId: "tenant-a", keyId: "key-1", publicKeyHex: await exportRawPublicKey(first.publicKey),
      createdAt: "2026-12-08T10:00:00Z"
    });
    const other = registerTenantKey({
      tenantId: "tenant-b", keyId: "key-2", publicKeyHex: await exportRawPublicKey(first.publicKey),
      createdAt: "2026-12-08T10:00:00Z"
    });
    expect(() => rotateTenantKey(key, other, "2026-12-08T11:00:00Z")).toThrow("KEY_TENANT_MISMATCH");
    const revoked = revokeTenantKey(key, "2026-12-08T12:00:00Z", "suspected compromise");
    expect((await buildTenantVerificationKeys("tenant-a", [revoked])).size).toBe(0);
    expect(() => revokeTenantKey(revoked, "2026-12-08T12:01:00Z", "again")).toThrow("KEY_ALREADY_REVOKED");
  });
});
