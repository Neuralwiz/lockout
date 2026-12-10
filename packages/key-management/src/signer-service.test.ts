import { describe, expect, it } from "vitest";
import { exportRawPublicKey, generateEphemeralEd25519KeyPair, signEvidenceHash, verifyEvidenceSignature, importRawPublicKey } from "@lockout/proof-core";
import { createSignerService, registerTenantKey, type SignerKeyRegistry } from "./index.js";

const hash = "ab".repeat(32);
const key = registerTenantKey({
  tenantId: "tenant-a",
  keyId: "tenant-a-key-1",
  publicKeyHex: "11".repeat(32),
  createdAt: "2026-12-08T10:00:00.000Z"
});

function request(path: string, value: unknown, authorization = "Bearer service-token"): Request {
  return new Request(`https://signer.test${path}`, {
    method: "POST",
    headers: { authorization, "content-type": "application/json" },
    body: JSON.stringify(value)
  });
}

describe("tenant signer service boundary", () => {
  it("requires service authentication before accessing tenant keys", async () => {
    let registryCalls = 0;
    const registry: SignerKeyRegistry = {
      getActiveKey: async () => { registryCalls += 1; return key; },
      getKey: async () => { registryCalls += 1; return key; }
    };
    const service = createSignerService({
      authorizeServiceRequest: async () => false,
      registry,
      custody: { sign: async () => "ab".repeat(64) }
    });
    const response = await service.fetch(request("/v1/active-key", { tenantId: "tenant-a" }));
    expect(response.status).toBe(401);
    expect(registryCalls).toBe(0);
  });

  it("returns active key metadata scoped to the requested tenant", async () => {
    const service = createSignerService({
      authorizeServiceRequest: async (req) => req.headers.get("authorization") === "Bearer service-token",
      registry: {
        getActiveKey: async (tenantId) => tenantId === key.tenantId ? key : null,
        getKey: async () => key
      },
      custody: { sign: async () => "ab".repeat(64) }
    });
    const response = await service.fetch(request("/v1/active-key", { tenantId: "tenant-a" }));
    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual({
      tenantId: "tenant-a", keyId: "tenant-a-key-1", algorithm: "Ed25519", status: "active"
    });
  });

  it("refuses a registry record that belongs to another tenant", async () => {
    const foreign = { ...key, tenantId: "tenant-b" };
    let custodyCalls = 0;
    const service = createSignerService({
      authorizeServiceRequest: async () => true,
      registry: {
        getActiveKey: async () => foreign,
        getKey: async () => foreign
      },
      custody: { sign: async () => { custodyCalls += 1; return "ab".repeat(64); } }
    });
    const response = await service.fetch(request("/v1/active-key", { tenantId: "tenant-a" }));
    expect(response.status).toBe(503);
    expect(custodyCalls).toBe(0);
  });

  it("signs only an active key and verifies custody output against that tenant's public key", async () => {
    const keyPair = await generateEphemeralEd25519KeyPair();
    const publicKeyHex = await exportRawPublicKey(keyPair.publicKey);
    const tenantKey = registerTenantKey({
      tenantId: "tenant-a", keyId: "tenant-a-key-1", publicKeyHex,
      createdAt: "2026-12-08T10:00:00.000Z"
    });
    const calls: unknown[] = [];
    const service = createSignerService({
      authorizeServiceRequest: async () => true,
      registry: {
        getActiveKey: async () => tenantKey,
        getKey: async (tenantId, keyId) => tenantId === tenantKey.tenantId && keyId === tenantKey.keyId ? tenantKey : null
      },
      custody: {
        sign: async (input) => {
          calls.push(input);
          return signEvidenceHash(input.hash, keyPair.privateKey);
        }
      }
    });
    const response = await service.fetch(request("/v1/sign", {
      tenantId: "tenant-a", keyId: "tenant-a-key-1", hash
    }));
    expect(response.status).toBe(200);
    const result = await response.json() as { tenantId: string; keyId: string; algorithm: string; signature: string };
    expect(result).toMatchObject({
      tenantId: "tenant-a", keyId: "tenant-a-key-1", algorithm: "Ed25519"
    });
    await expect(verifyEvidenceSignature(
      hash, result.signature, await importRawPublicKey(publicKeyHex)
    )).resolves.toBe(true);
    expect(calls).toEqual([{ tenantId: "tenant-a", keyId: "tenant-a-key-1", hash }]);
  });

  it("rejects a well-formed but cryptographically invalid custody signature", async () => {
    const keyPair = await generateEphemeralEd25519KeyPair();
    const tenantKey = registerTenantKey({
      tenantId: "tenant-a", keyId: "tenant-a-key-1",
      publicKeyHex: await exportRawPublicKey(keyPair.publicKey),
      createdAt: "2026-12-08T10:00:00.000Z"
    });
    const service = createSignerService({
      authorizeServiceRequest: async () => true,
      registry: {
        getActiveKey: async () => tenantKey,
        getKey: async () => tenantKey
      },
      custody: { sign: async () => "cd".repeat(64) }
    });
    const response = await service.fetch(request("/v1/sign", {
      tenantId: "tenant-a", keyId: "tenant-a-key-1", hash
    }));
    expect(response.status).toBe(503);
    await expect(response.json()).resolves.toEqual({ error: "SIGNER_UNAVAILABLE" });
  });

  it("rejects malformed hashes and never calls private-key custody", async () => {
    let custodyCalls = 0;
    const service = createSignerService({
      authorizeServiceRequest: async () => true,
      registry: {
        getActiveKey: async () => key,
        getKey: async () => key
      },
      custody: { sign: async () => { custodyCalls += 1; return "ab".repeat(64); } }
    });
    const response = await service.fetch(request("/v1/sign", {
      tenantId: "tenant-a", keyId: "tenant-a-key-1", hash: "not-a-hash"
    }));
    expect(response.status).toBe(400);
    expect(custodyCalls).toBe(0);
  });

  it("refuses verify-only keys for new signatures", async () => {
    const verifyOnly = { ...key, status: "verify_only" as const };
    let custodyCalls = 0;
    const service = createSignerService({
      authorizeServiceRequest: async () => true,
      registry: {
        getActiveKey: async () => null,
        getKey: async () => verifyOnly
      },
      custody: { sign: async () => { custodyCalls += 1; return "ab".repeat(64); } }
    });
    const response = await service.fetch(request("/v1/sign", {
      tenantId: "tenant-a", keyId: "tenant-a-key-1", hash
    }));
    expect(response.status).toBe(403);
    expect(custodyCalls).toBe(0);
  });
});
