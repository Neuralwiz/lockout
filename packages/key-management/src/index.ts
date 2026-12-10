import { importRawPublicKey } from "@lockout/proof-core";

export type TenantKeyStatus = "active" | "verify_only" | "revoked";
export interface TenantKeyRecord {
  readonly tenantId: string;
  readonly keyId: string;
  readonly algorithm: "Ed25519";
  readonly publicKeyHex: string;
  readonly status: TenantKeyStatus;
  readonly createdAt: string;
  readonly statusChangedAt: string;
  readonly revokedAt: string | null;
  readonly revocationReason: string | null;
}

function timestamp(value: string): string {
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) throw new TypeError("Key lifecycle timestamp is invalid");
  return date.toISOString();
}
function assertScope(tenantId: string, keyId: string): void {
  if (!tenantId.trim() || !keyId.trim() || tenantId.length > 256 || keyId.length > 256) {
    throw new TypeError("Tenant and key identifiers must be non-empty and bounded");
  }
}

/**
 * Pure key lifecycle transitions. Persistence, authorization, private-key custody,
 * atomic activation and audit-event writing belong to the production key service.
 */
export function registerTenantKey(input: {
  tenantId: string; keyId: string; publicKeyHex: string; createdAt: string;
}): TenantKeyRecord {
  assertScope(input.tenantId, input.keyId);
  if (!/^(?:[0-9a-f]{2}){32}$/i.test(input.publicKeyHex)) throw new TypeError("Ed25519 public key must be 32 bytes");
  const createdAt = timestamp(input.createdAt);
  return Object.freeze({
    tenantId: input.tenantId, keyId: input.keyId, algorithm: "Ed25519",
    publicKeyHex: input.publicKeyHex.toLowerCase(), status: "active",
    createdAt, statusChangedAt: createdAt, revokedAt: null, revocationReason: null
  });
}

export function rotateTenantKey(
  current: TenantKeyRecord,
  next: TenantKeyRecord,
  changedAt: string
): { readonly previous: TenantKeyRecord; readonly active: TenantKeyRecord } {
  if (current.tenantId !== next.tenantId) throw new Error("KEY_TENANT_MISMATCH");
  if (current.status !== "active" || next.status !== "active") throw new Error("KEY_ROTATION_REQUIRES_ACTIVE_KEYS");
  if (current.keyId === next.keyId) throw new Error("KEY_ROTATION_REQUIRES_NEW_KEY_ID");
  const at = timestamp(changedAt);
  return {
    previous: Object.freeze({ ...current, status: "verify_only", statusChangedAt: at }),
    active: Object.freeze({ ...next, statusChangedAt: at })
  };
}

export function revokeTenantKey(
  key: TenantKeyRecord, revokedAt: string, reason: string
): TenantKeyRecord {
  if (key.status === "revoked") throw new Error("KEY_ALREADY_REVOKED");
  if (!reason.trim() || reason.length > 512) throw new TypeError("Key revocation reason is required and bounded");
  const at = timestamp(revokedAt);
  return Object.freeze({
    ...key, status: "revoked", statusChangedAt: at, revokedAt: at, revocationReason: reason
  });
}

/** Only non-revoked keys are trusted for historical signature verification. */
export async function buildTenantVerificationKeys(
  tenantId: string,
  records: readonly TenantKeyRecord[]
): Promise<ReadonlyMap<string, CryptoKey>> {
  const selected = records.filter((record) => record.tenantId === tenantId && record.status !== "revoked");
  const result = new Map<string, CryptoKey>();
  for (const record of selected) {
    if (result.has(record.keyId)) throw new Error("DUPLICATE_TENANT_KEY_ID");
    result.set(record.keyId, await importRawPublicKey(record.publicKeyHex));
  }
  return result;
}

export * from "./key-admin-service.js";
export * from "./signer-service.js";
export * from "./durable-registry.js";
