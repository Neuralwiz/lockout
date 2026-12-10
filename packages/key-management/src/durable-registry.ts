import { canonicalize, sha256, type JsonValue } from "@lockout/proof-core";
import {
  registerTenantKey, revokeTenantKey, rotateTenantKey,
  type TenantKeyRecord
} from "./index.js";
import type { SignerKeyRegistry } from "./signer-service.js";

interface TransactionLike {
  get<T>(key: string): Promise<T | undefined>;
  put<T>(key: string, value: T): Promise<void>;
}
export interface KeyDurableStorage {
  get<T>(key: string): Promise<T | undefined>;
  transaction<T>(closure: (transaction: TransactionLike) => Promise<T>): Promise<T>;
}
export interface KeyAuditEvent {
  readonly sequence: number;
  readonly tenantId: string;
  readonly action: "key.registered" | "key.rotated" | "key.revoked";
  readonly keyId: string;
  readonly previousKeyId: string | null;
  readonly actorId: string;
  readonly occurredAt: string;
  readonly publicKeyFingerprint: string;
  readonly reasonFingerprint: string | null;
  readonly previousHash: string | null;
  readonly hash: string;
}
interface AuditHead { readonly sequence: number; readonly hash: string; }

function jsonValue(value: unknown): JsonValue {
  return JSON.parse(JSON.stringify(value)) as JsonValue;
}
function assertTenant(record: TenantKeyRecord, tenantId: string): void {
  if (record.tenantId !== tenantId) throw new Error("KEY_TENANT_SCOPE_MISMATCH");
}
function keyRecordKey(keyId: string): string { return `key:record:${keyId}`; }
async function fingerprint(publicKeyHex: string): Promise<string> {
  return sha256(new TextEncoder().encode(
    `LOCKOUT:KEY-FINGERPRINT:V1${String.fromCharCode(0)}${publicKeyHex.toLowerCase()}`
  ));
}
async function appendAudit(
  tx: TransactionLike,
  input: Omit<KeyAuditEvent, "sequence" | "previousHash" | "hash" | "reasonFingerprint"> & { reasonFingerprint?: string | null }
): Promise<KeyAuditEvent> {
  const head = await tx.get<AuditHead>("key:audit:head");
  const sequence = (head?.sequence ?? 0) + 1;
  const previousHash = head?.hash ?? null;
  const body = { sequence, ...input, reasonFingerprint: input.reasonFingerprint ?? null, previousHash };
  const hash = await sha256(new TextEncoder().encode(
    `LOCKOUT:KEY-AUDIT:V1${String.fromCharCode(0)}${canonicalize(jsonValue(body))}`
  ));
  const event: KeyAuditEvent = Object.freeze({ ...body, hash });
  await tx.put(`key:audit:event:${sequence.toString().padStart(16, "0")}`, event);
  await tx.put("key:audit:head", { sequence, hash } satisfies AuditHead);
  return event;
}

/**
 * Tenant-scoped durable key metadata registry. Only public key metadata is
 * persisted here; private key material remains inside the custody provider.
 */
export class DurableTenantKeyRegistry implements SignerKeyRegistry {
  constructor(private readonly storage: KeyDurableStorage, private readonly boundTenantId: string) {
    if (!boundTenantId.trim()) throw new TypeError("Key registry tenant scope is required");
  }
  private assertScope(tenantId: string): void {
    if (tenantId !== this.boundTenantId) throw new Error("KEY_TENANT_SCOPE_MISMATCH");
  }

  async getActiveKey(tenantId: string): Promise<TenantKeyRecord | null> {
    this.assertScope(tenantId);
    const keyId = await this.storage.get<string>("key:active");
    if (!keyId) return null;
    const record = await this.storage.get<TenantKeyRecord>(keyRecordKey(keyId));
    if (!record || record.tenantId !== tenantId || record.keyId !== keyId || record.status !== "active") {
      throw new Error("KEY_REGISTRY_ACTIVE_POINTER_INVALID");
    }
    return record;
  }

  async getKey(tenantId: string, keyId: string): Promise<TenantKeyRecord | null> {
    this.assertScope(tenantId);
    const record = await this.storage.get<TenantKeyRecord>(keyRecordKey(keyId));
    if (!record) return null;
    assertTenant(record, tenantId);
    if (record.keyId !== keyId) throw new Error("KEY_REGISTRY_RECORD_INVALID");
    return record;
  }

  async register(record: TenantKeyRecord, actorId: string): Promise<boolean> {
    this.assertScope(record.tenantId);
    if (!actorId.trim() || actorId.length > 256) throw new TypeError("Key registry actor is required");
    if (record.status !== "active") throw new Error("INITIAL_KEY_MUST_BE_ACTIVE");
    const validated = registerTenantKey({
      tenantId: record.tenantId, keyId: record.keyId,
      publicKeyHex: record.publicKeyHex, createdAt: record.createdAt
    });
    return this.storage.transaction(async (tx) => {
      if (await tx.get<TenantKeyRecord>(keyRecordKey(validated.keyId))) return false;
      if (await tx.get<string>("key:active")) return false;
      await tx.put(keyRecordKey(validated.keyId), validated);
      await tx.put("key:active", validated.keyId);
      await appendAudit(tx, {
        tenantId: validated.tenantId, action: "key.registered", keyId: validated.keyId,
        previousKeyId: null, actorId, occurredAt: validated.createdAt,
        publicKeyFingerprint: await fingerprint(validated.publicKeyHex)
      });
      return true;
    });
  }

  async rotate(input: {
    tenantId: string; currentKeyId: string; next: TenantKeyRecord;
    changedAt: string; actorId: string;
  }): Promise<boolean> {
    this.assertScope(input.tenantId);
    assertTenant(input.next, input.tenantId);
    if (!input.actorId.trim() || input.actorId.length > 256) throw new TypeError("Key registry actor is required");
    const validatedNext = registerTenantKey({
      tenantId: input.next.tenantId, keyId: input.next.keyId,
      publicKeyHex: input.next.publicKeyHex, createdAt: input.next.createdAt
    });
    return this.storage.transaction(async (tx) => {
      const activeId = await tx.get<string>("key:active");
      if (activeId !== input.currentKeyId) return false;
      const current = await tx.get<TenantKeyRecord>(keyRecordKey(input.currentKeyId));
      if (!current || current.status !== "active") return false;
      if (current.tenantId !== input.tenantId || current.keyId !== input.currentKeyId) {
        throw new Error("KEY_REGISTRY_RECORD_INVALID");
      }
      if (await tx.get<TenantKeyRecord>(keyRecordKey(validatedNext.keyId))) return false;
      const rotated = rotateTenantKey(current, validatedNext, input.changedAt);
      await tx.put(keyRecordKey(input.currentKeyId), rotated.previous);
      await tx.put(keyRecordKey(validatedNext.keyId), rotated.active);
      await tx.put("key:active", validatedNext.keyId);
      await appendAudit(tx, {
        tenantId: input.tenantId, action: "key.rotated", keyId: validatedNext.keyId,
        previousKeyId: input.currentKeyId, actorId: input.actorId,
        occurredAt: input.changedAt,
        publicKeyFingerprint: await fingerprint(validatedNext.publicKeyHex)
      });
      return true;
    });
  }

  async revoke(input: {
    tenantId: string; keyId: string; revokedAt: string; reason: string; actorId: string;
  }): Promise<boolean> {
    this.assertScope(input.tenantId);
    if (!input.actorId.trim() || input.actorId.length > 256) throw new TypeError("Key registry actor is required");
    return this.storage.transaction(async (tx) => {
      const current = await tx.get<TenantKeyRecord>(keyRecordKey(input.keyId));
      if (!current) return false;
      assertTenant(current, input.tenantId);
      if (current.status === "revoked") return false;
      const revoked = revokeTenantKey(current, input.revokedAt, input.reason);
      await tx.put(keyRecordKey(input.keyId), revoked);
      const activeId = await tx.get<string>("key:active");
      if (activeId === input.keyId) await tx.put("key:active", null);
      await appendAudit(tx, {
        tenantId: input.tenantId, action: "key.revoked", keyId: input.keyId,
        previousKeyId: null, actorId: input.actorId, occurredAt: input.revokedAt,
        publicKeyFingerprint: await fingerprint(current.publicKeyHex),
        reasonFingerprint: await sha256(new TextEncoder().encode(
          `LOCKOUT:KEY-REVOCATION-REASON:V1${String.fromCharCode(0)}${input.reason}`
        ))
      });
      return true;
    });
  }

  async listAudit(tenantId: string): Promise<KeyAuditEvent[]> {
    this.assertScope(tenantId);
    const head = await this.storage.get<AuditHead>("key:audit:head");
    const events: KeyAuditEvent[] = [];
    for (let sequence = 1; sequence <= (head?.sequence ?? 0); sequence += 1) {
      const event = await this.storage.get<KeyAuditEvent>(
        `key:audit:event:${sequence.toString().padStart(16, "0")}`
      );
      if (!event || event.tenantId !== tenantId || event.sequence !== sequence
        || event.previousHash !== (events.at(-1)?.hash ?? null)) {
        throw new Error("KEY_AUDIT_CHAIN_INVALID");
      }
      const { hash, ...body } = event;
      const expected = await sha256(new TextEncoder().encode(
        `LOCKOUT:KEY-AUDIT:V1${String.fromCharCode(0)}${canonicalize(jsonValue(body))}`
      ));
      if (hash !== expected) throw new Error("KEY_AUDIT_HASH_MISMATCH");
      events.push(event);
    }
    return events;
  }
}
