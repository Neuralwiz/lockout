import { registerTenantKey, type TenantKeyRecord } from "./index.js";

export interface KeyAdminPrincipal {
  readonly tenantId: string;
  readonly actorId: string;
}
export interface KeyAdminRepository {
  getActive(tenantId: string): Promise<TenantKeyRecord | null>;
  get(tenantId: string, keyId: string): Promise<TenantKeyRecord | null>;
  register(record: TenantKeyRecord, actorId: string): Promise<boolean>;
  rotate(input: { tenantId: string; currentKeyId: string; next: TenantKeyRecord; changedAt: string; actorId: string }): Promise<boolean>;
  revoke(input: { tenantId: string; keyId: string; revokedAt: string; reason: string; actorId: string }): Promise<boolean>;
}
export interface KeyCustodyAdmin {
  createKey(tenantId: string): Promise<{ tenantId: string; keyId: string; algorithm: string; publicKeyHex: string }>;
  revokeKey(tenantId: string, keyId: string): Promise<void>;
}
export interface KeyAdminDependencies {
  authenticateAdmin(request: Request): Promise<KeyAdminPrincipal | null>;
  repository: KeyAdminRepository;
  custody: KeyCustodyAdmin;
  now?: () => Date;
}
function json(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff" }
  });
}
function error(error: unknown): Response {
  if (error instanceof TypeError || error instanceof RangeError) return json({ error: error.message }, 400);
  if (error instanceof Error && error.message === "UNAUTHENTICATED") return json({ error: error.message }, 401);
  if (error instanceof Error && error.message === "NOT_FOUND") return json({ error: error.message }, 404);
  if (error instanceof Error && error.message === "KEY_CONFLICT") return json({ error: error.message }, 409);
  return json({ error: "KEY_SERVICE_UNAVAILABLE" }, 503);
}
function requiredText(value: unknown, field: string, max = 256): string {
  if (typeof value !== "string" || !value.trim() || value.length > max) throw new TypeError(`INVALID_${field.toUpperCase()}`);
  return value;
}
async function body(request: Request): Promise<Record<string, unknown>> {
  if (!request.headers.get("content-type")?.toLowerCase().includes("application/json")) throw new TypeError("JSON_CONTENT_TYPE_REQUIRED");
  const raw = await request.text();
  if (new TextEncoder().encode(raw).byteLength > 4096) throw new RangeError("REQUEST_TOO_LARGE");
  let value: unknown;
  try { value = JSON.parse(raw); } catch { throw new TypeError("INVALID_JSON"); }
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new TypeError("JSON_OBJECT_REQUIRED");
  return value as Record<string, unknown>;
}
async function createCustodiedKey(custody: KeyCustodyAdmin, tenantId: string, now: Date): Promise<TenantKeyRecord> {
  const created = await custody.createKey(tenantId);
  if (created.tenantId !== tenantId || created.algorithm !== "Ed25519") throw new Error("INVALID_CUSTODY_KEY_RESPONSE");
  return registerTenantKey({
    tenantId, keyId: requiredText(created.keyId, "custody_key_id"),
    publicKeyHex: requiredText(created.publicKeyHex, "custody_public_key", 64),
    createdAt: now.toISOString()
  });
}

/**
 * Authenticated orchestration between non-exportable key custody and the
 * tenant's atomic public-key registry. A failed registry commit triggers
 * best-effort destruction of the newly-created, not-yet-active custody key.
 */
export function createKeyAdminService(dependencies: KeyAdminDependencies): { fetch(request: Request): Promise<Response> } {
  const now = dependencies.now ?? (() => new Date());
  return {
    async fetch(request: Request): Promise<Response> {
      try {
        if (request.method !== "POST") return json({ error: "NOT_FOUND" }, 404);
        const principal = await dependencies.authenticateAdmin(request);
        if (!principal || !principal.tenantId.trim() || !principal.actorId.trim()) throw new Error("UNAUTHENTICATED");
        const url = new URL(request.url);
        if (url.pathname === "/v1/keys") {
          await body(request);
          if (await dependencies.repository.getActive(principal.tenantId)) throw new Error("KEY_CONFLICT");
          const key = await createCustodiedKey(dependencies.custody, principal.tenantId, now());
          let registered = false;
          try {
            registered = await dependencies.repository.register(key, principal.actorId);
          } finally {
            if (!registered) await dependencies.custody.revokeKey(principal.tenantId, key.keyId);
          }
          if (!registered) throw new Error("KEY_CONFLICT");
          return json({ keyId: key.keyId, algorithm: key.algorithm, status: key.status, publicKeyFingerprintOnly: true }, 201);
        }
        const match = url.pathname.match(/^\/v1\/keys\/([^/]+)\/(rotate|revoke)$/);
        if (!match) return json({ error: "NOT_FOUND" }, 404);
        const keyId = requiredText(decodeURIComponent(match[1] ?? ""), "key_id");
        const input = await body(request);
        if (match[2] === "rotate") {
          const active = await dependencies.repository.getActive(principal.tenantId);
          if (!active || active.keyId !== keyId) throw new Error("KEY_CONFLICT");
          const next = await createCustodiedKey(dependencies.custody, principal.tenantId, now());
          let rotated = false;
          try {
            rotated = await dependencies.repository.rotate({
              tenantId: principal.tenantId, currentKeyId: keyId, next,
              changedAt: now().toISOString(), actorId: principal.actorId
            });
          } finally {
            if (!rotated) await dependencies.custody.revokeKey(principal.tenantId, next.keyId);
          }
          if (!rotated) throw new Error("KEY_CONFLICT");
          return json({ previousKeyId: keyId, activeKeyId: next.keyId, previousStatus: "verify_only", status: "active" });
        }
        const reason = requiredText(input.reason, "revocation_reason", 512);
        const existing = await dependencies.repository.get(principal.tenantId, keyId);
        if (!existing) throw new Error("NOT_FOUND");
        if (existing.status !== "revoked" && !await dependencies.repository.revoke({
          tenantId: principal.tenantId, keyId, revokedAt: now().toISOString(), reason, actorId: principal.actorId
        })) throw new Error("KEY_CONFLICT");
        // Registry revocation happens first: the signer will fail closed immediately.
        // Custody revocation is idempotent and can safely be retried after an outage.
        await dependencies.custody.revokeKey(principal.tenantId, keyId);
        return json({ keyId, status: "revoked" });
      } catch (cause) {
        return error(cause);
      }
    }
  };
}
