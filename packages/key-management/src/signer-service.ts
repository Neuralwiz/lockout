import { importRawPublicKey, verifyEvidenceSignature } from "@lockout/proof-core";
import type { TenantKeyRecord } from "./index.js";

export interface SignerKeyRegistry {
  getActiveKey(tenantId: string): Promise<TenantKeyRecord | null>;
  getKey(tenantId: string, keyId: string): Promise<TenantKeyRecord | null>;
}

export interface TenantPrivateKeyCustody {
  /** The implementation must resolve a tenant-bound, non-exportable private key. */
  sign(input: { tenantId: string; keyId: string; hash: string }): Promise<string>;
}

export interface SignerServiceDependencies {
  authorizeServiceRequest(request: Request): Promise<boolean>;
  registry: SignerKeyRegistry;
  custody: TenantPrivateKeyCustody;
}

const HASH = /^[0-9a-f]{64}$/;
const SIGNATURE = /^(?:[0-9a-f]{2}){64}$/i;
const MAX_BODY_BYTES = 4096;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff"
    }
  });
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function boundedText(value: unknown, field: string): string {
  if (typeof value !== "string" || value.trim().length === 0 || value.length > 256) {
    throw new TypeError(`INVALID_${field.toUpperCase()}`);
  }
  return value;
}

async function body(request: Request): Promise<Record<string, unknown>> {
  if (!request.headers.get("content-type")?.toLowerCase().includes("application/json")) {
    throw new TypeError("JSON_CONTENT_TYPE_REQUIRED");
  }
  const declared = Number(request.headers.get("content-length") ?? "0");
  if (declared > MAX_BODY_BYTES) throw new RangeError("REQUEST_TOO_LARGE");
  const raw = await request.text();
  if (new TextEncoder().encode(raw).byteLength > MAX_BODY_BYTES) throw new RangeError("REQUEST_TOO_LARGE");
  let value: unknown;
  try { value = JSON.parse(raw); } catch { throw new TypeError("INVALID_JSON"); }
  if (!isObject(value)) throw new TypeError("JSON_OBJECT_REQUIRED");
  return value;
}

function validKeyRecord(record: TenantKeyRecord, tenantId: string): void {
  if (record.tenantId !== tenantId || record.algorithm !== "Ed25519"
    || !record.keyId || !/^(?:[0-9a-f]{2}){32}$/i.test(record.publicKeyHex)) {
    throw new Error("INVALID_KEY_REGISTRY_RECORD");
  }
}

export function createSignerService(dependencies: SignerServiceDependencies): {
  fetch(request: Request): Promise<Response>;
} {
  return {
    async fetch(request: Request): Promise<Response> {
      const url = new URL(request.url);
      if (request.method !== "POST"
        || (url.pathname !== "/v1/active-key" && url.pathname !== "/v1/sign")) {
        return json({ error: "NOT_FOUND" }, 404);
      }

      try {
        if (!await dependencies.authorizeServiceRequest(request)) {
          return json({ error: "UNAUTHENTICATED_SERVICE" }, 401);
        }

        const input = await body(request);
        const tenantId = boundedText(input.tenantId, "tenant_id");

        if (url.pathname === "/v1/active-key") {
          const key = await dependencies.registry.getActiveKey(tenantId);
          if (!key) return json({ error: "ACTIVE_KEY_NOT_FOUND" }, 404);
          validKeyRecord(key, tenantId);
          if (key.status !== "active") return json({ error: "ACTIVE_KEY_NOT_FOUND" }, 404);
          return json({
            tenantId: key.tenantId,
            keyId: key.keyId,
            algorithm: key.algorithm,
            status: key.status
          });
        }

        const keyId = boundedText(input.keyId, "key_id");
        if (typeof input.hash !== "string" || !HASH.test(input.hash)) {
          return json({ error: "INVALID_SIGNING_HASH" }, 400);
        }
        const key = await dependencies.registry.getKey(tenantId, keyId);
        if (!key) return json({ error: "KEY_NOT_FOUND" }, 404);
        validKeyRecord(key, tenantId);
        if (key.keyId !== keyId || key.status !== "active") {
          return json({ error: "KEY_NOT_ACTIVE" }, 403);
        }
        const signature = await dependencies.custody.sign({ tenantId, keyId, hash: input.hash });
        if (typeof signature !== "string" || !SIGNATURE.test(signature)) {
          throw new Error("INVALID_CUSTODY_SIGNATURE");
        }
        // Verify custody output against the tenant-scoped registry public key
        // before allowing the edge Worker to append it to the evidence stream.
        const publicKey = await importRawPublicKey(key.publicKeyHex);
        if (!await verifyEvidenceSignature(input.hash, signature, publicKey)) {
          throw new Error("CUSTODY_SIGNATURE_VERIFICATION_FAILED");
        }
        return json({
          tenantId: key.tenantId,
          keyId: key.keyId,
          algorithm: key.algorithm,
          signature: signature.toLowerCase()
        });
      } catch (error) {
        if (error instanceof TypeError || error instanceof RangeError) {
          return json({ error: error.message }, error.message === "REQUEST_TOO_LARGE" ? 413 : 400);
        }
        return json({ error: "SIGNER_UNAVAILABLE" }, 503);
      }
    }
  };
}
