import {
  approvePolicyRelease,
  createPolicyDraft,
  publishPolicyRelease,
  retirePolicyRelease
} from "./lifecycle.js";
import type { PolicyDocument } from "./types.js";
import type { PolicyRelease, PolicyReleaseStatus } from "./lifecycle.js";

export interface PolicyAdminPrincipal {
  readonly tenantId: string;
  readonly actorId: string;
}

export interface PolicyReleaseRepository {
  create(release: PolicyRelease): Promise<boolean>;
  get(tenantId: string, releaseId: string): Promise<PolicyRelease | null>;
  getPublished(tenantId: string, policyId: string): Promise<PolicyRelease | null>;
  /** Must be an atomic compare-and-swap on tenant, release id and expected status. */
  transition(
    tenantId: string,
    releaseId: string,
    expectedStatus: PolicyReleaseStatus,
    next: PolicyRelease,
    actorId: string
  ): Promise<boolean>;
}

export interface PolicyServiceDependencies {
  authenticateAdmin(request: Request): Promise<PolicyAdminPrincipal | null>;
  authorizeRuntimeService(request: Request, tenantId: string): Promise<boolean>;
  repository: PolicyReleaseRepository;
  now?: () => Date;
}

const MAX_BODY_BYTES = 64 * 1024;

function json(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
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
function requiredText(value: unknown, field: string, max = 256): string {
  if (typeof value !== "string" || value.trim().length === 0 || value.length > max) {
    throw new TypeError(`INVALID_${field.toUpperCase()}`);
  }
  return value;
}
async function readBody(request: Request): Promise<Record<string, unknown>> {
  if (!request.headers.get("content-type")?.toLowerCase().includes("application/json")) {
    throw new TypeError("JSON_CONTENT_TYPE_REQUIRED");
  }
  const raw = await request.text();
  if (new TextEncoder().encode(raw).byteLength > MAX_BODY_BYTES) throw new RangeError("REQUEST_TOO_LARGE");
  let value: unknown;
  try { value = JSON.parse(raw); } catch { throw new TypeError("INVALID_JSON"); }
  if (!isObject(value)) throw new TypeError("JSON_OBJECT_REQUIRED");
  return value;
}
function errorResponse(error: unknown): Response {
  if (error instanceof TypeError || error instanceof RangeError) {
    return json({ error: error.message }, error.message === "REQUEST_TOO_LARGE" ? 413 : 400);
  }
  if (error instanceof Error && error.message === "UNAUTHENTICATED") {
    return json({ error: error.message }, 401);
  }
  if (error instanceof Error && error.message === "NOT_FOUND") {
    return json({ error: error.message }, 404);
  }
  if (error instanceof Error && error.message === "RELEASE_CONFLICT") {
    return json({ error: error.message }, 409);
  }
  return json({ error: "POLICY_SERVICE_UNAVAILABLE" }, 503);
}

export function createPolicyService(dependencies: PolicyServiceDependencies): {
  fetch(request: Request): Promise<Response>;
} {
  const now = dependencies.now ?? (() => new Date());

  return {
    async fetch(request: Request): Promise<Response> {
      const url = new URL(request.url);
      if (request.method !== "POST") return json({ error: "NOT_FOUND" }, 404);

      try {
        if (url.pathname === "/v1/published-policy") {
          const input = await readBody(request);
          const tenantId = requiredText(input.tenantId, "tenant_id");
          const policyId = requiredText(input.policyId, "policy_id");
          if (!await dependencies.authorizeRuntimeService(request, tenantId)) {
            return json({ error: "UNAUTHENTICATED_SERVICE" }, 401);
          }
          // Repository query must be tenant-scoped; never search by release id alone.
          const release = await dependencies.repository.getPublished(tenantId, policyId);
          return release ? json(release) : json({ error: "PUBLISHED_POLICY_NOT_FOUND" }, 404);
        }

        const principal = await dependencies.authenticateAdmin(request);
        if (!principal || !principal.tenantId.trim() || !principal.actorId.trim()) {
          throw new Error("UNAUTHENTICATED");
        }

        if (url.pathname === "/v1/drafts") {
          const input = await readBody(request);
          if (!isObject(input.document)) throw new TypeError("INVALID_POLICY_DOCUMENT");
          const release = await createPolicyDraft({
            tenantId: principal.tenantId,
            releaseId: requiredText(input.releaseId, "release_id"),
            document: input.document as unknown as PolicyDocument,
            createdBy: principal.actorId,
            createdAt: now().toISOString()
          });
          if (!await dependencies.repository.create(release)) throw new Error("RELEASE_CONFLICT");
          return json(release, 201);
        }

        const match = url.pathname.match(/^\/v1\/releases\/([^/]+)\/(approve|publish|retire)$/);
        if (!match) return json({ error: "NOT_FOUND" }, 404);
        const releaseId = decodeURIComponent(match[1] ?? "");
        requiredText(releaseId, "release_id");
        const action = match[2];
        const current = await dependencies.repository.get(principal.tenantId, releaseId);
        if (!current) throw new Error("NOT_FOUND");

        let next: PolicyRelease;
        let expected: PolicyReleaseStatus;
        if (action === "approve") {
          expected = "draft";
          try { next = await approvePolicyRelease(current, principal.actorId, now().toISOString()); }
          catch { throw new Error("RELEASE_CONFLICT"); }
        } else if (action === "publish") {
          expected = "approved";
          try { next = await publishPolicyRelease(current, now().toISOString()); }
          catch { throw new Error("RELEASE_CONFLICT"); }
        } else {
          expected = "published";
          try { next = retirePolicyRelease(current, now().toISOString()); }
          catch { throw new Error("RELEASE_CONFLICT"); }
        }
        if (!await dependencies.repository.transition(principal.tenantId, releaseId, expected, next, principal.actorId)) {
          throw new Error("RELEASE_CONFLICT");
        }
        return json(next);
      } catch (error) {
        return errorResponse(error);
      }
    }
  };
}
