import { describe, expect, it } from "vitest";
import worker, { type LockoutWorkerEnv } from "./index.js";

function makeEnv(capture: { principal?: unknown; objectName?: string; authorization?: string }): LockoutWorkerEnv {
  const binding = (handler: (request: Request) => Promise<Response>) => ({ fetch: handler });
  const auth = binding(async (request) => {
    capture.authorization = request.headers.get("authorization") ?? undefined;
    return Response.json({ tenantId: "tenant-from-auth", subjectId: "subject-1" });
  });
  const stub = {
    decide: async (principal: unknown, body: unknown) => {
      capture.principal = principal;
      return { accepted: true, streamId: (body as { streamId: string }).streamId };
    },
    acknowledgeEnforcement: async () => ({ accepted: true })
  };
  const namespace = {
    idFromName: (name: string) => {
      capture.objectName = name;
      return name;
    },
    get: () => stub
  };
  return {
    AUTH_SERVICE: auth,
    POLICY_SERVICE: binding(async () => Response.json({})),
    SIGNER_SERVICE: binding(async () => Response.json({})),
    EVIDENCE_STREAMS: namespace,
    POLICY_SERVICE_TOKEN: "test-policy-token",
    SIGNER_SERVICE_TOKEN: "test-signer-token"
  } as unknown as LockoutWorkerEnv;
}

describe("Cloudflare Worker boundary", () => {
  it("derives tenant identity only from the verified auth service response", async () => {
    const capture: { principal?: unknown; objectName?: string; authorization?: string } = {};
    const env = makeEnv(capture);
    const response = await worker.fetch(new Request("https://lockout.test/v1/decisions", {
      method: "POST",
      headers: { authorization: "Bearer user-session", "content-type": "application/json" },
      body: JSON.stringify({
        tenantId: "attacker-controlled-tenant",
        streamId: "policy-events",
        idempotencyKey: "request-1",
        policyId: "social-controls",
        context: { feature: "chat", jurisdiction: "GB", ageBand: "adult" }
      })
    }), env);
    expect(response.status).toBe(200);
    expect(capture.authorization).toBe("Bearer user-session");
    expect(capture.principal).toEqual({ tenantId: "tenant-from-auth", subjectId: "subject-1" });
    expect(capture.objectName).toMatch(/^lockout-v1-[0-9a-f]{64}$/);
  });

  it("rejects missing authentication before routing to a Durable Object", async () => {
    const capture: { objectName?: string } = {};
    const response = await worker.fetch(new Request("https://lockout.test/v1/decisions", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}"
    }), makeEnv(capture));
    expect(response.status).toBe(401);
    expect(capture.objectName).toBeUndefined();
  });

  it("rejects oversized request bodies", async () => {
    const response = await worker.fetch(new Request("https://lockout.test/v1/decisions", {
      method: "POST",
      headers: { authorization: "Bearer session", "content-type": "application/json" },
      body: JSON.stringify({ padding: "x".repeat(33 * 1024) })
    }), makeEnv({}));
    expect(response.status).toBe(413);
  });
});
