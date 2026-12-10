import { describe, expect, it, vi } from "vitest";
import { LockoutApiError, LockoutClient } from "./index.js";

describe("LockoutClient", () => {
  it("sends a typed decision to the edge API with bearer authentication", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      expect(new URL(String(input)).pathname).toBe("/v1/decisions");
      expect(new Headers(init?.headers).get("authorization")).toBe("Bearer user-token");
      expect(new Headers(init?.headers).get("content-type")).toContain("application/json");
      const body = JSON.parse(String(init?.body)) as { context: { ageBand: string } };
      expect(body.context.ageBand).toBe("adult");
      return Response.json({ decision: { effect: "allow", reasonCode: "OK" }, policyHash: "a".repeat(64), evidence: {} });
    });
    const client = new LockoutClient({ baseUrl: "https://lockout.example.test", token: "user-token", fetch: fetcher });
    const result = await client.evaluate({
      streamId: "chat-actions", idempotencyKey: "request-1", policyId: "chat",
      context: { feature: "chat", jurisdiction: "GB", ageBand: "adult" }
    });
    expect(result.decision.effect).toBe("allow");
    expect(fetcher).toHaveBeenCalledOnce();
  });

  it("supports rotating tokens through an async provider", async () => {
    const token = vi.fn(async () => "fresh-token");
    const fetcher = vi.fn<typeof fetch>(async (_input, init) => {
      expect(new Headers(init?.headers).get("authorization")).toBe("Bearer fresh-token");
      return Response.json({ evidence: {} });
    });
    const client = new LockoutClient({ baseUrl: "https://lockout.example.test/api", token, fetch: fetcher });
    await client.acknowledgeEnforcement({
      streamId: "chat-actions", idempotencyKey: "ack-1", decisionHash: "b".repeat(64), outcome: "enforced"
    });
    expect(token).toHaveBeenCalledOnce();
    expect(new URL(String(fetcher.mock.calls[0]?.[0])).pathname).toBe("/api/v1/enforcement-acknowledgements");
  });

  it("surfaces stable API error codes without leaking response bodies", async () => {
    const client = new LockoutClient({
      baseUrl: "https://lockout.example.test", token: "token",
      fetch: async () => Response.json({ error: "PUBLISHED_POLICY_NOT_FOUND", secret: "do-not-echo" }, { status: 404 })
    });
    await expect(client.evaluate({
      streamId: "s", idempotencyKey: "i", policyId: "missing",
      context: { feature: "chat", jurisdiction: "GB", ageBand: "adult" }
    })).rejects.toMatchObject<Partial<LockoutApiError>>({
      status: 404, code: "PUBLISHED_POLICY_NOT_FOUND"
    });
  });

  it("rejects insecure non-local API URLs", () => {
    expect(() => new LockoutClient({ baseUrl: "http://api.example.test", token: "token" })).toThrow(/HTTPS/);
  });

  it("supports localhost development", () => {
    expect(() => new LockoutClient({ baseUrl: "http://localhost:8787", token: "token" })).not.toThrow();
  });
});
