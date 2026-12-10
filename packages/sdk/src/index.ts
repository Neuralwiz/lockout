export interface LockoutDecisionContext {
  readonly feature: string;
  readonly jurisdiction: string;
  readonly ageBand: "u13" | "u16" | "u18" | "adult" | "unknown";
}

export interface EvaluateDecisionInput {
  readonly streamId: string;
  readonly idempotencyKey: string;
  readonly policyId: string;
  readonly context: LockoutDecisionContext;
}

export interface EnforcementAcknowledgementInput {
  readonly streamId: string;
  readonly idempotencyKey: string;
  readonly decisionHash: string;
  readonly outcome: "enforced" | "not_enforced" | "unknown";
  readonly integrationRef?: string;
}

export interface LockoutEvidenceRecord {
  readonly protocol: "lockout-evidence/v1";
  readonly tenantId: string;
  readonly streamId: string;
  readonly sequence: number;
  readonly hash: string;
  readonly previousHash: string | null;
  readonly signature: { readonly algorithm: "Ed25519"; readonly keyId: string; readonly value: string };
  readonly [key: string]: unknown;
}

export interface LockoutDecisionResult {
  readonly decision: {
    readonly effect: "allow" | "deny";
    readonly reasonCode: string;
    readonly [key: string]: unknown;
  };
  readonly policyHash: string;
  readonly evidence: LockoutEvidenceRecord;
}

export interface LockoutEvidenceBundle {
  readonly format: "lockout-evidence-bundle/v1";
  readonly tenantId: string;
  readonly streamId: string;
  readonly exportedAt: string;
  readonly records: readonly LockoutEvidenceRecord[];
  readonly checkpoint: {
    readonly tenantId: string;
    readonly streamId: string;
    readonly recordCount: number;
    readonly headHash: string;
  };
  readonly anchoredCheckpoint?: unknown | null;
}

export interface LockoutClientOptions {
  /** Base URL of the Lockout edge Worker, e.g. https://lockout.example.com */
  readonly baseUrl: string;
  /** User/admin bearer token, or a provider for short-lived tokens. Never use a browser-exposed admin token. */
  readonly token: string | (() => string | Promise<string>);
  /** Optional fetch implementation for tests, runtimes, or controlled transports. */
  readonly fetch?: typeof fetch;
}

export class LockoutApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "LockoutApiError";
    this.status = status;
    this.code = code;
  }
}

/**
 * Small typed client for the Lockout edge API.
 *
 * Use a user-scoped token for evaluate/acknowledge. Evidence export and checkpoint
 * publication require separate administrator roles and should run only in a
 * trusted server environment.
 */
export class LockoutClient {
  private readonly baseUrl: URL;
  private readonly tokenProvider: () => string | Promise<string>;
  private readonly fetcher: typeof fetch;

  constructor(options: LockoutClientOptions) {
    const baseUrl = new URL(options.baseUrl);
    if (baseUrl.protocol !== "https:" && baseUrl.hostname !== "localhost"
      && baseUrl.hostname !== "127.0.0.1" && baseUrl.hostname !== "[::1]") {
      throw new TypeError("Lockout API must use HTTPS outside localhost");
    }
    baseUrl.pathname = baseUrl.pathname.replace(/\/+$/, "") + "/";
    this.baseUrl = baseUrl;
    this.tokenProvider = typeof options.token === "string" ? () => options.token as string : options.token;
    this.fetcher = options.fetch ?? fetch;
  }

  evaluate(input: EvaluateDecisionInput): Promise<LockoutDecisionResult> {
    return this.post<LockoutDecisionResult>("v1/decisions", input);
  }

  acknowledgeEnforcement(input: EnforcementAcknowledgementInput): Promise<{ evidence: LockoutEvidenceRecord }> {
    return this.post("v1/enforcement-acknowledgements", input);
  }

  /** Requires an admin token carrying evidence:export. Call from a trusted backend only. */
  exportEvidence(streamId: string): Promise<LockoutEvidenceBundle> {
    return this.post("v1/evidence/exports", { streamId });
  }

  /** Requires an admin token carrying evidence:anchor. Call from a trusted backend only. */
  publishCheckpoint(streamId: string): Promise<{
    readonly status: "anchored";
    readonly checkpoint: unknown;
  }> {
    return this.post("v1/evidence/checkpoints/publish", { streamId });
  }

  private async post<T>(path: string, body: unknown): Promise<T> {
    const token = await this.tokenProvider();
    if (!token || !token.trim()) throw new TypeError("A non-empty Lockout bearer token is required");
    let response: Response;
    try {
      response = await this.fetcher(new URL(path, this.baseUrl), {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
          accept: "application/json"
        },
        body: JSON.stringify(body)
      });
    } catch {
      throw new LockoutApiError(0, "NETWORK_ERROR", "Could not reach the Lockout API");
    }

    let payload: unknown;
    try {
      payload = await response.json();
    } catch {
      throw new LockoutApiError(response.status, "INVALID_RESPONSE", "Lockout returned a non-JSON response");
    }
    if (!response.ok) {
      const error = typeof payload === "object" && payload !== null
        ? (payload as Record<string, unknown>).error : undefined;
      const code = typeof error === "string" ? error : "REQUEST_FAILED";
      throw new LockoutApiError(response.status, code, `Lockout request failed: ${code}`);
    }
    return payload as T;
  }
}
