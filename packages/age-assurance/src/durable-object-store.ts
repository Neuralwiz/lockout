import type { ReplayProtectionStore } from "./index.js";

interface ReplayTransaction {
  get<T>(key: string): Promise<T | undefined>;
  put<T>(key: string, value: T): Promise<void>;
}
export interface ReplayDurableStorage extends ReplayTransaction {
  transaction<T>(closure: (transaction: ReplayTransaction) => Promise<T>): Promise<T>;
}

/**
 * Durable, atomic replay store for a single issuer-scoped Durable Object.
 * The object must be addressed by a server-derived issuer key, never by client input.
 */
export class DurableObjectReplayProtectionStore implements ReplayProtectionStore {
  constructor(
    private readonly storage: ReplayDurableStorage,
    private readonly boundIssuer: string,
    private readonly now: () => number = () => Math.floor(Date.now() / 1000)
  ) {
    if (!boundIssuer.trim()) throw new TypeError("Replay store issuer scope is required");
  }

  async consume(input: { issuer: string; tokenId: string; expiresAt: number }): Promise<boolean> {
    if (input.issuer !== this.boundIssuer) throw new Error("REPLAY_STORE_ISSUER_SCOPE_MISMATCH");
    if (!input.tokenId.trim() || input.tokenId.length > 256
      || !Number.isSafeInteger(input.expiresAt) || input.expiresAt <= this.now()) {
      throw new TypeError("INVALID_REPLAY_ENTRY");
    }
    const digest = new Uint8Array(await crypto.subtle.digest(
      "SHA-256", new TextEncoder().encode(input.tokenId)
    ));
    const key = `age-assertion-replay:v1:${Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("")}`;
    return this.storage.transaction(async transaction => {
      const existing = await transaction.get<number>(key);
      if (existing !== undefined && existing > this.now()) return false;
      await transaction.put(key, input.expiresAt);
      return true;
    });
  }
}
