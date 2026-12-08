import type { EvidenceRecord } from "@lockout/proof-core";
import type { AppendContext, AtomicAppendResult, EvidenceAppendStore } from "./types.js";

interface DurableTransactionLike {
  get<T>(key: string): Promise<T | undefined>;
  put<T>(key: string, value: T): Promise<void>;
}
export interface DurableObjectStorageLike extends DurableTransactionLike {
  transaction<T>(closure: (transaction: DurableTransactionLike) => Promise<T>): Promise<T>;
}
interface StreamHead { readonly sequence: number; readonly hash: string; }
interface IdempotencyEntry { readonly requestHash: string; readonly record: EvidenceRecord; }

/**
 * Cloudflare Durable Object storage adapter.
 * Expensive/remote record creation (including signing) runs OUTSIDE storage
 * transactions. The final transaction performs a compare-and-append; if another
 * request advanced the head, the record is recreated against the new head.
 */
export class DurableObjectEvidenceStore implements EvidenceAppendStore {
  constructor(
    private readonly storage: DurableObjectStorageLike,
    private readonly boundTenantId: string,
    private readonly boundStreamId: string
  ) {
    if (!boundTenantId.trim() || !boundStreamId.trim()) throw new TypeError("DO store tenant and stream binding are required");
  }

  private assertScope(tenantId: string, streamId: string): void {
    if (tenantId !== this.boundTenantId || streamId !== this.boundStreamId) {
      throw new Error("DURABLE_OBJECT_SCOPE_MISMATCH");
    }
  }
  private recordKey(sequence: number): string { return `record:${sequence.toString().padStart(16, "0")}`; }

  async appendAtomically(input: {
    tenantId: string;
    streamId: string;
    idempotencyKey: string;
    requestHash: string;
    create: (context: AppendContext) => Promise<EvidenceRecord>;
  }): Promise<AtomicAppendResult> {
    this.assertScope(input.tenantId, input.streamId);
    if (!input.idempotencyKey.trim() || input.idempotencyKey.length > 256) throw new TypeError("Invalid idempotency key");

    const idemKey = `idempotency:${input.idempotencyKey}`;
    for (let attempt = 0; attempt < 32; attempt += 1) {
      const existing = await this.storage.get<IdempotencyEntry>(idemKey);
      if (existing) {
        if (existing.requestHash !== input.requestHash) throw new Error("IDEMPOTENCY_CONFLICT");
        return { record: existing.record, duplicate: true };
      }

      const observedHead = await this.storage.get<StreamHead>("head");
      const context: AppendContext = {
        sequence: (observedHead?.sequence ?? 0) + 1,
        previousHash: observedHead?.hash ?? null
      };
      // This callback may call a remote signer. Never run it inside a storage transaction.
      const record = await input.create(context);
      if (record.tenantId !== this.boundTenantId || record.streamId !== this.boundStreamId
        || record.sequence !== context.sequence || record.previousHash !== context.previousHash) {
        throw new Error("APPEND_FACTORY_INVARIANT_VIOLATION");
      }

      const result = await this.storage.transaction(async (transaction) => {
        const racedIdempotency = await transaction.get<IdempotencyEntry>(idemKey);
        if (racedIdempotency) {
          if (racedIdempotency.requestHash !== input.requestHash) throw new Error("IDEMPOTENCY_CONFLICT");
          return { state: "duplicate" as const, record: racedIdempotency.record };
        }
        const currentHead = await transaction.get<StreamHead>("head");
        if ((currentHead?.sequence ?? 0) !== (observedHead?.sequence ?? 0)
          || (currentHead?.hash ?? null) !== (observedHead?.hash ?? null)) {
          return { state: "retry" as const };
        }

        await transaction.put(this.recordKey(record.sequence), record);
        await transaction.put(idemKey, { requestHash: input.requestHash, record } satisfies IdempotencyEntry);
        await transaction.put("head", { sequence: record.sequence, hash: record.hash } satisfies StreamHead);
        await transaction.put(`hash:${record.hash}`, record.sequence);
        return { state: "created" as const, record };
      });

      if (result.state === "duplicate") return { record: result.record, duplicate: true };
      if (result.state === "created") return { record: result.record, duplicate: false };
      // The stream head changed while signing. Discard this candidate and retry.
    }
    throw new Error("APPEND_CONTENTION_LIMIT");
  }

  async findByHash(tenantId: string, streamId: string, hash: string): Promise<EvidenceRecord | null> {
    this.assertScope(tenantId, streamId);
    const sequence = await this.storage.get<number>(`hash:${hash}`);
    if (sequence === undefined) return null;
    return (await this.storage.get<EvidenceRecord>(this.recordKey(sequence))) ?? null;
  }
}
