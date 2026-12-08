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
 * Instantiate one adapter per DO identity bound to exactly one tenant + stream.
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
    return this.storage.transaction(async (transaction) => {
      const idemKey = `idempotency:${input.idempotencyKey}`;
      const existing = await transaction.get<IdempotencyEntry>(idemKey);
      if (existing) {
        if (existing.requestHash !== input.requestHash) throw new Error("IDEMPOTENCY_CONFLICT");
        return { record: existing.record, duplicate: true };
      }
      const head = await transaction.get<StreamHead>("head");
      const context: AppendContext = {
        sequence: (head?.sequence ?? 0) + 1,
        previousHash: head?.hash ?? null
      };
      const record = await input.create(context);
      if (record.tenantId !== this.boundTenantId || record.streamId !== this.boundStreamId
        || record.sequence !== context.sequence || record.previousHash !== context.previousHash) {
        throw new Error("APPEND_FACTORY_INVARIANT_VIOLATION");
      }
      await transaction.put(this.recordKey(record.sequence), record);
      await transaction.put(idemKey, { requestHash: input.requestHash, record } satisfies IdempotencyEntry);
      await transaction.put("head", { sequence: record.sequence, hash: record.hash } satisfies StreamHead);
      await transaction.put(`hash:${record.hash}`, record.sequence);
      return { record, duplicate: false };
    });
  }

  async findByHash(tenantId: string, streamId: string, hash: string): Promise<EvidenceRecord | null> {
    this.assertScope(tenantId, streamId);
    const sequence = await this.storage.get<number>(`hash:${hash}`);
    if (sequence === undefined) return null;
    return (await this.storage.get<EvidenceRecord>(this.recordKey(sequence))) ?? null;
  }
}
