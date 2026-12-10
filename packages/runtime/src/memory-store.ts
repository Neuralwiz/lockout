import type { EvidenceRecord } from "@lockout/proof-core";
import type { AppendContext, AtomicAppendResult, EvidenceAppendStore } from "./types.js";

/** Test/development adapter only. Production requires a transactional tenant store. */
export class InMemoryEvidenceStore implements EvidenceAppendStore {
  private readonly records = new Map<string, EvidenceRecord[]>();
  private readonly idempotency = new Map<string, { requestHash: string; record: EvidenceRecord }>();
  private queue: Promise<void> = Promise.resolve();

  private scope(tenantId: string, streamId: string): string {
    return JSON.stringify([tenantId, streamId]);
  }
  private idemScope(tenantId: string, streamId: string, key: string): string {
    return JSON.stringify([tenantId, streamId, key]);
  }

  async appendAtomically(input: {
    tenantId: string;
    streamId: string;
    idempotencyKey: string;
    requestHash: string;
    create: (context: AppendContext) => Promise<EvidenceRecord>;
  }): Promise<AtomicAppendResult> {
    let release!: () => void;
    const previous = this.queue;
    this.queue = new Promise<void>((resolve) => { release = resolve; });
    await previous;
    try {
      const idemKey = this.idemScope(input.tenantId, input.streamId, input.idempotencyKey);
      const existing = this.idempotency.get(idemKey);
      if (existing) {
        if (existing.requestHash !== input.requestHash) throw new Error("IDEMPOTENCY_CONFLICT");
        return { record: existing.record, duplicate: true };
      }
      const streamKey = this.scope(input.tenantId, input.streamId);
      const stream = this.records.get(streamKey) ?? [];
      const head = stream.at(-1);
      const context: AppendContext = {
        sequence: stream.length + 1,
        previousHash: head?.hash ?? null
      };
      const record = await input.create(context);
      if (record.tenantId !== input.tenantId || record.streamId !== input.streamId
        || record.sequence !== context.sequence || record.previousHash !== context.previousHash) {
        throw new Error("APPEND_FACTORY_INVARIANT_VIOLATION");
      }
      stream.push(record);
      this.records.set(streamKey, stream);
      this.idempotency.set(idemKey, { requestHash: input.requestHash, record });
      return { record, duplicate: false };
    } finally {
      release();
    }
  }

  async findByHash(tenantId: string, streamId: string, hash: string): Promise<EvidenceRecord | null> {
    const record = (this.records.get(this.scope(tenantId, streamId)) ?? []).find((item) => item.hash === hash);
    return record ?? null;
  }

  async listForTest(tenantId: string, streamId: string): Promise<readonly EvidenceRecord[]> {
    return [...(this.records.get(this.scope(tenantId, streamId)) ?? [])];
  }
}
