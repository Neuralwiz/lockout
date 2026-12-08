# Cloudflare Durable Object deployment contract

The Worker now declares three SQLite-backed Durable Object classes: evidence streams, tenant policy registries, and tenant key registries. The evidence stream adapter uses compare-and-append; policy and key registry adapters commit state changes and their hash-chained audit events atomically. This is a tested local workerd persistence foundation, not yet a live Cloudflare deployment or a complete service wiring.

## Object identity

Route each evidence stream to exactly one Durable Object identity derived server-side from the authenticated tenant id and stream id. Do not accept an object name or tenant id supplied by the untrusted request body. The object/adapter must be bound to the identity and reject cross-scope access.

## Atomic state transition

The append protocol is compare-and-append, not remote signing inside a storage transaction:
- Read the idempotency entry and current stream-head snapshot.
- Build and sign a candidate record outside the storage transaction.
- Enter a short transaction, re-check idempotency, and compare the current head with the snapshot.
- Commit the record, idempotency mapping, hash index, and new head together only if the head is unchanged.
- If another request advanced the head, discard the candidate and retry against the new head.

A failed signature never reaches the commit transaction. A head race can cause an extra signer call, but cannot create a committed sequence gap. Cloudflare adapter conformance tests cover concurrent appends, idempotency conflicts, scope mismatch, and rollback using a transactionally faithful fake. A live Cloudflare integration test remains required before production claims.

## Policy and key registry persistence

- `POLICY_REGISTRIES` routes one object per tenant. It stores immutable policy releases and one active release pointer per policy id. Draft, approval, publish, and retire transitions update the release, active pointer, and audit chain in a single transaction.
- `KEY_REGISTRIES` routes one object per tenant. It stores public-key metadata only. Registration, rotation, and revocation update key records, active-key pointer, and audit chain atomically. Private key material is never written to this registry.
- Both audit chains include sequence, previous hash, actor, action, timestamp, and a content/public-key fingerprint. Read paths verify continuity and event hashes.

The current Durable Object classes are storage adapters exposed by the Worker. The policy HTTP service is not yet wired to `POLICY_REGISTRIES`, and the signer HTTP service is not yet wired to `KEY_REGISTRIES`. Do not describe the end-to-end administration or signing service as production-ready until those routes and their authentication are implemented.

## Remaining deployment requirements

- Real Worker authentication and authorization middleware.
- Tenant/stream DO namespace routing and request-size limits.
- A production key provider backed by managed key custody, rotation, and revocation.
- R2 export/archive design with independent retention/checkpoints.
- Live concurrency, restore, and key-rotation tests on Cloudflare.
