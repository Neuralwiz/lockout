# Cloudflare Durable Object deployment contract

The runtime now has a storage adapter whose append path uses a Durable Object storage transaction. This is a persistence adapter, not yet a deployed Worker or a complete Cloudflare application.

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

## Remaining deployment requirements

- Real Worker authentication and authorization middleware.
- Tenant/stream DO namespace routing and request-size limits.
- A production key provider backed by managed key custody, rotation, and revocation.
- R2 export/archive design with independent retention/checkpoints.
- Live concurrency, restore, and key-rotation tests on Cloudflare.
