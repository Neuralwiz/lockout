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

The Worker now routes policy administration through authenticated `/v1/policies/*` endpoints into `POLICY_REGISTRIES`. It also provides `/v1/evidence/exports` for administrators with `evidence:export`; the endpoint validates stream completeness against the Durable Object head and returns a versioned evidence bundle. Its included checkpoint is a same-store snapshot, not an independent trust anchor. It also exposes authenticated `/v1/keys` create, `/v1/keys/:keyId/rotate`, and `/v1/keys/:keyId/revoke` operations requiring the `key:admin` role. These coordinate non-exportable key creation/revocation in `KEY_CUSTODY` with atomic public-key metadata transitions in `KEY_REGISTRIES`; the custody provider must support idempotent key creation and revocation. Decision evaluation reads the same tenant registry directly. The signer core runs inside the evidence Durable Object, reads active key metadata from `KEY_REGISTRIES`, and delegates private-key operations to the external `KEY_CUSTODY` service binding. The custody signature is verified against the registered public key before an evidence record can be committed.

The policy and signer paths are integrated in local workerd tests. Production still requires real AUTH_SERVICE admin-role enforcement, a managed KMS/HSM-backed KEY_CUSTODY service, configured service bindings/secrets, and staging verification.

## Remaining deployment requirements

- Real AUTH_SERVICE implementation for end-user and policy-admin principal contracts.
- Managed KMS/HSM-backed KEY_CUSTODY service and its restricted service binding/secret.
- Tenant/stream DO namespace routing and request-size limits.
- A production key provider backed by managed key custody, rotation, and revocation.
- R2 export/archive design with independent retention/checkpoints.
- Live concurrency, restore, and key-rotation tests on Cloudflare.

## Independent checkpoint service

The edge Worker expects a separate `CHECKPOINT_SERVICE` service binding and `CHECKPOINT_SERVICE_TOKEN`. It publishes the current evidence stream head through the authenticated `POST /v1/evidence/checkpoints/publish` route and includes the latest signed checkpoint in evidence exports. The independent service must implement monotonic append-only publication and retrieval, sign the `lockout-checkpoint/v1` canonical envelope with a separately held Ed25519 key, and reject rollback or conflicting checkpoints. The verifier checks this signature only when its checkpoint public key was provisioned independently of the export.

The repository now contains a separately deployable `packages/checkpoint-service` Worker named `lockout-checkpoints`, with its own SQLite-backed Durable Object namespace, monotonic/idempotent publication logic, authenticated publish/latest routes, and a distinct custody signing boundary. The edge Worker's Wrangler config now binds `CHECKPOINT_SERVICE` to that service name. This is code/configuration only: the checkpoint Worker has not been deployed, the edge binding will not resolve in production until both Workers are deployed in the correct order, and no custody service is supplied by this repository.


## Separate checkpoint Worker deployment

Deploy `packages/checkpoint-service/wrangler.jsonc` as its own Worker named `lockout-checkpoints`. Configure its required secrets before enabling the edge service binding:

- `CHECKPOINT_SERVICE_TOKEN`: shared with the edge Worker as its `CHECKPOINT_SERVICE_TOKEN` secret.
- `CHECKPOINT_CUSTODY_TOKEN`: credential for a separately operated checkpoint custody signer.
- `CHECKPOINT_SIGNING_KEY_ID`: exact Ed25519 checkpoint key identifier.

The checkpoint Worker requires a `CHECKPOINT_CUSTODY` service binding to the separately operated custody signer. Its endpoint contract is documented in `packages/checkpoint-service/README.md`. The custody signer must return a signature over the canonical checkpoint body with the `LOCKOUT:CHECKPOINT:V1\\0` domain prefix. The private key remains outside both edge and checkpoint Workers.

Deployment order: provision the external checkpoint custody signer and independently distribute its public key; deploy the checkpoint Worker and its Durable Object migration; configure its secrets and custody service binding; deploy the edge Worker with its `CHECKPOINT_SERVICE` binding and matching service token; then run staging publish/retrieve/export/verify probes. Do not mark the chain operational until these steps have been exercised against the real Cloudflare services.
