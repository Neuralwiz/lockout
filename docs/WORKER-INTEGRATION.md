# Cloudflare edge Worker integration

## What is implemented

The packages/worker entrypoint provides the first Worker boundary:

- GET /health is a non-sensitive liveness endpoint.
- POST /v1/decisions evaluates the tenant's exact published policy and records a policy.decision receipt.
- POST /v1/enforcement-acknowledgements records a separate enforcement outcome against an existing decision receipt.
- Authentication is delegated to the AUTH_SERVICE service binding. The Worker constructs AuthenticatedPrincipal only from that verified response; a tenant id in caller JSON is ignored.
- Stream Durable Object identity is a SHA-256 digest of authenticated tenant id and stream id. The object claims its tenant/stream scope on first use and rejects later mismatches.
- Before signing a new decision, the runtime recomputes the policy fingerprint and requires a distinct approver, matching approval fingerprint, valid approval/publication timestamps, and a non-retired release.
- The evidence stream, policy registry, and key registry are separate SQLite-backed Durable Object classes. Wrangler migrations add the policy and key registry namespaces without replacing the existing evidence-stream class.

## Required service bindings and secrets

The Worker uses these external trust boundaries:

| Binding / secret | Contract |
|---|---|
| `AUTH_SERVICE` | `POST /v1/principal` validates an end-user Authorization header and returns `{ tenantId, subjectId }`. `GET` is not used. |
| `AUTH_SERVICE` (admin) | `/v1/admin-principal` validates the same credential and returns `{ tenantId, actorId, roles }`. Policy administration requires the explicit `policy:admin` role. |
| `KEY_CUSTODY` | `POST /v1/sign` accepts only `{ tenantId, keyId, hash }` and returns `{ signature }`. The service must resolve a tenant-bound, non-exportable Ed25519 private key and must reject inactive/revoked key ids. |
| `KEY_CUSTODY_TOKEN` | Cloudflare secret sent only from the evidence Durable Object to the private custody service. |

The policy administration routes are now part of the edge Worker: `POST /v1/policies/drafts`, `POST /v1/policies/releases/:releaseId/approve`, `POST /v1/policies/releases/:releaseId/publish`, and `POST /v1/policies/releases/:releaseId/retire`. They authenticate an administrator through `AUTH_SERVICE /v1/admin-principal` and use the tenant's `POLICY_REGISTRIES` Durable Object for every read and atomic state transition. Tenant and actor identity are never accepted from the request body. The author cannot approve their own release.

Decision evaluation now reads the exact published policy directly from the tenant-scoped `POLICY_REGISTRIES` Durable Object. Signing now runs through the signer service core inside the evidence Durable Object, backed by `KEY_REGISTRIES`; private-key operations are delegated to `KEY_CUSTODY`. The signer core verifies the custody signature against the registered tenant public key before returning it to the evidence stream.

Configure `AUTH_SERVICE` and `KEY_CUSTODY` as Cloudflare service bindings using the actual deployed Worker service names, and configure `KEY_CUSTODY_TOKEN` as a secret. Do not substitute an in-memory production key map, store private key bytes in the edge Worker, or expose the internal signer core as a customer-facing route. Service bindings alone are not a substitute for application-level authorization.




## Independent checkpoint publication

The Worker now exposes `POST /v1/evidence/checkpoints/publish`. It requires an administrator with `evidence:anchor`, derives the tenant from the trusted admin principal, reads and validates the current stream head, and sends only the checkpoint scope/count/head to the separate `CHECKPOINT_SERVICE` binding. The service returns a signed `lockout-checkpoint/v1` envelope. The Worker validates its shape and scope; cryptographic trust is checked independently by the verifier against a separately provisioned checkpoint public-key set.

The service contract is:
- `POST /v1/checkpoints/publish` with `{ tenantId, streamId, recordCount, headHash }`.
- `POST /v1/checkpoints/latest` with `{ tenantId, streamId }`.
- Both require the private service token. The publish operation must be append-only and idempotent: an identical count/head returns the same checkpoint; a lower count or a different head at an existing count is rejected; a higher count advances the stream checkpoint.
- The response is `{ checkpoint: { protocol: "lockout-checkpoint/v1", checkpointId, tenantId, streamId, recordCount, headHash, issuedAt }, signature: { algorithm: "Ed25519", keyId, value } }`.

Evidence exports now include `anchoredCheckpoint` from that separate service, or `null` if no checkpoint has yet been published. The export's local `checkpoint` remains a same-store consistency snapshot. Do not treat it as an external trust anchor. Checkpoint signing keys must be held outside the edge Worker and their public keys distributed to verifiers through a separately trusted channel.

## Evidence export

`POST /v1/evidence/exports` requires an authenticated administrator with the `evidence:export` role and a JSON body containing `streamId`. The Worker derives the tenant from the trusted admin principal, reads the complete ordered stream from its tenant/stream-scoped Durable Object, checks that every sequence exists and that the final record matches the stored head, and returns a `lockout-evidence-bundle/v1` envelope.

The included checkpoint is a snapshot from the same evidence store. It is useful for detecting accidental truncation during export, but it is **not an independent trust anchor**. A verifier must compare it with a checkpoint obtained through a separate trusted/anchored channel. R2 archival, authenticated external checkpoint publication, and independent key-trust snapshots remain production gates.

## Authenticated key lifecycle API

Key lifecycle orchestration is exposed only to administrators whose trusted `AUTH_SERVICE /v1/admin-principal` response includes `key:admin`:

- `POST /v1/keys` with `{ "idempotencyKey": "..." }` creates a tenant-bound key in custody and then atomically registers its public metadata.
- `POST /v1/keys/:keyId/rotate` with an idempotency key creates the replacement key in custody, then atomically changes the active registry pointer. The previous key becomes `verify_only` so historical evidence remains verifiable.
- `POST /v1/keys/:keyId/revoke` with `{ "reason": "..." }` removes registry trust first, causing new signing to fail closed, and then revokes the key in custody. A custody outage returns 503; retrying the same revoke is safe.

The custody service must additionally implement `POST /v1/keys/create` with `{ tenantId, idempotencyKey }`, returning `{ tenantId, keyId, algorithm: "Ed25519", publicKeyHex }`, and `POST /v1/keys/revoke` with `{ tenantId, keyId }`. Creation must be idempotent for the same tenant and idempotency key. Revocation must be idempotent. It must generate non-exportable private keys, return only the raw public key, enforce tenant/key scope, and reject signing for revoked keys. The Worker never receives private-key bytes.

The registry transition is the source of truth for which key may sign. If a replacement key is created but cannot be activated, the Worker attempts to revoke that unused custody key. These routes orchestrate a custody provider; they do not themselves implement or prove a managed KMS/HSM.

## Request contract



Decision body:

~~~json
{
  "streamId": "policy-events",
  "idempotencyKey": "caller-generated-stable-key",
  "policyId": "social-controls",
  "context": {
    "feature": "chat",
    "jurisdiction": "GB",
    "ageBand": "adult"
  }
}
~~~

Enforcement acknowledgement body:

~~~json
{
  "streamId": "policy-events",
  "idempotencyKey": "another-stable-key",
  "decisionHash": "decision-record-hash",
  "outcome": "enforced",
  "integrationRef": "optional-customer-reference"
}
~~~

Requests are limited to 32 KiB. Tenant identifiers are never accepted from request JSON. Responses use Cache-Control: no-store. The API does not claim enforcement when it has only evaluated a policy.

## Transaction and signing boundary

The Durable Object store now follows a compare-and-append protocol:

1. Read the current stream head and idempotency entry.
2. Build and sign a candidate record outside the storage transaction.
3. Enter a short storage transaction, re-check idempotency and compare the current head to the observed head.
4. Commit record, idempotency mapping, hash index, and stream head together only if the head is unchanged.
5. If another request won the race, discard the candidate and sign again against the new head.

This avoids network signing inside a storage transaction and preserves gap-free committed sequences. It can incur extra signer calls under contention; the signer should treat duplicate signatures as harmless.


## Runtime integration tests

The test suite uses Cloudflare's Workers Vitest plugin and runs inside the local `workerd` runtime. It loads the real Wrangler configuration, instantiates the SQLite-backed Durable Object namespace, and exercises the HTTP Worker through its real binding.

The integration fixture supplies local, deterministic service-binding implementations for user/admin authentication and private-key custody. Policy lifecycle and public-key metadata are persisted through the real SQLite-backed tenant Durable Objects. It verifies:

- authenticated tenant identity overrides any tenant id supplied in request JSON
- the Worker reaches a real SQLite-backed Durable Object
- decisions and enforcement acknowledgements share one ordered evidence stream
- idempotent retries return the original receipt
- Ed25519 signatures verify against the fixture's public key
- policy admin requests ignore spoofed tenant/actor fields and block self-approval
- ordinary authenticated users cannot access policy administration
- invalid custody signatures fail closed before evidence is appended
- equal stream names remain isolated across tenants
- policy release creation, approval, publication, active lookup and audit reads use a real SQLite-backed Durable Object
- key registration and atomic rotation use a separate SQLite-backed Durable Object

These tests validate the Worker/DO boundary and protocol integration inside `workerd`; they do not validate a deployed Cloudflare account, real customer identity provider, production policy service, or production key custody.

Run `npm run check` to execute typechecking, all unit and Workers-runtime tests, TypeScript build, and a Wrangler deployment dry run. The dry run builds the Worker bundle but does not publish it.

## Deployment status and remaining production gates

The repository now contains a Worker entrypoint and SQLite Durable Object class configuration, but this is not yet a live deployment. Before production:

- Bind a real authentication service implementing both principal contracts and a managed KMS/HSM-backed KEY_CUSTODY service.
- Enforce service-level rate limits and authorization on the custody endpoint; only the Worker should be able to invoke it.
- Add Cloudflare Vitest integration tests using the actual Workers runtime, not only structural fakes.
- Configure service-to-service authentication, rate limits, abuse controls, and CORS policy if browser clients need it.
- Add authenticated checkpoint publishing, R2 export/retention, and dated key trust snapshots.
- Run a staging deployment and test tenant isolation, concurrent appends, restore/PITR, signer outages, and key rotation.

A green TypeScript/unit CI run does not mean these Cloudflare bindings exist or that the Worker is deployed.
