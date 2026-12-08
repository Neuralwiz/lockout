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

The Worker intentionally does not invent service names, credentials, or tenant key material. Before deployment, configure these service bindings in Cloudflare or extend wrangler.jsonc with the actual Worker names:

The repository contains service cores for the policy and signer boundaries, plus persistent policy and key registry Durable Object adapters. The policy core exposes `POST /v1/drafts`, `POST /v1/releases/:releaseId/approve`, `POST /v1/releases/:releaseId/publish`, `POST /v1/releases/:releaseId/retire`, and the runtime lookup below. Its repository contract requires tenant-scoped reads and atomic compare-and-swap transitions. The policy Durable Object stores immutable releases, the active-policy pointer, and a hash-chained audit event in one transaction. The key registry Durable Object stores public key metadata, atomically rotates/revokes key state, and commits a separate hash-chained audit event in the same transaction. These DO adapters are exported and integration-tested, but are not yet wired to the external POLICY_SERVICE or SIGNER_SERVICE HTTP bindings. The signer core exposes the two signer routes below and delegates private-key operations to an injected custody provider.

| Binding | Contract |
|---|---|
| AUTH_SERVICE | Internal /v1/principal request; validates the incoming Authorization header and returns { tenantId, subjectId }; returns 401/403 for invalid credentials |
| POLICY_SERVICE | POST /v1/published-policy; accepts { tenantId, policyId } and returns the exact immutable published release, or 404 |
| SIGNER_SERVICE | POST /v1/active-key with { tenantId } returns { tenantId, keyId, algorithm: "Ed25519", status: "active" }; POST /v1/sign accepts { tenantId, keyId, hash } and returns the same tenantId/keyId/algorithm plus a 64-byte hex signature |

Add secrets POLICY_SERVICE_TOKEN and SIGNER_SERVICE_TOKEN using Cloudflare secrets. The policy and signer services must validate these credentials, authorize tenant scope, and keep private keys inside the signer service. Service bindings alone are not a substitute for application-level authorization. The signer must sign only a lowercase 32-byte SHA-256 evidence hash after validating the authenticated service caller, tenant ownership, key id, and active key status; it must not accept arbitrary signing payloads. The Worker independently checks that both signer responses are bound to the requested tenant and key, and rejects non-Ed25519 or malformed signatures.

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

The integration fixture supplies local, deterministic service-binding implementations for authentication, published policy lookup, and Ed25519 signing. It verifies:

- authenticated tenant identity overrides any tenant id supplied in request JSON
- the Worker reaches a real SQLite-backed Durable Object
- decisions and enforcement acknowledgements share one ordered evidence stream
- idempotent retries return the original receipt
- Ed25519 signatures verify against the fixture's public key
- a signer response carrying another tenant's key metadata fails closed before evidence is appended
- equal stream names remain isolated across tenants
- policy release creation, approval, publication, active lookup and audit reads use a real SQLite-backed Durable Object
- key registration and atomic rotation use a separate SQLite-backed Durable Object

These tests validate the Worker/DO boundary and protocol integration inside `workerd`; they do not validate a deployed Cloudflare account, real customer identity provider, production policy service, or production key custody.

Run `npm run check` to execute typechecking, all unit and Workers-runtime tests, TypeScript build, and a Wrangler deployment dry run. The dry run builds the Worker bundle but does not publish it.

## Deployment status and remaining production gates

The repository now contains a Worker entrypoint and SQLite Durable Object class configuration, but this is not yet a live deployment. Before production:

- Connect the policy admin/runtime service to POLICY_REGISTRIES and connect the signer registry to KEY_REGISTRIES.
- Bind real auth, policy, and signer services and implement their matching contracts.
- Add Cloudflare Vitest integration tests using the actual Workers runtime, not only structural fakes.
- Configure service-to-service authentication, rate limits, abuse controls, and CORS policy if browser clients need it.
- Add authenticated checkpoint publishing, R2 export/retention, and dated key trust snapshots.
- Run a staging deployment and test tenant isolation, concurrent appends, restore/PITR, signer outages, and key rotation.

A green TypeScript/unit CI run does not mean these Cloudflare bindings exist or that the Worker is deployed.
