# Architecture

## Product boundary

Lockout is a separate B2B product. It may reuse reviewed cryptographic design patterns from Ninja, but it does not share Ninja's operational journal, tenant data, keys, or runtime. No cross-product data path exists by default.

## Target request lifecycle

1. A customer application sends a minimal policy context to an authenticated edge endpoint.
2. The edge resolves a tenant-scoped, immutable policy version.
3. The deterministic policy engine returns an allow/deny decision and reason code.
4. The integration point enforces the decision. A decision response alone is not proof that the customer actually enforced it.
5. The evidence writer records the decision and, separately, any available enforcement acknowledgement.
6. A verifier checks the evidence package using customer-pinned public keys, not writer-side database state.
7. Periodic checkpoints and independently controlled archival later strengthen detection of rollback or deletion.

## Initial code boundary

- `proof-core`: canonical JSON, domain-separated SHA-256, Ed25519 signatures, chain validation.
- `policy-engine`: pure policy evaluation with explicit priority and stable tie-breaking.
- `edge-worker`: intentionally not implemented until request authentication, tenant resolution, policy loading, and failure semantics are specified.

## Cloudflare target (not yet deployed)

- Worker: authenticated edge API, request validation, bounded payloads, rate limits.
- Durable Objects + SQLite: per-tenant sequencing and transactional append coordination.
- R2: versioned evidence bundles and retention-aware archive.
- Key service: signing key custody and rotation, separate from ordinary Worker application secrets where feasible.
- Independent verifier: portable package/CLI that accepts evidence and trusted public keys without querying the writer.

Tenant isolation must be enforced at every storage and key lookup boundary, not just by filtering API responses.

## Data flow separation

Policy authoring, policy approval, policy publication, runtime evaluation, enforcement acknowledgement, evidence archival, and independent verification are separate events. A policy edit must never rewrite past evidence. Every decision references the exact policy id and version used.

## Adaptivity

Regulatory intelligence may propose candidate controls and tests, but it must not silently mutate active policy. Each candidate must include its source, jurisdiction, effective date, confidence, rationale, affected policy versions, test results, and human approval state. Customer-approved policy releases are immutable and can be rolled back by publishing a new version, never by rewriting history.
