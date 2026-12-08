# Policy release lifecycle

A policy document is an immutable release candidate once fingerprinted. Runtime decisions must reference the exact policy id, version, and content fingerprint.

## State machine

`draft -> approved -> published -> retired`

No transition skips a state. A published policy is never edited in place; a change creates a new release. Retirement is an additional lifecycle event, not deletion of prior evidence.

## Separation of duties

The draft author cannot approve their own release. Approval binds the reviewer identity, approval time, and exact policy content hash. Publication is rejected if the content no longer matches that approved hash.

The current library records approval metadata but does not yet authenticate approver identities or cryptographically sign approval events. Production approval must be authenticated at the service boundary and written to the evidence stream.

## Important implementation boundary

The repository now includes a policy-service HTTP core around these lifecycle primitives. It derives tenant and actor identity from an injected authenticated admin principal, ignores caller-supplied tenant/author fields, enforces the author/reviewer split, and exposes a runtime lookup only after a separate service-authorization callback. State transitions use a repository compare-and-swap contract so concurrent approvals/publications fail closed.

A Durable Object-backed repository adapter now stores tenant-scoped immutable releases and the active-policy pointer. Draft creation, approval, publication, retirement, and a hash-chained audit event are committed together in one storage transaction. Publication is exclusive per policy id; a second release cannot silently replace an active release. Audit reads verify sequence, previous-hash linkage, and event hashes.

The Worker exports a SQLite-backed policy registry Durable Object and Wrangler declares its namespace/migration. This adapter is exercised inside local workerd integration tests. It is not yet connected to a deployed admin HTTP service: real admin authentication, role authorization, service-to-service routing, and Cloudflare staging deployment remain required.
