# Tenant runtime and evidence lifecycle

## Trust boundary

The runtime accepts an `AuthenticatedPrincipal` supplied by trusted authentication middleware. Its tenant id is the sole tenant scope used by policy, signing-key, and evidence-store lookups. A public request body must never be allowed to override it.

This package does not implement authentication. The HTTP adapter must validate credentials, resolve tenant membership, enforce authorization, rate-limit, and bound request sizes before constructing the principal.

## Decision lifecycle

1. Resolve the exact published policy for the authenticated tenant.
2. Evaluate the deterministic policy document.
3. Fingerprint the policy document.
4. Append a signed `policy.decision` record containing the decision, minimal context, and policy fingerprint.
5. Return the decision and its evidence record.

A decision is not evidence that the customer enforced it. The response explicitly labels the claim `decision_only`.

## Enforcement lifecycle

The integration may later submit a separate acknowledgement referencing a stored decision hash. The runtime verifies that the referenced decision exists in the same authenticated tenant and stream, then appends a distinct `policy.enforced` event.

The acknowledgement is a customer/integration assertion. It is not independent proof that a user interface, downstream service, or external system behaved correctly. Reality probes and independent observation are future work.

## Atomic append contract

`EvidenceAppendStore.appendAtomically` must atomically:
- scope the stream by authenticated tenant id and stream id;
- check idempotency key and request fingerprint;
- allocate the next sequence and prior hash;
- create and persist the signed record;
- persist the idempotency mapping and stream head.

A repeated key with the same request fingerprint returns the original record. Reuse with different input fails. The in-memory adapter serializes appends for tests only; it is not production storage.

A Cloudflare Durable Object adapter must perform the above state transition inside a single storage transaction, with one object identity per tenant/stream (or an equivalent design with a documented serialization boundary). Do not rely on process-local mutexes in Workers.

## Key handling

The runtime requests an active signing key by authenticated tenant. The provider must never return a key belonging to another tenant. Production private keys must not be stored in this in-memory package or returned to client code. Key rotation, revocation, compromise response, and public-key trust distribution remain separate implementation work.

## Explicit non-claims

- An authenticated principal interface is not an authentication implementation.
- The in-memory adapter is not durable, distributed, or production safe.
- A signed decision is not proof of enforcement or legal compliance.
- A customer acknowledgement is not independent reality evidence.
- A hash chain without an external checkpoint cannot prove that a tail was not deleted or rolled back.
