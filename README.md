# Lockout

Lockout is an independent Trust Infrastructure product for deterministic edge policy decisions and independently verifiable evidence.

The initial product boundary is deliberately narrow:

1. Evaluate an explicitly versioned policy deterministically.
2. Return the decision to the customer integration; enforcement must be acknowledged separately.
3. Produce a tenant-scoped, tamper-evident evidence record.
4. Verify evidence independently of the writer.
5. Export evidence without requiring the verifier to trust Lockout's database.

**Integrity is not legal compliance.** A valid signature and hash chain establish properties of the recorded evidence; they do not, by themselves, prove that a service is legally compliant or that an event occurred in the real world.

## Status

The repository contains a tested policy/proof foundation, tenant runtime, compare-and-append Durable Object storage adapter, independent verifier, key lifecycle primitives, a Cloudflare Worker entrypoint, and a separately deployable checkpoint Worker. The `@lockout/sdk` workspace package provides a typed client for decision, enforcement acknowledgement, evidence export, and checkpoint publication routes.

The policy engine now includes an initial UK 16+ social-account policy pack. It is a deterministic, testable policy fixture based on draft regulations and draft Ofcom guidance, not an age-verification provider or compliance certification. See [docs/UK-AGE-ASSURANCE.md](docs/UK-AGE-ASSURANCE.md).

The Workers are integration foundations until real authentication, policy, signer, and checkpoint custody service bindings are configured. They have not been deployed. Nothing in this foundation should be treated as a production compliance certification.

## Principles

- Separate tenants, keys, policy versions, and evidence streams.
- Keep policy evaluation deterministic and explainable.
- Treat AI as an assistive analysis tool, never the final policy authority.
- Minimize personal data; pseudonymous identifiers may still be personal data.
- Make missing, incomplete, unverified, and failed evidence explicit.
- Prefer independently verifiable exports over trust in a single database.
- Fail closed only where the customer's configured policy explicitly requires it; never silently invent a policy.

## Repository map

- `packages/proof-core`: canonical evidence records, Web Crypto primitives, hash chains, and checkpoint-aware verification.
- `packages/policy-engine`: deterministic policy model, evaluator, and immutable approval/publish lifecycle.
- `packages/runtime`: tenant-scoped decision/enforcement lifecycle and atomic append contract.
- `packages/key-management`: pure tenant key lifecycle state transitions; not a production key custody service.
- `packages/verifier`: portable evidence bundle parser and independent cryptographic verifier.
- `packages/worker`: Cloudflare Worker API and per-stream Durable Object classes.
- `packages/checkpoint-service`: separate checkpoint Worker and SQLite-backed monotonic checkpoint registry.
- `packages/sdk`: typed TypeScript client for application integrations.
- `docs/`: architecture, protocol, security model, service contracts, and deployment gates.

## Development

Requires Node.js 22.16+.

~~~sh
npm install
npm run check
~~~

`npm run check` includes typechecking, unit tests, Workers-runtime integration tests, TypeScript build, and Wrangler deployment dry runs. Dry runs do not deploy.

## Production gates

- Real auth, published-policy, signer, and checkpoint custody service bindings are not yet connected. Their contracts are documented in [docs/WORKER-INTEGRATION.md](docs/WORKER-INTEGRATION.md) and [docs/CLOUDFLARE-DEPLOYMENT.md](docs/CLOUDFLARE-DEPLOYMENT.md).
- Private-key custody, authenticated administration, atomic production rotation, revocation history, and dated trust snapshots remain production gates.
- CI runs Cloudflare Workers Vitest integration tests in local `workerd` against SQLite-backed Durable Objects using deterministic test bindings. Live staging deployment and production service bindings are still required.
- Independent checkpoints must be published and retained outside the same untrusted export before they can detect coordinated truncation or rollback.
- R2 export/retention and customer-controlled archival are not yet implemented.
- The policy engine is a small deterministic foundation, not a legal rules library.

See [docs/ROADMAP.md](docs/ROADMAP.md), [docs/SECURITY.md](docs/SECURITY.md), and [docs/WORKER-INTEGRATION.md](docs/WORKER-INTEGRATION.md).
