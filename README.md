# Lockout

Lockout is an independent Trust Infrastructure product for deterministic edge policy enforcement and independently verifiable evidence.

The initial product boundary is deliberately narrow:

1. Evaluate an explicitly versioned policy deterministically.
2. Enforce the resulting decision at an application edge.
3. Produce a tenant-scoped, tamper-evident evidence record.
4. Verify evidence independently of the writer.
5. Export evidence without requiring the verifier to trust Lockout's database.

**Integrity is not legal compliance.** A valid signature and hash chain establish properties of the recorded evidence; they do not, by themselves, prove that a service is legally compliant or that an event occurred in the real world.

## Status

This repository is being bootstrapped. Interfaces and protocol details are versioned and subject to review. Nothing in this initial foundation should be treated as a production compliance certification.

## Principles

- Separate tenants, keys, policy versions, and evidence streams.
- Keep policy evaluation deterministic and explainable.
- Treat AI as an assistive analysis tool, never the final policy authority.
- Minimize personal data; pseudonymous identifiers may still be personal data.
- Make missing, incomplete, unverified, and failed evidence explicit.
- Prefer independently verifiable exports over trust in a single database.
- Fail closed only where the customer's configured policy explicitly requires it; never silently invent a policy.

## Repository map

- `packages/proof-core`: portable Web Crypto evidence primitives and independent verification.
- `packages/policy-engine`: deterministic policy model and evaluator.
- `apps/edge-worker`: reserved for the Cloudflare edge adapter; not yet implemented.
- `docs/`: architecture, protocol, security model, roadmap, and operating assumptions.

## Development

Requires Node.js 22.16+.

```sh
npm install
npm test
npm run typecheck
npm run build
```

## Current limitations

- The first protocol slice provides signed, hash-linked records, not external timestamping or immutable archival.
- Key custody, rotation, revocation, tenant provisioning, durable sequencing, and R2 retention are not yet production implementations.
- The policy engine is a small deterministic foundation, not a legal rules library.
- Independent verification proves only the claims and inputs encoded in the evidence format.

See [docs/ROADMAP.md](docs/ROADMAP.md) and [docs/SECURITY.md](docs/SECURITY.md).
