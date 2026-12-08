# Product roadmap

This roadmap is adaptive: each phase has entry criteria and evidence-based exit criteria. Dates are intentionally not treated as commitments before customer validation.

## Phase 0 — Establish the truth (now)

- Confirm target customer and highest-value workflow through interviews.
- Map exact existing code and avoid premature platform breadth.
- Define policy, decision, enforcement, and evidence semantics.
- Publish protocol draft and threat model.
- Establish CI and conformance tests.

Exit: one narrow use case, a named buyer, a measurable pain, and an agreed pilot success metric.

## Phase 1 — Verifiable core

- Harden canonicalization against RFC 8785 vectors.
- Signed hash-linked evidence with tenant/stream/sequence invariants.
- Deterministic versioned policy engine.
- Independent verification API/CLI and export format.
- Adversarial tests for tampering, reordering, gaps, replay, truncation, and unknown keys.

Exit: a third party can verify an exported sample without Lockout credentials or database access.

## Phase 2 — Edge pilot

- Cloudflare Worker adapter with customer authentication.
- Durable Objects/SQLite transactional sequence allocation.
- Explicit policy publication and approval lifecycle.
- Separate decision and enforcement acknowledgement events.
- Tenant isolation, rate limits, bounded payloads, operational telemetry.
- One SDK and one integration guide for the selected customer stack.

Exit: a pilot customer can integrate, observe decisions, prove the exact policy version, and export evidence.

## Phase 3 — Operational trust

- Managed signing keys, rotation, revocation, and key compromise procedure.
- R2 evidence bundles, retention, restore, and export.
- External checkpoints under a separate administrative boundary.
- Independent verifier release and reproducible test vectors.
- Security review and incident response exercise.

Exit: security and operational controls are independently reviewed and pilot evidence survives a restore/export/verification exercise.

## Phase 4 — Adaptive intelligence

- Jurisdiction-scoped regulatory source registry with source dates and provenance.
- Change impact analysis mapped to customer controls and policy versions.
- Candidate policy/test generation with human approval gates.
- Continuous probes against customer-declared expected behavior.
- Drift alerts that distinguish legal source changes, customer policy changes, and observed runtime behavior.

Exit: every recommendation is traceable to a source and never silently changes production policy.

## Deferred until validated

- Broad multi-jurisdiction regulatory AI.
- Automated legal conclusions or autonomous policy activation.
- Biometric or identity verification.
- Large compliance dashboard suites.
- Generic all-industry platform positioning.

## Product learning loop

Every pilot produces: integration friction, false allow/deny rate, decision latency, evidence completeness, verifier usability, operational cost, and buyer willingness to pay. These measurements decide what is built next.
