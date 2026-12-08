# Security and privacy model

## Assets

Tenant policy documents, runtime decisions, evidence streams, signing keys, trusted public keys, customer integration credentials, and audit exports.

## Threats to design against

- Cross-tenant reads, writes, key lookup, or evidence export.
- Policy substitution or use of stale/unapproved policy versions.
- Evidence alteration, reordering, replay, duplication, truncation, or deletion.
- Signing key theft, unauthorized signing, key rotation gaps, and rollback.
- Forged enforcement acknowledgements.
- Oversized or malformed requests and denial-of-service pressure.
- Accidental collection of direct identifiers, birth dates, biometrics, or unnecessary behavioral data.
- Misleading claims that a valid cryptographic receipt equals legal compliance.

## Security invariants

- Tenant identity is derived from authenticated server-side credentials, never trusted from an arbitrary request body.
- Policy evaluation is deterministic and references an immutable policy version.
- Every stream has a single tenant and stream identity and contiguous sequence numbers.
- A verifier receives trusted public keys through an out-of-band trust process.
- Unknown keys and incomplete chains are invalid, never silently downgraded to warnings.
- Evidence payloads are schema-bounded and data-minimized.
- Secrets and private keys never enter evidence exports, logs, source control, or client SDK bundles.
- A decision event and a separately observed enforcement event are not conflated.

## Privacy

Do not collect a date of birth or identity document when a coarse age band is sufficient. Do not call session identifiers anonymous merely because they are pseudonymous; linkable identifiers may remain personal data. Define purpose, retention, access, deletion, and controller/processor roles before pilots. Avoid storing child-level behavioral histories in the evidence payload.

## Operational controls required before production

- Tenant isolation tests at API, database, cache, object-storage, and key boundaries.
- Managed key custody, rotation, revocation, and incident playbooks.
- Independent checkpoints and archival controls that make truncation/rollback detectable.
- Rate limits, payload limits, abuse monitoring, and safe error behavior.
- Backups, restore drills, retention/deletion controls, and audit access logging.
- Security review and penetration testing.
- Documented service-level objectives and incident response.

## Disclosure

Lockout provides technical controls and evidence about defined events. It does not issue legal opinions, certify compliance, or guarantee that a customer's service is compliant.
