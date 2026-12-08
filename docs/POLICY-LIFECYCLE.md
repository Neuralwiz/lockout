# Policy release lifecycle

A policy document is an immutable release candidate once fingerprinted. Runtime decisions must reference the exact policy id, version, and content fingerprint.

## State machine

`draft -> approved -> published -> retired`

No transition skips a state. A published policy is never edited in place; a change creates a new release. Retirement is an additional lifecycle event, not deletion of prior evidence.

## Separation of duties

The draft author cannot approve their own release. Approval binds the reviewer identity, approval time, and exact policy content hash. Publication is rejected if the content no longer matches that approved hash.

The current library records approval metadata but does not yet authenticate approver identities or cryptographically sign approval events. Production approval must be authenticated at the service boundary and written to the evidence stream.

## Important implementation boundary

These functions are pure lifecycle primitives. They do not persist state, enforce tenant authorization, guarantee unique release ids, or atomically select the active release. Those responsibilities belong to the authenticated service and transactional tenant store planned for the edge pilot.
