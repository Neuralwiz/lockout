# Architecture decision record

## 0001 — Separate product boundary

Status: accepted

Lockout is a separate product and repository from Ninja/NyaNinja. Reuse reviewed protocol patterns, not shared production tenant stores, journals, signing keys, or runtime dependencies.

## 0002 — Deterministic policy authority

Status: accepted

Runtime allow/deny decisions come from a deterministic, versioned policy engine. AI may assist research and propose candidate changes, but a human/customer approval step is required before publication.

## 0003 — Evidence claims are narrow

Status: accepted

A signed hash chain establishes integrity of the supplied records relative to trusted keys and the chain rules. It does not independently establish external time, completeness before export, real-world execution, or legal compliance.

## 0004 — Build a narrow vertical slice first

Status: accepted

Prioritize one customer workflow end-to-end before a broad regulatory intelligence platform. The edge adapter and production key management remain unimplemented until their trust boundaries are specified.
