# Evidence protocol v1 (initial draft)

## Envelope

Each record contains:

- protocol identifier: `lockout-evidence/v1`
- tenant and stream identifiers
- contiguous sequence number starting at 1
- normalized UTC `recordedAt`
- event type
- policy id and immutable policy version
- JSON payload
- previous record hash (null only for the first record)
- SHA-256 hash of the canonical body
- Ed25519 signature with key id

## Hashing and signing

The canonical body excludes `hash` and `signature`. Hash input is:

`UTF8("LOCKOUT:EVIDENCE:V1\\0") || UTF8(canonical-json(body))`

Signature input is:

`UTF8("LOCKOUT:SIGNATURE:V1\\0") || UTF8(hash-hex)`

This is domain separation: a digest or signature from another protocol context must not be accepted as a Lockout evidence record.

The canonicalizer currently supports the JSON data model only, rejects accessors, sparse arrays, cycles, non-finite numbers, symbols, and class instances, sorts object keys, and uses ECMAScript JSON number serialization. Before declaring wire-level interoperability, this implementation must pass the RFC 8785 JSON Canonicalization Scheme test vectors and publish cross-language fixtures.

## Chain rules

- A stream starts at sequence 1 with `previousHash = null`.
- Every following record increments sequence by exactly one.
- Every following `previousHash` equals the preceding record hash.
- A stream has one tenant id and one stream id.
- Each record signature must validate against a trusted key identified by `keyId`.
- Unknown keys, missing records, reordering, duplicates, and altered content are verification failures.

## What verification means

A successful report means the supplied records form a contiguous chain and their hashes and signatures validate against the supplied public keys. It does not prove that records were not deleted before export, that the signer was uncompromised, that the timestamp is externally trustworthy, or that a real-world enforcement action occurred.

## Planned protocol hardening

1. RFC 8785 conformance vectors and cross-runtime fixtures.
2. Key validity windows, revocation statements, rotation and compromise recovery.
3. Signed stream checkpoints anchored outside the writer's administrative boundary.
4. Evidence bundle manifest, completeness claims, and detached signature.
5. Independent verifier CLI and reproducible verification reports.
6. Protocol compatibility and migration rules.
