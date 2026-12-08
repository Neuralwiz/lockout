# Independent verification and tenant key lifecycle

## Portable evidence bundle

`@lockout/verifier` accepts a JSON evidence bundle and a trusted public-key map. It verifies every record signature, canonical hash, tenant/stream scope, sequence and previous-hash link.

The verifier also requires an independently trusted checkpoint containing tenant id, stream id, record count, and head hash. A checkpoint copied only from the same untrusted export is not an independent trust anchor and cannot prevent coordinated truncation or rollback.

The checkpoint should be published through a separate administrative or archival boundary (for example a customer-controlled transparency log or independently retained signed checkpoint). The current package validates the checkpoint fields; it does not yet publish or authenticate checkpoints.

## Key lifecycle model

`@lockout/key-management` provides pure state transitions:
- `active`: eligible for new signatures.
- `verify_only`: retained to verify historical records after rotation.
- `revoked`: excluded from the current trusted verification-key set.

Rotation moves the old active key to verify-only and activates a new key. Revocation is terminal in this model.

These functions are policy primitives, not a production key service. They do not persist state, authenticate administrators, protect private keys, atomically coordinate rotation with a signer, or write audit events. A production key service must perform those actions transactionally and maintain dated trust snapshots so historical verification can distinguish normal rotation from compromise.

## Signer service boundary

`createSignerService` is the HTTP service core for the signer boundary. It:
- authenticates the calling service before reading tenant key metadata;
- resolves keys through a tenant-scoped registry interface;
- returns active-key metadata bound to the requested tenant;
- permits new signatures only for keys in the active state;
- accepts only lowercase 32-byte SHA-256 evidence hashes;
- delegates private-key operations to a custody interface that receives tenant id and key id;
- verifies the returned signature against the tenant-scoped registered public key before returning it;
- returns tenant id, key id, algorithm, and a strictly sized Ed25519 signature.

The edge Worker independently checks the tenant, key id, algorithm, and signature shape returned by the signer. Contract tests exercise unauthenticated calls, cross-tenant registry responses, malformed hashes, attempts to sign with verify-only keys, and cryptographically invalid custody output.

This is a hardened service core and an explicit custody/registry contract, not yet a deployable production signer. The repository does not yet include durable key-registry persistence, authenticated administrator workflows, atomic key rotation, a concrete KMS/HSM adapter, or a Cloudflare deployment for the signer. Do not store tenant private keys in the general edge Worker or substitute an in-memory key map in production.

## Security semantics

A successful report means the supplied records match the supplied trusted public keys and independently supplied checkpoint. It does not prove that the original event was true, that enforcement occurred, that the export is legally sufficient, or that a key was uncompromised at signing time.
