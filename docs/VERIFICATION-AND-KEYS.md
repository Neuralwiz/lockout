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

## Security semantics

A successful report means the supplied records match the supplied trusted public keys and independently supplied checkpoint. It does not prove that the original event was true, that enforcement occurred, that the export is legally sufficient, or that a key was uncompromised at signing time.
