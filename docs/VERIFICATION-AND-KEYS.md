# Independent verification and tenant key lifecycle

## Portable evidence bundle

`@lockout/verifier` accepts a JSON evidence bundle and a trusted public-key map. It verifies every record signature, canonical hash, tenant/stream scope, sequence and previous-hash link.

The verifier also requires an independently trusted checkpoint containing tenant id, stream id, record count, and head hash. A checkpoint copied only from the same untrusted export is not an independent trust anchor and cannot prevent coordinated truncation or rollback.

The Worker can now request publication from a separate `CHECKPOINT_SERVICE`, and `@lockout/verifier` can validate a `lockout-checkpoint/v1` Ed25519 signature with `verifyEvidenceBundleWithSignedCheckpoint`. The checkpoint signature uses its own `LOCKOUT:CHECKPOINT:V1` domain separator, separate from evidence signatures. The verifier receives evidence public keys and checkpoint public keys as distinct trust inputs. The checkpoint public keys must be distributed out-of-band (for example by the customer or an independently controlled trust directory); never trust a public key supplied only inside the export. The repository now implements a separate `packages/checkpoint-service` Worker with its own SQLite-backed Durable Object namespace, authenticated publish/latest routes, compare-and-commit monotonic persistence, and idempotent retry behavior. It delegates Ed25519 checkpoint signing to a separate `CHECKPOINT_CUSTODY` binding and checks the returned key id and signature shape. The checkpoint Worker does not hold private keys. The service and custody provider still need real deployment and staging validation; local tests use a deterministic custody fixture and are not an operational trust anchor.

## Key lifecycle model

`@lockout/key-management` provides pure state transitions:
- `active`: eligible for new signatures.
- `verify_only`: retained to verify historical records after rotation.
- `revoked`: excluded from the current trusted verification-key set.

Rotation moves the old active key to verify-only and activates a new key. Revocation is terminal in this model.

A Durable Object-backed tenant key registry now persists public-key metadata and the active-key pointer. Registration, rotation and revocation update the records, active pointer and a hash-chained audit event in one storage transaction. Rotation retains the previous key as verify-only; revocation removes an active key from new-signature eligibility. Audit reads validate sequence, previous-hash linkage and event hashes.

The Worker exports the SQLite-backed key registry Durable Object and Wrangler declares its namespace/migration. Local workerd integration tests exercise registration and rotation against real Durable Object storage. The registry stores public key metadata only; it does not store private keys. The edge Worker now invokes the signer service core inside the evidence Durable Object, resolves active key metadata from this registry, and delegates the actual private-key operation to the external `KEY_CUSTODY` binding. The signer verifies the returned signature against the registered public key before allowing the evidence append. Revocation audit entries bind a fingerprint of the reason without persisting the raw reason text.

Real administrator authorization at the custody provider, managed KMS/HSM custody, dated trust snapshots, configured Cloudflare service bindings, and staging deployment remain production gates.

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

The signer service core is integrated into the evidence Durable Object's local runtime path and backed by the durable tenant key registry. The registry supports atomic registration, rotation and revocation, with audit-chain verification. The Worker also has authenticated independent checkpoint publication and retrieval routes, while the verifier validates signed checkpoints against a separately trusted key set. A real authenticated custody service, managed KMS/HSM adapter, deployed independent checkpoint service, configured Cloudflare service bindings, independently distributed checkpoint public keys, dated evidence-key trust snapshots and staging deployment remain outstanding. Do not store tenant private keys in the general edge Worker or substitute an in-memory key map in production.

## Security semantics

A successful report means the supplied records match the supplied trusted public keys and independently supplied checkpoint. It does not prove that the original event was true, that enforcement occurred, that the export is legally sufficient, or that a key was uncompromised at signing time.


The checkpoint Worker deployment is intentionally separate from `lockout-edge`. The edge Worker is configured with a service binding named `CHECKPOINT_SERVICE` targeting `lockout-checkpoints`. The checkpoint Worker's required secrets, custody contract, deployment order, and staging probes are documented in `packages/checkpoint-service/README.md` and `docs/CLOUDFLARE-DEPLOYMENT.md`. A checkpoint public key must be provisioned to verifier operators through an independent channel, not learned from an evidence export.
