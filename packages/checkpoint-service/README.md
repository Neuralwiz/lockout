# Lockout independent checkpoint service

This is a separately deployable Worker and SQLite-backed Durable Object namespace. It is not a route back into the Lockout edge Worker.

## Routes

Both routes require `Authorization: Bearer $CHECKPOINT_SERVICE_TOKEN`.

- `POST /v1/checkpoints/publish` accepts `{ tenantId, streamId, recordCount, headHash }`.
- `POST /v1/checkpoints/latest` accepts `{ tenantId, streamId }`.

The service derives the Durable Object identity from the tenant and stream, persists the latest signed checkpoint, and enforces monotonic append semantics:
- exact same count + head is idempotent and returns the original signed checkpoint;
- lower counts are rejected;
- same count with a different head is rejected;
- higher counts can advance the stream;
- storage compare-and-commit retries if concurrent requests race.

Checkpoint signing is delegated to a separate `CHECKPOINT_CUSTODY` service binding. The custody endpoint contract is `POST /v1/checkpoints/sign` with `{ checkpoint }`, returning `{ keyId, signature }`. The custody service must canonicalize the checkpoint using the Lockout canonical JSON profile and sign the bytes prefixed with `LOCKOUT:CHECKPOINT:V1\\0` using Ed25519. The returned key id must match `CHECKPOINT_SIGNING_KEY_ID`.

## Required secrets and bindings

- `CHECKPOINT_SERVICE_TOKEN`: shared only with the Lockout edge Worker service binding.
- `CHECKPOINT_CUSTODY_TOKEN`: restricted credential for the separate checkpoint signing custody service.
- `CHECKPOINT_SIGNING_KEY_ID`: exact key identifier expected from custody.
- `CHECKPOINT_CUSTODY`: service binding to a separately operated signing-custody Worker.
- `CHECKPOINT_REGISTRIES`: SQLite-backed Durable Object namespace declared in this package's Wrangler config.

The signing private key must never be stored in this Worker or its Durable Object. Public-key distribution to independent verifiers remains out-of-band. A local fixture or shared deployment account alone does not establish operational independence.
