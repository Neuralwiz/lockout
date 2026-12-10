# Lockout SDK

The workspace package `@lockout/sdk` provides a small typed client for the Lockout edge Worker.

## Install / workspace use

In this monorepo, import `LockoutClient` from `@lockout/sdk`. The package is TypeScript-first and intentionally has no runtime dependencies.

## Evaluate a policy

Use a short-lived, user-scoped bearer token. Tenant identity is derived by the configured authentication service; do not send a tenant id in the request.

```ts
import { LockoutClient } from "@lockout/sdk";

const lockout = new LockoutClient({
  baseUrl: process.env.LOCKOUT_API_URL!,
  token: async () => getCurrentUserAccessToken()
});

const result = await lockout.evaluate({
  streamId: "application-actions",
  idempotencyKey: requestId,
  policyId: "content-access",
  context: {
    feature: "publish",
    jurisdiction: "GB",
    ageBand: "adult"
  }
});

if (result.decision.effect === "allow") {
  await publishContent();
  await lockout.acknowledgeEnforcement({
    streamId: "application-actions",
    idempotencyKey: `${requestId}:enforcement`,
    decisionHash: result.evidence.hash,
    outcome: "enforced"
  });
}
```

A policy decision is not enforcement. The application must enforce the returned effect and then separately acknowledge the observed outcome. Use stable idempotency keys for retries.

## Server-only administration

`exportEvidence` requires `evidence:export`; `publishCheckpoint` requires `evidence:anchor`. Keep these administrator tokens in a trusted server environment. Never bundle them into browser code.

```ts
const adminLockout = new LockoutClient({
  baseUrl: process.env.LOCKOUT_API_URL!,
  token: async () => getEvidenceAdminToken()
});

const bundle = await adminLockout.exportEvidence("application-actions");
const anchor = await adminLockout.publishCheckpoint("application-actions");
```

The exported same-store checkpoint is not an independent trust anchor. A verifier must validate the signed checkpoint against a public key provisioned through a separate trusted channel. See [VERIFICATION-AND-KEYS.md](./VERIFICATION-AND-KEYS.md).

## Errors and transport

HTTP failures throw `LockoutApiError` with a stable `status` and `code`. Network failures use status `0` and code `NETWORK_ERROR`. The client requires HTTPS except for localhost development and accepts a custom Fetch implementation for tests or controlled runtimes.
