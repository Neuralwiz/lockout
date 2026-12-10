# Age assurance provider integration

## What the verifier does

The `@lockout/age-assurance` package verifies compact JWT assertions signed with Ed25519 by an explicitly configured provider key. It checks issuer and key id, signature and algorithm, audience, one-time nonce, jurisdiction, issue/expiry time, maximum lifetime, required typed claims, and atomic one-time consumption of the provider assertion id (`jti`).

The result contains only a tenant-scoped pseudonymous subject, age band, method and provider policy metadata. It does not contain a date of birth or identity-document data.

## Provider contract

A provider adapter maps its verified result into signed claims: `iss`, `aud`, `sub`, `iat`, `exp`, `jti`, `nonce`, `jurisdiction`, `age_band`, `method`, `assurance_profile`, and `policy_version`.

The customer backend creates a cryptographically random nonce and binds it to the pending signup/session. The provider signs that exact nonce. The backend verifies the assertion with a server-side trusted provider key set and a replay store that implements an atomic consume operation. Never trust a browser-submitted age band or a provider key supplied by the browser.

The verifier accepts only `u13`, `u16`, `u18`, and `adult`; `unknown` is not a verified credential. Map provider-specific outcomes only when the provider can substantiate the mapping. Do not infer a 16+ result from a method that only establishes 18+.

## Production requirements

- Implement `ReplayProtectionStore.consume` with atomic uniqueness on (issuer, jti), expiry and durable storage. An in-memory Set is for tests only.
- Load provider keys from authenticated server-side trust configuration; validate key rotation and revocation.
- Bind nonce to tenant, user session, purpose and jurisdiction; use a high-entropy nonce with short expiry.
- Do not log bearer tokens or raw assertions.
- Define outage, retry, challenge and appeal behavior. Provider unavailability is not evidence that a user is under 16.
- Complete data-protection impact assessment, processor contracts, accessibility/fairness testing and provider due diligence.

This verifies the provider's cryptographic statement. It does **not** prove that the provider performed a valid real-world check, that its method meets Ofcom's effectiveness criteria, or that a customer service is in scope or compliant.

## UK regulatory context

Ofcom's 10 December 2026 material is draft guidance under consultation. It identifies photo ID matching, digital ID services, banking-based checks and facial age estimation as methods capable of being highly effective at 16, subject to the criteria and implementation details. Self-declaration and age inference are not sufficient standalone gates. Consultation closes 27 January 2027; final guidance is expected in Spring 2027.

Sources: [Ofcom guidance](https://www.ofcom.org.uk/online-safety/protecting-children/raising-the-age-for-children-to-access-social-media-ofcom-sets-out-practical-industry-guidance-on-age-checks-at-16) and [consultation](https://www.ofcom.org.uk/online-safety/protecting-children/consultation-guidance-for-social-media-services-on-new-duties-to-raise-the-user-age-to-16).
