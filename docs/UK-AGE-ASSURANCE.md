# UK age assurance starter pack

**Status:** implementation starter pack, based on draft regulations and Ofcom draft guidance published 10 December 2026. This is not legal advice, a compliance certification, or a determination that a customer service is in scope.

## What this implements

The exported `createUkSocialAccountPolicy()` policy is a deliberately narrow policy for **account access on a service the customer has independently assessed as a restricted social media service**:

| Existing Lockout age band | Meaning | Account access |
| --- | --- | --- |
| `u13` | Under 13 | Deny |
| `u16` | 13–15 | Deny |
| `u18` | 16–17 | Allow |
| `adult` | 18+ | Allow |
| `unknown` | Not established | Deny pending age assurance |

The policy only matches jurisdiction `GB` and feature `social_account_access`. All other contexts default to deny. The caller must not use this policy as a general access policy for messaging, gaming, education, health, or other services.

## Important boundaries

- **Policy evaluation is not age verification.** The `ageBand` must come from a trusted, authenticated age-assurance integration. Never accept a client-supplied age band as proof.
- This module does not capture identity documents, selfies, biometric templates, dates of birth, or payment details.
- A production integration still needs a qualified provider adapter, cryptographic verification of provider assertions, issuer/audience/expiry checks, replay protection, revocation handling, and a documented fallback path.
- The pack does not classify whether a service is legally in scope. The service provider must make and document that assessment.
- The rules for 16–17-year-olds beyond account access are not encoded as legal requirements here. Future defaults and feature restrictions must be added only against final regulations/guidance and an explicit customer policy.
- A valid Lockout evidence record proves what the system recorded; it does not independently prove a real-world person's age or that the provider's check was effective.

## Regulatory source and date

Ofcom published draft guidance for consultation on 10 December 2026. It proposes that age assurance at 16 should be technically accurate, robust, reliable and fair, and identifies photo ID matching, digital ID services, banking-based checks and facial age estimation as methods capable of being highly effective. The consultation is open until 27 January 2027; final guidance is expected in Spring 2027. The intended commencement date is 26 May 2027, subject to parliamentary approval.

Primary sources:

- [Ofcom: practical industry guidance on age checks at 16](https://www.ofcom.org.uk/online-safety/protecting-children/raising-the-age-for-children-to-access-social-media-ofcom-sets-out-practical-industry-guidance-on-age-checks-at-16)
- [Ofcom: consultation on new duties](https://www.ofcom.org.uk/online-safety/protecting-children/consultation-guidance-for-social-media-services-on-new-duties-to-raise-the-user-age-to-16)
- [GOV.UK: explanatory memorandum](https://www.gov.uk/government/publications/raising-the-age-of-access-to-social-media-explanatory-memorandum)

## Local verification

Run the repository's complete gate:

```sh
npm ci
npm run check
```

The policy tests exercise under-16 denial, 16–17 and adult access, unknown-age denial, jurisdiction boundaries, feature boundaries, and invalid versions. A passing test suite validates this deterministic policy implementation only; it does not validate an external age-check provider or production deployment.
