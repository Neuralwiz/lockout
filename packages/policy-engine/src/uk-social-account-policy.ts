import type { PolicyDocument } from "./types.js";

/**
 * UK restricted social-account access starter pack.
 *
 * AgeBand semantics used by the existing policy engine:
 * u13 = under 13, u16 = 13–15, u18 = 16–17, adult = 18+.
 *
 * This pack is deliberately limited to account access on a service that the
 * customer has independently assessed as being in scope. It is not a service
 * scope classifier and it does not perform or verify an age check.
 */
export const UK_SOCIAL_ACCOUNT_POLICY_METADATA = Object.freeze({
  jurisdiction: "GB",
  status: "draft-regulations-subject-to-parliamentary-approval",
  intendedEffectiveDate: "2027-05-26",
  source: "https://www.ofcom.org.uk/online-safety/protecting-children/raising-the-age-for-children-to-access-social-media-ofcom-sets-out-practical-industry-guidance-on-age-checks-at-16",
  sourcePublishedAt: "2026-12-10",
  scope: "restricted-social-account-access-only"
} as const);

/** Create a fresh immutable-by-convention policy document for a customer release. */
export function createUkSocialAccountPolicy(version = "2026-12-10-draft"): PolicyDocument {
  if (!version.trim() || version.length > 64) {
    throw new TypeError("Policy version must be non-empty and at most 64 characters");
  }

  return {
    policyId: "uk-social-account-u16",
    version,
    // This is a narrow, fail-closed policy pack: unconfigured features,
    // unknown ages and non-GB contexts do not receive implicit permission.
    defaultEffect: "deny",
    defaultReasonCode: "POLICY_SCOPE_NOT_CONFIGURED",
    rules: [
      {
        id: "gb-social-account-under-16",
        priority: 300,
        feature: "social_account_access",
        jurisdictions: ["GB"],
        ageBands: ["u13", "u16"],
        effect: "deny",
        reasonCode: "UNDER_16_ACCOUNT_RESTRICTED"
      },
      {
        id: "gb-social-account-age-unverified",
        priority: 200,
        feature: "social_account_access",
        jurisdictions: ["GB"],
        ageBands: ["unknown"],
        effect: "deny",
        reasonCode: "AGE_ASSURANCE_REQUIRED"
      },
      {
        id: "gb-social-account-16-plus",
        priority: 100,
        feature: "social_account_access",
        jurisdictions: ["GB"],
        ageBands: ["u18", "adult"],
        effect: "allow",
        reasonCode: "AGE_THRESHOLD_MET"
      }
    ]
  };
}
