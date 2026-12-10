import { describe, expect, it } from "vitest";
import { evaluatePolicy } from "./evaluate.js";
import { createUkSocialAccountPolicy, UK_SOCIAL_ACCOUNT_POLICY_METADATA } from "./uk-social-account-policy.js";

const policy = createUkSocialAccountPolicy();

describe("UK social account 16+ policy pack", () => {
  it("denies under-13 and 13–15 age bands", () => {
    for (const ageBand of ["u13", "u16"] as const) {
      expect(evaluatePolicy(policy, {
        feature: "social_account_access", jurisdiction: "GB", ageBand
      })).toMatchObject({
        effect: "deny",
        reasonCode: "UNDER_16_ACCOUNT_RESTRICTED",
        matchedRuleId: "gb-social-account-under-16"
      });
    }
  });

  it("allows 16–17 and adult bands when the caller supplies an established age band", () => {
    for (const ageBand of ["u18", "adult"] as const) {
      expect(evaluatePolicy(policy, {
        feature: "social_account_access", jurisdiction: "GB", ageBand
      })).toMatchObject({
        effect: "allow",
        reasonCode: "AGE_THRESHOLD_MET",
        matchedRuleId: "gb-social-account-16-plus"
      });
    }
  });

  it("fails closed for unknown age", () => {
    expect(evaluatePolicy(policy, {
      feature: "social_account_access", jurisdiction: "GB", ageBand: "unknown"
    })).toMatchObject({
      effect: "deny",
      reasonCode: "AGE_ASSURANCE_REQUIRED",
      matchedRuleId: "gb-social-account-age-unverified"
    });
  });

  it("does not grant access outside GB or for an unconfigured feature", () => {
    expect(evaluatePolicy(policy, {
      feature: "social_account_access", jurisdiction: "US", ageBand: "adult"
    })).toMatchObject({ effect: "deny", reasonCode: "POLICY_SCOPE_NOT_CONFIGURED", matchedRuleId: null });
    expect(evaluatePolicy(policy, {
      feature: "direct_messages", jurisdiction: "GB", ageBand: "adult"
    })).toMatchObject({ effect: "deny", reasonCode: "POLICY_SCOPE_NOT_CONFIGURED", matchedRuleId: null });
  });

  it("rejects invalid policy versions", () => {
    expect(() => createUkSocialAccountPolicy(" ")).toThrow(/version/i);
    expect(() => createUkSocialAccountPolicy("x".repeat(65))).toThrow(/version/i);
  });

  it("labels the pack as draft-regulation scoped rather than a compliance certification", () => {
    expect(UK_SOCIAL_ACCOUNT_POLICY_METADATA).toMatchObject({
      jurisdiction: "GB",
      status: "draft-regulations-subject-to-parliamentary-approval",
      intendedEffectiveDate: "2027-05-26"
    });
  });
});
