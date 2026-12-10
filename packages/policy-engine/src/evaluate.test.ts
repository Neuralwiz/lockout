import { describe, expect, it } from "vitest";
import { evaluatePolicy, type PolicyDocument } from "./index.js";

const policy: PolicyDocument = {
  policyId: "social-safety",
  version: "2026-12-01",
  defaultEffect: "allow",
  defaultReasonCode: "DEFAULT_ALLOW",
  rules: [
    { id: "dm-under-16", priority: 100, feature: "direct_messages", ageBands: ["u13", "u16"], effect: "deny", reasonCode: "AGE_RESTRICTED" },
    { id: "uk-teen-feed", priority: 50, feature: "personalized_feed", jurisdictions: ["GB"], ageBands: ["u16", "u18"], effect: "deny", reasonCode: "CUSTOMER_POLICY" }
  ]
};

describe("evaluatePolicy", () => {
  it("applies the highest-priority matching rule", () => {
    expect(evaluatePolicy(policy, { feature: "direct_messages", jurisdiction: "GB", ageBand: "u16" })).toMatchObject({
      effect: "deny", reasonCode: "AGE_RESTRICTED", matchedRuleId: "dm-under-16"
    });
  });
  it("uses an explicit default when no rule matches", () => {
    expect(evaluatePolicy(policy, { feature: "public_profile", jurisdiction: "GB", ageBand: "u16" })).toMatchObject({
      effect: "allow", reasonCode: "DEFAULT_ALLOW", matchedRuleId: null
    });
  });
  it("does not depend on the input array order for equal priorities", () => {
    const tied: PolicyDocument = {
      ...policy,
      rules: [
        { id: "z-rule", priority: 10, feature: "chat", effect: "deny", reasonCode: "Z" },
        { id: "a-rule", priority: 10, feature: "chat", effect: "allow", reasonCode: "A" }
      ]
    };
    expect(evaluatePolicy(tied, { feature: "chat", jurisdiction: "GB", ageBand: "adult" }).matchedRuleId).toBe("a-rule");
  });
  it("rejects duplicate rule ids", () => {
    expect(() => evaluatePolicy({ ...policy, rules: [policy.rules[0]!, policy.rules[0]!] }, {
      feature: "direct_messages", jurisdiction: "GB", ageBand: "u16"
    })).toThrow();
  });
});
