import type { AgeBand, PolicyContext, PolicyDecision, PolicyDocument, PolicyEffect, PolicyRule } from "./types.js";

const AGE_BANDS = new Set<AgeBand>(["u13", "u16", "u18", "adult", "unknown"]);
const EFFECTS = new Set<PolicyEffect>(["allow", "deny"]);

function validatePolicy(policy: PolicyDocument): void {
  if (!policy || !policy.policyId?.trim() || !policy.version?.trim() || !policy.defaultReasonCode?.trim()) {
    throw new TypeError("Policy id, version, and default reason code are required");
  }
  if (!EFFECTS.has(policy.defaultEffect)) throw new TypeError("Policy default effect must be allow or deny");
  if (!Array.isArray(policy.rules)) throw new TypeError("Policy rules must be an array");

  const rules = policy.rules as readonly PolicyRule[];
  const ids = new Set<string>();
  for (const rule of rules) {
    if (!rule.id?.trim() || ids.has(rule.id)) throw new TypeError("Policy rule ids must be non-empty and unique");
    ids.add(rule.id);
    if (!Number.isSafeInteger(rule.priority)) throw new TypeError(`Rule '${rule.id}' priority must be an integer`);
    if (!rule.feature?.trim() || !rule.reasonCode?.trim()) throw new TypeError(`Rule '${rule.id}' is incomplete`);
    if (!EFFECTS.has(rule.effect)) throw new TypeError(`Rule '${rule.id}' has an invalid effect`);
    if (rule.jurisdictions && (rule.jurisdictions.length === 0 || rule.jurisdictions.some((value) => !value.trim()))) {
      throw new TypeError(`Rule '${rule.id}' has an invalid jurisdiction selector`);
    }
    if (rule.ageBands && (rule.ageBands.length === 0 || rule.ageBands.some((band) => !AGE_BANDS.has(band)))) {
      throw new TypeError(`Rule '${rule.id}' has an invalid age band selector`);
    }
    if (rule.jurisdictions && new Set(rule.jurisdictions).size !== rule.jurisdictions.length) {
      throw new TypeError(`Rule '${rule.id}' has duplicate jurisdictions`);
    }
    if (rule.ageBands && new Set(rule.ageBands).size !== rule.ageBands.length) {
      throw new TypeError(`Rule '${rule.id}' has duplicate age bands`);
    }
  }
}

function matches(rule: PolicyRule, context: PolicyContext): boolean {
  return rule.feature === context.feature
    && (rule.jurisdictions === undefined || rule.jurisdictions.includes(context.jurisdiction))
    && (rule.ageBands === undefined || rule.ageBands.includes(context.ageBand));
}

/**
 * Pure deterministic evaluation. Higher priority wins; ties resolve by rule id
 * in ascending lexical order so source-array order cannot change the result.
 */
export function evaluatePolicy(policy: PolicyDocument, context: PolicyContext): PolicyDecision {
  validatePolicy(policy);
  if (!context?.feature?.trim() || !context?.jurisdiction?.trim() || !AGE_BANDS.has(context.ageBand)) {
    throw new TypeError("A valid feature, jurisdiction, and age band are required");
  }
  const selected = [...policy.rules]
    .filter((rule) => matches(rule, context))
    .sort((a, b) => b.priority - a.priority || a.id.localeCompare(b.id))[0];

  return {
    effect: selected?.effect ?? policy.defaultEffect,
    reasonCode: selected?.reasonCode ?? policy.defaultReasonCode,
    policyId: policy.policyId,
    policyVersion: policy.version,
    matchedRuleId: selected?.id ?? null
  };
}
