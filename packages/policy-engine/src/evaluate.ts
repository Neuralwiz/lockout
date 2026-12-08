import type { PolicyContext, PolicyDecision, PolicyDocument, PolicyRule } from "./types.js";

function validatePolicy(policy: PolicyDocument): void {
  if (!policy.policyId.trim() || !policy.version.trim() || !policy.defaultReasonCode.trim()) {
    throw new TypeError("Policy id, version, and default reason code are required");
  }
  const ids = new Set<string>();
  for (const rule of policy.rules) {
    if (!rule.id.trim() || ids.has(rule.id)) throw new TypeError("Policy rule ids must be non-empty and unique");
    ids.add(rule.id);
    if (!Number.isSafeInteger(rule.priority)) throw new TypeError(`Rule '${rule.id}' priority must be an integer`);
    if (!rule.feature.trim() || !rule.reasonCode.trim()) throw new TypeError(`Rule '${rule.id}' is incomplete`);
    if (rule.jurisdictions?.some((value) => !value.trim())) throw new TypeError(`Rule '${rule.id}' has an empty jurisdiction`);
    if (rule.ageBands?.length === 0) throw new TypeError(`Rule '${rule.id}' has an empty age band selector`);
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
  if (!context.feature.trim() || !context.jurisdiction.trim()) {
    throw new TypeError("Feature and jurisdiction are required");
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
