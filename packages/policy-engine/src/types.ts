export type PolicyEffect = "allow" | "deny";
export type AgeBand = "u13" | "u16" | "u18" | "adult" | "unknown";

export interface PolicyRule {
  readonly id: string;
  readonly priority: number;
  readonly feature: string;
  readonly jurisdictions?: readonly string[];
  readonly ageBands?: readonly AgeBand[];
  readonly effect: PolicyEffect;
  readonly reasonCode: string;
}

export interface PolicyDocument {
  readonly policyId: string;
  readonly version: string;
  readonly defaultEffect: PolicyEffect;
  readonly defaultReasonCode: string;
  readonly rules: readonly PolicyRule[];
}

export interface PolicyContext {
  readonly feature: string;
  readonly jurisdiction: string;
  readonly ageBand: AgeBand;
}

export interface PolicyDecision {
  readonly effect: PolicyEffect;
  readonly reasonCode: string;
  readonly policyId: string;
  readonly policyVersion: string;
  readonly matchedRuleId: string | null;
}
