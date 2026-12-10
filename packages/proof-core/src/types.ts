export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };

export interface EvidenceBody {
  readonly protocol: "lockout-evidence/v1";
  readonly tenantId: string;
  readonly streamId: string;
  readonly sequence: number;
  readonly recordedAt: string;
  readonly eventType: string;
  readonly policyId: string;
  readonly policyVersion: string;
  readonly payload: JsonValue;
  readonly previousHash: string | null;
}

export interface EvidenceSignature {
  readonly algorithm: "Ed25519";
  readonly keyId: string;
  readonly value: string;
}

export interface EvidenceRecord extends EvidenceBody {
  readonly hash: string;
  readonly signature: EvidenceSignature;
}

export interface EvidenceInput {
  readonly tenantId: string;
  readonly streamId: string;
  readonly recordedAt: string;
  readonly eventType: string;
  readonly policyId: string;
  readonly policyVersion: string;
  readonly payload: JsonValue;
}

export type VerificationFailureCode =
  | "EMPTY_CHAIN"
  | "INVALID_RECORD"
  | "SEQUENCE_GAP"
  | "TENANT_MISMATCH"
  | "STREAM_MISMATCH"
  | "PREVIOUS_HASH_MISMATCH"
  | "HASH_MISMATCH"
  | "UNKNOWN_KEY"
  | "SIGNATURE_INVALID"
  | "CHECKPOINT_COUNT_MISMATCH"
  | "CHECKPOINT_HEAD_MISMATCH"
  | "CHECKPOINT_SCOPE_MISMATCH"
  | "UNKNOWN_CHECKPOINT_KEY"
  | "CHECKPOINT_SIGNATURE_INVALID"
  | "CHECKPOINT_PROTOCOL_INVALID";

export interface VerificationReport {
  readonly status: "verified" | "invalid";
  readonly recordsChecked: number;
  readonly headHash: string | null;
  readonly failure?: {
    readonly code: VerificationFailureCode;
    readonly sequence?: number;
    readonly message: string;
  };
}

export type TrustedPublicKeys = ReadonlyMap<string, CryptoKey>;

export interface EvidenceCheckpointBody {
  readonly protocol: "lockout-checkpoint/v1";
  readonly checkpointId: string;
  readonly tenantId: string;
  readonly streamId: string;
  readonly recordCount: number;
  readonly headHash: string;
  readonly issuedAt: string;
}

export interface EvidenceCheckpointSignature {
  readonly algorithm: "Ed25519";
  readonly keyId: string;
  readonly value: string;
}

export interface SignedEvidenceCheckpoint {
  readonly checkpoint: EvidenceCheckpointBody;
  readonly signature: EvidenceCheckpointSignature;
}
