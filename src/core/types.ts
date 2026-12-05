/**
 * Core types for policy artifacts, enforcement, receipts and the continuity chain.
*/
import type { HashHex, SignatureBase64, SaltHex } from '../crypto/types.js';

// ── Subject ──────────────────────────

export interface SubjectIdentifier {
  bytes_hash: HashHex;
  metadata_hash: HashHex;
}

export interface SubjectMetadata {
  filename?: string;
  creation_timestamp?: string;
  author?: string;
  version?: string;
  content_type?: string;
  [key: string]: unknown;
}

// ── Enforcement ──────────────────────────────

export type EnforcementAction =
  | 'TERMINATE'           // immediate kill
  | 'QUARANTINE'          // phantom execution
  | 'NETWORK_ISOLATE'     // sever network, continue local
  | 'SAFE_STATE'          // return-to-home / controlled shutdown
  | 'KEY_REVOKE'          // invalidate crypto keys
  | 'TOKEN_INVALIDATE'    // revoke access tokens
  | 'ACTUATOR_DISCONNECT' // sever physical actuator connections
  | 'ALERT_ONLY';         // log without enforcement (gradual deployment)

export type MeasurementType =
  | 'EXECUTABLE_IMAGE' | 'LOADED_MODULES' | 'CONTAINER_IMAGE'
  | 'CONFIG_MANIFEST'  | 'SBOM'           | 'TEE_QUOTE'
  | 'MEMORY_REGIONS'   | 'CONTROL_FLOW'   | 'FILE_SYSTEM_STATE'
  | 'NETWORK_CONFIG';

export interface EnforcementParams {
  measurement_cadence_ms: number;
  ttl_seconds: number;
  enforcement_triggers: EnforcementAction[];
  re_attestation_required: boolean;
  measurement_types: MeasurementType[];
  behavioral_baseline?: BehavioralBaselineRef; // optional behavioral baseline reference
}

/** Inline behavioral baseline reference for EnforcementParams (behavioral-drift guard) */
export interface BehavioralBaselineRef {
  permitted_tools: string[];
  forbidden_sequences: string[][];
  rate_limits: Record<string, number>;
}

// ── Policy & Disclosure ──────────────────────────

export type Sensitivity = 'S1_LOW' | 'S2_MODERATE' | 'S3_HIGH' | 'S4_CRITICAL';
export type DisclosureMode = 'PROOF_ONLY' | 'REVEAL_MIN' | 'REVEAL_FULL';

export interface ClaimRecord {
  claim_id: string;
  sensitivity: Sensitivity;
  substitutes: string[];
  inference_risks: string[];
  permitted_modes: DisclosureMode[];
}

export interface SubstitutionRule {
  original_claim_id: string;
  substitute_claim_id: string;
  conditions: Record<string, unknown>;
}

export interface DisclosurePolicy {
  claims_taxonomy: ClaimRecord[];
  substitution_rules: SubstitutionRule[];
}

// ── Evidence Commitment ───────────────────────────────────

export interface EvidenceCommitmentRecord {
  commitment: HashHex;
  salt: SaltHex;
  label: string;
}

// ── Policy Artifact ────────────────────────

export interface PolicyArtifact {
  schema_version: string;
  protocol_version: string;
  subject_identifier: SubjectIdentifier;
  policy_reference: HashHex;
  policy_version: number;
  sealed_hash: HashHex;
  seal_salt: SaltHex;                          // stored for audit
  issued_timestamp: string;
  effective_timestamp: string;
  expiration_timestamp: string | null;
  issuer_identifier: string;
  enforcement_parameters: EnforcementParams;
  disclosure_policy: DisclosurePolicy;
  evidence_commitments: EvidenceCommitmentRecord[];
  signature: SignatureBase64;
}

// ── Receipts ─────────────────────────────────────────
// V3: Generated for EVERY measurement, not just drift: each measurement generates a signed
// receipt, match or mismatch.

export interface SignedReceipt {
  receipt_id: string;
  subject_identifier: SubjectIdentifier;
  artifact_reference: HashHex;
  current_hash: string;
  sealed_hash: string;
  drift_detected: boolean;
  drift_description: string | null;
  enforcement_action: EnforcementAction | null;
  measurement_type: string;                    // V3: which measurement was performed
  timestamp: string;
  sequence_number: number;
  previous_leaf_hash: HashHex | null;
  portal_signature: SignatureBase64;
}

// ── Continuity Chain ──────────────────────────────────

export type EventType =
  | 'GENESIS'
  | 'POLICY_ISSUANCE'
  | 'INTERACTION_RECEIPT'
  | 'REVOCATION'              // V3: mid-session revocation
  | 'ATTESTATION'
  | 'ANCHOR_BATCH'
  | 'DISCLOSURE'
  | 'SUBSTITUTION'
  | 'KEY_ROTATION'            // V3: key lifecycle event
  | 'BEHAVIORAL_DRIFT'        // behavioral pattern deviation
  | 'DELEGATION'              // sub-agent delegation
  | 'DEGRADATION'             // graceful-degradation event
  | 'RE_ATTESTATION';         // TTL re-attestation

export interface GenesisPayload {
  protocol_version: string;
  taxonomy_version: string;
  root_fingerprint: string;
  specification_hash: HashHex;
  marker: 'GENESIS';
}

export interface ContinuityEvent {
  schema_version: string;
  protocol_version: string;
  event_type: EventType;
  event_id: string;
  sequence_number: number;
  timestamp: string;
  previous_leaf_hash: HashHex | null;
  leaf_hash: HashHex;
  payload: unknown;
  payload_hash: HashHex;
  event_signature: SignatureBase64;
}

export interface StructuralMetadata {
  schema_version: string;
  protocol_version: string;
  event_type: EventType;
  event_id: string;
  sequence_number: number;
  timestamp: string;
  previous_leaf_hash: HashHex | null;
}

// NOTE: the legacy continuity CheckpointReference / AnchorBatchPayload / EvidenceBundle types
// were removed (P4 + publish-hardening L-6) — they were unreachable after the continuity-evidence
// path was deleted. The canonical evidence types live in src/sep (SepBundle, SignedCheckpoint).

// ── Disclosure ────────────────────────────────────────

export interface DisclosureRequest {
  requested_claim_id: string;
  requester_id: string;
  mode: DisclosureMode;
  timestamp: string;
}

export interface SubstitutionReceipt {
  receipt_id: string;
  original_claim_id: string;
  substitute_claim_id: string | null;
  policy_version: number;
  reason_code: string;
  timestamp: string;
  chain_sequence_ref: number;
  signature: SignatureBase64;
}

// ── Portal State Machine ─────────────────────────

export type PortalState =
  | 'INITIALIZATION'
  | 'ARTIFACT_VERIFICATION'
  | 'ACTIVE_MONITORING'
  | 'DRIFT_DETECTED'
  | 'PHANTOM_QUARANTINE'
  | 'SAFE_STATE'             // Graceful degradation (TTL expiry)
  | 'TERMINATED';

export type VerificationTier = 'BRONZE' | 'SILVER' | 'GOLD';

// ── Revocation (V3) ────────────────────────────────────────────
// "An administrator pushes a REVOCATION event
// to the continuity chain, invalidating the agent's active policy artifact."

export interface RevocationRecord {
  artifact_sealed_hash: HashHex;
  reason: string;
  revoked_by: string;                         // issuer pk hex
  timestamp: string;
}

// ── Quarantine ────────────────────────────────────────

export interface QuarantineState {
  active: boolean;
  started_at: string | null;
  inputs_captured: number;
  outputs_severed: boolean;
  forensic_buffer: Array<{ timestamp: string; type: string; data: unknown }>;
  forensic_receipts?: string[];  // Receipt IDs from forensic capture
}

// ── Delegation ──────────────────────────────────────

export interface DelegationRecord {
  sub_agent_id: string;
  parent_artifact_reference: HashHex;
  child_artifact: PolicyArtifact;
  permitted_tools: string[];
  ttl_seconds: number;
  delegation_timestamp: string;
  chain_sequence: number;
}

// ── Key Lifecycle ──────────────────────────────────────────────

export interface KeyRotationRecord {
  keypair_type: string;            // e.g. 'issuer', 'portal', 'chain'
  old_public_key: string;
  new_public_key: string;
  reason: string;
  rotation_timestamp: string;
  chain_sequence: number;
}

// ── Sensitivity Level Aliases ────────────────────────────────────
// Existing Sensitivity type uses S1_LOW etc. These aliases map to the short forms.
export type SensitivityLevel = 'S1' | 'S2' | 'S3' | 'S4';
