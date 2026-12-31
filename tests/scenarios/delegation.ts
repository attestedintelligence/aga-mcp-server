/**
 * Scenario: an agent is attested with a baseline for its tool calls, measured, and delegates to a second agent; a claim
 * that may not be disclosed is answered with a substitute; the agent then calls its tools in a forbidden order.
 */
import { generateKeyPair, pkToHex } from '../../src/crypto/sign.js';
import { sha256Str } from '../../src/crypto/hash.js';
import { computeSubjectIdFromString } from '../../src/core/subject.js';
import { performAttestation } from '../../src/core/attestation.js';
import { generateArtifact, hashArtifact } from '../../src/core/artifact.js';
import { Portal } from '../../src/core/portal.js';
import { generateReceipt } from '../../src/core/receipt.js';
import { createGenesisEvent, appendEvent, verifyChainIntegrity } from '../../src/core/chain.js';
import { BehavioralMonitor } from '../../src/core/behavioral.js';
import { deriveArtifact } from '../../src/core/delegation.js';
import { processDisclosure } from '../../src/core/disclosure.js';
import { projectSepBundle } from './sep-bundle.js';
import type { SepBundle } from '../../src/sep/index.js';

export interface ScenarioResult {
  sepBundle: SepBundle;
  chain: ReturnType<typeof createGenesisEvent>[];
}

export function runDelegationScenario(): ScenarioResult {
  const enc = new TextEncoder();

  // 1. Generate keypairs
  const issuerKP = generateKeyPair();
  const portalKP = generateKeyPair();
  const chainKP = generateKeyPair();

  // 2. Create subject
  const agentCode = 'example agent, version 1';
  const agentMeta = { filename: 'agent.wasm', version: '1.0.0', author: 'example', content_type: 'application/wasm' };
  const subId = computeSubjectIdFromString(agentCode, agentMeta);

  // 3. Attest and seal, with a baseline for the tool calls
  const att = performAttestation({
    subject_identifier: subId,
    policy_reference: sha256Str('example-policy'),
    evidence_items: [
      { label: 'code_review', content: 'approved' },
      { label: 'tool_list', content: 'web_search, code_execute, file_read, summarize' },
    ],
  });

  const disclosurePolicy = {
    claims_taxonomy: [
      { claim_id: 'agent.model_weights_hash', sensitivity: 'S4_CRITICAL' as const, substitutes: ['agent.model_family', 'agent.model_generation'], inference_risks: [], permitted_modes: [] as ('PROOF_ONLY' | 'REVEAL_MIN' | 'REVEAL_FULL')[] },
      { claim_id: 'agent.model_family', sensitivity: 'S2_MODERATE' as const, substitutes: ['agent.model_generation'], inference_risks: [], permitted_modes: ['REVEAL_MIN' as const, 'REVEAL_FULL' as const] },
      { claim_id: 'agent.model_generation', sensitivity: 'S1_LOW' as const, substitutes: [], inference_risks: [], permitted_modes: ['PROOF_ONLY' as const, 'REVEAL_MIN' as const, 'REVEAL_FULL' as const] },
    ],
    substitution_rules: [],
  };

  const artifact = generateArtifact({
    subject_identifier: subId,
    policy_reference: sha256Str('example-policy'),
    policy_version: 1,
    sealed_hash: att.sealed_hash!,
    seal_salt: att.seal_salt!,
    enforcement_parameters: {
      measurement_cadence_ms: 200,
      ttl_seconds: 3600,
      enforcement_triggers: ['QUARANTINE', 'TERMINATE', 'SAFE_STATE'],
      re_attestation_required: true,
      measurement_types: ['EXECUTABLE_IMAGE', 'LOADED_MODULES', 'CONFIG_MANIFEST'],
      behavioral_baseline: {
        permitted_tools: ['web_search', 'code_execute', 'file_read', 'summarize'],
        forbidden_sequences: [['file_read', 'web_search', 'code_execute']],
        rate_limits: { web_search: 20, code_execute: 10, file_read: 30, summarize: 50 },
      },
    },
    disclosure_policy: disclosurePolicy,
    evidence_commitments: att.evidence_commitments,
    issuer_keypair: issuerKP,
  });

  const artRef = hashArtifact(artifact);

  // 4. Init chain
  const genesis = createGenesisEvent(chainKP, sha256Str('example-specification'));
  const chainEvents: ReturnType<typeof createGenesisEvent>[] = [genesis];
  let prev = genesis;

  prev = appendEvent('POLICY_ISSUANCE', { artifact_hash: artRef }, prev, chainKP);
  chainEvents.push(prev);

  // 5. Start monitoring: 3 clean measurements + 3 clean behavioral checks
  const portal = new Portal();
  portal.loadArtifact(artifact, pkToHex(issuerKP.publicKey));

  const receipts: ReturnType<typeof generateReceipt>[] = [];

  // 3 clean measurements
  for (let i = 0; i < 3; i++) {
    const m = portal.measure(enc.encode(agentCode), agentMeta);
    const r = generateReceipt({
      subjectId: subId, artifactRef: artRef,
      currentHash: `${m.currentBytesHash}||${m.currentMetaHash}`,
      sealedHash: `${m.expectedBytesHash}||${m.expectedMetaHash}`,
      driftDetected: false, driftDescription: null, action: null,
      measurementType: 'EXECUTABLE_IMAGE', seq: portal.sequenceCounter++,
      prevLeaf: prev.leaf_hash, portalKP,
    });
    receipts.push(r);
    prev = appendEvent('INTERACTION_RECEIPT', r, prev, chainKP);
    chainEvents.push(prev);
  }

  // 3 clean behavioral checks
  const monitor = new BehavioralMonitor();
  monitor.setBaseline({
    permitted_tools: ['web_search', 'code_execute', 'file_read', 'summarize'],
    forbidden_sequences: [['file_read', 'web_search', 'code_execute']],
    rate_limits: { web_search: 20, code_execute: 10, file_read: 30, summarize: 50 },
    window_ms: 60000,
  });
  monitor.recordInvocation('web_search', sha256Str('search_query_1'));
  monitor.recordInvocation('summarize', sha256Str('summarize_args_1'));
  monitor.recordInvocation('file_read', sha256Str('file_read_args_1'));
  const cleanBehavior = monitor.measure();
  if (cleanBehavior.drift_detected) throw new Error('Unexpected behavioral drift in clean phase');

  // 6. Delegate to a second agent: fewer triggers and measurement types, shorter TTL
  const delegation = deriveArtifact(artifact, {
    enforcement_triggers: ['TERMINATE', 'SAFE_STATE'], // no QUARANTINE
    measurement_types: ['EXECUTABLE_IMAGE', 'CONFIG_MANIFEST'], // no LOADED_MODULES
    requested_ttl_seconds: 1800, // half of parent
    delegation_purpose: 'summarize documents',
  }, issuerKP);

  if (!delegation.success) throw new Error(`Delegation failed: ${delegation.error}`);

  prev = appendEvent('DELEGATION', {
    sub_agent_id: 'second-agent',
    parent_artifact_reference: artRef,
    child_artifact_hash: delegation.child_artifact_hash,
    permitted_tools: ['summarize'],
    effective_ttl_seconds: delegation.effective_ttl_seconds,
    scope_reduction: delegation.scope_reduction,
  }, prev, chainKP);
  chainEvents.push(prev);

  // 7. Request for agent.model_weights_hash, which no mode permits: a substitute is disclosed
  const claimValues: Record<string, unknown> = {
    'agent.model_weights_hash': 'sha256:a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2',
    'agent.model_family': 'example-model',
    'agent.model_generation': 'generation-1',
  };

  const disclosureResult = processDisclosure(
    { requested_claim_id: 'agent.model_weights_hash', requester_id: 'requester-1', mode: 'REVEAL_FULL', timestamp: new Date().toISOString() },
    disclosurePolicy, claimValues, 1, prev.sequence_number, portalKP,
  );

  if (!disclosureResult.was_substituted) throw new Error('Expected disclosure substitution');

  prev = appendEvent('DISCLOSURE', {
    requested: 'agent.model_weights_hash',
    disclosed: disclosureResult.disclosed_claim_id,
    mode: disclosureResult.mode,
    substituted: disclosureResult.was_substituted,
  }, prev, chainKP);
  chainEvents.push(prev);

  if (disclosureResult.substitution_receipt) {
    prev = appendEvent('SUBSTITUTION', disclosureResult.substitution_receipt, prev, chainKP);
    chainEvents.push(prev);
  }

  // 8. Behavioral drift: the forbidden order file_read, web_search, code_execute
  monitor.recordInvocation('file_read', sha256Str('file_read_args_2'));
  monitor.recordInvocation('web_search', sha256Str('search_query_2'));
  monitor.recordInvocation('code_execute', sha256Str('code_args_1'));

  const driftMeasurement = monitor.measure();
  if (!driftMeasurement.drift_detected) throw new Error('Expected behavioral drift from forbidden sequence');

  // Record behavioral drift event
  prev = appendEvent('BEHAVIORAL_DRIFT', {
    drift_type: 'FORBIDDEN_SEQUENCE',
    violations: driftMeasurement.violations,
    behavioral_hash: driftMeasurement.behavioral_hash,
    window: { start: driftMeasurement.window_start, end: driftMeasurement.window_end },
  }, prev, chainKP);
  chainEvents.push(prev);

  // Generate drift receipt
  const driftReceipt = generateReceipt({
    subjectId: subId, artifactRef: artRef,
    currentHash: driftMeasurement.behavioral_hash,
    sealedHash: `${subId.bytes_hash}||${subId.metadata_hash}`,
    driftDetected: true, driftDescription: 'behavioral drift: forbidden order of calls',
    action: 'TERMINATE', measurementType: 'EXECUTABLE_IMAGE',
    seq: portal.sequenceCounter++, prevLeaf: prev.leaf_hash, portalKP,
  });
  receipts.push(driftReceipt);
  prev = appendEvent('INTERACTION_RECEIPT', driftReceipt, prev, chainKP);
  chainEvents.push(prev);

  // Verify chain integrity
  const integrity = verifyChainIntegrity(chainEvents);
  if (!integrity.valid) throw new Error(`Chain integrity failed: ${integrity.error}`);

  const sepBundle = projectSepBundle('delegation-scenario', portalKP.secretKey, receipts);

  return { sepBundle, chain: chainEvents };
}
