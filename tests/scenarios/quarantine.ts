/**
 * Scenario: a program is attested and measured three times without a change; its content then changes, it is
 * put in quarantine, three inputs are captured, and its policy artifact is revoked.
 */
import { generateKeyPair, pkToHex } from '../../src/crypto/sign.js';
import { sha256Str } from '../../src/crypto/hash.js';
import { computeSubjectIdFromString } from '../../src/core/subject.js';
import { performAttestation } from '../../src/core/attestation.js';
import { generateArtifact, hashArtifact } from '../../src/core/artifact.js';
import { Portal } from '../../src/core/portal.js';
import { generateReceipt } from '../../src/core/receipt.js';
import { createGenesisEvent, appendEvent, verifyChainIntegrity } from '../../src/core/chain.js';
import { initQuarantine, captureInput, releaseQuarantine } from '../../src/core/quarantine.js';
import { BehavioralMonitor } from '../../src/core/behavioral.js';
import { projectSepBundle } from './sep-bundle.js';
import type { SepBundle } from '../../src/sep/index.js';

export interface ScenarioResult {
  sepBundle: SepBundle;
  chain: ReturnType<typeof createGenesisEvent>[];
}

export function runQuarantineScenario(): ScenarioResult {
  const enc = new TextEncoder();

  // 1. Generate keypairs
  const issuerKP = generateKeyPair();
  const portalKP = generateKeyPair();
  const chainKP = generateKeyPair();

  // 2. Create subject
  const content = 'example program, version 1';
  const meta = { filename: 'example.bin', version: '1.0.0', author: 'example', content_type: 'application/octet-stream' };
  const subId = computeSubjectIdFromString(content, meta);

  // 3. Attest and seal
  const att = performAttestation({
    subject_identifier: subId,
    policy_reference: sha256Str('example-policy'),
    evidence_items: [
      { label: 'code_review', content: 'approved' },
      { label: 'test_report', content: 'passed' },
    ],
  });

  const artifact = generateArtifact({
    subject_identifier: subId,
    policy_reference: sha256Str('example-policy'),
    policy_version: 1,
    sealed_hash: att.sealed_hash!,
    seal_salt: att.seal_salt!,
    enforcement_parameters: {
      measurement_cadence_ms: 100,
      ttl_seconds: 3600,
      enforcement_triggers: ['QUARANTINE', 'SAFE_STATE'],
      re_attestation_required: true,
      measurement_types: ['EXECUTABLE_IMAGE', 'CONFIG_MANIFEST', 'MEMORY_REGIONS'],
      behavioral_baseline: {
        permitted_tools: ['read_file', 'write_file', 'list_files'],
        forbidden_sequences: [['write_file', 'delete_file']],
        rate_limits: { read_file: 100, write_file: 10, list_files: 50 },
      },
    },
    disclosure_policy: {
      claims_taxonomy: [
        { claim_id: 'record.address', sensitivity: 'S4_CRITICAL', substitutes: ['record.city', 'record.country'], inference_risks: [], permitted_modes: [] },
        { claim_id: 'record.city', sensitivity: 'S2_MODERATE', substitutes: ['record.country'], inference_risks: [], permitted_modes: ['REVEAL_MIN', 'REVEAL_FULL'] },
        { claim_id: 'record.country', sensitivity: 'S1_LOW', substitutes: [], inference_risks: [], permitted_modes: ['PROOF_ONLY', 'REVEAL_MIN', 'REVEAL_FULL'] },
      ],
      substitution_rules: [],
    },
    evidence_commitments: att.evidence_commitments,
    issuer_keypair: issuerKP,
  });

  const artRef = hashArtifact(artifact);

  // 4. Init chain with genesis event
  const genesis = createGenesisEvent(chainKP, sha256Str('example-specification'));
  const chainEvents: ReturnType<typeof createGenesisEvent>[] = [genesis];
  let prev = genesis;

  prev = appendEvent('POLICY_ISSUANCE', { artifact_hash: artRef }, prev, chainKP);
  chainEvents.push(prev);

  // 5. Start monitoring: 3 clean measurements (EXECUTABLE_IMAGE type)
  const portal = new Portal();
  portal.loadArtifact(artifact, pkToHex(issuerKP.publicKey));

  const receipts: ReturnType<typeof generateReceipt>[] = [];
  for (let i = 0; i < 3; i++) {
    const m = portal.measure(enc.encode(content), meta);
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

  // 6. Behavioral monitoring: 3 clean tool invocations
  const monitor = new BehavioralMonitor();
  monitor.setBaseline({
    permitted_tools: ['read_file', 'write_file', 'list_files'],
    forbidden_sequences: [['write_file', 'delete_file']],
    rate_limits: { read_file: 100, write_file: 10, list_files: 50 },
    window_ms: 60000,
  });
  monitor.recordInvocation('read_file', sha256Str('read_arguments_1'));
  monitor.recordInvocation('write_file', sha256Str('write_arguments_1'));
  monitor.recordInvocation('list_files', sha256Str('list_arguments_1'));
  const behavioralCheck = monitor.measure();
  // No drift expected
  if (behavioralCheck.drift_detected) throw new Error('Unexpected behavioral drift');

  // 7. Drift: changed content, so its hash no longer matches
  const m4 = portal.measure(enc.encode('example program, changed'), meta);
  if (m4.match) throw new Error('Expected drift detection');

  const r4 = generateReceipt({
    subjectId: subId, artifactRef: artRef,
    currentHash: `${m4.currentBytesHash}||${m4.currentMetaHash}`,
    sealedHash: `${m4.expectedBytesHash}||${m4.expectedMetaHash}`,
    driftDetected: true, driftDescription: 'content changed',
    action: 'QUARANTINE', measurementType: 'EXECUTABLE_IMAGE',
    seq: portal.sequenceCounter++, prevLeaf: prev.leaf_hash, portalKP,
  });
  receipts.push(r4);
  prev = appendEvent('INTERACTION_RECEIPT', r4, prev, chainKP);
  chainEvents.push(prev);

  // 8. Enforcement: QUARANTINE
  portal.enforce('QUARANTINE');

  // 9. Capture inputs while in quarantine
  const q = initQuarantine();
  captureInput(q, 'command', 'first');
  captureInput(q, 'command', 'second');
  captureInput(q, 'command', 'third');

  const captureReceipt = generateReceipt({
    subjectId: subId, artifactRef: artRef,
    currentHash: sha256Str('captured_inputs'),
    sealedHash: `${m4.expectedBytesHash}||${m4.expectedMetaHash}`,
    driftDetected: true, driftDescription: 'inputs captured in quarantine',
    action: 'QUARANTINE', measurementType: 'EXECUTABLE_IMAGE',
    seq: portal.sequenceCounter++, prevLeaf: prev.leaf_hash, portalKP,
  });
  receipts.push(captureReceipt);
  prev = appendEvent('INTERACTION_RECEIPT', captureReceipt, prev, chainKP);
  chainEvents.push(prev);

  releaseQuarantine(q);

  // 10. Revoke the artifact
  const revocationPayload = {
    artifact_sealed_hash: artifact.sealed_hash,
    reason: 'content changed',
    revoked_by: pkToHex(issuerKP.publicKey),
    timestamp: new Date().toISOString(),
  };
  prev = appendEvent('REVOCATION', revocationPayload, prev, chainKP);
  chainEvents.push(prev);

  // Verify chain integrity
  const integrity = verifyChainIntegrity(chainEvents);
  if (!integrity.valid) throw new Error(`Chain integrity failed: ${integrity.error}`);

  const sepBundle = projectSepBundle('quarantine-scenario', portalKP.secretKey, receipts);

  return { sepBundle, chain: chainEvents };
}
