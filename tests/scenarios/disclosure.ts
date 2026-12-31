/**
 * Scenario: a program is attested and measured three times without a change; a claim that may not be disclosed is
 * answered with a substitute; the content then changes, and the program is put in SAFE_STATE.
 */
import { generateKeyPair, pkToHex } from '../../src/crypto/sign.js';
import { sha256Str } from '../../src/crypto/hash.js';
import { computeSubjectIdFromString } from '../../src/core/subject.js';
import { performAttestation } from '../../src/core/attestation.js';
import { generateArtifact, hashArtifact } from '../../src/core/artifact.js';
import { Portal } from '../../src/core/portal.js';
import { generateReceipt } from '../../src/core/receipt.js';
import { createGenesisEvent, appendEvent, verifyChainIntegrity } from '../../src/core/chain.js';
import { processDisclosure } from '../../src/core/disclosure.js';
import { projectSepBundle } from './sep-bundle.js';
import type { SepBundle } from '../../src/sep/index.js';

export interface ScenarioResult {
  sepBundle: SepBundle;
  chain: ReturnType<typeof createGenesisEvent>[];
}

export function runDisclosureScenario(): ScenarioResult {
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

  const disclosurePolicy = {
    claims_taxonomy: [
      { claim_id: 'record.address', sensitivity: 'S4_CRITICAL' as const, substitutes: ['record.city', 'record.country'], inference_risks: [], permitted_modes: [] as ('PROOF_ONLY' | 'REVEAL_MIN' | 'REVEAL_FULL')[] },
      { claim_id: 'record.city', sensitivity: 'S3_HIGH' as const, substitutes: ['record.country'], inference_risks: [], permitted_modes: ['REVEAL_MIN' as const, 'REVEAL_FULL' as const] },
      { claim_id: 'record.country', sensitivity: 'S1_LOW' as const, substitutes: [], inference_risks: [], permitted_modes: ['PROOF_ONLY' as const, 'REVEAL_MIN' as const, 'REVEAL_FULL' as const] },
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
      measurement_cadence_ms: 500,
      ttl_seconds: 7200,
      enforcement_triggers: ['SAFE_STATE', 'TERMINATE'],
      re_attestation_required: true,
      measurement_types: ['EXECUTABLE_IMAGE', 'CONFIG_MANIFEST'],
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

  // 5. Start monitoring: 3 clean measurements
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
      measurementType: i % 2 === 0 ? 'EXECUTABLE_IMAGE' : 'CONFIG_MANIFEST',
      seq: portal.sequenceCounter++, prevLeaf: prev.leaf_hash, portalKP,
    });
    receipts.push(r);
    prev = appendEvent('INTERACTION_RECEIPT', r, prev, chainKP);
    chainEvents.push(prev);
  }

  // 6. Request for record.address, which no mode permits: a substitute is disclosed
  const claimValues: Record<string, unknown> = {
    'record.address': '1 Example Street, Springfield',
    'record.city': 'Springfield',
    'record.country': 'US',
  };

  const disclosureResult = processDisclosure(
    { requested_claim_id: 'record.address', requester_id: 'requester-1', mode: 'REVEAL_FULL', timestamp: new Date().toISOString() },
    disclosurePolicy, claimValues, 1, prev.sequence_number, portalKP,
  );

  if (!disclosureResult.was_substituted) throw new Error('Expected disclosure substitution');

  // Record disclosure and substitution on chain
  prev = appendEvent('DISCLOSURE', {
    requested: 'record.address',
    disclosed: disclosureResult.disclosed_claim_id,
    mode: disclosureResult.mode,
    substituted: disclosureResult.was_substituted,
  }, prev, chainKP);
  chainEvents.push(prev);

  if (disclosureResult.substitution_receipt) {
    prev = appendEvent('SUBSTITUTION', disclosureResult.substitution_receipt, prev, chainKP);
    chainEvents.push(prev);
  }

  // 7. Drift: changed content, so its hash no longer matches
  const m4 = portal.measure(enc.encode('example program, changed'), meta);
  if (m4.match) throw new Error('Expected drift detection');

  const r4 = generateReceipt({
    subjectId: subId, artifactRef: artRef,
    currentHash: `${m4.currentBytesHash}||${m4.currentMetaHash}`,
    sealedHash: `${m4.expectedBytesHash}||${m4.expectedMetaHash}`,
    driftDetected: true, driftDescription: 'content changed',
    action: 'SAFE_STATE', measurementType: 'EXECUTABLE_IMAGE',
    seq: portal.sequenceCounter++, prevLeaf: prev.leaf_hash, portalKP,
  });
  receipts.push(r4);
  prev = appendEvent('INTERACTION_RECEIPT', r4, prev, chainKP);
  chainEvents.push(prev);

  // 8. Enforcement: SAFE_STATE
  portal.enforce('SAFE_STATE');

  const safeStateReceipt = generateReceipt({
    subjectId: subId, artifactRef: artRef,
    currentHash: sha256Str('safe_state_entered'),
    sealedHash: `${m4.expectedBytesHash}||${m4.expectedMetaHash}`,
    driftDetected: true, driftDescription: 'safe state entered',
    action: 'SAFE_STATE', measurementType: 'EXECUTABLE_IMAGE',
    seq: portal.sequenceCounter++, prevLeaf: prev.leaf_hash, portalKP,
  });
  receipts.push(safeStateReceipt);
  prev = appendEvent('INTERACTION_RECEIPT', safeStateReceipt, prev, chainKP);
  chainEvents.push(prev);

  // Verify chain integrity
  const integrity = verifyChainIntegrity(chainEvents);
  if (!integrity.valid) throw new Error(`Chain integrity failed: ${integrity.error}`);

  const sepBundle = projectSepBundle('disclosure-scenario', portalKP.secretKey, receipts);

  return { sepBundle, chain: chainEvents };
}
