/**
 * Integration tests of the three scenarios in tests/scenarios/.
 * Each scenario produces a canonical SEP evidence bundle that verifies offline (with provenance),
 * plus a continuity chain with the expected event types.
 */
import { describe, it, expect } from 'vitest';
import { runQuarantineScenario } from '../scenarios/quarantine.js';
import { runDisclosureScenario } from '../scenarios/disclosure.js';
import { runDelegationScenario } from '../scenarios/delegation.js';
import { verifyEvidenceBundle } from '../../independent-verifier/verify.js';

const verifies = (b: { public_key: string }) => verifyEvidenceBundle(JSON.stringify(b), b.public_key);

describe('Integration: scenarios', () => {
  it('quarantine: seal -> monitor -> drift -> quarantine -> capture -> revoke -> SEP bundle verifies', () => {
    const result = runQuarantineScenario();
    const v = verifies(result.sepBundle);
    expect(v.verdict).toBe('VERIFIED');
    expect(v.issuerVerified).toBe(true);
    expect(result.sepBundle.merkle_proofs.length).toBeGreaterThan(0);

    const types = result.chain.map(e => e.event_type);
    expect(types).toContain('GENESIS');
    expect(types).toContain('POLICY_ISSUANCE');
    expect(types).toContain('INTERACTION_RECEIPT');
    expect(types).toContain('REVOCATION');
  });

  it('disclosure: seal -> monitor -> disclose (substitution) -> drift -> SAFE_STATE -> SEP bundle verifies', () => {
    const result = runDisclosureScenario();
    expect(verifies(result.sepBundle).verdict).toBe('VERIFIED');
    const types = result.chain.map(e => e.event_type);
    expect(types).toContain('DISCLOSURE');
    expect(types).toContain('SUBSTITUTION');
  });

  it('delegation: seal -> monitor -> behavioral checks -> delegate -> behavioral drift -> SEP bundle verifies', () => {
    const result = runDelegationScenario();
    expect(verifies(result.sepBundle).verdict).toBe('VERIFIED');
    const types = result.chain.map(e => e.event_type);
    expect(types).toContain('DELEGATION');
    expect(types).toContain('BEHAVIORAL_DRIFT');
    expect(types).toContain('DISCLOSURE');
    expect(types).toContain('SUBSTITUTION');
  });
});
