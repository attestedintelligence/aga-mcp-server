/**
 * Runtime lead PF-15 (repository read, 2026-12-04), part by part.
 *
 * (b) A non-finite TTL failed open: Math.min(NaN, x) is NaN, NaN <= 0 is false, so deriveArtifact
 *     issued a child with ttl NaN, and isExpired / isWithinPeriod compare against NaN as "live".
 *     Reachable through the library API only: the MCP tool's zod schema refuses NaN, and JSON
 *     cannot carry it. Fixed: non-finite values fail closed.
 * (d) createGovernanceWrapper let a governed call through when the portal is in
 *     PHANTOM_QUARANTINE but no active quarantine record is attached. The MCP server always sets
 *     both together, so this too is reachable through the library API only. Fixed: the state
 *     alone denies; the record only decides whether the input is captured.
 * (a) and (c) are behaviour by design that a published sentence overstated. The tests below pin
 *     that behaviour so a change to it is deliberate; the sentence is corrected in the tool
 *     description.
 */
import { describe, it, expect } from 'vitest';
import { generateKeyPair } from '../../src/crypto/sign.js';
import { sha256Str } from '../../src/crypto/hash.js';
import { computeSubjectIdFromString } from '../../src/core/subject.js';
import { performAttestation } from '../../src/core/attestation.js';
import { generateArtifact } from '../../src/core/artifact.js';
import { deriveArtifact, validateDelegation } from '../../src/core/delegation.js';
import { isExpired, isWithinPeriod } from '../../src/utils/timestamp.js';
import { Portal } from '../../src/core/portal.js';
import { createGovernanceWrapper } from '../../src/middleware/governance.js';

function parent(issuerKP: ReturnType<typeof generateKeyPair>, ttl = 3600) {
  const subId = computeSubjectIdFromString('def agent(): pass', { filename: 'agent.py', version: '1.0' });
  const att = performAttestation({ subject_identifier: subId, policy_reference: sha256Str('pol'), evidence_items: [] });
  return generateArtifact({
    subject_identifier: subId, policy_reference: sha256Str('pol'), policy_version: 1,
    sealed_hash: att.sealed_hash!, seal_salt: att.seal_salt!,
    enforcement_parameters: {
      measurement_cadence_ms: 100, ttl_seconds: ttl,
      enforcement_triggers: ['QUARANTINE', 'TERMINATE'],
      re_attestation_required: true,
      measurement_types: ['EXECUTABLE_IMAGE', 'CONFIG_MANIFEST'],
    },
    disclosure_policy: { claims_taxonomy: [], substitution_rules: [] },
    evidence_commitments: att.evidence_commitments, issuer_keypair: issuerKP,
  });
}
const req = (ttl: number) => ({ enforcement_triggers: ['QUARANTINE' as const], measurement_types: ['EXECUTABLE_IMAGE' as const], requested_ttl_seconds: ttl, delegation_purpose: 't' });

describe('PF-15 (b): non-finite TTL fails closed', () => {
  const kp = generateKeyPair();
  it('deriveArtifact refuses a NaN requested TTL', () => {
    expect(deriveArtifact(parent(kp), req(NaN), kp).success).toBe(false);
  });
  it('deriveArtifact refuses an infinite requested TTL', () => {
    expect(deriveArtifact(parent(kp), req(Infinity), kp).success).toBe(false);
  });
  it('isExpired treats a NaN TTL or an unparseable issue time as expired', () => {
    expect(isExpired(new Date().toISOString(), NaN)).toBe(true);
    expect(isExpired('not a time', 3600)).toBe(true);
  });
  it('isExpired treats an infinite TTL, or one whose end time overflows, as expired', () => {
    expect(isExpired(new Date().toISOString(), Infinity)).toBe(true);
    expect(isExpired(new Date().toISOString(), Number.MAX_VALUE)).toBe(true);
  });
  it('isWithinPeriod treats an unparseable bound as outside the period', () => {
    const now = new Date().toISOString();
    expect(isWithinPeriod(now, 'not a time')).toBe(false);
    expect(isWithinPeriod(now, '2000-01-01T00:00:00Z', 'not a time')).toBe(false);
  });
  it('isWithinPeriod treats an unparseable now as outside the period', () => {
    expect(isWithinPeriod('not a time', '2000-01-01T00:00:00Z')).toBe(false);
    expect(isWithinPeriod('not a time', '2000-01-01T00:00:00Z', '2099-01-01T00:00:00Z')).toBe(false);
  });
  it('controls: a finite TTL still derives and clamps; ordinary times behave as before', () => {
    const r = deriveArtifact(parent(kp), req(1800), kp);
    expect(r.success).toBe(true);
    expect(r.effective_ttl_seconds).toBeLessThanOrEqual(1800);
    expect(isExpired(new Date().toISOString(), 3600)).toBe(false);
    expect(isExpired('2000-01-01T00:00:00Z', 1)).toBe(true);
    expect(isWithinPeriod(new Date().toISOString(), '2000-01-01T00:00:00Z')).toBe(true);
    expect(isWithinPeriod(new Date().toISOString(), '2000-01-01T00:00:00Z', null)).toBe(true);
  });
});

describe('PF-15 (d): the quarantine state alone denies', () => {
  const j = (x: unknown) => ({ content: [{ type: 'text' as const, text: JSON.stringify(x) }] });
  const ok = async () => j({ success: true });
  it('denies a governed call in PHANTOM_QUARANTINE with no quarantine record', async () => {
    const portal = new Portal();
    portal.state = 'PHANTOM_QUARANTINE';
    const body = JSON.parse((await createGovernanceWrapper(portal, { current: null }, 'measure_integrity')(ok)({})).content[0].text);
    expect(body.success).toBe(false);
    expect(body.error).toContain('GOVERNANCE_QUARANTINED');
  });
});

describe('PF-15 (a), (c): behaviour by design, pinned', () => {
  const kp = generateKeyPair();
  it('(a) a child may drop every enforcement trigger and measurement type (a subset, so weaker enforcement)', () => {
    const r = deriveArtifact(parent(kp), { enforcement_triggers: [], measurement_types: [], requested_ttl_seconds: 60, delegation_purpose: 't' }, kp);
    expect(r.success).toBe(true);
    expect(r.child_artifact!.enforcement_parameters.enforcement_triggers).toEqual([]);
  });
  it('(c) validateDelegation compares scope fields only; it does not check who signed the child', () => {
    const p = parent(kp);
    const other = generateKeyPair();
    const child = deriveArtifact(p, req(60), other).child_artifact!;
    expect(validateDelegation(p, child).valid).toBe(true);
  });
});
