// aga-verify against VERIFICATION_RULE.md on every committed negative-corpus vector
// (fixtures/negative/vectors), through the same text path as the command line: strict UTF-8,
// the unambiguous parser, then the rule's steps. A vector with options, or whose bytes are not
// UTF-8, runs through the command line itself. Each cell must equal the corpus's `expected`
// for aga-verify, which the corpus marks "needs": "node-mldsa": where this Node.js has no ML-DSA in
// node:crypto, a vector's `without_node_mldsa` value is expected instead. The positive control
// below proves the capability probe on a Node.js that has it, so a broken probe cannot pass as
// "no ML-DSA".
import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyEvidenceBundle, verifySepBundle, exitCodeFor, nodeHasMlDsa65, type VerificationResult } from '../verify';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const VECTORS = join(ROOT, '..', 'fixtures', 'negative', 'vectors');
const CORPUS = join(VECTORS, '..', 'corpus.json');
const corpus = JSON.parse(readFileSync(CORPUS, 'utf8')) as {
  verifiers: Array<{ id: string; needs?: string }>;
  vectors: Array<{ id: string; expected: Record<string, string>; without_node_mldsa?: string; args?: string[] }>;
};
const pins = JSON.parse(readFileSync(join(VECTORS, 'pins.json'), 'utf8')) as Record<string, string | null>;
const NAMES: Record<number, string> = { 0: 'VERIFIED', 1: 'FAILED', 2: 'USAGE', 3: 'UNSUPPORTED_PROFILE', 4: 'FAILED' };
const cell = (r: VerificationResult) => `${NAMES[exitCodeFor(r)]}/${exitCodeFor(r)}`;
const bytes = (id: string) => readFileSync(join(VECTORS, `${id}.json`));
// Only a decoding error means "not UTF-8". A missing or unreadable file throws here, so it fails
// the vector's test instead of being reported as FAILED/1 by the command line, which would pass
// every vector whose expected cell is FAILED/1.
const isUtf8 = (id: string) => { const b = bytes(id); try { new TextDecoder('utf-8', { fatal: true }).decode(b); return true; } catch { return false; } };
// The command line, as fixtures/negative/run.mjs runs it (from source, as cli-pubkey-guard.test.ts
// does): the bundle, the pin, then the vector's options.
const viaCommandLine = (id: string, args: string[]) => {
  const pin = pins[id];
  const p = spawnSync(process.execPath, ['--import', 'tsx', join(ROOT, 'verify.ts'), join(VECTORS, `${id}.json`),
    ...(pin === null ? [] : ['--pubkey', pin]), ...args], { cwd: ROOT, encoding: 'utf8', timeout: 25_000 });
  return `${p.status !== null && p.status in NAMES ? NAMES[p.status] : 'ERROR'}/${p.status ?? p.signal}`;
};

function atLeast(version: string, min: [number, number, number]): boolean {
  const v = version.split('.').map((n) => parseInt(n, 10));
  for (let i = 0; i < 3; i++) { if (v[i] !== min[i]) return v[i] > min[i]; }
  return true;
}

describe('capability probe', () => {
  it('finds ML-DSA-65 in node:crypto on Node.js 24.6.0 or later (positive control)', () => {
    if (atLeast(process.versions.node, [24, 6, 0])) expect(nodeHasMlDsa65()).toBe(true);
    else expect(nodeHasMlDsa65()).toBe(false);
  });
});

describe('aga-verify meets the rule on the negative corpus', () => {
  it('runs every vector the corpus lists, with aga-verify marked as needing ML-DSA in node:crypto', () => {
    expect(corpus.vectors.length).toBe(127);
    expect(corpus.verifiers.find((x) => x.id === 'aga-verify')?.needs).toBe('node-mldsa');
  });
  for (const v of corpus.vectors) {
    it(`${v.id}`, () => {
      const want = !nodeHasMlDsa65() && v.without_node_mldsa ? v.without_node_mldsa : v.expected['aga-verify'];
      // Options (an allow-list, a usage error) and bytes that are not UTF-8 are the command line's
      // to judge; every other vector goes through the API the command line calls.
      if (!isUtf8(v.id) || v.args !== undefined) {
        expect(viaCommandLine(v.id, v.args ?? [])).toBe(want);
        return;
      }
      const raw = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes(v.id));
      const r = verifyEvidenceBundle(raw, pins[v.id] ?? undefined);
      expect(cell(r)).toBe(want);
      if (r.verdict === 'VERIFIED') expect(r.keyTrust).toBe(pins[v.id] ? 'pinned' : 'none');
    }, 30_000);
  }
});

describe('the rule on parsed values', () => {
  const s1 = () => JSON.parse(readFileSync(join(VECTORS, 's1-valid-pinned.json'), 'utf8'));
  const PIN = pins['s1-valid-pinned']!;

  it('a genuine bundle verifies with provenance and reports its class (control)', () => {
    const r = verifySepBundle(s1(), PIN);
    expect(r.verdict).toBe('VERIFIED');
    expect(r.suiteClass).toBe('classical');
    expect(r.keyTrust).toBe('pinned');
    expect(r.timeEvidence).toBe('signer-clock');
    expect(r.continuity).toBe('not-applicable');
  });

  it('the allow-list: hybrid only refuses a classical bundle with reason policy (exit 4)', () => {
    const r = verifySepBundle(s1(), PIN, { allow: ['ML-DSA-65+Ed25519-SHA256-JCS'] });
    expect(r.verdict).toBe('FAILED');
    expect(r.reason).toBe('policy');
    expect(exitCodeFor(r)).toBe(4);
  });

  it('issuerVerified is true only on a VERIFIED verdict, even when the envelope key equals the pin', () => {
    expect(verifySepBundle(s1(), PIN).issuerVerified).toBe(true);
    const b = s1();
    const s: string = b.receipts[0].signature;
    b.receipts[0].signature = s.slice(0, -1) + (s.endsWith('0') ? '1' : '0');
    expect(verifySepBundle(b, PIN)).toMatchObject({ verdict: 'FAILED', issuerVerified: false, keyTrust: 'none' });
  });

  it('an allow-list that is not an array of strings is a usage error, never a substring match', () => {
    expect(verifySepBundle(s1(), PIN, { allow: ['Ed25519-SHA256-JCS'] }).verdict).toBe('VERIFIED');
    // The S2 identifier contains the S1 identifier, so a string would admit S1 through `includes`.
    expect(() => verifySepBundle(s1(), PIN, { allow: 'ML-DSA-65+Ed25519-SHA256-JCS' as any })).toThrow(TypeError);
    expect(() => verifySepBundle(s1(), PIN, { allow: [42] as any })).toThrow(TypeError);
  });

  it('a format version not registered is UNSUPPORTED_PROFILE even when the allow-list would refuse the suite', () => {
    const b = s1(); b.schema_version = '3.0';
    const r = verifySepBundle(b, PIN, { allow: ['ML-DSA-65+Ed25519-SHA256-JCS'] });
    expect(r.verdict).toBe('UNSUPPORTED_PROFILE');
    expect(exitCodeFor(r)).toBe(3);
  });

  it('a malformed pin is FAILED before the unregistered format version is reported', () => {
    const b = s1(); b.schema_version = '3.0';
    const r = verifySepBundle(b, 'deadbeef');
    expect(r.verdict).toBe('FAILED');
    expect(r.reason).toBe('malformed');
  });

  it.each([
    ['a receipt names the other suite', (b: any) => { b.receipts[0].algorithm = 'ML-DSA-65+Ed25519-SHA256-JCS'; }, 'one_suite'],
    ['a proof lacks directions', (b: any) => { delete b.merkle_proofs[0].directions; }, 'proof_shape'],
    ['a proof carries an extra member', (b: any) => { b.merkle_proofs[0].note = 'x'; }, 'proof_shape'],
  ])('%s: FAILED at the named step', (_label, mutate, step) => {
    const b = s1(); mutate(b);
    const r = verifySepBundle(b, PIN);
    expect(r.verdict).toBe('FAILED');
    expect(r.steps.find((s) => s.name === step)?.ok).toBe(false);
  });

  it('a member name repeated in a receipt fails as text, and verifies only through JSON.parse (why the text path exists)', () => {
    const raw = readFileSync(join(VECTORS, 's1-valid-pinned.json'), 'utf8');
    const dup = raw.replace('"decision":', '"decision": "PERMITTED", "decision":');
    expect(dup).not.toBe(raw);
    const text = verifyEvidenceBundle(dup, PIN);
    expect(text.verdict).toBe('FAILED');
    expect(text.reason).toBe('malformed');
    expect(verifySepBundle(JSON.parse(dup), PIN).verdict).toBe('VERIFIED');
  });
});
