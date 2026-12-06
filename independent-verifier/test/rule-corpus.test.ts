// aga-verify against VERIFICATION_RULE.md on every committed negative-corpus vector
// (fixtures/negative/vectors), through the same text path as the command line: strict UTF-8,
// the unambiguous parser, then the rule's steps. A vector with options, or whose bytes are not
// UTF-8, runs through the command line itself. Each cell must equal the corpus's `expected`
// for aga-verify, which the corpus marks "needs": "node-mldsa": where this Node.js has no ML-DSA in
// node:crypto, a vector's `without_node_mldsa` value is expected instead. The positive control
// below proves the capability probe on a Node.js that has it, so a broken probe cannot pass as
// "no ML-DSA".
import { describe, it, expect } from 'vitest';
import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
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
// A vector's bytes must be those vectors.sha256 lists (the list CI holds to the generator's own
// output), so an emptied or truncated file fails the vector's test instead of reaching a verifier,
// which would refuse it and so pass every vector whose expected cell is a refusal.
const DIGESTS = new Map(readFileSync(join(VECTORS, 'vectors.sha256'), 'utf8').split('\n').filter((l) => l.trim())
  .map((l) => { const [h, f] = l.trim().split(/\s+/); return [f, h] as [string, string]; }));
const checkedBytes = (file: string, name: string) => {
  const b = readFileSync(file);
  const got = createHash('sha256').update(b).digest('hex');
  if (DIGESTS.get(name) !== got) throw new Error(`${name}: its bytes are not those vectors.sha256 lists (sha256 ${got})`);
  return b;
};
const bytes = (id: string) => checkedBytes(join(VECTORS, `${id}.json`), `${id}.json`);
checkedBytes(join(VECTORS, 'pins.json'), 'pins.json'); // the pins read above are the listed ones
// Only a decoding error means "not UTF-8". A missing or unreadable file throws here, so it fails
// the vector's test instead of being reported as FAILED/1 by the command line, which would pass
// every vector whose expected cell is FAILED/1.
const isUtf8 = (id: string) => { const b = bytes(id); try { new TextDecoder('utf-8', { fatal: true }).decode(b); return true; } catch { return false; } };
// A command line's exit code counts as its verdict only beside exactly one verdict line that says
// the same (section 6), so a crash, which Node.js ends with exit 1 and no such line, is not FAILED/1.
const VERDICT_OF: Record<number, string> = { 0: 'VERIFIED', 1: 'FAILED', 3: 'UNSUPPORTED_PROFILE', 4: 'FAILED' };
const classify = (p: SpawnSyncReturns<string>) => {
  if (p.error || p.status === null || !(p.status in NAMES)) return `ERROR/${p.status ?? p.signal}`;
  const verdicts = (p.stdout ?? '').split(/\r?\n/)
    .map((l) => /^OVERALL: (VERIFIED|FAILED|UNSUPPORTED_PROFILE)\b/.exec(l.trim())?.[1]).filter((x) => x !== undefined);
  if (p.status === 2) return verdicts.includes('VERIFIED') ? 'ERROR/2 (a VERIFIED line)' : 'USAGE/2';
  if (verdicts.length !== 1 || verdicts[0] !== VERDICT_OF[p.status]) return `ERROR/${p.status} (verdict lines: ${verdicts.join(', ') || 'none'})`;
  return `${NAMES[p.status]}/${p.status}`;
};
// The command line, as fixtures/negative/run.mjs runs it (from source, as cli-pubkey-guard.test.ts
// does): the bundle, the pin, then the vector's options.
const viaCommandLine = (id: string, args: string[]) => {
  const pin = pins[id];
  bytes(id); // the file the command line reads is the listed one
  return classify(spawnSync(process.execPath, ['--import', 'tsx', join(ROOT, 'verify.ts'), join(VECTORS, `${id}.json`),
    ...(pin === null ? [] : ['--pubkey', pin]), ...args], { cwd: ROOT, encoding: 'utf8', timeout: 25_000 }));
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

describe('aga-verify corpus test: its own controls', () => {
  it('a vector file whose bytes are not the listed ones, an empty one included, fails before any verifier runs', () => {
    const f = join(mkdtempSync(join(tmpdir(), 'corpus-control-')), 'receipts-empty.json');
    writeFileSync(f, '');
    expect(() => checkedBytes(f, 'receipts-empty.json')).toThrow(/vectors\.sha256/);
    expect(checkedBytes(join(VECTORS, 'receipts-empty.json'), 'receipts-empty.json').length).toBeGreaterThan(0);
  });
  it('an exit 1 without a verdict line (a crash) is not FAILED/1; a real refusal is', () => {
    const crash = spawnSync(process.execPath, ['-e', 'throw new Error("planted crash")'], { encoding: 'utf8' });
    expect(crash.status).toBe(1);
    expect(classify(crash)).not.toBe('FAILED/1');
    expect(viaCommandLine('pin-wrong-key', [])).toBe('FAILED/1');
  }, 30_000);
  it('the three vectors whose bytes are not UTF-8 are read as not UTF-8', () => {
    for (const id of ['invalid-utf8', 'utf8-encoded-surrogate', 'utf8-overlong']) expect(isUtf8(id)).toBe(false);
  });
});

describe('aga-verify meets the rule on the negative corpus', () => {
  it('runs every vector the corpus lists, with aga-verify marked as needing ML-DSA in node:crypto', () => {
    expect(corpus.vectors.length).toBe(152);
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
  const s1 = () => JSON.parse(bytes('s1-valid-pinned').toString('utf8'));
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
    const raw = bytes('s1-valid-pinned').toString('utf8');
    const dup = raw.replace('"decision":', '"decision": "PERMITTED", "decision":');
    expect(dup).not.toBe(raw);
    const text = verifyEvidenceBundle(dup, PIN);
    expect(text.verdict).toBe('FAILED');
    expect(text.reason).toBe('malformed');
    expect(verifySepBundle(JSON.parse(dup), PIN).verdict).toBe('VERIFIED');
  });
});
