// The JavaScript reference verifier (aga-receipt-spec/verify/verify-sep.mjs) against
// VERIFICATION_RULE.md on every committed negative-corpus vector, through the same text path as
// its command line: strict UTF-8, the unambiguous parser, then the rule's steps. A vector with
// options, or whose bytes are not UTF-8, runs through the command line itself. Each cell must
// equal the corpus's `expected` for the JS reference, which the corpus marks "needs": "node-mldsa":
// where this Node.js has no ML-DSA in node:crypto (below 24.6.0), a vector's `without_node_mldsa`
// value is expected instead (design decision 6). The positive control proves the probe on a
// Node.js that has ML-DSA, so a broken probe cannot pass as "no ML-DSA". CI runs this on Node.js
// 22 (without ML-DSA), 24 and 26.
import { describe, it, expect } from 'vitest';
import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
// @ts-expect-error The JavaScript reference ships no type declarations; its exports are used untyped.
import { verifySepBundle, verifySepBundleText, exitCodeFor, nodeHasMlDsa65, parseAllowList, parseCliArgs } from '../../aga-receipt-spec/verify/verify-sep.mjs';

const S2 = 'ML-DSA-65+Ed25519-SHA256-JCS';
const VERIFY_SEP = fileURLToPath(new URL('../../aga-receipt-spec/verify/verify-sep.mjs', import.meta.url));
const VECTORS = fileURLToPath(new URL('../../fixtures/negative/vectors', import.meta.url));
const corpus = JSON.parse(readFileSync(join(VECTORS, '..', 'corpus.json'), 'utf8')) as {
  verifiers: Array<{ id: string; needs?: string }>;
  vectors: Array<{ id: string; expected: Record<string, string>; without_node_mldsa?: string; args?: string[] }>;
};
const pins = JSON.parse(readFileSync(join(VECTORS, 'pins.json'), 'utf8')) as Record<string, string | null>;
const NAMES: Record<number, string> = { 0: 'VERIFIED', 1: 'FAILED', 2: 'USAGE', 3: 'UNSUPPORTED_PROFILE', 4: 'FAILED' };
const cell = (r: unknown) => { const c = exitCodeFor(r); return `${NAMES[c]}/${c}`; };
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
const bytesOf = (id: string) => checkedBytes(join(VECTORS, `${id}.json`), `${id}.json`);
checkedBytes(join(VECTORS, 'pins.json'), 'pins.json'); // the pins read above are the listed ones
const read = (id: string) => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytesOf(id));
// Only a decoding error means "not UTF-8". A missing or unreadable file throws here, so it fails
// the vector's test instead of reaching the command line, which reports an unreadable file as
// FAILED/1 and would pass every vector whose expected cell is FAILED/1.
const isUtf8 = (id: string) => { const b = bytesOf(id); try { new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b); return true; } catch { return false; } };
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
// The command line, as fixtures/negative/run.mjs runs it: the bundle, the pin, then the vector's options.
const viaCommandLine = (id: string, args: string[]) => {
  const pin = pins[id];
  bytesOf(id); // the file the command line reads is the listed one
  return classify(spawnSync(process.execPath, [VERIFY_SEP, join(VECTORS, `${id}.json`), ...(pin === null ? [] : ['--pubkey', pin]), ...args],
    { encoding: 'utf8', timeout: 60000 }));
};

function atLeast(version: string, min: [number, number, number]): boolean {
  const v = version.split('.').map((n) => parseInt(n, 10));
  for (let i = 0; i < 3; i++) { if (v[i] !== min[i]) return v[i] > min[i]; }
  return true;
}

describe('JS reference: capability probe', () => {
  it('finds ML-DSA-65 in node:crypto exactly on Node.js 24.6.0 or later (positive control)', () => {
    expect(nodeHasMlDsa65()).toBe(atLeast(process.versions.node, [24, 6, 0]));
  });
});

describe('JS reference corpus test: its own controls', () => {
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
  });
  it('the three vectors whose bytes are not UTF-8 are read as not UTF-8', () => {
    for (const id of ['invalid-utf8', 'utf8-encoded-surrogate', 'utf8-overlong']) expect(isUtf8(id)).toBe(false);
  });
});

describe('JS reference meets the rule on the negative corpus', () => {
  it('runs every vector the corpus lists, with the JS reference marked as needing ML-DSA in node:crypto', () => {
    expect(corpus.vectors.length).toBe(152);
    expect(corpus.verifiers.find((x) => x.id === 'js-reference')?.needs).toBe('node-mldsa');
  });
  for (const v of corpus.vectors) {
    it(v.id, () => {
      const unsupportedHere = !nodeHasMlDsa65() && v.without_node_mldsa !== undefined;
      const want = unsupportedHere ? v.without_node_mldsa : v.expected['js-reference'];
      // Options (an allow-list, a usage error) and bytes that are not UTF-8 are the command line's
      // to judge; every other vector goes through the API the command line calls.
      if (!isUtf8(v.id) || v.args !== undefined) {
        expect(viaCommandLine(v.id, v.args ?? [])).toBe(want);
        return;
      }
      const raw = read(v.id);
      const r = verifySepBundleText(raw, pins[v.id] ?? undefined);
      expect(cell(r)).toBe(want);
      if (unsupportedHere) expect(r.note).toContain('Node.js 24.6.0 or later');
    }, 30_000);
  }
});

describe('JS reference: library contract kept for its callers', () => {
  const s1 = () => JSON.parse(read('s1-valid-pinned'));
  const PIN = pins['s1-valid-pinned']!;

  it('verifySepBundle(bundle, pin) keeps verdict, issuerVerified, pinned and steps', () => {
    const r = verifySepBundle(s1(), PIN);
    expect(r.verdict).toBe('VERIFIED');
    expect(r.issuerVerified).toBe(true);
    expect(r.pinned).toBe(true);
    expect(r.steps.every((s: { ok: boolean }) => s.ok)).toBe(true);
    expect(r.keyTrust).toBe('pinned');
  });

  it('an omitted pin is no pin (integrity only); a null pin is a malformed pin, as in the library', () => {
    const none = verifySepBundle(s1(), undefined);
    expect(none.verdict).toBe('VERIFIED');
    expect(none.pinned).toBe(false);
    expect(none.keyTrust).toBe('none');
    const nul = verifySepBundle(s1(), null);
    expect(nul).toMatchObject({ verdict: 'FAILED', reason: 'malformed', pinned: true, keyTrust: 'none' });
  });

  it('parseAllowList takes the two named lists and well-formed identifiers, and refuses anything else', () => {
    expect(parseAllowList('legacy-ok')).toEqual(['Ed25519-SHA256-JCS', S2]);
    expect(parseAllowList('hybrid-only')).toEqual([S2]);
    expect(parseAllowList('post-quantum')).toBeNull();
    expect(parseAllowList('Ed25519-SHA256-JCS')).toEqual(['Ed25519-SHA256-JCS']);
    expect(parseAllowList('has space')).toBeNull();
    expect(parseAllowList('a,,b')).toBeNull();
  });

  // VERIFICATION_RULE.md section 6: exit 0 after a bundle means VERIFIED and nothing else.
  it('command line: --help, -h or --version alone exits 0; with a bundle, or any argument that begins with "-", it is exit 2', () => {
    const status = (...args: string[]) => spawnSync(process.execPath, [VERIFY_SEP, ...args], { encoding: 'utf8', timeout: 60000 }).status;
    const B = join(VECTORS, 's1-valid-pinned.json');
    bytesOf('s1-valid-pinned'); // the file passed by path is the listed one
    for (const flag of ['--help', '-h', '--version']) expect(status(flag)).toBe(0);
    for (const flag of ['--help', '-h', '--version', '-V', '-x']) expect(status(B, '--pubkey', PIN, flag)).toBe(2);
    expect(status('--help', '--help')).toBe(2);
    expect(status('-x')).toBe(2);
    expect(status(B, '--pubkey', '-h')).toBe(2);
    expect(status('--pubkey', PIN, '--', B)).toBe(0); // control: -- ends the options
  });
  it('an argument after -- is a bundle path even when it reads as an option', () => {
    expect(parseCliArgs(['--', '--version'])).toMatchObject({ file: '--version', help: false, version: false });
    expect(parseCliArgs(['--', '-x'])).toMatchObject({ file: '-x' });
    expect(() => parseCliArgs(['--version', '--', 'b.json'])).toThrow();
    expect(() => parseCliArgs(['', 'b.json'])).toThrow();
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
    expect(() => verifySepBundle(s1(), PIN, { allow: S2 })).toThrow(TypeError);
    expect(() => verifySepBundle(s1(), PIN, { allow: [42] })).toThrow(TypeError);
  });
  it('the allow-list refuses a classical bundle with reason policy, exit code 4', () => {
    const r = verifySepBundle(s1(), PIN, { allow: parseAllowList('hybrid-only') });
    expect(r.verdict).toBe('FAILED');
    expect(r.reason).toBe('policy');
    expect(exitCodeFor(r)).toBe(4);
  });
});
