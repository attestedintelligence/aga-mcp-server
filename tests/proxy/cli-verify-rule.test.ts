// `aga-proxy verify` against VERIFICATION_RULE.md section 6, driven through the BUILT artifact
// (dist/proxy/index.js, the file the aga-proxy bin points at) on committed negative-corpus vectors.
// Exit codes: 0 VERIFIED, 1 FAILED, 2 usage error, 3 UNSUPPORTED_PROFILE, 4 FAILED for policy.
// A usage error is no bundle, an unknown option, an option without its value or given twice, or a
// malformed --allow; a later value never silently replaces an earlier one.
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = fileURLToPath(new URL('../..', import.meta.url));
const BUILT_PROXY = join(REPO_ROOT, 'dist', 'proxy', 'index.js');
const VECTORS = join(REPO_ROOT, 'fixtures', 'negative', 'vectors');
const pins = JSON.parse(readFileSync(join(VECTORS, 'pins.json'), 'utf8')) as Record<string, string | null>;
const vector = (id: string) => join(VECTORS, `${id}.json`);
const PIN = pins['s1-valid-pinned']!;
const OTHER = pins['pin-wrong-key']!;

function verify(...args: string[]) {
  const r = spawnSync(process.execPath, [BUILT_PROXY, 'verify', ...args], { encoding: 'utf8', timeout: 20_000 });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

beforeAll(() => {
  if (!existsSync(BUILT_PROXY)) {
    throw new Error(`BUILT artifact missing: ${BUILT_PROXY}. Run \`npm run build\` first; these tests drive dist/, not src/.`);
  }
});

describe('aga-proxy verify: verdicts and exit codes', () => {
  it('a genuine bundle with the right pin verifies with key trust pinned (control)', () => {
    const r = verify(vector('s1-valid-pinned'), '--pin', PIN);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('key trust: pinned');
  }, 20_000);

  it('no pin: integrity only, and says so', () => {
    const r = verify(vector('s1-valid-pinned'));
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('no --pin given');
    expect(r.stdout).toContain('key trust: none');
  }, 20_000);

  it('an empty --pin is a malformed pin (FAILED, exit 1), not an absent one', () => {
    const r = verify(vector('s1-valid-pinned'), '--pin', '');
    expect(r.status).toBe(1);
    expect(r.stdout).not.toContain('no --pin given');
  }, 20_000);

  it('a well-formed wrong pin is FAILED, exit 1', () => {
    expect(verify(vector('s1-valid-pinned'), '--pin', OTHER).status).toBe(1);
  }, 20_000);

  it('the equals form --pin=KEY is read as the pin, never ignored: right key verifies, wrong key fails', () => {
    const right = verify(vector('s1-valid-pinned'), `--pin=${PIN}`);
    expect(right.status).toBe(0);
    expect(right.stdout).toContain('key trust: pinned');
    expect(verify(vector('s1-valid-pinned'), `--pin=${OTHER}`).status).toBe(1);
  }, 20_000);

  it('a repeated member name is FAILED, exit 1', () => {
    expect(verify(vector('dup-receipt-member'), '--pin', PIN).status).toBe(1);
  }, 20_000);

  it('an unimplemented well-formed suite is UNSUPPORTED_PROFILE, exit 3', () => {
    expect(verify(vector('suite-unknown-well-formed'), '--pin', PIN).status).toBe(3);
  }, 20_000);

  it('--allow post-quantum refuses a classical bundle: FAILED for policy, exit 4', () => {
    expect(verify(vector('s1-valid-pinned'), '--pin', PIN, '--allow', 'post-quantum').status).toBe(4);
  }, 20_000);
});

describe('aga-proxy verify: usage errors, exit 2', () => {
  it.each([
    ['--pin given twice', ['--pin', PIN, '--pin', OTHER]],
    ['--pin given twice, once in the equals form', [`--pin=${PIN}`, '--pin', OTHER]],
    ['--allow given twice', ['--allow', 'post-quantum', '--allow', 'legacy-ok']],
    ['--pin whose value is another option', ['--pin', '--allow', 'legacy-ok']],
    ['--pin with no value at all', ['--pin']],
    ['a malformed --allow', ['--allow', 'has space']],
    ['an unknown option', ['--unknown']],
  ])('%s', (_label, extra) => {
    const r = verify(vector('s1-valid-pinned'), ...extra);
    expect(r.status).toBe(2);
    expect(r.stdout).not.toContain('VERIFIED');
  }, 20_000);

  it('no bundle given', () => {
    expect(verify().status).toBe(2);
  }, 20_000);
});
