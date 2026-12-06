// `aga-proxy verify` against VERIFICATION_RULE.md section 6, driven through the BUILT artifact
// (dist/proxy/index.js, the file the aga-proxy bin points at) on committed negative-corpus vectors.
// Exit codes: 0 VERIFIED, 1 FAILED, 2 usage error, 3 UNSUPPORTED_PROFILE, 4 FAILED for policy.
// A usage error is no bundle, an unknown option, an option without its value or given twice, or a
// malformed --allow; a later value never silently replaces an earlier one.
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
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

  it('a file that cannot be read, and bytes that are not UTF-8, print the verdict and metadata lines', () => {
    const missing = verify(join(VECTORS, 'no-such-bundle.json'), '--pin', PIN);
    expect(missing.status).toBe(1);
    expect(missing.stdout).toMatch(/^FAILED: could not read the bundle/m);
    expect(missing.stdout).toContain('suite class: unknown; key trust: none;');
    expect(missing.stdout).not.toMatch(/^(PASS|FAIL) /m);
    const notUtf8 = verify(vector('invalid-utf8'), '--pin', PIN);
    expect(notUtf8.status).toBe(1);
    expect(notUtf8.stdout).toMatch(/^FAIL {2}unambiguous_json$/m);
    expect(notUtf8.stdout).toMatch(/^FAILED: the bundle is not UTF-8$/m);
    expect(notUtf8.stdout).toContain('suite class: unknown; key trust: none;');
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

  it('--allow hybrid-only refuses a classical bundle: FAILED for policy, exit 4', () => {
    expect(verify(vector('s1-valid-pinned'), '--pin', PIN, '--allow', 'hybrid-only').status).toBe(4);
  }, 20_000);
});

describe('aga-proxy verify: usage errors, exit 2', () => {
  it.each([
    ['--pin given twice', ['--pin', PIN, '--pin', OTHER]],
    ['--pin given twice, once in the equals form', [`--pin=${PIN}`, '--pin', OTHER]],
    ['--allow given twice', ['--allow', 'hybrid-only', '--allow', 'legacy-ok']],
    ['the retired --allow post-quantum', ['--allow', 'post-quantum']],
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

// VERIFICATION_RULE.md section 6: exit 0 after a bundle means VERIFIED and nothing else.
describe('aga-proxy verify: --help, --version and --', () => {
  it('--help, -h or --version alone prints and exits 0', () => {
    for (const flag of ['--help', '-h', '--version']) expect(verify(flag).status).toBe(0);
  }, 40_000);

  // The rule names only these three; -V is an unknown option there, as in the other four verifiers.
  it('-V alone after verify is an unknown option, exit 2', () => {
    expect(verify('-V').status).toBe(2);
  }, 20_000);

  it.each([['--help'], ['-h'], ['--version'], ['-V'], ['-x'], ['-hh'], ['-hV'], ['-VV'], ['-']])('after a bundle, %s is a usage error, never exit 0', (flag) => {
    const r = verify(vector('s1-valid-pinned'), '--pin', PIN, flag);
    expect(r.status).toBe(2);
    expect(r.stdout).not.toContain('VERIFIED');
  }, 20_000);

  // Commander would read these as program options and print the version or help, exit 0, without
  // reading the bundle.
  it.each([['--version'], ['-V'], ['--help'], ['-h']])('%s before verify, with a bundle, is a usage error', (flag) => {
    const r = spawnSync(process.execPath, [BUILT_PROXY, flag, 'verify', vector('s1-valid-pinned'), '--pin', PIN], { encoding: 'utf8', timeout: 20_000 });
    expect(r.status).toBe(2);
    expect(r.stdout).not.toContain('VERIFIED');
  }, 20_000);

  it('a lone "-" is an unknown option, not a path', () => {
    expect(verify('-').status).toBe(2);
  }, 20_000);

  it('the equals forms keep working, and their value may not begin with "-"', () => {
    expect(verify(vector('s1-valid-pinned'), `--allow=legacy-ok`, `--pin=${PIN}`).status).toBe(0);
    expect(verify(vector('s1-valid-pinned'), '--allow=-x').status).toBe(2);
  }, 40_000);

  it('--help twice, -x alone and a value that begins with "-" are usage errors', () => {
    expect(verify('--help', '--help').status).toBe(2);
    expect(verify('-x').status).toBe(2);
    expect(verify(vector('s1-valid-pinned'), '--pin', '-h').status).toBe(2);
    expect(verify(vector('s1-valid-pinned'), '--pin=-h').status).toBe(2);
  }, 40_000);

  it('-- ends the options: the bundle path after it is verified (control)', () => {
    const r = verify('--pin', PIN, '--', vector('s1-valid-pinned'));
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('key trust: pinned');
  }, 20_000);

  it('after --, an argument named --version is a bundle path, not the version', () => {
    const dir = mkdtempSync(join(tmpdir(), 'aga-proxy-dashdash-'));
    try {
      copyFileSync(vector('s1-valid-pinned'), join(dir, '--version'));
      const r = spawnSync(process.execPath, [BUILT_PROXY, 'verify', '--pin', OTHER, '--', '--version'], { cwd: dir, encoding: 'utf8', timeout: 20_000 });
      expect(r.status).toBe(1); // the bundle was read and checked against the wrong pin
      expect(r.stdout).toContain('FAIL  gateway_key_match');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 20_000);
});

// The refusals applied before Commander reads the arguments (verifyArgumentsRefusal), each branch in
// both directions: what is refused and what is left to the command it belongs to.
describe('aga-proxy: arguments before and around verify', () => {
  function proxy(...args: string[]) {
    const r = spawnSync(process.execPath, [BUILT_PROXY, ...args], { encoding: 'utf8', timeout: 20_000 });
    return { status: r.status, stdout: r.stdout, stderr: r.stderr };
  }

  it('help and help verify print and exit 0 (controls)', () => {
    expect(proxy('help').status).toBe(0);
    const r = proxy('help', 'verify');
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('--pin');
  }, 40_000);

  it('help of another command is left to Commander: help policy switch prints policy\'s help, exit 0', () => {
    const r = proxy('help', 'policy', 'switch');
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('switch <profile>');
    expect(r.stderr).not.toContain('help verify takes no further argument');
  }, 20_000);

  // Commander's help command would print verify's help and exit 0 without reading the bundle.
  it.each([
    ['help verify <bundle>', ['help', 'verify', vector('dup-receipt-member')]],
    ['help verify --allow=x', ['help', 'verify', '--allow=x']],
  ])('%s is a usage error, exit 2', (_label, args) => {
    const r = proxy(...args);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('help verify takes no further argument');
    expect(r.stdout).not.toContain('VERIFIED');
  }, 20_000);

  it.each([
    ['an unknown word', ['foo']],
    ['an option with its value', ['--pin', PIN]],
    ['-V and a command name', ['-V', 'start']],
  ])('%s before verify is a usage error, exit 2', (_label, before) => {
    const r = proxy(...before, 'verify', vector('s1-valid-pinned'));
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('unexpected argument before verify');
    expect(r.stdout).not.toContain('VERIFIED');
  }, 20_000);

  it('a list that begins with another command belongs to it, even when a later word is verify', () => {
    const r = proxy('export', '--help', 'verify');
    expect(r.status).toBe(0);
    expect(r.stderr).not.toContain('unexpected argument');
  }, 20_000);

  it('an option before another command whose value is the word verify is refused, exit 2', () => {
    const r = proxy('--version', 'export', '-o', 'verify');
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('unexpected argument before verify');
  }, 20_000);

  it('an empty bundle path after -- is a usage error, exit 2', () => {
    expect(verify('--', '').status).toBe(2);
  }, 20_000);
});
