// A malformed --pubkey must never become a silent downgrade to an integrity-only check. Before
// 2.2.3, verify.ts's CLI passed a malformed pin straight into verifyEvidenceBundle, where it made
// `pinned` false and skipped the gateway_key_match step entirely; an operator who fat-fingered
// --pubkey got a green "VERIFIED (integrity only)" exit 0. 2.2.3 refused it as a usage error (exit 2)
// before reading the bundle, which also made an ML-DSA-65+Ed25519 key impossible to pin.
// Under VERIFICATION_RULE.md the pin is judged against the bundle's suite after the bundle is read:
// a pin that is not a well-formed key of that suite is FAILED (exit 1, reason malformed), never
// VERIFIED. A missing value, a repeated or unknown option and an ambiguous input stay usage errors.
import { describe, it, expect } from 'vitest';
import { execFileSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseVerifyArgs } from '../verify';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const VERIFY_TS = join(ROOT, 'verify.ts');
// The negative corpus's other Ed25519 key (fixtures/negative/vectors/pins.json, pin-wrong-key):
// a real public key, not the sample's.
const OTHER_KEY = '1398f62c6d1a457c51ba6a4b5f3dbd2f69fca93216218dc8997e416bd17d93ca';
const SAMPLE_KEY = 'ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c';

function runNode(args: string[]): { status: number; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync(process.execPath, args, {
      cwd: ROOT,
      encoding: 'utf8',
      timeout: 25_000,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { status: 0, stdout, stderr: '' };
  } catch (e) {
    const err = e as { status?: number; stdout?: unknown; stderr?: unknown };
    return { status: err.status ?? -1, stdout: String(err.stdout ?? ''), stderr: String(err.stderr ?? '') };
  }
}

describe('CLI --pubkey malformation guard', () => {
  it.each([
    ['too short, not hex', 'deadbeef'],
    ['63 hex', SAMPLE_KEY.slice(0, 63)],
    ['uppercase', SAMPLE_KEY.toUpperCase()],
    ['non-canonical y', 'f'.repeat(64)],
    ['small order (identity)', '01' + '00'.repeat(31)],
  ])('a malformed pin (%s) is FAILED, exit 1, and never verifies', (_label, pin) => {
    const r = runNode(['--import', 'tsx', VERIFY_TS, '--sample', '--pubkey', pin]);
    expect(r.status).toBe(1);
    expect(r.stdout).toContain('FAIL  gateway_key_match');
    expect(r.stdout).toContain('OVERALL: FAILED');
    expect(r.stdout).toContain('the pinned key is invalid');
    expect(r.stdout).toContain('refusing to downgrade to an integrity-only check');
    expect(r.stdout).not.toContain('VERIFIED');
  });

  it('a file that cannot be read, and bytes that are not UTF-8, print the verdict and metadata lines', () => {
    const missing = runNode(['--import', 'tsx', VERIFY_TS, join(ROOT, 'no-such-bundle.json')]);
    expect(missing.status).toBe(1);
    expect(missing.stdout).toContain('OVERALL: FAILED (could not read the bundle file)');
    expect(missing.stdout).toContain('suite class: unknown; key trust: none;');
    expect(missing.stdout).not.toMatch(/^\s*(PASS|FAIL) /m);
    const notUtf8 = runNode(['--import', 'tsx', VERIFY_TS, join(ROOT, '..', 'fixtures', 'negative', 'vectors', 'invalid-utf8.json')]);
    expect(notUtf8.status).toBe(1);
    expect(notUtf8.stdout).toContain('FAIL  unambiguous_json');
    expect(notUtf8.stdout).toContain('OVERALL: FAILED (the bundle file is not UTF-8)');
    expect(notUtf8.stdout).toContain('suite class: unknown; key trust: none;');
  });

  it('a well-formed but wrong --pubkey runs the check and FAILS provenance', () => {
    const r = runNode(['--import', 'tsx', VERIFY_TS, '--sample', '--pubkey', OTHER_KEY]);
    expect(r.status).toBe(1);
    expect(r.stdout).toContain('PASS  receipt_signatures');
    expect(r.stdout).toContain('FAIL  gateway_key_match');
    expect(r.stdout).toContain('OVERALL: FAILED');
    expect(r.stdout).not.toContain('the pinned key is invalid');
  });

  it('the right --pubkey verifies with provenance (control)', () => {
    const r = runNode(['--import', 'tsx', VERIFY_TS, '--sample', '--pubkey', SAMPLE_KEY]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('OVERALL: VERIFIED (provenance verified)');
    expect(r.stdout).toContain('key trust: pinned');
  });

  it('no --pubkey at all still verifies integrity-only and exits 0 (control, unchanged)', () => {
    const r = runNode(['--import', 'tsx', VERIFY_TS, '--sample']);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('OVERALL: VERIFIED (integrity only; no --pubkey given)');
    expect(r.stdout).toContain('key trust: none');
  });

  it.each([
    ['--sample', '--pubkey'],
    ['--pubkey', '--sample'],
    ['--sample', '--pubkey', SAMPLE_KEY, '--pubkey', OTHER_KEY],
    ['--sample', '--unknown'],
    ['--sample', 'example-bundle.json'],
    ['--sample', '--allow'],
    ['--sample', '--allow', 'has space'],
    ['--sample', '--allow', 'legacy-ok', '--allow', 'hybrid-only'],
    ['--sample', '--allow', 'post-quantum'],
  ])('invalid option input %j fails as usage before verification', (...args) => {
    const r = runNode(['--import', 'tsx', VERIFY_TS, ...args]);
    expect(r.status).toBe(2);
    expect(r.stdout).not.toContain('VERIFIED');
  });

  it('consumes the key before a file instead of treating it as a filename', () => {
    const r = runNode(['--import', 'tsx', VERIFY_TS, '--pubkey', OTHER_KEY, 'example-bundle.json']);
    expect(r.status).toBe(1);
    expect(r.stdout).toContain('FAIL  gateway_key_match');
    expect(r.stdout).not.toContain('could not read');
  });
});

describe('CLI --allow and exit codes 3 and 4', () => {
  it('--allow hybrid-only refuses the classical sample: FAILED (policy), exit 4', () => {
    const r = runNode(['--import', 'tsx', VERIFY_TS, '--sample', '--allow', 'hybrid-only']);
    expect(r.status).toBe(4);
    expect(r.stdout).toContain('OVERALL: FAILED (policy)');
    expect(r.stdout).not.toContain('VERIFIED');
  });

  it('--allow naming the sample suite verifies it (control)', () => {
    const r = runNode(['--import', 'tsx', VERIFY_TS, '--sample', '--allow', 'Ed25519-SHA256-JCS', '--pubkey', SAMPLE_KEY]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('OVERALL: VERIFIED (provenance verified)');
  });

  it('a well-formed suite this verifier does not implement is UNSUPPORTED_PROFILE, exit 3', () => {
    const vector = join(ROOT, '..', 'fixtures', 'negative', 'vectors', 'suite-unknown-well-formed.json');
    const r = runNode(['--import', 'tsx', VERIFY_TS, vector, '--pubkey', SAMPLE_KEY]);
    expect(r.status).toBe(3);
    expect(r.stdout).toContain('OVERALL: UNSUPPORTED_PROFILE');
  });
});

// VERIFICATION_RULE.md section 6: exit 0 after a bundle means VERIFIED and nothing else.
describe('CLI --help, --version and --', () => {
  const run = (...args: string[]) => runNode(['--import', 'tsx', VERIFY_TS, ...args]);

  it('--help, -h or --version alone prints and exits 0', () => {
    for (const flag of ['--help', '-h', '--version']) expect(run(flag).status).toBe(0);
  });

  it.each([['--help'], ['-h'], ['--version'], ['-V'], ['-x']])('after a bundle, %s is a usage error, never exit 0', (flag) => {
    const r = run('example-bundle.json', flag);
    expect(r.status).toBe(2);
    expect(r.stdout).not.toContain('VERIFIED');
  });

  it('--help twice, --version with --sample, -x alone and a value that begins with "-" are usage errors', () => {
    expect(run('--help', '--help').status).toBe(2);
    expect(run('--sample', '--version').status).toBe(2);
    expect(run('-x').status).toBe(2);
    expect(run('example-bundle.json', '--pubkey', '-h').status).toBe(2);
  });

  it('-- ends the options: the bundle path after it is verified (control)', () => {
    const r = run('--pubkey', SAMPLE_KEY, '--', 'example-bundle.json');
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('OVERALL: VERIFIED');
  });

  it('an argument after -- is a bundle path even when it reads as an option', () => {
    expect(parseVerifyArgs(['--', '--version'])).toMatchObject({ file: '--version', help: false, version: false });
    expect(parseVerifyArgs(['--', '-x'])).toMatchObject({ file: '-x' });
    expect(() => parseVerifyArgs(['--version', '--', 'example-bundle.json'])).toThrow();
  });
});
