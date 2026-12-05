/**
 * Runs the negative corpus of VERIFICATION_RULE.md (fixtures/negative) against packaged bytes of the
 * two published command lines that apply the rule: aga-verify, and `aga-proxy verify` in
 * aga-mcp-server.
 *
 *   node scripts/run-published-corpus.mjs --registry --results <dir>
 *   node scripts/run-published-corpus.mjs --candidate <aga-mcp-server.tgz> <aga-verify.tgz> --results <dir>
 *
 * --registry takes each package's npm `latest` and checks the tarball against the registry's
 * integrity value. It gates a package only from the first version that applies the rule, a release
 * later than aga-verify 2.2.3 or aga-mcp-server 3.6.7 (SECURITY.md); an earlier version is run and
 * reported, not gated. So the job passes before those releases and holds each to the rule once it is
 * `latest`.
 * --candidate runs the same path on tarballs packed from this checkout, gating both: the control that
 * the path can see a verifier meet the rule. That the gate fails a verifier departing from the rule
 * is shown on run.mjs itself (fixtures/negative/gate-control.mjs), and a registry run of a version
 * before the rule shows departures being seen and reported without gating.
 * The runtime's tarball is installed with its dependencies and with install scripts disabled;
 * aga-verify has no dependencies and is only unpacked. Exits 1 if a gated run fails or any run finds
 * the harness untrustworthy, 2 on a usage error.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const USAGE = 'usage: run-published-corpus.mjs (--registry | --candidate <aga-mcp-server.tgz> <aga-verify.tgz>) --results <dir>';
const stop = (message, code = 1) => { console.error(message); process.exit(code); };

const argv = process.argv.slice(2);
const at = (name) => argv.indexOf(name);
const registry = at('--registry') !== -1;
const candidate = at('--candidate') !== -1;
const ri = at('--results');
if (registry === candidate || ri === -1 || argv.length !== (registry ? 3 : 5)) stop(USAGE, 2);
const RESULTS = argv[ri + 1];
if (!RESULTS || RESULTS.startsWith('--')) stop(USAGE, 2);
const given = candidate ? [argv[at('--candidate') + 1], argv[at('--candidate') + 2]] : [];
if (given.some((f) => !f || f.startsWith('--') || !existsSync(f))) stop(`${USAGE}\n(each tarball must exist)`, 2);

const PACKAGES = { runtime: '@attested-intelligence/aga-mcp-server', 'aga-verify': '@attested-intelligence/aga-verify' };
// The rule applies from the first release after these versions (SECURITY.md).
const LAST_BEFORE_RULE = { runtime: '3.6.7', 'aga-verify': '2.2.3' };
const parse = (v) => {
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(v);
  if (!m) stop(`not a release version: ${v}`);
  return m.slice(1).map(Number);
};
const later = (a, b) => {
  const x = parse(a), y = parse(b);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i];
  return false;
};
// A broken comparison would gate nothing, or gate a version that predates the rule.
if (!(later('2.2.4', '2.2.3') && later('2.3.0', '2.2.3') && later('3.0.0', '2.2.3') && later('3.6.10', '3.6.7')
  && !later('2.2.3', '2.2.3') && !later('2.2.2', '2.2.3') && !later('3.6.7', '3.6.7') && !later('2.10.0', '3.6.7'))) {
  stop('version comparison self-test failed');
}

const run = (cmd, args) => execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] }).trim();
const digest = (algorithm, file) => createHash(algorithm).update(readFileSync(file)).digest(algorithm === 'sha512' ? 'base64' : 'hex');
const packageJson = (tarball) => JSON.parse(run('tar', ['-xOzf', tarball, 'package/package.json']));
const work = mkdtempSync(join(tmpdir(), 'aga-published-corpus-'));

const tarball = {};
const version = {};
if (registry) {
  const dest = join(work, 'packs');
  mkdirSync(dest);
  for (const [id, name] of Object.entries(PACKAGES)) {
    const meta = JSON.parse(run('npm', ['view', `${name}@latest`, 'name', 'version', 'dist.integrity', '--json']));
    if (meta.name !== name) stop(`npm view returned ${meta.name} for ${name}`);
    run('npm', ['pack', `${name}@${meta.version}`, '--pack-destination', dest, '--silent']);
    const file = join(dest, `${name.slice(1).replace('/', '-')}-${meta.version}.tgz`);
    if (!existsSync(file)) stop(`npm pack did not write ${file}`);
    if (`sha512-${digest('sha512', file)}` !== meta['dist.integrity']) stop(`${name}@${meta.version}: tarball does not match the registry's integrity value`);
    tarball[id] = file;
  }
} else {
  [tarball.runtime, tarball['aga-verify']] = given.map((f) => resolve(f));
}
for (const [id, name] of Object.entries(PACKAGES)) {
  const pkg = packageJson(tarball[id]);
  if (pkg.name !== name) stop(`${tarball[id]} holds ${pkg.name}, not ${name}`);
  version[id] = pkg.version;
}

// aga-verify: unpack; it has no dependencies.
const verifyDir = join(work, 'aga-verify');
mkdirSync(verifyDir);
run('tar', ['-xzf', tarball['aga-verify'], '-C', verifyDir]);
const agaVerifyCli = join(verifyDir, 'package', 'dist', 'aga-verify.mjs');
// The runtime: install the tarball with its production dependencies, install scripts disabled.
const runtimeDir = join(work, 'runtime');
mkdirSync(runtimeDir);
writeFileSync(join(runtimeDir, 'package.json'), '{"private":true}\n');
run('npm', ['install', '--prefix', runtimeDir, '--ignore-scripts', '--omit=dev', '--no-audit', '--no-fund', '--no-package-lock', tarball.runtime]);
const installed = join(runtimeDir, 'node_modules', '@attested-intelligence', 'aga-mcp-server');
if (JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8')).version !== version.runtime) stop('the installed runtime is not the tarball\'s version');
const runtimeCli = join(installed, 'dist', 'proxy', 'index.js');
for (const f of [agaVerifyCli, runtimeCli]) if (!existsSync(f)) stop(`missing after unpacking: ${f}`);

const lines = [];
let failed = false;
for (const id of ['aga-verify', 'runtime']) {
  const gate = candidate || later(version[id], LAST_BEFORE_RULE[id]);
  const source = `${PACKAGES[id]}@${version[id]} (${registry ? 'npm latest' : 'packed from this checkout'}; tarball sha256 ${digest('sha256', tarball[id])})`;
  const args = [join(ROOT, 'fixtures', 'negative', 'run.mjs'),
    '--vectors', join(ROOT, 'fixtures', 'negative', 'vectors'), '--results', join(RESULTS, id), '--only', id,
    id === 'runtime' ? '--runtime-cli' : '--aga-verify-cli', id === 'runtime' ? runtimeCli : agaVerifyCli,
    '--source', source];
  if (gate) args.push('--gate');
  const r = spawnSync(process.execPath, args, { stdio: 'inherit' });
  const ok = r.status === 0;
  if (!ok) failed = true;
  lines.push(`- ${source}: ${gate ? 'gated on the rule' : `observed only (the rule applies after ${LAST_BEFORE_RULE[id]})`}; ${ok ? 'passed' : `FAILED (exit ${r.status ?? r.signal})`}`);
}
const summary = ['# Negative corpus on packaged verifiers', '', ...lines, ''].join('\n');
mkdirSync(RESULTS, { recursive: true });
writeFileSync(join(RESULTS, 'SUMMARY.md'), summary, 'utf8');
console.log(summary);
process.exit(failed ? 1 : 0);
