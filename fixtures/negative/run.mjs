/**
 * Runs every verifier on every vector of the negative corpus (VERIFICATION_RULE.md) through its
 * command line, and files what each returned beside the prediction and the expected result held
 * in corpus.json.
 *
 *   node fixtures/negative/run.mjs --vectors <dir> --results <dir>
 *
 * Needs `npm run build` at the root and in independent-verifier/, and go and python3 on PATH.
 * A verifier's result is its exit code, read as the rule's codes: 0 VERIFIED, 1 FAILED, 2 USAGE,
 * 3 UNSUPPORTED_PROFILE, 4 FAILED for policy. Any other exit, a signal or a timeout is ERROR.
 *
 * This run observes; it does not gate on the rule. It exits 1 only when the harness itself cannot
 * be trusted: a verifier errors, or the two controls do not come out as they must in the JS
 * reference (s1-valid-pinned VERIFIED, pin-wrong-key FAILED), which shows the harness can see both
 * outcomes.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..', '..');
const option = (name) => { const i = process.argv.indexOf(name); return i === -1 ? undefined : process.argv[i + 1]; };
const VECTORS = option('--vectors');
const RESULTS = option('--results');
if (!VECTORS || !RESULTS) { console.error('usage: run.mjs --vectors <dir> --results <dir>'); process.exit(2); }

const corpus = JSON.parse(readFileSync(join(HERE, 'corpus.json'), 'utf8'));
const pins = JSON.parse(readFileSync(join(VECTORS, 'pins.json'), 'utf8'));
const work = mkdtempSync(join(tmpdir(), 'aga-negative-run-'));

const goReference = join(work, 'verify-go');
const goV2 = join(work, 'verify-v2');
execFileSync('go', ['build', '-o', goReference, resolve(ROOT, 'aga-receipt-spec/verify/verify.go')], { stdio: 'inherit' });
execFileSync('go', ['-C', resolve(ROOT, 'aga-receipt-spec/verify/v2'), 'build', '-o', goV2, '.'],
  { stdio: 'inherit', env: { ...process.env, GOFLAGS: '-mod=mod' } });
const python = resolve(ROOT, 'aga-receipt-spec/verify/verify.py');
const pythonLibrary = spawnSync('python3', ['-c',
  'import importlib.util, sys; sys.exit(0 if importlib.util.find_spec("cryptography") or importlib.util.find_spec("nacl") else 1)'],
).status === 0;

const withPin = (flag) => (pin) => (pin === null ? [] : [flag, pin]);
const VERIFIERS = {
  'runtime': { cmd: process.execPath, args: (f, p) => [resolve(ROOT, 'dist/proxy/index.js'), 'verify', f, ...withPin('--pin')(p)] },
  'aga-verify': { cmd: process.execPath, args: (f, p) => [resolve(ROOT, 'independent-verifier/dist/aga-verify.mjs'), f, ...withPin('--pubkey')(p)] },
  'js-reference': { cmd: process.execPath, args: (f, p) => [resolve(ROOT, 'aga-receipt-spec/verify/verify-sep.mjs'), f, ...withPin('--pubkey')(p)] },
  'go-reference': { cmd: goReference, args: (f, p) => [f, ...withPin('--pubkey')(p)] },
  'go-v2': { cmd: goV2, args: (f, p) => [f, ...withPin('--pubkey')(p)] },
  'python-reference': { cmd: 'python3', args: (f, p) => [python, f, ...withPin('--pubkey')(p)], skip: pythonLibrary ? null : 'neither cryptography nor PyNaCl is installed' },
  'python-stdlib': { cmd: 'python3', args: (f, p) => [python, '--ed25519', 'stdlib', f, ...withPin('--pubkey')(p)] },
};
const order = corpus.verifiers.map((v) => v.id);
if (order.length !== Object.keys(VERIFIERS).length || !order.every((id) => VERIFIERS[id])) {
  console.error('corpus.json lists verifiers this runner does not know'); process.exit(1);
}

const NAMES = { 0: 'VERIFIED', 1: 'FAILED', 2: 'USAGE', 3: 'UNSUPPORTED_PROFILE', 4: 'FAILED' };
const allows = (spec, observed) => typeof spec === 'string' && spec.split('|').includes(observed);
const rows = [];
let errors = 0;
for (const v of corpus.vectors) {
  if (!Object.prototype.hasOwnProperty.call(pins, v.id)) { console.error(`pins.json has no entry for ${v.id}`); process.exit(1); }
  const file = join(VECTORS, `${v.id}.json`);
  const cells = {};
  for (const id of order) {
    const ver = VERIFIERS[id];
    if (ver.skip) { cells[id] = { observed: 'NOT_RUN', note: ver.skip, predicted: v.predicted[id], expected: v.expected[id] ?? null }; continue; }
    const r = spawnSync(ver.cmd, ver.args(file, pins[v.id]), { encoding: 'utf8', timeout: 120000, maxBuffer: 64 * 1024 * 1024 });
    let observed;
    if (r.error || r.status === null || !(r.status in NAMES)) {
      observed = `ERROR/${r.status ?? r.signal ?? (r.error && r.error.code)}`;
      errors++;
    } else {
      observed = `${NAMES[r.status]}/${r.status}`;
    }
    const said = `${r.stdout ?? ''}\n${r.stderr ?? ''}`.split('\n').map((s) => s.trim()).filter(Boolean)
      .filter((s) => /OVERALL|VERIFIED|FAILED|UNSUPPORTED|error|usage/i.test(s)).pop() ?? '';
    cells[id] = { observed, predicted: v.predicted[id], expected: v.expected[id] ?? null, said: said.slice(0, 300) };
  }
  rows.push({ id: v.id, cells });
}

const reference = (id) => rows.find((r) => r.id === id).cells['js-reference'].observed;
const controlsHold = reference('s1-valid-pinned') === 'VERIFIED/0' && reference('pin-wrong-key') === 'FAILED/1';

let predictedCells = 0, predictedMatch = 0, heldCells = 0, heldMatch = 0;
const short = { 'VERIFIED/0': 'V 0', 'FAILED/1': 'F 1', 'USAGE/2': 'U 2', 'UNSUPPORTED_PROFILE/3': 'S 3', 'FAILED/4': 'F 4', NOT_RUN: 'not run' };
const show = (s) => short[s] ?? s;
const table = [];
for (const row of rows) {
  const out = [];
  for (const id of order) {
    const c = row.cells[id];
    if (c.observed === 'NOT_RUN') { out.push('not run'); continue; }
    predictedCells++;
    const asPredicted = c.observed === c.predicted;
    if (asPredicted) predictedMatch++;
    let held = true;
    if (c.expected !== null) { heldCells++; held = allows(c.expected, c.observed); if (held) heldMatch++; }
    let cell = show(c.observed);
    if (!held) cell = `**${cell}**`;
    if (!asPredicted) cell += ` (predicted ${show(c.predicted)})`;
    out.push(cell);
  }
  table.push(`| \`${row.id}\` | ${out.join(' | ')} |`);
}

const sh = (cmd, args) => { try { return execFileSync(cmd, args, { encoding: 'utf8' }).trim(); } catch { return 'unknown'; } };
const commit = process.env.GITHUB_SHA || sh('git', ['-C', ROOT, 'rev-parse', 'HEAD']);
const md = [
  '# Negative corpus: results',
  '',
  `Commit \`${commit}\`; Node ${process.version}; ${sh('go', ['version'])}; ${sh('python3', ['--version'])}; run ${new Date().toISOString()}.`,
  '',
  'Each cell is the verdict and exit code the verifier returned (V verified, F failed, U usage error, S unsupported profile). Bold: differs from what VERIFICATION_RULE.md expects (Python columns are not held to the rule). "(predicted ...)": differs from the prediction filed before the first run.',
  '',
  `| Vector | ${order.join(' | ')} |`,
  `|---|${order.map(() => '---').join('|')}|`,
  ...table,
  '',
  `Observed equals predicted in ${predictedMatch} of ${predictedCells} cells run. Observed meets the rule in ${heldMatch} of ${heldCells} cells held to it. Verifier errors: ${errors}. Controls in the JS reference: ${controlsHold ? 'hold' : 'DO NOT HOLD'}.`,
  '',
].join('\n');

mkdirSync(RESULTS, { recursive: true });
writeFileSync(join(RESULTS, 'results.json'), JSON.stringify({ commit, node: process.version, rows }, null, 2) + '\n', 'utf8');
writeFileSync(join(RESULTS, 'RESULTS.md'), md, 'utf8');
console.log(md);
if (errors > 0 || !controlsHold) process.exit(1);
