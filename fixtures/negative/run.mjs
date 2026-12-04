/**
 * Runs every verifier on every vector of the negative corpus (VERIFICATION_RULE.md) through its
 * command line, and files what each returned beside the prediction and the expected result held
 * in corpus.json.
 *
 *   node fixtures/negative/run.mjs --vectors <dir> --results <dir> [--gate]
 *        [--only <id>[,<id>...]] [--runtime-cli <file>] [--aga-verify-cli <file>] [--source <text>]
 *        [--corpus <file>]
 *
 * --corpus reads another corpus.json (fixtures/negative/gate-control.mjs uses it to show that the
 * gate fails). A vector's "args" are options passed after the bundle and the pin; the Python
 * verifiers, which take no such options, are not run on those vectors. A vector marked "added" (added
 * after the first run) has no "predicted" cells and is left out of the prediction count.
 *
 * Needs `npm run build` at the root and in independent-verifier/, go 1.27 or later and python3 on
 * PATH. --only runs the named verifiers and marks the others not run; Go is needed only when a Go
 * verifier runs. --runtime-cli and --aga-verify-cli run another copy of those two command lines (the
 * runtime's dist/proxy/index.js, aga-verify's dist/aga-verify.mjs), such as the published bytes, and
 * --source names that copy in the results. A verifier's result is its exit code, read as the rule's codes: 0 VERIFIED, 1 FAILED,
 * 2 USAGE, 3 UNSUPPORTED_PROFILE, 4 FAILED for policy. Any other exit, a signal or a timeout is ERROR.
 *
 * A verifier marked "needs": "node-mldsa" in corpus.json verifies S2 through node:crypto. Where the
 * Node.js running this harness has no ML-DSA, a vector's "without_node_mldsa" value is expected from
 * it instead of its expected cell. The harness probes node:crypto the way those verifiers do.
 *
 * Without --gate the run observes: a difference from the rule is reported, not failed (the mode the
 * first run used). With --gate it also exits 1 when any cell held to the rule differs from what the
 * rule expects. Either way it exits 1 when the harness itself cannot be trusted: a verifier errors;
 * the two controls do not come out as they must (s1-valid-pinned VERIFIED, pin-wrong-key FAILED) in
 * the JS reference, or with --only in each verifier run, which shows the harness can see both
 * outcomes; the ML-DSA probe finds nothing on a Node.js of 24.6.0 or later, where a broken probe
 * would excuse S2 cells as unsupported; a vector lacks an expected cell for a verifier held to the
 * rule, so that deleting a cell cannot drop it from the gate; or the cells held to the rule that ran
 * are not every vector times every held verifier run.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { createPublicKey } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..', '..');
const option = (name) => { const i = process.argv.indexOf(name); return i === -1 ? undefined : process.argv[i + 1]; };
const VECTORS = option('--vectors');
const RESULTS = option('--results');
const GATE = process.argv.includes('--gate');
const ONLY = option('--only')?.split(',');
const RUNTIME_CLI = option('--runtime-cli') ?? resolve(ROOT, 'dist/proxy/index.js');
const AGA_VERIFY_CLI = option('--aga-verify-cli') ?? resolve(ROOT, 'independent-verifier/dist/aga-verify.mjs');
const SOURCE = option('--source');
const CORPUS = option('--corpus') ?? join(HERE, 'corpus.json');
const USAGE = 'usage: run.mjs --vectors <dir> --results <dir> [--gate] [--only <id>[,<id>...]] [--runtime-cli <file>] [--aga-verify-cli <file>] [--source <text>] [--corpus <file>]';
if (!VECTORS || !RESULTS) { console.error(USAGE); process.exit(2); }
for (const name of ['--vectors', '--results', '--only', '--runtime-cli', '--aga-verify-cli', '--source', '--corpus']) {
  const i = process.argv.indexOf(name);
  if (i !== -1 && (process.argv.indexOf(name, i + 1) !== -1 || !process.argv[i + 1] || process.argv[i + 1].startsWith('--'))) {
    console.error(`${name} needs one value, given once`); console.error(USAGE); process.exit(2);
  }
}

// ML-DSA-65 in node:crypto: import 1952 zero bytes (a valid ML-DSA-65 public key encoding) as SPKI
// DER under OID 2.16.840.1.101.3.4.3.18, as aga-verify and the JS reference do.
const MLDSA65_SPKI_PREFIX = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex');
const NODE_HAS_MLDSA = (() => {
  try {
    const k = createPublicKey({ key: Buffer.concat([MLDSA65_SPKI_PREFIX, Buffer.alloc(1952)]), format: 'der', type: 'spki' });
    return k.asymmetricKeyType === 'ml-dsa-65';
  } catch { return false; }
})();
const [major, minor] = process.versions.node.split('.').map((n) => parseInt(n, 10));
const probeHolds = NODE_HAS_MLDSA || major < 24 || (major === 24 && minor < 6);

const corpus = JSON.parse(readFileSync(CORPUS, 'utf8'));
const NEEDS = Object.fromEntries(corpus.verifiers.map((v) => [v.id, v.needs ?? null]));
if (Object.values(NEEDS).some((n) => n !== null && n !== 'node-mldsa')) {
  console.error('corpus.json names a capability this runner does not know'); process.exit(1);
}
// Every vector holds every verifier held to the rule, and only those, so a deleted cell cannot
// silently leave the gate; "args", where given, is a list of strings.
const HELD = corpus.verifiers.filter((v) => v.held_to_rule === true).map((v) => v.id);
for (const v of corpus.vectors) {
  const cells = Object.keys(v.expected ?? {});
  const missing = HELD.filter((id) => !cells.includes(id));
  const extra = cells.filter((id) => !HELD.includes(id));
  if (missing.length || extra.length) {
    console.error(`corpus: vector ${v.id} has no expected cell for ${missing.join(', ') || 'none'} (held to the rule) and one for ${extra.join(', ') || 'none'} (not held)`);
    process.exit(1);
  }
  if (v.args !== undefined && (!Array.isArray(v.args) || !v.args.every((a) => typeof a === 'string'))) {
    console.error(`corpus: vector ${v.id} has args that are not a list of strings`); process.exit(1);
  }
}
// The expected cell for verifier id on vector v, on this Node.js.
const expectedFor = (v, id) => {
  if (!Object.prototype.hasOwnProperty.call(v.expected, id)) return null;
  if (NEEDS[id] === 'node-mldsa' && !NODE_HAS_MLDSA && v.without_node_mldsa) return v.without_node_mldsa;
  return v.expected[id];
};
const pins = JSON.parse(readFileSync(join(VECTORS, 'pins.json'), 'utf8'));
const work = mkdtempSync(join(tmpdir(), 'aga-negative-run-'));

const selected = (id) => !ONLY || ONLY.includes(id);
const goReference = join(work, 'verify-go');
const goV2 = join(work, 'verify-v2');
if (selected('go-reference')) {
  execFileSync('go', ['build', '-o', goReference, resolve(ROOT, 'aga-receipt-spec/verify/verify.go')], { stdio: 'inherit' });
}
if (selected('go-v2')) {
  execFileSync('go', ['-C', resolve(ROOT, 'aga-receipt-spec/verify/v2'), 'build', '-o', goV2, '.'],
    { stdio: 'inherit', env: { ...process.env, GOFLAGS: '-mod=mod' } });
}
const python = resolve(ROOT, 'aga-receipt-spec/verify/verify.py');
const pythonLibrary = spawnSync('python3', ['-c',
  'import importlib.util, sys; sys.exit(0 if importlib.util.find_spec("cryptography") or importlib.util.find_spec("nacl") else 1)'],
).status === 0;

const withPin = (flag) => (pin) => (pin === null ? [] : [flag, pin]);
// a: the vector's "args", passed after the bundle and the pin. takesArgs: the verifier has the
// rule's options (--allow); the Python verifiers do not, and are not run on a vector that has args.
const VERIFIERS = {
  'runtime': { cmd: process.execPath, takesArgs: true, args: (f, p, a) => [RUNTIME_CLI, 'verify', f, ...withPin('--pin')(p), ...a] },
  'aga-verify': { cmd: process.execPath, takesArgs: true, args: (f, p, a) => [AGA_VERIFY_CLI, f, ...withPin('--pubkey')(p), ...a] },
  'js-reference': { cmd: process.execPath, takesArgs: true, args: (f, p, a) => [resolve(ROOT, 'aga-receipt-spec/verify/verify-sep.mjs'), f, ...withPin('--pubkey')(p), ...a] },
  'go-reference': { cmd: goReference, takesArgs: true, args: (f, p, a) => [f, ...withPin('--pubkey')(p), ...a] },
  'go-v2': { cmd: goV2, takesArgs: true, args: (f, p, a) => [f, ...withPin('--pubkey')(p), ...a] },
  'python-reference': { cmd: 'python3', takesArgs: false, args: (f, p) => [python, f, ...withPin('--pubkey')(p)], skip: pythonLibrary ? null : 'neither cryptography nor PyNaCl is installed' },
  'python-stdlib': { cmd: 'python3', takesArgs: false, args: (f, p) => [python, '--ed25519', 'stdlib', f, ...withPin('--pubkey')(p)] },
};
if (HELD.some((id) => VERIFIERS[id] && !VERIFIERS[id].takesArgs)) {
  console.error('corpus.json holds to the rule a verifier that cannot take a vector\'s args'); process.exit(1);
}
const order = corpus.verifiers.map((v) => v.id);
if (order.length !== Object.keys(VERIFIERS).length || !order.every((id) => VERIFIERS[id])) {
  console.error('corpus.json lists verifiers this runner does not know'); process.exit(1);
}
if (ONLY && (ONLY.length === 0 || !ONLY.every((id) => order.includes(id)))) {
  console.error(`--only names a verifier the corpus does not list (it lists ${order.join(', ')})`); process.exit(2);
}
for (const id of order) if (!selected(id) && !VERIFIERS[id].skip) VERIFIERS[id].skip = 'not selected (--only)';

const NAMES = { 0: 'VERIFIED', 1: 'FAILED', 2: 'USAGE', 3: 'UNSUPPORTED_PROFILE', 4: 'FAILED' };
const rows = [];
let errors = 0;
for (const v of corpus.vectors) {
  if (!Object.prototype.hasOwnProperty.call(pins, v.id)) { console.error(`pins.json has no entry for ${v.id}`); process.exit(1); }
  const file = join(VECTORS, `${v.id}.json`);
  const cells = {};
  const extra = v.args ?? [];
  const predictedFor = (id) => (v.predicted ? v.predicted[id] : null);
  for (const id of order) {
    const ver = VERIFIERS[id];
    const skip = ver.skip ?? (extra.length > 0 && !ver.takesArgs ? 'the vector passes options this verifier does not take' : null);
    if (skip) { cells[id] = { observed: 'NOT_RUN', note: skip, predicted: predictedFor(id), expected: expectedFor(v, id) }; continue; }
    const r = spawnSync(ver.cmd, ver.args(file, pins[v.id], extra), { encoding: 'utf8', timeout: 120000, maxBuffer: 64 * 1024 * 1024 });
    let observed;
    if (r.error || r.status === null || !(r.status in NAMES)) {
      observed = `ERROR/${r.status ?? r.signal ?? (r.error && r.error.code)}`;
      errors++;
    } else {
      observed = `${NAMES[r.status]}/${r.status}`;
    }
    const said = `${r.stdout ?? ''}\n${r.stderr ?? ''}`.split('\n').map((s) => s.trim()).filter(Boolean)
      .filter((s) => /OVERALL|VERIFIED|FAILED|UNSUPPORTED|error|usage/i.test(s)).pop() ?? '';
    cells[id] = { observed, predicted: predictedFor(id), expected: expectedFor(v, id), said: said.slice(0, 300) };
  }
  rows.push({ id: v.id, cells });
}

// The controls run in the JS reference, or with --only in every verifier selected.
const controlIds = ONLY ?? ['js-reference'];
const observedIn = (vector, id) => rows.find((r) => r.id === vector).cells[id].observed;
const controlsHold = controlIds.every((id) => observedIn('s1-valid-pinned', id) === 'VERIFIED/0'
  && observedIn('pin-wrong-key', id) === 'FAILED/1');

let predictedCells = 0, predictedMatch = 0, heldCells = 0, heldMatch = 0;
const short = { 'VERIFIED/0': 'V 0', 'FAILED/1': 'F 1', 'USAGE/2': 'U 2', 'UNSUPPORTED_PROFILE/3': 'S 3', 'FAILED/4': 'F 4', NOT_RUN: 'not run' };
const show = (s) => short[s] ?? s;
const table = [];
for (const row of rows) {
  const out = [];
  for (const id of order) {
    const c = row.cells[id];
    if (c.observed === 'NOT_RUN') { out.push('not run'); continue; }
    const hasPrediction = c.predicted !== null && c.predicted !== undefined;
    if (hasPrediction) predictedCells++;
    const asPredicted = !hasPrediction || c.observed === c.predicted;
    if (hasPrediction && asPredicted) predictedMatch++;
    let held = true;
    if (c.expected !== null) { heldCells++; held = c.observed === c.expected; if (held) heldMatch++; }
    let cell = show(c.observed);
    if (!held) cell = `**${cell}**`;
    if (!asPredicted) cell += ` (predicted ${show(c.predicted)})`;
    out.push(cell);
  }
  table.push(`| \`${row.id}\` | ${out.join(' | ')} |`);
}
// Every held verifier that ran must have given a cell on every vector.
const heldRun = HELD.filter((id) => !VERIFIERS[id].skip).length;
const heldComplete = heldCells === corpus.vectors.length * heldRun;

const sh = (cmd, args) => { try { return execFileSync(cmd, args, { encoding: 'utf8' }).trim(); } catch { return 'unknown'; } };
const commit = process.env.GITHUB_SHA || sh('git', ['-C', ROOT, 'rev-parse', 'HEAD']);
const md = [
  '# Negative corpus: results',
  '',
  `Commit \`${commit}\`; Node ${process.version} (ML-DSA in node:crypto: ${NODE_HAS_MLDSA ? 'yes' : 'no'}); ${sh('go', ['version'])}; ${sh('python3', ['--version'])}; run ${new Date().toISOString()}; ${GATE ? 'gating on the rule' : 'observing'}.`,
  ...(ONLY ? ['', `Verifiers run: ${ONLY.join(', ')}.${SOURCE ? ` Source: ${SOURCE}.` : ''}`] : (SOURCE ? ['', `Source: ${SOURCE}.`] : [])),
  '',
  `Each cell is the verdict and exit code the verifier returned (V verified, F failed, U usage error, S unsupported profile). Bold: differs from what VERIFICATION_RULE.md expects (Python columns are not held to the rule).${NODE_HAS_MLDSA ? '' : ' This Node.js has no ML-DSA, so aga-verify and the JS reference are expected to return S 3 on the S2 vectors that give "without_node_mldsa".'} "(predicted ...)": differs from the prediction filed before the first run.`,
  '',
  `| Vector | ${order.join(' | ')} |`,
  `|---|${order.map(() => '---').join('|')}|`,
  ...table,
  '',
  `Observed equals predicted in ${predictedMatch} of ${predictedCells} cells run that have a prediction (vectors added after the first run have none). Observed meets the rule in ${heldMatch} of ${heldCells} cells held to it (${corpus.vectors.length} vectors, ${heldRun} held verifiers run${heldComplete ? '' : '; INCOMPLETE'}). Verifier errors: ${errors}. Controls in ${ONLY ? controlIds.join(', ') : 'the JS reference'}: ${controlsHold ? 'hold' : 'DO NOT HOLD'}. ML-DSA probe: ${probeHolds ? 'holds' : 'FOUND NOTHING on a Node.js that has ML-DSA'}.`,
  '',
].join('\n');

mkdirSync(RESULTS, { recursive: true });
writeFileSync(join(RESULTS, 'results.json'), JSON.stringify({ commit, node: process.version, nodeHasMlDsa: NODE_HAS_MLDSA, gate: GATE, only: ONLY ?? null, source: SOURCE ?? null, runtimeCli: RUNTIME_CLI, agaVerifyCli: AGA_VERIFY_CLI, rows }, null, 2) + '\n', 'utf8');
writeFileSync(join(RESULTS, 'RESULTS.md'), md, 'utf8');
console.log(md);
if (errors > 0 || !controlsHold || !probeHolds || !heldComplete) process.exit(1);
if (GATE && heldMatch !== heldCells) {
  console.error(`gate: ${heldCells - heldMatch} of ${heldCells} cells held to the rule differ from it`);
  process.exit(1);
}
