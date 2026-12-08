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
 * For a verifier held to the rule, a cell meets the rule only when its exit code is the expected one
 * AND its output says the same thing (VERIFICATION_RULE.md section 6):
 *   - verdict line: exactly one ("OVERALL: <verdict>", or for aga-proxy verify a line that begins with
 *     the verdict), naming the verdict its exit code means; after a usage error, no line says VERIFIED;
 *   - failing steps: on VERIFIED no FAIL line and at least one PASS line; on exit 3 FAIL lines only for
 *     suite_support or format_version_support; on exit 4 only for allow_list or, for a pin of another
 *     suite, gateway_key_match; on exit 1 at least one FAIL
 *     line and every one a step of the rule step the vector's "fails_at" names (reading, step 1, step 4),
 *     never verifier_exception, which names no check, only that step 4 threw;
 *   - metadata line: exactly one "suite class: ...; key trust: ...; time evidence: ...; continuity: ...";
 *     on VERIFIED the suite class is that of the bundle's suite (corpus.json "suite_classes") and the key
 *     trust is pinned exactly when a pin was given; on any other verdict the key trust is none.
 * A line a verifier is known not to print yet is listed in corpus.json "output_gaps" and excused there;
 * with --gate, a listed gap that the output no longer shows (the line is now printed) also fails the run,
 * so the list cannot outlive the gap.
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
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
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

// ML-DSA-65 in node:crypto: import 1952 bytes of value 1 (a valid ML-DSA-65 public key encoding; an all-zero key would be the degenerate t1 the rule refuses) as SPKI
// DER under OID 2.16.840.1.101.3.4.3.18, as aga-verify and the JS reference do.
const MLDSA65_SPKI_PREFIX = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex');
const NODE_HAS_MLDSA = (() => {
  try {
    const k = createPublicKey({ key: Buffer.concat([MLDSA65_SPKI_PREFIX, Buffer.alloc(1952, 1)]), format: 'der', type: 'spki' });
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
// The output contract (see the header). A vector with a FAILED/1 cell names the rule step that
// decides it; the step names each verifier prints for that rule step are these. verifier_exception
// is not one: it is what a verifier prints when step 4 threw, whatever threw, so a crash for another
// reason would read as the expected refusal. A held verifier that prints it differs from the rule.
const STEP_SETS = {
  reading: ['unambiguous_json'],
  'step 1': ['suite_identifier', 'format_version', 'gateway_key_match'],
  'step 4': ['structural', 'envelope_consistency', 'one_suite', 'proof_shape', 'receipt_signatures',
    'chain_and_ordering', 'merkle_and_bijection', 'signed_checkpoint', 'gateway_key_match'],
};
// At step 1 on a malformed pin, a verifier may also print its structural diagnostic of the bundle.
const STEP1_DIAGNOSTIC = 'structural';
// Exit 4 has two causes (VERIFICATION_RULE.md section 6): a suite outside the allow-list, failed at
// allow_list, and a pin that is a key of another suite, failed where the pin is judged.
const EXIT_STEPS = { 3: ['suite_support', 'format_version_support'], 4: ['allow_list', 'gateway_key_match'] };
const VERDICT_WORD = { 0: 'VERIFIED', 1: 'FAILED', 3: 'UNSUPPORTED_PROFILE', 4: 'FAILED' };
const TIME_EVIDENCE = ['signer clock', 'service-asserted', 'third-party'];
const SUITE_CLASSES = corpus.suite_classes;
if (!SUITE_CLASSES || typeof SUITE_CLASSES !== 'object' || Array.isArray(SUITE_CLASSES) || Object.keys(SUITE_CLASSES).length === 0
  || !Object.values(SUITE_CLASSES).every((c) => typeof c === 'string' && c.length > 0)) {
  console.error('corpus: "suite_classes" must map each suite identifier to its class'); process.exit(1);
}
for (const v of corpus.vectors) {
  const cells = [...Object.values(v.expected), ...(v.without_node_mldsa ? [v.without_node_mldsa] : [])];
  const needs = cells.includes('FAILED/1');
  if (needs !== (v.fails_at !== undefined) || (needs && !Object.prototype.hasOwnProperty.call(STEP_SETS, v.fails_at))) {
    console.error(`corpus: vector ${v.id} ${needs ? `needs "fails_at" (one of ${Object.keys(STEP_SETS).join(', ')})` : 'has "fails_at" but no FAILED/1 cell'}`);
    process.exit(1);
  }
}
// Every vector the corpus lists has its file, checked before anything is built or run. A missing file
// would reach each verifier as a path it cannot read, which some report as FAILED/1, the expected cell
// of most vectors.
const isFile = (p) => { try { return statSync(p).isFile(); } catch { return false; } };
const absent = corpus.vectors.map((v) => v.id).filter((id) => !isFile(join(VECTORS, `${id}.json`)));
if (absent.length) { console.error(`vectors: no file for ${absent.join(', ')}`); process.exit(1); }
// Tracked output gaps: key "verifier|vector|kind"; "needed" is set when the output shows the gap.
const GAP_KINDS = ['verdict', 'step', 'metadata'];
const GAPS = new Map();
const vectorIds = new Set(corpus.vectors.map((v) => v.id));
if (corpus.output_gaps !== undefined && !Array.isArray(corpus.output_gaps)) {
  console.error('corpus: "output_gaps" must be a list'); process.exit(1);
}
for (const g of corpus.output_gaps ?? []) {
  if (!g || typeof g !== 'object' || !HELD.includes(g.verifier) || !Array.isArray(g.vectors) || g.vectors.length === 0
    || !g.vectors.every((id) => vectorIds.has(id))
    || !Array.isArray(g.missing) || g.missing.length === 0 || !g.missing.every((k) => GAP_KINDS.includes(k))
    || typeof g.why !== 'string' || g.why.length === 0) {
    console.error(`corpus: an output gap is malformed (${JSON.stringify(g).slice(0, 200)})`); process.exit(1);
  }
  for (const id of g.vectors) for (const kind of g.missing) {
    const key = `${g.verifier}|${id}|${kind}`;
    if (GAPS.has(key)) { console.error(`corpus: output gap ${key} is listed twice`); process.exit(1); }
    GAPS.set(key, { verifier: g.verifier, vector: id, needed: false });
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
// The built Go verifiers live here only for this run (the mutation job runs this script once per patch).
process.on('exit', () => rmSync(work, { recursive: true, force: true }));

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

// The envelope's suite of a vector, for the suite class a VERIFIED result must report.
const envelopeSuite = (file) => {
  try { const b = JSON.parse(readFileSync(file, 'utf8')); return typeof b?.algorithm === 'string' ? b.algorithm : null; }
  catch { return null; }
};

// What a held verifier's output says, against the contract in the header. Returns the differences.
function checkOutput(id, v, file, pin, status, stdout) {
  const problems = [];
  const gap = (kind) => {
    const g = GAPS.get(`${id}|${v.id}|${kind}`);
    if (g) g.needed = true;
    return Boolean(g);
  };
  const lines = (stdout ?? '').split(/\r?\n/).map((s) => s.trim());
  if (status === 2) {
    if (lines.some((l) => /^(OVERALL: )?VERIFIED\b/.test(l))) problems.push('a usage error printed a VERIFIED line');
    return problems;
  }
  const verdictRe = id === 'runtime' ? /^(VERIFIED|FAILED|UNSUPPORTED_PROFILE)\b/ : /^OVERALL: (VERIFIED|FAILED|UNSUPPORTED_PROFILE)\b/;
  const verdicts = lines.map((l) => verdictRe.exec(l)).filter(Boolean).map((m) => m[1]);
  if (verdicts.length === 0) { if (!gap('verdict')) problems.push('no verdict line'); }
  else if (verdicts.length > 1) problems.push(`${verdicts.length} verdict lines`);
  else if (verdicts[0] !== VERDICT_WORD[status]) problems.push(`verdict line says ${verdicts[0]}, exit ${status} means ${VERDICT_WORD[status]}`);

  // A line that starts PASS or FAIL is a step line, and must be exactly "PASS|FAIL <step name>".
  const malformed = lines.filter((l) => /^(PASS|FAIL)\b/.test(l) && !/^(PASS|FAIL)\s+[a-z0-9_]+$/.test(l));
  if (malformed.length) problems.push(`step line not of the form "PASS|FAIL <step>": ${malformed[0].slice(0, 80)}`);
  const steps = lines.map((l) => /^(PASS|FAIL)\s+([a-z0-9_]+)$/.exec(l)).filter(Boolean);
  const fails = steps.filter((m) => m[1] === 'FAIL').map((m) => m[2]);
  if (status === 0) {
    if (fails.length) problems.push(`FAIL line on a VERIFIED result: ${fails.join(', ')}`);
    if (steps.length === 0) problems.push('no step line');
  } else {
    const allowed = status === 1 ? (v.fails_at ? STEP_SETS[v.fails_at] : null) : EXIT_STEPS[status];
    if (fails.length === 0) { if (!gap('step')) problems.push('no FAIL step line'); }
    else if (allowed) {
      const diagnostic = status === 1 && v.fails_at === 'step 1' ? [STEP1_DIAGNOSTIC] : [];
      const outside = fails.filter((n) => !allowed.includes(n) && !diagnostic.includes(n));
      if (outside.length) problems.push(`FAIL step ${outside.join(', ')} is not a step of ${status === 1 ? v.fails_at : `exit ${status}`}`);
      if (diagnostic.length && !fails.some((n) => allowed.includes(n))) problems.push('no FAIL line for a step 1 check');
    }
  }

  const metas = lines.filter((l) => l.startsWith('suite class:'));
  if (metas.length === 0) { if (!gap('metadata')) problems.push('no metadata line'); }
  else if (metas.length > 1) problems.push(`${metas.length} metadata lines`);
  else {
    const m = /^suite class: ([^;]+); key trust: ([^;]+); time evidence: ([^;]+); continuity: (.+)$/.exec(metas[0]);
    if (!m) problems.push('metadata line is not "suite class: ...; key trust: ...; time evidence: ...; continuity: ..."');
    else {
      const [, cls, trust, time] = m;
      if (!['unknown', ...Object.values(SUITE_CLASSES)].includes(cls)) problems.push(`suite class ${cls} is not a class`);
      if (!TIME_EVIDENCE.includes(time)) problems.push(`time evidence ${time} is not one the rule names`);
      if (status === 0) {
        const suite = envelopeSuite(file);
        const want = suite !== null && Object.hasOwn(SUITE_CLASSES, suite) ? SUITE_CLASSES[suite] : undefined;
        if (cls !== want) problems.push(`suite class ${cls} on a VERIFIED bundle of class ${want ?? 'unknown'}`);
        const wantTrust = pin === null ? 'none' : 'pinned';
        if (trust !== wantTrust) problems.push(`key trust ${trust} on a VERIFIED result ${pin === null ? 'without' : 'with'} a pin`);
      } else if (trust !== 'none') problems.push(`key trust ${trust} on a ${VERDICT_WORD[status]} result`);
    }
  }
  return problems;
}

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
    const expected = expectedFor(v, id);
    const output = expected !== null && !r.error && r.status !== null && r.status in NAMES ? checkOutput(id, v, file, pins[v.id], r.status, r.stdout) : [];
    const fails = (r.stdout ?? '').split(/\r?\n/).map((s) => /^FAIL\s+([a-z0-9_]+)$/.exec(s.trim())).filter(Boolean).map((m) => m[1]);
    cells[id] = { observed, predicted: predictedFor(id), expected, output, fails, said: said.slice(0, 300) };
  }
  rows.push({ id: v.id, cells });
}

// The controls run in the JS reference, or with --only in every verifier selected.
const controlIds = ONLY ?? ['js-reference'];
const observedIn = (vector, id) => rows.find((r) => r.id === vector).cells[id].observed;
const controlsHold = controlIds.every((id) => observedIn('s1-valid-pinned', id) === 'VERIFIED/0'
  && observedIn('pin-wrong-key', id) === 'FAILED/1');

let predictedCells = 0, predictedMatch = 0, heldCells = 0, heldMatch = 0, outputDiffers = 0, byException = 0;
const short = { 'VERIFIED/0': 'V 0', 'FAILED/1': 'F 1', 'USAGE/2': 'U 2', 'UNSUPPORTED_PROFILE/3': 'S 3', 'FAILED/4': 'F 4', NOT_RUN: 'not run' };
const show = (s) => short[s] ?? s;
const table = [];
const outputLines = [];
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
    if (c.expected !== null) {
      heldCells++;
      if (c.output.length) { outputDiffers++; outputLines.push(`- \`${row.id}\`, ${id}: ${c.output.join('; ')}`); }
      held = c.observed === c.expected && c.output.length === 0;
      if (held) heldMatch++;
      if (c.fails.includes('verifier_exception')) byException++;
    }
    let cell = show(c.observed);
    if (c.output.length) cell += ' (output)';
    if (!held) cell = `**${cell}**`;
    if (!asPredicted) cell += ` (predicted ${show(c.predicted)})`;
    out.push(cell);
  }
  table.push(`| \`${row.id}\` | ${out.join(' | ')} |`);
}
// Every held verifier that ran must have given a cell on every vector.
const heldRun = HELD.filter((id) => !VERIFIERS[id].skip).length;
const heldComplete = heldCells === corpus.vectors.length * heldRun;
// A listed gap whose verifier ran that vector with the exit code the rule expects, and whose output
// now shows the line, is stale. (A wrong exit code is already a difference; it says nothing of the gap.)
const stale = [...GAPS].filter(([, g]) => {
  const c = rows.find((r) => r.id === g.vector).cells[g.verifier];
  return c.observed !== 'NOT_RUN' && c.observed === c.expected && !g.needed;
}).map(([key]) => key);
const gapsUsed = [...GAPS.values()].filter((g) => g.needed).length;

const sh = (cmd, args) => { try { return execFileSync(cmd, args, { encoding: 'utf8' }).trim(); } catch { return 'unknown'; } };
const commit = process.env.GITHUB_SHA || sh('git', ['-C', ROOT, 'rev-parse', 'HEAD']);
const md = [
  '# Negative corpus: results',
  '',
  `Commit \`${commit}\`; Node ${process.version} (ML-DSA in node:crypto: ${NODE_HAS_MLDSA ? 'yes' : 'no'}); ${sh('go', ['version'])}; ${sh('python3', ['--version'])}; run ${new Date().toISOString()}; ${GATE ? 'gating on the rule' : 'observing'}.`,
  ...(ONLY ? ['', `Verifiers run: ${ONLY.join(', ')}.${SOURCE ? ` Source: ${SOURCE}.` : ''}`] : (SOURCE ? ['', `Source: ${SOURCE}.`] : [])),
  '',
  `Each cell is the verdict and exit code the verifier returned (V verified, F failed, U usage error, S unsupported profile). Bold: differs from what VERIFICATION_RULE.md expects, in its exit code or in its output (Python columns are not held to the rule). "(output)": the verdict line, the failing step names or the metadata line differ from the contract in run.mjs's header; the differences are listed under the table.${NODE_HAS_MLDSA ? '' : ' This Node.js has no ML-DSA, so aga-verify and the JS reference are expected to return S 3 on the S2 vectors that give "without_node_mldsa".'} "(predicted ...)": differs from the prediction filed before the first run.`,
  '',
  `| Vector | ${order.join(' | ')} |`,
  `|---|${order.map(() => '---').join('|')}|`,
  ...table,
  '',
  ...(outputLines.length ? ['Output differences:', '', ...outputLines, ''] : []),
  `Observed equals predicted in ${predictedMatch} of ${predictedCells} cells run that have a prediction (vectors added after the first run have none). Observed meets the rule in ${heldMatch} of ${heldCells} cells held to it (${corpus.vectors.length} vectors, ${heldRun} held verifiers run${heldComplete ? '' : '; INCOMPLETE'}); the output differs in ${outputDiffers} of them. Held cells decided by a caught exception (FAIL verifier_exception): ${byException}. Tracked output gaps: ${gapsUsed} shown by the output, ${stale.length} no longer shown${stale.length ? ` (${stale.join(', ')})` : ''}. Verifier errors: ${errors}. Controls in ${ONLY ? controlIds.join(', ') : 'the JS reference'}: ${controlsHold ? 'hold' : 'DO NOT HOLD'}. ML-DSA probe: ${probeHolds ? 'holds' : 'FOUND NOTHING on a Node.js that has ML-DSA'}.`,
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
if (GATE && stale.length) {
  console.error(`gate: ${stale.length} tracked output gap(s) no longer apply; remove them from corpus.json: ${stale.join(', ')}`);
  process.exit(1);
}
