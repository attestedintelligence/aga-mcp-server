#!/usr/bin/env node
/**
 * The command-line contract of VERIFICATION_RULE.md section 6, on the built command lines of all
 * five verifiers: exit 0 after a bundle means VERIFIED and nothing else.
 *
 * usage: node fixtures/negative/cli-matrix.mjs --vectors <dir> [--results <dir>]
 *        [--runtime-cli <file>] [--aga-verify-cli <file>] [--go-reference <bin>] [--go-v2 <bin>]
 *
 * Two bundles from the committed corpus: a tampered one (FAILED/1 under every verifier, S1, no pin,
 * chosen from corpus.json) and a valid one (s1-valid-unpinned). Each verifier is run on argument lists
 * built from both bundles and the tokens below, in several positions. The run fails if:
 *  1. any argument list that names the tampered bundle exits 0 (the invariant);
 *  2. a control fails: the valid bundle alone exits 0, the tampered bundle alone exits 1, and
 *     --help, -h or --version alone exits 0;
 *  3. for the same argument list, the five verifiers' exit codes differ, except the one documented
 *     difference: aga-proxy verify takes the equals forms --pin=<key> and --allow=<list>, which the
 *     other four refuse as a usage error;
 *  4. a list that is a usage error under the rule does not exit 2 in every verifier. Every token list
 *     is one, except the bundle with "--" before or after it (0 on the valid bundle, 1 on the
 *     tampered one). An empty pin value is a malformed pin, FAILED, exit 1 in all five. The equals
 *     forms exit 2 in the other four. In the runtime, with the valid bundle's own key or the default
 *     allow-list, they exit 0 on the valid bundle and 1 on the tampered one; with a key that is not
 *     the bundle's they exit 1 on both, and with --allow=hybrid-only 4 on both, so a runtime that
 *     ignored either option would fail the matrix.
 * The runtime alone has a command word, so lists around it (an argument before verify, the help
 * command) are checked on the runtime only, each with its expected exit code.
 * Without --go-reference and --go-v2 the two Go verifiers are built into a temporary folder (needs Go).
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const argv = process.argv.slice(2);
const option = (name) => {
  const i = argv.indexOf(name);
  if (i === -1) return undefined;
  if (i + 1 >= argv.length) throw new Error(`${name} needs a value`);
  return argv[i + 1];
};
const VECTORS = option('--vectors');
if (VECTORS === undefined) {
  console.error('usage: cli-matrix.mjs --vectors <dir> [--results <dir>] [--runtime-cli <file>] [--aga-verify-cli <file>] [--go-reference <bin>] [--go-v2 <bin>]');
  process.exit(2);
}
const RESULTS = option('--results');
const RUNTIME_CLI = option('--runtime-cli') ?? resolve(ROOT, 'dist/proxy/index.js');
const AGA_VERIFY_CLI = option('--aga-verify-cli') ?? resolve(ROOT, 'independent-verifier/dist/aga-verify.mjs');

let goReference = option('--go-reference');
let goV2 = option('--go-v2');
if (goReference === undefined || goV2 === undefined) {
  const bin = mkdtempSync(join(tmpdir(), 'cli-matrix-'));
  if (goReference === undefined) {
    goReference = join(bin, 'verify-go');
    execFileSync('go', ['build', '-o', goReference, resolve(ROOT, 'aga-receipt-spec/verify/verify.go')], { stdio: 'inherit' });
  }
  if (goV2 === undefined) {
    goV2 = join(bin, 'verify-v2');
    execFileSync('go', ['-C', resolve(ROOT, 'aga-receipt-spec/verify/v2'), 'build', '-o', goV2, '.'], { stdio: 'inherit' });
  }
}

// The bundles. The tampered one is chosen from the corpus, never named by hand, so the choice
// follows the corpus: FAILED/1 under all five, no pin, S1 (no verifier needs ML-DSA for it).
const corpus = JSON.parse(readFileSync(resolve(ROOT, 'fixtures/negative/corpus.json'), 'utf8'));
const pins = JSON.parse(readFileSync(join(VECTORS, 'pins.json'), 'utf8'));
const FIVE = ['runtime', 'aga-verify', 'js-reference', 'go-reference', 'go-v2'];
const tamperedVector = corpus.vectors.find((v) => pins[v.id] === null
  && FIVE.every((k) => v.expected?.[k] === 'FAILED/1')
  && !v.without_node_mldsa && v.args === undefined
  && JSON.parse(readFileSync(join(VECTORS, `${v.id}.json`), 'utf8')).algorithm === 'Ed25519-SHA256-JCS');
if (!tamperedVector) throw new Error('no S1 vector without a pin is FAILED/1 under all five');
const TAMPERED = join(VECTORS, `${tamperedVector.id}.json`);
const VALID = join(VECTORS, 's1-valid-unpinned.json');

const VERIFIERS = {
  'runtime': { cmd: process.execPath, pre: [RUNTIME_CLI, 'verify'], pin: '--pin' },
  'aga-verify': { cmd: process.execPath, pre: [AGA_VERIFY_CLI], pin: '--pubkey' },
  'js-reference': { cmd: process.execPath, pre: [resolve(ROOT, 'aga-receipt-spec/verify/verify-sep.mjs')], pin: '--pubkey' },
  'go-reference': { cmd: goReference, pre: [], pin: '--pubkey' },
  'go-v2': { cmd: goV2, pre: [], pin: '--pubkey' },
};
const run = (k, args) => {
  const v = VERIFIERS[k];
  const r = spawnSync(v.cmd, [...v.pre, ...args], { encoding: 'utf8', timeout: 60000 });
  return r.status === null ? `signal ${r.signal}` : r.status;
};

// Tokens that a parser could take as help, version, or an option it does not know. PIN stands for
// the verifier's own pin option; KEY is the valid bundle's own key (pins.json, s1-valid-pinned, which
// s1-valid-unpinned is signed with), so a verifier that reads the pin verifies the valid bundle.
const KEY = pins['s1-valid-pinned'];
if (!/^[0-9a-f]{64}$/.test(KEY ?? '') || !readFileSync(VALID, 'utf8').includes(KEY)) throw new Error('the valid bundle does not carry the key pins.json gives for s1-valid-pinned');
const TOKENS = [
  ['--help'], ['-h'], ['--version'], ['-V'], ['-v'], ['-hh'], ['-hV'], ['-Vh'], ['-VV'], ['-hv'],
  ['--help=1'], ['--version=1'], ['-'], ['--'], ['--sample'], ['-x'], ['--unknown'], ['-help'], ['--HELP'],
  ['PIN'], ['PIN', '-h'], ['PIN', '--version'], ['PIN=-h'], ['--allow'], ['--allow', '-h'], ['--allow', '--version'],
  ['--allow=-h'], ['--allow', 'legacy-ok', '-h'], ['PIN', KEY, '-V'], ['PIN', KEY, '--help'],
];
const subst = (k, toks) => toks.map((t) => t.replace(/^PIN/, VERIFIERS[k].pin));

// Argument lists: the token after the bundle, before it, and on both sides.
const cases = [];
for (const t of TOKENS) {
  cases.push({ name: `<b> ${t.join(' ')}`, build: (k, b) => [b, ...subst(k, t)] });
  cases.push({ name: `${t.join(' ')} <b>`, build: (k, b) => [...subst(k, t), b] });
  cases.push({ name: `${t.join(' ')} <b> ${t.join(' ')}`, build: (k, b) => [...subst(k, t), b, ...subst(k, t)] });
}
// The equals forms of the two value options, where the runtime is documented to differ. With the
// bundle's own key and the default allow-list a runtime that ignored the option would give the same
// codes, so each form is also given a value that changes the verdict: a well-formed key that is not
// the bundle's (pins.json, pin-wrong-key: FAILED, 1) and hybrid-only, which refuses an S1 bundle at
// the rule's step 3, before any signature is read (FAILED for policy, 4).
const WRONG = pins['pin-wrong-key'];
if (!/^[0-9a-f]{64}$/.test(WRONG ?? '') || WRONG === KEY) throw new Error('pins.json gives no well-formed pin-wrong-key distinct from the valid bundle\'s key');
const EQUALS_WANT = new Map([
  ['<b> --allow=legacy-ok', { valid: 0, tampered: 1 }],
  [`<b> PIN=${KEY}`, { valid: 0, tampered: 1 }],
  [`<b> PIN=${WRONG}`, { valid: 1, tampered: 1 }],
  ['<b> --allow=hybrid-only', { valid: 4, tampered: 4 }],
]);
const EQUALS_FORMS = new Set(EQUALS_WANT.keys());
cases.push({ name: '<b> --allow=legacy-ok', build: (k, b) => [b, '--allow=legacy-ok'] });
cases.push({ name: `<b> PIN=${KEY}`, build: (k, b) => [b, `${VERIFIERS[k].pin}=${KEY}`] });
cases.push({ name: `<b> PIN=${WRONG}`, build: (k, b) => [b, `${VERIFIERS[k].pin}=${WRONG}`] });
cases.push({ name: '<b> --allow=hybrid-only', build: (k, b) => [b, '--allow=hybrid-only'] });
// An empty bundle path, alone or after "--": "no bundle given", a usage error (exit 2) in all five.
cases.push({ name: "'' (an empty bundle path)", build: () => [''] });
cases.push({ name: "-- '' (an empty bundle path after --)", build: () => ['--', ''] });
// An empty pin value: a pin that is not a well-formed key, FAILED, exit 1 in all five.
const EMPTY_PIN = "<b> PIN ''";
cases.push({ name: EMPTY_PIN, build: (k, b) => [b, VERIFIERS[k].pin, ''] });
// The bundle with "--" before or after it is not a usage error.
const DELIMITED = new Set(['<b> --', '-- <b>']);
const expected = (c, k, label) => {
  if (DELIMITED.has(c.name)) return label === 'valid' ? 0 : 1;
  if (c.name === EMPTY_PIN) return 1;
  if (EQUALS_FORMS.has(c.name) && k === 'runtime') return EQUALS_WANT.get(c.name)[label];
  return 2;
};

const failures = [];
const rows = [];
for (const c of cases) {
  const tampered = {};
  const valid = {};
  for (const k of Object.keys(VERIFIERS)) {
    tampered[k] = run(k, c.build(k, TAMPERED));
    valid[k] = run(k, c.build(k, VALID));
    if (tampered[k] === 0) failures.push(`${k}: "${c.name}" with the tampered bundle exited 0`);
  }
  for (const [label, codes] of [['tampered', tampered], ['valid', valid]]) {
    const distinct = new Set(Object.values(codes));
    if (distinct.size === 1) continue;
    if (EQUALS_FORMS.has(c.name)) {
      const others = Object.entries(codes).filter(([k]) => k !== 'runtime').map(([, s]) => s);
      if (others.every((s) => s === 2)) continue;
    }
    failures.push(`"${c.name}" (${label} bundle): exit codes differ: ${JSON.stringify(codes)}`);
  }
  for (const [label, codes] of [['tampered', tampered], ['valid', valid]]) {
    for (const [k, s] of Object.entries(codes)) {
      const want = expected(c, k, label);
      if (s !== want) failures.push(`${k}: "${c.name}" (${label} bundle) exited ${s}, not ${want}`);
    }
  }
  rows.push({ case: c.name, tampered, valid });
}

// The runtime alone has a command word; options before it are a usage error, never help or version,
// including an option that takes a value.
const BEFORE = [['--version'], ['-V'], ['--help'], ['-h'], ['--pin', KEY], ['--allow', 'legacy-ok'],
  ['--pubkey', KEY], ['--version', '--pubkey', KEY], ['-V', 'x'], ['-V', 'start'], ['--version', '--pubkey', 'help'], ['foo']];
for (const t of BEFORE) {
  for (const [label, b] of [['tampered', TAMPERED], ['valid', VALID]]) {
    const r = spawnSync(process.execPath, [RUNTIME_CLI, ...t, 'verify', b], { encoding: 'utf8', timeout: 60000 });
    rows.push({ case: `runtime: ${t.join(' ')} verify <b>`, [label]: { runtime: r.status } });
    if (r.status !== 2) failures.push(`runtime: "${t.join(' ')} verify <b>" (${label} bundle) exited ${r.status}, not 2`);
  }
}

// The runtime refuses help verify followed by anything; every other use of its help command is
// Commander's (help policy switch prints policy's help). A list that begins with another command
// belongs to that command, even when a later word is verify.
const AROUND = [
  { args: ['help'], want: 0 },
  { args: ['help', 'verify'], want: 0 },
  { args: ['help', 'verify', TAMPERED], want: 2 },
  { args: ['help', 'verify', '--allow=x'], want: 2 },
  { args: ['help', 'policy', 'switch'], want: 0 },
  { args: ['export', '--help', 'verify'], want: 0 },
  { args: ['--version', 'export', '-o', 'verify'], want: 2 },
];
for (const { args, want } of AROUND) {
  const r = spawnSync(process.execPath, [RUNTIME_CLI, ...args], { encoding: 'utf8', timeout: 60000 });
  const name = `runtime: ${args.map((a) => (a === TAMPERED ? '<tampered>' : a)).join(' ')}`;
  rows.push({ case: name, runtime: r.status });
  if (r.status !== want) failures.push(`${name} exited ${r.status}, not ${want}`);
}

// Controls.
for (const k of Object.keys(VERIFIERS)) {
  const ok = run(k, [VALID]);
  if (ok !== 0) failures.push(`control: ${k} on the valid bundle alone exited ${ok}, not 0`);
  const bad = run(k, [TAMPERED]);
  if (bad !== 1) failures.push(`control: ${k} on the tampered bundle alone exited ${bad}, not 1`);
  for (const t of ['--help', '-h', '--version']) {
    const s = run(k, [t]);
    if (s !== 0) failures.push(`control: ${k} ${t} alone exited ${s}, not 0`);
  }
}

const summary = [
  `# Command-line matrix (VERIFICATION_RULE.md section 6)`,
  ``,
  `Tampered bundle: \`${tamperedVector.id}\`; valid bundle: \`s1-valid-unpinned\`. ${cases.length} argument lists per verifier per bundle, plus ${BEFORE.length * 2} runtime lists with an argument before the command, ${AROUND.length} runtime lists around the help command and another command, and 5 controls per verifier. Node ${process.version}.`,
  ``,
  failures.length === 0 ? `No argument list with the tampered bundle exited 0; every list gave its expected exit code in each verifier (2 for a usage error); the five agree on every list except the documented equals forms; every control passed.` : `**${failures.length} failure(s):**\n\n${failures.map((f) => `- ${f}`).join('\n')}`,
  ``,
].join('\n');
if (RESULTS) {
  mkdirSync(RESULTS, { recursive: true });
  writeFileSync(join(RESULTS, 'cli-matrix.json'), JSON.stringify({ tampered: tamperedVector.id, node: process.version, failures, rows }, null, 2) + '\n');
  writeFileSync(join(RESULTS, 'CLI-MATRIX.md'), summary);
}
console.log(summary);
process.exit(failures.length === 0 ? 0 : 1);
