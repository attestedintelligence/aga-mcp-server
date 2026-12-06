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
 *  2. a control fails: the valid bundle alone exits 0, and --help or --version alone exits 0;
 *  3. for the same argument list, the five verifiers' exit codes differ, except the one documented
 *     difference: aga-proxy verify takes the equals forms --pin=<key> and --allow=<list>, which the
 *     other four refuse as a usage error.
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
  'runtime': { cmd: process.execPath, pre: [RUNTIME_CLI, 'verify'], pin: '--pin', head: [RUNTIME_CLI] },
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
// the verifier's own pin option; KEY for the valid bundle's well-formed key.
const KEY = 'a'.repeat(64);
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
// The equals forms of the two value options, where the runtime is documented to differ.
const EQUALS_FORMS = new Set(['<b> --allow=legacy-ok', `<b> PIN=${KEY}`]);
cases.push({ name: '<b> --allow=legacy-ok', build: (k, b) => [b, '--allow=legacy-ok'] });
cases.push({ name: `<b> PIN=${KEY}`, build: (k, b) => [b, `${VERIFIERS[k].pin}=${KEY}`] });
// An empty bundle path: "no bundle given", a usage error (exit 2) in all five.
const EMPTY_PATH = "'' (an empty bundle path)";
cases.push({ name: EMPTY_PATH, build: () => [''] });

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
  if (c.name === EMPTY_PATH && Object.values(tampered).some((s) => s !== 2)) failures.push(`"${c.name}": not exit 2 in all five: ${JSON.stringify(tampered)}`);
  rows.push({ case: c.name, tampered, valid });
}

// The runtime alone has a command word; options before it are a usage error, never help or version,
// including an option that takes a value.
const BEFORE = [['--version'], ['-V'], ['--help'], ['-h'], ['--pin', KEY], ['--allow', 'legacy-ok'],
  ['--pubkey', KEY], ['--version', '--pubkey', KEY], ['-V', 'x'], ['-V', 'start'], ['--version', '--pubkey', 'help']];
for (const t of BEFORE) {
  for (const [label, b] of [['tampered', TAMPERED], ['valid', VALID]]) {
    const r = spawnSync(process.execPath, [RUNTIME_CLI, ...t, 'verify', b], { encoding: 'utf8', timeout: 60000 });
    rows.push({ case: `runtime: ${t.join(' ')} verify <b>`, [label]: { runtime: r.status } });
    if (r.status !== 2) failures.push(`runtime: "${t.join(' ')} verify <b>" (${label} bundle) exited ${r.status}, not 2`);
  }
}

// Controls.
for (const k of Object.keys(VERIFIERS)) {
  const ok = run(k, [VALID]);
  if (ok !== 0) failures.push(`control: ${k} on the valid bundle alone exited ${ok}, not 0`);
  const bad = run(k, [TAMPERED]);
  if (bad !== 1) failures.push(`control: ${k} on the tampered bundle alone exited ${bad}, not 1`);
  for (const t of ['--help', '--version']) {
    const s = run(k, [t]);
    if (s !== 0) failures.push(`control: ${k} ${t} alone exited ${s}, not 0`);
  }
}

const summary = [
  `# Command-line matrix (VERIFICATION_RULE.md section 6)`,
  ``,
  `Tampered bundle: \`${tamperedVector.id}\`; valid bundle: \`s1-valid-unpinned\`. ${cases.length} argument lists per verifier per bundle, plus ${BEFORE.length * 2} runtime lists with an option before the command and 4 controls per verifier. Node ${process.version}.`,
  ``,
  failures.length === 0 ? `No argument list with the tampered bundle exited 0; the five agree on every list except the documented equals forms; every control passed.` : `**${failures.length} failure(s):**\n\n${failures.map((f) => `- ${f}`).join('\n')}`,
  ``,
].join('\n');
if (RESULTS) {
  mkdirSync(RESULTS, { recursive: true });
  writeFileSync(join(RESULTS, 'cli-matrix.json'), JSON.stringify({ tampered: tamperedVector.id, node: process.version, failures, rows }, null, 2) + '\n');
  writeFileSync(join(RESULTS, 'CLI-MATRIX.md'), summary);
}
console.log(summary);
process.exit(failures.length === 0 ? 0 : 1);
