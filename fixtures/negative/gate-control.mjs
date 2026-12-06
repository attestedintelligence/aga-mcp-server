/**
 * Control for run.mjs --gate: the gate can fail. Five runs of the JavaScript reference's column on
 * the committed vectors:
 *   1. the corpus as committed, gated: must exit 0, so a failure below comes from the change made;
 *   2. one expected cell changed (s1-valid-pinned to FAILED/1, with the "fails_at" a FAILED/1 cell
 *      requires), gated: must exit 1 and report one cell that differs from the rule;
 *   3. one expected cell deleted (go-reference on s1-valid-pinned): must exit 1 before any verifier runs;
 *   4. one wrong rule step planted (pin-wrong-key "fails_at" set to reading), gated: must exit 1 and
 *      report one cell, whose FAIL step is not a step of the reading clause;
 *   5. one output gap listed that the output does not show (no metadata line on s1-valid-pinned),
 *      gated: must exit 1 and report the gap as no longer applying.
 * Then aga-verify's column (`npm run build` in independent-verifier/ first) as built, which must pass,
 * and four runs through a wrapper that keeps its exit code but changes its output, gated, each of
 * which must exit 1 and report cells that differ: 6. the metadata line removed; 7. "OVERALL: VERIFIED"
 * printed as "OVERALL: FAILED"; 8. trailing text after each FAIL step name; 9. "FAIL verifier_exception"
 * (what a verifier prints when step 4 threw) in place of "FAIL structural", which must be reported on
 * each of the five number vectors, so a crash cannot pass as their refusal.
 *
 *   node fixtures/negative/gate-control.mjs --vectors <dir>
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const AGA_VERIFY_CLI = resolve(HERE, '..', '..', 'independent-verifier', 'dist', 'aga-verify.mjs');
const vi = process.argv.indexOf('--vectors');
const VECTORS = vi === -1 ? undefined : process.argv[vi + 1];
if (!VECTORS || process.argv.length !== 4) { console.error('usage: gate-control.mjs --vectors <dir>'); process.exit(2); }

const committed = JSON.parse(readFileSync(join(HERE, 'corpus.json'), 'utf8'));
const work = mkdtempSync(join(tmpdir(), 'aga-gate-control-'));
const corpusWith = (name, change) => {
  const c = JSON.parse(JSON.stringify(committed));
  const v = c.vectors.find((x) => x.id === 's1-valid-pinned');
  if (!v || v.expected['js-reference'] !== 'VERIFIED/0' || v.expected['go-reference'] !== 'VERIFIED/0') {
    console.error('gate control: s1-valid-pinned is not the control it was'); process.exit(1);
  }
  change(v);
  const file = join(work, `${name}.json`);
  writeFileSync(file, JSON.stringify(c, null, 2) + '\n', 'utf8');
  return file;
};
const run = (name, corpusFile, only = ['--only', 'js-reference']) => spawnSync(process.execPath, [join(HERE, 'run.mjs'), '--vectors', VECTORS,
  '--results', join(work, name), ...only, '--gate', ...(corpusFile ? ['--corpus', corpusFile] : [])],
{ encoding: 'utf8', timeout: 600000, maxBuffer: 64 * 1024 * 1024 });
// A copy of the committed corpus with one top-level change.
const corpusTopWith = (name, change) => {
  const c = JSON.parse(JSON.stringify(committed));
  change(c);
  const file = join(work, `${name}.json`);
  writeFileSync(file, JSON.stringify(c, null, 2) + '\n', 'utf8');
  return file;
};
// A wrapper around aga-verify that keeps its exit code and applies `edit` (source text of a function
// from the output text to the output text) to what it prints.
const wrapper = (name, edit) => {
  const file = join(work, `${name}.mjs`);
  writeFileSync(file, [
    "import { spawnSync } from 'node:child_process';",
    `const r = spawnSync(process.execPath, [${JSON.stringify(AGA_VERIFY_CLI)}, ...process.argv.slice(2)], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });`,
    'const NL = String.fromCharCode(10);',
    `const edit = ${edit};`,
    "process.stdout.write(edit(r.stdout ?? '', NL));",
    "process.stderr.write(r.stderr ?? '');",
    'process.exit(r.status ?? 1);',
    '',
  ].join('\n'), 'utf8');
  return file;
};
const differing = (r) => {
  const m = /gate: (\d+) of \d+ cells held to the rule differ/.exec(r.stderr);
  return m ? Number(m[1]) : 0;
};

let bad = 0;
const check = (what, ok, detail) => { if (!ok) bad++; console.log(`${ok ? 'holds' : 'DOES NOT HOLD'}: ${what} (${detail})`); };

const asCommitted = run('as-committed', null);
check('the committed corpus passes the gate', asCommitted.status === 0, `exit ${asCommitted.status}`);

const changed = run('changed-cell', corpusWith('changed-cell', (v) => { v.expected['js-reference'] = 'FAILED/1'; v.fails_at = 'step 4'; }));
check('one changed expected cell fails the gate', changed.status === 1 && /gate: 1 of \d+ cells held to the rule differ/.test(changed.stderr),
  `exit ${changed.status}; ${changed.stderr.trim().split('\n').pop()}`);

const deleted = run('deleted-cell', corpusWith('deleted-cell', (v) => { delete v.expected['go-reference']; }));
check('one deleted expected cell stops the run', deleted.status === 1 && /has no expected cell for go-reference/.test(deleted.stderr),
  `exit ${deleted.status}; ${deleted.stderr.trim().split('\n').pop()}`);

const wrongStep = run('wrong-step', corpusTopWith('wrong-step', (c) => {
  const v = c.vectors.find((x) => x.id === 'pin-wrong-key');
  if (!v || v.fails_at !== 'step 4') { console.error('gate control: pin-wrong-key is not the step 4 vector it was'); process.exit(1); }
  v.fails_at = 'reading';
}));
check('one planted wrong rule step fails the gate', wrongStep.status === 1 && differing(wrongStep) === 1
  && /`pin-wrong-key`, js-reference: FAIL step .* is not a step of reading/.test(wrongStep.stdout),
  `exit ${wrongStep.status}; ${wrongStep.stderr.trim().split('\n').pop()}`);

const staleGap = run('stale-gap', corpusTopWith('stale-gap', (c) => {
  c.output_gaps = [...(c.output_gaps ?? []), { verifier: 'js-reference', vectors: ['s1-valid-pinned'], missing: ['metadata'], why: 'gate control' }];
}));
check('one listed gap the output does not show fails the gate', staleGap.status === 1 && /tracked output gap\(s\) no longer apply/.test(staleGap.stderr),
  `exit ${staleGap.status}; ${staleGap.stderr.trim().split('\n').pop()}`);

if (!existsSync(AGA_VERIFY_CLI)) {
  check('aga-verify is built for the output controls', false, `missing ${AGA_VERIFY_CLI}`);
} else {
  const asIs = run('aga-verify-as-built', null, ['--only', 'aga-verify']);
  check('aga-verify as built passes the gate', asIs.status === 0, `exit ${asIs.status}`);
  const noMeta = run('no-metadata', null, ['--only', 'aga-verify', '--aga-verify-cli',
    wrapper('no-metadata', "(s, NL) => s.split(NL).filter((l) => !l.startsWith('suite class:')).join(NL)")]);
  check('aga-verify without its metadata line fails the gate', noMeta.status === 1 && differing(noMeta) >= 10,
    `exit ${noMeta.status}; ${differing(noMeta)} cells differ`);
  const flipped = run('flipped-verdict-line', null, ['--only', 'aga-verify', '--aga-verify-cli',
    wrapper('flipped-verdict-line', "(s) => s.replace('OVERALL: VERIFIED', 'OVERALL: FAILED')")]);
  check('aga-verify printing FAILED on exit 0 fails the gate', flipped.status === 1 && differing(flipped) >= 1,
    `exit ${flipped.status}; ${differing(flipped)} cells differ`);
  const suffixed = run('suffixed-step-line', null, ['--only', 'aga-verify', '--aga-verify-cli',
    wrapper('suffixed-step-line', "(s, NL) => s.split(NL).map((l) => (l.trim().startsWith('FAIL ') ? `${l} (detail)` : l)).join(NL)")]);
  check('aga-verify printing a FAIL line with trailing text fails the gate', suffixed.status === 1 && differing(suffixed) >= 1
    && /step line not of the form/.test(suffixed.stdout), `exit ${suffixed.status}; ${differing(suffixed)} cells differ`);
  // What a crash in step 4 prints, in place of the structural refusal of the number vectors: the gate
  // must not read it as their refusal.
  const crashed = run('crashed-step-4', null, ['--only', 'aga-verify', '--aga-verify-cli',
    wrapper('crashed-step-4', "(s, NL) => s.split(NL).map((l) => l.replace(/^(\\s*FAIL\\s+)structural$/, '$1verifier_exception')).join(NL)")]);
  const numberVectors = committed.vectors.filter((v) => v.id.startsWith('num-') && v.fails_at === 'step 4').map((v) => v.id);
  const unreported = numberVectors.filter((id) => !crashed.stdout.includes(`\`${id}\`, aga-verify: FAIL step verifier_exception is not a step of step 4`));
  check('aga-verify printing FAIL verifier_exception (step 4 threw) fails the gate on each number vector', crashed.status === 1
    && numberVectors.length === 5 && unreported.length === 0,
  `exit ${crashed.status}; ${differing(crashed)} cells differ; ${numberVectors.length} number vectors, unreported: ${unreported.join(', ') || 'none'}`);
}

if (bad > 0) { console.error(`gate control: ${bad} check(s) do not hold`); process.exit(1); }
console.log('gate control: the gate passes the committed corpus and fails a changed or deleted cell, a wrong rule step, a stale output gap, a missing metadata line, a verdict line that contradicts the exit code, a step line with trailing text and a refusal read from a caught exception');
