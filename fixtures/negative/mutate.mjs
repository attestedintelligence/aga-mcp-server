/**
 * The mutation job (VERIFICATION_RULE.md section 7): for one verifier held to the rule, disable each
 * rule check in turn by a source patch, rebuild that verifier, run the whole negative corpus through
 * its command line with fixtures/negative/run.mjs, and see whether any vector's verdict changes.
 * A check whose patch changes no verdict is one no vector exercises: it gets a vector, or a reason.
 *
 *   node fixtures/negative/mutate.mjs --verifier <id> --vectors <dir> --results <dir>
 *        [--mutants <id>[,<id>...]] [--gate]
 *
 * The patches are in fixtures/negative/mutants.mjs: for each, the verifier, the check it disables
 * (one of the catalogue's checks, each tied to a clause of the rule), the source file, the exact
 * text it replaces, which must occur exactly once, and what it puts there (a patch may make further
 * edits in the same file, `also`, each found once). Where a verifier has no separate code for a check,
 * the catalogue's NO_PATCH says why, and the map lists it. A patch whose text is not found once, or after which the verifier does not build,
 * fails the job (the other patches still run, so the map shows them all): the catalogue is stale.
 *
 * A verdict is the exit code run.mjs records for the cell (VERIFIED/0, FAILED/1, USAGE/2,
 * UNSUPPORTED_PROFILE/3, FAILED/4, or ERROR). A mutant is killed when at least one vector's verdict
 * differs from the unpatched run's; the vectors that changed are listed, and so are those whose
 * verdict held but whose FAIL step lines changed (the rule's step attribution, which the corpus gate
 * holds but a verdict does not show). A kill only by ERROR (the patched verifier crashed or hung) is
 * marked as such.
 *
 * Controls, for every verifier: the catalogue's "control.must-kill" patch (every step 4 failure
 * reported as VERIFIED) must be killed, and its "control.equivalent" patch (the same code written
 * another way) must survive, so the job is seen able to report both outcomes. The unpatched run must
 * meet the rule in every held cell (run.mjs --gate). The source file is restored after each patch and
 * checked byte for byte against the original. If a control fails, the job exits 1.
 *
 * Without --gate the job observes: survivors are reported, not failed. With --gate it also exits 1
 * when a survivor, or a mutant killed only by a crash (KILLED_BY_ERROR), has no recorded reason in the
 * catalogue's `SURVIVORS`, or a recorded reason names a mutant that was killed (so the list cannot
 * outlive what it excuses).
 *
 * Needs what run.mjs needs for that verifier, and the verifier built beforehand (`npm run build` at
 * the root for runtime, `npm run build` in independent-verifier/ for aga-verify).
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CHECKS, MUTANTS, NO_PATCH, SURVIVORS } from './mutants.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '../..');
const option = (name) => { const i = process.argv.indexOf(name); return i === -1 ? undefined : process.argv[i + 1]; };
for (const name of ['--verifier', '--vectors', '--results', '--mutants']) {
  const i = process.argv.indexOf(name);
  if (i !== -1 && (process.argv.indexOf(name, i + 1) !== -1 || !process.argv[i + 1] || process.argv[i + 1].startsWith('--'))) {
    console.error(`${name} needs one value`); process.exit(2);
  }
}
const VERIFIER = option('--verifier');
const VECTORS = option('--vectors') && resolve(option('--vectors'));
const RESULTS = option('--results') && resolve(option('--results'));
const PICK = option('--mutants')?.split(',');
const GATE = process.argv.includes('--gate');
{
  // Every argument is a known option or an option's value: an unknown flag (a misspelled --gate) is a
  // usage error, not ignored.
  const takesValue = ['--verifier', '--vectors', '--results', '--mutants'];
  for (let i = 2; i < process.argv.length; i++) {
    const a = process.argv[i];
    if (takesValue.includes(a)) { i++; continue; }
    if (a !== '--gate' || process.argv.indexOf('--gate') !== i) { console.error(`unknown or repeated argument: ${a}`); process.exit(2); }
  }
}
if (!VERIFIER || !VECTORS || !RESULTS) { console.error('usage: mutate.mjs --verifier <id> --vectors <dir> --results <dir> [--mutants <ids>] [--gate]'); process.exit(2); }

// How each verifier is rebuilt after a patch. run.mjs builds the two Go verifiers itself, and the JS
// reference runs from its source. tsc emits JavaScript even when a patch leaves a type error (exit 2,
// "diagnostics present, outputs generated"), which a patch that disables a check often does by
// widening a type; exit 1 (outputs skipped) or any other is a failed build. The baseline must be 0.
// A syntax error (TS1xxx) also exits 2 with output written, and that output is broken JavaScript:
// it is a failed build. So that a build that silently kept old output cannot pass as a survivor, the
// emitted file of the patched source is removed before the build and must exist, and differ from the
// baseline's, after it (EMITTED below).
let typeErrors = false;
const BUILD = {
  'runtime': () => {
    const r = spawnSync(process.execPath, [join(ROOT, 'node_modules/typescript/bin/tsc')], { cwd: ROOT, encoding: 'utf8' });
    if (r.status === 2 && /error TS1\d{3}:/.test(r.stdout ?? '')) throw new Error(`tsc reports a syntax error: ${(r.stdout ?? '').split('\n').find((l) => /error TS1\d{3}:/.test(l))}`);
    if (r.status === 2) { typeErrors = true; return; }
    if (r.status !== 0) throw new Error(`tsc exited ${r.status ?? r.signal}: ${(r.stdout ?? '').slice(-1000)}`);
  },
  'aga-verify': () => execFileSync(process.execPath, ['build.mjs'], { cwd: join(ROOT, 'independent-verifier'), stdio: 'inherit' }),
  'js-reference': () => {},
  'go-reference': () => {},
  'go-v2': () => {},
};
if (!Object.prototype.hasOwnProperty.call(BUILD, VERIFIER)) { console.error(`--verifier must be one of ${Object.keys(BUILD).join(', ')}`); process.exit(2); }

// The catalogue: every mutant names a known check and verifier, ids are unique, and each verifier
// has both controls.
const ids = new Set();
for (const m of MUTANTS) {
  const where = `mutant ${m.id ?? '(no id)'}`;
  if (typeof m.id !== 'string' || ids.has(m.id)) { console.error(`${where}: missing or repeated id`); process.exit(1); }
  ids.add(m.id);
  if (!Object.prototype.hasOwnProperty.call(CHECKS, m.check)) { console.error(`${where}: unknown check ${m.check}`); process.exit(1); }
  if (!Object.prototype.hasOwnProperty.call(BUILD, m.verifier)) { console.error(`${where}: unknown verifier ${m.verifier}`); process.exit(1); }
  const edits = [{ find: m.find, replace: m.replace }, ...(m.also ?? [])];
  if (typeof m.file !== 'string' || !edits.every((e) => typeof e.find === 'string' && e.find.length > 0 && typeof e.replace === 'string' && e.find !== e.replace)) {
    console.error(`${where}: needs file, and for each edit a non-empty find and a different replace`); process.exit(1);
  }
}
for (const key of Object.keys(NO_PATCH)) {
  const [v, c] = key.split('/');
  if (!Object.prototype.hasOwnProperty.call(BUILD, v) || !Object.prototype.hasOwnProperty.call(CHECKS, c)) { console.error(`NO_PATCH: ${key} names no verifier and check`); process.exit(1); }
  if (MUTANTS.some((m) => m.verifier === v && m.check === c)) { console.error(`NO_PATCH: ${key} also has a patch`); process.exit(1); }
}
for (const key of Object.keys(SURVIVORS)) {
  if (!ids.has(key)) { console.error(`SURVIVORS: ${key} is not a mutant`); process.exit(1); }
}
const mine = MUTANTS.filter((m) => m.verifier === VERIFIER);
// Every check has a patch for this verifier, or a recorded reason why it has no separate code.
const uncovered = Object.keys(CHECKS).filter((c) => !mine.some((m) => m.check === c) && !NO_PATCH[`${VERIFIER}/${c}`]);
if (uncovered.length) { console.error(`${VERIFIER}: checks with neither a patch nor a NO_PATCH reason: ${uncovered.join(', ')}`); process.exit(1); }
const noPatch = Object.keys(CHECKS).filter((c) => NO_PATCH[`${VERIFIER}/${c}`]);
for (const c of ['control.must-kill', 'control.equivalent']) {
  if (mine.filter((m) => m.check === c).length !== 1) { console.error(`${VERIFIER}: the catalogue needs exactly one ${c} mutant`); process.exit(1); }
}
if (PICK && !PICK.every((id) => mine.some((m) => m.id === id))) { console.error(`--mutants names a mutant that is not ${VERIFIER}'s`); process.exit(2); }
const run = PICK ? mine.filter((m) => PICK.includes(m.id) || m.check.startsWith('control.')) : mine;

const sha = (b) => createHash('sha256').update(b).digest('hex');
mkdirSync(RESULTS, { recursive: true });

// One corpus run of this verifier; returns { status, cells: { vector: { observed, fails } } }. A cell
// whose exit code run.mjs could read but whose output does not say that verdict (no verdict line, or
// one that contradicts the exit code: what an uncaught exception leaves) is recorded as ERROR/<exit>,
// not as the verdict its exit code names, so a crash is never read as a refusal or a pass. A corpus
// run that does not finish in CORPUS_TIMEOUT_MS is a RUN_ERROR.
const CORPUS_TIMEOUT_MS = 30 * 60 * 1000;
function corpusRun(tag, gate) {
  const out = join(RESULTS, 'runs', tag);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  const args = [join(HERE, 'run.mjs'), '--vectors', VECTORS, '--results', out, '--only', VERIFIER, ...(gate ? ['--gate'] : [])];
  const r = spawnSync(process.execPath, args, { cwd: ROOT, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, timeout: CORPUS_TIMEOUT_MS });
  const file = join(out, 'results.json');
  if (r.error || !existsSync(file)) return { status: r.status, cells: null, stderr: `${r.error ? `${r.error.code ?? r.error.message}: ` : ''}${(r.stderr ?? '').slice(-2000)}` };
  const results = JSON.parse(readFileSync(file, 'utf8'));
  const cells = {};
  for (const row of results.rows) {
    const c = row.cells[VERIFIER];
    // Only the verdict-line problems of run.mjs's checkOutput: a wrong step or metadata line beside a
    // readable verdict is a real change of output, recorded under stepsOnly or by the verdict itself.
    const verdictLine = (c.output ?? []).find((p) => /^(no verdict line|\d+ verdict lines|verdict line says |a usage error printed a VERIFIED line)/.test(p));
    cells[row.id] = { observed: verdictLine && /^[A-Z_]+\/\d$/.test(c.observed) ? `ERROR/${c.observed.split('/')[1]} (${verdictLine})` : c.observed, fails: c.fails ?? [] };
  }
  return { status: r.status, cells };
}

// The file a build writes from a patched source (null where nothing is built: the JS reference runs
// from source, and run.mjs builds the Go verifiers from source on every run).
const EMITTED = (m) => (m.verifier === 'runtime' ? join(ROOT, 'dist', m.file.replace(/^src\//, '').replace(/\.ts$/, '.js'))
  : m.verifier === 'aga-verify' ? join(ROOT, 'independent-verifier', 'dist', 'aga-verify.mjs') : null);

// Baseline: the unpatched verifier builds clean and meets the rule in every held cell.
BUILD[VERIFIER]();
if (typeErrors) { console.error('baseline: tsc reports type errors on the unpatched source'); process.exit(1); }
const baseEmit = {};
for (const m of run) {
  const e = EMITTED(m);
  if (e && !(e in baseEmit)) {
    if (!existsSync(e)) { console.error(`baseline: the build did not write ${e}`); process.exit(1); }
    baseEmit[e] = sha(readFileSync(e));
  }
}
const base = corpusRun('baseline', true);
if (base.status !== 0 || !base.cells) {
  console.error(`baseline: run.mjs --gate exited ${base.status} on the unpatched ${VERIFIER}; the job needs a verifier that meets the rule\n${base.stderr ?? ''}`);
  process.exit(1);
}

const rows = [];
let stale = 0;
// The patched file, while a patch is applied: restored if the job is interrupted.
let active = null;
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  process.on(signal, () => {
    if (active) { writeFileSync(active.file, active.original); console.error(`${signal}: restored ${active.file}`); }
    process.exit(130);
  });
}
for (const m of run) {
  const file = join(ROOT, m.file);
  const original = readFileSync(file);
  // Each edit's text must occur exactly once in the text as the edits before it left it.
  let text = original.toString('utf8');
  let missing = null;
  for (const e of [{ find: m.find, replace: m.replace }, ...(m.also ?? [])]) {
    const n = text.split(e.find).length - 1;
    if (n !== 1) { missing = n; break; }
    text = text.replace(e.find, () => e.replace);
  }
  if (missing !== null) { console.error(`${m.id}: a text to replace occurs ${missing} times in ${m.file}`); rows.push({ ...m, outcome: 'STALE' }); stale++; continue; }
  let result;
  const emitted = EMITTED(m);
  try {
    active = { file, original };
    writeFileSync(file, text);
    typeErrors = false;
    if (emitted) rmSync(emitted, { force: true });
    try { BUILD[VERIFIER](); } catch (e) { result = { outcome: 'BUILD_ERROR', detail: String(e).slice(0, 1000) }; }
    if (!result && emitted && !existsSync(emitted)) result = { outcome: 'BUILD_ERROR', detail: `the build did not write ${emitted}` };
    if (!result && emitted && sha(readFileSync(emitted)) === baseEmit[emitted]) result = { outcome: 'BUILD_ERROR', detail: `${emitted} is the baseline's output: the patch did not reach the built verifier` };
    if (!result) {
      const r = corpusRun(m.id, false);
      if (!r.cells) result = { outcome: 'RUN_ERROR', detail: r.stderr };
      else {
        const changed = [], stepsOnly = [];
        for (const [v, c] of Object.entries(base.cells)) {
          const now = r.cells[v];
          if (!now) { changed.push({ vector: v, from: c.observed, to: 'MISSING' }); continue; }
          if (now.observed !== c.observed) changed.push({ vector: v, from: c.observed, to: now.observed });
          else if (now.fails.join(',') !== c.fails.join(',')) stepsOnly.push({ vector: v, from: c.fails, to: now.fails });
        }
        // A caught exception the verifier reports as a refusal (its step verifier_exception) is not
        // the disabled check refusing: listed, so a survivor or kill that rests on one is visible.
        const byException = [...changed, ...stepsOnly].filter((x) => r.cells[x.vector]?.fails.includes('verifier_exception') && !base.cells[x.vector].fails.includes('verifier_exception')).map((x) => x.vector);
        // A kill counts only if some changed verdict is neither an error, a cell the run dropped, nor
        // a newly caught exception; otherwise it is KILLED_BY_ERROR, which needs a recorded reason as a
        // survivor does.
        const onlyByError = changed.length > 0 && changed.every((x) => x.to.startsWith('ERROR') || x.to === 'MISSING' || byException.includes(x.vector));
        result = { outcome: changed.length ? (onlyByError ? 'KILLED_BY_ERROR' : 'KILLED') : 'SURVIVED', changed, stepsOnly, byException, ...(typeErrors ? { typeErrors } : {}) };
      }
    }
  } finally {
    writeFileSync(file, original);
    active = null;
  }
  if (sha(readFileSync(file)) !== sha(original)) { console.error(`${m.id}: ${m.file} was not restored`); process.exit(1); }
  if (result.outcome === 'BUILD_ERROR' || result.outcome === 'RUN_ERROR') stale++;
  rows.push({ ...m, ...result });
  console.log(`${m.id}: ${result.outcome}${result.changed ? ` (${result.changed.length} verdicts, ${result.stepsOnly.length} step lines only)` : ''}`);
}
BUILD[VERIFIER](); // leave the verifier built from the restored source
for (const [e, h] of Object.entries(baseEmit)) {
  if (!existsSync(e) || sha(readFileSync(e)) !== h) { console.error(`after the job, ${e} is not the baseline's build`); process.exit(1); }
}

// The must-kill control holds only if it turned a refusal into a pass: at least one vector from
// FAILED to VERIFIED/0, which is what it was written to do.
const mustKillRow = rows.find((r) => r.check === 'control.must-kill');
const controls = {
  mustKill: mustKillRow?.outcome === 'KILLED' && mustKillRow.changed.some((x) => x.from.startsWith('FAILED/') && x.to === 'VERIFIED/0'),
  equivalent: rows.find((r) => r.check === 'control.equivalent')?.outcome === 'SURVIVED',
};
// A kill only by a crash is not a vector exercising the check: under --gate it needs a vector or a
// recorded reason, as a survivor does.
const survivors = rows.filter((r) => (r.outcome === 'SURVIVED' || r.outcome === 'KILLED_BY_ERROR') && !r.check.startsWith('control.'));
const unexplained = survivors.filter((r) => !SURVIVORS[r.id]);
const staleReasons = Object.keys(SURVIVORS).filter((id) => rows.some((r) => r.id === id && r.outcome !== 'SURVIVED' && r.outcome !== 'KILLED_BY_ERROR'));

const commit = process.env.GITHUB_SHA || (() => { try { return execFileSync('git', ['-C', ROOT, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(); } catch { return 'unknown'; } })();
const list = (xs, f) => xs.slice(0, 6).map(f).join(', ') + (xs.length > 6 ? `, and ${xs.length - 6} more` : '');
const md = [
  `# Mutation map: ${VERIFIER}`,
  '',
  `Commit \`${commit}\`; Node ${process.version}; ${new Date().toISOString()}. ${run.length} patches; baseline run.mjs --gate exit 0.`,
  `Controls: must-kill ${controls.mustKill ? 'killed (holds)' : 'NOT killed (fails)'}; equivalent ${controls.equivalent ? 'survived (holds)' : 'NOT survived (fails)'}.`,
  `Outcomes: ${['KILLED', 'KILLED_BY_ERROR', 'SURVIVED', 'STALE', 'BUILD_ERROR', 'RUN_ERROR'].map((o) => `${o} ${rows.filter((r) => r.outcome === o).length}`).join('; ')}.`,
  '',
  '| Mutant | Check | Rule | Outcome | Vectors whose verdict changed | Step lines changed only | Refused only by a caught exception | Note |',
  '|---|---|---|---|---|---|---|---|',
  ...rows.map((r) => `| \`${r.id}\` | ${r.check} | ${CHECKS[r.check]} | ${r.outcome}${(r.outcome === 'SURVIVED' || r.outcome === 'KILLED_BY_ERROR') && SURVIVORS[r.id] ? ' (reason recorded)' : ''} | ${r.changed ? list(r.changed, (x) => `\`${x.vector}\` ${x.from} to ${x.to}`) : ''} | ${r.stepsOnly ? list(r.stepsOnly, (x) => `\`${x.vector}\``) : ''} | ${r.byException?.length ? list(r.byException, (v) => `\`${v}\``) : ''} | ${[r.typeErrors ? 'type errors in the patched build' : '', r.detail ? String(r.detail).split(/\r?\n/)[0].slice(0, 160).replace(/\|/g, '/') : ''].filter(Boolean).join('; ')} |`),
  '',
  ...(noPatch.length ? ['## Checks with no separate code in this verifier', '', ...noPatch.map((c) => `- ${c} (${CHECKS[c]}): ${NO_PATCH[`${VERIFIER}/${c}`]}`), ''] : []),
  '## Survivors',
  '',
  ...(survivors.length ? survivors.map((r) => `- \`${r.id}\` (${r.check}): ${SURVIVORS[r.id] ?? '**no reason recorded: needs a vector or a reason**'}`) : ['None.']),
  '',
].join('\n');
writeFileSync(join(RESULTS, 'MUTATION-MAP.md'), md, 'utf8');
writeFileSync(join(RESULTS, 'mutation.json'), JSON.stringify({ commit, verifier: VERIFIER, node: process.version, controls, noPatch, rows }, null, 2) + '\n', 'utf8');
console.log(md);

if (stale || !controls.mustKill || !controls.equivalent) process.exit(1);
if (GATE && (unexplained.length || staleReasons.length)) {
  if (unexplained.length) console.error(`gate: ${unexplained.length} survivor(s) without a recorded reason: ${unexplained.map((r) => r.id).join(', ')}`);
  if (staleReasons.length) console.error(`gate: recorded reasons for mutants that did not survive: ${staleReasons.join(', ')}`);
  process.exit(1);
}
