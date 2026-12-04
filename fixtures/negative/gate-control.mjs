/**
 * Control for run.mjs --gate: the gate can fail. Three runs of the JavaScript reference's column on
 * the committed vectors:
 *   1. the corpus as committed, gated: must exit 0, so a failure below comes from the change made;
 *   2. one expected cell changed (s1-valid-pinned to FAILED/1), gated: must exit 1 and report one cell
 *      that differs from the rule;
 *   3. one expected cell deleted (go-reference on s1-valid-pinned): must exit 1 before any verifier runs.
 *
 *   node fixtures/negative/gate-control.mjs --vectors <dir>
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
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
const run = (name, corpusFile) => spawnSync(process.execPath, [join(HERE, 'run.mjs'), '--vectors', VECTORS,
  '--results', join(work, name), '--only', 'js-reference', '--gate', ...(corpusFile ? ['--corpus', corpusFile] : [])],
{ encoding: 'utf8', timeout: 600000, maxBuffer: 64 * 1024 * 1024 });

let bad = 0;
const check = (what, ok, detail) => { if (!ok) bad++; console.log(`${ok ? 'holds' : 'DOES NOT HOLD'}: ${what} (${detail})`); };

const asCommitted = run('as-committed', null);
check('the committed corpus passes the gate', asCommitted.status === 0, `exit ${asCommitted.status}`);

const changed = run('changed-cell', corpusWith('changed-cell', (v) => { v.expected['js-reference'] = 'FAILED/1'; }));
check('one changed expected cell fails the gate', changed.status === 1 && /gate: 1 of \d+ cells held to the rule differ/.test(changed.stderr),
  `exit ${changed.status}; ${changed.stderr.trim().split('\n').pop()}`);

const deleted = run('deleted-cell', corpusWith('deleted-cell', (v) => { delete v.expected['go-reference']; }));
check('one deleted expected cell stops the run', deleted.status === 1 && /has no expected cell for go-reference/.test(deleted.stderr),
  `exit ${deleted.status}; ${deleted.stderr.trim().split('\n').pop()}`);

if (bad > 0) { console.error(`gate control: ${bad} check(s) do not hold`); process.exit(1); }
console.log('gate control: the gate passes the committed corpus and fails a changed or deleted cell');
