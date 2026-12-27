#!/usr/bin/env node
/**
 * Runs verify.mjs, the verifier written from SPEC.md before its writer had seen another, over the
 * conformance vectors and compares its verdict and exit code with the expected ones (section 7).
 *
 *   node run.mjs [CORPUS]     CORPUS is the folder that holds corpus.json (fixtures/negative)
 *
 * Three runs over all vectors:
 *   1. verify.mjs as it is, held to `expected`;
 *   2. a copy that does not implement S2, held to `without_node_mldsa` where a vector gives it;
 *   3. a control: a copy with one planted fault, which must be reported as a mismatch.
 *
 * Exits 1 on any mismatch in runs 1 and 2, and when run 3 does not report the planted fault.
 */
import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { availableParallelism, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const VERIFIER = join(dirname(fileURLToPath(import.meta.url)), 'verify.mjs');
const CORPUS = resolve(process.argv[2] ?? 'fixtures/negative');

const corpus = JSON.parse(readFileSync(join(CORPUS, 'corpus.json'), 'utf8'));
const pins = JSON.parse(readFileSync(join(CORPUS, 'vectors', 'pins.json'), 'utf8'));

// Run 1 holds the verifier to the S2 results, so it needs a Node that has ML-DSA-65. Without this
// line an older Node would answer UNSUPPORTED_PROFILE for S2, and nothing would say why.
const [major, minor] = process.versions.node.split('.').map(Number);
if (major < 24 || (major === 24 && minor < 6)) throw new Error('Node 24.6 or later is needed: it has ML-DSA-65');

/** The expected result, which must be the same for each verifier listed. */
function expectedResult(vector) {
  const results = new Set(Object.values(vector.expected));
  if (results.size !== 1) throw new Error(`${vector.id}: the expected results of the verifiers differ`);
  return [...results][0];
}

/** Runs a verifier on one vector: the bundle path, then the pin option and the pin, then the args. */
function runVector(program, vector) {
  const pin = pins[vector.id];
  if (pin === undefined) throw new Error(`${vector.id}: no entry in pins.json`);
  const args = [program, join(CORPUS, 'vectors', `${vector.id}.json`)];
  if (pin !== null) args.push('--pubkey', pin);
  args.push(...(vector.args ?? []));
  return new Promise((done) => {
    execFile(process.execPath, args, { encoding: 'utf8', timeout: 60_000 }, (error, stdout, stderr) => {
      const exit = error === null ? 0 : error.code; // null when a signal ended the process
      const after = (prefix) => stdout.split('\n').filter((line) => line.startsWith(prefix)).map((line) => line.slice(prefix.length));
      const verdicts = after('OVERALL: ');
      let verdict = `${verdicts.length} verdict lines`;
      if (verdicts.length === 1) verdict = verdicts[0];
      if (verdicts.length === 0 && exit === 2) verdict = 'USAGE';
      done({ result: `${verdict}/${exit}`, says: after('reason: ')[0] ?? stderr.split('\n')[0] });
    });
  });
}

/** Every vector whose result is not the expected one, in the order of the corpus. */
async function mismatches(program, expected) {
  const outcomes = new Array(corpus.vectors.length);
  let next = 0;
  const worker = async () => {
    while (next < corpus.vectors.length) {
      const i = next;
      next += 1;
      outcomes[i] = await runVector(program, corpus.vectors[i]);
    }
  };
  await Promise.all(Array.from({ length: availableParallelism() }, worker));
  return corpus.vectors
    .map((vector, i) => ({ id: vector.id, expected: expected(vector), ...outcomes[i] }))
    .filter((row) => row.result !== row.expected);
}

function report(title, rows) {
  console.log(`${title}: ${corpus.vectors.length} vectors, ${rows.length} mismatches`);
  if (rows.length === 0) return;
  const table = [['vector', 'expected', 'result', 'the verifier says'], ...rows.map((row) => [row.id, row.expected, row.result, row.says])];
  const widths = table[0].map((_, column) => Math.max(...table.map((cells) => cells[column].length)));
  for (const cells of table) console.log(`  ${cells.map((cell, column) => cell.padEnd(widths[column])).join('  ').trimEnd()}`);
}

const scratch = mkdtempSync(join(tmpdir(), 'verify-'));

/** A copy of verify.mjs with one passage replaced. Throws unless the passage occurs exactly once. */
function changedCopy(name, passage, replacement) {
  const parts = readFileSync(VERIFIER, 'utf8').split(passage);
  if (parts.length !== 2) throw new Error(`${name}: the passage to replace occurs ${parts.length - 1} times in verify.mjs`);
  const path = join(scratch, `${name}.mjs`);
  writeFileSync(path, parts.join(replacement));
  return path;
}

try {
  const full = await mismatches(VERIFIER, expectedResult);
  report(`verify.mjs under Node ${process.versions.node}`, full);

  const s1Only = await mismatches(
    changedCopy('s1-only', 'new Set(hasMlDsa65() ? [S1, S2] : [S1])', 'new Set([S1])'),
    (vector) => vector.without_node_mldsa ?? expectedResult(vector),
  );
  report('a copy that does not implement S2', s1Only);

  // The fault: previous_receipt_hash is not compared. One vector is refused for nothing else, so
  // the run must report that vector, and must not merely fail everywhere.
  const TELLTALE = 'chain-previous-hash-wrong';
  const faulty = await mismatches(
    changedCopy('fault', "if (receipts[i].get('previous_receipt_hash') !== (i === 0 ? '' : leaves[i - 1])) return 3;", ''),
    expectedResult,
  );
  report('control, a copy that does not compare previous_receipt_hash', faulty);
  const controlHolds = faulty.some((row) => row.id === TELLTALE && row.result === 'VERIFIED/0')
    && faulty.length < corpus.vectors.length;
  console.log(controlHolds
    ? `control holds: the planted fault is reported on ${TELLTALE}`
    : `CONTROL FAILED: the planted fault is not reported on ${TELLTALE}, so the runs above show nothing`);

  process.exitCode = full.length === 0 && s1Only.length === 0 && controlHolds ? 0 : 1;
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
