// How large is a record of many calls, and how long does it take to write and to check?
//
//   node scripts/measure-record.mjs                    S1 with 1000, 2000 and 12000 receipts, S2 with 1000
//   node scripts/measure-record.mjs S1:5000 S2:200     other sizes
//
// For each size it signs made-up decisions with the public test keys of fixtures/negative, exports one
// bundle and gives it to the five verifiers that the gate of fixtures/negative holds, with the key
// pinned; the Python one is not among them. It fails unless each answers VERIFIED, and unless each
// answers FAILED once one character of one receipt is changed. The sizes are the same on every run,
// and are shown rounded. The times and the memory are what this machine showed, not a promise.
//
// Needs `npm run build` at the root and in independent-verifier/, go 1.27 or later on PATH, and
// Node.js 24.6.0 or later for S2.
import { execFileSync, spawnSync } from 'node:child_process';
import { closeSync, existsSync, fsyncSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync, writeSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { SepGateway, hybridSignerFromSeeds, signerFromSeed } from '../dist/sep/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const seed = (byte) => new Uint8Array(32).fill(byte);
const SIGNERS = {
  S1: () => signerFromSeed(seed(0x07)),
  S2: () => hybridSignerFromSeeds(seed(0x0b), seed(0x0d)),
};
const runs = (process.argv.length > 2 ? process.argv.slice(2) : ['S1:1000', 'S1:2000', 'S1:12000', 'S2:1000'])
  .map((arg) => {
    const m = /^(S1|S2):([1-9][0-9]*)$/.exec(arg);
    if (!m) { console.error('usage: measure-record.mjs [S1:<receipts>|S2:<receipts>] ...'); process.exit(2); }
    return { suite: m[1], count: Number(m[2]) };
  });

const work = mkdtempSync(join(tmpdir(), 'aga-measure-record-'));
process.on('exit', () => rmSync(work, { recursive: true, force: true }));
const goReference = join(work, 'verify-go');
const goV2 = join(work, 'verify-v2');
execFileSync('go', ['build', '-o', goReference, join(ROOT, 'aga-receipt-spec/verify/verify.go')], { stdio: 'inherit' });
execFileSync('go', ['-C', join(ROOT, 'aga-receipt-spec/verify/v2'), 'build', '-o', goV2, '.'],
  { stdio: 'inherit', env: { ...process.env, GOFLAGS: '-mod=mod' } });
const VERIFIERS = {
  'runtime': (f, pin) => [process.execPath, join(ROOT, 'dist/proxy/index.js'), 'verify', f, '--pin', pin],
  'aga-verify': (f, pin) => [process.execPath, join(ROOT, 'independent-verifier/dist/aga-verify.mjs'), f, '--pubkey', pin],
  'js-reference': (f, pin) => [process.execPath, join(ROOT, 'aga-receipt-spec/verify/verify-sep.mjs'), f, '--pubkey', pin],
  'go-reference': (f, pin) => [goReference, f, '--pubkey', pin],
  'go-v2': (f, pin) => [goV2, f, '--pubkey', pin],
};

// GNU time gives a child's peak memory; without it the column is empty.
const TIME = '/usr/bin/time';
const hasTime = existsSync(TIME);
function run(command) {
  const usage = join(work, 'usage');
  const [cmd, ...args] = hasTime ? [TIME, '-f', '%M', '-o', usage, ...command] : command;
  const start = performance.now();
  const r = spawnSync(cmd, args, { encoding: 'utf8', timeout: 600000, maxBuffer: 64 * 1024 * 1024 });
  const seconds = (performance.now() - start) / 1000;
  if (r.error) throw r.error;
  // With a nonzero exit GNU time writes a line of its own before the figure.
  const megabytes = hasTime ? Number(readFileSync(usage, 'utf8').trim().split('\n').at(-1)) / 1024 : null;
  const verdict = /^(?:OVERALL: )?(VERIFIED|FAILED|UNSUPPORTED_PROFILE)\b/m.exec(r.stdout)?.[1] ?? 'none';
  return { seconds, megabytes, status: r.status, verdict };
}

// The shapes a coding agent's calls have. The arguments are hashed, so their length does not reach the record.
const TOOLS = ['read_file', 'search', 'edit_file', 'run_command', 'fetch'];
const decision = (i) => ({
  tool_name: TOOLS[i % TOOLS.length],
  decision: i % 50 === 49 ? 'DENIED' : 'PERMITTED',
  reason: i % 50 === 49 ? 'tool not in allowlist' : 'tool permitted by allowlist',
  arguments: { path: `src/module-${i % 97}/file-${i}.ts`, line: i },
  request_id: `call-${String(i).padStart(8, '0')}`,
});

const mb = (bytes) => (bytes / 1e6).toFixed(2);
const fail = [];
const results = [];
for (const { suite, count } of runs) {
  const signer = SIGNERS[suite]();
  // A clock that moves by one second a call, so that a run is the same every time.
  let tick = Date.parse('2026-01-01T00:00:00.000Z');
  let id = 0;
  const gateway = new SepGateway({
    gatewayId: 'measure-record', signer, policyReference: 'ab'.repeat(32),
    clock: () => new Date(tick += 1000).toISOString(),
    idGen: () => `rcpt-${String(id++).padStart(8, '0')}`,
  });
  let start = performance.now();
  for (let i = 0; i < count; i++) gateway.record(decision(i));
  const recordSeconds = (performance.now() - start) / 1000;
  start = performance.now();
  const bundle = gateway.exportBundle();
  if (bundle.receipts.length !== count) throw new Error(`the bundle holds ${bundle.receipts.length} receipts, not ${count}`);
  const text = JSON.stringify(bundle);
  const exportSeconds = (performance.now() - start) / 1000;
  const file = join(work, `${suite}-${count}.json`);
  writeFileSync(file, text);

  // One line and one flush for each of the first 1,000 receipts, as a record that must survive a crash needs.
  const lines = bundle.receipts.slice(0, 1000).map((r) => `${JSON.stringify(r)}\n`);
  const log = openSync(join(work, 'lines'), 'a');
  const flushes = lines.map((line) => {
    const t = performance.now();
    writeSync(log, line);
    fsyncSync(log);
    return performance.now() - t;
  }).sort((a, b) => a - b);
  closeSync(log);

  const changed = structuredClone(bundle);
  const middle = changed.receipts[Math.floor(count / 2)];
  middle.reason = `${middle.reason.slice(0, -1)}#`;
  const changedFile = join(work, `${suite}-${count}-changed.json`);
  writeFileSync(changedFile, JSON.stringify(changed));

  const checks = {};
  for (const [name, command] of Object.entries(VERIFIERS)) {
    const good = run(command(file, signer.publicKeyHex));
    const bad = run(command(changedFile, signer.publicKeyHex));
    if (good.status !== 0 || good.verdict !== 'VERIFIED') fail.push(`${suite}:${count} ${name} answers ${good.verdict}/${good.status} on the record as written`);
    if (bad.status !== 1 || bad.verdict !== 'FAILED') fail.push(`${suite}:${count} ${name} answers ${bad.verdict}/${bad.status} on the record with one character changed`);
    checks[name] = { seconds: good.seconds, megabytes: good.megabytes };
  }
  results.push({
    suite, count, recordSeconds, exportSeconds, checks,
    bytes: Buffer.byteLength(text), gzip: gzipSync(text).length,
    receipts: Buffer.byteLength(JSON.stringify(bundle.receipts)), proofs: Buffer.byteLength(JSON.stringify(bundle.merkle_proofs)),
    flushMedian: flushes[Math.floor(flushes.length / 2)], flush99: flushes[Math.floor(flushes.length * 0.99)],
  });
}

console.log(`Node.js ${process.version}, ${process.platform} ${process.arch}\n`);
console.log('| Suite | Receipts | Bundle, MB | Receipts, MB | Proofs, MB | Bundle with gzip, MB | Signing, s | Export, s | One flush of the first 1,000, ms, median / 99th |');
console.log('|---|---:|---:|---:|---:|---:|---:|---:|---:|');
for (const r of results) {
  console.log(`| ${r.suite} | ${r.count} | ${mb(r.bytes)} | ${mb(r.receipts)} | ${mb(r.proofs)} | ${mb(r.gzip)} | ${r.recordSeconds.toFixed(2)} | ${r.exportSeconds.toFixed(2)} | ${r.flushMedian.toFixed(2)} / ${r.flush99.toFixed(2)} |`);
}
console.log(`\nChecking, in seconds${hasTime ? ' and MB of memory at the peak' : ''}:\n`);
console.log(`| Suite | Receipts | ${Object.keys(VERIFIERS).join(' | ')} |`);
console.log(`|---|---:|${Object.keys(VERIFIERS).map(() => '---:').join('|')}|`);
for (const r of results) {
  console.log(`| ${r.suite} | ${r.count} | ${Object.values(r.checks).map((c) => `${c.seconds.toFixed(2)}${c.megabytes === null ? '' : `, ${Math.round(c.megabytes)}`}`).join(' | ')} |`);
}
if (fail.length) { console.error(`\n${fail.join('\n')}`); process.exit(1); }
console.log('\nEach of the five verifiers answered VERIFIED, and FAILED with one character of one receipt changed.');
