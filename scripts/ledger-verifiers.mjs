/**
 * Exports of a ledger under the five verifiers of this repository, each with the key pinned: a ledger that eight processes
 * wrote, that was restarted and whose clock went back, a record of full size, and calls that were opened for a reader.
 *
 *   npm run build && (cd independent-verifier && npm ci && npm run build) && node scripts/ledger-verifiers.mjs [part ...]
 *
 * It runs on Linux, needs go 1.27 or later and python3 on PATH, and uses the ledger as a program does: by its public
 * interface and by the command aga-ledger.
 */
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { openLedger } from '../dist/ledger/index.js';
import { canonicalize } from '../dist/sep/canonical.js';
import { seedFromHex, signerFromSeed } from '../dist/sep/crypto.js';
import { buildReceipt, leafHash } from '../dist/sep/receipt.js';

const SELF = fileURLToPath(import.meta.url);
const ROOT = fileURLToPath(new URL('..', import.meta.url));
const at = (...names) => join(ROOT, ...names);
const must = (holds, what) => { if (!holds) throw new Error(what); };

/** What another process does: `count` calls through guard. Busy is counted, and anything else ends it. */
async function write({ folder, count }) {
  const { guard } = await openLedger(folder);
  let busy = 0, ran = 0;
  for (let i = 0; i < count; i++) {
    try { await guard('read_file', { path: 'notes.txt', i }, () => { ran += 1; }); } catch (error) { if (error.code !== 'busy') throw error; busy += 1; }
  }
  console.log(JSON.stringify({ busy, ran }));
}

// ── Helpers ──────────────────────────────────────────────────────────────────────────────────────

/** The folder of this run. A process that only writes has none. */
let base = '';
const run = (program, args) => {
  const { status, stdout, stderr, error } = spawnSync(program, args, { encoding: 'utf8', maxBuffer: 1e8 });
  if (error) throw error;
  return { status, stdout, stderr };
};
/** The command, which has to end with `expected`. Gives what it prints. */
function aga(args, expected = 0) {
  const { status, stdout, stderr } = run(process.execPath, [at('dist', 'ledger', 'cli.js'), ...args]);
  must(status === expected, `aga-ledger ${args[0]} ended with ${status} and not ${expected}: ${stderr || stdout}`);
  return stdout;
}
let ledgers = 0;
function newLedger() {
  const folder = join(base, `ledger-${++ledgers}`);
  const publicKey = /^Public key: ([0-9a-f]{64})$/m.exec(aga(['init', folder]))?.[1];
  must(publicKey !== undefined, 'init printed no public key');
  return { folder, publicKey };
}
/** Starts writers, whose clock stands still at `time` if one is given, and requires that each of their calls runs. */
async function writers({ folder }, processes, count, time) {
  const clock = `const Real = Date; globalThis.Date = class extends Real {
    constructor(...given) { if (given.length > 0) super(...given); else super(${time}); }
    static now() { return ${time}; } };`;
  const preload = time === undefined ? [] : ['--import', `data:text/javascript,${encodeURIComponent(clock)}`];
  const answers = await Promise.all(Array.from({ length: processes }, async () => {
    const child = spawn(process.execPath, [...preload, SELF, '--write', JSON.stringify({ folder, count })], { stdio: ['ignore', 'pipe', 'inherit'] });
    let text = '';
    child.stdout.on('data', (part) => { text += part; });
    const [code] = await once(child, 'close');
    must(code === 0, `a writer ended with ${code}`);
    return JSON.parse(text);
  }));
  const busy = answers.reduce((sum, one) => sum + one.busy, 0), ran = answers.reduce((sum, one) => sum + one.ran, 0);
  must(busy === 0, `${busy} calls were answered busy`);
  must(ran === processes * count, `${ran} of ${processes * count} calls ran`);
}
const linesOf = ({ folder }, n) => readFileSync(join(folder, `${String(n).padStart(6, '0')}.jsonl`), 'utf8').split('\n').slice(0, -1);
const records = ({ folder }) => readdirSync(folder).filter((name) => name.endsWith('.jsonl')).length;

/** The five, by the way in which each is started with a bundle and a pinned key. */
let verifiers;
function build() {
  const go = join(base, 'verify-go'), v2 = join(base, 'verify-v2');
  execFileSync('go', ['build', '-o', go, at('aga-receipt-spec', 'verify', 'verify.go')], { stdio: 'inherit' });
  execFileSync('go', ['-C', at('aga-receipt-spec', 'verify', 'v2'), 'build', '-o', v2, '.'], { stdio: 'inherit' });
  verifiers = {
    'aga-proxy verify': (file, key) => run(process.execPath, [at('dist', 'proxy', 'index.js'), 'verify', file, '--pin', key]),
    'aga-verify': (file, key) => run(process.execPath, [at('independent-verifier', 'dist', 'aga-verify.mjs'), file, '--pubkey', key]),
    'the JavaScript reference': (file, key) => run(process.execPath, [at('aga-receipt-spec', 'verify', 'verify-sep.mjs'), file, '--pubkey', key]),
    'the Go reference': (file, key) => run(go, [file, '--pubkey', key]),
    'the second Go reference': (file, key) => run(v2, [file, '--pubkey', key]),
  };
}
/** Whether every verifier gives this verdict. The key is pinned, so VERIFIED speaks for the ledger and not only for the file. */
function judge(file, key, verdict) {
  for (const [name, verify] of Object.entries(verifiers)) {
    const { status, stdout, stderr } = verify(file, key);
    const says = verdict === 'VERIFIED' ? status === 0 && /^(OVERALL: )?VERIFIED\b/m.test(stdout) && /key trust: pinned/.test(stdout) : status === 1 && /^(OVERALL: )?FAILED\b/m.test(stdout) && !/^(OVERALL: )?VERIFIED\b/m.test(stdout);
    must(says, `${name} does not answer ${verdict} but ${status}:\n${stdout.slice(-2000)}${stderr.slice(-2000)}`);
  }
}
let exports = 0;
/** Exports record `n` and gives the file, once all five have verified it. */
function exported(ledger, n) {
  const file = join(base, `export-${++exports}.json`);
  const said = aga(['export', ledger.folder, file, '--record', String(n)]);
  must(said.includes(`Public key: ${ledger.publicKey}`), 'export names another key');
  judge(file, ledger.publicKey, 'VERIFIED');
  const { receipts } = JSON.parse(readFileSync(file, 'utf8'));
  must(receipts.map(canonicalize).join('\n') === linesOf(ledger, n).join('\n'), `the export of record ${n} does not hold its lines`);
  return file;
}

// ── The parts ────────────────────────────────────────────────────────────────────────────────────

/** Numbers of every form in which ECMAScript writes one: whole, with a point, and with an exponent. */
const NUMBERS = Array.from({ length: 48 }, (_, i) => i - 16).flatMap((e) => [1, -1.5, 1.2345678901234567, -9.87654321].map((n) => Number(`${n}e${e}`)))
  .concat(5e-324, Number.MAX_VALUE, 2 ** 53, 2 ** 53 + 2, 0.1 + 0.2);

const parts = {
  /** One chain from eight processes and a restart, with a clock that goes back by a second, by 59 and by an hour. */
  async 'many-processes'() {
    const ledger = newLedger();
    await writers(ledger, 8, 250);
    await writers(ledger, 1, 10);
    must(linesOf(ledger, 1).length === 2010 && records(ledger) === 1, 'record 1 does not hold 2,010 lines');
    const last = JSON.parse(linesOf(ledger, 1).at(-1)).timestamp;
    for (const behind of [1_000, 59_000]) {
      await writers(ledger, 2, 2, Date.parse(last) - behind);
      must(linesOf(ledger, 1).slice(-4).every((line) => JSON.parse(line).timestamp === last), `a clock ${behind / 1000} seconds behind did not repeat the last time`);
    }
    must(linesOf(ledger, 1).length === 2018 && records(ledger) === 1, 'record 1 does not hold 2,018 lines');
    await writers(ledger, 2, 5, Date.parse(last) - 3_600_000);
    must(linesOf(ledger, 1).length === 2018 && linesOf(ledger, 2).length === 10 && records(ledger) === 2, 'an hour back did not begin record 2');
    const file = exported(ledger, 1);
    exported(ledger, 2);

    // What a verified export means: the same five refuse another key and a file in which one word has changed.
    judge(file, newLedger().publicKey, 'FAILED');
    const changed = join(base, 'changed.json'), text = readFileSync(file, 'utf8');
    writeFileSync(changed, text.replace('"tool_name": "read_file"', '"tool_name": "read_fire"'));
    must(readFileSync(changed, 'utf8') !== text, 'nothing was changed');
    judge(changed, ledger.publicKey, 'FAILED');
    return '2,028 calls in 2 records: five verifiers verify both, and refuse another key and a changed word';
  },

  /** The call that finds 8,000,000 bytes goes into the next record, and the full one verifies. */
  async 'full-record'() {
    const ledger = newLedger();
    const signer = signerFromSeed(seedFromHex(readFileSync(join(ledger.folder, 'key'), 'utf8')));
    const lines = [], timestamp = new Date().toISOString();
    let hash = '', size = 0;
    while (size < 7_995_000) {
      const receipt = buildReceipt({
        receipt_id: `rcpt-${randomUUID()}`, request_id: null, method: 'tools/call', tool_name: 'read_file', decision: 'PERMITTED', reason: 'allowed',
        policy_reference: '74ac281c870b8a6d61c8618f12e1fc923266a0a9261411c2cde8e0715303ac91', argumentsHash: '', timestamp,
        previous_receipt_hash: hash, gateway_id: 'aga-ledger/1/1',
      }, signer);
      const line = canonicalize(receipt);
      hash = leafHash(receipt);
      size += line.length + 1;
      lines.push(line);
    }
    const record = join(ledger.folder, '000001.jsonl');
    writeFileSync(record, `${lines.join('\n')}\n`);
    await writers(ledger, 1, 20);
    const first = linesOf(ledger, 1), length = readFileSync(record).length, last = Buffer.byteLength(first.at(-1)) + 1;
    must(length >= 8_000_000 && length - last < 8_000_000, `record 1 ended at ${length} bytes`);
    must(first.length + linesOf(ledger, 2).length === lines.length + 20 && records(ledger) === 2, 'a line is lost');
    exported(ledger, 1);
    exported(ledger, 2);
    return `${first.length} receipts of ${length} bytes, and the next record: five verifiers verify both`;
  },

  /** What `open` prints is checked by a program that has the exported bundle and that line, and nothing else. */
  async opened() {
    const ledger = newLedger();
    const { guard } = await openLedger(ledger.folder);
    const given = [{ path: 'notes.txt' }, { '\u20ac': 'euro', 'a\u0000b': [1, -0, 0.5, 1e21, true, null, ...NUMBERS], '\ud83d\ude00': { 'y"\\\n': '\u007f\u2028' }, '\ufb33': '' }, [], 'text', { path: 'notes.txt' }];
    for (const one of given) await guard('read_file', one, () => undefined);
    const file = exported(ledger, 1);
    let printed = 0;
    for (const one of given) {
      const asked = join(base, 'arguments.json');
      writeFileSync(asked, JSON.stringify(one, null, 2));
      for (const line of aga(['open', ledger.folder, asked]).trim().split('\n')) {
        const opened = join(base, 'opened.json');
        writeFileSync(opened, line);
        const check = () => run('python3', ['-I', at('scripts', 'ledger-open.py'), file, opened]);
        const { status, stdout, stderr } = check();
        must(status === 0, `python3 answers ${status}: ${stdout}${stderr}`);
        // The same line for another call, with another value in it, in another form, with a member twice, for another record, or
        // with arguments too deep for the ledger has to fail, each for its own reason.
        const { receipt_id, arguments: text, ...rest } = JSON.parse(line);
        const nested = (levels) => JSON.stringify({ ...rest, receipt_id, arguments: '['.repeat(levels + 1) + ']'.repeat(levels + 1) });
        const other = linesOf(ledger, 1).map((receipt) => JSON.parse(receipt).receipt_id).find((id) => id !== receipt_id);
        for (const [wrong, reason] of [
          [JSON.stringify({ ...rest, receipt_id: other, arguments: text }), 'the hash is another one'],
          [JSON.stringify({ ...rest, receipt_id, arguments: '{"path":"other.txt"}' }), 'the hash is another one'],
          [JSON.stringify({ ...rest, receipt_id, arguments: `${text} ` }), 'arguments is not in the form of RFC 8785'],
          [line.replace('{', `{"receipt_id":"${other}",`), 'ValueError: a member name appears twice'],
          [JSON.stringify({ ...rest, receipt_id, arguments: text, record: 2 }), 'the receipt is in another record'],
          [JSON.stringify({ ...rest, receipt_id, arguments: text, record: '1' }), 'the receipt is in another record'],
          [nested(100), 'the hash is another one'],
          [nested(101), 'ValueError: a value lies deeper than level 100'],
        ]) {
          writeFileSync(opened, wrong);
          const answer = check();
          must(answer.status === 1 && answer.stdout.trim() === reason, `python3 answers ${answer.status} and "${answer.stdout.trim()}" to ${wrong}`);
        }
        printed += 1;
      }
    }
    must(printed === 7, `open printed ${printed} lines and not 7`);
    return 'python3 checks each of 7 lines against the bundle, and refuses each when it is changed';
  },
};

const [flag, ...rest] = process.argv.slice(2);
if (flag === '--write') {
  await write(JSON.parse(rest[0]));
} else {
  const wanted = flag === undefined ? Object.keys(parts) : [flag, ...rest];
  const unknown = wanted.filter((name) => !Object.hasOwn(parts, name));
  if (unknown.length > 0) { console.error(`there is no part ${unknown.join(', ')}: ${Object.keys(parts).join(', ')}`); process.exit(2); }
  let failed = 0;
  try {
    base = mkdtempSync(join(tmpdir(), 'aga-ledger-verifiers-'));
    build();
    for (const name of wanted) {
      try { console.log(`ok        ${name}: ${await parts[name]()}`); } catch (error) { failed += 1; console.log(`FAILED    ${name}: ${error.message}`); }
    }
  } finally { if (base !== '') rmSync(base, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }); }
  console.log(`${wanted.length} parts on ${process.platform} with Node.js ${process.version}: ${failed === 0 ? 'all hold' : `${failed} FAILED`}`);
  process.exit(failed === 0 ? 0 : 1);
}
