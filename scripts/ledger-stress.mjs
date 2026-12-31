/**
 * What the ledger's record promises about other processes, tried with real ones: writers that are killed, the workers of a
 * cluster, other programs, another version of Node.js, a full disk, a power cut, a record of full size and the recorder of
 * several sessions. The tests in tests/ledger/ cover the rest. This runs on the built package, by hand or in
 * .github/workflows/ledger.yml:
 *
 *   npm run build && node scripts/ledger-stress.mjs [part ...]
 *
 * Without a part it runs all that this system can. OTHER_NODE names a Node.js of another version for the part `versions`,
 * SMALL_DISK a folder on a disk of about 1 MB for `full-disk`, and CUT_DISK a folder on a disk for `power-cut`, which
 * CUT_POWER, a command, puts back to what has reached it.
 */
import cluster from 'node:cluster';
import { execFileSync, spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync, writeSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { lockName, tryName } from '../dist/ledger/lock.js';
import { checkLedger, recorded } from '../dist/ledger/record.js';
import { canonicalize } from '../dist/sep/canonical.js';
import { signerFromSeed } from '../dist/sep/crypto.js';
import { buildReceipt, leafHash } from '../dist/sep/receipt.js';

const SELF = fileURLToPath(import.meta.url);
const onWindows = process.platform === 'win32';
const entry = () => ({
  receipt_id: `rcpt-${randomUUID()}`, request_id: null, method: 'tools/call', tool_name: 'read_file', decision: 'PERMITTED',
  reason: 'allowed', policy_reference: '74ac281c870b8a6d61c8618f12e1fc923266a0a9261411c2cde8e0715303ac91', arguments_hash: '',
});
const sharedOf = ({ folder, seed }, limitMs = 10_000) => ({ folder, signer: signerFromSeed(Buffer.from(seed, 'hex')), onDamage: 'stop', limitMs });
const must = (holds, what) => { if (!holds) throw new Error(what); };
const codeOf = async (promise) => { try { await promise; return 'none'; } catch (error) { return error.code ?? String(error); } };
/** Output that is there at once, also when the thread is blocked or the process killed right after it. */
const say = (text) => writeSync(1, `${text}\n`);

// ── What the other processes do ──────────────────────────────────────────────────────────────────

const roles = {
  /** Records without end, or `count` lines. The tool writes the receipt's id into a file that nothing flushes. */
  async write({ marks, count = Infinity, limitMs, ...ledger }) {
    const shared = sharedOf(ledger, limitMs);
    let longest = 0;
    say('ready');
    for (let i = 0; i < count; i++) {
      const since = performance.now();
      await recorded(shared, entry(), (id) => { appendFileSync(marks, `${id}\n`); });
      longest = Math.max(longest, performance.now() - since);
    }
    say(JSON.stringify({ longest: Math.round(longest) }));
  },
  /** Runs `count` full checks. */
  async check({ count, limitMs, ...ledger }) {
    say('ready');
    for (let i = 0; i < count; i++) {
      const { checks, unseen } = await checkLedger(sharedOf(ledger, limitMs));
      must(unseen.length === 0 && checks.every((one) => one.damage === null && (one.sealed || one.lines === 0)), `a check found damage or left no seal: ${JSON.stringify(checks)}`);
    }
    say(JSON.stringify({}));
  },
  /** Holds the lock until it is ended. */
  async hold({ publicKey }) {
    must('release' in tryName(lockName(publicKey)), 'the name is not free');
    say('held');
    await sleep(60_000);
  },
  /** One try for the lock. */
  async try({ publicKey }) {
    const attempt = tryName(lockName(publicKey));
    say('release' in attempt ? 'taken' : (await attempt.refused).code);
  },
  /** Calls without pause, until the tool of the first one blocks the thread. */
  async block(ledger) {
    const shared = sharedOf(ledger);
    let blocks = false;
    const first = recorded(shared, entry(), async () => {
      await sleep(5);
      blocks = true;
      say('blocked');
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 3_000);
    });
    while (!blocks) await recorded(shared, entry(), () => undefined);
    await first;
  },
};

// ── Helpers ──────────────────────────────────────────────────────────────────────────────────────

const folders = [];
const children = new Set();
function newLedger(parent) {
  const base = mkdtempSync(join(parent ?? tmpdir(), 'aga-ledger-stress-'));
  folders.push(base);
  const ledger = { folder: join(base, 'shop'), seed: randomBytes(32).toString('hex'), marks: join(base, 'marks.txt') };
  mkdirSync(ledger.folder);
  writeFileSync(join(ledger.folder, '000001.jsonl'), '');
  writeFileSync(ledger.marks, '');
  return ledger;
}
const nameOf = (ledger) => lockName(sharedOf(ledger).signer.publicKeyHex);

/** Starts a program and gives its lines as they come. */
function start(program, args, options = {}) {
  const child = spawn(program, args, { stdio: ['pipe', 'pipe', 'inherit'], ...options });
  children.add(child);
  const lines = [], waiting = [];
  let text = '';
  const ended = once(child, 'close').then(([code]) => { children.delete(child); for (const one of waiting.splice(0)) one(null); return code; });
  child.stdout.on('data', (part) => {
    text += part;
    for (let at = text.indexOf('\n'); at !== -1; at = text.indexOf('\n')) {
      const line = text.slice(0, at).trim();
      text = text.slice(at + 1);
      if (waiting.length > 0) waiting.shift()(line); else lines.push(line);
    }
  });
  const next = () => (lines.length > 0 ? Promise.resolve(lines.shift()) : child.exitCode !== null || child.signalCode !== null ? Promise.resolve(null) : new Promise((resolve) => { waiting.push(resolve); }));
  return { child, next, ended };
}
const role = (name, given, node = process.execPath) => start(node, [SELF, '--role', name, JSON.stringify(given)]);
const RECORDER = fileURLToPath(new URL('../dist/ledger/cli.js', import.meta.url));
/** Starts the recorder as an agent runtime does, and gives its exit code and the milliseconds that it took. */
async function hook({ folder }, event, ...more) {
  const since = performance.now();
  const { child, ended } = start(process.execPath, [RECORDER, 'hook', folder, ...more], { stdio: ['pipe', 'pipe', 'ignore'] });
  child.stdin.on('error', () => undefined);
  child.stdin.end(JSON.stringify(event));
  return { code: await ended, ms: performance.now() - since };
}
const linesOf = (ledger, n) => readFileSync(join(ledger.folder, `${String(n).padStart(6, '0')}.jsonl`), 'utf8').split('\n').slice(0, -1);
const idsOf = (ledger) => new Set(readdirSync(ledger.folder).filter((name) => name.endsWith('.jsonl')).flatMap((name) => linesOf(ledger, parseInt(name, 10)).map((line) => JSON.parse(line).receipt_id)));
/** The calls whose tool ran. A torn last line is a tool that was killed. */
const marksOf = (ledger) => readFileSync(ledger.marks, 'utf8').split('\n').slice(0, -1);
const everyMarkHasItsLine = (ledger) => {
  const ids = idsOf(ledger), marks = marksOf(ledger);
  const without = marks.filter((id) => !ids.has(id));
  must(without.length === 0, `${without.length} of ${marks.length} tools ran without their line on disk`);
  return marks.length;
};
const isSound = async (ledger) => {
  const { checks, unseen } = await checkLedger(sharedOf(ledger));
  must(unseen.length === 0 && checks.every((one) => one.damage === null && one.sealed), `the ledger is not sound: ${JSON.stringify(checks)}`);
};
/** Runs PowerShell or Python: a program that is no ledger. */
const powershell = (code) => start('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', code]);
const python = (code) => start('python3', ['-c', code]);

// ── The parts ────────────────────────────────────────────────────────────────────────────────────

const parts = {
  /** A decided call is on disk before the tool runs, and a killed writer blocks nobody. */
  async kills() {
    let torn = 0, ran = 0, slowest = 0;
    await Promise.all(Array.from({ length: 4 }, async () => {
      const ledger = newLedger();
      let took = 0;
      for (let i = 0; i < 75; i++) {
        const writer = role('write', ledger);
        must(await writer.next() === 'ready', 'the writer did not start');
        // Time for some calls, also where a flush is slow.
        await sleep(Math.max(60, 4 * took) * Math.random());
        writer.child.kill('SIGKILL');
        must(await writer.ended === null, 'a writer ended by itself');
        const newest = readdirSync(ledger.folder).filter((name) => name.endsWith('.jsonl')).sort().at(-1);
        if (!/(^|\n)$/.test(readFileSync(join(ledger.folder, newest), 'latin1'))) torn += 1;
        const since = performance.now();
        const code = await codeOf(recorded(sharedOf(ledger, 2_000), entry(), () => undefined));
        took = performance.now() - since;
        slowest = Math.max(slowest, took);
        must(code === 'none', `the call after a killed writer answered ${code}`);
        everyMarkHasItsLine(ledger);
      }
      ran += everyMarkHasItsLine(ledger);
      await isSound(ledger);
    }));
    must(ran > 100, `only ${ran} tools ran, too few to say anything`);
    return `300 writers killed after ${ran} calls, ${torn} lines torn, the next call took ${Math.round(slowest)} ms at most`;
  },

  /** Of two workers of one cluster only one gets the name. */
  async cluster() {
    const name = nameOf(newLedger());
    // By default the primary on Windows would send a shared pipe to its worker, which Node.js cannot do: it would end with
    // an error, and the part would not say what is wrong.
    cluster.schedulingPolicy = cluster.SCHED_RR;
    cluster.setupPrimary({ exec: SELF, args: ['--worker', JSON.stringify({ name })] });
    const workers = [cluster.fork(), cluster.fork()];
    const answers = await Promise.all(workers.map((worker) => Promise.race([
      once(worker, 'message').then(([answer]) => answer), once(worker, 'exit').then(() => 'nothing'),
    ])));
    for (const worker of workers) worker.kill();
    must(answers.sort().join() === 'EADDRINUSE,taken', `the workers answered ${answers.join(' and ')}`);
    return 'one worker has the name, the other was refused';
  },

  /** A program that is no ledger has the name: the answer is busy, never platform. */
  async foreign() {
    const ledger = newLedger();
    const plain = nameOf(ledger).replace(/^.*(aga-ledger-)/s, '$1');
    const programs = onWindows
      ? [1, 254].map((instances) => () => powershell(`$p = [System.IO.Pipes.NamedPipeServerStream]::new('${plain}', 'InOut', ${instances}); [Console]::Out.WriteLine('held'); Start-Sleep 60`))
      : [() => python(`import socket, time\ns = socket.socket(socket.AF_UNIX)\ns.bind(b'\\0${plain}')\ns.listen()\nprint('held', flush=True)\ntime.sleep(60)`)];
    for (const program of programs) {
      const other = program();
      must(await other.next() === 'held', 'the other program did not get the name');
      const code = await codeOf(recorded(sharedOf(ledger, 300), entry(), () => undefined));
      other.child.kill('SIGKILL');
      await other.ended;
      must(code === 'busy', `the answer was ${code}`);
      must(await codeOf(recorded(sharedOf(ledger), entry(), () => undefined)) === 'none', 'no call after the other program ended');
    }
    return `busy while another program has the name, ${programs.length} kinds of holder`;
  },

  /** Node.js 26 counts a local name as network. A program that may not use the network cannot keep a ledger, and is told so. */
  async 'no-network'() {
    const program = `import { underLock } from ${JSON.stringify(new URL('../dist/ledger/lock.js', import.meta.url).href)};
      try { await underLock(${JSON.stringify(nameOf(newLedger()))}, 300, () => undefined); console.log('taken'); } catch (error) { console.log(error.code); }`;
    const answer = await start(process.execPath, ['--permission', '--allow-fs-read=*', '--input-type=module', '-e', program]).next();
    must(answer === 'platform', `the answer was ${answer}`);
    return 'the answer is platform';
  },

  /** Two versions of Node.js keep each other out. */
  async versions() {
    const other = process.env.OTHER_NODE;
    const version = execFileSync(other, ['--version'], { encoding: 'utf8' }).trim();
    must(version.split('.')[0] !== process.version.split('.')[0], `${other} is ${version} as well`);
    // Each process makes the name itself, from the key.
    const given = { publicKey: sharedOf(newLedger()).signer.publicKeyHex };
    for (const [holder, visitor] of [[other, process.execPath], [process.execPath, other]]) {
      const held = role('hold', given, holder);
      must(await held.next() === 'held', 'the holder did not get the name');
      const answer = await role('try', given, visitor).next();
      held.child.kill('SIGKILL');
      await held.ended;
      must(answer === 'EADDRINUSE', `${visitor} answered ${answer} while ${holder} had the name`);
      const last = role('try', given, visitor);
      must(await last.next() === 'taken', 'the name is not free after its holder was killed');
      // It has the name until it ends, and the next holder needs it.
      await last.ended;
    }
    return `${process.version} and ${version} keep each other out`;
  },

  /** A tool that blocks its thread does not keep the lock from another process. */
  async blocked() {
    let slowest = 0;
    for (let i = 0; i < 6; i++) {
      const ledger = newLedger();
      const blocker = role('block', ledger);
      must(await blocker.next() === 'blocked', 'the tool did not block');
      const since = performance.now();
      const code = await codeOf(recorded(sharedOf(ledger, 1_500), entry(), () => undefined));
      slowest = Math.max(slowest, performance.now() - since);
      must(code === 'none', `a call of another process answered ${code} while a tool blocked its thread`);
      must(await blocker.ended === 0, 'the process with the blocking tool failed');
      await isSound(ledger);
    }
    return `6 blocked threads, the call of another process took ${Math.round(slowest)} ms at most`;
  },

  /** Windows: a record that another program holds for a moment is tried again. */
  async 'held-record'() {
    const ledger = newLedger();
    await recorded(sharedOf(ledger), entry(), () => undefined);
    const holder = powershell(`$f = [IO.File]::Open('${join(ledger.folder, '000001.jsonl')}', 'Open', 'Read', 'Read'); [Console]::Out.WriteLine('held'); Start-Sleep -Milliseconds 300; $f.Close(); [Console]::Out.WriteLine('free'); Start-Sleep 5`);
    must(await holder.next() === 'held', 'the record is not held');
    const since = performance.now();
    const code = await codeOf(recorded(sharedOf(ledger), entry(), () => undefined));
    const took = performance.now() - since;
    holder.child.kill('SIGKILL');
    must(code === 'none', `the answer was ${code}`);
    must(took > 100, `the call took ${took} ms, so nothing was held`);
    must(linesOf(ledger, 1).length === 2, 'the line is not in the record');
    return `recorded after ${Math.round(took)} ms`;
  },

  /** A seal that another program has open: on Windows the old one stays, on Linux the new one takes its place. */
  async 'held-seal'() {
    const ledger = newLedger();
    const seal = join(ledger.folder, '000001.seal.json');
    await recorded(sharedOf(ledger), entry(), () => undefined);
    await isSound(ledger);
    const before = readFileSync(seal, 'utf8');
    await recorded(sharedOf(ledger), entry(), () => undefined);
    const holder = onWindows
      ? powershell(`$f = [IO.File]::Open('${seal}', 'Open', 'Read', 'Read'); [Console]::Out.WriteLine('held'); Start-Sleep 60`)
      : python(`import time\nf = open('${seal}')\nprint('held', flush=True)\ntime.sleep(60)`);
    must(await holder.next() === 'held', 'the seal is not held');
    const { checks: [check] } = await checkLedger(sharedOf(ledger, 300));
    const after = readFileSync(seal, 'utf8');
    holder.child.kill('SIGKILL');
    await holder.ended;
    must(check.damage === null && check.lines === 2, `the check says ${JSON.stringify(check)}`);
    must(onWindows ? !check.sealed && after === before : check.sealed && JSON.parse(after).leaf_count === 2, `sealed: ${check.sealed}, the seal is ${after === before ? 'the old one' : 'new'}`);
    await isSound(ledger);
    return onWindows ? 'the old seal stayed, and the next check made the new one' : 'the new seal is in place';
  },

  /** A disk that is really full: the earlier lines stay, and the next call records when there is room again. */
  async 'full-disk'() {
    const ledger = newLedger(process.env.SMALL_DISK);
    const filler = join(ledger.folder, '..', 'filler');
    for (let i = 0; i < 20; i++) await recorded(sharedOf(ledger), entry(), () => undefined);
    try { for (;;) appendFileSync(filler, Buffer.alloc(4096)); } catch (error) { must(error.code === 'ENOSPC', `the disk is not full: ${error.message}`); }
    let before, code = 'none', more = 0;
    // The last page of the record may still have room for a few lines.
    for (; code === 'none' && more < 10; more++) {
      before = readFileSync(join(ledger.folder, '000001.jsonl'), 'utf8');
      code = await codeOf(recorded(sharedOf(ledger), entry(), () => { throw new Error('the tool ran'); }).catch((error) => { if (error.message !== 'the tool ran') throw error; }));
    }
    must(code === 'write', `a full disk was answered with ${code}`);
    must(readFileSync(join(ledger.folder, '000001.jsonl'), 'utf8') === before, 'the record is not what it was');
    rmSync(filler);
    must(await codeOf(recorded(sharedOf(ledger), entry(), () => undefined)) === 'none', 'no call after there was room again');
    await isSound(ledger);
    return `refused on a full disk after ${more - 1} more lines, and went on afterwards`;
  },

  /** The power goes while a writer is at work: whatever a tool relied on is there afterwards. */
  async 'power-cut'() {
    let ran = 0;
    for (let i = 0; i < 5; i++) {
      const ledger = newLedger(process.env.CUT_DISK);
      // The marks lie on a disk that keeps its power.
      const { marks } = newLedger();
      const writer = role('write', { ...ledger, marks });
      must(await writer.next() === 'ready', 'the writer did not start');
      // Before the first tool has run nothing is promised, not even the folder, and the first flushes can take long.
      while (writer.child.exitCode === null && writer.child.signalCode === null && marksOf({ marks }).length < 5) await sleep(5);
      await sleep(300 + 200 * Math.random());
      // What it has done so far is what counts, and nothing changes on the disk while it is copied. A flush that has begun
      // goes on after the signal, so this waits until the process stands still.
      writer.child.kill('SIGSTOP');
      while (!/\) T /.test(readFileSync(`/proc/${writer.child.pid}/stat`, 'latin1'))) await sleep(1);
      execFileSync('bash', ['-c', process.env.CUT_POWER], { stdio: 'inherit' });
      writer.child.kill('SIGKILL');
      must(await writer.ended === null, 'a writer ended by itself');
      must(existsSync(ledger.folder), 'the folder itself is gone');
      ran += everyMarkHasItsLine({ ...ledger, marks });
      must(await codeOf(recorded(sharedOf(ledger), entry(), () => undefined)) === 'none', 'no call after the power came back');
      await isSound(ledger);
    }
    must(ran > 20, `only ${ran} tools ran, too few to say anything`);
    return `5 power cuts after ${ran} calls`;
  },

  /** Many processes at once: one chain, nobody busy, and nobody who is always the last. */
  async crowd() {
    const ledger = newLedger();
    const since = performance.now();
    const writers = Array.from({ length: 8 }, () => role('write', { ...ledger, count: 250 }));
    const longest = await Promise.all(writers.map(async (writer) => {
      must(await writer.next() === 'ready', 'a writer did not start');
      const answer = await writer.next();
      must(await writer.ended === 0 && answer !== null, 'a writer failed');
      return JSON.parse(answer).longest;
    }));
    const took = Math.round(performance.now() - since);
    must(everyMarkHasItsLine(ledger) === 2000 && linesOf(ledger, 1).length === 2000, 'a call is lost');
    // A slow disk makes every call slow: 40 times the average call is also allowed.
    must(Math.max(...longest) <= Math.max(4_000, took / 50), `a call waited ${Math.max(...longest)} ms`);
    await isSound(ledger);
    return `8 processes with 250 calls each in ${took} ms, the longest call took ${Math.max(...longest)} ms`;
  },

  /** Eight sessions, each of whose calls starts the recorder: one chain, no call lost, and an answer in time. */
  async hooks() {
    const ledger = newLedger();
    writeFileSync(join(ledger.folder, 'key'), `${ledger.seed}\n`);
    const file = join(ledger.folder, '..', 'rules.mjs');
    writeFileSync(file, "export const refuseIf = { no_deletes: (tool) => tool === 'delete_file' };\n");
    let calls = 0;
    const call = async (rules, tool_name) => {
      const event = { hook_event_name: 'PreToolUse', tool_name, tool_input: { path: 'x' }, tool_use_id: `toolu_${calls += 1}` };
      const { code, ms } = await hook(ledger, event, ...rules);
      must(code === (rules.length > 0 && tool_name === 'delete_file' ? 2 : 0), `a call of ${tool_name} was answered with ${code}`);
      return ms;
    };
    /** The time within which this share of the calls was answered. */
    const share = (all, part) => Math.round(all.sort((a, b) => a - b)[Math.ceil(all.length * part) - 1]);
    const empty = [], alone = [], among = [];
    for (let i = 0; i < 100; i++) {
      if (i % 10 === 0) {
        const since = performance.now();
        await start(process.execPath, ['-e', '0']).ended;
        empty.push(performance.now() - since);
      }
      alone.push(await call(['--rules', file], 'read_file'));
    }
    await Promise.all(Array.from({ length: 8 }, async (_, session) => {
      must((await hook(ledger, { hook_event_name: 'SessionStart', source: 'startup' })).code === 0, 'the start of a session was not answered');
      const rules = session % 2 === 0 ? [] : ['--rules', file], times = [];
      for (let i = 0; i < 25; i++) times.push(await call(rules, i % 5 === 0 ? 'delete_file' : 'read_file'));
      // Without rules no call waits for the recorder.
      if (rules.length > 0) among.push(...times);
    }));
    await isSound(ledger);
    const list = join(ledger.folder, 'gaps.txt');
    must(!existsSync(list), `calls are in no record:\n${existsSync(list) ? readFileSync(list, 'utf8') : ''}`);
    must(calls === 300 && idsOf(ledger).size === calls, `${idsOf(ledger).size} of ${calls} calls are in the record`);
    // The runtime ends the recorder after this time.
    must(Math.max(...among) < 10_000, `a call waited ${Math.round(Math.max(...among))} ms`);
    return `${calls} calls; with rules and while nothing else runs, the median is ${share(alone, 0.5)} ms and the 95th percentile ${share(alone, 0.95)}, where an empty program takes ${share(empty, 0.5)}; in 8 sessions at once the median is ${share(among, 0.5)} ms, and the longest took ${Math.round(Math.max(...among))}`;
  },

  /** A record of full size: a writer goes on into the next record while two processes check it again and again. */
  async 'full-record'() {
    const ledger = newLedger();
    const { signer } = sharedOf(ledger);
    const lines = [];
    let hash = '', size = 0;
    const time = new Date().toISOString();
    while (size < 7_960_000) {
      const { arguments_hash: argumentsHash, ...given } = entry();
      const receipt = buildReceipt({ ...given, argumentsHash, timestamp: time, previous_receipt_hash: hash, gateway_id: 'aga-ledger/1/1' }, signer);
      const line = canonicalize(receipt);
      hash = leafHash(receipt);
      size += line.length + 1;
      lines.push(line);
    }
    writeFileSync(join(ledger.folder, '000001.jsonl'), `${lines.join('\n')}\n`);
    const timed = async () => { const since = performance.now(); await isSound(ledger); return Math.round(performance.now() - since); };
    const first = await timed(), second = await timed();
    rmSync(join(ledger.folder, '000001.seal.json'));

    const seals = new Map();
    let fell = '';
    const watch = setInterval(() => {
      for (const name of readdirSync(ledger.folder).filter((one) => one.endsWith('.seal.json'))) {
        let count;
        try { count = JSON.parse(readFileSync(join(ledger.folder, name), 'utf8')).leaf_count; } catch { continue; }
        if (count < (seals.get(name) ?? 0)) fell = `${name} fell from ${seals.get(name)} to ${count}`;
        seals.set(name, count);
      }
    }, 10);
    const others = [role('write', { ...ledger, count: 1000 }), role('check', { ...ledger, count: 6 }), role('check', { ...ledger, count: 6 })];
    const codes = await Promise.all(others.map((one) => one.ended));
    clearInterval(watch);
    must(codes.join() === '0,0,0', `the processes ended with ${codes.join(', ')}`);
    must(fell === '', fell);
    must(everyMarkHasItsLine(ledger) === 1000, 'a call is lost');
    must(linesOf(ledger, 1).length + linesOf(ledger, 2).length === lines.length + 1000, 'a line is lost');
    must(linesOf(ledger, 1).length > lines.length, 'no line went into the full record');
    await isSound(ledger);
    return `${lines.length} lines of ${size} bytes: a check takes ${first} ms without a seal and ${second} ms with one; 1000 calls and 12 checks at the same time`;
  },
};

const notHere = {
  'no-network': parseInt(process.versions.node, 10) >= 26 ? '' : 'Node.js before 26 does not count a local name as network',
  versions: process.env.OTHER_NODE ? '' : 'OTHER_NODE is not set',
  'held-record': onWindows ? '' : 'only Windows refuses a file that is held',
  'full-disk': process.env.SMALL_DISK ? '' : 'SMALL_DISK is not set',
  'power-cut': process.env.CUT_DISK && process.env.CUT_POWER ? '' : 'CUT_DISK and CUT_POWER are not set',
};

const [flag, ...rest] = process.argv.slice(2);
if (flag === '--role') {
  // The parent keeps this pipe open. Its end means that the parent is gone.
  process.stdin.on('end', () => process.exit(1)).resume();
  await roles[rest[0]](JSON.parse(rest[1]));
  process.exit(0);
} else if (flag === '--worker') {
  const attempt = tryName(JSON.parse(rest[0]).name);
  process.send('release' in attempt ? 'taken' : await Promise.race([attempt.refused.then((error) => error.code), sleep(2_000, 'nothing')]));
} else {
  const wanted = flag === undefined ? Object.keys(parts).filter((name) => { if (notHere[name]) console.log(`left out  ${name}: ${notHere[name]}`); return !notHere[name]; }) : [flag, ...rest];
  let failed = 0;
  for (const name of wanted) {
    if (!Object.hasOwn(parts, name)) { console.error(`there is no part ${name}: ${Object.keys(parts).join(', ')}`); process.exit(2); }
    if (notHere[name]) { console.error(`${name} cannot run: ${notHere[name]}`); process.exit(2); }
    try { console.log(`ok        ${name}: ${await parts[name]()}`); } catch (error) { failed += 1; console.log(`FAILED    ${name}: ${error.message}`); }
    for (const child of children) child.kill('SIGKILL');
  }
  for (const folder of folders) rmSync(folder, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  console.log(`${wanted.length} parts on ${process.platform} with Node.js ${process.version}: ${failed === 0 ? 'all hold' : `${failed} FAILED`}`);
  process.exit(failed === 0 ? 0 : 1);
}
