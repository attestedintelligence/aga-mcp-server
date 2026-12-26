/**
 * Breaks src/ledger/ in one place after the other, and requires the test or the part of ledger-stress.mjs that guards the
 * place to fail. A test that stays green with its fault in place guards nothing.
 *
 *   npm run build && node scripts/ledger-controls.mjs [id ...]
 *
 * It changes files in src/ledger/ and builds dist/ from them, and puts both back at the end. If a signal stops it, they
 * stay as they are then: `git checkout src/ledger` and a build put them back. It does not start while git sees changes in
 * src/ledger/.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const LOCK = 'src/ledger/lock.ts', RECORD = 'src/ledger/record.ts';
const inLock = (name) => ({ file: 'tests/ledger/lock.test.ts', name });
const inRecord = (name) => ({ file: 'tests/ledger/record.test.ts', name });
const inCheck = (name) => ({ file: 'tests/ledger/check.test.ts', name });
const flushedBeforeTool = inRecord('flushes the line before the tool runs');
const stoppedFirst = inCheck('keeps nobody waiting, marks nothing and leaves the larger seal: stopped at its first file call without the lock');

/**
 * `edits` are [file, text, text in its place], and each text stands in its file once. `red` is the test that has to fail,
 * `part` the part of the stress script, which has to fail with what it `says`. `on` names the only system where the fault
 * is sure to have an effect, `needs` a variable of the stress script without which its part cannot run.
 */
const controls = [
  // The order of line, flush and tool.
  { id: 'tool-first', part: 'kills', says: 'without their line on disk', red: inRecord('has the line on disk when the tool runs, and does not run a refused call'), edits: [[RECORD,
    `  await inTurn(record.signer.publicKeyHex, () => hold(record, () => writeLine(record, entry)));
  return entry.decision === 'PERMITTED' ? run(entry.receipt_id) : undefined;
`, `  const answer = entry.decision === 'PERMITTED' ? await run(entry.receipt_id) : undefined;
  await inTurn(record.signer.publicKeyHex, () => hold(record, () => writeLine(record, entry)));
  return answer;
`]] },
  { id: 'line-not-flushed', red: flushedBeforeTool, edits: [[RECORD, '      writeAll(fd, line);\n      fsyncSync(fd);\n', '      writeAll(fd, line);\n']] },
  { id: 'line-lost-in-power-cut', part: 'power-cut', says: 'without their line on disk', needs: 'CUT_DISK', edits: [[RECORD, '      writeAll(fd, line);\n      fsyncSync(fd);\n', '      writeAll(fd, line);\n']] },
  { id: 'flush-before-write', red: flushedBeforeTool, edits: [[RECORD, '      writeAll(fd, line);\n      fsyncSync(fd);\n', '      fsyncSync(fd);\n      writeAll(fd, line);\n']] },
  { id: 'flush-after-tool', red: flushedBeforeTool, edits: [
    [RECORD, '      writeAll(fd, line);\n      fsyncSync(fd);\n', '      writeAll(fd, line);\n'],
    [RECORD, "  return entry.decision === 'PERMITTED' ? run(entry.receipt_id) : undefined;\n", `  const answer = entry.decision === 'PERMITTED' ? await run(entry.receipt_id) : undefined;
  withFile(fileOf(record.folder, namesIn(record.folder).current, 'jsonl'), 'r+', fsyncSync);
  return answer;
`]] },
  { id: 'mark-not-flushed', red: inRecord('is marked and flushed before anything else is written'), edits: [[RECORD,
    '    fsyncSync(fd);\n  } catch { /* the name stands */ } finally { close(fd); }\n', '  } catch { /* the name stands */ } finally { close(fd); }\n']] },
  { id: 'mark-without-its-folder', on: 'linux', red: inRecord('is marked and flushed before anything else is written'), edits: [[RECORD,
    '  try { flushFolder(folder); } catch { /* the name stands */ }\n', '']] },
  { id: 'folder-flushed-by-its-maker-only', on: 'linux', red: inRecord('flushes the folder before the first line of a record that it found empty'), edits: [[RECORD,
    '      flushFolder(folder);\n      if (n === 1) flushFolder(dirname(folder));\n', '']] },
  { id: 'seal-renamed-before-its-flush', red: inCheck('is flushed before it is sealed, and the seal before it gets its name'), edits: [
    [RECORD, "    writeAll(fd, Buffer.from(`${canonicalize(seal)}\\n`, 'utf8'));\n    fsyncSync(fd);\n", "    writeAll(fd, Buffer.from(`${canonicalize(seal)}\\n`, 'utf8'));\n"],
    [RECORD, '    throw new HeldByAnother(`another program holds the seal of record ${n}`, { cause: error });\n  }\n',
      "    throw new HeldByAnother(`another program holds the seal of record ${n}`, { cause: error });\n  }\n  withFile(fileOf(folder, n, 'seal.json'), 'r+', fsyncSync);\n"]] },

  // The lock.
  { id: 'lock-in-a-file', part: 'kills', says: 'answered busy', edits: [
    [LOCK, "import { createServer } from 'node:net';\n", "import { closeSync, openSync, unlinkSync } from 'node:fs';\nimport { createServer } from 'node:net';\nimport { tmpdir } from 'node:os';\n"],
    [LOCK, 'export function tryName(name: string): Attempt {\n', `export function tryName(name: string): Attempt {
  const file = \`\${tmpdir()}/\${name.replace(/^.*(?=aga-ledger-)/s, '')}.lock\`;
  try {
    closeSync(openSync(file, 'wx'));
    return { release: () => { unlinkSync(file); } };
  } catch { return { refused: Promise.resolve(Object.assign(new Error('taken'), { code: 'EADDRINUSE' })) }; }
`]] },
  { id: 'lock-of-its-own', part: 'crowd', says: 'a writer failed', edits: [[LOCK, 'const name = `aga-ledger-${publicKeyHex.slice(0, 32)}`;', 'const name = `aga-ledger-${publicKeyHex.slice(0, 32)}-${process.pid}`;']] },
  { id: 'lock-of-each-version', part: 'versions', says: 'answered taken', needs: 'OTHER_NODE', edits: [[LOCK, 'const name = `aga-ledger-${publicKeyHex.slice(0, 32)}`;', 'const name = `aga-ledger-${publicKeyHex.slice(0, 32)}-${process.versions.modules}`;']] },
  { id: 'lock-shared-in-a-cluster', part: 'cluster', says: 'the workers answered', edits: [[LOCK, '{ path: name, exclusive: true }', '{ path: name }']] },
  { id: 'client-kept', on: 'win32', red: inLock('is not kept from others by a program that stays connected'), edits: [[LOCK, 'createServer((socket) => { socket.destroy(); })', 'createServer()']] },
  { id: 'refused-try-ends-the-process', on: 'win32', red: inLock('is refused in order also where NODE_PENDING_PIPE_INSTANCES is set'), edits: [[LOCK,
    '  if (instances !== undefined) delete process.env.NODE_PENDING_PIPE_INSTANCES;\n', '']] },
  { id: 'refusal-is-thrown', red: inLock('says so too when Node.js itself refuses it, as its permission model does'), edits: [[LOCK,
    '    return { refused: Promise.resolve(error as NodeJS.ErrnoException) };\n', '    throw error;\n']] },
  { id: 'lock-held-over-a-wait', part: 'blocked', says: 'answered busy', edits: [[LOCK, '      try { return body(); } catch (error) {\n', '      try { const value = body(); await sleep(20); return value; } catch (error) {\n']] },
  { id: 'other-code-under-the-lock', red: inLock('runs in one go with taking the name and letting it go, before anything else that waits in this thread'), edits: [[LOCK,
    '      try { return body(); } catch (error) {\n', '      try { const value = body(); await null; return value; } catch (error) {\n']] },
  { id: 'no-pause', red: inLock('leaves the name to others for a moment, also when one caller asks for it again and again'), edits: [[LOCK,
    '  if (pause > 0) await sleep(Math.ceil(pause) + 1); else await nextTurn();\n', '']] },
  { id: 'pause-cut-short', on: 'linux', red: inLock('takes no name for 2 ms after it has let one go'), edits: [[LOCK, 'await sleep(Math.ceil(pause) + 1)', 'await sleep(pause)']] },
  { id: 'no-turn-without-a-pause', red: inLock('lets the events of its own process run between calls that are made one after another'), edits: [[LOCK, ' else await nextTurn();', '']] },
  { id: 'no-last-try', red: inLock('tries the name once more after the limit'), edits: [[LOCK, '    if (lastTry) throw', '    if (lastTry || performance.now() - since + 5 >= limitMs) throw']] },
  { id: 'no-queue', red: inRecord('writes the calls of one process in the order in which they were made'), edits: [[RECORD,
    'await inTurn(record.signer.publicKeyHex, () => hold(record, () => writeLine(record, entry)));', 'await hold(record, () => writeLine(record, entry));']] },
  { id: 'busy-pipe-is-no-lock', on: 'win32', part: 'foreign', says: 'the answer was platform', edits: [[LOCK, " || (error.code === 'EBUSY' && process.platform === 'win32')", '']] },
  { id: 'held-record-fails-at-once', on: 'win32', part: 'held-record', says: 'the answer was write', red: inRecord('waits for a record that another program holds on Windows, and answers at once on Linux'), edits: [[RECORD,
    '    if (isHeld(error)) throw new HeldByAnother(`another program holds ${path}`, { cause: error });\n', '']] },
  { id: 'refused-file-is-waited-for', on: 'linux', red: inRecord('waits for a record that another program holds on Windows, and answers at once on Linux'), edits: [[RECORD,
    "process.platform === 'win32' && ['EBUSY', 'EPERM', 'EACCES']", "['EBUSY', 'EPERM', 'EACCES']"]] },

  // The end of a record.
  { id: 'any-end-will-do', red: inRecord('is cut at whatever length it was torn, and the chain goes on from the line before'), edits: [[RECORD,
    '    if (end.end < end.size && !isTooLong) ftruncateSync(fd, end.end);\n    if (end.end === 0', '    if (end.end === 0']] },
  { id: 'long-end-is-cut', red: inRecord('is more behind the last line than a dead writer can have left, and none of it is cut'), edits: [[RECORD, 'size - end >= LINE_BYTES;', 'size - end > Infinity;']] },
  { id: 'long-end-is-cut-by-a-check', red: inCheck('is damaged when more stands behind its last line than a dead writer can have left, and none of it is cut'), edits: [[RECORD,
    '      const isTooLong = isTailTooLong(end);\n', '      const isTooLong = false;\n']] },
  { id: 'short-write-begins-again', red: inRecord('is written to its end when the disk takes one byte at a time'), edits: [[RECORD, 'writeSync(fd, bytes, done)', 'writeSync(fd, bytes, 0)']] },
  { id: 'part-of-a-line-stays', red: inRecord('leaves the record as it was when the disk is full after any number of bytes'), edits: [[RECORD,
    "      try { withFile(path, 'r+', (whole) => { ftruncateSync(whole, length); }); } catch { /* the first error is told */ }\n", '']] },
  { id: 'part-of-a-first-line-stays', red: inRecord('leaves nothing of the first line of a record that the call has just begun'), edits: [[RECORD,
    "      try { withFile(path, 'r+', (whole) => { ftruncateSync(whole, length); }); } catch { /* the first error is told */ }\n", '']] },
  { id: 'part-of-a-line-stays-on-a-full-disk', part: 'full-disk', says: 'the record is not what it was', needs: 'SMALL_DISK', edits: [[RECORD,
    "      try { withFile(path, 'r+', (whole) => { ftruncateSync(whole, length); }); } catch { /* the first error is told */ }\n", '']] },
  { id: 'time-goes-back', red: inRecord('begins when the clock goes back by more than 60 seconds, and before that the last time is repeated'), edits: [[RECORD, ' || Date.parse(found.time) - now > STEP_BACK_MS', '']] },
  { id: 'new-record-without-its-folder', on: 'linux', red: inRecord('flushes the folder before the first line of a record that it found empty'), edits: [[RECORD, "'wx'));\n  flushFolder(folder);\n", "'wx'));\n"]] },
  { id: 'record-without-end', part: 'full-record', says: '000002.jsonl', red: inRecord('begins when the record has 8,000,000 bytes'), edits: [[RECORD, 'end.end >= RECORD_BYTES || ', '']] },
  { id: 'record-one-line-too-long', red: inRecord('begins when the record has 8,000,000 bytes'), edits: [[RECORD, 'end.end >= RECORD_BYTES', 'end.end > RECORD_BYTES']] },
  { id: 'line-of-any-length', red: inRecord('writes a line of 1,400 bytes, and nothing for an entry that would need more'), edits: [[RECORD,
    '  if (line.length > LINE_BYTES) throw new RangeError(`A line of ${line.length} bytes is longer than ${LINE_BYTES}.`);\n', '']] },
  { id: 'record-begun-for-nothing', red: inRecord('writes a line of 1,400 bytes, and nothing for an entry that would need more'), edits: [
    [RECORD, '  const time = new Date(now).toISOString();\n', '  if (here === null) beginRecord(folder, target.n);\n  const time = new Date(now).toISOString();\n'],
    [RECORD, '  if (here === null) beginRecord(folder, target.n);\n  append(', '  append(']] },
  { id: 'failed-close-is-told', red: inRecord('counts when its file cannot be closed after the flush'), edits: [[RECORD, '  try { closeSync(fd); } catch { /* nothing is lost */ }\n', '  closeSync(fd);\n']] },

  // Damage.
  { id: 'links-not-looked-at', red: inCheck('another link: the same answer as a check that reads every signature'), edits: [[RECORD, "    if (before !== null && receipt.previous_receipt_hash !== before.hash) return 'link';\n", '']] },
  { id: 'line-removed-unseen', red: inRecord('a line that is gone'), edits: [[RECORD, "    if (before !== null && receipt.previous_receipt_hash !== before.hash) return 'link';\n", '']] },
  { id: 'empty-beside-a-seal-is-sound', red: inRecord('is an empty record beside a seal file'), edits: [[RECORD,
    "      if (names.seals.has(n)) { foundByWriter(record, n, { fault: 'missing_lines', line: 1 }); return null; }\n", '']] },
  { id: 'empty-beside-a-seal-passes-a-check', red: inCheck('of any kind beside an empty record says that its lines are missing'), edits: [[RECORD, ' || (hasSeal && lines.length === 0)', '']] },
  { id: 'older-mark-overlooked', red: inRecord('a changed byte in the last line'), edits: [[RECORD, 'names.unseen.size > 0', 'names.unseen.has(names.current)']] },
  { id: 'numbers-without-end', red: inRecord('is a ledger whose last number is taken, and nothing is made there'), edits: [[RECORD,
    "  if (n > HIGHEST_NUMBER) throw new LedgerError('damaged', `No number is left for a record after ${HIGHEST_NUMBER}.`);\n", '']] },
  { id: 'goes-on-in-a-marked-record', red: inRecord('is over for a writer that stops once the mark has been seen: it goes on in the next record'), edits: [[RECORD, 'lost || names.marked.has(names.current) ? null', 'lost ? null']] },
  { id: 'goes-on-without-a-mark', red: inRecord('is told at once when it cannot be marked, and then no next record is begun'), edits: [[RECORD,
    "  if (!mark(folder, n, damage) || onDamage === 'stop') throw damaged(n, damage);\n", "  mark(folder, n, damage);\n  if (onDamage === 'stop') throw damaged(n, damage);\n"]] },
  { id: 'number-given-again', red: inRecord('is the newest record that is gone while its seal is left, and its number is not given again'), edits: [[RECORD, '{ n: names.highest + 1, length: 0', '{ n: names.current + 1, length: 0']] },
  { id: 'key-not-looked-at', red: inRecord('is refused before a byte changes: a record with lines'), edits: [[RECORD,
    '  lookAtKey(folder, names, signer.publicKeyHex);\n  // A seal or a mark', '  // A seal or a mark']] },
  { id: 'key-not-looked-at-by-a-check', red: inCheck('is a key that is not that of the records, and no byte changes'), edits: [[RECORD,
    '    lookAtKey(folder, names, publicKey);\n    const number', '    const number']] },
  { id: 'damage-kept-quiet', red: inCheck('tells the damage also when somebody keeps the lock from then on, and the next check marks it'), edits: [[RECORD,
    '    check.marked = await markFound(record, number, damage) === true;\n', '    check.marked = await markFound(record, number, damage) === true;\n    if (!check.marked) check.damage = null;\n']] },
  { id: 'damage-lost-to-a-later-refusal', red: inCheck('tells the damage also when an older record cannot be opened after that'), edits: [[RECORD,
    '  if (stopped !== undefined && !(isKnown && stopped instanceof LedgerError)) throw stopped;\n', '  if (stopped !== undefined) throw stopped;\n']] },
  { id: 'mark-lost-to-a-later-refusal', red: inCheck('tells the damage also when an older record cannot be opened after that'), edits: [[RECORD, 'const isKnown = unseen.length > 0 || ', 'const isKnown = ']] },
  { id: 'any-error-kept-quiet-by-damage', red: inCheck('tells the damage also when an older record cannot be opened after that'), edits: [[RECORD, '!(isKnown && stopped instanceof LedgerError)', '!isKnown']] },
  { id: 'every-mark-waits-again', red: inCheck('leaves the rest to the next check when it cannot have the lock for one mark'), edits: [[RECORD, '    if (last.damage !== null && !last.marked) return;\n', '']] },
  { id: 'marked-twice', red: inCheck('writes no second mark when somebody has left one while it was reading'), edits: [[RECORD, '    if (names.marked.has(n)) return true;\n', '']] },
  { id: 'marked-although-it-is-there', red: inCheck('are not marked as missing when they are there after all, as while a folder is copied back'), edits: [[RECORD,
    "    if (damage.fault === 'missing' && names.records.has(n)) return 'there';\n", '']] },

  // The full check and its seal.
  { id: 'lock-held-through-the-check', red: stoppedFirst, edits: [
    [RECORD, "import { HeldByAnother, lockName, underLock } from './lock.js';\n", "import { HeldByAnother, lockName, tryName, underLock } from './lock.js';\n"],
    [RECORD, '  // Without the lock from here on: bytes before `end` no longer change.\n', '  const kept = tryName(lockName(publicKey));\n'],
    [RECORD, '  const check: RecordCheck = {\n', "  if ('release' in kept) kept.release();\n  const check: RecordCheck = {\n"]] },
  { id: 'seal-read-without-the-lock', red: stoppedFirst, edits: [
    [RECORD, '      try { seal = readSeal(folder, number, publicKey); } catch { isUnread = true; }\n', ''],
    [RECORD, '  const { number, bytes, hasSeal, seal, isUnread } = found;\n', '  const { number, bytes, hasSeal, isUnread } = found;\n  const seal = readSeal(folder, number, publicKey);\n']] },
  { id: 'seal-made-without-the-lock', red: inCheck('is flushed before it is sealed, and the seal before it gets its name'), edits: [[RECORD,
    '    check.sealed = await tryTo(record, () => { putSeal(folder, number, publicKey, next); return true; });\n', '    putSeal(folder, number, publicKey, next);\n    check.sealed = true;\n']] },
  { id: 'seal-without-its-folder', on: 'linux', red: inCheck('is flushed before it is sealed, and the seal before it gets its name'), edits: [[RECORD,
    '  flushFolder(folder);\n}\n\n/** A hold whose failure', '}\n\n/** A hold whose failure']] },
  { id: 'smaller-seal-over-a-larger', red: inCheck('keeps nobody waiting, marks nothing and leaves the larger seal: stopped once it has read the record'), edits: [[RECORD,
    '  if (there !== null && there.leaf_count >= seal.leaf_count) return;\n', '']] },
  { id: 'seal-believed', red: inCheck('a changed signature: the same answer as a check that reads every signature'), edits: [[RECORD,
    ' && seal.merkle_root === merkleRoot(leaves.slice(0, count));', ';']] },
  { id: 'bad-seal-stops-the-check', red: inCheck('that is torn counts as none: every line is checked and a new seal is made'), edits: [
    [RECORD, '    return isWhole && verifyHex(publicKey, canonicalize(body), signature) ? seal : null;\n  } catch { return null; }\n', `    return isWhole && verifyHex(publicKey, canonicalize(body), signature) ? seal : null;
  } catch (error) { throw new LedgerError('damaged', 'The seal cannot be read.', { cause: error }); }
`],
    [RECORD, '      try { seal = readSeal(folder, number, publicKey); } catch { isUnread = true; }\n', '      seal = readSeal(folder, number, publicKey);\n']] },
  { id: 'bad-seal-saves-the-signatures', red: inCheck('that is torn counts as none: every line is checked and a new seal is made'), edits: [[RECORD,
    'judged(line, !(fits && i < count))', 'judged(line, !(fits && i < count) && (seal !== null || !hasSeal))']] },
  { id: 'unread-seal-is-forgotten', red: inCheck('that cannot be read at first counts as none for this check, and stays, over a record with more lines'), edits: [[RECORD, ' && !isUnread) {', ') {']] },
  { id: 'unread-seal-is-replaced', red: inCheck('that cannot be read at any time counts as none for this check, and stays, over a record with more lines'), edits: [[RECORD, "    if (codeOf(error) === 'ENOENT') return null;\n    throw error;\n", '    return null;\n']] },
  { id: 'unread-seal-is-replaced-at-the-end', red: inCheck('that cannot be read when the new one would take its place stays'), edits: [[RECORD,
    '  const there = readSeal(folder, n, publicKey);\n', '  let there: SignedCheckpoint | null = null;\n  try { there = readSeal(folder, n, publicKey); } catch { /* as if there were none */ }\n']] },
  { id: 'any-seal-will-do-for-an-older-record', red: inCheck('get their last seal also when an earlier one covers only their first lines'), edits: [[RECORD, '?.head_leaf_hash === sha256(last)', ' !== null']] },
  { id: 'temporary-file-only-if-new', red: inCheck('is made although a temporary file of a dead check is there'), edits: [[RECORD, "  withFile(temporary, 'w', (fd) => {\n", "  withFile(temporary, 'wx', (fd) => {\n"]] },
  { id: 'only-the-name-again', red: inCheck('is written anew when its name was refused, since another check may have used the temporary file'), edits: [[RECORD,
    '    throw new HeldByAnother(`another program holds the seal of record ${n}`, { cause: error });\n', "    renameSync(temporary, fileOf(folder, n, 'seal.json'));\n"]] },
  { id: 'held-seal-stops-the-check', on: 'win32', part: 'held-seal', says: 'holds the seal of record 1', edits: [[RECORD, '    if (error instanceof LedgerError) return false;\n', '']] },
  { id: 'no-room-for-a-seal-stops-the-check', red: inCheck('stays as it is after no room for the temporary file, and nothing fails'), edits: [[RECORD, '    if (error instanceof LedgerError) return false;\n', '']] },

  { id: 'one-more-import', red: { file: 'tests/ledger/imports.test.ts', name: 'imports nothing else' }, edits: [[RECORD,
    "import { merkleRoot } from '../sep/merkle.js';\n", "import { merkleRoot } from '../sep/merkle.js';\nimport '../sep/profiles.js';\n"]] },
];

const run = (args, options = {}) => spawnSync(process.execPath, args, { cwd: ROOT, encoding: 'utf8', timeout: 240_000, maxBuffer: 1e8, ...options });
const build = () => {
  const { status, stdout } = run(['node_modules/typescript/bin/tsc']);
  if (status !== 0) throw new Error(`the build failed:\n${stdout}`);
};

/** Runs one test, or the whole of tests/ledger/, and gives the state of every test that ran. */
function test(red) {
  const report = join(folder, 'report.json');
  rmSync(report, { force: true });
  const only = red ? [red.file, '-t', red.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')] : ['tests/ledger'];
  const { status, error, stdout, stderr } = run(['node_modules/vitest/vitest.mjs', 'run', ...only, '--reporter=json', `--outputFile=${report}`]);
  if (status === null) return { status: error?.code ?? 'killed', ran: [] };
  let results;
  try { results = JSON.parse(readFileSync(report, 'utf8')).testResults; } catch { throw new Error(`vitest left no report:\n${stdout}\n${stderr}`); }
  return { status, ran: results.flatMap((one) => one.assertionResults).filter((one) => ['passed', 'failed'].includes(one.status)) };
}

/** What went wrong with the control, or null if the fault was caught, and what caught it. */
function judge({ red, part, says }) {
  const caught = [];
  if (red) {
    const { status, ran } = test(red);
    const named = ran.filter((one) => one.title === red.name);
    if (named.length !== 1) return { wrong: `the test "${red.name}" did not run (${status}, ${ran.length} ran)` };
    if (named[0].status !== 'failed') return { wrong: `the test "${red.name}" is green` };
    caught.push(String(named[0].failureMessages[0]).split('\n')[0].slice(0, 160));
  }
  if (part) {
    build();
    const { status, stdout, stderr } = run(['scripts/ledger-stress.mjs', part]);
    const line = stdout.split('\n').find((one) => one.startsWith('FAILED '));
    if (status !== 1 || !line?.includes(says)) return { wrong: `the part ${part} did not fail with "${says}" (${status}):\n${stdout}${stderr}` };
    caught.push(line.slice(0, 160));
  }
  return { wrong: null, caught };
}

const wanted = process.argv.slice(2);
const unknown = wanted.filter((id) => !controls.some((one) => one.id === id));
if (unknown.length > 0) { console.error(`there is no control ${unknown.join(', ')}`); process.exit(2); }
const cannot = controls.filter((one) => wanted.includes(one.id) && one.needs && !process.env[one.needs]);
if (cannot.length > 0) { console.error(`cannot run: ${cannot.map((one) => `${one.id}, ${one.needs} is not set`).join('; ')}`); process.exit(2); }
if (execFileSync('git', ['status', '--porcelain', '--', 'src/ledger'], { cwd: ROOT, encoding: 'utf8' }) !== '') {
  console.error('src/ledger/ has changes that are not committed.');
  process.exit(2);
}

const folder = mkdtempSync(join(tmpdir(), 'aga-ledger-controls-'));
let failed = 0, count = 0;
const originals = new Map([LOCK, RECORD].map((file) => [file, readFileSync(join(ROOT, file), 'utf8')]));
const putBack = () => { for (const [file, text] of originals) writeFileSync(join(ROOT, file), text); };
try {
  // Without a fault everything has to pass here, or a red test would say nothing.
  const { status, ran } = test();
  if (status !== 0 || ran.length === 0 || ran.some((one) => one.status !== 'passed')) throw new Error(`without a fault the tests do not pass here (${status}, ${ran.length} ran)`);
  console.log(`without a fault: ${ran.length} tests pass`);

  for (const control of controls) {
    if (wanted.length > 0 && !wanted.includes(control.id)) continue;
    if (control.needs && !process.env[control.needs]) { console.log(`left out  ${control.id}: ${control.needs} is not set`); continue; }
    const texts = new Map(originals);
    for (const [file, from, to] of control.edits) {
      const pieces = texts.get(file).split(from);
      if (pieces.length !== 2) throw new Error(`${control.id}: the text to change stands ${pieces.length - 1} times in ${file}:\n${from}`);
      texts.set(file, pieces.join(to));
    }
    for (const [file, text] of texts) writeFileSync(join(ROOT, file), text);
    const { wrong, caught } = judge(control);
    putBack();
    count += 1;
    if (wrong === null) console.log(`caught    ${control.id}: ${caught.join(' | ')}`);
    else if (control.on && control.on !== process.platform) console.log(`no effect ${control.id}: matters on ${control.on} only`);
    else { failed += 1; console.log(`NOT CAUGHT ${control.id}: ${wrong}`); }
  }
} finally {
  putBack();
  build();
  rmSync(folder, { recursive: true, force: true });
}
console.log(`${count} faults on ${process.platform} with Node.js ${process.version}: ${failed === 0 ? 'each was caught where it has an effect' : `${failed} NOT CAUGHT`}`);
process.exit(failed === 0 ? 0 : 1);
