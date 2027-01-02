/**
 * Breaks src/ledger/ and what it rests on in one place after the other, and requires the test or the part of ledger-stress.mjs that guards the
 * place to fail. A test that stays green with its fault in place guards nothing.
 *
 *   npm run build && node scripts/ledger-controls.mjs [id ...]
 *
 * It changes files in src/ledger/, src/sep/ and src/proxy/ and builds dist/ from them, and puts both back at the end. If a signal
 * stops it, they stay as they are then: `git checkout src` and a build put them back. It does not start while git sees
 * changes in these folders.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const LOCK = 'src/ledger/lock.ts', RECORD = 'src/ledger/record.ts', ARGUMENTS = 'src/ledger/arguments.ts', RULES = 'src/ledger/rules.ts';
const INDEX = 'src/ledger/index.ts', RECEIPT = 'src/sep/receipt.ts', GATEWAY = 'src/sep/bundle.ts', CHECKPOINT = 'src/sep/checkpoint.ts';
const KEY = 'src/sep/gateway-key.ts', PROXY = 'src/proxy/server.ts';
const FOLDER = 'src/ledger/folder.ts', INIT = 'src/ledger/init.ts', COMMANDS = 'src/ledger/commands.ts', CLI = 'src/ledger/cli.ts';
const HOOK = 'src/ledger/hook.ts', SETTINGS = 'src/ledger/settings.ts';
const inLock = (name) => ({ file: 'tests/ledger/lock.test.ts', name });
const inRecord = (name) => ({ file: 'tests/ledger/record.test.ts', name });
const inCheck = (name) => ({ file: 'tests/ledger/check.test.ts', name });
const inArguments = (name) => ({ file: 'tests/ledger/arguments.test.ts', name });
const inGuard = (name) => ({ file: 'tests/ledger/guard.test.ts', name });
const inCommands = (name) => ({ file: 'tests/ledger/commands.test.ts', name });
const inProgram = (name) => ({ file: 'tests/ledger/cli.test.ts', name, isBuilt: true });
const inHook = (name) => ({ file: 'tests/ledger/hook.test.ts', name });
const inSettings = (name) => ({ file: 'tests/ledger/settings.test.ts', name });
const inRecorder = (name) => ({ file: 'tests/ledger/recorder.test.ts', name, isBuilt: true });
const inReserved = (name) => ({ file: 'tests/sep/reserved-name.test.ts', name });
const inSigned = (name) => ({ file: 'tests/sep/emit-guard.test.ts', name });
const inKey = (name) => ({ file: 'tests/sep/gateway-key.test.ts', name });
const inCodes = (name) => ({ file: 'tests/proxy/reason-codes.test.ts', name });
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
  { id: 'always-the-last', red: inLock('tries without a sleep on Windows after half a second, and never on another system'), edits: [[LOCK, "process.platform === 'win32' && !lastTry", 'since < 0 && !lastTry']] },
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
  { id: 'export-has-to-write', red: inCommands('gives a record that can be read and not written, as in a restored backup: EROFS'), edits: [[RECORD, 'if (!isExport || ![', 'if (isExport || ![']] },
  { id: 'seal-without-a-flush', red: inCommands('gives a record that can be read and not written, as in a restored backup: EROFS'), edits: [[RECORD, 'isUnread: isUnread || !canWrite };', 'isUnread };']] },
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
    "  if (!mark(folder, n, damage)) throw unmarkable(folder, n, damage);\n", "  mark(folder, n, damage);\n  void unmarkable;\n"]] },
  { id: 'number-given-again', red: inRecord('is the newest record that is gone while its seal is left, and its number is not given again'), edits: [[RECORD, '{ n: names.highest + 1, length: 0', '{ n: names.current + 1, length: 0']] },
  { id: 'key-not-looked-at', red: inRecord('is refused before a byte changes: a record with lines'), edits: [[RECORD,
    '  lookAtKey(record.folder, names, record.signer.publicKeyHex);\n  // A seal or a mark', '  // A seal or a mark']] },
  { id: 'key-not-looked-at-by-a-check', red: inCheck('is a key that is not that of the records, and no byte changes'), edits: [[RECORD,
    '    lookAtKey(folder, names, publicKey);\n    const number', '    const number']] },
  { id: 'damage-kept-quiet', red: inCheck('tells the damage also when somebody keeps the lock from then on, and the next check marks it'), edits: [[RECORD,
    '    check.marked = await markFound(record, number, damage) === true;\n', '    check.marked = await markFound(record, number, damage) === true;\n    if (!check.marked) check.damage = null;\n']] },
  { id: 'damage-lost-to-a-later-refusal', red: inCheck('tells the damage also when an older record cannot be opened after that'), edits: [[RECORD,
    '  if (stopped !== undefined && !((isKnown || keepsError) && stopped instanceof LedgerError)) throw stopped;\n', '  if (stopped !== undefined) throw stopped;\n']] },
  { id: 'mark-lost-to-a-later-refusal', red: inCheck('tells the damage also when an older record cannot be opened after that'), edits: [[RECORD, 'const isKnown = unseen.length > 0 || ', 'const isKnown = ']] },
  { id: 'any-error-kept-quiet-by-damage', red: inCheck('tells the damage also when an older record cannot be opened after that'), edits: [[RECORD, '!((isKnown || keepsError) && stopped instanceof LedgerError)', '!(isKnown || keepsError)'], [RECORD, 'unseen, stopped };', 'unseen, stopped: stopped as LedgerError | undefined };']] },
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
    [RECORD, '  const { number, highest, isMarked, bytes, hasSeal, seal, isUnread } = found;\n', '  const { number, highest, isMarked, bytes, hasSeal, isUnread } = found;\n  const seal = readSeal(folder, number, publicKey);\n']] },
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
  { id: 'unread-seal-is-forgotten', red: inCheck('that cannot be read at first counts as none for this check, and stays, over a record with more lines'), edits: [[RECORD, ' && !isUnread && !isMarked) {', ' && !isMarked) {']] },
  { id: 'unread-seal-is-replaced', red: inCheck('that cannot be read at any time counts as none for this check, and stays, over a record with more lines'), edits: [[RECORD, "    if (codeOf(error) === 'ENOENT') return null;\n    throw error;\n", '    return null;\n']] },
  { id: 'unread-seal-is-replaced-at-the-end', red: inCheck('that cannot be read when the new one would take its place stays'), edits: [[RECORD,
    '  const there = readSeal(folder, n, publicKey);\n', '  let there: SignedCheckpoint | null = null;\n  try { there = readSeal(folder, n, publicKey); } catch { /* as if there were none */ }\n']] },
  { id: 'any-seal-will-do-for-an-older-record', red: inCheck('get their last seal also when an earlier one covers only their first lines'), edits: [[RECORD, '?.head_leaf_hash === sha256(last)', ' !== null']] },
  { id: 'temporary-file-only-if-new', red: inCheck('is made although a temporary file of a dead check is there'), edits: [[RECORD, "  withFile(temporary, 'w', (fd) => {\n", "  withFile(temporary, 'wx', (fd) => {\n"]] },
  { id: 'only-the-name-again', red: inCheck('is written anew when its name was refused, since another check may have used the temporary file'), edits: [[RECORD,
    '    throw new HeldByAnother(`another program holds the seal of record ${n}`, { cause: error });\n', "    renameSync(temporary, fileOf(folder, n, 'seal.json'));\n"]] },
  { id: 'held-seal-stops-the-check', on: 'win32', part: 'held-seal', says: 'holds the seal of record 1', edits: [[RECORD, '    if (error instanceof LedgerError) return false;\n', '']] },
  { id: 'no-room-for-a-seal-stops-the-check', red: inCheck('stays as it is after no room for the temporary file, and nothing fails'), edits: [[RECORD, '    if (error instanceof LedgerError) return false;\n', '']] },

  // What a program sees: the keyed hash, the rules, guard.
  { id: 'plain-hash', red: inArguments('is the one that was worked out beside it'), edits: [
    [ARGUMENTS, "import { createHmac } from 'node:crypto';\n", "import { createHash, createHmac } from 'node:crypto';\n"],
    [ARGUMENTS, "hmac(callKey(secret, receiptId), text).toString('hex')", "createHash('sha256').update(text).digest('hex')"]] },
  { id: 'key-as-text', red: inArguments('is the one that was worked out beside it'), edits: [[ARGUMENTS, 'hmac(callKey(secret, receiptId), text)', "hmac(Buffer.from(callKey(secret, receiptId).toString('hex')), text)"]] },
  { id: 'one-key-for-every-call', red: inGuard('gives equal calls different hashes'), edits: [[ARGUMENTS, 'arguments\\0${receiptId}`', 'arguments\\0`']] },
  { id: 'arguments-write-themselves', red: inArguments('never asks an object how it wants to be written'), edits: [[ARGUMENTS, 'canonicalize(plain(args, 0))', 'canonicalize(JSON.parse(JSON.stringify(args)))']] },
  { id: 'arguments-read-twice', red: inArguments('is made from one reading of each member'), edits: [[ARGUMENTS, 'return plain(member.value, depth + 1);', 'return plain((value as Record<string, unknown>)[name], depth + 1);']] },
  { id: 'rules-as-they-come', red: inGuard('is refused by the first rule in the order of the names, and no later one is asked'), edits: [[RULES, '.sort(([a], [b]) => (a < b ? -1 : 1))', '']] },
  { id: 'policy-of-rules-as-they-come', red: inGuard('names the same policy for the same rules written the other way round'), edits: [[RULES, '.sort(([a], [b]) => (a < b ? -1 : 1))', '']] },
  { id: 'rules-in-the-order-of-a-language', red: inGuard('is refused by the first rule in the order of the names, and no later one is asked'), edits: [[RULES, '(a < b ? -1 : 1)', 'a.localeCompare(b)']] },
  { id: 'rules-share-one-copy', red: inGuard('is refused by the first rule in the order of the names, and no later one is asked'), edits: [
    [RULES, '  for (const [name, rule] of rules) {\n    let refuses', '  const shared = argumentsIn(text);\n  for (const [name, rule] of rules) {\n    let refuses'],
    [RULES, 'await rule(tool, argumentsIn(text))', 'await rule(tool, shared)']] },
  { id: 'bad-name-dropped', red: inGuard('throws a TypeError before it reads the folder: a name with other characters'), edits: [[RULES,
    'if (!/^[a-z][a-z0-9_]{0,63}$/.test(name)) throw new TypeError(', 'if (!/^[a-z][a-z0-9_]{0,63}$/.test(name)) console.warn(']] },
  { id: 'no-rules-instead-of-undefined-ones', red: inGuard('throws a TypeError before it reads the folder: rules that are undefined'), edits: [[INDEX, "'refuseIf' in options ? options.refuseIf : {}", 'options.refuseIf ?? {}']] },
  { id: 'options-of-any-kind', red: inGuard('throws a TypeError before it reads the folder: options that are still a promise'), edits: [[INDEX,
    'if (prototype !== Object.prototype && prototype !== null) throw new TypeError(', 'if (prototype === undefined) throw new TypeError(']] },
  { id: 'failed-rule-lets-through', red: inGuard('is refused by a rule that throws'), edits: [[RULES, "    if (typeof refuses !== 'boolean') return ", "    if (typeof refuses !== 'boolean' && !rules) return "]] },
  { id: 'failed-rule-says-nothing', red: inGuard('is refused by a rule that throws'), edits: [[INDEX, 'receiptId, cause);', 'receiptId);']] },
  { id: 'tool-given-what-the-caller-has', red: inGuard('is judged and made with the arguments as they were when it was asked for'), edits: [[INDEX, 'run(argumentsIn(text), receiptId)', 'run(args, receiptId)']] },
  { id: 'arguments-read-later', red: inGuard('is judged and made with the arguments as they were when it was asked for'), edits: [[INDEX, '      const text = textOf(args);\n', '      await null;\n      const text = textOf(args);\n']] },
  { id: 'any-name-of-a-tool', red: inGuard('make guard throw before anything is written: a name with a line feed'), edits: [[INDEX, '/^[ -~]{1,128}$/.test(tool)', "(tool !== '')"]] },
  { id: 'key-in-a-message', red: inGuard('throws and changes nothing when the key is short'), edits: [[FOLDER, 'does not hold 64 hex characters.`', 'does not hold 64 hex characters: ${text}`']] },
  { id: 'opened-although-damaged', red: inGuard('checks the record and says where it is damaged, and guard stops at a mark that comes later'), edits: [[INDEX, '  if (damage !== null) throw', '  if (damage === undefined) throw']] },
  { id: 'reserved-name-for-any-gateway', red: inReserved('aga-ledger/1/1 is refused to a gateway'), edits: [[GATEWAY, 'if (String(opts.gatewayId).startsWith(LEDGER_GATEWAYS)) throw', 'if (opts.gatewayId === LEDGER_GATEWAYS) throw']] },
  { id: 'plain-hash-under-the-reserved-name', red: inReserved('aga-ledger/1/1 is refused to a receipt whose hash is to be made here'), edits: [[RECEIPT, 'String(input.gateway_id).startsWith(LEDGER_GATEWAYS)', 'input.gateway_id === LEDGER_GATEWAYS']] },
  { id: 'receipt-with-any-signature', red: inSigned('refuses a signer whose algorithm or key is no string, and one that returns no string'), edits: [[RECEIPT, 'const signature: unknown = signer.sign', 'const signature = signer.sign'], [RECEIPT, "if (typeof signature !== 'string') throw", "if (signature === null) throw"]] },
  { id: 'receipt-kept-before-its-leaf', red: inSigned('keeps no receipt whose signature is of no use, and goes on after it'), edits: [[GATEWAY, '    const leaf = leafHash(receipt);\n    this.receipts.push(receipt);\n', '    this.receipts.push(receipt);\n    const leaf = leafHash(receipt);\n']] },
  { id: 'checkpoint-over-any-receipt', red: inSigned('signs nothing whose members are of another type than the specification gives them'), edits: [[CHECKPOINT, 'if (!meetsRule(receipt[', 'if (index === 0 && !meetsRule(receipt[']] },
  { id: 'checkpoint-over-a-hole', red: inSigned('signs over no hole, no further member, no inherited one, and reads each member once'), edits: [[CHECKPOINT, 'const leaves = Array.from(receipts, (given, index) => {', 'const leaves = receipts.map((given, index) => {']] },
  { id: 'checkpoint-over-a-further-member', red: inSigned('signs over no hole, no further member, no inherited one, and reads each member once'), edits: [[CHECKPOINT, 'if (Object.keys(receipt).length !== SEP_RECEIPT_FIELDS.length) {', 'if (Object.keys(receipt).length < SEP_RECEIPT_FIELDS.length) {']] },
  { id: 'checkpoint-reads-a-receipt-twice', red: inSigned('signs over no hole, no further member, no inherited one, and reads each member once'), edits: [[CHECKPOINT, 'return leafHash(receipt as unknown as SepReceipt);', 'return leafHash(given);']] },
  { id: 'checkpoint-of-any-time', red: inSigned('signs nothing whose members are of another type than the specification gives them'), edits: [[CHECKPOINT, "['algorithm', 'gateway_id', 'generated_at']", "['algorithm', 'gateway_id']"]] },
  { id: 'checkpoint-with-any-signature', red: inSigned('refuses a signer that returns no string'), edits: [[CHECKPOINT, 'const signature: unknown = signer.sign', 'const signature = signer.sign'], [CHECKPOINT, "if (typeof signature !== 'string') throw", "if (signature === null) throw"]] },
  { id: 'unusable-key-is-replaced', red: inKey('an UNREADABLE AGA_GATEWAY_KEY_FILE stops the start, naming the variable and not the path'), edits: [[KEY, '    throw new Error(`${UNUSABLE[variable]} ', '    if (read.length === 0) return generateSigner().signer;\n    throw new Error(`${UNUSABLE[variable]} ']] },
  { id: 'receipt-quotes-an-argument', red: inCodes('and tells the client the sentence, as before'), edits: [[PROXY, '      decision.code,\n', '      decision.reason as ReasonCode,\n']] },
  { id: 'null-counts-as-a-hash', red: inReserved('aga-ledger/1/1 is refused to a receipt whose hash is to be made here'), edits: [[RECEIPT, "typeof input.argumentsHash !== 'string'", 'input.argumentsHash === undefined']] },

  // What a person asks for: the four commands.
  { id: 'init-over-what-is-there', red: inCommands('changes nothing that is there already'), edits: [[INIT,
    "  if (existsSync(folder)) throw new LedgerError('write', `${folder} is there already. Nothing in it was changed.`);\n  const work", '  rmSync(folder, { recursive: true, force: true });\n  const work']] },
  { id: 'init-where-git-works', red: inCommands('refuses a place that git works in: .git as a folder'), edits: [[INIT, 'if (work !== null) throw', "if (work === '') throw"]] },
  { id: 'init-does-not-follow-a-link', red: inCommands('refuses a place that git works in: .git as a link'), edits: [[INIT, 'for (at = realOf(at); ; at', 'for (; ; at']] },
  { id: 'init-not-flushed', red: inCommands('puts everything on disk before the folder gets its name'), edits: [[INIT, '    fsyncSync(fd);\n  } finally', '  } finally']] },
  { id: 'init-folder-above-not-flushed', on: 'linux', red: inCommands('puts everything on disk before the folder gets its name'), edits: [[INIT, '      flushFolder(at);\n', '      if (at === parent) flushFolder(at);\n']] },
  { id: 'init-leaves-its-folder', red: inCommands('leaves nothing behind when the folder cannot get its name'), edits: [[INIT,
    '    try { rmSync(made, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }); } catch { /* the first error is told */ }\n', '']] },
  { id: 'init-gives-up-at-once', on: 'win32', red: inCommands('tries again when another program holds the new folder for a moment'), edits: [[INIT, 'if (!isHeld || ', 'if (isHeld || ']] },
  { id: 'key-for-everybody', on: 'linux', red: inCommands('keeps the folder and the key to its user'), edits: [[INIT, 'openSync(path, flags, 0o600)', 'openSync(path, flags, 0o644)']] },
  { id: 'folder-above-for-everybody', on: 'linux', red: inCommands('keeps the folder and the key to its user'), edits: [[INIT, '{ recursive: true, mode: 0o700 }', '{ recursive: true }']] },
  { id: 'missing-key-is-made', red: inCommands('stops every command before a byte changes, in a ledger with lines'), edits: [
    [FOLDER, "import { readFileSync } from 'node:fs';", "import { readFileSync, writeFileSync } from 'node:fs';"],
    [FOLDER, "'utf8'); } catch (error) {\n    throw new LedgerError('key', `There", "'utf8'); } catch (error) {\n    writeFileSync(join(folder, 'key'), '01'.repeat(32));\n    throw new LedgerError('key', `There"]] },
  { id: 'open-under-any-key', red: inCommands('stops every command before a byte changes, in a ledger with lines'), edits: [[RECORD, '    lookAtKey(folder, found, signer.publicKeyHex);\n', '']] },
  { id: 'export-takes-the-seal-of-the-folder', red: inCommands('holds what it has read, also when another process adds a line and a seal meanwhile'), edits: [[RECORD,
    'const checkpoint = made ?? buildCheckpoint(', 'const checkpoint = readSeal(record.folder, check.number, record.signer.publicKeyHex) ?? buildCheckpoint(']] },
  { id: 'export-replaces-a-file', red: inCommands('writes the current record as a bundle that verifies, and replaces no file'), edits: [[COMMANDS, 'JSON.stringify(bundle, null, 2), false)', 'JSON.stringify(bundle, null, 2), true)']] },
  { id: 'export-of-a-damaged-record-looks-whole', red: inCommands('gives what comes before the damage, also from a record that was marked before, and ends with 3'), edits: [[COMMANDS, 'return damage !== null || marked || isNewerGone ?', 'return (damage === null && marked) || isNewerGone ?']] },
  { id: 'export-passes-over-a-mark', red: inCommands('tells of a mark also when the lines that are left hold, and makes no new seal for them'), edits: [[COMMANDS, 'return damage !== null || marked || isNewerGone ?', 'return damage !== null || isNewerGone ?']] },
  { id: 'marked-record-gets-a-new-seal', red: inCommands('tells of a mark also when the lines that are left hold, and makes no new seal for them'), edits: [[RECORD, '!check.sealed && !isUnread && !isMarked', '!check.sealed && !isUnread']] },
  { id: 'export-hides-that-the-newest-is-gone', red: inCommands('says that the newest record is missing'), edits: [[COMMANDS, 'if (isNewerGone) await warn(', 'if (!isNewerGone && highest > number) await warn(']] },
  { id: 'export-of-an-older-record-is-enough', red: inCommands('says that the newest record is missing'), edits: [[COMMANDS, '|| marked || isNewerGone ?', '|| marked ?']] },
  { id: 'damage-names-no-ledger', red: inGuard('checks the record and says where it is damaged, and guard stops at a mark that comes later'), edits: [[INDEX, 'aga-ledger new ${asTyped(folder)}`', 'aga-ledger new`']] },
  { id: 'typed-with-what-a-shell-reads', red: inGuard('names a ledger as a person types it'), edits: [[FOLDER, '/^[\\p{L}\\p{M}\\p{N} _.+@~#\':/\\\\-]+$/u.test(folder) && ', '']] },
  { id: 'typed-with-a-last-backslash', red: inGuard('names a ledger as a person types it'), edits: [[FOLDER, '|\\\\$/.test(folder)', '/.test(folder)']] },
  { id: 'export-hides-damage-that-it-marked', red: inCommands('tells of the damage that it has marked also when it cannot write the file'), edits: [[COMMANDS, '    if (damage !== null) await warn(told(number, damage));\n', '']] },
  { id: 'home-folder-from-here', red: inCommands('takes no short name for a user whose home folder is given as ""'), edits: [[FOLDER, 'if (!isAbsolute(home)) throw', 'if (home === undefined) throw']] },
  { id: 'marked-record-is-not-read', red: inCommands('gives what comes before the damage, also from a record that was marked before, and ends with 3'), edits: [[RECORD, 'if (isMarked && !isExport) return', 'if (isMarked) return']] },
  { id: 'open-gives-the-secret', red: inCommands('prints for each receipt that fits what proves it, and whoever has the bundle can check that'), edits: [[COMMANDS, "callKey(secret, receipt_id).toString('hex')", "secret.toString('hex')"]] },
  { id: 'no-arguments-are-other-arguments', red: inCommands('answers for one receipt'), edits: [[COMMANDS, 'else if (without > 0)', 'else if (without < 0)']] },
  { id: 'changed-line-is-believed', red: inCommands('takes nothing from a line that was changed, and says that it left out what is no receipt'), edits: [[COMMANDS, 'id !== undefined && !isSigned(receipt)', 'id === undefined && !isSigned(receipt)']] },
  { id: 'open-counts-no-line-that-it-leaves-out', red: inCommands('takes nothing from a line that was changed, and says that it left out what is no receipt'), edits: [[COMMANDS, '    leftOut += others;\n', '    void others;\n']] },
  { id: 'open-reads-the-last-of-two', red: inCommands('refuses arguments that it cannot hash: one name twice'), edits: [[COMMANDS,
    "parseUnambiguousJson(new TextDecoder('utf-8', { fatal: true }).decode(bytes), { maxNodes: Infinity })", "JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))"]] },
  { id: 'new-without-a-check', red: inCommands('finds damage that nobody has met: in the last line, and above what a call reads of a sealed record'), edits: [[RECORD, '  const { checks } = await checkLedger(record);\n', '  const checks: RecordCheck[] = [];\n']] },
  { id: 'new-goes-on-without-a-mark', red: inCommands('changes nothing more when the damage cannot be marked'), edits: [[RECORD, '  if (unmarked?.damage) throw unmarkable(folder, unmarked.number, unmarked.damage);\n', '']] },
  { id: 'new-above-a-stray-name', red: inCommands('begins no record above a file that does not belong here'), edits: [[RECORD, '    if (gone > 0) {\n', '    if (gone < 0) {\n']] },
  { id: 'new-gives-a-number-again', red: inCommands('gives no number twice when the newest record is gone and its seal is left'), edits: [[RECORD, 'isEmpty ? names.current : names.highest + 1', 'isEmpty ? names.current : names.current + 1']] },
  { id: 'new-after-an-empty-record', red: inCommands('begins the next record after a sound one, and none after an empty one'), edits: [[RECORD, 'Date.now())?.length === 0;', 'Date.now())?.length === -1;']] },
  { id: 'mark-is-seen-before-it-is-shown', red: inCommands('keeps a mark that it could not show'), edits: [[COMMANDS, '  const { number, marks } = await beginNext(record);\n', '  const { number, marks } = await beginNext(record);\n  await marksShown(record, marks.map((one) => one.number));\n']] },
  { id: 'wrong-use-is-a-failure', red: inCommands('ends with 2 and says how it is written: no command'), edits: [[COMMANDS, '${USAGE}`); return 2; }', '${USAGE}`); return 1; }']] },
  { id: 'last-of-two-options', red: inCommands('ends with 2 and says how it is written: an option given twice'), edits: [[COMMANDS, 'all !== undefined && all.length > 1', 'all !== undefined && all.length > 2']] },
  { id: 'closed-output-has-shown-it', red: inProgram('keeps a damage mark when nobody reads its output'), edits: [[CLI, 'if (error) reject(error); else resolve();', 'void error; void reject; resolve();']] },
  { id: 'help-beside-a-command', red: inProgram('answers --help, -h and --version alone, and takes each beside a command for a mistake'), edits: [[CLI, "args.length === 1 ? args[0] : ''", 'args[0]']] },

  // The recorder: what it answers, and what it leaves on disk.
  { id: 'gap-is-not-noted', red: inHook('lets the call go on and notes the gap "busy" when the lock stays taken'), edits: [[HOOK, 'try { appendFileSync(', "try { if (folder === '') appendFileSync("]] },
  { id: 'gap-that-cannot-be-noted-stops-the-call', red: inHook('lets the call go on when not even the gap can be noted'), edits: [[HOOK, 'catch { /* no trace */ }', 'finally { /* no trace */ }']] },
  { id: 'input-without-end', red: inHook('ends after four seconds when its input does not'), edits: [[HOOK,
    'const bytes = await within(read(), rulesFile === undefined ? DEADLINE_MS : left());', 'const bytes: Uint8Array | null = await read();']] },
  { id: 'unreadable-input-is-let-through', red: inHook('refuses a call that comes as nothing'), edits: [[HOOK, 'return rulesFile === undefined ? { code: 0 } : refused(`(${code})`); };', 'return { code: 0 }; };']] },
  { id: 'recorder-without-rules-refuses', red: inHook('lets the call go on and notes the gap "input" for nothing'), edits: [[HOOK, 'return rulesFile === undefined ? { code: 0 } : refused(`(${code})`); };', 'return refused(`(${code})`); };']] },
  { id: 'event-without-a-name', red: inHook('refuses a call that comes as an object without an event'), edits: [[HOOK, "if (typeof event?.hook_event_name !== 'string') throw", 'if (event === null) throw']] },
  { id: 'one-name-twice-is-taken', red: inHook('refuses a call that comes as one name twice'), edits: [[HOOK, 'const event = parseUnambiguousJson(', 'void parseUnambiguousJson;\n  const event = JSON.parse(']] },
  { id: 'bytes-that-are-no-text', red: inHook('refuses a call that comes as bytes that are no UTF-8'), edits: [[HOOK, "new TextDecoder('utf-8', { fatal: true })", "new TextDecoder('utf-8')"]] },
  { id: 'longer-names-are-taken', red: inHook('refuses a call that comes as a tool with a long name'), edits: [[HOOK, '{1,128}', '{1,129}']] },
  { id: 'call-id-is-not-looked-at', red: inHook('refuses a call that comes as a call id that is long'), edits: [
    [HOOK, 'if (!isShort(tool) || !(id === null || isShort(id))) return', 'if (!isShort(tool)) return'], [HOOK, 'request_id: id,', 'request_id: id as string | null,']] },
  { id: 'call-without-an-id', red: inHook('takes a call that has no id or no arguments'), edits: [[HOOK, 'tool_use_id: id = null }', 'tool_use_id: id }']] },
  { id: 'every-event-is-a-call', red: inHook('does nothing about any other event'), edits: [[HOOK, "  if (event.hook_event_name !== 'PreToolUse') return { code: 0 };\n", '']] },
  { id: 'rule-without-end', red: inHook('refuses at its deadline, and leaves no receipt, when a rule never gives an answer'), edits: [[HOOK, 'await within(judgeBy(rulesFile, tool, text), left());', 'await judgeBy(rulesFile, tool, text);']] },
  { id: 'late-answer-counts', red: inHook('refuses at its deadline, and leaves no receipt, when a rule blocks the thread until it is too late'), edits: [[HOOK, 'if (judged === null || left() <= 0) return', 'if (judged === null) return']] },
  { id: 'receipt-is-not-waited-for', red: inHook('writes down the tool, the call and a hash of its arguments, and says nothing'), edits: [[HOOK, '    await recorded({', '    void recorded({']] },
  { id: 'held-key-is-not-tried-again', red: inHook('tries a key file again that another program holds for a moment'), edits: [[HOOK, "?.code !== 'EBUSY' ||", "?.code !== '' ||"]] },
  { id: 'recorder-tries-the-lock-once', red: inHook('waits for its turn while another writer has the lock'), edits: [[HOOK, 'const LIMIT_MS = 2_000;', 'const LIMIT_MS = 0;']] },
  { id: 'recorder-waits-past-its-deadline', red: inHook('waits for the lock and for the key no longer than its deadline'), edits: [[HOOK, 'Math.min(LIMIT_MS, left())', 'LIMIT_MS']] },
  { id: 'recorder-stops-at-damage', red: inHook('goes on in the next record when it finds damage'), edits: [[HOOK, "onDamage: 'continue', limitMs: limitMs() }", "onDamage: 'stop', limitMs: limitMs() }"]] },
  { id: 'refusal-is-lost-with-its-receipt', red: inHook('keeps its answer when the receipt cannot be written'), edits: [[HOOK, "error.code : 'write'); }", "error.code : 'write'); return { code: 0 }; }"]] },
  { id: 'own-code-is-told-as-a-rule', red: inHook('refuses for a rule that throws'), edits: [[HOOK, 'refused(isOwnReason(reason) ?', "refused(isOwnReason(reason) && reason === '' ?"]] },
  { id: 'rules-file-is-not-named', red: inHook('answers what the rules in the file say, and names them and the file in the receipt'), edits: [[RULES, 'file === undefined ? {} : {', "file === undefined || file.sha256 !== '' ? {} : {"]] },
  { id: 'rules-of-another-file-than-the-hash', red: inHook('refuses for a file that is changed while it is loaded'), edits: [[RULES, 'if (hashNow() !== sha256) throw', "if (hashNow() === '') throw"]] },
  { id: 'rules-that-cannot-be-loaded', red: inHook('refuses for a file without rules'), edits: [[RULES, "if (rules === null) return { decision: 'DENIED', reason: 'rule_failed' };", "if (rules === null) return { decision: 'PERMITTED', reason: 'not_judged' };"]] },
  { id: 'recorders-under-different-locks', part: 'hooks', says: 'the ledger is not sound', edits: [[LOCK, '`aga-ledger-${publicKeyHex.slice(0, 32)}`', "`aga-ledger-${publicKeyHex.slice(0, 24)}${String(process.pid).padStart(8, '0')}`"]] },
  // The line at the start of a session.
  { id: 'damage-in-the-usual-line', red: inHook('says so, and where recording goes on, when a line was changed'), edits: [[HOOK, 'if (bad !== undefined) {', "if (bad !== undefined && folder === '') {"]] },
  { id: 'bad-news-can-wait', red: inHook('says so, and where recording goes on, when a line was changed'), edits: [[HOOK, 'once you have looked. ${gapsOf(folder)}`, isWell: false };', 'once you have looked. ${gapsOf(folder)}`, isWell: true };']] },
  { id: 'gaps-are-left-out-beside-damage', red: inHook('says that the ledger was not free, and tells of a mark all the same'), edits: [[HOOK, 'once you have looked. ${gapsOf(folder)}`, isWell: false };', 'once you have looked.`, isWell: false };']] },
  { id: 'goes-on-in-any-case', red: inHook('does not say where recording goes on when the damage could not be marked'), edits: [[HOOK, "const goesOn = unmarked !== undefined ? ''", "const goesOn = unmarked === null ? ''"]] },
  { id: 'next-number-after-the-current-record', red: inHook('says so, and where recording goes on, when the newest record is gone'), edits: [[RECORD, 'next: isOver ? highest + 1 : current', 'next: isOver ? current + 1 : current']] },
  { id: 'full-record-gets-one-more-line', red: inHook('is worked out from the names and the end of the current record'), edits: [[RECORD, 'isFull = end >= RECORD_BYTES;', 'isFull = end > RECORD_BYTES;']] },
  { id: 'held-mark-ends-the-look', red: inHook('is told also while another program holds a file'), edits: [[RECORD, "return codeOf(error) === 'ENOENT' ? [] : [{ number: n, damage: null, time: null }];", "if (codeOf(error) === 'ENOENT') return []; throw error;"]] },
  { id: 'mark-that-is-gone-is-told', red: inHook('is told also while another program holds a file'), edits: [[RECORD, "return codeOf(error) === 'ENOENT' ? [] : [{", "return codeOf(error) === '' ? [] : [{"]] },
  { id: 'number-after-the-last-one', red: inHook('does not say that recording goes on when no number is left'), edits: [[HOOK, 'next > HIGHEST_NUMBER ?', 'next < 0 && HIGHEST_NUMBER > 0 ?']] },
  { id: 'older-record-ends-the-check', red: inHook('tells of the current record also when an older one cannot be checked'), edits: [[RECORD, '!((isKnown || keepsError) &&', '!((isKnown || (keepsError && checks.length === 0)) &&']] },
  { id: 'unchecked-record-is-not-told', red: inHook('tells of the current record also when an older one cannot be checked'), edits: [[HOOK, "const unchecked = isCut ? ' An", "const unchecked = isCut && next === 0 ? ' An"]] },
  { id: 'calls-of-a-record-that-was-left', red: inHook('says nothing false when `new` or a call comes between the check and the look at the names'), edits: [[HOOK, 'lines = marked ? 0 : newest.lines;', 'lines = newest.lines;']] },
  { id: 'time-of-another-record', red: inHook('says nothing false when `new` or a call comes between the check and the look at the names'), edits: [[HOOK, 'last === null || current !== number ?', 'last === null || current === 0 ?']] },
  { id: 'mark-is-told-only-after-a-check', red: inHook('says that the ledger was not free, and tells of a mark all the same'), edits: [[HOOK, 'const bad = unmarked ?? marks.at(0);', 'const bad = unmarked ?? (checks.length === 0 ? undefined : marks.at(0));']] },
  { id: 'busy-start-is-not-recording', red: inHook('says that the ledger was not free, and tells of a mark all the same'), edits: [[HOOK, "error.code !== 'busy') throw error;", "error.code === 'busy') throw error;"]] },
  { id: 'nothing-new-after-a-compaction', red: inHook('says nothing after a compaction when all is well'), edits: [[HOOK, "event.source === 'compact'", "event.source === ''"]] },
  { id: 'gaps-of-all-times', red: inHook('counts the gaps of the last 24 hours'), edits: [[HOOK, '&& line >= since', '&& line !== since']] },
  { id: 'lost-seal-is-told-only-with-the-file', red: inCommands('says so too when the file cannot be written, because the next check finds a new seal'), edits: [
    [COMMANDS, '  if (check.badSeal) await warn(', '  const tellSeal = async (): Promise<void> => { if (check.badSeal) await warn('],
    [COMMANDS, 'this check could not see it.`);\n', 'this check could not see it.`); };\n'],
    [COMMANDS, '`Public key: ${record.signer.publicKeyHex}`], say, warn);\n  if (damage !== null)', '`Public key: ${record.signer.publicKeyHex}`], say, warn);\n  await tellSeal();\n  if (damage !== null)'],
  ] },
  { id: 'lost-seal-is-not-told', red: inHook('says that a seal could not be read, and whether a new one was made'), edits: [[HOOK, 'checks.filter((one) => one.badSeal)', 'checks.filter((one) => one.badSeal && one.number === 0)']] },
  { id: 'only-the-first-lost-seal-is-told', red: inHook('says that a seal could not be read, and whether a new one was made'), edits: [[HOOK, 'checks.filter((one) => one.badSeal).map(', 'checks.filter((one) => one.badSeal).slice(0, 1).map(']] },
  { id: 'wrong-reason-for-not-recording', red: inHook("says that nothing is recorded: The key is not these records'"), edits: [[HOOK, "if (code === 'key' && hasKey) return", "if (code === 'key' && !hasKey) return"]] },
  { id: 'short-name-is-not-given', red: inHook('gives the command with the short name of the ledger if it has one'), edits: [[FOLDER, 'if (folderOf(name) === folder) return name;', 'if (folderOf(name) === name) return name;']] },
  // The settings that start it, and the command.
  { id: 'entry-waits-without-rules', red: inSettings('makes the ledger and the settings with which the recorder runs beside each call'), edits: [[SETTINGS, '{ ...program, args, async: true }', '{ ...program, args }']] },
  { id: 'entry-goes-on-when-it-fails', red: inSettings('makes settings with which each call waits for the rules, and says their names'), edits: [[SETTINGS, "timeout: 10, onFailure: 'block' }", 'timeout: 10 }']] },
  { id: 'settings-are-replaced', red: inSettings('changes no settings that are there, and prints what to add'), edits: [[SETTINGS, "openSync(path, 'wx')", "openSync(path, 'w')"]] },
  { id: 'half-of-the-settings-stays', red: inSettings('leaves no half of the settings when the disk is full'), edits: [[SETTINGS, 'if (!isWhole) rmSync', "if (!isWhole && path === '') rmSync"]] },
  { id: 'entry-has-the-real-path', red: inRecorder('is started by the path that stays when the package is updated'), edits: [[SETTINGS, '? resolve(process.argv[1]) : own', '? resolve(own) : own']] },
  { id: 'init-does-not-try-the-rules', red: inSettings('makes nothing when the file with the rules is not there'), edits: [[COMMANDS, 'if (loaded?.rules === null) {', "if (loaded?.rules === null && folder === '') {"]] },
  { id: 'init-waits-for-ever', red: inSettings('makes nothing when the file with the rules never ends'), edits: [[COMMANDS, 'await within(loadRules(rulesFile), DEADLINE_MS) ?? tooLong;', '(await loadRules(rulesFile)) ?? tooLong;'], [COMMANDS, 'DEADLINE_MS, within, type Answer', 'DEADLINE_MS, type Answer']] },
  { id: 'place-of-the-settings-is-not-said', red: inSettings('says on Linux, and only there, where the settings have to stand'), edits: [[COMMANDS, "if (process.platform === 'linux') {", "if (process.platform === 'linux' && isNew) {"]] },
  { id: 'init-hook-only-for-a-new-ledger', red: inSettings('gives the settings for a ledger that is there, and changes nothing in it'), edits: [[COMMANDS, 'const isThere = hook && existsSync(folder);', 'const isThere = !hook && existsSync(folder);']] },
  { id: 'rules-are-looked-for-from-here', red: inSettings('lets no call through when it was not told which ledger or which rules'), edits: [[COMMANDS, "if (command === 'hook' && rules !== undefined && !isAbsolute(rules)) throw", "if (command === '' && rules !== undefined && !isAbsolute(rules)) throw"]] },
  { id: 'wrong-use-lets-the-call-go-on', red: inSettings('lets no call through when it was not told which ledger or which rules'), edits: [[COMMANDS, 'given = { code: 2, err:', 'given = { code: 0, err:']] },
  { id: 'answer-is-lost-with-its-output', red: inSettings('refuses also when nobody reads why'), edits: [[COMMANDS, 'catch { /* the exit code is the answer */ }', 'finally { /* the exit code is the answer */ }']] },
  { id: 'rule-prints-into-the-answer', red: inRecorder('gives the runtime nothing that a rule prints'), edits: [[CLI, "Object.defineProperty(process, 'stdout', { value: process.stderr });", 'void 0;']] },
  { id: 'rules-that-end-the-recorder-let-the-call-through', red: inRecorder('refuses when the rules end the recorder before it has answered: a rule, with 0'), edits: [[CLI, 'process.exitCode = answered ?? 2;', 'process.exitCode = answered ?? process.exitCode;']] },
  { id: 'rules-overrule-the-answer', red: inRecorder('keeps its answer when the rules end the recorder afterwards'), edits: [[CLI, 'process.exitCode = answered ?? 2;', 'if (answered === undefined) process.exitCode = 2;']] },
  { id: 'recorder-does-not-end', red: inRecorder('ends although a rules file has left something running'), edits: [[CLI, 'setTimeout(() => { process.exit(); }, 100).unref();\n', '']] },

  { id: 'one-more-import', red: { file: 'tests/ledger/imports.test.ts', name: 'imports nothing else' }, edits: [[RECORD,
    "import { merkleProofs, merkleRoot } from '../sep/merkle.js';\n", "import { merkleProofs, merkleRoot } from '../sep/merkle.js';\nimport '../sep/profiles.js';\n"]] },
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
  const only = red ? [red.file, '-t', red.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')] : ['tests/ledger', 'tests/sep/reserved-name.test.ts', 'tests/sep/emit-guard.test.ts', 'tests/sep/gateway-key.test.ts', 'tests/proxy/reason-codes.test.ts'];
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
    if (red.isBuilt) build();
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
if (execFileSync('git', ['status', '--porcelain', '--', 'src/ledger', 'src/sep', 'src/proxy'], { cwd: ROOT, encoding: 'utf8' }) !== '') {
  console.error('src/ledger/, src/sep/ or src/proxy/ has changes that are not committed.');
  process.exit(2);
}

const folder = mkdtempSync(join(tmpdir(), 'aga-ledger-controls-'));
let failed = 0, count = 0;
const originals = new Map([LOCK, RECORD, ARGUMENTS, RULES, INDEX, RECEIPT, GATEWAY, CHECKPOINT, KEY, PROXY, FOLDER, INIT, COMMANDS, CLI, HOOK, SETTINGS].map((file) => [file, readFileSync(join(ROOT, file), 'utf8')]));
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
