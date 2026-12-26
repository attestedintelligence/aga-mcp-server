/**
 * A record that processes share: one file of signed receipts, one receipt a line, each linked to the line before it by
 * hash. All writers take the same steps under the lock (lock.ts), so the chain goes on over restarts, through several
 * processes and after a writer that was killed. A full check reads a whole record without holding the lock, and seals
 * what it found sound with the format's signed checkpoint.
 *
 *   000007.jsonl       record 7. The highest number is the current record
 *   000007.seal.json   a checkpoint over the first lines of record 7
 *   000006.damaged     when and where record 6 stopped holding; 000006.seen once a person has been shown it
 */
import { createHash } from 'node:crypto';
import {
  closeSync, fstatSync, fsyncSync, ftruncateSync, openSync, readdirSync, readSync, renameSync, writeSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { setImmediate as nextTurn } from 'node:timers/promises';
import { canonicalize } from '../sep/canonical.js';
import { buildCheckpoint, SEP_CHECKPOINT_FIELDS, type SignedCheckpoint } from '../sep/checkpoint.js';
import { verifyHex, type SepSigner } from '../sep/crypto.js';
import { merkleRoot } from '../sep/merkle.js';
import {
  buildReceipt, RECEIPT_MEMBER_TYPES, SEP_ALGORITHM, SEP_RECEIPT_FIELDS, type Decision, type SepReceipt,
} from '../sep/receipt.js';
import { LedgerError } from './error.js';
import { HeldByAnother, lockName, underLock } from './lock.js';

/** What a call reads of the end of a record. Five lines of the greatest length fit. */
const TAIL_BYTES = 8192;
/** The greatest length of a line, its line feed included. What is longer was not written by a ledger. */
const LINE_BYTES = 1400;
/** A record of this size gets no further line. The next line begins the next record. */
const RECORD_BYTES = 8_000_000;
/** When the clock goes back by no more than this, the last time is used again. */
const STEP_BACK_MS = 60_000;
/** So many missing records are marked by one check. The next check goes on. */
const MISSING_AT_ONCE = 100;
const HIGHEST_NUMBER = 999_999_999;
const LF = 0x0a;

export interface SharedRecord {
  /** The full path of the ledger's folder. */
  folder: string;
  signer: SepSigner;
  /** On damage a writer stops until a person has seen it, or goes on in the next record. */
  onDamage: 'stop' | 'continue';
  /** How long one wait for the lock may take. */
  limitMs: number;
}

/** What the caller decides about a receipt. Its place in the chain, its time and its signature are given here. */
export interface Entry {
  receipt_id: string;
  request_id: string | null;
  method: string;
  tool_name: string;
  decision: Decision;
  reason: string;
  policy_reference: string;
  arguments_hash: string;
}

/** Of one line, in the order in which they are looked for; then of a record beside its seal; then of a record that is gone. */
export type Fault =
  | 'not_canonical' | 'members' | 'gateway_id' | 'signature' | 'link' | 'time' | 'repeated_id'
  | 'missing_lines' | 'seal'
  | 'missing';

/** `line` is the first line that fails, or for `missing_lines` the first that is gone. */
export interface Damage { fault: Fault; line?: number }

const gatewayId = (n: number): string => `aga-ledger/1/${n}`;
const digits = (n: number): string => String(n).padStart(6, '0');
const fileOf = (folder: string, n: number, kind: string): string => join(folder, `${digits(n)}.${kind}`);
const sha256 = (bytes: Buffer): string => createHash('sha256').update(bytes).digest('hex');

// ── Files ────────────────────────────────────────────────────────────────────────────────────────

const codeOf = (error: unknown): string => String((error as NodeJS.ErrnoException | undefined)?.code ?? '');

/** On Windows another program can hold a file. On Linux the same codes mean that this user may not have it. */
const isHeld = (error: unknown): boolean => process.platform === 'win32' && ['EBUSY', 'EPERM', 'EACCES'].includes(codeOf(error));

function open(path: string, flags: string): number {
  try { return openSync(path, flags, 0o600); } catch (error) {
    if (isHeld(error)) throw new HeldByAnother(`another program holds ${path}`, { cause: error });
    throw error;
  }
}

/** What had to reach the disk was flushed before, so an error here loses nothing, and it must not hide another one. */
function close(fd: number): void {
  try { closeSync(fd); } catch { /* nothing is lost */ }
}

function withFile<T>(path: string, flags: string, use: (fd: number) => T): T {
  const fd = open(path, flags);
  try { return use(fd); } finally { close(fd); }
}

function readAt(fd: number, from: number, to: number): Buffer {
  const bytes = Buffer.alloc(to - from);
  for (let done = 0; done < bytes.length;) {
    const read = readSync(fd, bytes, done, bytes.length - done, from + done);
    if (read === 0) throw new LedgerError('write', 'A record became shorter while it was read.');
    done += read;
  }
  return bytes;
}

/** A write can take fewer bytes than it was given, and say so only by its result. */
function writeAll(fd: number, bytes: Buffer): void {
  for (let done = 0; done < bytes.length;) {
    const written = writeSync(fd, bytes, done);
    if (written <= 0) throw new LedgerError('write', 'The disk took no more bytes.');
    done += written;
  }
}

/** Makes a new name in the folder outlive a power loss. On Windows the flush of the file itself is relied on. */
function flushFolder(folder: string): void {
  if (process.platform !== 'win32') withFile(folder, 'r', fsyncSync);
}

interface Names {
  records: Set<number>;
  seals: Set<number>;
  /** Records with a damage mark, and those of them whose mark no person has been shown. */
  marked: Set<number>;
  unseen: Set<number>;
  /** The highest record, and the highest number that any file carries. */
  current: number;
  highest: number;
}

function namesIn(folder: string): Names {
  const names: Names = { records: new Set(), seals: new Set(), marked: new Set(), unseen: new Set(), current: 0, highest: 0 };
  let files: string[] = [];
  try { files = readdirSync(folder); } catch (error) {
    if (!['ENOENT', 'ENOTDIR'].includes(codeOf(error))) throw error;
  }
  for (const file of files) {
    const match = /^([0-9]{6,9})\.(jsonl|seal\.json|damaged|seen)$/.exec(file);
    if (match === null) continue;
    const n = Number(match[1]);
    if (n === 0 || match[1] !== digits(n)) continue;
    names.highest = Math.max(names.highest, n);
    if (match[2] === 'jsonl') { names.records.add(n); names.current = Math.max(names.current, n); }
    if (match[2] === 'seal.json') names.seals.add(n);
    if (match[2] === 'damaged') names.unseen.add(n);
    if (match[2] === 'damaged' || match[2] === 'seen') names.marked.add(n);
  }
  // Writers never begin the first record. A folder without one has lost it.
  if (names.current === 0) throw new LedgerError('damaged', `There is no record in ${folder}.`);
  return names;
}

// ── Lines ────────────────────────────────────────────────────────────────────────────────────────

/** What the next line links to, and the time that it may not precede. */
interface Place { hash: string; time: string }
const START: Place = { hash: '', time: '' };

/** The lines of bytes that end with a line feed, each without it. */
function linesOf(bytes: Buffer): Buffer[] {
  const lines: Buffer[] = [];
  for (let from = 0, to = bytes.indexOf(LF); to !== -1; from = to + 1, to = bytes.indexOf(LF, from)) lines.push(bytes.subarray(from, to));
  return lines;
}

/** Where the last whole line ends, and the whole lines in the 8 KiB before that point, which begin at `from`. */
interface End { size: number; end: number; from: number; lines: Buffer[] }

function endOf(fd: number): End {
  const { size } = fstatSync(fd);
  let end = 0;
  for (let to = size; to > 0 && end === 0; to -= TAIL_BYTES) {
    const from = Math.max(0, to - TAIL_BYTES);
    const at = readAt(fd, from, to).lastIndexOf(LF);
    if (at !== -1) end = from + at + 1;
  }
  const start = Math.max(0, end - TAIL_BYTES);
  const bytes = readAt(fd, start, end);
  // Away from the beginning of the file the first piece is the rest of a line.
  const skip = start === 0 ? 0 : bytes.indexOf(LF) + 1;
  return { size, end, from: start + skip, lines: linesOf(bytes.subarray(skip)) };
}

function isReceipt(value: unknown): value is SepReceipt {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const members = value as Record<string, unknown>;
  return Object.keys(members).length === SEP_RECEIPT_FIELDS.length
    && SEP_RECEIPT_FIELDS.every((name) => Object.hasOwn(members, name) && RECEIPT_MEMBER_TYPES[name](members[name]))
    && members.algorithm === SEP_ALGORITHM;
}

/** Whether the signature holds under the key that the receipt itself names. */
const isSigned = ({ signature, ...body }: SepReceipt): boolean => verifyHex(body.public_key, canonicalize(body), signature);

/** The one form that the format allows, so that comparing two times as text compares the times. */
function isTime(text: string): boolean {
  const time = new Date(text);
  return text.length === 24 && !Number.isNaN(time.getTime()) && time.toISOString() === text;
}

/**
 * Judges lines of record `n` one after the other. `before` is null if the line before the first was not read. The answer
 * is the receipt or its first fault, always looked for in the same order, so that two checks name the same one.
 */
function judge(n: number, publicKey: string, before: Place | null): (line: Buffer, checkSignature: boolean) => SepReceipt | Fault {
  const ids = new Set<string>();
  return (line, checkSignature) => {
    if (line.length >= LINE_BYTES) return 'not_canonical';
    let receipt: unknown;
    try {
      receipt = JSON.parse(line.toString('utf8'));
      // Equal bytes also rule out a repeated member, a byte that is not UTF-8 and any space.
      if (!Buffer.from(canonicalize(receipt), 'utf8').equals(line)) return 'not_canonical';
    } catch { return 'not_canonical'; }
    if (!isReceipt(receipt)) return 'members';
    if (receipt.gateway_id !== gatewayId(n)) return 'gateway_id';
    if (receipt.public_key !== publicKey || (checkSignature && !isSigned(receipt))) return 'signature';
    if (before !== null && receipt.previous_receipt_hash !== before.hash) return 'link';
    if (!isTime(receipt.timestamp) || (before !== null && receipt.timestamp < before.time)) return 'time';
    if (ids.has(receipt.receipt_id)) return 'repeated_id';
    ids.add(receipt.receipt_id);
    before = { hash: sha256(line), time: receipt.timestamp };
    return receipt;
  };
}

/** The key that a line is signed with, or null if its signature does not hold. */
function signerOf(line: Buffer): string | null {
  try {
    const receipt: unknown = JSON.parse(line.toString('utf8'));
    return isReceipt(receipt) && isSigned(receipt) ? receipt.public_key : null;
  } catch { return null; }
}

/**
 * Compares our key with the newest record whose end holds a signed line, before anything is cut, marked or made. With the
 * key of another ledger every line would look changed, and a new record would lock the right key out.
 */
function lookAtKey(folder: string, names: Names, publicKey: string): void {
  for (const n of [...names.records].sort((a, b) => b - a)) {
    let foreign = false;
    for (const line of withFile(fileOf(folder, n, 'jsonl'), 'r', endOf).lines.reverse()) {
      const signer = signerOf(line);
      if (signer === publicKey) return;
      if (signer !== null) foreign = true;
    }
    if (foreign) throw new LedgerError('key', 'The key is not the one that signed these records.');
  }
}

// ── Damage ───────────────────────────────────────────────────────────────────────────────────────

const damaged = (n: number, { fault, line }: Damage): LedgerError =>
  new LedgerError('damaged', `Record ${n} is damaged${line === undefined ? '' : ` at line ${line}`} (${fault}).`);

/**
 * Leaves the mark that record `n` is damaged, and says whether it is there. The file's name is the mark, so it holds even
 * if the line in it cannot be written. It is tried once: the damage is certain, and waiting would only delay the answer.
 */
function mark(folder: string, n: number, { fault, line }: Damage): boolean {
  let fd: number;
  try { fd = openSync(fileOf(folder, n, 'damaged'), 'wx', 0o600); } catch (error) { return codeOf(error) === 'EEXIST'; }
  try {
    writeAll(fd, Buffer.from(`${canonicalize({ fault, line: line ?? null, time: new Date().toISOString() })}\n`));
    fsyncSync(fd);
  } catch { /* the name stands */ } finally { close(fd); }
  try { flushFolder(folder); } catch { /* the name stands */ }
  return true;
}

/** Marks what a writer has found. It returns only for a writer that goes on, and only if the mark is there. */
function foundByWriter({ folder, onDamage }: SharedRecord, n: number, damage: Damage): void {
  if (!mark(folder, n, damage) || onDamage === 'stop') throw damaged(n, damage);
}

// ── One line more ────────────────────────────────────────────────────────────────────────────────

/** Where the next line goes: into which record, at which length of its file, behind which line. */
interface Target { n: number; length: number; place: Place }

/** Whether what follows the last line feed is more than a writer that died can have left there. */
const isTailTooLong = ({ size, end }: End): boolean => size - end >= LINE_BYTES;

function lineFeeds(bytes: Buffer): number {
  let count = 0;
  for (let at = bytes.indexOf(LF); at !== -1; at = bytes.indexOf(LF, at + 1)) count += 1;
  return count;
}

/** What a call can say about record `n` from its end: the place of the last line, or the first line that fails. */
function lookAtEnd(fd: number, read: End, n: number, publicKey: string): Place | Damage {
  const { end, from, lines } = read;
  const before = from === 0 ? START : null;
  const quick = judge(n, publicKey, before);
  const found = lines.map((line, i) => quick(line, i === lines.length - 1));
  const last = found.at(-1);
  if (!isTailTooLong(read) && last !== undefined && typeof last !== 'string' && found.every((one) => typeof one !== 'string')) {
    return { hash: sha256(lines[lines.length - 1]), time: last.timestamp };
  }
  // Only now every signature, so that the first line that fails is named and not one that follows from it.
  const slow = judge(n, publicKey, before);
  let at = from;
  for (const line of lines) {
    const fault = slow(line, true);
    if (typeof fault === 'string') return { fault, line: 1 + lineFeeds(readAt(fd, 0, at)) };
    at += line.length + 1;
  }
  // Longer than any line that a ledger writes is what follows the last line, or the last line itself if none was whole in
  // the 8 KiB before its end.
  return { fault: 'not_canonical', line: 1 + lineFeeds(readAt(fd, 0, lines.length === 0 && end > 0 ? end - 1 : end)) };
}

/** Looks at the end of the current record. Null says that the next line belongs into the next record. */
function inCurrent(record: SharedRecord, names: Names, now: number): Target | null {
  const { folder, signer } = record;
  const n = names.current;
  return withFile(fileOf(folder, n, 'jsonl'), 'r+', (fd) => {
    const end = endOf(fd);
    // A writer that died has left a part of a line. Anything longer stays as it is and is damage.
    const isTooLong = isTailTooLong(end);
    if (end.end < end.size && !isTooLong) ftruncateSync(fd, end.end);
    if (end.end === 0 && !isTooLong) {
      if (names.seals.has(n)) { foundByWriter(record, n, { fault: 'missing_lines', line: 1 }); return null; }
      // Whoever made the file may have died before its name was flushed.
      flushFolder(folder);
      if (n === 1) flushFolder(dirname(folder));
      return { n, length: 0, place: START };
    }
    const found = lookAtEnd(fd, end, n, signer.publicKeyHex);
    if ('fault' in found) { foundByWriter(record, n, found); return null; }
    if (end.end >= RECORD_BYTES || Date.parse(found.time) - now > STEP_BACK_MS) return null;
    return { n, length: end.end, place: found };
  });
}

function beginRecord(folder: string, n: number): void {
  if (n > HIGHEST_NUMBER) throw new LedgerError('damaged', `No number is left for a record after ${HIGHEST_NUMBER}.`);
  close(open(fileOf(folder, n, 'jsonl'), 'wx'));
  flushFolder(folder);
}

/** Puts the line on disk. If that fails, the file is cut back to where it was. */
function append(path: string, length: number, line: Buffer): void {
  withFile(path, 'a', (fd) => {
    try {
      writeAll(fd, line);
      fsyncSync(fd);
    } catch (error) {
      // Not through `fd`: on Windows a handle that appends cannot cut. If this fails too, the next writer cuts a part of a
      // line, but a whole line stays, for a call that did not run.
      try { withFile(path, 'r+', (whole) => { ftruncateSync(whole, length); }); } catch { /* the first error is told */ }
      throw error;
    }
  });
}

/** Everything that a call does under the lock, in one turn. */
function writeLine(record: SharedRecord, entry: Entry): void {
  const { folder, signer } = record;
  const names = namesIn(folder);
  lookAtKey(folder, names, signer.publicKeyHex);
  // A seal or a mark without its record: the newest record is gone.
  const lost = names.highest > names.current;
  if (lost && !names.marked.has(names.highest)) foundByWriter(record, names.highest, { fault: 'missing' });
  if (record.onDamage === 'stop' && names.unseen.size > 0) {
    throw new LedgerError('damaged', `Record ${Math.min(...names.unseen)} is damaged, and its mark has not been seen.`);
  }
  const now = Date.now();
  const here = lost || names.marked.has(names.current) ? null : inCurrent(record, names, now);
  const target = here ?? { n: names.highest + 1, length: 0, place: START };
  const time = new Date(now).toISOString();
  const receipt = buildReceipt({
    receipt_id: entry.receipt_id,
    timestamp: time < target.place.time ? target.place.time : time,
    request_id: entry.request_id,
    method: entry.method,
    tool_name: entry.tool_name,
    decision: entry.decision,
    reason: entry.reason,
    policy_reference: entry.policy_reference,
    argumentsHash: entry.arguments_hash,
    previous_receipt_hash: target.place.hash,
    gateway_id: gatewayId(target.n),
  }, signer);
  const line = Buffer.from(`${canonicalize(receipt)}\n`, 'utf8');
  if (line.length > LINE_BYTES) throw new RangeError(`A line of ${line.length} bytes is longer than ${LINE_BYTES}.`);
  if (here === null) beginRecord(folder, target.n);
  append(fileOf(folder, target.n, 'jsonl'), target.length, line);
}

/** Runs `body` and turns what the system refuses into an answer of the ledger. */
function answering<T>(body: () => T): T {
  try { return body(); } catch (error) {
    if (error instanceof LedgerError || error instanceof HeldByAnother || codeOf(error) === '') throw error;
    throw new LedgerError('write', `The ledger's files cannot be used: ${(error as Error).message}`, { cause: error });
  }
}

/** One hold of the lock. */
async function hold<T>({ signer, limitMs }: SharedRecord, body: () => T): Promise<T> {
  return underLock(lockName(signer.publicKeyHex), limitMs, () => answering(body));
}

/** The calls of one process wait for each other, so that they do not compete for the name. */
const queues = new Map<string, Promise<unknown>>();

function inTurn<T>(key: string, task: () => Promise<T>): Promise<T> {
  const mine = (queues.get(key) ?? Promise.resolve()).then(task);
  const ended = mine.catch(() => undefined);
  queues.set(key, ended);
  void ended.then(() => { if (queues.get(key) === ended) queues.delete(key); });
  return mine;
}

/**
 * Records one decision and then, if it is PERMITTED, runs the call. The line is flushed to disk before `run` begins. If it
 * cannot be written the answer is a LedgerError, or for an entry that no line can hold another error, and `run` is not
 * called.
 */
export async function recorded<T>(record: SharedRecord, entry: Entry, run: (receiptId: string) => T | Promise<T>): Promise<T | undefined> {
  await inTurn(record.signer.publicKeyHex, () => hold(record, () => writeLine(record, entry)));
  return entry.decision === 'PERMITTED' ? run(entry.receipt_id) : undefined;
}

// ── A full check ─────────────────────────────────────────────────────────────────────────────────

export interface RecordCheck {
  number: number;
  /** The lines that hold: all of them, or those before the damage. */
  lines: number;
  damage: Damage | null;
  /** The record has a damage mark. If `damage` is null it had one before, and was not checked again. */
  marked: boolean;
  /** A file has the seal's name and could not be read as a seal of this record, perhaps because another program holds it. */
  badSeal: boolean;
  /** The seal on disk covers every line that was read. */
  sealed: boolean;
}

/** The record's seal, or null if there is no file or none that our key signed for this record. */
function readSeal(folder: string, n: number, publicKey: string): SignedCheckpoint | null {
  let text: string;
  try { text = withFile(fileOf(folder, n, 'seal.json'), 'r', (fd) => readAt(fd, 0, fstatSync(fd).size)).toString('utf8'); } catch (error) {
    if (codeOf(error) === 'ENOENT') return null;
    throw error;
  }
  try {
    const seal: SignedCheckpoint = JSON.parse(text);
    const { signature, ...body } = seal;
    const isWhole = Object.keys(seal).length === SEP_CHECKPOINT_FIELDS.length
      && SEP_CHECKPOINT_FIELDS.every((name) => Object.hasOwn(seal, name))
      && body.algorithm === SEP_ALGORITHM && body.gateway_id === gatewayId(n)
      && Number.isSafeInteger(body.leaf_count) && body.leaf_count > 0;
    return isWhole && verifyHex(publicKey, canonicalize(body), signature) ? seal : null;
  } catch { return null; }
}

/** Puts a seal in place of an older one. A seal that covers as many lines or more stays, and so does one that cannot be read. */
function putSeal(folder: string, n: number, publicKey: string, seal: SignedCheckpoint): void {
  const there = readSeal(folder, n, publicKey);
  if (there !== null && there.leaf_count >= seal.leaf_count) return;
  const temporary = fileOf(folder, n, 'seal.tmp');
  withFile(temporary, 'w', (fd) => {
    writeAll(fd, Buffer.from(`${canonicalize(seal)}\n`, 'utf8'));
    fsyncSync(fd);
  });
  // Tried again from the top, because another check may have used the temporary file in between.
  try { renameSync(temporary, fileOf(folder, n, 'seal.json')); } catch (error) {
    throw new HeldByAnother(`another program holds the seal of record ${n}`, { cause: error });
  }
  flushFolder(folder);
}

/** A hold whose failure changes nothing about what the check has found. False if it failed. */
async function tryTo<T>(record: SharedRecord, body: () => T): Promise<T | false> {
  try { return await hold(record, body); } catch (error) {
    if (error instanceof LedgerError) return false;
    throw error;
  }
}

/** Marks what a check has found, unless somebody has done it by now, or a record that was missing is there after all. */
const markFound = (record: SharedRecord, n: number, damage: Damage): Promise<boolean | 'there'> =>
  tryTo(record, () => {
    const names = namesIn(record.folder);
    if (names.marked.has(n)) return true;
    // It was missing in a list that was read without the lock, some time ago.
    if (damage.fault === 'missing' && names.records.has(n)) return 'there';
    return mark(record.folder, n, damage);
  });

/** Checks record `n`, or the current one, line by line, and leaves a mark or a seal. */
async function checkRecord(record: SharedRecord, n?: number): Promise<RecordCheck> {
  const { folder, signer } = record;
  const publicKey = signer.publicKeyHex;
  // The seal is read in the same hold as the length. A later one could cover lines that this check has not read.
  const found = await hold(record, () => {
    const names = namesIn(folder);
    lookAtKey(folder, names, publicKey);
    const number = n ?? names.current;
    if (names.marked.has(number)) return { number, bytes: null, hasSeal: false, seal: null, isUnread: false };
    const fd = open(fileOf(folder, number, 'jsonl'), 'r+');
    try {
      const end = endOf(fd);
      const isTooLong = isTailTooLong(end);
      if (end.end < end.size && !isTooLong) ftruncateSync(fd, end.end);
      fsyncSync(fd);
      let seal: SignedCheckpoint | null = null, isUnread = false;
      // A seal that cannot be read counts as none for this check. It may be the only trace of damage, so it stays.
      try { seal = readSeal(folder, number, publicKey); } catch { isUnread = true; }
      return { number, bytes: { fd, end: end.end, isTooLong }, hasSeal: names.seals.has(number), seal, isUnread };
    } catch (error) { close(fd); throw error; }
  });
  const { number, bytes, hasSeal, seal, isUnread } = found;
  if (bytes === null) return { number, lines: 0, damage: null, marked: true, badSeal: false, sealed: false };

  // Without the lock from here on: bytes before `end` no longer change.
  let lines: Buffer[];
  try { lines = linesOf(answering(() => readAt(bytes.fd, 0, bytes.end))); } finally { close(bytes.fd); }
  // A record of full size can take seconds when no seal covers it. In between, this process's own events get a turn.
  await nextTurn();
  const leaves = lines.map(sha256);
  const count = seal?.leaf_count ?? 0;
  const fits = seal !== null && count <= lines.length
    && seal.head_leaf_hash === leaves[count - 1] && seal.merkle_root === merkleRoot(leaves.slice(0, count));
  const judged = judge(number, publicKey, START);
  const receipts: SepReceipt[] = [];
  let damage: Damage | null = null;
  for (const [i, line] of lines.entries()) {
    if (i % 100 === 99) await nextTurn();
    // The seal has shown that these are the bytes whose signatures were checked when it was made.
    const receipt = judged(line, !(fits && i < count));
    if (typeof receipt === 'string') { damage = { fault: receipt, line: i + 1 }; break; }
    receipts.push(receipt);
  }
  if (damage === null && bytes.isTooLong) damage = { fault: 'not_canonical', line: lines.length + 1 };
  if (damage === null && (count > lines.length || (hasSeal && lines.length === 0))) damage = { fault: 'missing_lines', line: lines.length + 1 };
  if (damage === null && seal !== null && !fits) damage = { fault: 'seal' };

  const check: RecordCheck = {
    number, lines: receipts.length, damage, marked: false, badSeal: hasSeal && seal === null,
    sealed: damage === null && fits && count === lines.length,
  };
  if (damage !== null) {
    check.marked = await markFound(record, number, damage) === true;
  } else if (lines.length > 0 && !check.sealed && !isUnread) {
    await nextTurn();
    const next = buildCheckpoint(receipts, gatewayId(number), new Date().toISOString(), signer);
    check.sealed = await tryTo(record, () => { putSeal(folder, number, publicKey, next); return true; });
  }
  return check;
}

/** Whether a record that gets no more lines was checked to its end: its seal reaches its last line, or it has neither. */
function isFinished({ folder, signer }: SharedRecord, n: number, hasSeal: boolean): boolean {
  try {
    const { size, end, lines } = withFile(fileOf(folder, n, 'jsonl'), 'r', endOf);
    if (size === 0) return !hasSeal;
    const last = lines.at(-1);
    return size === end && last !== undefined && readSeal(folder, n, signer.publicKeyHex)?.head_leaf_hash === sha256(last);
  } catch { return false; }
}

/** Adds to `checks` every number up to the highest that has no record, and every older record not sealed to its end. */
async function checkOthers(record: SharedRecord, checks: RecordCheck[]): Promise<void> {
  const [current] = checks;
  const names = answering(() => namesIn(record.folder));
  let missing = 0;
  for (let n = 1; n <= names.highest && missing < MISSING_AT_ONCE; n++) {
    // Where a mark could not be left, the rest waits for the next check: each more could cost the whole limit again.
    const last = checks[checks.length - 1];
    if (last.damage !== null && !last.marked) return;
    if (n === current.number || names.marked.has(n)) continue;
    await nextTurn();
    if (!names.records.has(n)) {
      missing += 1;
      // One hold for each, so that many of them do not keep a writer waiting.
      const damage: Damage = { fault: 'missing' };
      const marked = await markFound(record, n, damage);
      if (marked !== 'there') checks.push({ number: n, lines: 0, damage, marked, badSeal: false, sealed: false });
    } else if (n < names.current && !isFinished(record, n, names.seals.has(n))) {
      checks.push(await checkRecord(record, n));
    }
  }
}

/** The full check of a ledger. `unseen` names the records whose damage mark no person has been shown. */
export async function checkLedger(record: SharedRecord): Promise<{ checks: RecordCheck[]; unseen: number[] }> {
  const checks = [await checkRecord(record)];
  let unseen: number[] = [];
  let stopped: unknown;
  try { await checkOthers(record, checks); } catch (error) { stopped = error; }
  try { unseen = [...answering(() => namesIn(record.folder)).unseen].sort((a, b) => a - b); } catch (error) { stopped ??= error; }
  // Damage that is known by now is told, whatever stopped the check after that.
  const isKnown = unseen.length > 0 || checks.some((one) => one.damage !== null);
  if (stopped !== undefined && !(isKnown && stopped instanceof LedgerError)) throw stopped;
  return { checks, unseen };
}
