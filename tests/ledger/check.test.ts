/** A full check: what it finds, what it leaves on disk, and that it holds nobody up. */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { lockName, tryName } from '../../src/ledger/lock.js';
import { checkLedger, recorded, type Damage, type RecordCheck, type SharedRecord } from '../../src/ledger/record.js';
import { buildCheckpoint } from '../../src/sep/checkpoint.js';
import { generateSigner, verifyHex } from '../../src/sep/crypto.js';
import { disk, refusal } from './disk.js';
import { entry, resigned, slowCheck, TestLedger } from './ledger.js';

vi.mock('node:fs', async (importOriginal) => (await import('./disk.js')).wrap(await importOriginal<typeof import('node:fs')>()));
/** Writes into the list of calls when the lock is free again. */
vi.mock('../../src/ledger/lock.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../src/ledger/lock.js')>();
  const underLock = <T>(name: string, limitMs: number, body: () => T): Promise<T> =>
    real.underLock(name, limitMs, () => { try { return body(); } finally { disk.calls.push('free'); } });
  return { ...real, underLock };
});
vi.mock('../../src/sep/crypto.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../src/sep/crypto.js')>();
  return { ...real, verifyHex: vi.fn(real.verifyHex) };
});
beforeEach(() => { disk.reset(); });

const put = async (ledger: TestLedger, count = 1, onDamage: SharedRecord['onDamage'] = 'stop'): Promise<void> => {
  for (let i = 0; i < count; i++) await recorded(ledger.shared(onDamage), entry(), () => undefined);
};
const check = async (ledger: TestLedger, limitMs?: number): Promise<RecordCheck> => (await checkLedger(ledger.shared('stop', limitMs))).checks[0];
const sound = (lines: number, number = 1): RecordCheck => ({ number, lines, damage: null, marked: false, badSeal: false, sealed: true });
const rewrite = (ledger: TestLedger, lines: string[]): void => ledger.write(1, lines.map((line) => `${line}\n`).join(''));
/** Two records with three lines each. The first got no last seal. */
const two = async (): Promise<TestLedger> => {
  const ledger = new TestLedger();
  await put(ledger, 3);
  ledger.write(2, '');
  await put(ledger, 3);
  return ledger;
};

describe('a sound record', () => {
  it('is sealed, and the next check reads only the signatures that came later', async () => {
    const ledger = new TestLedger();
    await put(ledger, 12);
    expect(await check(ledger)).toEqual(sound(12));
    expect(ledger.seal(1)).toMatchObject({ gateway_id: 'aga-ledger/1/1', leaf_count: 12 });
    expect(slowCheck(ledger, 1)).toBeNull();
    const seal = ledger.read(1, 'seal.json');
    await put(ledger, 3);
    vi.mocked(verifyHex).mockClear();
    expect(await check(ledger)).toEqual(sound(15));
    // The key's look at the last line, the seal once in each hold, and three lines.
    expect(verifyHex).toHaveBeenCalledTimes(1 + 2 + 3);
    expect(ledger.seal(1).leaf_count).toBe(15);
    expect(ledger.read(1, 'seal.json')).not.toBe(seal);
    vi.mocked(verifyHex).mockClear();
    expect(await check(ledger)).toEqual(sound(15));
    expect(verifyHex).toHaveBeenCalledTimes(1 + 1);
  });

  it('may be empty, and then nothing is written', async () => {
    const ledger = new TestLedger();
    expect(await check(ledger)).toEqual({ ...sound(0), sealed: false });
    expect(ledger.names()).toEqual(['000001.jsonl']);
  });

  it('loses the part of a line that a dead writer left', async () => {
    const ledger = new TestLedger();
    await put(ledger, 2);
    const whole = ledger.read(1);
    ledger.write(1, `${whole}{"algorithm":"Ed`);
    expect(await check(ledger)).toEqual(sound(2));
    expect(ledger.read(1)).toBe(whole);
  });

  it('is damaged when more stands behind its last line than a dead writer can have left, and none of it is cut', async () => {
    const ledger = new TestLedger();
    await put(ledger, 2);
    const whole = ledger.read(1);
    for (const [text, line] of [[whole, 3], [`${whole}x\n`, 3], ['', 1]] as const) {
      ledger.write(1, text + '\0'.repeat(1_400));
      expect(await check(ledger)).toMatchObject({ lines: line - 1, damage: { fault: 'not_canonical', line }, marked: true, sealed: false });
      expect(ledger.read(1)).toBe(text + '\0'.repeat(1_400));
      ledger.remove(1, 'damaged');
    }
    ledger.write(1, whole + '\0'.repeat(1_399));
    expect(await check(ledger)).toEqual(sound(2));
    expect(ledger.read(1)).toBe(whole);
  });

  it('is damaged by a byte that is not UTF-8', async () => {
    const ledger = new TestLedger();
    await put(ledger, 3);
    const bytes = Buffer.from(ledger.read(1));
    bytes[bytes.lastIndexOf('read_file')] = 0xff;
    ledger.write(1, bytes);
    expect(await check(ledger)).toMatchObject({ lines: 2, damage: { fault: 'not_canonical', line: 3 }, marked: true });
  });

  it('is flushed before it is sealed, and the seal before it gets its name', async () => {
    const ledger = new TestLedger();
    await put(ledger, 2);
    disk.reset();
    await check(ledger);
    // The lock is held twice, and the second time for the seal.
    const calls = disk.calls.filter((call) => /^((write|flush|rename) |free$)/.test(call));
    expect(calls).toEqual([
      'flush 000001.jsonl', 'free',
      'write 000001.seal.tmp', 'flush 000001.seal.tmp', 'rename 000001.seal.json', ...(process.platform === 'win32' ? [] : ['flush shop']), 'free',
    ]);
  });
});

describe('every fault in every line of a record of 12 lines that is sealed at 6', () => {
  const other = generateSigner().signer;
  type Change = (lines: string[], at: number, ledger: TestLedger) => string[];
  const inLine = (change: (line: string, lines: string[], at: number, ledger: TestLedger) => string): Change =>
    (lines, at, ledger) => lines.map((line, i) => (i === at ? change(line, lines, at, ledger) : line));
  const faults: Array<[string, Change, from?: number]> = [
    ['a space', inLine((line) => line.replace(',', ', '))],
    ['no JSON', inLine(() => 'x')],
    ['a member more', inLine((line) => line.replace('{', '{"a":"",'))],
    ['a member twice', inLine((line) => line.replace('"decision":', '"decision":"DENIED","decision":'))],
    ['a decision that there is not', inLine((line, _lines, _at, { signer }) => resigned(JSON.parse(line), { decision: 'MAYBE' as never }, signer))],
    ['another record', inLine((line, _lines, _at, { signer }) => resigned(JSON.parse(line), { gateway_id: 'aga-ledger/1/2' }, signer))],
    ['a changed name', inLine((line) => line.replace('read_file', 'read_fire'))],
    ['a changed signature', inLine((line) => line.replace(/("signature":")(.)/, (_, head: string, digit: string) => head + (digit === '0' ? '1' : '0')))],
    ['another key', inLine((line) => resigned(JSON.parse(line), {}, other))],
    ['another link', inLine((line, _lines, _at, { signer }) => resigned(JSON.parse(line), { previous_receipt_hash: 'ab'.repeat(32) }, signer))],
    ['the line gone', (lines, at) => lines.filter((_, i) => i !== at)],
    ['the line and all after it gone', (lines, at) => lines.slice(0, at)],
    ['an earlier time', inLine((line, _lines, _at, { signer }) => resigned(JSON.parse(line), { timestamp: '2026-01-01T00:00:00.000Z' }, signer)), 1],
    ['a time in another form', inLine((line, _lines, _at, { signer }) => resigned(JSON.parse(line), { timestamp: '2099-01-01T00:00:00Z' }, signer))],
    ['a month that there is not', inLine((line, _lines, _at, { signer }) => resigned(JSON.parse(line), { timestamp: '2099-13-01T00:00:00.000Z' }, signer))],
    ['a repeated id', inLine((line, lines, _at, { signer }) => resigned(JSON.parse(line), { receipt_id: (JSON.parse(lines[0]) as { receipt_id: string }).receipt_id }, signer)), 1],
    ['a bad link under a bad signature', inLine((line) => line.replace(/("previous_receipt_hash":")[^"]*/, `$1${'cd'.repeat(32)}`))],
    ['other lines from there on, signed and linked', (lines, at, { signer }) => lines.reduce<string[]>((all, line, i) => [...all, i < at ? line : resigned(JSON.parse(line), {
      reason: 'other', previous_receipt_hash: i === 0 ? '' : createHash('sha256').update(all[i - 1]).digest('hex'),
    }, signer)], [])],
  ];

  it.each(faults)('%s: the same answer as a check that reads every signature', async (_, change, from = 0) => {
    const ledger = new TestLedger();
    await put(ledger, 6);
    expect(await check(ledger)).toEqual(sound(6));
    await put(ledger, 6);
    const lines = ledger.lines(1), seal = ledger.read(1, 'seal.json');
    for (let at = from; at < 12; at++) {
      rewrite(ledger, change(lines, at, ledger));
      const expected = slowCheck(ledger, 1);
      const found = await check(ledger);
      expect(found.damage, `line ${at + 1}`).toEqual(expected);
      if (expected === null) {
        // Only lines that no seal covers can go unseen.
        expect(found).toEqual(sound(ledger.lines(1).length));
        expect(at).toBeGreaterThanOrEqual(6);
      } else {
        expect(found).toMatchObject({ marked: true, sealed: false, lines: expected.line === undefined ? 12 : expected.line - 1 });
        expect(ledger.damage(1)).toEqual(expected);
        expect(ledger.read(1, 'seal.json')).toBe(seal);
        ledger.remove(1, 'damaged');
      }
      ledger.write(1, seal, 'seal.json');
    }
  }, 60_000);

  it('another chain under the same key: every line passes by itself, and the seal does not fit', async () => {
    const ledger = new TestLedger(), again = new TestLedger(ledger.seed);
    await put(ledger, 6);
    await check(ledger);
    await put(again, 12);
    ledger.write(1, again.read(1));
    expect(slowCheck(ledger, 1)).toEqual({ fault: 'seal' });
    expect(await check(ledger)).toMatchObject({ lines: 12, damage: { fault: 'seal' }, marked: true, sealed: false });
    expect(ledger.damage(1)).toEqual({ fault: 'seal' });
  });
});

describe('a check while others write', () => {
  /** Another process records a line and runs a whole check of its own while this one stands still. */
  const meanwhile = (ledger: TestLedger): void => {
    const { status, stdout, stderr } = spawnSync(process.execPath, ['--import', 'tsx', 'tests/ledger/child.ts', ledger.folder, Buffer.from(ledger.seed).toString('hex')], { encoding: 'utf8' });
    expect(status, stderr).toBe(0);
    expect((JSON.parse(stdout) as { checks: RecordCheck[] }).checks).toEqual([sound(9)]);
  };

  it.each([
    ['at its first file call without the lock', ''],
    ['once it has read the record', 'close 000001.jsonl'],
  ])('keeps nobody waiting, marks nothing and leaves the larger seal: stopped %s', async (_, stop) => {
    const ledger = new TestLedger();
    await put(ledger, 4);
    await check(ledger);
    await put(ledger, 4);
    disk.reset();
    let stopped = 0;
    disk.step = ({ what, name }) => {
      if (stopped === 0 && disk.calls.includes('free') && `${what} ${name}`.startsWith(stop)) { stopped = 1; meanwhile(ledger); }
    };
    const { checks, unseen } = await checkLedger(ledger.shared());
    expect(stopped).toBe(1);
    expect(checks).toEqual([sound(8)]);
    expect(unseen).toEqual([]);
    expect(ledger.seal(1).leaf_count).toBe(9);
    expect(ledger.lines(1)).toHaveLength(9);
    expect(ledger.names()).toEqual(['000001.jsonl', '000001.seal.json']);
    disk.reset();
    expect(await check(ledger)).toEqual(sound(9));
  }, 60_000);

  it('tells the damage also when somebody keeps the lock from then on, and the next check marks it', async () => {
    const ledger = new TestLedger();
    await put(ledger, 3);
    ledger.write(1, ledger.read(1).replace('read_file', 'read_fire'));
    let release = (): void => undefined;
    disk.reset();
    disk.step = ({ what, name }) => {
      if (what !== 'close' || name !== '000001.jsonl' || !disk.calls.includes('free')) return;
      const attempt = tryName(lockName(ledger.signer.publicKeyHex));
      if ('release' in attempt) release = attempt.release;
    };
    const damage: Damage = { fault: 'signature', line: 1 };
    expect(await check(ledger, 50)).toMatchObject({ damage, marked: false });
    expect(ledger.names()).toEqual(['000001.jsonl']);
    release();
    disk.reset();
    expect(await checkLedger(ledger.shared())).toMatchObject({ checks: [{ damage, marked: true }], unseen: [1] });
    expect(ledger.damage(1)).toEqual(damage);
    // It is not read again: only an export has to know where to stop.
    expect(await checkLedger(ledger.shared())).toMatchObject({ checks: [{ lines: 0, damage: null, marked: true }], unseen: [1] });
  });

  it('tells the damage also when an older record cannot be opened after that', async () => {
    const ledger = await two();
    disk.step = ({ what, name, flags }) => { if (what === 'open' && name === '000001.jsonl' && flags === 'r+') throw refusal('EIO'); };
    await expect(checkLedger(ledger.shared())).rejects.toMatchObject({ code: 'write' });
    ledger.write(2, ledger.read(2).replace('read_file', 'read_fire'));
    expect(await checkLedger(ledger.shared())).toMatchObject({ checks: [{ number: 2, damage: { fault: 'signature', line: 1 }, marked: true }], unseen: [2] });
    // And so is a mark that was there before.
    expect(await checkLedger(ledger.shared())).toMatchObject({ checks: [{ number: 2, damage: null, marked: true }], unseen: [2] });
    // An error that is no answer of the ledger is not kept quiet for that.
    disk.step = ({ what, name, flags }) => { if (what === 'open' && name === '000001.jsonl' && flags === 'r+') throw new TypeError('planted'); };
    await expect(checkLedger(ledger.shared())).rejects.toThrow('planted');
  });

  it('leaves the rest to the next check when it cannot have the lock for one mark', async () => {
    const ledger = new TestLedger();
    await put(ledger);
    ledger.write(50, '', 'seal.json');
    let release = (): void => undefined;
    // In the turn after the seal was written, and before the first missing record is marked.
    disk.step = ({ what }) => {
      if (what !== 'rename') return;
      setImmediate(() => {
        const attempt = tryName(lockName(ledger.signer.publicKeyHex));
        if ('release' in attempt) release = attempt.release;
      });
    };
    const { checks } = await checkLedger(ledger.shared('stop', 50));
    release();
    expect(checks).toMatchObject([sound(1), { number: 2, damage: { fault: 'missing' }, marked: false }]);
  });

  it('writes no second mark when somebody has left one while it was reading', async () => {
    const ledger = new TestLedger();
    await put(ledger, 3);
    ledger.write(1, ledger.read(1).replace('read_file', 'read_fire'));
    disk.reset();
    disk.step = ({ what, name }) => { if (what === 'close' && name === '000001.jsonl' && disk.calls.includes('free')) ledger.write(1, 'told', 'seen'); };
    expect(await checkLedger(ledger.shared())).toMatchObject({ checks: [{ damage: { fault: 'signature', line: 1 }, marked: true }], unseen: [] });
    expect(ledger.has(1, 'damaged')).toBe(false);
  });
});

describe('a seal', () => {
  it.each([
    ['empty', () => ''],
    ['torn', (seal: string) => seal.slice(0, 100)],
    ['full of zero bytes', (seal: string) => '\0'.repeat(seal.length)],
    ['changed', (seal: string) => seal.replace('"leaf_count":3', '"leaf_count":2')],
    ['with a member more', (seal: string) => seal.replace('{', '{"a":1,')],
    ['null', () => 'null'],
  ])('that is %s counts as none: every line is checked and a new seal is made', async (_, change) => {
    const ledger = new TestLedger();
    await put(ledger, 3);
    await check(ledger);
    ledger.write(1, change(ledger.read(1, 'seal.json')), 'seal.json');
    vi.mocked(verifyHex).mockClear();
    expect(await check(ledger)).toEqual({ ...sound(3), badSeal: true });
    expect(vi.mocked(verifyHex).mock.calls.map((call) => call[2])).toEqual(expect.arrayContaining(ledger.receipts(1).map((one) => one.signature)));
    expect(slowCheck(ledger, 1)).toBeNull();
    expect(await check(ledger)).toEqual(sound(3));
    ledger.write(1, change(ledger.read(1, 'seal.json')), 'seal.json');
    ledger.write(1, ledger.read(1).replace('read_file', 'read_fire'));
    expect(await check(ledger)).toMatchObject({ damage: { fault: 'signature', line: 1 }, badSeal: true, marked: true });
  });

  // The last line is gone, or others stand in its place. Only this seal can say so.
  it.each<[string, string, number, number, Damage]>([
    ['at any time', 'fewer', Infinity, 0, { fault: 'missing_lines', line: 3 }],
    ['at any time', 'more', Infinity, 2, { fault: 'seal' }],
    ['at first', 'fewer', 1, 0, { fault: 'missing_lines', line: 3 }],
    ['at first', 'more', 1, 2, { fault: 'seal' }],
  ])('that cannot be read %s counts as none for this check, and stays, over a record with %s lines', async (_when, _lines, refusals, more, damage) => {
    const ledger = new TestLedger();
    await put(ledger, 3);
    await check(ledger);
    const seal = ledger.read(1, 'seal.json');
    rewrite(ledger, ledger.lines(1).slice(0, 2));
    await put(ledger, more);
    let left = refusals;
    disk.step = ({ what, name }) => { if (what === 'open' && name === '000001.seal.json' && left-- > 0) throw refusal('EACCES'); };
    expect(await check(ledger, 50)).toEqual({ ...sound(2 + more), badSeal: true, sealed: false });
    expect(ledger.read(1, 'seal.json')).toBe(seal);
    disk.reset();
    expect(await check(ledger)).toMatchObject({ damage, marked: true });
  });

  it('that cannot be read when the new one would take its place stays', async () => {
    const ledger = new TestLedger();
    await put(ledger, 3);
    await check(ledger);
    const seal = ledger.read(1, 'seal.json');
    await put(ledger);
    disk.reset();
    disk.step = ({ what, name }) => { if (what === 'open' && name === '000001.seal.json' && disk.calls.includes('free')) throw refusal('EACCES'); };
    expect(await check(ledger, 50)).toEqual({ ...sound(4), sealed: false });
    expect(ledger.read(1, 'seal.json')).toBe(seal);
  });

  it('of another record or another key counts as none', async () => {
    const ledger = new TestLedger();
    await put(ledger, 3);
    const receipts = ledger.receipts(1), time = new Date().toISOString();
    for (const seal of [buildCheckpoint(receipts, 'aga-ledger/1/2', time, ledger.signer), buildCheckpoint(receipts, 'aga-ledger/1/1', time, generateSigner().signer)]) {
      ledger.write(1, JSON.stringify(seal), 'seal.json');
      expect(await check(ledger)).toEqual({ ...sound(3), badSeal: true });
    }
  });

  it('of any kind beside an empty record says that its lines are missing', async () => {
    for (const lines of [0, 3]) {
      const ledger = new TestLedger();
      await put(ledger, lines);
      if (lines > 0) await check(ledger); else ledger.write(1, 'x', 'seal.json');
      ledger.write(1, '');
      expect(await check(ledger)).toMatchObject({ lines: 0, damage: { fault: 'missing_lines', line: 1 }, marked: true });
    }
  });

  it('is made although a temporary file of a dead check is there', async () => {
    const ledger = new TestLedger();
    await put(ledger, 3);
    ledger.write(1, 'x'.repeat(10_000), 'seal.tmp');
    expect(await check(ledger)).toEqual(sound(3));
    expect(slowCheck(ledger, 1)).toBeNull();
    expect(ledger.names()).toEqual(['000001.jsonl', '000001.seal.json']);
  });

  it('is written anew when its name was refused, since another check may have used the temporary file', async () => {
    const ledger = new TestLedger();
    await put(ledger, 3);
    let refusedOnce = false;
    disk.step = ({ what }) => {
      if (what !== 'rename' || refusedOnce) return;
      refusedOnce = true;
      ledger.write(1, '{"torn":', 'seal.tmp');
      throw refusal('EPERM');
    };
    expect(await check(ledger)).toEqual(sound(3));
    expect(refusedOnce).toBe(true);
    expect(slowCheck(ledger, 1)).toBeNull();
  });

  it.each([
    ['no room for the temporary file', 'write 000001.seal.tmp', 'ENOSPC'],
    ['a temporary file that cannot be made', 'open 000001.seal.tmp', 'EACCES'],
    ['a name that is always refused', 'rename 000001.seal.json', 'EPERM'],
  ])('stays as it is after %s, and nothing fails', async (_, call, code) => {
    const ledger = new TestLedger();
    await put(ledger, 3);
    await check(ledger);
    const seal = ledger.read(1, 'seal.json');
    await put(ledger, 1);
    disk.step = ({ what, name }) => { if (`${what} ${name}` === call) throw refusal(code); };
    expect(await check(ledger, 50)).toEqual({ ...sound(4), sealed: false });
    expect(ledger.read(1, 'seal.json')).toBe(seal);
    ledger.write(1, '', 'seal.json');
    expect(await check(ledger, 50)).toEqual({ ...sound(4), badSeal: true, sealed: false });
  });
});

describe('the older records', () => {
  it('are checked and sealed once, and then only their end is read', async () => {
    const ledger = await two();
    expect((await checkLedger(ledger.shared())).checks).toEqual([sound(3, 2), sound(3, 1)]);
    expect(slowCheck(ledger, 1)).toBeNull();
    disk.reset();
    expect((await checkLedger(ledger.shared())).checks).toEqual([sound(3, 2)]);
    expect(disk.calls).toContain('open 000001.jsonl r');
    expect(disk.calls).not.toContain('open 000001.jsonl r+');
  });

  it('get their last seal also when an earlier one covers only their first lines', async () => {
    const ledger = new TestLedger();
    await put(ledger, 2);
    await check(ledger);
    await put(ledger);
    ledger.write(2, '');
    await put(ledger, 3);
    expect((await checkLedger(ledger.shared())).checks).toEqual([sound(3, 2), sound(3, 1)]);
    expect(ledger.seal(1).leaf_count).toBe(3);
  });

  it.each([
    ['a changed line', (ledger: TestLedger) => ledger.write(1, ledger.read(1).replace('read_file', 'read_fire')), { fault: 'signature', line: 1 }],
    ['an empty record beside its seal', (ledger: TestLedger) => { ledger.write(1, ''); ledger.write(1, '', 'seal.json'); }, { fault: 'missing_lines', line: 1 }],
    ['a record that is gone', (ledger: TestLedger) => ledger.remove(1), { fault: 'missing' }],
  ])('are marked for %s', async (_, change, damage) => {
    const ledger = await two();
    change(ledger);
    const { checks, unseen } = await checkLedger(ledger.shared());
    expect(checks).toMatchObject([sound(3, 2), { number: 1, damage, marked: true }]);
    expect(unseen).toEqual([1]);
    expect(ledger.damage(1)).toEqual(damage);
  });

  it('may be empty, and a mark is not written twice', async () => {
    const ledger = await two();
    ledger.write(1, '');
    expect((await checkLedger(ledger.shared())).checks).toEqual([sound(3, 2)]);
    ledger.remove(1);
    ledger.write(1, 'told', 'seen');
    expect(await checkLedger(ledger.shared())).toEqual({ checks: [sound(3, 2)], unseen: [] });
    expect(ledger.has(1, 'damaged')).toBe(false);
  });

  it('are missing above the current record too', async () => {
    const ledger = new TestLedger();
    await put(ledger, 1);
    ledger.write(3, '', 'seal.json');
    expect(await checkLedger(ledger.shared())).toMatchObject({ checks: [sound(1), { number: 2, marked: true }, { number: 3, marked: true }], unseen: [2, 3] });
  });

  it('are not marked as missing when they are there after all, as while a folder is copied back', async () => {
    const ledger = new TestLedger();
    await put(ledger);
    ledger.write(3, '', 'seal.json');
    // In the turn after the seal was written: the list has been read by then, and nothing is marked yet.
    disk.step = ({ what }) => { if (what === 'rename') setImmediate(() => { ledger.write(2, 'x\n'); }); };
    expect((await checkLedger(ledger.shared())).checks).toMatchObject([sound(1), { number: 3, damage: { fault: 'missing' }, marked: true }]);
    expect(ledger.has(2, 'damaged')).toBe(false);
  });

  it('are marked a hundred at a time, so that a stray name does not keep a check busy without end', async () => {
    const ledger = new TestLedger();
    await put(ledger, 1);
    ledger.write(999_999, '', 'seal.json');
    for (const marked of [100, 200]) {
      const { checks, unseen } = await checkLedger(ledger.shared());
      expect(checks).toHaveLength(1 + 100);
      expect(unseen).toEqual(Array.from({ length: marked }, (_, i) => i + 2));
    }
  }, 60_000);

  it('have names of one form only', async () => {
    const ledger = new TestLedger();
    await put(ledger, 1);
    const fs = process.getBuiltinModule('node:fs');
    for (const name of ['0000009.jsonl', '9.jsonl', '000000.jsonl', '000009.jsonl.bak', '1000000000.seal.json', '000009.seal.tmp']) fs.writeFileSync(`${ledger.folder}/${name}`, '');
    expect(await checkLedger(ledger.shared())).toEqual({ checks: [sound(1)], unseen: [] });
  });
});

describe('what a check cannot use', () => {
  it('is a key that is not that of the records, and no byte changes', async () => {
    const ledger = new TestLedger();
    await put(ledger, 2);
    ledger.write(1, `${ledger.read(1)}{"algorithm"`);
    const before = ledger.snapshot();
    await expect(checkLedger({ ...ledger.shared(), signer: generateSigner().signer })).rejects.toMatchObject({ code: 'key' });
    expect(ledger.snapshot()).toEqual(before);
  });

  it('is a folder without a record', async () => {
    const ledger = new TestLedger();
    ledger.remove(1);
    await expect(checkLedger(ledger.shared())).rejects.toMatchObject({ code: 'damaged' });
    expect(ledger.names()).toEqual([]);
  });

  it('is a lock that somebody keeps', async () => {
    const ledger = new TestLedger();
    const attempt = tryName(lockName(ledger.signer.publicKeyHex));
    if (!('release' in attempt)) throw new Error('the name is not free');
    try { await expect(checkLedger(ledger.shared('stop', 50))).rejects.toMatchObject({ code: 'busy' }); } finally { attempt.release(); }
  });
});
