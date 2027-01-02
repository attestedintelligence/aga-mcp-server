/** One call: what is on disk before the tool runs, and what a writer does with what it finds. */
import { createHash } from 'node:crypto';
import path from 'node:path';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { lockName, tryName } from '../../src/ledger/lock.js';
import { recorded, type Damage, type SharedRecord } from '../../src/ledger/record.js';
import { generateSigner } from '../../src/sep/crypto.js';
import { disk, refusal } from './disk.js';
import { entry, resigned, TestLedger } from './ledger.js';

vi.mock('node:fs', async (importOriginal) => (await import('./disk.js')).wrap(await importOriginal<typeof import('node:fs')>()));
beforeEach(() => { disk.reset(); vi.useRealTimers(); });

const onWindows = process.platform === 'win32';
const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex');
const put = async (ledger: TestLedger, count = 1, shared: SharedRecord = ledger.shared()): Promise<void> => {
  for (let i = 0; i < count; i++) await recorded(shared, entry(), () => undefined);
};
/** The call answers with this code and the tool does not run. */
const refused = async (shared: SharedRecord, code: string): Promise<void> => {
  const tool = vi.fn();
  await expect(recorded(shared, entry(), tool)).rejects.toMatchObject({ name: 'LedgerError', code });
  expect(tool).not.toHaveBeenCalled();
};
/** The place of each step in the list of file calls, which has to be there and to rise. */
const inOrder = (...steps: string[]): void => {
  let at = -1;
  for (const step of steps) {
    const next = disk.calls.indexOf(step, at + 1);
    expect(next, `"${step}" after ${at} in ${disk.calls.join(', ')}`).toBeGreaterThan(at);
    at = next;
  }
};

describe('one call', () => {
  it('writes one line that links to the line before, and the record verifies as a bundle', async () => {
    const ledger = new TestLedger();
    await recorded(ledger.shared(), entry({ request_id: 'call-1', tool_name: 'refund', reason: 'allowed' }), () => undefined);
    await put(ledger, 4);
    const lines = ledger.lines(1), receipts = ledger.receipts(1);
    expect(receipts[0]).toMatchObject({
      request_id: 'call-1', tool_name: 'refund', gateway_id: 'aga-ledger/1/1', previous_receipt_hash: '', public_key: ledger.signer.publicKeyHex,
    });
    expect(receipts.slice(1).map((one) => one.previous_receipt_hash)).toEqual(lines.slice(0, -1).map(sha256));
    expect(ledger.verdict(1)).toBe('VERIFIED');
  });

  it('has the line on disk when the tool runs, and does not run a refused call', async () => {
    const ledger = new TestLedger();
    const given = entry();
    expect(await recorded(ledger.shared(), given, (id) => [id, ledger.receipts(1).at(-1)?.receipt_id])).toEqual([given.receipt_id, given.receipt_id]);
    const tool = vi.fn();
    expect(await recorded(ledger.shared(), entry({ decision: 'DENIED', reason: 'no_deletes' }), tool)).toBeUndefined();
    expect(tool).not.toHaveBeenCalled();
    expect(ledger.receipts(1).at(-1)).toMatchObject({ decision: 'DENIED', reason: 'no_deletes' });
  });

  it('flushes the line before the tool runs', async () => {
    const ledger = new TestLedger();
    await put(ledger);
    disk.reset();
    await recorded(ledger.shared(), entry(), () => { disk.calls.push('tool'); });
    const written = disk.calls.lastIndexOf('write 000001.jsonl');
    const flushed = disk.calls.indexOf('flush 000001.jsonl', written);
    expect(written).toBeGreaterThan(-1);
    expect(flushed).toBeGreaterThan(written);
    expect(disk.calls.lastIndexOf('tool')).toBeGreaterThan(flushed);
    expect(disk.calls.at(-1)).toBe('tool');
  });

  it.skipIf(onWindows)('flushes the folder before the first line of a record that it found empty', async () => {
    const ledger = new TestLedger();
    const parent = path.basename(path.dirname(ledger.folder));
    await put(ledger);
    inOrder('flush shop', `flush ${parent}`, 'write 000001.jsonl');
    ledger.write(2, '');
    disk.reset();
    await put(ledger);
    inOrder('flush shop', 'write 000002.jsonl');
    expect(disk.calls).not.toContain(`flush ${parent}`);
    ledger.write(2, '', 'seen');
    disk.reset();
    await put(ledger);
    inOrder('open 000003.jsonl wx', 'flush shop', 'write 000003.jsonl');
  });

  it('writes the calls of one process in the order in which they were made', async () => {
    const ledger = new TestLedger();
    const given = Array.from({ length: 40 }, () => entry());
    // Behind a name that somebody else has: without a queue each call would wait times of its own.
    const attempt = tryName(lockName(ledger.signer.publicKeyHex));
    if (!('release' in attempt)) throw new Error('the name is not free');
    setTimeout(attempt.release, 50);
    await Promise.all(given.map((one) => recorded(ledger.shared(), one, () => undefined)));
    expect(ledger.receipts(1).map((one) => one.receipt_id)).toEqual(given.map((one) => one.receipt_id));
    expect(ledger.verdict(1)).toBe('VERIFIED');
  });

  it('counts when its file cannot be closed after the flush', async () => {
    const ledger = new TestLedger();
    await put(ledger);
    disk.step = ({ what }) => { if (what === 'close') throw refusal('EIO'); };
    const tool = vi.fn();
    await recorded(ledger.shared(), entry(), tool);
    expect(tool).toHaveBeenCalledTimes(1);
    expect(ledger.lines(1)).toHaveLength(2);
    // Nor does that hide what the call has found.
    ledger.write(1, ledger.read(1).replaceAll('read_file', 'read_fire'));
    await refused(ledger.shared(), 'damaged');
    expect(ledger.damage(1)).toEqual({ fault: 'signature', line: 1 });
  });

  it('writes a line of 1,400 bytes, and nothing for an entry that would need more', async () => {
    const ledger = new TestLedger();
    await put(ledger, 2);
    const room = 1_399 - ledger.lines(1)[1].length;
    await recorded(ledger.shared(), entry({ tool_name: `read_file${'x'.repeat(room)}` }), () => undefined);
    expect(ledger.lines(1)[2]).toHaveLength(1_399);
    expect(ledger.verdict(1)).toBe('VERIFIED');
    const before = ledger.snapshot();
    const tool = vi.fn();
    await expect(recorded(ledger.shared(), entry({ tool_name: `read_file${'x'.repeat(room + 1)}` }), tool)).rejects.toThrow(RangeError);
    expect(ledger.snapshot()).toEqual(before);
    // Nor is a record begun for it.
    ledger.write(1, '', 'seen');
    await expect(recorded(ledger.shared(), entry({ tool_name: 'x'.repeat(1_400) }), tool)).rejects.toThrow(RangeError);
    expect(ledger.has(2)).toBe(false);
    expect(tool).not.toHaveBeenCalled();
  });

  it('waits for a record that another program holds on Windows, and answers at once on Linux', async () => {
    const ledger = new TestLedger();
    await put(ledger);
    disk.step = ({ what, flags }) => { if (what === 'open' && flags === 'a') throw refusal('EACCES'); };
    disk.calls = [];
    await refused(ledger.shared('stop', 100), onWindows ? 'busy' : 'write');
    const tries = disk.calls.filter((call) => call === 'open 000001.jsonl a').length;
    if (onWindows) expect(tries).toBeGreaterThan(1); else expect(tries).toBe(1);
    expect(ledger.lines(1)).toHaveLength(1);
  });
});

describe('a line that is not whole', () => {
  it('is cut at whatever length it was torn, and the chain goes on from the line before', async () => {
    const ledger = new TestLedger();
    await put(ledger, 2);
    const [first, second] = ledger.lines(1);
    for (const [kept, torn] of [[`${first}\n`, second], ['', first]]) {
      for (let length = 0; length <= torn.length; length++) {
        ledger.write(1, kept + torn.slice(0, length));
        await put(ledger);
        const lines = ledger.read(1);
        const last = JSON.parse(lines.slice(kept.length)) as { previous_receipt_hash: string };
        if (!lines.startsWith(kept) || last.previous_receipt_hash !== (kept && sha256(first))) expect.fail(`torn after ${length} bytes: ${lines}`);
      }
    }
    expect(ledger.verdict(1)).toBe('VERIFIED');
  }, 120_000);

  /** The disk takes `bytes` of the next line and is full then. */
  const full = (bytes: number): void => {
    let left = bytes;
    disk.step = ({ what, name }) => {
      if (what !== 'write' || !name.endsWith('.jsonl')) return undefined;
      if (left === 0) throw refusal('ENOSPC');
      const taken = left;
      left = 0;
      return taken;
    };
  };

  it('leaves the record as it was when the disk is full after any number of bytes', async () => {
    const ledger = new TestLedger();
    await put(ledger, 2);
    const before = ledger.snapshot();
    const length = ledger.lines(1)[1].length;
    for (let bytes = 0; bytes <= length; bytes++) {
      full(bytes);
      await refused(ledger.shared(), 'write');
      if (ledger.read(1) !== before['000001.jsonl']) expect.fail(`${bytes} bytes were taken, and the record is not what it was`);
    }
    disk.reset();
    await put(ledger);
    expect(ledger.lines(1)).toHaveLength(3);
    expect(ledger.verdict(1)).toBe('VERIFIED');
  }, 120_000);

  it('leaves nothing of the first line of a record that the call has just begun', async () => {
    const ledger = new TestLedger();
    await put(ledger, 2);
    const before = ledger.read(1);
    const length = ledger.lines(1)[0].length;
    ledger.write(1, '', 'seen');
    for (let bytes = 0; bytes <= length; bytes++) {
      full(bytes);
      await refused(ledger.shared(), 'write');
      if (ledger.read(2) !== '' || ledger.read(1) !== before) expect.fail(`${bytes} bytes were taken, and a record is not what it was`);
      ledger.remove(2);
    }
    disk.reset();
    await put(ledger);
    expect(ledger.verdict(2)).toBe('VERIFIED');
  }, 120_000);

  it('does not count when the flush fails, or when the disk takes no byte and says nothing', async () => {
    const ledger = new TestLedger();
    await put(ledger, 2);
    const before = ledger.snapshot();
    disk.step = ({ what, name }) => { if (what === 'flush' && name === '000001.jsonl') throw refusal('EIO'); };
    await refused(ledger.shared(), 'write');
    expect(ledger.snapshot()).toEqual(before);
    disk.step = ({ what }) => (what === 'write' ? 0 : undefined);
    await refused(ledger.shared(), 'write');
    expect(ledger.snapshot()).toEqual(before);
  });

  it('is written to its end when the disk takes one byte at a time', async () => {
    const ledger = new TestLedger();
    disk.step = ({ what }) => (what === 'write' ? 1 : undefined);
    await put(ledger, 2);
    expect(ledger.lines(1)).toHaveLength(2);
    expect(ledger.verdict(1)).toBe('VERIFIED');
  });

  it('is cut by the next writer when the one that failed could not', async () => {
    const ledger = new TestLedger();
    await put(ledger, 2);
    full(100);
    const step = disk.step;
    disk.step = (call) => { if (call.what === 'cut') throw refusal('EIO'); return step?.(call); };
    await refused(ledger.shared(), 'write');
    expect(ledger.read(1).endsWith('\n')).toBe(false);
    disk.reset();
    await put(ledger);
    expect(ledger.lines(1)).toHaveLength(3);
    expect(ledger.verdict(1)).toBe('VERIFIED');
  });
});

describe('the next record', () => {
  it('begins when the clock goes back by more than 60 seconds, and before that the last time is repeated', async () => {
    const ledger = new TestLedger();
    const start = Date.parse('2026-12-26T12:00:00.000Z');
    vi.useFakeTimers({ toFake: ['Date'] });
    for (const back of [0, 1_000, 59_000, 60_000]) { vi.setSystemTime(start - back); await put(ledger); }
    expect(ledger.receipts(1).map((one) => one.timestamp)).toEqual(Array(4).fill('2026-12-26T12:00:00.000Z'));
    vi.setSystemTime(start - 60_001);
    await put(ledger);
    expect(ledger.receipts(2)).toMatchObject([{ gateway_id: 'aga-ledger/1/2', previous_receipt_hash: '', timestamp: '2026-12-26T11:58:59.999Z' }]);
    expect([ledger.verdict(1), ledger.verdict(2)]).toEqual(['VERIFIED', 'VERIFIED']);
    expect(ledger.names()).toEqual(['000001.jsonl', '000002.jsonl']);
  });

  it('begins when the record has 8,000,000 bytes', async () => {
    const ledger = new TestLedger();
    await put(ledger, 6);
    // A call reads the last 8 KiB, so what stands before them here is only size.
    const end = ledger.read(1);
    ledger.write(1, `${'x'.repeat(8_000_000 - end.length - 2)}\n${end}`);
    await put(ledger);
    expect(ledger.names()).toEqual(['000001.jsonl']);
    expect(ledger.read(1).length).toBeGreaterThan(8_000_000);
    ledger.write(1, `${'x'.repeat(8_000_000 - end.length - 1)}\n${end}`);
    await put(ledger);
    expect(ledger.receipts(2)).toMatchObject([{ gateway_id: 'aga-ledger/1/2', previous_receipt_hash: '' }]);
  });
});

describe('damage that a call finds', () => {
  const other = generateSigner().signer;
  /** 30 lines are more than the 8 KiB that a call reads, so the line's number has to be counted. */
  const kinds: Array<[string, Damage, (lines: string[], ledger: TestLedger) => string[]]> = [
    ['a changed byte in the last line', { fault: 'signature', line: 30 }, (all) => [...all.slice(0, 29), all[29].replace('read_file', 'read_fire')]],
    ['a changed byte in the line before', { fault: 'signature', line: 29 }, (all) => [...all.slice(0, 28), all[28].replace('read_file', 'read_fire'), all[29]]],
    ['a space in the last line', { fault: 'not_canonical', line: 30 }, (all) => [...all.slice(0, 29), all[29].replace(',', ', ')]],
    ['no JSON', { fault: 'not_canonical', line: 31 }, (all) => [...all, '']],
    ['a line longer than 8 KiB', { fault: 'not_canonical', line: 31 }, (all) => [...all, 'x'.repeat(9_000)]],
    ['a line of 1,401 bytes', { fault: 'not_canonical', line: 31 }, (all) => [...all, `{"a":"${'x'.repeat(1_400 - 8)}"}`]],
    ['a line of 1,400 bytes that is no receipt', { fault: 'members', line: 31 }, (all) => [...all, `{"a":"${'x'.repeat(1_399 - 8)}"}`]],
    ['a member less', { fault: 'members', line: 30 }, (all) => [...all.slice(0, 29), all[29].replace('"request_id":null,', '')]],
    ['a line of another record', { fault: 'gateway_id', line: 30 }, (all, { signer }) => [...all.slice(0, 29), resigned(JSON.parse(all[29]), { gateway_id: 'aga-ledger/1/2' }, signer)]],
    ['a line under another key', { fault: 'signature', line: 30 }, (all) => [...all.slice(0, 29), resigned(JSON.parse(all[29]), {}, other)]],
    ['a line that is gone', { fault: 'link', line: 28 }, (all) => [...all.slice(0, 27), ...all.slice(28)]],
    ['a line that stands there twice', { fault: 'link', line: 31 }, (all) => [...all, all[29]]],
    ['a time before that of the line before', { fault: 'time', line: 30 }, (all, { signer }) => [...all.slice(0, 29), resigned(JSON.parse(all[29]), { timestamp: '2026-01-01T00:00:00.000Z' }, signer)]],
  ];

  it.each(kinds)('%s', async (_, damage, change) => {
    const ledger = new TestLedger();
    await put(ledger, 30);
    ledger.write(1, change(ledger.lines(1), ledger).map((line) => `${line}\n`).join(''));
    const before = ledger.read(1);
    await refused(ledger.shared('stop'), 'damaged');
    expect(ledger.damage(1)).toEqual(damage);
    // Still, although nothing is looked at any more: the mark has not been seen.
    await refused(ledger.shared('stop'), 'damaged');
    expect(ledger.names()).toEqual(['000001.damaged', '000001.jsonl']);

    ledger.remove(1, 'damaged');
    await put(ledger, 2, ledger.shared('continue'));
    expect(ledger.damage(1)).toEqual(damage);
    expect(ledger.names()).toEqual(['000001.damaged', '000001.jsonl', '000002.jsonl']);
    expect(ledger.verdict(2)).toBe('VERIFIED');
    // A writer that stops does so for the mark of an older record too.
    await refused(ledger.shared('stop'), 'damaged');
    expect(ledger.lines(2)).toHaveLength(2);
    expect(ledger.read(1)).toBe(before);
  });

  it('is more behind the last line than a dead writer can have left, and none of it is cut', async () => {
    const ledger = new TestLedger();
    await put(ledger, 30);
    const whole = ledger.read(1);
    const cases: Array<[string, Damage]> = [
      [whole + '\0'.repeat(1_400), { fault: 'not_canonical', line: 31 }],
      [whole.replace(/.{100}\n$/, `\n${'\0'.repeat(9_000)}`), { fault: 'not_canonical', line: 30 }],
      ['\0'.repeat(20_000), { fault: 'not_canonical', line: 1 }],
    ];
    for (const [text, damage] of cases) {
      ledger.write(1, text);
      await refused(ledger.shared(), 'damaged');
      expect(ledger.damage(1)).toEqual(damage);
      expect(ledger.read(1)).toBe(text);
      ledger.remove(1, 'damaged');
    }
    ledger.write(1, whole + '\0'.repeat(1_399));
    await put(ledger);
    expect(ledger.lines(1)).toHaveLength(31);
    expect(ledger.verdict(1)).toBe('VERIFIED');
  });

  it('is the missing first line in a record that is read whole', async () => {
    const ledger = new TestLedger();
    await put(ledger, 3);
    ledger.write(1, ledger.read(1).replace(/^.*\n/, ''));
    await refused(ledger.shared(), 'damaged');
    expect(ledger.damage(1)).toEqual({ fault: 'link', line: 1 });
  });

  it('is an empty record beside a seal file', async () => {
    const ledger = new TestLedger();
    ledger.write(1, '', 'seal.json');
    await refused(ledger.shared(), 'damaged');
    expect(ledger.damage(1)).toEqual({ fault: 'missing_lines', line: 1 });
  });

  it('is marked and flushed before anything else is written', async () => {
    const ledger = new TestLedger();
    await put(ledger, 2);
    ledger.write(1, ledger.read(1).replaceAll('read_file', 'read_fire'));
    disk.reset();
    await put(ledger, 1, ledger.shared('continue'));
    const mark = ['open 000001.damaged wx', 'write 000001.damaged', 'flush 000001.damaged', ...(onWindows ? [] : ['flush shop'])];
    inOrder(...mark, 'open 000002.jsonl wx', 'write 000002.jsonl');
    expect(disk.calls.filter((call) => /^(write|cut|rename) /.test(call))).toEqual(['write 000001.damaged', 'write 000002.jsonl']);
  });

  it('is told at once when it cannot be marked, and then no next record is begun', async () => {
    for (const onDamage of ['stop', 'continue'] as const) {
      const ledger = new TestLedger();
      await put(ledger, 2);
      ledger.write(1, ledger.read(1).replaceAll('read_file', 'read_fire'));
      const before = ledger.snapshot();
      disk.step = ({ what, name }) => { if (what === 'open' && name === '000001.damaged') throw refusal('EACCES'); };
      disk.calls = [];
      await refused(ledger.shared(onDamage), 'damaged');
      // Not again after a wait, which could not change that the record is damaged.
      expect(disk.calls.filter((call) => call.startsWith('open 000001.damaged'))).toHaveLength(1);
      disk.reset();
      expect(ledger.snapshot()).toEqual(before);
    }
  });

  it('is the newest record that is gone while its seal is left, and its number is not given again', async () => {
    const ledger = new TestLedger();
    await put(ledger, 2);
    ledger.write(2, '', 'seal.json');
    await refused(ledger.shared('stop'), 'damaged');
    expect(ledger.damage(2)).toEqual({ fault: 'missing' });
    ledger.remove(2, 'damaged');
    await put(ledger, 1, ledger.shared('continue'));
    expect(ledger.damage(2)).toEqual({ fault: 'missing' });
    expect(ledger.receipts(3)).toMatchObject([{ gateway_id: 'aga-ledger/1/3', previous_receipt_hash: '' }]);
    expect(ledger.lines(1)).toHaveLength(2);
  });

  it('is a ledger whose last number is taken, and nothing is made there', async () => {
    const ledger = new TestLedger();
    await put(ledger);
    ledger.write(999_999_999, '', 'seen');
    await refused(ledger.shared('continue'), 'damaged');
    expect(ledger.names()).toEqual(['000001.jsonl', '999999999.seen']);
  });

  it('is a folder without a record, and nothing is made there', async () => {
    const ledger = new TestLedger();
    ledger.remove(1);
    await refused(ledger.shared('continue'), 'damaged');
    expect(ledger.names()).toEqual([]);
    await refused({ ...ledger.shared('continue'), folder: path.join(ledger.folder, 'gone') }, 'damaged');
    expect(ledger.names()).toEqual([]);
  });

  it('is over for a writer that stops once the mark has been seen: it goes on in the next record', async () => {
    const ledger = new TestLedger();
    await put(ledger, 2);
    ledger.write(1, '', 'seen');
    await put(ledger);
    expect(ledger.lines(1)).toHaveLength(2);
    expect(ledger.verdict(2)).toBe('VERIFIED');
  });

  it('is not seen by a call when it lies above the last 8 KiB', async () => {
    const ledger = new TestLedger();
    await put(ledger, 30);
    const lines = ledger.lines(1);
    ledger.write(1, `${[lines[0].replace('read_file', 'read_fire'), ...lines.slice(1)].join('\n')}\n`);
    await put(ledger);
    expect(ledger.lines(1)).toHaveLength(31);
  });
});

describe('a key that is not that of the records', () => {
  const states: Array<[string, (ledger: TestLedger) => void]> = [
    ['a record with lines', () => undefined],
    ['a torn last line', (ledger) => ledger.write(1, `${ledger.read(1)}{"algorithm"`)],
    ['an empty current record', (ledger) => ledger.write(2, '')],
    ['a marked record', (ledger) => ledger.write(1, '', 'damaged')],
    ['a newest record that is gone', (ledger) => ledger.write(3, '', 'seal.json')],
  ];
  it.each(states)('is refused before a byte changes: %s', async (_, make) => {
    const ledger = new TestLedger();
    await put(ledger, 2);
    make(ledger);
    const before = ledger.snapshot();
    for (const onDamage of ['stop', 'continue'] as const) {
      await refused({ ...ledger.shared(onDamage), signer: generateSigner().signer }, 'key');
      expect(ledger.snapshot()).toEqual(before);
    }
  });

  it('is not looked for in a line that only names it', async () => {
    // The last line is damaged, so the key is compared with the line before it.
    const ledger = new TestLedger();
    await put(ledger, 2);
    const other = generateSigner().signer;
    ledger.write(1, `${ledger.lines(1)[0]}\n${ledger.lines(1)[1].replace(ledger.signer.publicKeyHex, other.publicKeyHex)}\n`);
    await refused({ ...ledger.shared(), signer: other }, 'key');
    await refused(ledger.shared(), 'damaged');
    expect(ledger.damage(1)).toEqual({ fault: 'signature', line: 2 });
  });
});
