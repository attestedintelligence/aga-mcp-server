/** What a person asks for with `aga-ledger`: each command runs here as the program runs it, with its lines and its exit code. */
import { spawnSync } from 'node:child_process';
import { createHash, createHmac } from 'node:crypto';
import path from 'node:path';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { run, USAGE } from '../../src/ledger/commands.js';
import { openLedger, RefusedError } from '../../src/ledger/index.js';
import { verifySepBundleText } from '../../src/sep/verify.js';
import { disk, refusal } from './disk.js';
import { resigned, TestLedger } from './ledger.js';

const home = vi.hoisted(() => ({ folder: '' }));
vi.mock('node:os', async (importOriginal) => ({ ...(await importOriginal<typeof import('node:os')>()), homedir: () => home.folder }));
const links = vi.hoisted(() => ({ refused: false }));
vi.mock('node:fs', async (importOriginal) => {
  const real = (await import('./disk.js')).wrap(await importOriginal<typeof import('node:fs')>());
  const linkSync: typeof real.linkSync = (from, to) => {
    if (links.refused) throw Object.assign(new Error('EPERM: planted, link'), { code: 'EPERM', syscall: 'link' });
    real.linkSync(from, to);
  };
  return { ...real, linkSync };
});
/** Writes into the list of calls when the lock is free again. */
vi.mock('../../src/ledger/lock.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../src/ledger/lock.js')>();
  const underLock = <T>(name: string, limitMs: number, body: () => T): Promise<T> =>
    real.underLock(name, limitMs, () => { try { return body(); } finally { disk.calls.push('free'); } });
  return { ...real, underLock };
});
beforeEach(() => { disk.reset(); links.refused = false; });

const fs = process.getBuiltinModule('node:fs');
/** A test for Windows alone stands behind `if (onWindows)`: Linux would skip it, and a release takes no run with a skipped test. */
const onWindows = process.platform === 'win32';
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

/** A folder of this test, which goes with it. The ledger in it is not used. */
const room = (): string => path.dirname(new TestLedger().folder);
/** A ledger as `init` leaves it, with a key that the test knows, and `calls` receipts for arguments {"n":0} and so on. */
const made = async (calls = 0): Promise<TestLedger> => {
  const ledger = new TestLedger();
  fs.writeFileSync(path.join(ledger.folder, 'key'), `${hex(ledger.seed)}\n`);
  await call(ledger, ...Array.from({ length: calls }, (_, n) => ({ n })));
  return ledger;
};
const call = async (ledger: TestLedger, ...args: unknown[]): Promise<void> => {
  const { guard } = await openLedger(ledger.folder);
  for (const one of args) {
    // Arguments that cannot be read are refused, and that leaves a receipt as well.
    await guard('read_file', one, () => undefined).catch((error: unknown) => { if (!(error instanceof RefusedError)) throw error; });
  }
};
const aga = async (...args: string[]): Promise<{ code: number; out: string[]; err: string[] }> => {
  const out: string[] = [], err: string[] = [];
  const code = await run(args, async (line) => { out.push(line); }, async (line) => { err.push(line); });
  return { code, out, err };
};
/** The record in an exported file, judged by the library's verifier with the key pinned. */
const exported = (file: string, ledger: TestLedger): { verdict: string; ids: string[] } => {
  const text = fs.readFileSync(file, 'utf8');
  return { verdict: verifySepBundleText(text, ledger.signer.publicKeyHex).verdict, ids: (JSON.parse(text) as { receipts: Array<{ receipt_id: string }> }).receipts.map((one) => one.receipt_id) };
};
const idsOf = (ledger: TestLedger, n: number): string[] => ledger.receipts(n).map((one) => one.receipt_id);
const beside = (ledger: TestLedger, name: string): string => path.join(path.dirname(ledger.folder), name);
const spoil = (ledger: TestLedger, n: number, line: number): void => {
  const lines = ledger.lines(n);
  lines[line - 1] = lines[line - 1].replace('read_file', 'read_fire');
  ledger.write(n, lines.map((one) => `${one}\n`).join(''));
};

describe('init', () => {
  it('makes a ledger that a program can open, and says its folder and its public key', async () => {
    const folder = path.join(room(), 'a', 'b', 'new');
    const { code, out, err } = await aga('init', folder);
    expect([code, err]).toEqual([0, []]);
    const { publicKey, guard } = await openLedger(folder);
    expect(out.slice(0, 2)).toEqual([`Ledger: ${folder}`, `Public key: ${publicKey}`]);
    expect(fs.readdirSync(folder).sort()).toEqual(['.gitignore', '000001.jsonl', 'key']);
    expect(fs.readFileSync(path.join(folder, '.gitignore'), 'utf8')).toBe('*\n');
    expect(fs.readFileSync(path.join(folder, 'key'), 'utf8')).toMatch(/^[0-9a-f]{64}\n$/);
    expect(out.join('\n')).not.toContain(fs.readFileSync(path.join(folder, 'key'), 'utf8').trim());
    expect(fs.readdirSync(path.dirname(folder))).toEqual(['new']);
    expect(await guard('t', {}, () => 'ran')).toBe('ran');
  });

  it('says what it has made where errors go when nobody reads its output', async () => {
    const folder = path.join(room(), 'new'), err: string[] = [];
    expect(await run(['init', folder], () => Promise.reject(refusal('EPIPE')), async (line) => { err.push(line); })).toBe(0);
    expect(err.slice(0, 2)).toEqual([`Ledger: ${folder}`, `Public key: ${(await openLedger(folder)).publicKey}`]);
  });

  if (onWindows) it('takes a path in the long form of Windows', async () => {
    const folder = path.join(room(), 'new');
    expect((await aga('init', `\\\\?\\${folder}`)).code).toBe(0);
    expect(fs.readdirSync(folder).sort()).toEqual(['.gitignore', '000001.jsonl', 'key']);
  });

  it.skipIf(onWindows)('says that the ledger is there when the folder above it cannot be flushed', async () => {
    const above = room(), folder = path.join(above, 'new');
    disk.step = ({ what, name }) => { if (what === 'flush' && name === path.basename(above)) throw refusal('EINVAL'); };
    const { code, out, err } = await aga('init', folder);
    expect([code, out]).toEqual([1, []]);
    expect(err[0]).toContain(`The ledger was made in ${folder}, but`);
    expect(fs.readdirSync(folder).sort()).toEqual(['.gitignore', '000001.jsonl', 'key']);
  });

  it('gives each ledger a key of its own', async () => {
    const folder = room();
    const keys = await Promise.all(['x', 'y'].map(async (name) => (await aga('init', path.join(folder, name))).out[1]));
    expect(new Set(keys).size).toBe(2);
  });

  it('takes a short name for a folder in the home folder', async () => {
    home.folder = room();
    expect((await aga('init', 'my_shop-2')).out[0]).toBe(`Ledger: ${path.join(home.folder, '.aga-ledger', 'my_shop-2')}`);
    expect((await openLedger('my_shop-2')).folder).toBe(path.join(home.folder, '.aga-ledger', 'my_shop-2'));
  });

  it.each(['', path.join('from', 'here')])('takes no short name for a user whose home folder is given as "%s"', async (given) => {
    home.folder = given;
    const { code, out, err } = await aga('init', 'shop');
    expect([code, out, err]).toEqual([1, [], ['aga-ledger: This user has no home folder. Give the full path of the ledger.']]);
  });

  it('changes nothing that is there already', async () => {
    const ledger = await made(2);
    const before = ledger.snapshot();
    const { code, out, err } = await aga('init', ledger.folder);
    expect([code, out]).toEqual([1, []]);
    expect(err[0]).toContain('is there already');
    expect(ledger.snapshot()).toEqual(before);
    // An empty folder and a file count too.
    const empty = beside(ledger, 'empty'), file = beside(ledger, 'file');
    fs.mkdirSync(empty);
    fs.writeFileSync(file, 'mine');
    expect([(await aga('init', empty)).code, (await aga('init', file)).code]).toEqual([1, 1]);
    expect([fs.readdirSync(empty), fs.readFileSync(file, 'utf8')]).toEqual([[], 'mine']);
    expect(fs.readdirSync(path.dirname(ledger.folder)).sort()).toEqual(['empty', 'file', 'shop']);
  });

  it('puts everything on disk before the folder gets its name', async () => {
    const folder = room();
    disk.step = ({ what }) => { if (what === 'rename') expect(fs.existsSync(path.join(folder, 'x', 'new'))).toBe(false); };
    await aga('init', path.join(folder, 'x', 'new'));
    const named = disk.calls.indexOf('rename new');
    for (const name of ['.gitignore', 'key', '000001.jsonl']) {
      expect(disk.calls).toContain(`open ${name} wx`);
      expect(disk.calls.indexOf(`flush ${name}`)).toBeGreaterThan(-1);
      expect(disk.calls.indexOf(`flush ${name}`)).toBeLessThan(named);
    }
    if (onWindows) return;
    expect(disk.calls.findIndex((one) => one.startsWith('flush .aga-ledger-'))).toBeGreaterThan(disk.calls.indexOf('flush 000001.jsonl'));
    // The folder above was made for it, so its own name has to last as well.
    expect(disk.calls.filter((one) => one.startsWith('flush ')).slice(-2)).toEqual(['flush x', `flush ${path.basename(folder)}`]);
    expect(disk.calls.indexOf('flush x')).toBeGreaterThan(named);
  });

  it('leaves nothing behind when the folder cannot get its name', async () => {
    const folder = room();
    disk.step = ({ what }) => { if (what === 'rename') throw refusal('ENOSPC'); };
    const { code, err } = await aga('init', path.join(folder, 'new'));
    expect(code).toBe(1);
    expect(err[0]).toContain('planted ENOSPC');
    expect(fs.readdirSync(folder)).toEqual(['shop']);
  });

  if (onWindows) it('tries again when another program holds the new folder for a moment', async () => {
    const folder = room();
    let left = 2;
    disk.step = ({ what }) => { if (what === 'rename' && left-- > 0) throw refusal('EPERM'); };
    expect((await aga('init', path.join(folder, 'new'))).code).toBe(0);
    expect(fs.readdirSync(folder).sort()).toEqual(['new', 'shop']);
  });

  it('gives way to another one that was quicker', async () => {
    const folder = path.join(room(), 'new');
    disk.step = ({ what }) => {
      if (what !== 'rename') return;
      fs.mkdirSync(folder);
      fs.writeFileSync(path.join(folder, 'key'), 'of the other');
    };
    const { code, err } = await aga('init', folder);
    expect(code).toBe(1);
    expect(err[0]).toContain('is there already');
    expect(fs.readdirSync(folder)).toEqual(['key']);
    expect(fs.readdirSync(path.dirname(folder)).sort()).toEqual(['new', 'shop']);
  });

  it.each(['folder', 'file', 'link'])('refuses a place that git works in: .git as a %s', async (kind) => {
    const parent = room(), work = path.join(parent, 'work');
    fs.mkdirSync(path.join(work, 'deep'), { recursive: true });
    if (kind === 'file') fs.writeFileSync(path.join(work, '.git'), 'gitdir: elsewhere'); else fs.mkdirSync(path.join(work, '.git'));
    if (kind === 'link') fs.symlinkSync(path.join(work, 'deep'), path.join(parent, 'link'), 'junction');
    const place = kind === 'link' ? path.join(parent, 'link') : path.join(work, 'deep');
    const { code, err } = await aga('init', path.join(place, 'not', 'yet', 'new'));
    expect(code).toBe(1);
    expect(err[0]).toContain('where git works');
    expect(fs.readdirSync(path.join(work, 'deep'))).toEqual([]);
  });

  it.skipIf(onWindows)('keeps the folder and the key to its user', async () => {
    const folder = path.join(room(), 'x', 'new');
    await aga('init', folder);
    const modeOf = (file: string): number => fs.statSync(file).mode & 0o777;
    expect([path.dirname(folder), folder, path.join(folder, 'key'), path.join(folder, '000001.jsonl')].map(modeOf)).toEqual([0o700, 0o700, 0o600, 0o600]);
  });
});

describe('export', () => {
  it('writes the current record as a bundle that verifies, and replaces no file', async () => {
    const ledger = await made(5), file = beside(ledger, 'out.json');
    expect(await aga('export', ledger.folder, file)).toEqual({
      code: 0, out: [`Record 1 of ${ledger.folder}: 5 receipts in ${file}`, `Public key: ${ledger.signer.publicKeyHex}`], err: [],
    });
    expect(exported(file, ledger)).toEqual({ verdict: 'VERIFIED', ids: idsOf(ledger, 1) });
    // Its checkpoint is the seal that the check has made.
    expect(JSON.parse(fs.readFileSync(file, 'utf8')).checkpoint).toEqual(ledger.seal(1));
    const before = fs.readFileSync(file, 'utf8');
    const again = await aga('export', ledger.folder, file);
    expect([again.code, again.out]).toEqual([1, []]);
    expect(again.err[0]).toContain('is there already and was not replaced');
    expect(fs.readFileSync(file, 'utf8')).toBe(before);
    expect(fs.readdirSync(path.dirname(file)).sort()).toEqual(['out.json', 'shop']);
  });

  it('holds what it has read, also when another process adds a line and a seal meanwhile', async () => {
    const ledger = await made(8), file = beside(ledger, 'out.json');
    disk.reset();
    let stopped = 0;
    disk.step = ({ what, name }) => {
      if (stopped > 0 || what !== 'close' || name !== '000001.jsonl' || !disk.calls.includes('free')) return;
      stopped = 1;
      const { status, stderr } = spawnSync(process.execPath, ['--import', 'tsx', 'tests/ledger/child.ts', ledger.folder, hex(ledger.seed)], { encoding: 'utf8' });
      expect(status, stderr).toBe(0);
    };
    expect((await aga('export', ledger.folder, file)).code).toBe(0);
    expect(stopped).toBe(1);
    expect(exported(file, ledger)).toEqual({ verdict: 'VERIFIED', ids: idsOf(ledger, 1).slice(0, 8) });
    expect(ledger.seal(1).leaf_count).toBe(9);
  }, 60_000);

  it.each(['EACCES', 'EPERM', 'EROFS'])('gives a record that can be read and not written, as in a restored backup: %s', async (code) => {
    const ledger = await made(3), file = beside(ledger, 'out.json');
    const ids = idsOf(ledger, 1), torn = '{"torn":';
    ledger.write(1, `${ledger.lines(1).join('\n')}\n${torn}`);
    disk.reset();
    disk.step = ({ what, name, flags }) => {
      if (name.startsWith('000001.') && (what === 'open' ? flags !== 'r' : what === 'cut' || what === 'write')) throw refusal(code);
    };
    expect(await aga('export', ledger.folder, file)).toMatchObject({ code: 0, err: [] });
    disk.step = null;
    expect(exported(file, ledger)).toEqual({ verdict: 'VERIFIED', ids });
    // The end that was torn is still there, and nothing was flushed.
    expect(fs.readFileSync(path.join(ledger.folder, '000001.jsonl'), 'utf8').endsWith(torn)).toBe(true);
    expect(disk.calls).not.toContain('flush 000001.jsonl');
    // What could not be flushed gets no seal, so nothing new is written beside it either.
    expect(disk.calls).not.toContain('open 000001.seal.tmp w');
  }, 60_000);

  it('gives an older record, and says when there is none of that number or nothing in it', async () => {
    const ledger = await made(3), file = beside(ledger, 'out.json');
    expect((await aga('new', ledger.folder)).code).toBe(0);
    const empty = await aga('export', ledger.folder, file);
    expect([empty.code, empty.out, empty.err]).toEqual([1, [], ['Record 2 is empty. There is nothing to export.']]);
    const none = await aga('export', ledger.folder, file, '--record', '3');
    expect([none.code, none.out]).toEqual([1, []]);
    expect(none.err[0]).toContain('There is no record 3');
    expect(fs.existsSync(file)).toBe(false);
    expect((await aga('export', '--record=1', ledger.folder, file)).code).toBe(0);
    expect(exported(file, ledger)).toEqual({ verdict: 'VERIFIED', ids: idsOf(ledger, 1) });
  });

  it('gives what comes before the damage, also from a record that was marked before, and ends with 3', async () => {
    const ledger = await made(6);
    const ids = idsOf(ledger, 1);
    spoil(ledger, 1, 4);
    for (const name of ['first.json', 'second.json']) {
      const { code, out, err } = await aga('export', ledger.folder, beside(ledger, name));
      expect([code, err]).toEqual([3, ['Record 1 is damaged at line 4 (signature). The file holds the lines before that.']]);
      expect(out[0]).toContain('3 receipts');
      expect(exported(beside(ledger, name), ledger)).toEqual({ verdict: 'VERIFIED', ids: ids.slice(0, 3) });
      expect(ledger.damage(1)).toEqual({ fault: 'signature', line: 4 });
    }
  });

  it.each<[string, (lines: string[], ledger: TestLedger) => string[], number, string]>([
    ['a line that is gone', (lines) => lines.filter((_, i) => i !== 3), 3, 'line 4 (link)'],
    ['a second line after one', (lines, ledger) => [...lines, resigned(ledger.receipts(1)[5], { receipt_id: 'rcpt-0' }, ledger.signer)], 6, 'line 7 (link)'],
    ['an end that was cut below the seal', (lines) => lines.slice(0, 4), 4, 'line 5 (missing_lines)'],
  ])('gives what comes before %s, asked by the number of the record', async (_, change, count, place) => {
    const ledger = await made(6), file = beside(ledger, 'out.json');
    const ids = idsOf(ledger, 1);
    await openLedger(ledger.folder);
    ledger.write(1, change(ledger.lines(1), ledger).map((one) => `${one}\n`).join(''));
    expect(await aga('export', ledger.folder, file, '--record', '1')).toMatchObject({ code: 3, err: [`Record 1 is damaged at ${place}. The file holds the lines before that.`] });
    expect(exported(file, ledger)).toEqual({ verdict: 'VERIFIED', ids: ids.slice(0, count) });
  });

  it('tells of a mark also when the lines that are left hold, and makes no new seal for them', async () => {
    const ledger = await made(6);
    await openLedger(ledger.folder);
    ledger.write(1, ledger.lines(1).slice(0, 4).map((one) => `${one}\n`).join(''));
    expect((await aga('export', ledger.folder, beside(ledger, 'first.json'))).err[0]).toContain('line 5 (missing_lines)');
    // Nothing but the mark says any more that two lines are gone.
    ledger.remove(1, 'seal.json');
    expect(await aga('export', ledger.folder, beside(ledger, 'second.json'))).toMatchObject({
      code: 3, err: ['Record 1 has a damage mark from an earlier check. The lines in the file hold, but lines may be missing at the end.'],
    });
    expect(exported(beside(ledger, 'second.json'), ledger)).toEqual({ verdict: 'VERIFIED', ids: idsOf(ledger, 1) });
    expect([ledger.has(1, 'seal.json'), ledger.has(1, 'damaged')]).toEqual([false, true]);
  });

  it('says that the newest record is missing', async () => {
    const ledger = await made(2), file = beside(ledger, 'out.json');
    await aga('new', ledger.folder);
    await call(ledger, {});
    await openLedger(ledger.folder);
    ledger.remove(2);
    expect(await aga('export', ledger.folder, file)).toMatchObject({ code: 3, err: ['Record 2 is missing. The newest record that is there is record 1.'] });
    expect(exported(file, ledger)).toEqual({ verdict: 'VERIFIED', ids: idsOf(ledger, 1) });
    expect(await aga('export', ledger.folder, beside(ledger, 'again.json'), '--record', '1')).toMatchObject({ code: 0, err: [] });
  });

  it('says what it has written where errors go when nobody reads its output', async () => {
    const ledger = await made(2), file = beside(ledger, 'out.json'), err: string[] = [];
    expect(await run(['export', ledger.folder, file], () => Promise.reject(refusal('EPIPE')), async (line) => { err.push(line); })).toBe(0);
    expect(err).toEqual([`Record 1 of ${ledger.folder}: 2 receipts in ${file}`, `Public key: ${ledger.signer.publicKeyHex}`]);
  });

  it('tells of the damage that it has marked also when it cannot write the file', async () => {
    const ledger = await made(3), file = beside(ledger, 'out.json');
    fs.writeFileSync(file, 'mine');
    spoil(ledger, 1, 2);
    expect(await aga('export', ledger.folder, file)).toEqual({ code: 1, out: [], err: ['Record 1 is damaged at line 2 (signature).', `${file} is there already and was not replaced.`] });
    expect(fs.readFileSync(file, 'utf8')).toBe('mine');
  });

  it('says what an export needs of the file system', async () => {
    const ledger = await made(1), file = beside(ledger, 'out.json');
    links.refused = true;
    const { code, out, err } = await aga('export', ledger.folder, file);
    expect([code, out, err.length]).toEqual([1, [], 1]);
    expect(err[0]).toContain('needs a file system with hard links');
    expect(fs.readdirSync(path.dirname(file))).toEqual(['shop']);
  });

  it('writes nothing when the first line is the damage', async () => {
    const ledger = await made(3), file = beside(ledger, 'out.json');
    spoil(ledger, 1, 1);
    expect(await aga('export', ledger.folder, file)).toEqual({ code: 1, out: [], err: ['Record 1 is damaged at line 1 (signature). There is nothing before that to export.'] });
    expect(fs.existsSync(file)).toBe(false);
  });

  it('gives the lines of a record that is not the one that was sealed, and says so', async () => {
    const ledger = await made(3), again = new TestLedger(ledger.seed), file = beside(ledger, 'out.json');
    fs.writeFileSync(path.join(again.folder, 'key'), hex(ledger.seed));
    await aga('export', ledger.folder, beside(ledger, 'before.json'));
    await call(again, 1, 2, 3, 4);
    ledger.write(1, again.read(1));
    expect(await aga('export', ledger.folder, file)).toMatchObject({ code: 3, err: ['Record 1 is not the record that was sealed. The file holds its lines as they are now.'] });
    expect(exported(file, ledger)).toEqual({ verdict: 'VERIFIED', ids: idsOf(ledger, 1) });
  });

  it('says when a seal could not be read', async () => {
    const ledger = await made(3);
    ledger.write(1, '', 'seal.json');
    const { code, err } = await aga('export', ledger.folder, beside(ledger, 'out.json'));
    expect([code, err.length]).toEqual([0, 1]);
    expect(err[0]).toContain('The seal of record 1 could not be read');
  });

  it('says so too when the file cannot be written, because the next check finds a new seal', async () => {
    const ledger = await made(3), file = beside(ledger, 'out.json');
    fs.writeFileSync(file, 'mine');
    ledger.write(1, '', 'seal.json');
    const { code, err } = await aga('export', ledger.folder, file);
    expect([code, err.length]).toEqual([1, 2]);
    expect(err[0]).toContain('The seal of record 1 could not be read');
    expect(err[1]).toContain('is there already and was not replaced');
    expect((await aga('export', ledger.folder, beside(ledger, 'other.json'))).err).toEqual([]);
  });
});

describe('open', () => {
  const given = async (ledger: TestLedger, text: string | Buffer, ...more: string[]): ReturnType<typeof aga> => {
    const file = beside(ledger, 'arguments.json');
    fs.writeFileSync(file, text);
    return aga('open', ledger.folder, file, ...more);
  };

  it('prints for each receipt that fits what proves it, and whoever has the bundle can check that', async () => {
    const ledger = await made();
    await call(ledger, { b: 1, a: 'x' }, { b: 2, a: 'x' }, { a: 'x', b: 1 });
    await aga('new', ledger.folder);
    await call(ledger, { a: 'x', b: 1 });
    const { code, out, err } = await given(ledger, '\ufeff{ "b": 1.0, "a": "\\u0078" }');
    expect([code, err]).toEqual([0, []]);
    const lines = out.map((line) => JSON.parse(line) as { record: number; receipt_id: string; arguments_key: string; arguments: string });
    const [first, , third] = idsOf(ledger, 1), [fourth] = idsOf(ledger, 2);
    expect(lines.map((one) => [one.record, one.receipt_id])).toEqual([[1, first], [1, third], [2, fourth]]);
    for (const { record, receipt_id, arguments_key, arguments: text } of lines) {
      expect(text).toBe('{"a":"x","b":1}');
      const receipt = ledger.receipts(record).filter((one) => one.receipt_id === receipt_id);
      expect(receipt).toHaveLength(1);
      expect(createHmac('sha256', Buffer.from(arguments_key, 'hex')).update(text).digest('hex')).toBe(receipt[0].arguments_hash);
    }
    // One key opens one call: it is not the secret from which all are made.
    expect(new Set(lines.map((one) => one.arguments_key)).size).toBe(3);
    const secret = createHmac('sha256', ledger.seed).update('aga-ledger/1 salt').digest('hex');
    expect(out.join()).not.toContain(secret);
    expect((await given(ledger, '{"a":"x","b":1}', '--record', '2')).out).toHaveLength(1);
  });

  it('says that none fits, and how many can never be opened', async () => {
    const ledger = await made(3);
    expect(await given(ledger, '{"n":7}')).toEqual({ code: 1, out: [], err: ['These arguments fit none of 3 receipts.'] });
    await call(ledger, undefined, new Date());
    expect(await given(ledger, '{"n":7}')).toEqual({
      code: 1, out: [], err: ['These arguments fit none of 5 receipts. 2 receipts can never be opened: the call had no arguments, or none that could be read.'],
    });
  });

  it('answers for one receipt', async () => {
    const ledger = await made(2);
    await call(ledger, undefined, new Date());
    const [zero, one, without, unreadable] = idsOf(ledger, 1);
    const about = (id: string): ReturnType<typeof aga> => given(ledger, '{"n":0}', '--id', id);
    expect(await about(zero)).toMatchObject({ code: 0, err: [] });
    expect(await about(one)).toEqual({ code: 1, out: [], err: [`Receipt ${one} was made for other arguments.`] });
    expect(await about(without)).toEqual({ code: 1, out: [], err: [`Receipt ${without} can never be opened: the call had no arguments.`] });
    expect(await about(unreadable)).toEqual({ code: 1, out: [], err: [`Receipt ${unreadable} can never be opened: the arguments of the call could not be read.`] });
    expect(await about('rcpt-0')).toEqual({ code: 1, out: [], err: ['There is no receipt rcpt-0.'] });
    await aga('new', ledger.folder);
    expect((await given(ledger, '{"n":0}', '--id', zero, '--record', '2')).err).toEqual([`There is no receipt ${zero} in record 2.`]);
  });

  it('takes nothing from a line that was changed, and says that it left out what is no receipt', async () => {
    const ledger = await made(3);
    const [zero, one, two] = idsOf(ledger, 1), lines = ledger.lines(1);
    ledger.write(1, `${lines[0].replace(/"arguments_hash":"[0-9a-f]{64}"/, '"arguments_hash":""')}\nno receipt\n${lines[2]}\n`);
    const about = (n: number, id: string): ReturnType<typeof aga> => given(ledger, `{"n":${n}}`, '--id', id);
    expect(await about(2, two)).toMatchObject({ code: 0, err: [] });
    expect(await about(0, zero)).toEqual({ code: 1, out: [], err: [`The line of receipt ${zero} was changed after it was signed. It does not show which arguments the call had.`] });
    expect(await about(1, one)).toEqual({ code: 1, out: [], err: [`There is no receipt ${one}. Lines left out because they are no receipt of this ledger: 1.`] });
    expect((await given(ledger, '{"n":7}')).err[0]).toContain('fit none of 2 receipts');
    expect((await given(ledger, '{"n":7}')).err[0]).toMatch(/ Lines left out because they are no receipt of this ledger: 1\.$/);
  });

  it.each([
    ['no JSON', '{"n":'], ['one name twice', '{"n":0,"n":0}'], ['bytes that are not UTF-8', Buffer.from('7b226e223a22ff227d', 'hex')],
    ['a number out of range', '{"n":1e400}'], ['101 levels', `${'['.repeat(102)}${']'.repeat(102)}`],
  ])('refuses arguments that it cannot hash: %s', async (_, text) => {
    const { code, out, err } = await given(await made(1), text);
    expect([code, out, err.length]).toEqual([1, [], 1]);
    expect(err[0]).toMatch(/holds no JSON in UTF-8|cannot be hashed/);
  });

  it('changes nothing, also beside a line that a dead writer has left', async () => {
    const ledger = await made(2);
    ledger.write(1, `${ledger.read(1)}{"algorithm"`);
    const before = ledger.snapshot();
    expect((await given(ledger, '{"n":1}')).code).toBe(0);
    expect(ledger.snapshot()).toEqual(before);
  });
});

describe('new', () => {
  it('shows the damage, and from then on a program goes on in the next record', async () => {
    const ledger = await made(3);
    const { guard } = await openLedger(ledger.folder);
    spoil(ledger, 1, 3);
    await expect(guard('read_file', {}, () => undefined)).rejects.toMatchObject({ code: 'damaged' });
    const { code, out, err } = await aga('new', ledger.folder);
    expect([code, err]).toEqual([0, []]);
    expect(out).toEqual([
      expect.stringMatching(/^Record 1 is damaged at line 3 \(signature\)\. Found 20\d\d-\d\d-\d\dT[0-9:.]+Z\.$/),
      'What comes before the damage can be exported with --record.', 'The next receipt goes into record 2.',
    ]);
    expect(ledger.names()).toEqual(['000001.jsonl', '000001.seal.json', '000001.seen', '000002.jsonl', 'key']);
    await guard('read_file', {}, () => undefined);
    expect(ledger.lines(2)).toHaveLength(1);
    expect(ledger.verdict(2)).toBe('VERIFIED');
    expect((await openLedger(ledger.folder)).publicKey).toBe(ledger.signer.publicKeyHex);
  });

  it('finds damage that nobody has met: in the last line, and above what a call reads of a sealed record', async () => {
    for (const line of [40, 2]) {
      const ledger = await made(40);
      await openLedger(ledger.folder);
      expect(ledger.seal(1).leaf_count).toBe(40);
      spoil(ledger, 1, line);
      const { code, out } = await aga('new', ledger.folder);
      expect([code, out[0]]).toEqual([0, expect.stringContaining(`Record 1 is damaged at line ${line} (signature).`)]);
      expect(ledger.has(1, 'seen')).toBe(true);
    }
  });

  it('begins the next record after a sound one, and none after an empty one', async () => {
    const ledger = await made(2);
    expect(await aga('new', ledger.folder)).toEqual({ code: 0, out: ['The next receipt goes into record 2.'], err: [] });
    const before = ledger.snapshot();
    expect(await aga('new', ledger.folder)).toEqual({ code: 0, out: ['The next receipt goes into record 2.'], err: [] });
    expect(ledger.snapshot()).toEqual(before);
  });

  it('gives no number twice when the newest record is gone and its seal is left', async () => {
    const ledger = await made(1);
    for (let n = 2; n <= 3; n++) { await aga('new', ledger.folder); await call(ledger, { n }); await openLedger(ledger.folder); }
    ledger.remove(3);
    await expect(call(ledger, {})).rejects.toMatchObject({ code: 'damaged' });
    const { code, out } = await aga('new', ledger.folder);
    expect(code).toBe(0);
    expect(out).toEqual([expect.stringContaining('Record 3 is missing.'), 'The next receipt goes into record 4.']);
    await call(ledger, {});
    expect([ledger.has(3), ledger.lines(4).length]).toEqual([false, 1]);
  });

  it('changes nothing more when the damage cannot be marked', async () => {
    // Above what a call reads, so that only the check can have found it.
    const ledger = await made(40);
    await openLedger(ledger.folder);
    spoil(ledger, 1, 2);
    const before = ledger.snapshot();
    disk.step = ({ what, name }) => { if (what === 'open' && name === '000001.damaged') throw refusal('EACCES'); };
    const { code, out, err } = await aga('new', ledger.folder);
    expect([code, out, err]).toEqual([1, [], [`aga-ledger: Record 1 is damaged at line 2 (signature). This could not be noted in ${ledger.folder}, and nothing was written there.`]]);
    expect(ledger.snapshot()).toEqual(before);
  });

  it('begins no record above a file that does not belong here', async () => {
    const ledger = await made(1), stray = path.join(ledger.folder, '999999.seal.json');
    fs.writeFileSync(stray, '{}');
    const { code, out, err } = await aga('new', ledger.folder);
    expect([code, out]).toEqual([1, []]);
    expect(err[0]).toContain('Records below number 999999 are missing.');
    expect([ledger.has(1_000_000), ledger.has(999_999, 'damaged')]).toEqual([false, false]);
    fs.rmSync(stray);
    // What the check has marked by then is shown once, and then the ledger is in use again.
    expect((await aga('new', ledger.folder)).code).toBe(0);
    await call(ledger, {});
    expect(ledger.names().filter((name) => name.endsWith('.jsonl'))).toEqual(['000001.jsonl', '000102.jsonl']);
  }, 60_000);

  it('ends what another one has begun that was killed before it could note that the mark was shown', async () => {
    const ledger = await made(3);
    const { guard } = await openLedger(ledger.folder);
    spoil(ledger, 1, 3);
    disk.step = ({ what, name }) => { if (what === 'rename' && name === '000001.seen') throw refusal('EIO'); };
    expect((await aga('new', ledger.folder)).code).toBe(1);
    disk.reset();
    expect([ledger.has(1, 'damaged'), ledger.has(2)]).toEqual([true, true]);
    await expect(guard('read_file', {}, () => undefined)).rejects.toMatchObject({ code: 'damaged' });
    expect([ledger.lines(1).length, ledger.lines(2).length]).toEqual([3, 0]);
    expect((await aga('new', ledger.folder)).out).toHaveLength(3);
    expect([ledger.has(1, 'seen'), ledger.has(1, 'damaged'), ledger.has(3)]).toEqual([true, false, false]);
    await guard('read_file', {}, () => undefined);
    expect(ledger.lines(2)).toHaveLength(1);
  });

  it('keeps a mark that it could not show', async () => {
    const ledger = await made(3);
    spoil(ledger, 1, 3);
    const err: string[] = [];
    expect(await run(['new', ledger.folder], () => Promise.reject(refusal('EPIPE')), async (line) => { err.push(line); })).toBe(1);
    expect(err).toEqual(['aga-ledger: planted EPIPE']);
    expect([ledger.has(1, 'damaged'), ledger.has(1, 'seen')]).toEqual([true, false]);
  });

  it('shows a mark whose text is lost', async () => {
    const ledger = await made(3);
    ledger.write(1, '', 'damaged');
    expect((await aga('new', ledger.folder)).out).toEqual(['Record 1 has a damage mark whose text is lost.', 'The next receipt goes into record 2.']);
  });

  it('goes on after a record that is empty beside its seal, and after one that was signed with changed members', async () => {
    const ledger = await made(3);
    await openLedger(ledger.folder);
    const [first] = ledger.receipts(1);
    ledger.write(1, '');
    expect((await aga('new', ledger.folder)).out[0]).toContain('Record 1 is damaged at line 1 (missing_lines).');
    ledger.write(2, `${resigned(first, { gateway_id: 'aga-ledger/1/9' }, ledger.signer)}\n`);
    expect((await aga('new', ledger.folder)).out[0]).toContain('Record 2 is damaged at line 1 (gateway_id).');
    await call(ledger, {});
    expect(ledger.verdict(3)).toBe('VERIFIED');
  });
});

describe('a key that is not there or not the right one', () => {
  const commands = (ledger: TestLedger): string[][] => {
    const file = beside(ledger, 'arguments.json');
    fs.writeFileSync(file, '{"n":0}');
    return [['export', ledger.folder, beside(ledger, 'out.json')], ['open', ledger.folder, file], ['new', ledger.folder]];
  };
  const states: Array<[string, (ledger: TestLedger) => void]> = [
    ['with lines', () => undefined],
    ['whose current record is empty', (ledger) => ledger.write(2, '')],
    ['whose current record is marked', (ledger) => ledger.write(1, '', 'damaged')],
    ['with a line that a dead writer has left', (ledger) => ledger.write(1, `${ledger.read(1)}{"algorithm"`)],
  ];

  it.each(states)('stops every command before a byte changes, in a ledger %s', async (_, change) => {
    for (const key of [null, '', 'ab'.repeat(20), 'g'.repeat(64), '01'.repeat(32)]) {
      const ledger = await made(2);
      change(ledger);
      const file = path.join(ledger.folder, 'key');
      if (key === null) fs.rmSync(file); else fs.writeFileSync(file, key);
      const before = ledger.snapshot();
      for (const command of commands(ledger)) {
        const { code, out, err } = await aga(...command);
        expect([command[0], code, out, err]).toEqual([command[0], 1, [], [expect.stringMatching(/^aga-ledger: .*\bkey\b/)]]);
        if (key) expect(err[0]).not.toContain(key);
      }
      expect(ledger.snapshot()).toEqual(before);
      expect(fs.existsSync(beside(ledger, 'out.json'))).toBe(false);
    }
  });

  it('nor does a command make a record where there is none', async () => {
    const ledger = await made();
    ledger.remove(1);
    for (const command of commands(ledger)) expect((await aga(...command)).code).toBe(1);
    expect(ledger.names()).toEqual(['key']);
    const nowhere = beside(ledger, 'nowhere');
    expect((await aga('new', nowhere)).code).toBe(1);
    expect(fs.existsSync(nowhere)).toBe(false);
  });
});

describe('a command that is written wrongly', () => {
  it.each<[string, string[]]>([
    ['no command', []], ['another command', ['remove', 'shop']], ['a name that every object has', ['toString', 'shop']],
    ['no ledger', ['new']], ['one name too many', ['new', 'shop', 'x']], ['no file', ['export', 'shop']],
    ['a path from here', ['new', './shop']], ['an unknown option', ['new', 'shop', '--force']], ['an option of another command', ['export', 'shop', 'x', '--id', 'y']],
    ['an option without its value', ['export', 'shop', 'x', '--record']], ['an option given twice', ['export', 'shop', 'x', '--record', '1', '--record', '2']],
    ['record 0', ['export', 'shop', 'x', '--record', '0']], ['a record that is no number', ['open', 'shop', 'x', '--record', '1e1']],
  ])('ends with 2 and says how it is written: %s', async (_, args) => {
    home.folder = room();
    const { code, out, err } = await aga(...args);
    expect([code, out, err.length]).toEqual([2, [], 1]);
    expect(err[0].endsWith(`\n\n${USAGE}`)).toBe(true);
    expect(fs.readdirSync(home.folder)).toEqual(['shop']);
  });
});

it('no argument, and no hash that anybody could test a guess with, is in any file', async () => {
  const ledger = await made(), marker = 'a-secret-argument';
  await call(ledger, { [marker]: marker }, [marker], marker);
  await aga('export', ledger.folder, beside(ledger, 'out.json'));
  const all = [...Object.values(ledger.snapshot()), fs.readFileSync(beside(ledger, 'out.json'), 'utf8')].join('\n');
  expect(all).toContain('read_file');
  expect(all).not.toContain(marker);
  for (const text of [`{"${marker}":"${marker}"}`, `["${marker}"]`, `"${marker}"`]) expect(all).not.toContain(createHash('sha256').update(text).digest('hex'));
});
