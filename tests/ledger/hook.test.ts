/** The recorder: what it answers for each event, what it leaves on disk, and what it says at the start of a session. */
import { createHash, createHmac } from 'node:crypto';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { answer, type Answer } from '../../src/ledger/hook.js';
import { lockName, tryName } from '../../src/ledger/lock.js';
import { glanceAt } from '../../src/ledger/record.js';
import { generateSigner } from '../../src/sep/crypto.js';
import { UNCANONICALIZABLE_ARGS_HASH } from '../../src/sep/receipt.js';
import { disk, refusal } from './disk.js';
import { resigned, TestLedger } from './ledger.js';

/** How often the key file cannot be opened, because another program holds it. */
const key = vi.hoisted(() => ({ isHeldFor: 0 }));
vi.mock('node:fs', async (importOriginal) => {
  const real = (await import('./disk.js')).wrap(await importOriginal<typeof import('node:fs')>());
  const readFileSync = ((file: string, options?: 'utf8') => {
    if (path.basename(file) === 'key' && key.isHeldFor > 0) {
      key.isHeldFor -= 1;
      throw refusal('EBUSY');
    }
    return real.readFileSync(file, options);
  }) as typeof real.readFileSync;
  return { ...real, readFileSync };
});
const home = vi.hoisted(() => ({ folder: '' }));
vi.mock('node:os', async (importOriginal) => ({ ...(await importOriginal<typeof import('node:os')>()), homedir: () => home.folder }));
/** A system on which no name can be held. */
const lock = vi.hoisted(() => ({ isBroken: false }));
vi.mock('../../src/ledger/lock.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../src/ledger/lock.js')>();
  const { LedgerError } = await import('../../src/ledger/error.js');
  const underLock: typeof real.underLock = (name, limitMs, body) =>
    lock.isBroken ? Promise.reject(new LedgerError('platform', 'planted')) : real.underLock(name, limitMs, body);
  return { ...real, underLock };
});

/** Lets a test step in between the check of a ledger and the look at the names in its folder. */
const between = vi.hoisted(() => ({ step: null as null | (() => void) }));
vi.mock('../../src/ledger/record.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../src/ledger/record.js')>();
  return { ...real, glanceAt: (folder: string) => { between.step?.(); return real.glanceAt(folder); } };
});

const fs = process.getBuiltinModule('node:fs');
const system = Object.getOwnPropertyDescriptor(process, 'platform') as PropertyDescriptor;
const versions = Object.getOwnPropertyDescriptor(process, 'versions') as PropertyDescriptor;
beforeEach(() => { disk.reset(); lock.isBroken = false; key.isHeldFor = 0; between.step = null; });
afterEach(() => { Object.defineProperty(process, 'platform', system); Object.defineProperty(process, 'versions', versions); });
const onAnotherSystem = (): void => { Object.defineProperty(process, 'platform', { ...system, value: 'darwin' }); };

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex');
const keyFile = (ledger: TestLedger): string => path.join(ledger.folder, 'key');
/** A ledger as `aga-ledger init` leaves it. */
const made = (): TestLedger => {
  const ledger = new TestLedger();
  fs.writeFileSync(keyFile(ledger), `${Buffer.from(ledger.seed).toString('hex')}\n`);
  return ledger;
};
/** The hash worked out without the module that makes it. */
const hashOf = (ledger: TestLedger, id: string, text: string): string => {
  const secret = createHmac('sha256', ledger.seed).update('aga-ledger/1 salt').digest();
  const key = createHmac('sha256', secret).update(Buffer.concat([Buffer.from('aga-ledger/1 arguments'), Buffer.of(0), Buffer.from(id)])).digest();
  return createHmac('sha256', key).update(text).digest('hex');
};

/** What the runtime sends before a call, with some members changed. One that is undefined is left out. */
const before = (more: Record<string, unknown> = {}): Record<string, unknown> => ({
  session_id: 'a-session', cwd: '/a/project', hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'ls' }, tool_use_id: 'toolu_01', ...more,
});
/** Asks the recorder. An object is sent as JSON, and `late` says how much of its four seconds has gone. */
const ask = (ledger: TestLedger, event: unknown, rulesFile?: string, late = 0): Promise<Answer> => {
  const bytes = event instanceof Uint8Array ? event : Buffer.from(typeof event === 'string' ? event : JSON.stringify(event));
  return answer(ledger.folder, rulesFile, () => Promise.resolve(bytes), performance.now() - late);
};
/** The codes of the calls that are in no record, each beside its time. */
const gaps = (ledger: TestLedger): string[] => {
  const file = path.join(ledger.folder, 'gaps.txt');
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split('\n').slice(0, -1).map((line) => {
    expect(new Date(line.slice(0, 24)).toISOString()).toBe(line.slice(0, 24));
    return line.slice(25);
  });
};
const withoutGaps = (ledger: TestLedger): Record<string, string> => { const { 'gaps.txt': _, ...files } = ledger.snapshot(); return files; };
const spoil = (ledger: TestLedger, n: number, line: number): void => {
  const lines = ledger.lines(n);
  lines[line - 1] = lines[line - 1].replace('Bash', 'Bosh');
  ledger.write(n, lines.map((one) => `${one}\n`).join(''));
};
/** Puts `count` receipts into record 1 at once, as that many calls would have left them. It needs one call before. */
const fill = (ledger: TestLedger, count: number, name: string): void => {
  const [first] = ledger.receipts(1);
  let previous_receipt_hash = '';
  ledger.write(1, Array.from({ length: count }, (_, i) => {
    const line = resigned(first, { receipt_id: `rcpt-${name}-${i}`, previous_receipt_hash }, ledger.signer);
    previous_receipt_hash = sha256(line);
    return `${line}\n`;
  }).join(''));
};
/** Keeps the lock from the recorder while `body` runs. */
const whileHeld = async <T>(ledger: TestLedger, body: () => Promise<T>): Promise<T> => {
  const attempt = tryName(lockName(ledger.signer.publicKeyHex));
  if (!('release' in attempt)) throw new Error('the name is not free');
  try { return await body(); } finally { attempt.release(); }
};

const unusable: Array<[string, string | Uint8Array]> = [
  ['nothing', ''],
  ['no JSON', 'Bash'],
  ['a list', '[]'],
  ['null', 'null'],
  ['an object without an event', '{}'],
  ['an event without a name', '{"hook_event_name":1}'],
  ['one name twice', '{"hook_event_name":"PreToolUse","tool_name":"a","tool_name":"b"}'],
  ['bytes that are no UTF-8', Buffer.concat([Buffer.from('{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":"'), Buffer.of(0xff), Buffer.from('"}')])],
  ['a call without a tool', JSON.stringify(before({ tool_name: undefined }))],
  ['a tool without a name', JSON.stringify(before({ tool_name: '' }))],
  ['a tool with a long name', JSON.stringify(before({ tool_name: 'x'.repeat(129) }))],
  ['a tool whose name is not ASCII', JSON.stringify(before({ tool_name: 'B\u00e4sh' }))],
  ['a call id that is long', JSON.stringify(before({ tool_use_id: 'x'.repeat(129) }))],
  ['a call id that is no text', JSON.stringify(before({ tool_use_id: 7 }))],
];

describe('the recorder without rules', () => {
  it('writes down the tool, the call and a hash of its arguments, and says nothing', async () => {
    const ledger = made();
    expect(await ask(ledger, before())).toEqual({ code: 0 });
    const [receipt] = ledger.receipts(1);
    expect(receipt).toMatchObject({
      request_id: 'toolu_01', method: 'hook/PreToolUse', tool_name: 'Bash', decision: 'PERMITTED', reason: 'not_judged', gateway_id: 'aga-ledger/1/1',
      policy_reference: '74ac281c870b8a6d61c8618f12e1fc923266a0a9261411c2cde8e0715303ac91', arguments_hash: hashOf(ledger, receipt.receipt_id, '{"command":"ls"}'),
    });
    expect(ledger.verdict(1)).toBe('VERIFIED');
    expect(ledger.names()).toEqual(['000001.jsonl', 'key']);
  });

  it('takes a call that has no id or no arguments', async () => {
    const ledger = made();
    for (const more of [{ tool_use_id: undefined }, { tool_use_id: null }, { tool_input: undefined }]) expect(await ask(ledger, before(more))).toEqual({ code: 0 });
    const receipts = ledger.receipts(1);
    expect(receipts.map((one) => one.request_id)).toEqual([null, null, 'toolu_01']);
    expect(receipts.map((one) => one.arguments_hash === '')).toEqual([false, false, true]);
    expect(gaps(ledger)).toEqual([]);
  });

  it('writes down a call whose arguments cannot be hashed', async () => {
    const ledger = made();
    const nested = Array.from({ length: 101 }).reduce<unknown>((inner) => [inner], 1);
    for (const event of [before({ tool_input: { a: '\ud800' } }), before({ tool_input: { '\ud800': 1 } }), before({ tool_input: nested }), JSON.stringify(before({ tool_input: { a: 7 } })).replace('7', '1e400')]) {
      expect(await ask(ledger, event)).toEqual({ code: 0 });
    }
    const receipts = ledger.receipts(1);
    expect(receipts.map((one) => one.arguments_hash)).toEqual(Array(4).fill(UNCANONICALIZABLE_ARGS_HASH));
    expect(receipts.map((one) => [one.decision, one.reason])).toEqual(Array(4).fill(['PERMITTED', 'not_judged']));
  });

  it.each<[string, string, (ledger: TestLedger) => void]>([
    ['key', 'the key file is gone', (ledger) => { fs.rmSync(keyFile(ledger)); }],
    ['key', 'the key file holds something else', (ledger) => { fs.writeFileSync(keyFile(ledger), 'x'); }],
    ['key', 'the key is another one', (ledger) => { fs.writeFileSync(keyFile(ledger), Buffer.from(generateSigner().seed).toString('hex')); }],
    ['key', 'another program keeps the key file', () => { key.isHeldFor = Infinity; }],
    ['damaged', 'the folder has no record', (ledger) => { ledger.remove(1); }],
    ['write', 'the disk is full', () => { disk.step = ({ what, name }) => { if (what === 'write' && name === '000001.jsonl') throw refusal('ENOSPC'); }; }],
    ['write', 'the disk is full after some bytes', () => {
      let left = 40;
      disk.step = ({ what, name }) => {
        if (what !== 'write' || name !== '000001.jsonl') return undefined;
        if (left === 0) throw refusal('ENOSPC');
        const taken = left;
        left = 0;
        return taken;
      };
    }],
    ['platform', 'the system is another one', onAnotherSystem],
    ['platform', 'no name can be held', () => { lock.isBroken = true; }],
  ])('lets the call go on and notes the gap "%s" when %s', async (code, _, spoiled) => {
    const ledger = made();
    await ask(ledger, before());
    spoiled(ledger);
    const files = withoutGaps(ledger);
    expect(await ask(ledger, before())).toEqual({ code: 0 });
    expect(gaps(ledger)).toEqual([code]);
    expect(withoutGaps(ledger)).toEqual(files);
  });

  it('lets the call go on and notes the gap "busy" when the lock stays taken', async () => {
    const ledger = made();
    const since = performance.now();
    expect(await whileHeld(ledger, () => ask(ledger, before()))).toEqual({ code: 0 });
    expect(performance.now() - since).toBeLessThan(4_000);
    expect([gaps(ledger), ledger.read(1)]).toEqual([['busy'], '']);
  });

  it('waits for its turn while another writer has the lock', async () => {
    const ledger = made(), attempt = tryName(lockName(ledger.signer.publicKeyHex));
    if (!('release' in attempt)) throw new Error('the name is not free');
    setTimeout(attempt.release, 300);
    expect(await ask(ledger, before())).toEqual({ code: 0 });
    expect([gaps(ledger), ledger.lines(1).length]).toEqual([[], 1]);
  });

  it('tries a key file again that another program holds for a moment', async () => {
    const ledger = made();
    key.isHeldFor = 3;
    expect(await ask(ledger, before())).toEqual({ code: 0 });
    expect([gaps(ledger), ledger.lines(1).length]).toEqual([[], 1]);
    key.isHeldFor = 3;
    expect(await lineFor(ledger)).toContain(': 1 call, last ');
  });

  it.each(unusable)('lets the call go on and notes the gap "input" for %s', async (_, event) => {
    const ledger = made();
    expect(await ask(ledger, event)).toEqual({ code: 0 });
    expect([gaps(ledger), ledger.read(1)]).toEqual([['input'], '']);
  });

  it('ends after four seconds when its input does not', async () => {
    const ledger = made();
    const since = performance.now();
    expect(await answer(ledger.folder, undefined, () => new Promise(() => undefined), since)).toEqual({ code: 0 });
    expect(performance.now() - since).toBeGreaterThan(3_900);
    expect(await answer(ledger.folder, undefined, () => Promise.reject(new Error('planted')))).toEqual({ code: 0 });
    expect(gaps(ledger)).toEqual(['late', 'input']);
  });

  it('lets the call go on when not even the gap can be noted', async () => {
    const ledger = made();
    fs.rmSync(ledger.folder, { recursive: true });
    expect(await ask(ledger, before())).toEqual({ code: 0 });
    expect(await ask(ledger, 'x')).toEqual({ code: 0 });
    expect(fs.existsSync(ledger.folder)).toBe(false);
  });

  it('goes on in the next record when it finds damage', async () => {
    const ledger = made();
    for (let i = 0; i < 3; i++) await ask(ledger, before());
    spoil(ledger, 1, 3);
    const spoiled = ledger.read(1);
    expect(await ask(ledger, before())).toEqual({ code: 0 });
    expect(ledger.damage(1)).toEqual({ fault: 'signature', line: 3 });
    expect([ledger.read(1), ledger.receipts(2).length, gaps(ledger)]).toEqual([spoiled, 1, []]);
    expect(ledger.verdict(2)).toBe('VERIFIED');
  });

  it('begins no record when it cannot mark the damage', async () => {
    const ledger = made();
    await ask(ledger, before());
    spoil(ledger, 1, 1);
    disk.step = ({ what, name }) => { if (what === 'open' && name === '000001.damaged') throw refusal('EACCES'); };
    expect(await ask(ledger, before())).toEqual({ code: 0 });
    expect([gaps(ledger), ledger.names()]).toEqual([['damaged'], ['000001.jsonl', 'gaps.txt', 'key']]);
  });

  it('does nothing about any other event', async () => {
    const ledger = made();
    const files = ledger.snapshot();
    for (const hook_event_name of ['PostToolUse', 'Stop', 'pretooluse', '']) expect(await ask(ledger, before({ hook_event_name }))).toEqual({ code: 0 });
    expect(ledger.snapshot()).toEqual(files);
  });
});

/** The example of the documentation, the other way round. */
const EXAMPLE = `export const refuseIf = {
  refund_over_100: (tool, args) => tool === 'refund' && !(typeof args.amount === 'number' && args.amount > 0 && args.amount <= 100),
  no_deletes: (tool) => tool === 'delete_file',
};
`;
let files = 0;
const rulesIn = (ledger: TestLedger, text: string): string => {
  // A name of its own each time, because a module is loaded once. By its real path: in the short form that Windows can give
  // the temporary folder stands a "~", and the test runner reads the address of the module by itself.
  const file = path.join(fs.realpathSync.native(path.dirname(ledger.folder)), `rules-${files += 1}.mjs`);
  fs.writeFileSync(file, text);
  return file;
};
const policyOf = (names: string[] | null, text: string | null): string =>
  sha256(`{"emitter":"aga-ledger/1","rules":${JSON.stringify(names)},"rules_file_sha256":${text === null ? 'null' : `"${sha256(text)}"`}}`);
const refund = (amount: unknown): Record<string, unknown> => before({ tool_name: 'refund', tool_input: { amount } });

describe('the recorder with rules', () => {
  it('answers what the rules in the file say, and names them and the file in the receipt', async () => {
    const ledger = made(), file = rulesIn(ledger, EXAMPLE), policy_reference = policyOf(['no_deletes', 'refund_over_100'], EXAMPLE);
    expect(await ask(ledger, refund(20), file)).toEqual({ code: 0 });
    expect(await ask(ledger, refund(200), file)).toEqual({ code: 2, err: 'aga: refused by rule refund_over_100' });
    expect(await ask(ledger, before({ tool_name: 'delete_file' }), file)).toEqual({ code: 2, err: 'aga: refused by rule no_deletes' });
    const receipts = ledger.receipts(1);
    expect(receipts).toMatchObject([
      { decision: 'PERMITTED', reason: 'allowed', policy_reference }, { decision: 'DENIED', reason: 'refund_over_100', policy_reference }, { decision: 'DENIED', reason: 'no_deletes', policy_reference },
    ]);
    expect(receipts[1].arguments_hash).toBe(hashOf(ledger, receipts[1].receipt_id, '{"amount":200}'));
    expect([ledger.verdict(1), gaps(ledger)]).toEqual(['VERIFIED', []]);
  });

  it.each<[string, string, string[] | null]>([
    ['a rule that throws', "export const refuseIf = { r: () => { throw new Error('planted'); } };", ['r']],
    ['a rule that gives no answer', "export const refuseIf = { r: () => 'yes' };", ['r']],
    ['a file without rules', 'export const rules = {};', null],
    ['a file that is no program', 'export const refuseIf = {', null],
    ['a file that throws', "export const refuseIf = {}; throw new Error('planted');", null],
    ['a rule with a name that cannot be one', "export const refuseIf = { 'No-Deletes': () => false };", null],
    ['a file that is changed while it is loaded', `import { appendFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
appendFileSync(fileURLToPath(import.meta.url), '// more');
export const refuseIf = { r: () => false };`, null],
  ])('refuses for %s', async (_, text, names) => {
    const ledger = made();
    expect(await ask(ledger, before(), rulesIn(ledger, text))).toEqual({ code: 2, err: 'aga: refused (rule_failed)' });
    expect(ledger.receipts(1)).toMatchObject([{ decision: 'DENIED', reason: 'rule_failed', policy_reference: policyOf(names, text) }]);
  });

  it('refuses when there is no such file', async () => {
    const ledger = made();
    expect(await ask(ledger, before(), path.join(ledger.folder, 'gone.mjs'))).toEqual({ code: 2, err: 'aga: refused (rule_failed)' });
    expect(ledger.receipts(1)).toMatchObject([{ decision: 'DENIED', reason: 'rule_failed', policy_reference: policyOf(null, null) }]);
  });

  it('judges nothing when the file holds no rule', async () => {
    const ledger = made(), text = 'export const refuseIf = {};';
    expect(await ask(ledger, before(), rulesIn(ledger, text))).toEqual({ code: 0 });
    expect(ledger.receipts(1)).toMatchObject([{ decision: 'PERMITTED', reason: 'not_judged', policy_reference: policyOf([], text) }]);
  });

  it('refuses arguments that no rule can judge, whatever the rules are', async () => {
    const ledger = made(), event = before({ tool_input: { a: '\ud800' } });
    for (const text of ['export const refuseIf = { r: () => false };', 'export const refuseIf = {};']) {
      expect(await ask(ledger, event, rulesIn(ledger, text))).toEqual({ code: 2, err: 'aga: refused (arguments_unreadable)' });
    }
    expect(ledger.receipts(1).map((one) => [one.decision, one.reason])).toEqual(Array(2).fill(['DENIED', 'arguments_unreadable']));
  });

  it.each(unusable)('refuses a call that comes as %s', async (_, event) => {
    const ledger = made(), file = rulesIn(ledger, 'export const refuseIf = {};');
    expect(await ask(ledger, event, file)).toEqual({ code: 2, err: 'aga: refused (input)' });
    expect([gaps(ledger), ledger.read(1)]).toEqual([['input'], '']);
  });

  it.each([
    ['never gives an answer', 'export const refuseIf = { r: () => new Promise(() => {}) };'],
    ['blocks the thread until it is too late', 'export const refuseIf = { r: () => { for (const until = Date.now() + 700; Date.now() < until;); return false; } };'],
    ['refuses when it is too late', 'export const refuseIf = { r: async () => { for (const until = Date.now() + 700; Date.now() < until;); return true; } };'],
    ['stands in a file that never ends', 'await new Promise(() => {}); export const refuseIf = {};'],
  ])('refuses at its deadline, and leaves no receipt, when a rule %s', async (_, text) => {
    const ledger = made(), file = rulesIn(ledger, text);
    const since = performance.now();
    expect(await ask(ledger, before(), file, 3_500)).toEqual({ code: 2, err: 'aga: refused (late)' });
    expect(performance.now() - since).toBeLessThan(3_000);
    expect([gaps(ledger), ledger.read(1)]).toEqual([['late'], '']);
  });

  it('refuses at its deadline when the input does not end', async () => {
    const ledger = made(), file = rulesIn(ledger, 'export const refuseIf = {};');
    expect(await answer(ledger.folder, file, () => new Promise(() => undefined), performance.now() - 3_900)).toEqual({ code: 2, err: 'aga: refused (late)' });
    expect(gaps(ledger)).toEqual(['late']);
  });

  it('keeps its answer when the receipt cannot be written', async () => {
    const ledger = made(), file = rulesIn(ledger, EXAMPLE);
    disk.step = ({ what, name }) => { if (what === 'write' && name === '000001.jsonl') throw refusal('ENOSPC'); };
    expect(await ask(ledger, refund(20), file)).toEqual({ code: 0 });
    expect(await ask(ledger, refund(200), file)).toEqual({ code: 2, err: 'aga: refused by rule refund_over_100' });
    expect([gaps(ledger), ledger.read(1)]).toEqual([['write', 'write'], '']);
  });

  it('waits for the lock and for the key no longer than its deadline', async () => {
    const ledger = made(), file = rulesIn(ledger, EXAMPLE);
    await ask(ledger, refund(20), file);
    let since = performance.now();
    expect(await whileHeld(ledger, () => ask(ledger, refund(20), file, 3_300))).toEqual({ code: 0 });
    expect(performance.now() - since).toBeLessThan(1_600);
    key.isHeldFor = Infinity;
    since = performance.now();
    expect(await ask(ledger, refund(20), file, 3_300)).toEqual({ code: 0 });
    expect(performance.now() - since).toBeLessThan(1_600);
    expect([gaps(ledger), ledger.lines(1).length]).toEqual([['busy', 'key'], 1]);
  });

  it('names a rule as a rule, also one that is called like a gap', async () => {
    const ledger = made();
    expect(await ask(ledger, before(), rulesIn(ledger, 'export const refuseIf = { late: () => true };'))).toEqual({ code: 2, err: 'aga: refused by rule late' });
  });

  it('has room in its receipt for the longest names', async () => {
    const ledger = made(), rule = 'r'.repeat(64);
    const event = before({ tool_name: '"'.repeat(128), tool_use_id: '\\'.repeat(128) });
    expect(await ask(ledger, event, rulesIn(ledger, `export const refuseIf = { ${rule}: () => true };`))).toEqual({ code: 2, err: `aga: refused by rule ${rule}` });
    expect([gaps(ledger), ledger.receipts(1)[0].tool_name, ledger.verdict(1)]).toEqual([[], '"'.repeat(128), 'VERIFIED']);
  });

  it('leaves what the runtime sent beside the tool and the call id in no file', async () => {
    const ledger = made(), file = rulesIn(ledger, 'export const refuseIf = { refuses_marked: (_, args) => args.deny === true };');
    const marked = { marker_name: 'marker/of/a/path', list: ['marker-in-a-list'], deny: false };
    const event = (tool_input: unknown): Record<string, unknown> => before({ tool_name: 'tool-marker', tool_input, cwd: '/marker/folder', transcript_path: '/marker/transcript', prompt: 'a marker' });
    for (const rules of [undefined, file]) {
      for (const args of [marked, { ...marked, deny: true }, { ...marked, odd: '\ud800' }]) await ask(ledger, event(args), rules);
      await ask(ledger, `${JSON.stringify(event(marked))}}`, rules);
    }
    const files = Object.values(ledger.snapshot()).join('\n');
    expect(files.match(/tool-marker/g)).toHaveLength(6);
    expect(files.replaceAll('tool-marker', '')).not.toContain('marker');
    expect(gaps(ledger)).toEqual(['input', 'input']);
  });
});

/** The line that a person is shown at the start of a session, or null if there is none. */
const lineFor = async (ledger: TestLedger, source = 'startup'): Promise<string | null> => {
  const { code, out, err } = await ask(ledger, { session_id: 'a-session', hook_event_name: 'SessionStart', source });
  expect([code, err]).toEqual([0, undefined]);
  if (out === undefined) return null;
  const said = JSON.parse(out) as { systemMessage: string };
  expect(Object.keys(said)).toEqual(['systemMessage']);
  return said.systemMessage;
};
/** Such as "23 Dec 09:12", from another form of the same time. */
const shortTime = (ledger: TestLedger, n: number): string => {
  const [, month, day, , clock] = new Date(ledger.receipts(n).at(-1)?.timestamp ?? '').toString().split(' ');
  return `${Number(day)} ${month} ${clock.slice(0, 5)}`;
};
const called = async (count: number): Promise<TestLedger> => {
  const ledger = made();
  for (let i = 0; i < count; i++) await ask(ledger, before());
  return ledger;
};
const once = (ledger: TestLedger, gaps = 0): string => `Run npx --no aga-ledger new "${ledger.folder}" once you have looked. Known gaps in 24 hours: ${gaps}.`;

describe('the start of a session', () => {
  it('counts the calls of the record, checks it and seals it', async () => {
    const ledger = made(), record = `AGA record 1 (${ledger.folder}):`;
    expect(await lineFor(ledger)).toBe(`${record} no calls yet. Known gaps in 24 hours: 0.`);
    await ask(ledger, before());
    expect(await lineFor(ledger)).toBe(`${record} 1 call, last ${shortTime(ledger, 1)}. Known gaps in 24 hours: 0.`);
    expect(ledger.seal(1).leaf_count).toBe(1);
    ledger.remove(1, 'seal.json');
    fill(ledger, 1234, 'a');
    expect(await lineFor(ledger, 'resume')).toBe(`${record} 1,234 calls, last ${shortTime(ledger, 1)}. Known gaps in 24 hours: 0.`);
    expect(ledger.seal(1).leaf_count).toBe(1234);
  });

  it('counts the gaps of the last 24 hours', async () => {
    const ledger = await called(1), file = path.join(ledger.folder, 'gaps.txt');
    const ago = (hours: number): string => new Date(Date.now() - hours * 3_600_000).toISOString();
    fs.writeFileSync(file, `${ago(25)} busy\n${ago(24.1)} key\n${ago(23.9)} busy\nno line\n${ago(1)}\n${ago(1)} write\n${ago(0)} late\n`);
    expect(await lineFor(ledger)).toContain(' Known gaps in 24 hours: 3.');
    fs.rmSync(file);
    fs.mkdirSync(file);
    expect(await lineFor(ledger)).toMatch(/\d\. Its list of gaps cannot be read\.$/);
  });

  it.each<[string, number, (ledger: TestLedger) => void | Promise<void>, string]>([
    ['a line was changed', 3, (ledger) => { spoil(ledger, 1, 2); }, 'record 1 does not hold from line 2. Recording goes on in record 2.'],
    ['its end was cut below the seal', 3, async (ledger) => { await lineFor(ledger); ledger.write(1, `${ledger.lines(1)[0]}\n`); }, 'record 1 does not hold from line 2. Recording goes on in record 2.'],
    ['another record took its place', 1, async (ledger) => { fill(ledger, 2, 'a'); await lineFor(ledger); fill(ledger, 3, 'b'); }, 'record 1 is not the record that was sealed. Recording goes on in record 2.'],
    ['the newest record is gone', 1, (ledger) => { ledger.write(2, '{}', 'seal.json'); }, 'record 2 is missing. Recording goes on in record 3.'],
  ])('says so, and where recording goes on, when %s', async (_, calls, spoiled, sentences) => {
    const ledger = await called(calls);
    await spoiled(ledger);
    expect(await lineFor(ledger)).toBe(`AGA: ${sentences} ${once(ledger)}`);
    // The mark stays until a person has run `new`, and the next call goes where the line says.
    await ask(ledger, before());
    expect(await lineFor(ledger, 'compact')).toBe(`AGA: ${sentences} ${once(ledger)}`);
    expect(ledger.receipts(Number(/in record (\d)\.$/.exec(sentences)?.[1]))).toHaveLength(1);
  });

  it('gives the command with the short name of the ledger if it has one', async () => {
    const ledger = await called(1);
    spoil(ledger, 1, 1);
    home.folder = path.dirname(ledger.folder);
    const folder = path.join(home.folder, '.aga-ledger', 'shop');
    fs.mkdirSync(path.dirname(folder));
    fs.renameSync(ledger.folder, folder);
    const { out = '' } = await answer(folder, undefined, () => Promise.resolve(Buffer.from('{"hook_event_name":"SessionStart"}')));
    expect(out).toContain('Run \\"npx --no aga-ledger new shop\\" once you have looked.');
  });

  it('says how many more records are damaged', async () => {
    const ledger = await called(1);
    ledger.write(3, '{}', 'seal.json');
    expect(await lineFor(ledger)).toBe(`AGA: record 2 is missing, and 1 more is damaged. Recording goes on in record 4. ${once(ledger)}`);
    ledger.write(1, 'torn', 'damaged');
    expect(await lineFor(ledger)).toBe(`AGA: record 1 has a damage mark that cannot be read, and 2 more are damaged. Recording goes on in record 4. ${once(ledger)}`);
  });

  it('does not say where recording goes on when the damage could not be marked', async () => {
    const ledger = await called(2);
    spoil(ledger, 1, 1);
    disk.step = ({ what, name }) => { if (what === 'open' && name === '000001.damaged') throw refusal('EACCES'); };
    expect(await lineFor(ledger)).toBe(`AGA: record 1 does not hold from line 1. ${once(ledger)}`);
    // The same when somebody takes the name as soon as the record is read without it, which is after its flush.
    let isFlushed = false;
    const taken: Array<() => void> = [];
    disk.step = ({ what, name }) => {
      if (name !== '000001.jsonl' || taken.length > 0) return;
      if (!isFlushed) { isFlushed = what === 'flush'; return; }
      const attempt = tryName(lockName(ledger.signer.publicKeyHex));
      if ('release' in attempt) taken.push(attempt.release);
    };
    try { expect(await lineFor(ledger)).toBe(`AGA: record 1 does not hold from line 1. ${once(ledger)}`); } finally { for (const release of taken) release(); }
    expect([taken.length, ledger.names()]).toEqual([1, ['000001.jsonl', 'key']]);
  });

  it('does not say that recording goes on when no number is left', async () => {
    const ledger = await called(1);
    ledger.write(999_999_999, '{}', 'seal.json');
    expect(await lineFor(ledger)).toBe(`AGA: record 2 is missing, and 99 more are damaged. Nothing is recorded, because no number is left for a record. ${once(ledger)}`);
    await ask(ledger, before());
    expect([gaps(ledger), ledger.lines(1).length]).toEqual([['damaged'], 1]);
  }, 60_000);

  it('tells of the current record also when an older one cannot be checked', async () => {
    const ledger = await called(1);
    ledger.write(2, '');
    await ask(ledger, before());
    disk.step = ({ what, name, flags }) => { if (what === 'open' && name === '000001.jsonl' && flags === 'r+') throw refusal('EACCES'); };
    expect(await lineFor(ledger)).toBe(`AGA record 2 (${ledger.folder}): 1 call, last ${shortTime(ledger, 2)}. An older record could not be checked. Known gaps in 24 hours: 0.`);
    expect([ledger.seal(2).leaf_count, await lineFor(ledger, 'compact')]).toEqual([1, null]);
  });

  it('says nothing false when `new` or a call comes between the check and the look at the names', async () => {
    const shown = await called(2), begun = await called(1);
    spoil(shown, 1, 2);
    between.step = () => { fs.renameSync(shown.file(1, 'damaged'), shown.file(1, 'seen')); shown.write(2, ''); };
    expect(await lineFor(shown)).toBe(`AGA record 2 (${shown.folder}): no calls yet. Known gaps in 24 hours: 0.`);
    between.step = () => { begun.write(2, begun.read(1)); };
    expect(await lineFor(begun)).toBe(`AGA record 1 (${begun.folder}): 1 call. Known gaps in 24 hours: 0.`);
  });

  it('says that the ledger was not free, and tells of a mark all the same', async () => {
    const ledger = await called(1);
    fs.writeFileSync(path.join(ledger.folder, 'gaps.txt'), `${new Date().toISOString()} busy\n`);
    expect(await whileHeld(ledger, () => lineFor(ledger))).toBe(`AGA record 1 (${ledger.folder}): in use, not checked at this start. Known gaps in 24 hours: 1.`);
    ledger.write(1, `{"fault":"signature","line":1,"time":"${new Date().toISOString()}"}\n`, 'damaged');
    expect(await whileHeld(ledger, () => lineFor(ledger))).toBe(`AGA: record 1 does not hold from line 1. Recording goes on in record 2. ${once(ledger, 1)}`);
  });

  it('says that a seal could not be read, and whether a new one was made', async () => {
    const ledger = await called(1), begin = `AGA record 1 (${ledger.folder}): 1 call, last ${shortTime(ledger, 1)}.`, end = 'Known gaps in 24 hours: 0.';
    ledger.write(1, '', 'seal.json');
    disk.step = ({ what, name }) => { if (what === 'open' && name === '000001.seal.json') throw refusal('EACCES'); };
    expect(await lineFor(ledger, 'compact')).toBe(`${begin} Its seal could not be read and could not be made again. ${end}`);
    for (const [call, code] of [['write', 'ENOSPC'], ['open', 'EACCES']]) {
      disk.step = ({ what, name }) => { if (what === call && name === '000001.seal.tmp') throw refusal(code); };
      expect(await lineFor(ledger, 'compact')).toBe(`${begin} Its seal could not be read and could not be made again. ${end}`);
    }
    disk.reset();
    expect(await lineFor(ledger, 'compact')).toBe(`${begin} Its seal could not be read and was made again. ${end}`);
    expect(await lineFor(ledger)).toBe(`${begin} ${end}`);
    ledger.write(1, 'torn', 'seal.json');
    ledger.write(2, '');
    const older = 'The seal of record 1 could not be read and was made again.';
    expect(await lineFor(ledger)).toBe(`AGA record 2 (${ledger.folder}): no calls yet. ${older} ${end}`);
    await ask(ledger, before());
    for (const n of [1, 2]) ledger.write(n, 'torn', 'seal.json');
    expect(await lineFor(ledger)).toBe(`AGA record 2 (${ledger.folder}): 1 call, last ${shortTime(ledger, 2)}. Its seal could not be read and was made again. ${older} ${end}`);
  });

  it('counts the calls of the next record when the mark of the newest one has been shown', async () => {
    const ledger = await called(1);
    ledger.write(1, 'told', 'seen');
    expect(await lineFor(ledger)).toBe(`AGA record 2 (${ledger.folder}): no calls yet. Known gaps in 24 hours: 0.`);
  });

  it.each<[string, (ledger: TestLedger) => void]>([
    ['The key file is missing', (ledger) => { fs.rmSync(keyFile(ledger)); }],
    ['The key file cannot be read', (ledger) => { fs.rmSync(keyFile(ledger)); fs.mkdirSync(keyFile(ledger)); }],
    ['The key file holds no key', (ledger) => { fs.writeFileSync(keyFile(ledger), 'x'); }],
    ["The key is not these records'", (ledger) => { fs.writeFileSync(keyFile(ledger), Buffer.from(generateSigner().seed).toString('hex')); }],
    ['The folder has no record', (ledger) => { ledger.remove(1); }],
    ['The lock cannot be used on this system', () => { lock.isBroken = true; }],
    ['A ledger needs Windows or Linux, and this is darwin', onAnotherSystem],
    [`A ledger needs Node.js 22 or later, and this is ${process.version}`, () => {
      Object.defineProperty(process, 'versions', { ...versions, value: { ...process.versions, node: '20.19.0' } });
    }],
    ["The ledger's files cannot be used", () => { disk.step = ({ what, name, flags }) => { if (what === 'open' && name === '000001.jsonl' && flags === 'r') throw refusal('EIO'); }; }],
  ])('says that nothing is recorded: %s', async (reason, spoiled) => {
    const ledger = await called(1);
    spoiled(ledger);
    const files = ledger.names(), record = files.includes('000001.jsonl') ? ledger.read(1) : null;
    for (const source of ['startup', 'compact']) expect(await lineFor(ledger, source)).toBe(`AGA: NOT recording. ${reason}: ${ledger.folder}.`);
    expect([ledger.names(), files.includes('000001.jsonl') ? ledger.read(1) : null]).toEqual([files, record]);
  });

  it('says nothing after a compaction when all is well', async () => {
    const ledger = await called(1);
    expect(await lineFor(ledger, 'compact')).toBeNull();
    expect(ledger.seal(1).leaf_count).toBe(1);
    expect(await whileHeld(ledger, () => lineFor(ledger, 'compact'))).toBeNull();
  });
});

describe('where the next line goes', () => {
  it('is worked out from the names and the end of the current record', async () => {
    const ledger = await called(1);
    const [{ timestamp: last }] = ledger.receipts(1), line = ledger.read(1);
    expect(glanceAt(ledger.folder)).toEqual({ current: 1, next: 1, last, marks: [] });
    const ahead = (seconds: number): string => new Date(Date.now() + seconds * 1000).toISOString();
    for (const [text, next, time] of [
      ['', 1, null], ['no receipt\n', 1, null], ['{"timestamp":"2026"}\n', 1, null], [`${'x'.repeat(7_999_998)}\n`, 1, null], [`${'x'.repeat(7_999_999)}\n`, 2, null],
      [`{"timestamp":"${ahead(30)}"}\n`, 1, expect.any(String)], [`{"timestamp":"${ahead(90)}"}\n`, 2, expect.any(String)],
    ] as const) {
      ledger.write(1, text);
      expect(glanceAt(ledger.folder), text.slice(0, 40)).toEqual({ current: 1, next, last: time, marks: [] });
    }
    ledger.write(1, line);
    ledger.write(4, '{}', 'seal.json');
    expect(glanceAt(ledger.folder)).toMatchObject({ current: 1, next: 5, marks: [] });
  });

  it('is told also while another program holds a file', async () => {
    const ledger = await called(1);
    ledger.write(1, `{"fault":"missing","line":null,"time":"${new Date().toISOString()}"}\n`, 'damaged');
    expect(glanceAt(ledger.folder)).toMatchObject({ next: 2, marks: [{ number: 1, damage: { fault: 'missing' } }] });
    disk.step = ({ what }) => { if (what === 'open') throw refusal('EBUSY'); };
    expect(glanceAt(ledger.folder)).toEqual({ current: 1, next: 2, last: null, marks: [{ number: 1, damage: null, time: null }] });
    // A mark that `new` has renamed by now has been shown.
    disk.step = ({ name }) => { if (name === '000001.damaged') throw refusal('ENOENT'); };
    expect(glanceAt(ledger.folder)).toMatchObject({ next: 2, marks: [] });
  });
});
