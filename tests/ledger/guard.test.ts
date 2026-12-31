/** What a program sees: openLedger, its rules and guard. */
import { createHash, createHmac } from 'node:crypto';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { asTyped, folderOf } from '../../src/ledger/folder.js';
import { LedgerError, openLedger, RefusedError, type Rule } from '../../src/ledger/index.js';
import { TestLedger } from './ledger.js';

const home = vi.hoisted(() => ({ folder: '' }));
vi.mock('node:os', async (importOriginal) => ({ ...(await importOriginal<typeof import('node:os')>()), homedir: () => home.folder }));

const fs = process.getBuiltinModule('node:fs');
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');
/** A ledger as `aga-ledger init` leaves it. */
const made = (key?: string): TestLedger => {
  const ledger = new TestLedger();
  fs.writeFileSync(path.join(ledger.folder, 'key'), key ?? `${hex(ledger.seed)}\n`);
  return ledger;
};
/** The hash worked out without the module that makes it. */
const hashOf = (ledger: TestLedger, id: string, text: string): string => {
  const secret = createHmac('sha256', ledger.seed).update('aga-ledger/1 salt').digest();
  const key = createHmac('sha256', secret).update(Buffer.concat([Buffer.from('aga-ledger/1 arguments'), Buffer.of(0), Buffer.from(id)])).digest();
  return createHmac('sha256', key).update(text).digest('hex');
};
const failure = async (promise: Promise<unknown>): Promise<unknown> => promise.then(() => { throw new Error('nothing was thrown'); }, (error: unknown) => error);

/** The example of the documentation. */
const example: Record<string, Rule> = {
  no_deletes: (tool) => tool === 'delete_file',
  refund_over_100: (tool, args) => tool === 'refund' && !(typeof args.amount === 'number' && args.amount > 0 && args.amount <= 100),
};

describe('a call that is guarded', () => {
  it('runs with a copy of its arguments once its receipt is on disk', async () => {
    const ledger = made();
    const { guard, folder, publicKey } = await openLedger(ledger.folder, { refuseIf: example });
    expect([folder, publicKey]).toEqual([ledger.folder, ledger.signer.publicKeyHex]);
    const args = { amount: 20, to: { name: 'x' } };
    let id = '';
    const answer = await guard('refund', args, async (given, receiptId) => {
      expect(given).toEqual(args);
      expect(given).not.toBe(args);
      expect(ledger.receipts(1).at(-1)?.receipt_id).toBe(receiptId);
      id = receiptId;
      return 'done';
    });
    expect(answer).toBe('done');
    expect(ledger.receipts(1)).toMatchObject([{
      receipt_id: id, receipt_version: '1.0', algorithm: 'Ed25519-SHA256-JCS', request_id: null, method: 'tools/call', tool_name: 'refund',
      decision: 'PERMITTED', reason: 'allowed', gateway_id: 'aga-ledger/1/1', public_key: publicKey,
      policy_reference: '5b6d20fbc29e5eb82a6e24c46f71a43d9dbde457491fab1ac9ea3b7fe30df202',
      arguments_hash: hashOf(ledger, id, '{"amount":20,"to":{"name":"x"}}'),
    }]);
    expect(id).toMatch(/^rcpt-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(ledger.verdict(1)).toBe('VERIFIED');
  });

  it('names the same policy for the same rules written the other way round', async () => {
    const ledger = made();
    const { no_deletes, refund_over_100 } = example;
    const { guard } = await openLedger(ledger.folder, { refuseIf: { refund_over_100, no_deletes } });
    await guard('t', {}, () => undefined);
    expect(ledger.receipts(1)[0].policy_reference).toBe('5b6d20fbc29e5eb82a6e24c46f71a43d9dbde457491fab1ac9ea3b7fe30df202');
  });

  it('gives back what the tool gives, and throws what it throws', async () => {
    const ledger = made();
    const { guard } = await openLedger(ledger.folder);
    expect(await guard('a', undefined, (args) => args as unknown)).toBeUndefined();
    const error = new Error('of the tool');
    expect(await failure(guard('a', {}, () => { throw error; }))).toBe(error);
    expect(await failure(guard('a', {}, () => Promise.reject(error)))).toBe(error);
    expect(ledger.receipts(1).map((one) => [one.decision, one.reason, one.policy_reference])).toEqual(Array(3).fill(
      ['PERMITTED', 'not_judged', '74ac281c870b8a6d61c8618f12e1fc923266a0a9261411c2cde8e0715303ac91']));
    expect(ledger.receipts(1)[0].arguments_hash).toBe('');
  });

  it('gives equal calls different hashes', async () => {
    const ledger = made();
    const { guard } = await openLedger(ledger.folder);
    for (let i = 0; i < 3; i++) await guard('a', { path: 'x' }, () => undefined);
    const hashes = ledger.receipts(1).map((one) => one.arguments_hash);
    expect(new Set(hashes).size).toBe(3);
    expect(hashes).not.toContain(createHash('sha256').update('{"path":"x"}').digest('hex'));
  });

  it('is judged and made with the arguments as they were when it was asked for', async () => {
    const ledger = made();
    const { guard } = await openLedger(ledger.folder, { refuseIf: { later: async (_, args) => { await new Promise((resolve) => { setTimeout(resolve, 20); }); return args.path !== 'a'; } } });
    const args = { path: 'a' };
    const call = guard('read', args, (given) => given as unknown);
    args.path = 'b';
    expect(await call).toEqual({ path: 'a' });
    const [{ receipt_id, arguments_hash }] = ledger.receipts(1);
    expect(arguments_hash).toBe(hashOf(ledger, receipt_id, '{"path":"a"}'));
  });

  it('leaves the arguments, their names and their values in no file, and the name of the tool in the record', async () => {
    const ledger = made();
    const { guard } = await openLedger(ledger.folder, { refuseIf: { refuses_marked: (_, args) => args.deny === true } });
    const marked = { marker_name: 'marker/of/a/path', list: ['marker-in-a-list'], deny: false };
    await guard('tool-marker', marked, () => 'marker-in-an-answer');
    await failure(guard('tool-marker', { ...marked, deny: true }, () => undefined));
    await failure(guard('tool-marker', { ...marked, odd: 1n }, () => undefined));
    await openLedger(ledger.folder);
    const files = Object.values(ledger.snapshot()).join('\n');
    expect(files.match(/tool-marker/g)).toHaveLength(3);
    expect(files.replaceAll('tool-marker', '')).not.toContain('marker');
  });
});

describe('a call that is refused', () => {
  it('does not run, and says which rule refused it once that is on disk', async () => {
    const ledger = made();
    const { guard } = await openLedger(ledger.folder, { refuseIf: example });
    const tool = vi.fn();
    const error = await failure(guard('delete_file', { path: 'x' }, tool));
    const [receipt] = ledger.receipts(1);
    expect(error).toBeInstanceOf(RefusedError);
    expect(error).toMatchObject({ name: 'RefusedError', code: 'no_deletes', receiptId: receipt.receipt_id });
    expect((error as Error).message).toBe(`The call of delete_file was refused (no_deletes). Receipt ${receipt.receipt_id}.`);
    expect(receipt).toMatchObject({ decision: 'DENIED', reason: 'no_deletes', arguments_hash: hashOf(ledger, receipt.receipt_id, '{"path":"x"}') });
    expect(tool).not.toHaveBeenCalled();
    expect(ledger.verdict(1)).toBe('VERIFIED');
  });

  it('is every refund whose amount is no number over 0 and up to 100, although a shorter rule would let some through', async () => {
    const ledger = made();
    const shorter: Rule = (tool, args) => tool === 'refund' && !(args.amount <= 100);
    const [given, careless] = [await openLedger(ledger.folder, { refuseIf: example }), await openLedger(ledger.folder, { refuseIf: { shorter } })];
    const refused = async (amount: unknown): Promise<void> => {
      expect(await failure(given.guard('refund', { amount }, () => undefined)), String(amount)).toMatchObject({ code: 'refund_over_100' });
    };
    for (const amount of [null, true, [], -5000, '50']) {
      await refused(amount);
      expect(await careless.guard('refund', { amount }, () => 'paid'), String(amount)).toBe('paid');
    }
    for (const amount of [100.01, undefined]) await refused(amount);
    for (const amount of [0.01, 100]) expect(await given.guard('refund', { amount }, () => 'paid')).toBe('paid');
  });

  it('is refused by the first rule in the order of the names, and no later one is asked', async () => {
    const ledger = made();
    const asked: string[] = [];
    const rule = (name: string, answer: boolean): Rule => (tool, args) => { asked.push(`${name} ${tool} ${args.n}`); args.n = 'changed by a rule'; return answer; };
    const { guard } = await openLedger(ledger.folder, { refuseIf: { b_: rule('b_', true), c: rule('c', true), a: rule('a', false), b2: rule('b2', false) } });
    expect(await failure(guard('t', { n: 1 }, () => undefined))).toMatchObject({ code: 'b_' });
    expect(asked).toEqual(['a t 1', 'b2 t 1', 'b_ t 1']);
  });

  it.each<[string, Rule, string]>([
    ['throws', () => { throw new Error('secret'); }, 'secret'],
    ['is rejected', () => Promise.reject(new Error('secret')), 'secret'],
    ['throws nothing', () => { throw undefined; }, 'The rule odd gave no true or false.'],
    ['answers nothing', (() => undefined) as unknown as Rule, 'The rule odd gave no true or false.'],
    ['answers 0', (() => 0) as unknown as Rule, 'The rule odd gave no true or false.'],
    ['reads a member of no arguments', (_, args) => args.path === 'x', "reading 'path'"],
  ])('is refused by a rule that %s', async (_, rule, why) => {
    const ledger = made();
    const { guard } = await openLedger(ledger.folder, { refuseIf: { odd: rule, z: () => true } });
    const tool = vi.fn();
    expect(await failure(guard('t', undefined, tool))).toMatchObject({ name: 'RefusedError', code: 'rule_failed', cause: { message: expect.stringContaining(why) } });
    expect(ledger.receipts(1)).toMatchObject([{ decision: 'DENIED', reason: 'rule_failed' }]);
    expect(ledger.read(1)).not.toContain('secret');
    expect(tool).not.toHaveBeenCalled();
  });

  it('has arguments that nobody can read, and no rule is asked about them', async () => {
    const ledger = made();
    const rule = vi.fn(() => false), tool = vi.fn();
    const both: Array<Record<string, Rule>> = [{}, { rule }];
    for (const refuseIf of both) {
      const { guard } = await openLedger(ledger.folder, { refuseIf });
      expect(await failure(guard('t', { when: new Date() }, tool))).toMatchObject({ code: 'arguments_unreadable' });
    }
    expect(ledger.receipts(1).map((one) => [one.decision, one.reason, one.arguments_hash])).toEqual(Array(2).fill(
      ['DENIED', 'arguments_unreadable', '92a685b128285ac14f4c2d3398d71e72184f1408d7069eea3cd2452e8c43f938']));
    expect(rule).not.toHaveBeenCalled();
    expect(tool).not.toHaveBeenCalled();
  });
});

describe('the name of a tool, and its function', () => {
  it.each<[string, unknown, unknown]>([
    ['a tool that there is not', 'shop', undefined],
    ['no name', '', () => undefined],
    ['a name of 129 characters', 'x'.repeat(129), () => undefined],
    ['a name with a line feed', 'a\nb', () => undefined],
    ['a name beyond ASCII', 'caf\u00e9', () => undefined],
    ['a name that is no text', ['shop'], () => undefined],
  ])('make guard throw before anything is written: %s', async (_, name, run) => {
    const ledger = made();
    const { guard } = await openLedger(ledger.folder);
    const before = ledger.snapshot();
    expect(await failure(guard(name as string, {}, run as () => void))).toBeInstanceOf(TypeError);
    expect(ledger.snapshot()).toEqual(before);
  });

  it('may be up to 128 printable ASCII characters', async () => {
    const ledger = made();
    const { guard } = await openLedger(ledger.folder);
    for (const name of ['x'.repeat(128), '"'.repeat(128), 'mcp__server__tool (v2)']) expect(await guard(name, {}, () => name)).toBe(name);
    expect(ledger.verdict(1)).toBe('VERIFIED');
  });
});

describe('opening a ledger', () => {
  it('takes its short name for a folder under the home folder', async () => {
    const ledger = made();
    home.folder = path.dirname(ledger.folder);
    fs.mkdirSync(path.join(home.folder, '.aga-ledger'));
    fs.renameSync(ledger.folder, path.join(home.folder, '.aga-ledger', 'shop'));
    const folder = path.join(home.folder, '.aga-ledger', 'shop');
    expect(await openLedger('shop')).toMatchObject({ folder, publicKey: ledger.signer.publicKeyHex });
    fs.writeFileSync(path.join(folder, '000001.damaged'), '');
    expect(await failure(openLedger('shop'))).toMatchObject({ code: 'damaged', message: expect.stringMatching(/: npx --no aga-ledger new shop$/) });
  });

  it.each<[string, unknown]>([
    ['a path from here', './shop'], ['a name in capitals', 'Shop'], ['a name of 33 characters', 'x'.repeat(33)], ['no name', ''], ['nothing', undefined],
    ['a name that begins with a hyphen', '-shop'], ['a name that begins with an underscore', '_shop'],
  ])('throws a TypeError for %s', async (_, name) => {
    home.folder = path.join('no', 'such', 'folder');
    expect(await failure(openLedger(name as string))).toMatchObject({ name: 'TypeError', message: expect.stringMatching(/, beginning with a letter or a digit\.$/) });
  });

  it.each<[string, unknown]>([
    ['a rule with the name of a reason', { refuseIf: { allowed: () => true } }],
    ['a rule named not_judged', { refuseIf: { not_judged: () => true } }],
    ['a rule named rule_failed', { refuseIf: { rule_failed: () => true } }],
    ['a rule named arguments_unreadable', { refuseIf: { arguments_unreadable: () => true } }],
    ['a name with other characters', { refuseIf: { 'Refund-Over-100': () => true } }],
    ['a name of 65 characters', { refuseIf: { ['x'.repeat(65)]: () => true } }],
    ['a rule that is no function', { refuseIf: { no_deletes: true } }],
    ['a rule under a symbol', { refuseIf: { [Symbol('no_deletes')]: () => true } }],
    ['a rule that is hidden', { refuseIf: Object.defineProperty({}, 'no_deletes', { value: () => true }) }],
    ['rules in a map', { refuseIf: new Map([['no_deletes', () => true]]) }],
    ['rules in a list', { refuseIf: [() => true] }],
    ['rules that are undefined', { refuseIf: undefined }],
    ['no rules', { refuseIf: null }],
    ['another option', { refuse_if: {} }],
    ['options that are still a promise', Promise.resolve({ refuseIf: { no_deletes: () => true } })],
    ['options in a map', new Map([['refuseIf', {}]])],
    ['options that are null', null],
  ])('throws a TypeError before it reads the folder: %s', async (_, options) => {
    expect(await failure(openLedger(path.resolve('no', 'such', 'folder'), options as object))).toBeInstanceOf(TypeError);
  });

  it.each<[string, (ledger: TestLedger) => string | null]>([
    ['is not there', () => null],
    ['is empty', () => ''],
    ['is short', (ledger) => hex(ledger.seed).slice(1)],
    ['is no hex', (ledger) => hex(ledger.seed).replace(/^./, 'g')],
    ['is that of another ledger', () => '01'.repeat(32)],
  ])('throws and changes nothing when the key %s', async (_, key) => {
    const ledger = made();
    const { guard } = await openLedger(ledger.folder);
    await guard('t', {}, () => undefined);
    // What a dead writer left would be cut, but not under a key that is wrong.
    ledger.write(1, `${ledger.read(1)}{"algorithm"`);
    const text = key(ledger), file = path.join(ledger.folder, 'key');
    if (text === null) fs.rmSync(file); else fs.writeFileSync(file, text);
    const before = ledger.snapshot();
    const error = await failure(openLedger(ledger.folder));
    expect(error).toBeInstanceOf(LedgerError);
    expect(error).toMatchObject({ name: 'LedgerError', code: 'key' });
    if (text) expect((error as Error).message).not.toContain(text);
    expect(ledger.snapshot()).toEqual(before);
  });

  it('reads a key in capitals and with the line end of Windows', async () => {
    const ledger = new TestLedger();
    fs.writeFileSync(path.join(ledger.folder, 'key'), `${hex(ledger.seed).toUpperCase()}\r\n`);
    expect((await openLedger(ledger.folder)).publicKey).toBe(ledger.signer.publicKeyHex);
  });

  it('names a ledger as a person types it', () => {
    const at = (name: string): string => path.join(path.parse(process.cwd()).root, name);
    home.folder = at('home');
    expect(asTyped(folderOf('shop'))).toBe('shop');
    for (const name of ['shop', 'a b', "it's", 'B\u00fccher']) expect(asTyped(at(name))).toBe(`"${at(name)}"`);
    // PowerShell reads the two curly quotes as straight ones, and leaves out quotes that it finds needless before it starts npx.
    for (const name of ['a"b', '$data', '`id`', '100%', 'a!b', 'a\nb', 'a\u201d #b', 'a\u201cb', 'R&D', 'a;b']) expect(asTyped(at(name)), name).toBe('<ledger>');
    for (const folder of ['\\\\host\\share\\shop', 'C:\\', '/tmp/shop\\']) expect(asTyped(folder), folder).toBe('<ledger>');
  });

  it('checks the record and says where it is damaged, and guard stops at a mark that comes later', async () => {
    const ledger = made();
    const { guard } = await openLedger(ledger.folder);
    for (let i = 0; i < 3; i++) await guard('read_file', {}, () => undefined);
    expect((await openLedger(ledger.folder)).folder).toBe(ledger.folder);
    expect(ledger.seal(1).leaf_count).toBe(3);
    ledger.write(1, ledger.read(1).replace('read_file', 'read_fire'));
    expect(await failure(openLedger(ledger.folder))).toMatchObject({
      code: 'damaged', message: `Record 1 is damaged at line 1 (signature). To see it and go on in a new record: npx --no aga-ledger new "${ledger.folder}"`,
    });
    expect(ledger.damage(1)).toEqual({ fault: 'signature', line: 1 });
    expect(await failure(openLedger(ledger.folder))).toMatchObject({ code: 'damaged', message: expect.stringMatching(/^Record 1 has a damage mark that nobody has been shown\. /) });
    const tool = vi.fn();
    expect(await failure(guard('read_file', {}, tool))).toMatchObject({ name: 'LedgerError', code: 'damaged' });
    expect(tool).not.toHaveBeenCalled();
  });

  it('makes no ledger where there is none', async () => {
    const ledger = made();
    ledger.remove(1);
    expect(await failure(openLedger(ledger.folder))).toMatchObject({ code: 'damaged' });
    expect(ledger.names()).toEqual(['key']);
    const nowhere = path.join(path.dirname(ledger.folder), 'nowhere');
    expect(await failure(openLedger(nowhere))).toMatchObject({ code: 'key' });
    expect(fs.existsSync(nowhere)).toBe(false);
  });

  const { platform, versions } = process;
  afterEach(() => { Object.defineProperty(process, 'platform', { value: platform }); Object.defineProperty(process, 'versions', { value: versions }); });
  it.each([['platform', 'darwin'], ['versions', { ...process.versions, node: '20.19.0' }]])('needs Windows or Linux and Node.js 22: %s', async (name, value) => {
    const ledger = made();
    Object.defineProperty(process, name, { value });
    expect(await failure(openLedger(ledger.folder))).toMatchObject({ code: 'platform' });
    expect(ledger.names()).toEqual(['000001.jsonl', 'key']);
  });
});
