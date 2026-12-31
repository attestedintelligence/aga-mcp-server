/** `aga-ledger init --hook` and `aga-ledger hook` as commands. hook.test.ts covers what the recorder does with an event. */
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { run, USAGE } from '../../src/ledger/commands.js';
import { openLedger } from '../../src/ledger/index.js';
import { refusal } from './disk.js';
import { TestLedger } from './ledger.js';

const home = vi.hoisted(() => ({ folder: '' }));
vi.mock('node:os', async (importOriginal) => ({ ...(await importOriginal<typeof import('node:os')>()), homedir: () => home.folder }));
/** A disk that is full in the middle of the settings. */
const disk = vi.hoisted(() => ({ isFull: false }));
vi.mock('node:fs', async (importOriginal) => {
  const real = await importOriginal<typeof import('node:fs')>();
  const writeFileSync: typeof real.writeFileSync = (file, data, options) => {
    if (!disk.isFull || !String(data).includes('"hooks"')) return real.writeFileSync(file, data, options);
    real.writeFileSync(file, String(data).slice(0, 40), options);
    throw refusal('ENOSPC');
  };
  return { ...real, writeFileSync };
});

const fs = process.getBuiltinModule('node:fs');
let project = '';
beforeEach(() => {
  disk.isFull = false;
  // By its real path: in the short form that Windows can give the temporary folder stands a "~", and the test runner reads
  // the address of a rules file by itself.
  project = fs.realpathSync.native(path.dirname(new TestLedger().folder));
  vi.spyOn(process, 'cwd').mockReturnValue(project);
});
const system = Object.getOwnPropertyDescriptor(process, 'platform') as PropertyDescriptor;
afterEach(() => { vi.restoreAllMocks(); Object.defineProperty(process, 'platform', system); });

const aga = async (args: string[], input = ''): Promise<{ code: number; out: string[]; err: string[] }> => {
  const out: string[] = [], err: string[] = [];
  const code = await run(args, async (line) => { out.push(line); }, async (line) => { err.push(line); }, () => Promise.resolve(Buffer.from(input)), performance.now());
  return { code, out, err };
};
/** A ledger as `init` leaves it. */
const made = (): TestLedger => {
  const ledger = new TestLedger();
  fs.writeFileSync(path.join(ledger.folder, 'key'), `${Buffer.from(ledger.seed).toString('hex')}\n`);
  return ledger;
};
const settingsFile = (): string => path.join(project, '.claude', 'settings.local.json');
const script = expect.stringMatching(/[\\/]ledger[\\/]cli\.js$/) as string;
const program = { type: 'command', command: process.execPath };
/** What the documentation shows. */
const entries = (folder: string, rulesFile?: string): object => ({
  hooks: {
    PreToolUse: [{
      matcher: '*',
      hooks: [rulesFile === undefined
        ? { ...program, args: [script, 'hook', folder], async: true }
        : { ...program, args: [script, 'hook', folder, '--rules', rulesFile], timeout: 10, onFailure: 'block' }],
    }],
    SessionStart: [{ hooks: [{ ...program, args: [script, 'hook', folder], timeout: 30, onFailure: 'continue' }] }],
  },
});
const event = (more: object = {}): string => JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: {}, tool_use_id: 'toolu_01', ...more });

describe('init --hook', () => {
  it('makes the ledger and the settings with which the recorder runs beside each call', async () => {
    const folder = path.join(project, 'new');
    const { code, out, err } = await aga(['init', folder, '--hook']);
    expect([code, err]).toEqual([0, []]);
    expect(out.slice(0, 2)).toEqual([`Ledger: ${folder}`, `Public key: ${(await openLedger(folder)).publicKey}`]);
    expect(out[3]).toBe(`Settings: ${settingsFile()}`);
    expect(JSON.parse(fs.readFileSync(settingsFile(), 'utf8'))).toEqual(entries(folder));
    expect(fs.readdirSync(path.dirname(settingsFile()))).toEqual(['settings.local.json']);
  });

  it('makes settings with which each call waits for the rules, and says their names', async () => {
    const folder = path.join(project, 'new'), rules = path.join(project, 'rules.mjs');
    fs.writeFileSync(rules, 'export const refuseIf = { second: () => false, first: () => false };');
    const { code, out, err } = await aga(['init', folder, '--hook', '--rules', 'rules.mjs']);
    expect([code, err]).toEqual([0, []]);
    expect(out).toContain('Rules, in the order in which they are asked: first, second');
    expect(JSON.parse(fs.readFileSync(settingsFile(), 'utf8'))).toEqual(entries(folder, rules));
    fs.writeFileSync(path.join(project, 'none.mjs'), 'export const refuseIf = {};');
    expect((await aga(['init', folder, '--hook', '--rules', 'none.mjs'])).out).toContain(`There is no rule in ${path.join(project, 'none.mjs')}. A call still waits for the recorder, which refuses what it cannot read.`);
  });

  it('changes no settings that are there, and prints what to add', async () => {
    const folder = path.join(project, 'new');
    fs.mkdirSync(path.dirname(settingsFile()));
    fs.writeFileSync(settingsFile(), '{"mine":true}');
    const { code, out, err } = await aga(['init', folder, '--hook']);
    expect([code, err]).toEqual([0, []]);
    expect(out[3]).toBe(`${settingsFile()} is there already and was not changed. Put these entries into it, in place of any that start aga-ledger:`);
    expect(JSON.parse(out[4])).toEqual(entries(folder));
    expect(fs.readFileSync(settingsFile(), 'utf8')).toBe('{"mine":true}');
  });

  it('gives the settings for a ledger that is there, and changes nothing in it', async () => {
    const ledger = made(), files = ledger.snapshot();
    const { code, out, err } = await aga(['init', ledger.folder, '--hook']);
    expect([code, err]).toEqual([0, []]);
    expect(out.slice(0, 3)).toEqual([`Ledger: ${ledger.folder}`, `Public key: ${ledger.signer.publicKeyHex}`, 'The ledger was there already, and nothing in it was changed.']);
    expect(JSON.parse(fs.readFileSync(settingsFile(), 'utf8'))).toEqual(entries(ledger.folder));
    expect(ledger.snapshot()).toEqual(files);
  });

  it('says on Linux, and only there, where the settings have to stand', async () => {
    const ledger = made();
    for (const [value, count] of [['linux', 1], ['win32', 0]] as const) {
      Object.defineProperty(process, 'platform', { ...system, value });
      // Once for new settings and once for those that are there by then.
      for (const { code, out } of [await aga(['init', ledger.folder, '--hook']), await aga(['init', ledger.folder, '--hook'])]) {
        expect([code, out.filter((line) => line.startsWith('In a git repository ')).length]).toEqual([0, count]);
      }
      fs.rmSync(settingsFile());
    }
  });

  it.each([
    ['is no ledger', 'x', 'There is no key in'],
    ['has a key that is none', 'key', 'does not hold 64 hex characters'],
  ])('makes no settings for a folder that %s', async (_, name, message) => {
    const folder = path.join(project, 'other');
    fs.mkdirSync(folder);
    fs.writeFileSync(path.join(folder, name), 'x');
    const { code, out, err } = await aga(['init', folder, '--hook']);
    expect([code, out]).toEqual([1, []]);
    expect(err[0]).toContain(message);
    expect([fs.readdirSync(folder), fs.existsSync(path.dirname(settingsFile()))]).toEqual([[name], false]);
  });

  it.each([
    ['is not there', null],
    ['is no program', 'export const refuseIf = {'],
    ['exports no rules', 'export default {};'],
    ['throws something else than an error', "throw 'planted';"],
    ['never ends', 'await new Promise(() => {}); export const refuseIf = {};'],
  ])('makes nothing when the file with the rules %s', async (_, text) => {
    const folder = path.join(project, 'new'), rules = path.join(project, 'rules.mjs');
    if (text !== null) fs.writeFileSync(rules, text);
    const { code, out, err } = await aga(['init', folder, '--hook', '--rules', rules]);
    expect([code, out]).toEqual([1, []]);
    expect(err[0]).toMatch(/^Nothing was made, because the rules in .*rules\.mjs cannot be loaded: ./);
    expect([fs.existsSync(folder), fs.existsSync(path.dirname(settingsFile()))]).toEqual([false, false]);
  });

  it('leaves no half of the settings when the disk is full', async () => {
    const folder = path.join(project, 'new');
    disk.isFull = true;
    const { code, out, err } = await aga(['init', folder, '--hook']);
    expect([code, out[0], err]).toEqual([1, `Ledger: ${folder}`, ['aga-ledger: planted ENOSPC']]);
    expect([fs.readdirSync(path.dirname(settingsFile())), fs.existsSync(path.join(folder, 'key'))]).toEqual([[], true]);
    disk.isFull = false;
    expect((await aga(['init', folder, '--hook'])).code).toBe(0);
    expect(JSON.parse(fs.readFileSync(settingsFile(), 'utf8'))).toEqual(entries(folder));
  });

  it('takes rules only together with --hook', async () => {
    const folder = path.join(project, 'new');
    for (const args of [['--rules', 'rules.mjs'], ['--hook', '--hook'], ['--hook=yes'], ['--hook', '--rules']]) {
      const { code, out, err } = await aga(['init', folder, ...args]);
      expect([code, out, err.length, err[0].endsWith(USAGE)], args.join(' ')).toEqual([2, [], 1, true]);
    }
    expect(fs.existsSync(folder)).toBe(false);
  });
});

describe('hook', () => {
  it('gives the runtime the answer of the recorder', async () => {
    const ledger = made(), rules = path.join(project, 'rules.mjs');
    fs.writeFileSync(rules, "export const refuseIf = { no_deletes: (tool) => tool === 'delete_file' };");
    expect(await aga(['hook', ledger.folder], event())).toEqual({ code: 0, out: [], err: [] });
    expect(await aga(['hook', ledger.folder, '--rules', rules], event())).toEqual({ code: 0, out: [], err: [] });
    expect(await aga(['hook', ledger.folder, '--rules', rules], event({ tool_name: 'delete_file' }))).toEqual({ code: 2, out: [], err: ['aga: refused by rule no_deletes'] });
    expect(ledger.receipts(1).map((one) => one.reason)).toEqual(['not_judged', 'allowed', 'no_deletes']);
    const { code, out, err } = await aga(['hook', ledger.folder], '{"hook_event_name":"SessionStart","source":"startup"}');
    expect([code, out.length, err]).toEqual([0, 1, []]);
    expect((JSON.parse(out[0]) as { systemMessage: string }).systemMessage).toContain(`AGA record 1 (${ledger.folder}): 3 calls, last `);
  });

  it('takes a short name', async () => {
    home.folder = project;
    await aga(['init', 'shop']);
    expect((await aga(['hook', 'shop'], event())).code).toBe(0);
    expect(fs.readFileSync(path.join(project, '.aga-ledger', 'shop', '000001.jsonl'), 'utf8')).toContain('"hook/PreToolUse"');
  });

  it('refuses also when nobody reads why', async () => {
    const ledger = made(), closed = (): Promise<void> => Promise.reject(refusal('EPIPE'));
    const ask = (args: string[], input: string): Promise<number> => run(args, closed, closed, () => Promise.resolve(Buffer.from(input)), performance.now());
    expect(await ask(['hook', ledger.folder, '--rules', path.join(project, 'gone.mjs')], event())).toBe(2);
    expect(await ask(['hook', ledger.folder, '--rule', 'x'], event())).toBe(2);
    expect(await ask(['hook', ledger.folder], '{"hook_event_name":"SessionStart"}')).toBe(0);
  });

  it('lets no call through when it was not told which ledger or which rules', async () => {
    const ledger = made(), files = ledger.snapshot();
    for (const args of [[], ['from/here'], [ledger.folder, 'more'], [ledger.folder, '--rules'], [ledger.folder, '--rules', 'rules.mjs'], [ledger.folder, '--hook'], [ledger.folder, '--record', '1']]) {
      const { code, out, err } = await aga(['hook', ...args], event());
      expect([code, out, err.length, err[0].endsWith(USAGE)], args.join(' ')).toEqual([2, [], 1, true]);
    }
    home.folder = '';
    expect(await aga(['hook', 'shop'], event())).toEqual({ code: 2, out: [], err: ['aga-ledger: This user has no home folder. Give the full path of the ledger.'] });
    expect(ledger.snapshot()).toEqual(files);
  });
});
