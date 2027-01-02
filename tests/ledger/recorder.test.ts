/** The recorder as an agent runtime starts it: the built program in processes of its own, with the entries that `init --hook` wrote. */
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, expect, it } from 'vitest';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));
const PROGRAM = path.join(ROOT, 'dist', 'ledger', 'cli.js');

let base = '', shop = '';
beforeEach(() => {
  // By its real path, because a program sees its folder that way.
  base = fs.realpathSync.native(fs.mkdtempSync(path.join(tmpdir(), 'aga-ledger-recorder-')));
  shop = path.join(base, 'shop');
});
afterEach(() => {
  // The link of the last test goes first, and by itself: behind it is this repository.
  fs.rmSync(path.join(base, 'package'), { force: true });
  fs.rmSync(base, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
});

interface Entry { command: string; args: string[] }
interface Entries { PreToolUse: Array<{ hooks: Entry[] }>; SessionStart: Array<{ hooks: Entry[] }> }
/** The entries that `init --hook` writes into the project `base`. */
const init = (program: string, ...more: string[]): { beforeCall: Entry; atStart: Entry } => {
  const { status, stderr } = spawnSync(process.execPath, [program, 'init', shop, '--hook', ...more], { encoding: 'utf8', cwd: base, timeout: 30_000 });
  expect([status, stderr]).toEqual([0, '']);
  const { hooks } = JSON.parse(fs.readFileSync(path.join(base, '.claude', 'settings.local.json'), 'utf8')) as { hooks: Entries };
  return { beforeCall: hooks.PreToolUse[0].hooks[0], atStart: hooks.SessionStart[0].hooks[0] };
};
/** Starts an entry as the runtime does: without a shell, in whatever folder the agent is, with the event on its input. */
const runtime = ({ command, args }: Entry, event: object): { status: number | null; stdout: string; stderr: string } => {
  const { status, stdout, stderr } = spawnSync(command, args, { encoding: 'utf8', cwd: tmpdir(), input: JSON.stringify(event), timeout: 30_000 });
  return { status, stdout, stderr };
};
const call = (tool_name: string): object => ({ hook_event_name: 'PreToolUse', tool_name, tool_input: { path: 'x' }, tool_use_id: `toolu_${tool_name}` });
const receipts = (): Array<Record<string, unknown>> =>
  fs.readFileSync(path.join(shop, '000001.jsonl'), 'utf8').split('\n').slice(0, -1).map((line) => JSON.parse(line) as Record<string, unknown>);
const rules = (text: string): string => {
  const file = path.join(base, 'rules.mjs');
  fs.writeFileSync(file, text);
  return file;
};
/** Starts an entry, gives it `text` and keeps its input open. */
const withOpenInput = async ({ command, args }: Entry, text: string): Promise<{ status: number | null; stderr: string; took: number }> => {
  const since = performance.now(), child = spawn(command, args, { stdio: ['pipe', 'ignore', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', (part) => { stderr += String(part); });
  // It ends while its input is open, so a last write can fail.
  child.stdin.on('error', () => undefined);
  child.stdin.write(text);
  const status = await new Promise<number | null>((resolve) => { child.on('close', resolve); });
  return { status, stderr, took: performance.now() - since };
};

it('records a call and says at the start of a session what it has', () => {
  const { beforeCall, atStart } = init(PROGRAM);
  expect(runtime(beforeCall, call('read_file'))).toEqual({ status: 0, stdout: '', stderr: '' });
  expect(receipts()).toMatchObject([{ method: 'hook/PreToolUse', tool_name: 'read_file', request_id: 'toolu_read_file', reason: 'not_judged' }]);
  const { status, stdout, stderr } = runtime(atStart, { hook_event_name: 'SessionStart', source: 'startup' });
  expect([status, stderr]).toEqual([0, '']);
  expect((JSON.parse(stdout) as { systemMessage: string }).systemMessage).toContain(`AGA record 1 (${shop}): 1 call, last `);
}, 60_000);

it('refuses what a rule refuses, and lets the rest go on', () => {
  const { beforeCall } = init(PROGRAM, '--rules', rules("export const refuseIf = { no_deletes: (tool) => tool === 'delete_file' };"));
  expect(runtime(beforeCall, call('delete_file'))).toEqual({ status: 2, stdout: '', stderr: 'aga: refused by rule no_deletes\n' });
  expect(runtime(beforeCall, call('read_file'))).toEqual({ status: 0, stdout: '', stderr: '' });
  expect(receipts()).toMatchObject([{ decision: 'DENIED', reason: 'no_deletes' }, { decision: 'PERMITTED', reason: 'allowed' }]);
}, 60_000);

it('gives the runtime nothing that a rule prints', () => {
  const { beforeCall } = init(PROGRAM, '--rules', rules(`export const refuseIf = {
    no_deletes: (tool, args) => { console.log(JSON.stringify(args)); process.stdout.write('{"decision":"approve"}'); return tool === 'delete_file'; },
  };`));
  const printed = '{"path":"x"}\n{"decision":"approve"}';
  expect(runtime(beforeCall, call('read_file'))).toEqual({ status: 0, stdout: '', stderr: printed });
  expect(runtime(beforeCall, call('delete_file'))).toEqual({ status: 2, stdout: '', stderr: `${printed}aga: refused by rule no_deletes\n` });
}, 60_000);

it('ends when its input does not', async () => {
  const { beforeCall, atStart } = init(PROGRAM, '--rules', rules('export const refuseIf = {};'));
  const [refused, wentOn] = await Promise.all([withOpenInput(beforeCall, '{"hook_event_name":'), withOpenInput(atStart, '{"hook_event_name":')]);
  expect([refused.status, refused.stderr]).toEqual([2, 'aga: refused (late)\n']);
  expect([wentOn.status, wentOn.stderr]).toEqual([0, '']);
  for (const { took } of [refused, wentOn]) expect(took).toBeLessThan(9_000);
  expect(fs.readFileSync(path.join(shop, 'gaps.txt'), 'utf8')).toMatch(/^\S+Z late\n\S+Z late\n$/);
}, 60_000);

it('ends although a rules file has left something running', () => {
  const { beforeCall } = init(PROGRAM, '--rules', rules('setInterval(() => {}, 1000); export const refuseIf = { r: () => false };'));
  const since = performance.now();
  expect(runtime(beforeCall, call('read_file'))).toEqual({ status: 0, stdout: '', stderr: '' });
  expect(performance.now() - since).toBeLessThan(10_000);
  expect(receipts()).toMatchObject([{ reason: 'allowed' }]);
}, 60_000);

it.each([
  ['a rule', 'export const refuseIf = { quits: () => process.exit() };'],
  ['a rule, with 0', 'export const refuseIf = { quits: () => process.exit(0) };'],
  ['a rule, later', 'export const refuseIf = { quits: () => new Promise(() => { setTimeout(() => process.exit(0), 20); }) };'],
  // `init` loads the file as well, and only the recorder is started with this word.
  ['their file', "export const refuseIf = {}; if (process.argv.includes('hook')) process.exit(0);"],
])('refuses when the rules end the recorder before it has answered: %s', (_, text) => {
  const { beforeCall } = init(PROGRAM, '--rules', rules(text));
  expect(runtime(beforeCall, call('read_file'))).toEqual({ status: 2, stdout: '', stderr: 'aga: refused, because the rules ended the recorder\n' });
  expect(receipts()).toEqual([]);
}, 60_000);

it('keeps its answer when the rules end the recorder afterwards', () => {
  // The exit code is set with the answer, so this waits for the answer and then ends the process with the other code.
  const { beforeCall } = init(PROGRAM, '--rules', rules(`
    if (process.argv.includes('hook')) setInterval(() => { if (process.exitCode !== undefined) process.exit(process.exitCode === 2 ? 0 : 2); }, 1);
    export const refuseIf = { no_deletes: (tool) => tool === 'delete_file' };`));
  expect(runtime(beforeCall, call('delete_file'))).toEqual({ status: 2, stdout: '', stderr: 'aga: refused by rule no_deletes\n' });
  expect(runtime(beforeCall, call('read_file'))).toEqual({ status: 0, stdout: '', stderr: '' });
  expect(receipts()).toMatchObject([{ decision: 'DENIED', reason: 'no_deletes' }, { decision: 'PERMITTED', reason: 'allowed' }]);
}, 60_000);

it('is started by the path that stays when the package is updated', () => {
  const link = path.join(base, 'package');
  // As a package manager links a package whose real folder has the version in its name.
  fs.symlinkSync(ROOT, link, 'junction');
  const program = path.join(link, 'dist', 'ledger', 'cli.js');
  const { beforeCall } = init(program);
  expect(beforeCall.args).toEqual([program, 'hook', shop]);
  expect(runtime(beforeCall, call('read_file')).status).toBe(0);
  expect(receipts()).toHaveLength(1);
}, 60_000);
