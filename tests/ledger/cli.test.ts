/** The command as it is installed: the built program, in processes of its own. commands.test.ts covers what each command does. */
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { openLedger } from '../../src/ledger/index.js';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));
const { version, bin } = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')) as { version: string; bin: Record<string, string> };
const PROGRAM = path.join(ROOT, bin['aga-ledger']);

let base = '', shop = '';
beforeEach(() => { base = fs.mkdtempSync(path.join(tmpdir(), 'aga-ledger-cli-')); shop = path.join(base, 'shop'); });
afterEach(() => { fs.rmSync(base, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }); });

const node = (...args: string[]): { status: number | null; stdout: string; stderr: string } => {
  const { status, stdout, stderr } = spawnSync(process.execPath, args, { encoding: 'utf8', cwd: base });
  return { status, stdout, stderr };
};
const aga = (...args: string[]): ReturnType<typeof node> => node(PROGRAM, ...args);

it('makes a ledger, exports it for a verifier, opens a call and goes on in a new record', async () => {
  const made = aga('init', shop);
  expect([made.status, made.stderr]).toEqual([0, '']);
  const publicKey = /^Public key: ([0-9a-f]{64})$/m.exec(made.stdout)?.[1] ?? '';
  const ledger = await openLedger(shop);
  expect(ledger.publicKey).toBe(publicKey);
  await ledger.guard('read_file', { path: 'notes.txt' }, () => undefined);

  // The file is given by a path from the folder in which the program runs.
  const exported = aga('export', shop, 'out.json');
  expect([exported.status, exported.stderr]).toEqual([0, '']);
  const verified = node(path.join(ROOT, bin['aga-proxy']), 'verify', path.join(base, 'out.json'), '--pin', publicKey);
  expect([verified.status, /^VERIFIED/m.test(verified.stdout), /key trust: pinned/.test(verified.stdout)]).toEqual([0, true, true]);

  fs.writeFileSync(path.join(base, 'arguments.json'), '{"path":"notes.txt"}');
  const opened = aga('open', shop, 'arguments.json');
  expect([opened.status, opened.stderr]).toEqual([0, '']);
  expect(JSON.parse(opened.stdout)).toMatchObject({ record: 1, arguments: '{"path":"notes.txt"}' });
  expect(aga('new', shop)).toEqual({ status: 0, stdout: 'The next receipt goes into record 2.\n', stderr: '' });
  const refused = aga('export', shop, 'again.json');
  expect(refused).toEqual({ status: 1, stdout: '', stderr: 'Record 2 is empty. There is nothing to export.\n' });
}, 60_000);

it('answers --help, -h and --version alone, and takes each beside a command for a mistake', () => {
  expect(aga('--version')).toEqual({ status: 0, stdout: `${version}\n`, stderr: '' });
  for (const flag of ['--help', '-h']) {
    const { status, stdout, stderr } = aga(flag);
    expect([status, stdout.startsWith('usage: aga-ledger init'), stderr]).toEqual([0, true, '']);
  }
  for (const args of [[], ['--help', 'init'], ['init', '--help'], ['--version', shop]]) {
    const { status, stdout, stderr } = aga(...args);
    expect([status, stdout, stderr.includes('usage: aga-ledger init')]).toEqual([2, '', true]);
  }
  expect(fs.readdirSync(base)).toEqual([]);
}, 60_000);

it('leaves nothing under the name of the ledger when it is killed before the end', () => {
  const kill = path.join(base, 'kill.mjs');
  fs.writeFileSync(kill, `import fs from 'node:fs'; import { syncBuiltinESMExports } from 'node:module';
    fs.renameSync = () => { process.kill(process.pid, 'SIGKILL'); }; syncBuiltinESMExports();`);
  const { status, stdout, stderr } = node('--import', pathToFileURL(kill).href, PROGRAM, 'init', shop);
  // Windows gives a killed process an exit code of 1.
  expect([status, stdout, stderr]).toEqual([process.platform === 'win32' ? 1 : null, '', '']);
  const left = fs.readdirSync(base).filter((name) => name !== 'kill.mjs');
  expect(left).toEqual([expect.stringMatching(/^\.aga-ledger-/)]);
  expect(fs.readdirSync(path.join(base, left[0])).sort()).toEqual(['.gitignore', '000001.jsonl', 'key']);
  expect(aga('init', shop).status).toBe(0);
}, 60_000);

it('keeps a damage mark when nobody reads its output', async () => {
  aga('init', shop);
  const { guard } = await openLedger(shop);
  await guard('read_file', {}, () => undefined);
  const record = path.join(shop, '000001.jsonl');
  fs.writeFileSync(record, fs.readFileSync(record, 'utf8').replace('read_file', 'read_fire'));
  const child = spawn(process.execPath, [PROGRAM, 'new', shop], { stdio: ['ignore', 'pipe', 'pipe'] });
  child.stdout.destroy();
  let said = '';
  child.stderr.on('data', (part) => { said += String(part); });
  const status = await new Promise((resolve) => { child.on('close', resolve); });
  expect([status, said]).toEqual([1, expect.stringMatching(/^aga-ledger: /)]);
  expect(fs.readdirSync(shop)).toContain('000001.damaged');
  const shown = aga('new', shop);
  expect([shown.status, shown.stdout.split('\n')[0]]).toEqual([0, expect.stringContaining('Record 1 is damaged at line 1 (signature).')]);
  expect(fs.readdirSync(shop)).toContain('000001.seen');
}, 60_000);
