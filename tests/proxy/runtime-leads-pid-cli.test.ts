/**
 * PF-17 d through the command line: `aga-proxy stop` and `aga-proxy status` use the strict parser.
 * runtime-leads-pid.test.ts tests the parser alone; these fail if either command goes back to
 * parseInt. Each runs the CLI under a temporary home directory, so the real PID file is never read,
 * and with process.kill replaced by a recorder, so nothing is ever signalled and every attempt shows.
 * 3.6.7 read "-1" and "12abc" as process ids. With text that is not a number, its `stop` called
 * process.kill(NaN), which throws, then removed the file and exited 0. It read "0" as pid 0, and its
 * `status` reported the proxy as running.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const CLI = fileURLToPath(new URL('../../src/proxy/index.ts', import.meta.url));
/** Loaded before the CLI: process.kill writes down what it was asked for, and signals nothing. */
const RECORDER = `data:text/javascript,${encodeURIComponent(
  "import { appendFileSync } from 'node:fs';" +
  "process.kill = (pid, signal) => { appendFileSync(process.env.AGA_TEST_SIGNALS, pid + ' ' + signal + '\\n');" +
  "const code = process.env.AGA_TEST_REFUSAL; if (code) throw Object.assign(new Error('kill ' + code), { code }); return true; };",
)}`;
const NOT_PIDS = ['not-a-pid', '-1', '0', '12abc', '01', '2147483648'];

function runCli(args: string[], home: string, refusal = '') {
  return new Promise<{ code: number | null; stdout: string }>((resolvePromise) => {
    const env = { ...process.env, HOME: home, USERPROFILE: home, AGA_TEST_SIGNALS: path.join(home, 'signals'), AGA_TEST_REFUSAL: refusal };
    const child = spawn(process.execPath, ['--import', RECORDER, '--import', 'tsx', CLI, ...args], { stdio: ['ignore', 'pipe', 'pipe'], env });
    let out = '';
    const killer = setTimeout(() => { child.kill(); }, 20_000);
    child.stdout.on('data', (d) => { out += d.toString(); });
    child.on('close', (code) => { clearTimeout(killer); resolvePromise({ code, stdout: out }); });
  });
}

describe('PF-17 d: stop and status read the PID file strictly', () => {
  let home = '';
  let pidFile = '';
  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'aga-pid-'));
    fs.mkdirSync(path.join(home, '.aga-proxy'));
    pidFile = path.join(home, '.aga-proxy', 'proxy.pid');
  });
  afterEach(() => { fs.rmSync(home, { recursive: true, force: true }); });
  /** Each process.kill the CLI made, as "pid signal". */
  const signals = () => {
    const file = path.join(home, 'signals');
    return fs.existsSync(file) ? fs.readFileSync(file, 'utf8').trimEnd().split('\n') : [];
  };

  it.each(NOT_PIDS)('stop signals nothing, leaves a PID file that holds %j as it is, and exits 1', async (text) => {
    fs.writeFileSync(pidFile, text);
    const r = await runCli(['stop'], home);
    expect(r.code).toBe(1);
    expect(signals()).toEqual([]);
    expect(fs.readFileSync(pidFile, 'utf8')).toBe(text);
    expect(r.stdout).toContain('nothing was signalled');
  });

  it.each(NOT_PIDS)('status asks after no process and reports none for %j', async (text) => {
    fs.writeFileSync(pidFile, text);
    const r = await runCli(['status'], home);
    expect(r.code).toBe(0);
    expect(signals()).toEqual([]);
    expect(JSON.parse(r.stdout)).toEqual({ running: false, stale_pid: null });
  });

  it('control: a process id with whitespace around it is signalled, and its file removed', async () => {
    fs.writeFileSync(pidFile, ' 12345\n');
    const r = await runCli(['stop'], home);
    expect(r.code).toBe(0);
    expect(signals()).toEqual(['12345 SIGTERM']);
    expect(fs.existsSync(pidFile)).toBe(false);
  });

  it('stop says so, keeps the PID file and exits 1 when the system refuses the signal', async () => {
    fs.writeFileSync(pidFile, '12345');
    const r = await runCli(['stop'], home, 'EPERM');
    expect(r.code).toBe(1);
    expect(signals()).toEqual(['12345 SIGTERM']);
    expect(fs.readFileSync(pidFile, 'utf8')).toBe('12345');
    expect(r.stdout).toContain('Process 12345 could not be signalled, and the PID file stays');
  });

  it('control: stop removes the PID file of a process that is gone, and exits 0', async () => {
    fs.writeFileSync(pidFile, '12345');
    const r = await runCli(['stop'], home, 'ESRCH');
    expect(r.code).toBe(0);
    expect(fs.existsSync(pidFile)).toBe(false);
    expect(r.stdout).toContain('Proxy process not found');
  });

  it('control: status asks after that process with signal 0, which only tests that it is there', async () => {
    fs.writeFileSync(pidFile, ' 12345\n');
    const r = await runCli(['status'], home);
    expect(signals()).toEqual(['12345 0']);
    expect(JSON.parse(r.stdout)).toEqual({ running: true, pid: 12345 });
  });

  it.each([['EPERM', { running: true, pid: 12345 }], ['ESRCH', { running: false, stale_pid: 12345 }]])('status after %s reports %j', async (code, report) => {
    fs.writeFileSync(pidFile, '12345');
    const r = await runCli(['status'], home, code);
    expect(JSON.parse(r.stdout)).toEqual(report);
  });

  it.each(['stop', 'status'])('%s fails, and reports nothing, when the PID file is there and cannot be read', async (command) => {
    fs.mkdirSync(pidFile); // a folder of that name exists and is no file to read
    const r = await runCli([command], home);
    expect(r.code).not.toBe(0);
    expect(r.stdout).toBe('');
    expect(signals()).toEqual([]);
  });

  it('control: with no PID file, status reports the proxy as not running', async () => {
    fs.rmSync(pidFile, { force: true });
    const r = await runCli(['status'], home);
    expect(JSON.parse(r.stdout)).toEqual({ running: false });
  });
});
