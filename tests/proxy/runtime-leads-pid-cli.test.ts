/**
 * PF-17 d through the command line: `aga-proxy stop` and `aga-proxy status` use the strict parser.
 * runtime-leads-pid.test.ts tests the parser alone; these fail if either command goes back to
 * parseInt. Each runs the CLI under a temporary home directory, so the real PID file is never read.
 * Only values that signal nothing are used: `stop` gets text that is not a number (3.6.7 called
 * process.kill(NaN), which throws, then removed the file and exited 0), and `status` gets "0" with
 * signal 0, which sends no signal (3.6.7 read it as pid 0 and reported the proxy as running).
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const CLI = fileURLToPath(new URL('../../src/proxy/index.ts', import.meta.url));

function runCli(args: string[], home: string) {
  return new Promise<{ code: number | null; stdout: string }>((resolvePromise) => {
    const env = { ...process.env, HOME: home, USERPROFILE: home };
    const child = spawn(process.execPath, ['--import', 'tsx', CLI, ...args], { stdio: ['ignore', 'pipe', 'pipe'], env });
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

  it('stop signals nothing, keeps a PID file that is not a number, and exits 1', async () => {
    fs.writeFileSync(pidFile, 'not-a-pid');
    const r = await runCli(['stop'], home);
    expect(r.code).toBe(1);
    expect(fs.existsSync(pidFile)).toBe(true);
    expect(r.stdout).toContain('nothing was signalled');
  });

  it('status reads "0" as no process, not as a running proxy', async () => {
    fs.writeFileSync(pidFile, '0');
    const r = await runCli(['status'], home);
    expect(r.code).toBe(0);
    expect(JSON.parse(r.stdout)).toEqual({ running: false, stale_pid: null });
  });

  it('control: with no PID file, status reports the proxy as not running', async () => {
    fs.rmSync(pidFile, { force: true });
    const r = await runCli(['status'], home);
    expect(JSON.parse(r.stdout)).toEqual({ running: false });
  });
});
