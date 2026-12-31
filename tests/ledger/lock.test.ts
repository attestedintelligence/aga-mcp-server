/** The lock: a name that the system holds for a living process. */
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { connect, Server } from 'node:net';
import { performance } from 'node:perf_hooks';
import { setImmediate as nextTurn, setTimeout as sleep } from 'node:timers/promises';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { HeldByAnother, lockName, tryName, underLock } from '../../src/ledger/lock.js';
import { generateSigner } from '../../src/sep/crypto.js';

const freshName = (): string => lockName(generateSigner().signer.publicKeyHex);
/** Takes the name and says how to let it go. */
const take = (name: string): (() => void) => {
  const attempt = tryName(name);
  if (!('release' in attempt)) throw new Error('the name is not free');
  return attempt.release;
};
const isFree = (name: string): boolean => {
  const attempt = tryName(name);
  if (!('release' in attempt)) return false;
  attempt.release();
  return true;
};
/** Blocks this thread. */
const work = (ms: number): void => { const since = performance.now(); while (performance.now() - since < ms); };

afterEach(() => { vi.restoreAllMocks(); });

describe('the name', () => {
  const key = `${'0123456789abcdef'.repeat(2)}${'f'.repeat(32)}`;
  const platform = Object.getOwnPropertyDescriptor(process, 'platform')!;
  afterEach(() => { Object.defineProperty(process, 'platform', platform); });

  it('is made of the first 32 digits of the key, in the form of the system', () => {
    const on = (value: string): string => { Object.defineProperty(process, 'platform', { ...platform, value }); return lockName(key); };
    expect(on('win32')).toBe('\\\\.\\pipe\\aga-ledger-0123456789abcdef0123456789abcdef');
    expect(on('linux')).toBe('\0aga-ledger-0123456789abcdef0123456789abcdef');
    let error: unknown;
    try { on('darwin'); } catch (caught) { error = caught; }
    expect(error).toMatchObject({ code: 'platform' });
  });
});

describe('one try', () => {
  it('is decided when it returns, and the name is free again when it is let go', async () => {
    const name = freshName();
    for (let i = 0; i < 100; i++) {
      const release = take(name);
      const second = tryName(name);
      if ('release' in second) expect.fail('two holders of one name');
      expect(await second.refused).toMatchObject({ code: 'EADDRINUSE' });
      release();
    }
    expect(isFree(name)).toBe(true);
  });

  it('is not kept from others by a program that stays connected', async () => {
    const name = freshName();
    const release = take(name);
    // Half open: it keeps its own end also when the holder has hung up.
    const client = connect({ path: name, allowHalfOpen: true }).resume();
    client.on('error', () => undefined);
    const hungUp = new Promise((resolve) => { client.on('end', resolve); });
    // The holder's event loop runs, so the connection is accepted.
    await Promise.race([hungUp, sleep(2_000)]);
    expect(client.destroyed).toBe(false);
    release();
    expect(isFree(name)).toBe(true);
    client.destroy();
  });

  it('succeeds soon after the holder was killed', async () => {
    const name = freshName();
    const program = `require('node:net').createServer().listen({ path: ${JSON.stringify(name)}, exclusive: true }, () => console.log('held'))`;
    const holder = spawn(process.execPath, ['-e', program], { stdio: ['ignore', 'pipe', 'inherit'] });
    await once(holder.stdout, 'data');
    expect(isFree(name)).toBe(false);
    const since = performance.now();
    holder.kill('SIGKILL');
    while (!isFree(name) && performance.now() - since < 5_000) await sleep(2);
    expect(performance.now() - since).toBeLessThan(1_000);
  }, 30_000);

  it('is refused in order also where NODE_PENDING_PIPE_INSTANCES is set', () => {
    // Another process, because without care this ends the whole process on Windows.
    const { status, stdout } = spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', `
      import { tryName } from './src/ledger/lock.ts';
      const name = ${JSON.stringify(freshName())};
      tryName(name);
      console.log((await tryName(name).refused).code, process.env.NODE_PENDING_PIPE_INSTANCES);
      process.exit(0);
    `], { encoding: 'utf8', env: { ...process.env, NODE_PENDING_PIPE_INSTANCES: '4' } });
    expect({ status, answer: stdout.trim() }).toEqual({ status: 0, answer: 'EADDRINUSE 4' });
  }, 30_000);
});

describe('work under the lock', () => {
  it('runs in one go with taking the name and letting it go, before anything else that waits in this thread', async () => {
    const name = freshName();
    const order: string[] = [];
    const step = (what: string): void => { order.push(what); queueMicrotask(() => { order.push('other code'); }); };
    const { listen, close } = Server.prototype;
    vi.spyOn(Server.prototype, 'listen').mockImplementation(function (this: Server, ...args: unknown[]) { step('taken'); return Reflect.apply(listen, this, args); });
    vi.spyOn(Server.prototype, 'close').mockImplementation(function (this: Server) { step('let go'); return Reflect.apply(close, this, []); });
    await underLock(name, 0, () => { step('body'); });
    expect(order.slice(0, 3)).toEqual(['taken', 'body', 'let go']);
  });

  it('has the name while it runs, and lets it go also when it fails', async () => {
    const name = freshName();
    expect(await underLock(name, 0, () => isFree(name))).toBe(false);
    expect(isFree(name)).toBe(true);
    await expect(underLock(name, 0, () => { throw new Error('planted'); })).rejects.toThrow('planted');
    expect(isFree(name)).toBe(true);
  });

  it('waits for the name, and answers busy after the limit without having run', async () => {
    const name = freshName();
    const release = take(name);
    const body = vi.fn();
    const since = performance.now();
    await expect(underLock(name, 200, body)).rejects.toMatchObject({ code: 'busy' });
    expect(performance.now() - since).toBeGreaterThanOrEqual(200);
    expect(body).not.toHaveBeenCalled();
    setTimeout(release, 100);
    await underLock(name, 10_000, body);
    expect(body).toHaveBeenCalledTimes(1);
  });

  it('tries without a sleep on Windows after half a second, and never on another system', async () => {
    const name = freshName();
    const release = take(name);
    const platform = Object.getOwnPropertyDescriptor(process, 'platform')!;
    const triesOn = async (value: string): Promise<number> => {
      Object.defineProperty(process, 'platform', { ...platform, value });
      const listen = vi.spyOn(Server.prototype, 'listen');
      try {
        await expect(underLock(name, 1_500, () => undefined)).rejects.toMatchObject({ code: 'busy' });
        return listen.mock.calls.length;
      } finally { listen.mockRestore(); Object.defineProperty(process, 'platform', platform); }
    };
    // A sleep takes 5 ms or more, and a timer can end up to a millisecond early: no more than 375 tries in this time.
    expect(await triesOn('linux')).toBeLessThan(400);
    expect(await triesOn('win32')).toBeGreaterThan(400);
    release();
  }, 30_000);

  it('tries the name once more after the limit', async () => {
    const name = freshName();
    const release = take(name);
    // No pause is due any more, so the first try is over after one turn. The next comes 5 ms later or more, after the limit.
    // No second turn: timers run before it, so on a slow computer the next try could come before the name is let go.
    await sleep(20);
    const late = underLock(name, 1, () => 'had it');
    await nextTurn();
    release();
    expect(await late).toBe('had it');
  });

  it('is tried again when a file is held, and the name is free for others in between', async () => {
    const name = freshName();
    let tries = 0, freeBetween = 0;
    const watch = setInterval(() => { if (isFree(name)) freeBetween += 1; }, 1);
    try {
      expect(await underLock(name, 10_000, () => { tries += 1; if (tries < 5) throw new HeldByAnother('planted'); return tries; })).toBe(5);
    } finally { clearInterval(watch); }
    expect(freeBetween).toBeGreaterThan(0);
    await expect(underLock(name, 30, () => { throw new HeldByAnother('another program holds a file'); }))
      .rejects.toMatchObject({ code: 'busy', message: expect.stringContaining('another program holds a file') });
  });

  it('leaves the name to others for a moment, also when one caller asks for it again and again', async () => {
    const name = freshName();
    const other = spawn(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', `
      import { once } from 'node:events';
      import { underLock } from './src/ledger/lock.ts';
      console.log('ready');
      await once(process.stdin, 'data');
      await underLock(${JSON.stringify(name)}, 10_000, () => console.log('had it'));
      process.stdin.destroy();
    `], { stdio: ['pipe', 'pipe', 'inherit'] });
    const next = async (): Promise<string> => String((await once(other.stdout, 'data'))[0]).trim();
    expect(await next()).toBe('ready');
    let turns = 0, isWaiting = true;
    const greedy = (async () => {
      for (; isWaiting && turns < 400; turns++) {
        await underLock(name, 10_000, () => { work(3); });
      }
    })();
    // Neither this timer nor the other process would get a turn if the name were taken again at once.
    await sleep(20);
    other.stdin.write('go\n');
    expect(await next()).toBe('had it');
    isWaiting = false;
    await greedy;
    expect(turns).toBeLessThan(400);
  }, 30_000);

  it('takes no name for 2 ms after it has let one go', async () => {
    const name = freshName();
    let ended = -Infinity, shortest = Infinity;
    for (let i = 0; i < 50; i++) {
      await underLock(name, 10_000, () => { shortest = Math.min(shortest, performance.now() - ended); ended = performance.now(); });
    }
    expect(shortest).toBeGreaterThanOrEqual(2);
  });

  it('lets the events of its own process run between calls that are made one after another', async () => {
    const name = freshName();
    let ticks = 0;
    const clock = setInterval(() => { ticks += 1; }, 1);
    try {
      // The work after each call takes longer than the pause, so no pause is due.
      for (let i = 0; i < 50; i++) { await underLock(name, 10_000, () => undefined); work(4); }
    } finally { clearInterval(clock); }
    expect(ticks).toBeGreaterThan(20);
  });

  it('says that the lock cannot be used when the system refuses the name for another reason', async () => {
    // A path in a folder that is not there is no local name.
    const path = process.platform === 'win32' ? '\\\\.\\no-such-device\\x' : '/no-such-folder/x';
    await expect(underLock(path, 10_000, () => undefined)).rejects.toMatchObject({ code: 'platform' });
  });

  it('says so too when Node.js itself refuses it, as its permission model does', async () => {
    vi.spyOn(Server.prototype, 'listen').mockImplementation(() => { throw Object.assign(new Error('planted'), { code: 'ERR_ACCESS_DENIED' }); });
    await expect(underLock(freshName(), 10_000, () => undefined)).rejects.toMatchObject({ name: 'LedgerError', code: 'platform' });
  });
});
