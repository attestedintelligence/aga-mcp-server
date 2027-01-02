/**
 * The lock of a ledger is a name that the operating system holds for a living process: a named pipe on Windows, a socket
 * in the abstract namespace on Linux. Whoever listens on the name has the lock. The name goes with its process, however
 * that ends, so a killed writer blocks nobody and there is no lock file that could be left behind.
 */
import { createServer } from 'node:net';
import { performance } from 'node:perf_hooks';
import { setImmediate as nextTurn, setTimeout as sleep } from 'node:timers/promises';
import { LedgerError } from './error.js';

/** Every writer has to use these bytes: a version that changes them no longer shares the lock with the others. */
export function lockName(publicKeyHex: string): string {
  const name = `aga-ledger-${publicKeyHex.slice(0, 32)}`;
  if (process.platform === 'win32') return `\\\\.\\pipe\\${name}`;
  if (process.platform === 'linux') return `\0${name}`;
  throw new LedgerError('platform', `A ledger needs Windows or Linux, and this is ${process.platform}.`);
}

export type Attempt = { release: () => void } | { refused: Promise<NodeJS.ErrnoException> };

/** One try for the name. It is decided when this returns, because a local name is bound in the same turn. */
export function tryName(name: string): Attempt {
  // On Windows a program that stays connected would keep the name after its holder has let it go.
  const server = createServer((socket) => { socket.destroy(); });
  // The error comes in the next tick, and without a listener it would end the process.
  const refused = new Promise<NodeJS.ErrnoException>((resolve) => { server.on('error', resolve); });
  // With this variable set, a refused try would end a Windows process with a memory fault (libuv, in `uv__pipe_close`).
  const instances = process.platform === 'win32' ? process.env.NODE_PENDING_PIPE_INSTANCES : undefined;
  if (instances !== undefined) delete process.env.NODE_PENDING_PIPE_INSTANCES;
  try {
    // Without `exclusive` the workers of a cluster would hold the name together.
    server.listen({ path: name, exclusive: true });
  } catch (error) {
    // Node.js 26 throws where its permission model keeps a program from the network.
    return { refused: Promise.resolve(error as NodeJS.ErrnoException) };
  } finally {
    if (instances !== undefined) process.env.NODE_PENDING_PIPE_INSTANCES = instances;
  }
  return server.listening ? { release: () => { server.close(); } } : { refused };
}

/** Another program has a file open in a way that makes Windows refuse it for now. It counts like a name that is taken. */
export class HeldByAnother extends Error {}

/**
 * A caller that comes sooner than this after a hold of its thread waits first. Without it, calls made one after another
 * would take the name again in the next turn, and other processes would hardly ever find it free.
 */
const PAUSE_MS = 2;
let released = -Infinity;

/**
 * On Windows a sleep ends with a tick of the clock, about every 15 ms. All who wait then try in the same moment, and one
 * of them can come too late for many seconds. So a writer that has waited for PATIENCE_MS tries without a sleep for one to
 * three ticks, sleeps, and does so again. The length is drawn anew each time: with one fixed length it could keep step with
 * the holder and sleep whenever the name is let go.
 */
const PATIENCE_MS = 500;
const TICK_MS = 16;

/**
 * Runs `body` while this process has the name. The body has to be synchronous: it runs in the turn in which the name was
 * taken, so a program that blocks its thread can never keep the lock while it does. The name is tried again after 5 to
 * 10 ms, on Windows with the next tick of its clock and after PATIENCE_MS as said there, and once more after the limit. Then the answer is `busy`.
 */
export async function underLock<T>(name: string, limitMs: number, body: () => T): Promise<T> {
  const pause = released + PAUSE_MS - performance.now();
  // A timer drops fractions and can end up to a millisecond early. Where no pause is due the event loop still gets a turn:
  // calls made one after another would otherwise let no event of this process run.
  if (pause > 0) await sleep(Math.ceil(pause) + 1); else await nextTurn();
  const since = performance.now();
  let slept = -Infinity, patience = TICK_MS;
  for (;;) {
    const lastTry = performance.now() - since >= limitMs;
    const attempt = tryName(name);
    let holder = 'another writer has the lock';
    if ('release' in attempt) {
      try { return body(); } catch (error) {
        if (!(error instanceof HeldByAnother)) throw error;
        holder = error.message;
      } finally { attempt.release(); released = performance.now(); }
    } else {
      const error = await attempt.refused;
      const taken = error.code === 'EADDRINUSE' || (error.code === 'EBUSY' && process.platform === 'win32');
      if (!taken) throw new LedgerError('platform', `The lock cannot be used on this system: ${error.message}`, { cause: error });
      const now = performance.now();
      if (process.platform === 'win32' && !lastTry && now - since >= PATIENCE_MS && now - slept < patience) { await nextTurn(); continue; }
    }
    if (lastTry) throw new LedgerError('busy', `The ledger was not free within ${limitMs} ms: ${holder}.`);
    await sleep(5 + 5 * Math.random());
    slept = performance.now();
    patience = TICK_MS * (1 + 2 * Math.random());
  }
}
