/** Makes a ledger: a folder with a new key and an empty first record. It appears whole under its name or not at all. */
import { closeSync, existsSync, fsyncSync, mkdirSync, mkdtempSync, openSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { setTimeout as sleep } from 'node:timers/promises';
import { generateSigner } from '../sep/crypto.js';
import { LedgerError } from './error.js';
import { LIMIT_MS } from './folder.js';

function flushed(path: string, flags: string, text?: string): void {
  const fd = openSync(path, flags, 0o600);
  try {
    if (text !== undefined) writeFileSync(fd, text);
    fsyncSync(fd);
  } finally { closeSync(fd); }
}

/** Makes the names in a folder outlive a power loss. Windows has no such call for a folder. */
const flushFolder = (folder: string): void => { if (process.platform !== 'win32') flushed(folder, 'r'); };

/** Where a path leads. The second way also takes a Windows path that begins with \\?\, at which the first one fails. */
const realOf = (path: string): string => { try { return realpathSync(path); } catch { return realpathSync.native(path); } };

/** The folder above `folder` that git works in, or null. Where a link leads is what counts. */
function gitAbove(folder: string): string | null {
  let at = dirname(folder);
  while (!existsSync(at) && dirname(at) !== at) at = dirname(at);
  for (at = realOf(at); ; at = dirname(at)) {
    if (existsSync(join(at, '.git'))) return at;
    if (dirname(at) === at) return null;
  }
}

/** Gives the finished folder its name. On Windows another program, such as a virus scanner, can hold it for a moment. */
async function place(made: string, folder: string): Promise<void> {
  const since = performance.now();
  for (;;) {
    try { renameSync(made, folder); return; } catch (error) {
      if (existsSync(folder)) throw new LedgerError('write', `${folder} is there already. Nothing in it was changed.`, { cause: error });
      const isHeld = process.platform === 'win32' && ['EPERM', 'EBUSY', 'EACCES'].includes(String((error as NodeJS.ErrnoException).code));
      if (!isHeld || performance.now() - since >= LIMIT_MS) throw error;
    }
    await sleep(50);
  }
}

/** Makes the ledger and gives its public key. Whatever is there under its name stays as it is, and is an error. */
export async function makeLedger(folder: string): Promise<string> {
  if (existsSync(folder)) throw new LedgerError('write', `${folder} is there already. Nothing in it was changed.`);
  const work = gitAbove(folder);
  // `git clean -x` would delete the ledger together with the only copy of its key.
  if (work !== null) throw new LedgerError('write', `${folder} would lie in ${work}, where git works. Give the full path of a folder outside of it.`);
  const parent = dirname(folder);
  const first = mkdirSync(parent, { recursive: true, mode: 0o700 });
  const made = mkdtempSync(join(parent, '.aga-ledger-'));
  const { signer, seed } = generateSigner();
  try {
    flushed(join(made, '.gitignore'), 'wx', '*\n');
    flushed(join(made, 'key'), 'wx', `${Buffer.from(seed).toString('hex')}\n`);
    flushed(join(made, '000001.jsonl'), 'wx');
    flushFolder(made);
    await place(made, folder);
  } catch (error) {
    // It holds a key that was never used.
    try { rmSync(made, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }); } catch { /* the first error is told */ }
    throw error;
  }
  // The new name, and the names of the folders above it that were made for it.
  const last = first === undefined ? parent : dirname(first);
  try {
    for (let at = parent; ; at = dirname(at)) {
      flushFolder(at);
      if (at === last || at === dirname(at)) break;
    }
  } catch (error) {
    throw new LedgerError('write', `The ledger was made in ${folder}, but the folder above it cannot be flushed, which the first call needs too: ${(error as Error).message}`, { cause: error });
  }
  return signer.publicKeyHex;
}
