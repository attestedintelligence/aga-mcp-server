/** Where a ledger is, and the one secret in it. */
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, isAbsolute, join, resolve } from 'node:path';
import { seedFromHex } from '../sep/crypto.js';
import { LedgerError } from './error.js';

/** How long a call or a command waits for its turn among the processes that share the ledger. */
export const LIMIT_MS = 10_000;

/** The full path that a short name or a full path stands for. */
export function folderOf(ledger: string): string {
  if (typeof ledger === 'string' && /^[a-z0-9][a-z0-9_-]{0,31}$/.test(ledger)) {
    let home: string;
    try { home = homedir(); } catch (error) {
      throw new LedgerError('platform', 'This user has no home folder. Give the full path of the ledger.', { cause: error });
    }
    // On Linux it is what HOME says, also when that is empty: the folder would then depend on where a program starts.
    if (!isAbsolute(home)) throw new LedgerError('platform', 'This user has no home folder. Give the full path of the ledger.');
    return join(home, '.aga-ledger', ledger);
  }
  if (typeof ledger === 'string' && isAbsolute(ledger)) return resolve(ledger);
  throw new TypeError('A ledger is given by the full path of its folder or by a short name: up to 32 of a to z, 0 to 9, _ and -, beginning with a letter or a digit.');
}

/** The ledger as a person types it in a command: its short name, or else its path in quotes. */
export function asTyped(folder: string): string {
  const name = basename(folder);
  try { if (folderOf(name) === folder) return name; } catch { /* No short name stands for it. */ }
  // Only what every shell leaves as it is, or the command would be about another folder. A shell can also read a backslash
  // before another one or before the closing quote.
  const isPlain = /^[\p{L}\p{M}\p{N} _.+@~#':/\\-]+$/u.test(folder) && !/\\\\|\\$/.test(folder);
  return isPlain ? `"${folder}"` : '<ledger>';
}

export function needSystem(): void {
  if (parseInt(process.versions.node, 10) < 22) throw new LedgerError('platform', `A ledger needs Node.js 22 or later, and this is ${process.version}.`);
  if (!['win32', 'linux'].includes(process.platform)) throw new LedgerError('platform', `A ledger needs Windows or Linux, and this is ${process.platform}.`);
}

export function readSeed(folder: string): Uint8Array {
  let text: string;
  try { text = readFileSync(join(folder, 'key'), 'utf8'); } catch (error) {
    throw new LedgerError('key', `There is no key in ${folder} that can be read. A ledger is made with: npx --no aga-ledger init <ledger>`, { cause: error });
  }
  // The text of the file goes into no message.
  try { return seedFromHex(text); } catch { throw new LedgerError('key', `The key file in ${folder} does not hold 64 hex characters.`); }
}
