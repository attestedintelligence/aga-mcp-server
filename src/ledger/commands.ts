/** What the command `aga-ledger` does: it makes a ledger, exports a record, opens a call, goes on after damage and records. */
import { existsSync, readFileSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { writeExportFile } from '../proxy/export-file.js';
import { signerFromSeed } from '../sep/crypto.js';
import { UNCANONICALIZABLE_ARGS_HASH } from '../sep/receipt.js';
import { parseUnambiguousJson } from '../sep/strict-json.js';
import { argumentsSecret, callKey, keyedHash, textOf } from './arguments.js';
import { LedgerError } from './error.js';
import { folderOf, LIMIT_MS, needSystem, readSeed } from './folder.js';
import { answer, DEADLINE_MS, within, type Answer } from './hook.js';
import { makeLedger } from './init.js';
import { beginNext, exportRecord, isSigned, marksShown, receiptsIn, told, type SharedRecord } from './record.js';
import { loadRules } from './rules.js';
import { settingsFor, writeSettings } from './settings.js';

export const USAGE = `usage: aga-ledger init <ledger> [--hook [--rules <file>]]
       aga-ledger export <ledger> <file> [--record <n>]
       aga-ledger open <ledger> <arguments.json> [--record <n>] [--id <receipt_id>]
       aga-ledger new <ledger>
       aga-ledger hook <ledger> [--rules <file>]

  init    makes the ledger: a folder with a new key and an empty record. With --hook it also makes the settings with which
          Claude Code runs the recorder for the project in the current folder, or prints them if the project has some
  export  checks the current record, or record <n>, and writes it as a bundle that a verifier reads
  open    finds the receipts that were made for these arguments, and prints for each what proves it
  new     shows the damage that was found and goes on in a new record
  hook    the recorder. An agent runtime starts it and gives it one event. With --rules it refuses the calls that the
          rules in <file> refuse: a module that exports refuseIf, here by its full path

<ledger> is a short name, which stands for a folder in .aga-ledger in your home folder, or the full path of a folder.
Exit codes: 0 done; 1 refused or failed; 2 wrong use; 3 exported, but the record is damaged or has a damage mark,
or a newer one is missing. For hook: 0 the call goes on; 2 it is refused.`;

/** Puts one line in front of a person or a program. It ends when the system has taken the line. */
export type Say = (line: string) => Promise<void>;

/** A command that was written wrongly. */
class Misuse extends Error {}

/** The names of what each command is given, and its options. */
const COMMANDS: Record<string, { given: string[]; options: string[] }> = {
  init: { given: ['ledger'], options: ['hook', 'rules'] },
  export: { given: ['ledger', 'file'], options: ['record'] },
  open: { given: ['ledger', 'arguments.json'], options: ['record', 'id'] },
  new: { given: ['ledger'], options: [] },
  hook: { given: ['ledger'], options: ['rules'] },
};

interface Asked { command: string; folder: string; file: string; record?: number; id?: string; hook: boolean; rules?: string }

function read(args: string[]): Asked {
  const [command = '', ...rest] = args;
  if (!Object.hasOwn(COMMANDS, command)) throw new Misuse(command === '' ? 'A command is missing.' : `There is no command ${command}.`);
  const { given, options } = COMMANDS[command];
  let found;
  try {
    found = parseArgs({ args: rest, allowPositionals: true, options: Object.fromEntries(options.map((name) => [name, { type: name === 'hook' ? 'boolean' as const : 'string' as const, multiple: true }])) });
  } catch (error) { throw new Misuse((error as Error).message); }
  const { positionals, values } = found;
  if (positionals.length !== given.length) throw new Misuse(`${command} needs ${given.map((name) => `<${name}>`).join(' and ')}.`);
  const one = (name: string): string | undefined => {
    const all = values[name] as string[] | undefined;
    if (all !== undefined && all.length > 1) throw new Misuse(`--${name} is given twice.`);
    return all?.[0];
  };
  const [ledger, file = ''] = positionals, record = one('record'), hook = one('hook') !== undefined, rules = one('rules');
  if (command === 'init' && rules !== undefined && !hook) throw new Misuse('--rules goes with --hook.');
  // The folder in which a runtime starts the recorder can change within a session.
  if (command === 'hook' && rules !== undefined && !isAbsolute(rules)) throw new Misuse('hook needs the full path of the rules file.');
  if (record !== undefined && !/^[1-9][0-9]{0,8}$/.test(record)) throw new Misuse('--record needs the number of a record.');
  let folder: string;
  try { folder = folderOf(ledger); } catch (error) { throw error instanceof TypeError ? new Misuse(error.message) : error; }
  return { command, folder, file, record: record === undefined ? undefined : Number(record), id: one('id'), hook, rules };
}

function ledgerIn(folder: string): { record: SharedRecord; seed: Uint8Array } {
  const seed = readSeed(folder);
  return { record: { folder, signer: signerFromSeed(seed), onDamage: 'continue', limitMs: LIMIT_MS }, seed };
}

const count = (n: number, what: string): string => `${n.toLocaleString('en-US')} ${what}${n === 1 ? '' : 's'}`;

/** Says what was done. It stays done when nobody reads the output, and is then said where errors go. */
async function report(lines: string[], say: Say, warn: Say): Promise<void> {
  try { for (const line of lines) await say(line); } catch { for (const line of lines) await warn(line); }
}

async function init({ folder, hook, rules }: Asked, say: Say, warn: Say): Promise<number> {
  const rulesFile = rules === undefined ? undefined : resolve(rules);
  // By then the recorder would have refused the call.
  const tooLong = { rules: null, error: new Error(`that takes more than ${DEADLINE_MS / 1000} seconds`) };
  const loaded = rulesFile === undefined ? undefined : await within(loadRules(rulesFile), DEADLINE_MS) ?? tooLong;
  if (loaded?.rules === null) {
    const { error } = loaded;
    await warn(`Nothing was made, because the rules in ${rulesFile} cannot be loaded: ${error instanceof Error ? error.message : String(error)}`);
    return 1;
  }
  const isThere = hook && existsSync(folder);
  const publicKey = isThere ? signerFromSeed(readSeed(folder)).publicKeyHex : await makeLedger(folder);
  await report([
    `Ledger: ${folder}`,
    `Public key: ${publicKey}`,
    isThere ? 'The ledger was there already, and nothing in it was changed.'
      : 'Note the public key somewhere else. Whoever checks your records needs it from you, not from a record.',
  ], say, warn);
  if (!hook) return 0;

  const names = loaded?.rules?.map(([name]) => name);
  if (names !== undefined) await report([names.length === 0 ? `There is no rule in ${rulesFile}. A call still waits for the recorder, which refuses what it cannot read.` : `Rules, in the order in which they are asked: ${names.join(', ')}`], say, warn);
  const settings = settingsFor(folder, rulesFile);
  const { path, isNew } = writeSettings(process.cwd(), settings);
  await report(isNew
    ? [`Settings: ${path}`, 'Claude Code 2.1.295 or later runs the recorder in this folder from now on, normally also in a session that is open. The file holds paths of this computer, so keep it out of git.']
    : [`${path} is there already and was not changed. Put these entries into it, in place of any that start aga-ledger:`, JSON.stringify(settings, null, 2)], say, warn);
  if (process.platform === 'linux') {
    await report(['In a git repository that belongs to your user and is not your home folder, Claude Code reads this file from the root folder of the main checkout, for all folders and worktrees. Run this command there.'], say, warn);
  }
  return 0;
}

async function toFile({ folder, file, record: n }: Asked, say: Say, warn: Say): Promise<number> {
  const { record } = ledgerIn(folder);
  const { check, bundle, highest } = await exportRecord(record, n);
  const { number, lines, damage, marked } = check;
  const isNewerGone = n === undefined && highest > number;
  if (isNewerGone) await warn(`${told(highest, { fault: 'missing' })} The newest record that is there is record ${number}.`);
  // Told before anything else can fail: this check has normally put a new seal in its place, so the next one sees nothing.
  if (check.badSeal) await warn(`The seal of record ${number} could not be read. If lines are missing at its end, this check could not see it.`);
  if (bundle === null) {
    await warn(damage === null ? `Record ${number} is empty. There is nothing to export.` : `${told(number, damage)} There is nothing before that to export.`);
    return 1;
  }
  const path = resolve(file);
  try { writeExportFile(path, JSON.stringify(bundle, null, 2), false); } catch (error) {
    // This check has marked it, and from now on `guard` refuses.
    if (damage !== null) await warn(told(number, damage));
    const { code, syscall, message } = error as NodeJS.ErrnoException;
    if (code === 'EEXIST') await warn(`${path} is there already and was not replaced.`);
    else if (syscall === 'link') await warn(`${path} was not written, because an export needs a file system with hard links. A USB drive often has none: export to another disk and copy the file. (${message})`);
    else throw error;
    return 1;
  }
  await report([`Record ${number} of ${folder}: ${count(lines, 'receipt')} in ${path}`, `Public key: ${record.signer.publicKeyHex}`], say, warn);
  if (damage !== null) await warn(`${told(number, damage)} The file holds ${damage.fault === 'seal' ? 'its lines as they are now' : 'the lines before that'}.`);
  else if (marked) await warn(`Record ${number} has a damage mark from an earlier check. The lines in the file hold, but lines may be missing at the end.`);
  return damage !== null || marked || isNewerGone ? 3 : 0;
}

/** The arguments in a file, in the form that is hashed. */
function argumentsFrom(file: string): string {
  const bytes = readFileSync(file);
  let given: unknown;
  // The decoder takes off a byte order mark, which some programs on Windows write.
  try { given = parseUnambiguousJson(new TextDecoder('utf-8', { fatal: true }).decode(bytes), { maxNodes: Infinity }); } catch {
    throw new LedgerError('write', `${file} holds no JSON in UTF-8, or JSON that can be read in two ways.`);
  }
  const text = textOf(given);
  if (typeof text !== 'string') throw new LedgerError('write', `The arguments in ${file} cannot be hashed: they are nested deeper than 100 levels, or hold a number that is out of range.`);
  return text;
}

async function open({ folder, file, record: n, id }: Asked, say: Say, warn: Say): Promise<number> {
  const { record, seed } = ledgerIn(folder);
  const text = argumentsFrom(file), secret = argumentsSecret(seed);
  let tried = 0, fits = 0, changed = 0, without = 0, unreadable = 0, leftOut = 0;
  for await (const { number, receipts, others } of receiptsIn(record, n)) {
    leftOut += others;
    for (const receipt of receipts) {
      const { receipt_id, arguments_hash } = receipt;
      if (id !== undefined && id !== receipt_id) continue;
      tried += 1;
      if (arguments_hash === '') without += 1;
      if (arguments_hash === UNCANONICALIZABLE_ARGS_HASH) unreadable += 1;
      if (arguments_hash !== keyedHash(secret, receipt_id, text)) {
        // Asked for one receipt only: a check of every signature would take seconds.
        if (id !== undefined && !isSigned(receipt)) changed += 1;
        continue;
      }
      fits += 1;
      await say(JSON.stringify({ record: number, receipt_id, arguments_key: callKey(secret, receipt_id).toString('hex'), arguments: text }));
    }
  }
  if (fits > 0) return 0;
  const beside = leftOut === 0 ? '' : ` Lines left out because they are no receipt of this ledger: ${leftOut}.`;
  if (id === undefined) {
    await warn(`These arguments fit none of ${count(tried, 'receipt')}.${without + unreadable === 0 ? '' : ` ${count(without + unreadable, 'receipt')} can never be opened: the call had no arguments, or none that could be read.`}${beside}`);
  } else if (tried === 0) await warn(`There is no receipt ${id}${n === undefined ? '' : ` in record ${n}`}.${beside}`);
  else if (changed > 0) await warn(`The line of receipt ${id} was changed after it was signed. It does not show which arguments the call had.`);
  else if (without > 0) await warn(`Receipt ${id} can never be opened: the call had no arguments.`);
  else if (unreadable > 0) await warn(`Receipt ${id} can never be opened: the arguments of the call could not be read.`);
  else await warn(`Receipt ${id} was made for other arguments.`);
  return 1;
}

async function goOn({ folder }: Asked, say: Say): Promise<number> {
  const { record } = ledgerIn(folder);
  const { number, marks } = await beginNext(record);
  for (const { number: n, damage, time } of marks) {
    await say(damage === null ? `Record ${n} has a damage mark whose text is lost.` : `${told(n, damage)} Found ${time}.`);
  }
  if (marks.some(({ damage }) => damage?.fault === 'seal' || (damage?.line ?? 0) > 1)) await say('What comes before the damage can be exported with --record.');
  // Only now, when a person has been shown them.
  await marksShown(record, marks.map((one) => one.number));
  await say(`The next receipt goes into record ${number}.`);
  return 0;
}

/** The recorder. Its exit code is the answer to the runtime, whoever reads its output. */
async function recorder(args: string[], say: Say, warn: Say, input: () => Promise<Uint8Array>, began: number): Promise<number> {
  let given: Answer;
  try {
    const { folder, rules } = read(args);
    given = await answer(folder, rules, input, began);
  } catch (error) {
    // Which ledger or which rules is not known, so no call is let through.
    given = { code: 2, err: error instanceof Misuse ? `${error.message}\n\n${USAGE}` : `aga-ledger: ${(error as Error).message}` };
  }
  try {
    if (given.out !== undefined) await say(given.out);
    if (given.err !== undefined) await warn(given.err);
  } catch { /* the exit code is the answer */ }
  return given.code;
}

/**
 * Runs one command and gives its exit code. Answers go to `say`, and what went wrong to `warn`. For `hook`, `input` gives
 * what the runtime sends, and `began` is the time of `performance.now()` at which the process began.
 */
export async function run(
  args: string[], say: Say, warn: Say, input: () => Promise<Uint8Array> = () => Promise.resolve(Buffer.of()), began = 0,
): Promise<number> {
  if (args[0] === 'hook') return recorder(args, say, warn, input, began);
  try {
    const asked = read(args);
    needSystem();
    switch (asked.command) {
      case 'init': return await init(asked, say, warn);
      case 'export': return await toFile(asked, say, warn);
      case 'open': return await open(asked, say, warn);
      default: return await goOn(asked, say);
    }
  } catch (error) {
    if (error instanceof Misuse) { await warn(`${error.message}\n\n${USAGE}`); return 2; }
    // What the ledger or the system refuses. Anything else is a fault in this program and ends it with its own report.
    if (!(error instanceof LedgerError) && typeof (error as NodeJS.ErrnoException).code !== 'string') throw error;
    await warn(`aga-ledger: ${(error as Error).message}`);
    return 1;
  }
}
