/**
 * A ledger: a program asks it before each tool call, and it writes one signed receipt to disk before the tool runs or the
 * call is refused. Several processes can share a ledger, and a restart goes on where the last one stopped.
 *
 * It shows what was decided. It does not show that a call ran or what it did, nor that every call was asked about, and it
 * proves nothing against whoever can read the key.
 */
import { randomUUID } from 'node:crypto';
import { signerFromSeed } from '../sep/crypto.js';
import { argumentsIn, argumentsSecret, keyedHash, textOf } from './arguments.js';
import { LedgerError } from './error.js';
import { asTyped, folderOf, LIMIT_MS, needSystem, readSeed } from './folder.js';
import { checkLedger, recorded, told, type SharedRecord } from './record.js';
import { judge, policyReference, readRules, type Rule } from './rules.js';

export { LedgerError, type LedgerErrorCode } from './error.js';
export type { Rule } from './rules.js';

export interface LedgerOptions {
  /** One function for each rule, by name. A call is refused if one of them returns true, throws or gives no boolean. */
  refuseIf?: Record<string, Rule>;
}

export interface Ledger {
  /** The full path of its folder. */
  readonly folder: string;
  /** The key to pin when a record is verified: 64 hex characters. */
  readonly publicKey: string;
  /**
   * Decides about one call, writes the receipt and then runs the call or throws a RefusedError. `run` is given a copy of
   * the arguments that were judged and hashed, and the receipt's id. If no receipt can be written, a LedgerError is thrown
   * and `run` is not called.
   */
  guard<T>(tool: string, args: unknown, run: (args: any, receiptId: string) => T | Promise<T>): Promise<T>;
}

/** A call that was refused. `code` is the rule's name or a reason of the ledger's own. For a rule that failed, `cause` says how. */
export class RefusedError extends Error {
  readonly code: string;
  readonly receiptId: string;
  constructor(tool: string, code: string, receiptId: string, cause?: unknown) {
    super(`The call of ${tool} was refused (${code}). Receipt ${receiptId}.`, cause === undefined ? undefined : { cause });
    this.name = 'RefusedError';
    this.code = code;
    this.receiptId = receiptId;
  }
}

/**
 * Opens a ledger that `aga-ledger init` has made, and checks its current record whole. It makes no folder, key or record,
 * and throws a LedgerError if the key is missing or not the one that signed the records, or if a record is damaged.
 */
export async function openLedger(ledger: string, options: LedgerOptions = {}): Promise<Ledger> {
  // A misspelt option, rules that are undefined, or a promise of options would leave every rule out in silence.
  const prototype: unknown = options !== null && typeof options === 'object' ? Object.getPrototypeOf(options) : undefined;
  if (prototype !== Object.prototype && prototype !== null) throw new TypeError('The options of openLedger have to be a plain object.');
  const unknown = Object.keys(options).filter((name) => name !== 'refuseIf');
  if (unknown.length > 0) throw new TypeError(`openLedger has no option ${unknown.join(', ')}.`);
  const rules = readRules('refuseIf' in options ? options.refuseIf : {});
  const folder = folderOf(ledger);
  needSystem();

  const seed = readSeed(folder);
  const secret = argumentsSecret(seed);
  const record: SharedRecord = { folder, signer: signerFromSeed(seed), onDamage: 'stop', limitMs: LIMIT_MS };
  const policy = policyReference(rules);

  const { checks, unseen } = await checkLedger(record);
  const found = checks.find((one) => one.damage !== null);
  const damage = found?.damage ? told(found.number, found.damage)
    : unseen.length > 0 ? `Record ${unseen[0]} has a damage mark that nobody has been shown.` : null;
  if (damage !== null) throw new LedgerError('damaged', `${damage} To see it and go on in a new record: npx --no aga-ledger new ${asTyped(folder)}`);

  return Object.freeze<Ledger>({
    folder,
    publicKey: record.signer.publicKeyHex,
    async guard(tool, args, run) {
      if (typeof run !== 'function') throw new TypeError('guard needs the function that makes the call.');
      if (typeof tool !== 'string' || !/^[ -~]{1,128}$/.test(tool)) throw new TypeError('A tool needs a name of 1 to 128 printable ASCII characters.');
      // Before the first wait: what the caller does to its arguments after this changes nothing.
      const text = textOf(args);
      const { decision, reason, cause } = await judge(rules, tool, text);
      const receiptId = `rcpt-${randomUUID()}`;
      const result = await recorded(record, {
        receipt_id: receiptId,
        request_id: null,
        method: 'tools/call',
        tool_name: tool,
        decision,
        reason,
        policy_reference: policy,
        arguments_hash: keyedHash(secret, receiptId, text),
      }, () => run(argumentsIn(text), receiptId));
      if (decision === 'DENIED') throw new RefusedError(tool, reason, receiptId, cause);
      return result as Awaited<ReturnType<typeof run>>;
    },
  });
}
