/** The rules that a program or a file gives a ledger, and what they say about a call. */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { derivePolicyReference } from '../sep/policy-ref.js';
import type { Decision } from '../sep/receipt.js';
import { argumentsIn, type ArgumentsText } from './arguments.js';

/** Refuses the call if it returns true. */
export type Rule = (tool: string, args: any) => boolean | Promise<boolean>;

/** The rules in the order in which they are asked. */
export type Rules = ReadonlyArray<readonly [name: string, rule: Rule]>;

/** The reasons that the ledger gives itself. Every other reason is a rule's name. */
const OWN_REASONS = ['allowed', 'not_judged', 'rule_failed', 'arguments_unreadable'];
export const isOwnReason = (reason: string): boolean => OWN_REASONS.includes(reason);

/** Refuses whatever would leave a rule out in silence, since the calls that it is there to refuse would then be made. */
export function readRules(refuseIf: unknown): Rules {
  const prototype: unknown = refuseIf !== null && typeof refuseIf === 'object' ? Object.getPrototypeOf(refuseIf) : undefined;
  if (prototype !== Object.prototype && prototype !== null) throw new TypeError('refuseIf has to be a plain object: the name of each rule and its function.');
  // By code unit, the same on every computer.
  const rules = Object.entries(refuseIf as Record<string, Rule>).sort(([a], [b]) => (a < b ? -1 : 1));
  if (Reflect.ownKeys(refuseIf as object).length !== rules.length) throw new TypeError('refuseIf holds a rule under a symbol, or one that is hidden.');
  for (const [name, rule] of rules) {
    if (!/^[a-z][a-z0-9_]{0,63}$/.test(name)) throw new TypeError(`${JSON.stringify(name)} cannot name a rule: a to z first, then up to 63 of a to z, 0 to 9 and _.`);
    if (OWN_REASONS.includes(name)) throw new TypeError(`${name} cannot name a rule, because the ledger gives this reason itself.`);
    if (typeof rule !== 'function') throw new TypeError(`The rule ${name} is not a function.`);
  }
  return rules;
}

/** The rules that a file exports as `refuseIf`, or null and why they cannot be loaded, and the hash of the file's bytes. */
export async function loadRules(file: string): Promise<{ rules: Rules | null; sha256: string | null; error?: unknown }> {
  const hashNow = (): string => createHash('sha256').update(readFileSync(file)).digest('hex');
  let sha256: string | null = null;
  try {
    sha256 = hashNow();
    const { refuseIf } = await import(pathToFileURL(file).href) as { refuseIf?: unknown };
    const rules = readRules(refuseIf);
    // Node.js has read the file by itself. If it was saved in between, these may not be the rules that the hash names.
    if (hashNow() !== sha256) throw new Error(`${file} was changed while it was loaded.`);
    return { rules, sha256 };
  } catch (error) { return { rules: null, sha256, error }; }
}

/** Covers the names of the rules, and the bytes of the file if they came from one. What a rule does can change without it. */
export const policyReference = (rules: Rules | null, file?: { sha256: string | null }): string => derivePolicyReference({
  emitter: 'aga-ledger/1', rules: rules === null ? null : rules.map(([name]) => name),
  ...(file === undefined ? {} : { rules_file_sha256: file.sha256 }),
});

/** Asks one rule after the other, each with its own copy of the arguments, until one refuses. Null: they cannot be loaded. */
export async function judge(rules: Rules | null, tool: string, text: ArgumentsText): Promise<{ decision: Decision; reason: string; cause?: unknown }> {
  if (text === null) return { decision: 'DENIED', reason: 'arguments_unreadable' };
  if (rules === null) return { decision: 'DENIED', reason: 'rule_failed' };
  for (const [name, rule] of rules) {
    let refuses: unknown, thrown: unknown;
    try { refuses = await rule(tool, argumentsIn(text)); } catch (error) { thrown = error; }
    if (typeof refuses !== 'boolean') return { decision: 'DENIED', reason: 'rule_failed', cause: thrown ?? new TypeError(`The rule ${name} gave no true or false.`) };
    if (refuses) return { decision: 'DENIED', reason: name };
  }
  return { decision: 'PERMITTED', reason: rules.length === 0 ? 'not_judged' : 'allowed' };
}
