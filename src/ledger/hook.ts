/**
 * The recorder: an agent runtime starts it before each tool call and at the start of each session, and gives it one JSON
 * object. Without rules it writes down what it is shown, and whatever goes wrong here, the call goes on. With rules it
 * answers for the call, so it refuses what it cannot judge.
 */
import { randomUUID } from 'node:crypto';
import { appendFileSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { setTimeout as sleep } from 'node:timers/promises';
import { parseUnambiguousJson } from '../proxy/strict-json.js';
import { signerFromSeed } from '../sep/crypto.js';
import type { Decision } from '../sep/receipt.js';
import { argumentsSecret, keyedHash, textOf, type ArgumentsText } from './arguments.js';
import { LedgerError, type LedgerErrorCode } from './error.js';
import { asTyped, needSystem, readSeed } from './folder.js';
import { checkLedger, glanceAt, HIGHEST_NUMBER, recorded, type Damage, type Glance, type RecordCheck } from './record.js';
import { isOwnReason, judge, loadRules, policyReference } from './rules.js';

/** How long the recorder waits for its turn among the processes that share the ledger. */
const LIMIT_MS = 2_000;
/** With rules the runtime waits for the answer, for 10 seconds at most. So there is one before that. */
export const DEADLINE_MS = 4_000;

/** The runtime's meaning of the exit code: with 0 the call goes on, with 2 it is refused and the agent is shown `err`. */
export interface Answer { code: 0 | 2; out?: string; err?: string }

/** Why a call is in no record. `input`: what the runtime sent cannot be used. `late`: it, or a rule, took too long. */
type Gap = LedgerErrorCode | 'input' | 'late';

/** Notes a call that is in no record. If that fails too there is no trace of it, and still nobody waits. */
function gap(folder: string, code: Gap): void {
  try { appendFileSync(join(folder, 'gaps.txt'), `${new Date().toISOString()} ${code}\n`, { mode: 0o600 }); } catch { /* no trace */ }
}

const refused = (why: string): Answer => ({ code: 2, err: `aga: refused ${why}` });

/** What `work` gives, or null if it takes longer. The timer also keeps the process here while a rule waits for nothing. */
export async function within<T>(work: Promise<T>, limitMs: number): Promise<T | null> {
  const timer = new AbortController();
  try { return await Promise.race([work, sleep(Math.max(0, limitMs), null, { signal: timer.signal })]); } finally { timer.abort(); }
}

/** The key. The recorder reads it for each call, and on Windows another program can hold its file for a moment. */
async function seedOf(folder: string, limitMs: number): Promise<Uint8Array> {
  for (const until = performance.now() + limitMs; ; await sleep(20)) {
    try { return readSeed(folder); } catch (error) {
      const { cause } = error as LedgerError;
      if ((cause as NodeJS.ErrnoException | undefined)?.code !== 'EBUSY' || performance.now() >= until) throw error;
    }
  }
}

function eventIn(bytes: Uint8Array): Record<string, unknown> {
  const event = parseUnambiguousJson(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as Record<string, unknown> | null;
  // Without this name nobody could say whether a call waits for an answer.
  if (typeof event?.hook_event_name !== 'string') throw new TypeError('no event');
  return event;
}

const isShort = (text: unknown): text is string => typeof text === 'string' && /^[ -~]{1,128}$/.test(text);

async function judgeBy(rulesFile: string, tool: string, text: ArgumentsText): Promise<{ decision: Decision; reason: string; policy: string }> {
  const { rules, sha256 } = await loadRules(rulesFile);
  return { ...(await judge(rules, tool, text)), policy: policyReference(rules, { sha256 }) };
}

/**
 * Answers one event of the runtime. `read` gives what it sends, `rulesFile` is the full path of a module that exports
 * `refuseIf`, and `began` is the time of `performance.now()` from which the deadline runs: 0 is the start of the process.
 */
export async function answer(folder: string, rulesFile: string | undefined, read: () => Promise<Uint8Array>, began = 0): Promise<Answer> {
  const left = (): number => DEADLINE_MS - (performance.now() - began);
  /** For a call that nobody has judged: without rules it goes on. */
  const unjudged = (code: Gap): Answer => { gap(folder, code); return rulesFile === undefined ? { code: 0 } : refused(`(${code})`); };

  let event: Record<string, unknown>;
  try {
    // Without rules nobody waits, and this only ends a process whose input never does.
    const bytes = await within(read(), rulesFile === undefined ? DEADLINE_MS : left());
    if (bytes === null) return unjudged('late');
    event = eventIn(bytes);
  } catch { return unjudged('input'); }
  if (event.hook_event_name === 'SessionStart') {
    const { line, isWell } = await stateOf(folder);
    // After a compaction the same session goes on, and only bad news is worth a line.
    return isWell && event.source === 'compact' ? { code: 0 } : { code: 0, out: JSON.stringify({ systemMessage: line }) };
  }
  if (event.hook_event_name !== 'PreToolUse') return { code: 0 };

  const { tool_name: tool, tool_use_id: id = null } = event;
  if (!isShort(tool) || !(id === null || isShort(id))) return unjudged('input');
  const text = textOf(event.tool_input);
  let decision: Decision = 'PERMITTED', reason = 'not_judged', policy = policyReference([]);
  if (rulesFile !== undefined) {
    const judged = await within(judgeBy(rulesFile, tool, text), left());
    // A rule that blocks the thread answers before the timer can, however late it is.
    if (judged === null || left() <= 0) return unjudged('late');
    ({ decision, reason, policy } = judged);
  }
  try {
    needSystem();
    const limitMs = (): number => rulesFile === undefined ? LIMIT_MS : Math.min(LIMIT_MS, left());
    const seed = await seedOf(folder, limitMs());
    const receiptId = `rcpt-${randomUUID()}`;
    await recorded({ folder, signer: signerFromSeed(seed), onDamage: 'continue', limitMs: limitMs() }, {
      receipt_id: receiptId,
      request_id: id,
      method: 'hook/PreToolUse',
      tool_name: tool,
      decision,
      reason,
      policy_reference: policy,
      arguments_hash: keyedHash(argumentsSecret(seed), receiptId, text),
    }, () => undefined);
  } catch (error) { gap(folder, error instanceof LedgerError ? error.code : 'write'); }
  // The answer stands also when no receipt could be written.
  return decision === 'PERMITTED' ? { code: 0 } : refused(isOwnReason(reason) ? `(${reason})` : `by rule ${reason}`);
}

// ── What a person is told at the start of a session ──────────────────────────────────────────────

/** `isWell` says that the line can wait for the next session. */
interface State { line: string; isWell: boolean }

async function stateOf(folder: string): Promise<State> {
  let hasKey = false;
  try {
    needSystem();
    const seed = await seedOf(folder, LIMIT_MS);
    hasKey = true;
    let checks: RecordCheck[] = [], stopped: LedgerError | undefined;
    try { ({ checks, stopped } = await checkLedger({ folder, signer: signerFromSeed(seed), onDamage: 'continue', limitMs: LIMIT_MS }, true)); } catch (error) {
      if (!(error instanceof LedgerError) || error.code !== 'busy') throw error;
    }
    return stateFrom(folder, checks, stopped !== undefined, glanceAt(folder));
  } catch (error) {
    return { line: `AGA: NOT recording. ${whyNot(error, hasKey)}: ${folder}.`, isWell: false };
  }
}

function whyNot(error: unknown, hasKey: boolean): string {
  const { code, cause, message } = error as LedgerError;
  if (code === 'platform') return hasKey ? 'The lock cannot be used on this system' : message.replace(/\.$/, '');
  if (code === 'key' && hasKey) return "The key is not these records'";
  if (code === 'key' && cause === undefined) return 'The key file holds no key';
  if (code === 'key') return (cause as NodeJS.ErrnoException).code === 'ENOENT' ? 'The key file is missing' : 'The key file cannot be read';
  return code === 'damaged' ? 'The folder has no record' : "The ledger's files cannot be used";
}

/** `checks` is empty if the ledger was not free. A mark that is there is told all the same. `isCut`: an older record could not be checked. */
function stateFrom(folder: string, checks: RecordCheck[], isCut: boolean, { current, next, last, marks }: Glance): State {
  // Damage whose mark could not be left is known from this check alone, and nobody can say yet where recording goes on.
  const unmarked = checks.find((one) => one.damage !== null && !one.marked);
  const bad = unmarked ?? marks.at(0);
  if (bad !== undefined) {
    const others = marks.filter((one) => one.number !== bad.number).length;
    const more = others === 0 ? '' : `, and ${others} more ${others === 1 ? 'is' : 'are'} damaged`;
    const goesOn = unmarked !== undefined ? ''
      : next > HIGHEST_NUMBER ? ' Nothing is recorded, because no number is left for a record.' : ` Recording goes on in record ${next}.`;
    const typed = asTyped(folder), command = `npx --no aga-ledger new ${typed}`;
    return { line: `AGA: record ${bad.number} ${whatIsWrong(bad.damage)}${more}.${goesOn} Run ${typed.startsWith('"') ? command : `"${command}"`} once you have looked. ${gapsOf(folder)}`, isWell: false };
  }
  const [newest] = checks;
  if (newest === undefined) return { line: `AGA record ${current} (${folder}): in use, not checked at this start. ${gapsOf(folder)}`, isWell: true };

  // A record whose mark has been shown gets no more lines, and the next one is only still to be begun.
  const { number, marked } = newest, shown = marked ? next : number, lines = marked ? 0 : newest.lines;
  // By now a call can have begun another record, and the time is that one's.
  const when = last === null || current !== number ? '' : `, last ${shortTime(last)}`;
  const calls = lines === 0 ? 'no calls yet' : `${lines.toLocaleString('en-US')} call${lines === 1 ? '' : 's'}${when}`;
  const seals = checks.filter((one) => one.badSeal).map((one) =>
    ` ${one.number === shown ? 'Its seal' : `The seal of record ${one.number}`} could not be read and ${one.sealed ? 'was' : 'could not be'} made again.`).join('');
  const unchecked = isCut ? ' An older record could not be checked.' : '';
  return { line: `AGA record ${shown} (${folder}): ${calls}.${seals}${unchecked} ${gapsOf(folder)}`, isWell: seals === '' };
}

function whatIsWrong(damage: Damage | null): string {
  if (damage === null) return 'has a damage mark that cannot be read';
  if (damage.fault === 'missing') return 'is missing';
  return damage.fault === 'seal' ? 'is not the record that was sealed' : `does not hold from line ${damage.line}`;
}

/** The calls of the last 24 hours of which the ledger knows that it has missed them. */
function gapsOf(folder: string): string {
  let text = '';
  try { text = readFileSync(join(folder, 'gaps.txt'), 'utf8'); } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') return 'Its list of gaps cannot be read.';
  }
  const since = new Date(Date.now() - 86_400_000).toISOString();
  const lines = text.split('\n').filter((line) => /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z [a-z]+$/.test(line) && line >= since);
  return `Known gaps in 24 hours: ${lines.length.toLocaleString('en-US')}.`;
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/** Such as "23 Dec 09:12", in the time zone of this computer. */
function shortTime(iso: string): string {
  const time = new Date(iso), two = (n: number): string => String(n).padStart(2, '0');
  return `${time.getDate()} ${MONTHS[time.getMonth()]} ${two(time.getHours())}:${two(time.getMinutes())}`;
}
