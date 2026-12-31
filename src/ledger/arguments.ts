/**
 * What a ledger's receipt says about the arguments of a call. Not the arguments, and not their plain hash, with which
 * anybody could test a guess, but a hash under a key of this one call. That key is derived from the ledger's key and the
 * receipt's id, so whoever has the key file can open one call for a reader and keep all others closed.
 */
import { createHmac } from 'node:crypto';
import { canonicalize, MAX_CANON_DEPTH } from '../sep/canonical.js';
import { UNCANONICALIZABLE_ARGS_HASH } from '../sep/receipt.js';

/**
 * A copy for which every member was read once. Only plain data has a copy: what JSON has no form for, and what could
 * answer differently when it is read again, throws here or in `canonicalize`.
 */
function plain(value: unknown, depth: number): unknown {
  if (value === null || typeof value !== 'object') return value;
  if (depth > MAX_CANON_DEPTH) throw new Error('nested too deeply');
  const prototype: unknown = Object.getPrototypeOf(value);
  const names = Reflect.ownKeys(value);
  const read = (name: string | symbol): unknown => {
    const member = Object.getOwnPropertyDescriptor(value, name);
    if (typeof name !== 'string' || member === undefined || !('value' in member) || !member.enumerable) throw new Error('not plain data');
    return plain(member.value, depth + 1);
  };
  if (Array.isArray(value)) {
    // One name for each place and one for the length: no hole, and nothing beside the list.
    if (prototype !== Array.prototype || names.length !== value.length + 1) throw new Error('not a plain list');
    return Array.from({ length: value.length }, (_, i) => read(String(i)));
  }
  if (prototype !== Object.prototype && prototype !== null) throw new Error('not a plain object');
  // Without a prototype, so that a member named __proto__ is a member like any other.
  const copy = Object.create(null) as Record<string, unknown>;
  for (const name of names) copy[name as string] = read(name);
  return copy;
}

/** The arguments in RFC 8785 form, null if they cannot be read, and undefined if there are none. */
export type ArgumentsText = string | null | undefined;

export function textOf(args: unknown): ArgumentsText {
  if (args === undefined) return undefined;
  try { return canonicalize(plain(args, 0)); } catch { return null; }
}

/** The arguments that were hashed, made anew from their text. */
export const argumentsIn = (text: ArgumentsText): unknown => (typeof text === 'string' ? JSON.parse(text) : undefined);

const hmac = (key: Uint8Array, message: string): Buffer => createHmac('sha256', key).update(message, 'utf8').digest();

/** From the ledger's key. It opens every call, and signs nothing. */
export const argumentsSecret = (seed: Uint8Array): Buffer => hmac(seed, 'aga-ledger/1 salt');

/** It opens the one call that has this receipt. */
export const callKey = (secret: Uint8Array, receiptId: string): Buffer => hmac(secret, `aga-ledger/1 arguments\0${receiptId}`);

/** The `arguments_hash` of a ledger's receipt. */
export function keyedHash(secret: Uint8Array, receiptId: string, text: ArgumentsText): string {
  if (text === undefined) return '';
  return text === null ? UNCANONICALIZABLE_ARGS_HASH : hmac(callKey(secret, receiptId), text).toString('hex');
}
