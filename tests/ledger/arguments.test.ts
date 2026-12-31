/** The keyed hash of the arguments: the form that is hashed, what has no such form, and the hash itself. */
import { createHash, createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { argumentsIn, argumentsSecret, callKey, keyedHash, textOf } from '../../src/ledger/arguments.js';
import { UNCANONICALIZABLE_ARGS_HASH } from '../../src/sep/receipt.js';

const nested = (levels: number): unknown => { let value: unknown = 'x'; for (let i = 0; i < levels; i++) value = [value]; return value; };

describe('the text of the arguments', () => {
  it.each<[string, unknown, string]>([
    ['sorted by member name, also for names that are numbers', { b: 1, a: { '22': 1, '3': 2 } }, '{"a":{"22":1,"3":2},"b":1}'],
    ['null, a list, a text and a number', [null, true, 'a"b', 1.50, -0, 1e21], '[null,true,"a\\"b",1.5,0,1e+21]'],
    ['no object at all', 'x', '"x"'],
    ['without a member that is undefined', { a: undefined, b: [] }, '{"b":[]}'],
    ['with a member named __proto__', JSON.parse('{"__proto__":{"a":1}}'), '{"__proto__":{"a":1}}'],
    ['of an object without a prototype', Object.assign(Object.create(null) as object, { a: 1 }), '{"a":1}'],
    ['100 levels deep', nested(100), `${'['.repeat(100)}"x"${']'.repeat(100)}`],
    ['with the same object in two places', ((one) => ({ a: one, b: one }))({ c: 1 }), '{"a":{"c":1},"b":{"c":1}}'],
  ])('is %s', (_, args, text) => {
    expect(textOf(args)).toBe(text);
    expect(textOf(argumentsIn(text))).toBe(text);
  });

  it('is undefined where there are no arguments, and so are the arguments made from it', () => {
    expect(textOf(undefined)).toBeUndefined();
    expect(argumentsIn(undefined)).toBeUndefined();
  });

  class Path { constructor(readonly path = 'x') {} }
  const round: unknown[] = [];
  round.push(round);
  it.each<[string, unknown]>([
    ['101 levels', nested(101)],
    ['an object 101 levels deep', { a: nested(100) }],
    ['a list that holds itself', round],
    ['half of a surrogate pair in a text', { a: '\ud800' }],
    ['half of a surrogate pair in a name', { '\udc00': 1 }],
    ['NaN', { a: NaN }],
    ['what JSON reads from 1e400', JSON.parse('{"a":1e400}')],
    ['a bigint', { a: 1n }],
    ['a function', { a: () => 1 }],
    ['a symbol', { a: Symbol('a') }],
    ['a member under a symbol', { [Symbol('a')]: 1 }],
    ['undefined in a list', [undefined]],
    ['a hole in a list', Array(1)],
    ['a list with a member of its own', Object.assign([1], { a: 1 })],
    ['a kind of list of its own', new (class extends Array {})()],
    ['a date', { a: new Date(0) }],
    ['a map', new Map([['a', 1]])],
    ['bytes', { a: new Uint8Array(2) }],
    ['a text that is an object', { a: Object('x') }],
    ['an instance of a class', { a: new Path() }],
    ['a member that is computed', { get a() { return 1; } }],
    ['a hidden member', Object.defineProperty({}, 'a', { value: 1 })],
    ['something that throws when it is read', new Proxy({}, { ownKeys() { throw new Error('no'); } })],
  ])('is null for %s', (_, args) => {
    expect(textOf(args)).toBeNull();
    expect(keyedHash(Buffer.alloc(32), 'rcpt-1', textOf(args))).toBe(UNCANONICALIZABLE_ARGS_HASH);
  });

  it('never asks an object how it wants to be written', () => {
    let asked = 0;
    expect(textOf({ a: { toJSON() { asked += 1; return 'x'; } } })).toBeNull();
    expect(asked).toBe(0);
  });

  it('is made from one reading of each member', () => {
    const reads: string[] = [];
    const args = new Proxy({ path: 'a' }, {
      get(target, name) { reads.push(`get ${String(name)}`); return Reflect.get(target, name) as unknown; },
      getOwnPropertyDescriptor(target, name) { reads.push(String(name)); return Reflect.getOwnPropertyDescriptor(target, name); },
    });
    expect(textOf(args)).toBe('{"path":"a"}');
    expect(reads).toEqual(['path']);
  });
});

describe('the keyed hash', () => {
  // Computed with Python's hmac and with openssl from these constants, and not with this code.
  const seed = Buffer.alloc(32, 1);
  const id = 'rcpt-00000000-0000-4000-8000-000000000000';
  const text = '{"path":"notes.txt"}';
  const secret = argumentsSecret(seed);

  it('is the one that was worked out beside it', () => {
    expect(secret.toString('hex')).toBe('6bdd13cc68d0a45b08cdbbbbd0ff12116da23d713ab4e57d42226d24ba7eb0bc');
    expect(callKey(secret, id).toString('hex')).toBe('c6405cf666f58deb80f204cd6beb778835e8cf856ef10037104b8628596324d3');
    expect(keyedHash(secret, id, text)).toBe('a82ee930a0d770d88334d754e2e3e49d5e3208bdaedb967b51ae950d231ba482');
  });

  it('is not the plain hash, nor one under the key as text, nor that of the next call', () => {
    const next = id.replace(/0$/, '1');
    expect(createHash('sha256').update(text).digest('hex')).toMatch(/^327e0978.*2c0ee078$/);
    expect(createHmac('sha256', callKey(secret, id).toString('hex')).update(text).digest('hex')).toMatch(/^de4caae6.*fc32276d$/);
    expect(callKey(secret, next).toString('hex')).toMatch(/^9cead609.*0773ba8b$/);
    expect(keyedHash(secret, next, text)).toMatch(/^10b85db4.*e9431fbf$/);
  });

  it('is the empty text where there are no arguments, and a fixed value where they cannot be read', () => {
    expect(keyedHash(secret, id, undefined)).toBe('');
    expect(keyedHash(secret, id, null)).toBe('92a685b128285ac14f4c2d3398d71e72184f1408d7069eea3cd2452e8c43f938');
  });
});
