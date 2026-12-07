/**
 * canonicalize covers the JSON data model only (RFC 8785). A value JSON has no form for throws, so
 * the emitter can never sign `undefined` text or an empty array element, which no other stack
 * derives from the written bundle, nor a NaN written as `null`. The one exception is an object member whose value is
 * undefined: JSON.stringify omits it when the object is written, so canonicalize omits it too and
 * the signed bytes match the written ones. The name of every member that is kept is held to the
 * lone-surrogate check a string value gets.
 */
import { describe, it, expect } from 'vitest';
import { canonicalize } from '../../src/sep/canonical.js';
import { safeArgumentsHash, UNCANONICALIZABLE_ARGS_HASH } from '../../src/sep/receipt.js';

describe('canonicalize: the JSON data model', () => {
  it('control: JSON values canonicalize as before', () => {
    expect(canonicalize({ b: [1, 'x', true, null, -0, 1.5], a: { '😀': 2, c: false } }))
      .toBe('{"a":{"c":false,"😀":2},"b":[1,"x",true,null,0,1.5]}');
    expect(canonicalize(null)).toBe('null');
    expect(canonicalize([])).toBe('[]');
  });

  it('an object member whose value is undefined is omitted, as JSON.stringify writes the object', () => {
    const o = { a: 1, gone: undefined, b: { c: undefined, d: 'x' } };
    expect(canonicalize(o)).toBe('{"a":1,"b":{"d":"x"}}');
    // The signed bytes equal the canonical form of the object as it is written and read back.
    expect(canonicalize(o)).toBe(canonicalize(JSON.parse(JSON.stringify(o))));
  });

  it.each([
    ['undefined at the top level', undefined],
    ['undefined in an array', [1, undefined]],
    ['a hole in an array', [1, , 2]], // eslint-disable-line no-sparse-arrays
    ['NaN', { n: NaN }],
    ['Infinity', [Infinity]],
    ['-Infinity', { n: -Infinity }],
    ['a function', { f: () => 1 }],
    ['a symbol', { s: Symbol('x') }],
    ['a bigint', { n: 1n }],
  ])('%s throws', (_label, value) => {
    expect(() => canonicalize(value)).toThrow(/canonicalize/);
  });

  it('a member name with a lone surrogate throws; a paired one does not', () => {
    expect(() => canonicalize({ ['a\uD800']: 1 })).toThrow(/member name/);
    expect(() => canonicalize({ x: { ['\uDC00']: 1 } })).toThrow(/member name/);
    expect(canonicalize({ ['😀']: 1 })).toBe('{"😀":1}');
  });

  it('the arguments hash keeps the 3.6.7 form for a number with no JSON form: it is written as null', () => {
    // No verifier recomputes an arguments hash; canonicalize, which signs, still refuses the number.
    expect(() => canonicalize({ n: Infinity })).toThrow(/no JSON form/);
    expect(safeArgumentsHash({ n: Infinity })).toEqual(safeArgumentsHash({ n: null }));
    expect(safeArgumentsHash({ n: NaN })).toEqual(safeArgumentsHash({ n: null }));
    expect(safeArgumentsHash({ n: 1 }).ok).toBe(true);
  });

  it('arguments 3.6.7 could not hash still get the fixed sentinel hash; those it hashed do not', () => {
    expect(safeArgumentsHash({ n: BigInt(1) })).toEqual({ hash: UNCANONICALIZABLE_ARGS_HASH, ok: false });
    // At the top level 3.6.7 produced no text, so hashing threw; a getter that throws throws in both.
    expect(safeArgumentsHash(() => 1)).toEqual({ hash: UNCANONICALIZABLE_ARGS_HASH, ok: false });
    expect(safeArgumentsHash(Symbol('x'))).toEqual({ hash: UNCANONICALIZABLE_ARGS_HASH, ok: false });
    const getter = Object.defineProperty({}, 'g', { enumerable: true, get() { throw new Error('no'); } });
    expect(safeArgumentsHash(getter)).toEqual({ hash: UNCANONICALIZABLE_ARGS_HASH, ok: false });
    expect(() => canonicalize({ f: () => 1 })).toThrow(/no JSON form/);
    expect(safeArgumentsHash({ f: () => 1 }).ok).toBe(true); // 3.6.7 wrote "f":undefined
    expect(safeArgumentsHash([1, undefined]).ok).toBe(true); // 3.6.7 wrote [1,]
  });
});
