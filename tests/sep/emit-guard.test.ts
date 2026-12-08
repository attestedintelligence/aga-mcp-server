/**
 * Emit-guard regression test (F-governance item 3).
 *
 * The "a non-integer / non-string value in a SIGNED field is unreachable" residual documented in
 * THREAT_BOUNDARY §3.8 rests ENTIRELY on `assertSignedReceiptFieldsAreStrings`: it forces every signed
 * receipt field to be string | boolean | null (the only signed number anywhere is the integer
 * checkpoint.leaf_count, handled identically by all six verifiers). If that guard is ever weakened or
 * removed, the documented residual silently becomes REACHABLE (a gateway could emit a number in a signed
 * field, where the six language stdlibs canonicalize differently). This test fails RED if that happens.
 */
import { describe, it, expect } from 'vitest';
import { assertSignedReceiptFieldsAreStrings, canonicalize } from '../../src/sep/canonical.js';
import { buildReceipt, leafHash, type SepReceipt } from '../../src/sep/receipt.js';
import { signerFromSeed, type SepSigner } from '../../src/sep/crypto.js';
import { buildCheckpoint } from '../../src/sep/checkpoint.js';
import { SepGateway } from '../../src/sep/bundle.js';

describe('emit guard — assertSignedReceiptFieldsAreStrings (locks the unreachable-number residual)', () => {
  it('accepts string | boolean | null scalar fields', () => {
    expect(() => assertSignedReceiptFieldsAreStrings({ a: 'x', b: true, c: null })).not.toThrow();
  });

  it('THROWS on a raw number in a signed field (integer, float, and exponential)', () => {
    expect(() => assertSignedReceiptFieldsAreStrings({ a: 2 })).toThrow(/buildReceipt writes no number or bigint in a signed receipt field/);
    expect(() => assertSignedReceiptFieldsAreStrings({ a: 2.5 })).toThrow();
    expect(() => assertSignedReceiptFieldsAreStrings({ a: 1e21 })).toThrow();
  });

  it('THROWS on a bigint field', () => {
    expect(() => assertSignedReceiptFieldsAreStrings({ a: 1n as unknown as string })).toThrow();
  });

  it('THROWS on an object / array field (signed fields must be flat scalars)', () => {
    expect(() => assertSignedReceiptFieldsAreStrings({ a: { nested: 1 } })).toThrow();
    expect(() => assertSignedReceiptFieldsAreStrings({ a: [1, 2] })).toThrow();
  });

  it('buildReceipt fails closed on the EMIT path when a signed field is a non-string', () => {
    const signer = signerFromSeed(new Uint8Array(32).fill(9));
    const base = {
      receipt_id: 'r1',
      timestamp: '2026-01-01T00:00:00.000Z',
      tool_name: 't',
      decision: 'PERMITTED' as const,
      reason: 'ok',
      policy_reference: 'p',
      previous_receipt_hash: '',
      gateway_id: 'g',
    };
    // A conformant receipt builds fine...
    expect(() => buildReceipt({ ...base }, signer)).not.toThrow();
    // ...but a raw number smuggled into a signed field is rejected at emit, never producing a bundle
    // whose canonicalization could diverge across language stacks.
    expect(() => buildReceipt({ ...base, reason: 5 as unknown as string }, signer)).toThrow();
  });

  it('buildReceipt refuses a member the verification rule fails, so it never signs a receipt every verifier fails', () => {
    const signer = signerFromSeed(new Uint8Array(32).fill(9));
    const base = {
      receipt_id: 'r1', timestamp: '2026-01-01T00:00:00.000Z', tool_name: 't', decision: 'PERMITTED' as const,
      reason: 'ok', policy_reference: 'p', previous_receipt_hash: '', gateway_id: 'g',
    };
    const hex = 'ab'.repeat(32);
    // Controls: what the rule accepts still builds.
    expect(() => buildReceipt({ ...base, argumentsHash: hex }, signer)).not.toThrow();
    expect(() => buildReceipt({ ...base, argumentsHash: '' }, signer)).not.toThrow();
    expect(() => buildReceipt({ ...base, previous_receipt_hash: hex, decision: 'DENIED' }, signer)).not.toThrow();
    // Two hashes joined by "||", as the scenarios once passed, an uppercase hash, a short one.
    expect(() => buildReceipt({ ...base, argumentsHash: `${hex}||${hex}` }, signer)).toThrow(/arguments_hash/);
    expect(() => buildReceipt({ ...base, argumentsHash: hex.toUpperCase() }, signer)).toThrow(/arguments_hash/);
    expect(() => buildReceipt({ ...base, argumentsHash: hex.slice(2) }, signer)).toThrow(/arguments_hash/);
    expect(() => buildReceipt({ ...base, previous_receipt_hash: 'x' }, signer)).toThrow(/previous_receipt_hash/);
    expect(() => buildReceipt({ ...base, decision: 'MAYBE' as unknown as 'PERMITTED' }, signer)).toThrow(/decision/);
    // The message names the verifiers held to the rule; the Python reference and aga-governance are not.
    expect(() => buildReceipt({ ...base, decision: 'MAYBE' as unknown as 'PERMITTED' }, signer)).toThrow(/no verifier held to that rule \(this package's from 4\.0\.0, aga-verify from 3\.0\.0, and verify-sep\.mjs, verify\.go and v2\/verify-v2\.go in aga-receipt-spec\/verify from the commit that brings the rule\) would verify the receipt/);
    // A boolean passes the older string guard; the rule fails it, so the emitter refuses it too.
    expect(() => buildReceipt({ ...base, reason: true as unknown as string }, signer)).toThrow(/reason/);
  });
});

/**
 * What CHANGELOG.md 4.0.0 discloses about the library's emit path (the member-types bullet and the
 * canonicalize bullet): what buildReceipt, SepGateway.record, buildCheckpoint and leafHash now refuse,
 * and the two defaults that keep 3.6.7's behavior. Each refusal has a passing control beside it.
 */
describe('disclosed refusals and defaults of the 4.0.0 emit path', () => {
  const signer = signerFromSeed(new Uint8Array(32).fill(9));
  const base = {
    receipt_id: 'r1', timestamp: '2026-01-01T00:00:00.000Z', tool_name: 't', decision: 'PERMITTED' as const,
    reason: 'ok', policy_reference: 'p', previous_receipt_hash: '', gateway_id: 'g',
  };
  const notJson: [string, unknown][] = [
    ['null', null], ['undefined', undefined], ['a function', () => 1], ['a symbol', Symbol('x')],
  ];
  // A refused value, as the changelog defines it: alone, or held at any depth in an array or object.
  const refused: [string, unknown][] = [
    ['a function', () => 1], ['a symbol', Symbol('x')], ['NaN', NaN], ['an infinity', Infinity],
    ['an array holding undefined', [undefined]], ['an array with a hole', new Array(1)],
    ['an array holding a function', [() => 1]], ['an array in an array holding a function', [[() => 1]]],
    ['an object holding NaN', { a: NaN }], ['an array holding an object holding NaN', [{ a: NaN }]],
    ['an object holding an array holding a symbol', { a: [Symbol('x')] }], ['an object holding an array with a hole', { a: new Array(1) }],
  ];

  it('buildReceipt refuses null, undefined, a function or a symbol in a member that must be a string', () => {
    expect(() => buildReceipt({ ...base }, signer)).not.toThrow();
    for (const member of ['receipt_id', 'timestamp', 'tool_name', 'reason', 'policy_reference', 'gateway_id']) {
      for (const [, v] of notJson) {
        expect(() => buildReceipt({ ...base, [member]: v } as unknown as typeof base, signer)).toThrow(new RegExp(`receipt\\.${member} `));
      }
    }
  });

  it('a null or undefined method becomes tools/call, as in 3.6.7; a function or a symbol is refused', () => {
    expect(buildReceipt({ ...base, method: 'resources/read' }, signer).method).toBe('resources/read');
    expect(buildReceipt({ ...base, method: null as unknown as string }, signer).method).toBe('tools/call');
    expect(buildReceipt({ ...base, method: undefined }, signer).method).toBe('tools/call');
    expect(() => buildReceipt({ ...base, method: (() => 1) as unknown as string }, signer)).toThrow(/receipt\.method /);
    expect(() => buildReceipt({ ...base, method: Symbol('x') as unknown as string }, signer)).toThrow(/receipt\.method /);
  });

  it('SepGateway.record gives a null or undefined policy_reference the gateway\'s own, as in 3.6.7; a function or a symbol is refused', () => {
    const gw = new SepGateway({ gatewayId: 'g', signer, policyReference: 'gateway-ref' });
    const call = { tool_name: 't', decision: 'PERMITTED' as const, reason: 'ok' };
    expect(gw.record({ ...call, policy_reference: 'own' }).policy_reference).toBe('own');
    expect(gw.record({ ...call, policy_reference: null as unknown as string }).policy_reference).toBe('gateway-ref');
    expect(gw.record({ ...call, policy_reference: undefined }).policy_reference).toBe('gateway-ref');
    expect(gw.record({ ...call }).method).toBe('tools/call');
    expect(() => gw.record({ ...call, policy_reference: (() => 1) as unknown as string })).toThrow(/receipt\.policy_reference /);
    expect(() => gw.record({ ...call, policy_reference: Symbol('x') as unknown as string })).toThrow(/receipt\.policy_reference /);
  });

  it('leafHash refuses a refused value in any member of a receipt, or as a receipt itself, and omits an undefined member', () => {
    const r = buildReceipt({ ...base }, signer);
    expect(leafHash(r)).toMatch(/^[0-9a-f]{64}$/);
    for (const [, v] of refused) {
      expect(() => leafHash({ ...r, reason: v } as unknown as SepReceipt)).toThrow();
      if (typeof v !== 'function' && typeof v !== 'symbol') expect(() => leafHash(v as unknown as SepReceipt)).toThrow();
    }
    // A function or a symbol as the receipt itself throws; in 3.6.7 it gave no text, and hashing that threw.
    expect(() => leafHash((() => 1) as unknown as SepReceipt)).toThrow();
    expect(() => leafHash(Symbol('x') as unknown as SepReceipt)).toThrow();
    // undefined as a member's value, at any depth, is omitted.
    const withoutReason: Record<string, unknown> = { ...r };
    delete withoutReason.reason;
    expect(leafHash({ ...r, reason: undefined } as unknown as SepReceipt)).toBe(leafHash(withoutReason as unknown as SepReceipt));
    expect(leafHash({ ...r, reason: { a: 'x', b: undefined } } as unknown as SepReceipt))
      .toBe(leafHash({ ...r, reason: { a: 'x' } } as unknown as SepReceipt));
  });

  it('buildCheckpoint refuses a refused value in gatewayId, generatedAt or the signer\'s algorithm, and omits an undefined one', () => {
    const r = buildReceipt({ ...base }, signer);
    const at = '2026-01-01T00:00:01.000Z';
    expect(() => buildCheckpoint([r], 'g', at, signer)).not.toThrow();
    for (const [, v] of refused) {
      expect(() => buildCheckpoint([r], v as string, at, signer)).toThrow();
      expect(() => buildCheckpoint([r], 'g', v as string, signer)).toThrow();
      expect(() => buildCheckpoint([r], 'g', at, { ...signer, algorithm: v as string })).toThrow();
    }
    const cp = buildCheckpoint([r], undefined as unknown as string, at, signer);
    const signed = canonicalize({
      algorithm: cp.algorithm, generated_at: cp.generated_at, head_leaf_hash: cp.head_leaf_hash,
      leaf_count: cp.leaf_count, merkle_root: cp.merkle_root,
    });
    expect(signed).not.toContain('gateway_id');
    expect(cp.signature).toBe(signer.sign(signed));
  });

  it('SepGateway.record throws when a JavaScript signer returns a refused value as the signature', () => {
    const call = { tool_name: 't', decision: 'PERMITTED' as const, reason: 'ok' };
    expect(() => new SepGateway({ gatewayId: 'g', signer }).record(call)).not.toThrow();
    for (const [, v] of refused) {
      const odd: SepSigner = { ...signer, sign: () => v as string };
      // What the gateway holds after the throw is a January item; only the throw is pinned here.
      expect(() => new SepGateway({ gatewayId: 'g', signer: odd }).record(call)).toThrow();
    }
  });
});
