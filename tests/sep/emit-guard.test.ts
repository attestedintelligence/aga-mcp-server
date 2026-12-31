/**
 * What the library refuses to sign.
 *
 * No number may stand in a signed receipt field, because languages write some numbers differently. The one signed number is
 * the checkpoint's `leaf_count`, a small integer. `assertSignedReceiptFieldsAreStrings` holds that. The member types of
 * SPEC.md sections 3.3 and 3.6 go further: buildReceipt and buildCheckpoint apply them, so that nothing is signed whose members
 * have another type. leafHash signs nothing and applies none.
 */
import { describe, it, expect } from 'vitest';
import { assertSignedReceiptFieldsAreStrings } from '../../src/sep/canonical.js';
import { buildReceipt, leafHash, type SepReceipt } from '../../src/sep/receipt.js';
import { signerFromSeed, type SepSigner } from '../../src/sep/crypto.js';
import { buildCheckpoint } from '../../src/sep/checkpoint.js';
import { SepGateway } from '../../src/sep/bundle.js';
import { verifySepBundleText } from '../../src/sep/verify.js';

const signer = signerFromSeed(new Uint8Array(32).fill(9));
const base = {
  receipt_id: 'r1', timestamp: '2026-01-01T00:00:00.000Z', tool_name: 't', decision: 'PERMITTED' as const,
  reason: 'ok', policy_reference: 'p', previous_receipt_hash: '', gateway_id: 'g',
};
const call = { tool_name: 't', decision: 'PERMITTED' as const, reason: 'ok' };
const at = '2026-01-01T00:00:01.000Z';
const hex = 'ab'.repeat(32);

/** What JSON has no form for, alone or held at any depth. */
const formless: [string, unknown][] = [
  ['a function', () => 1], ['a symbol', Symbol('x')], ['NaN', NaN], ['an infinity', Infinity], ['minus infinity', -Infinity],
  ['an array holding undefined', [undefined]], ['an array with a hole', new Array(1)],
  ['an array holding a function', [() => 1]], ['an array in an array holding a function', [[() => 1]]],
  ['an object holding NaN', { a: NaN }], ['an array holding an object holding NaN', [{ a: NaN }]],
  ['an object holding an array holding a symbol', { a: [Symbol('x')] }], ['an object holding an array with a hole', { a: new Array(1) }],
];
/** All that a member which has to be a string must not be. */
const noString: [string, unknown][] = [
  ...formless, ['null', null], ['undefined', undefined], ['a number', 5], ['a boolean', true], ['an array', ['x']], ['an object', { a: 'x' }],
];

describe('assertSignedReceiptFieldsAreStrings', () => {
  it('accepts a string, a boolean and null', () => {
    expect(() => assertSignedReceiptFieldsAreStrings({ a: 'x', b: true, c: null })).not.toThrow();
  });

  it.each<[string, unknown]>([['an integer', 2], ['a fraction', 2.5], ['a large number', 1e21], ['a bigint', 1n]])('refuses %s', (_, value) => {
    expect(() => assertSignedReceiptFieldsAreStrings({ a: value })).toThrow(/receipt\.a is (number|bigint); buildReceipt writes no number or bigint in a signed receipt field/);
  });

  it.each<[string, unknown]>([['an object', { nested: 1 }], ['an array', [1, 2]]])('refuses %s', (_, value) => {
    expect(() => assertSignedReceiptFieldsAreStrings({ a: value })).toThrow(/receipt\.a is an object/);
  });
});

describe('buildReceipt', () => {
  it('signs what the specification allows', () => {
    for (const more of [{}, { argumentsHash: hex }, { argumentsHash: '' }, { previous_receipt_hash: hex, decision: 'DENIED' as const }]) {
      expect(buildReceipt({ ...base, ...more }, signer).signature).toMatch(/^[0-9a-f]{128}$/);
    }
  });

  it('refuses a hash of another form and another decision', () => {
    // Two hashes joined by "||", as the scenarios once passed, an uppercase hash, a short one.
    for (const argumentsHash of [`${hex}||${hex}`, hex.toUpperCase(), hex.slice(2)]) {
      expect(() => buildReceipt({ ...base, argumentsHash }, signer)).toThrow(/receipt\.arguments_hash is not of the type/);
    }
    expect(() => buildReceipt({ ...base, previous_receipt_hash: 'x' }, signer)).toThrow(/receipt\.previous_receipt_hash is not of the type/);
    expect(() => buildReceipt({ ...base, decision: 'MAYBE' as 'PERMITTED' }, signer)).toThrow(/receipt\.decision is not of the type/);
    // The message names the verifiers held to the rule; the Python reference and aga-governance are not.
    expect(() => buildReceipt({ ...base, decision: 'MAYBE' as 'PERMITTED' }, signer)).toThrow(/no verifier held to that rule \(this package's from 4\.0\.0, aga-verify from 3\.0\.0, and verify-sep\.mjs, verify\.go and v2\/verify-v2\.go in aga-receipt-spec\/verify from the commit that brings the rule\) would verify the receipt/);
  });

  it.each(['receipt_id', 'timestamp', 'tool_name', 'reason', 'policy_reference', 'gateway_id'])('refuses a %s that is no string', (member) => {
    for (const [, value] of noString) {
      expect(() => buildReceipt({ ...base, [member]: value } as unknown as typeof base, signer)).toThrow(new RegExp(`receipt\\.${member} is `));
    }
  });

  it('refuses a signer whose algorithm or key is no string, and one that returns no string', () => {
    for (const [, value] of noString) {
      expect(() => buildReceipt(base, { ...signer, algorithm: value as string })).toThrow(/receipt\.algorithm is /);
      expect(() => buildReceipt(base, { ...signer, publicKeyHex: value as string })).toThrow(/receipt\.public_key is /);
      expect(() => buildReceipt(base, { ...signer, sign: () => value as string })).toThrow(/receipt\.signature is /);
    }
  });

  it('takes a null or undefined method for tools/call, and refuses any other that is no string', () => {
    expect(buildReceipt({ ...base, method: 'resources/read' }, signer).method).toBe('resources/read');
    for (const [, value] of noString) {
      const build = () => buildReceipt({ ...base, method: value as string }, signer).method;
      if (value === null || value === undefined) expect(build()).toBe('tools/call'); else expect(build).toThrow(/receipt\.method is /);
    }
  });
});

describe('SepGateway', () => {
  it('takes its own policy_reference for a null or undefined one, and refuses any other that is no string', () => {
    const gateway = new SepGateway({ gatewayId: 'g', signer, policyReference: 'gateway-ref' });
    expect(gateway.record({ ...call, policy_reference: 'own' }).policy_reference).toBe('own');
    for (const [, value] of noString) {
      const record = () => gateway.record({ ...call, policy_reference: value as string }).policy_reference;
      if (value === null || value === undefined) expect(record()).toBe('gateway-ref'); else expect(record).toThrow(/receipt\.policy_reference is /);
    }
  });

  it('keeps no receipt whose signature is of no use, and goes on after it', () => {
    // The last one is a string, which only the hash of the whole receipt refuses.
    for (const [name, value] of [...noString, ['half of a surrogate pair', '\ud800']] as [string, unknown][]) {
      let isOdd = false;
      const gateway = new SepGateway({ gatewayId: 'g', signer: { ...signer, sign: (message) => (isOdd ? value as string : signer.sign(message)) } });
      gateway.record(call);
      isOdd = true;
      expect(() => gateway.record(call), name).toThrow(/receipt\.signature is |lone surrogate/);
      expect(gateway.count, name).toBe(1);
      isOdd = false;
      gateway.record(call);
      expect(verifySepBundleText(JSON.stringify(gateway.exportBundle()), signer.publicKeyHex).verdict, name).toBe('VERIFIED');
      expect(gateway.count, name).toBe(2);
    }
  });
});

describe('buildCheckpoint', () => {
  const receipt = buildReceipt(base, signer);

  it('signs nothing whose members are of another type than the specification gives them', () => {
    let signed = 0;
    const counting: SepSigner = { ...signer, sign: (message) => { signed += 1; return signer.sign(message); } };
    for (const [, value] of noString) {
      const odd = value as string;
      expect(() => buildCheckpoint([receipt], odd, at, counting)).toThrow(/checkpoint\.gateway_id is not a string/);
      expect(() => buildCheckpoint([receipt], 'g', odd, counting)).toThrow(/checkpoint\.generated_at is not a string/);
      expect(() => buildCheckpoint([receipt], 'g', at, { ...counting, algorithm: odd })).toThrow(/checkpoint\.algorithm is not a string/);
      expect(() => buildCheckpoint([receipt, { ...receipt, reason: odd }], 'g', at, counting)).toThrow(/receipts\[1\]\.reason is not of the type/);
    }
    expect(signed).toBe(0);
    // An integer is a request_id that another program may write.
    expect(buildCheckpoint([receipt, { ...receipt, request_id: 2 as unknown as string }], 'g', at, counting).leaf_count).toBe(2);
    expect(signed).toBe(1);
  });

  it('signs over no hole, no further member, no inherited one, and reads each member once', () => {
    let signed = 0;
    const counting: SepSigner = { ...signer, sign: (message) => { signed += 1; return signer.sign(message); } };
    const over = (...receipts: unknown[]) => () => buildCheckpoint(receipts as SepReceipt[], 'g', at, counting);
    expect(() => buildCheckpoint(new Array(1) as SepReceipt[], 'g', at, counting)).toThrow(/receipts\[0\]\.receipt_id is not of the type/);
    expect(over(receipt, undefined)).toThrow(/receipts\[1\]\.receipt_id is not of the type/);
    expect(over({ ...receipt, extra: 'x' })).toThrow(/receipts\[0\] has a member that SPEC\.md section 3\.3 does not know/);
    const { reason, ...rest } = receipt;
    expect(over(Object.assign(Object.create({ reason }), rest))).toThrow(/receipts\[0\]\.reason is not of the type/);
    expect(signed).toBe(0);
    // A member that would answer otherwise the second time is asked once: the head is the leaf of what was checked.
    let asked = 0;
    const fickle = Object.defineProperty({ ...receipt }, 'reason', { enumerable: true, get: () => (asked++ === 0 ? reason : 5) });
    expect(buildCheckpoint([fickle], 'g', at, counting).head_leaf_hash).toBe(leafHash(receipt));
    expect([asked, signed]).toEqual([1, 1]);
  });

  it('refuses a signer that returns no string', () => {
    for (const [, value] of noString) {
      expect(() => buildCheckpoint([receipt], 'g', at, { ...signer, sign: () => value as string })).toThrow(/checkpoint\.signature is not a string/);
    }
  });
});

describe('leafHash', () => {
  const receipt = buildReceipt(base, signer);

  it('refuses what JSON has no form for, in a member or as the receipt itself', () => {
    expect(leafHash(receipt)).toMatch(/^[0-9a-f]{64}$/);
    for (const [, value] of formless) {
      expect(() => leafHash({ ...receipt, reason: value } as unknown as SepReceipt)).toThrow(/^canonicalize: /);
      expect(() => leafHash(value as SepReceipt)).toThrow(/^canonicalize: /);
    }
  });

  it('leaves out a member that is undefined, at any depth', () => {
    const { reason: _, ...rest } = receipt;
    expect(leafHash({ ...receipt, reason: undefined } as unknown as SepReceipt)).toBe(leafHash(rest as SepReceipt));
    expect(leafHash({ ...receipt, reason: { a: 'x', b: undefined } } as unknown as SepReceipt)).toBe(leafHash({ ...receipt, reason: { a: 'x' } } as unknown as SepReceipt));
  });
});
