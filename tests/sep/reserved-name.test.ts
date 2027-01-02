/** A gateway_id that begins with aga-ledger/ tells a reader that arguments_hash is a keyed hash, so only the ledger has one. */
import { describe, expect, it } from 'vitest';
import { SepGateway } from '../../src/sep/bundle.js';
import { signerFromSeed } from '../../src/sep/crypto.js';
import { buildReceipt } from '../../src/sep/receipt.js';

const signer = signerFromSeed(new Uint8Array(32).fill(9));
const base = {
  receipt_id: 'r1', timestamp: '2026-01-01T00:00:00.000Z', tool_name: 't', decision: 'PERMITTED' as const, reason: 'allowed',
  policy_reference: '', previous_receipt_hash: '',
};
const reserved = ['aga-ledger/1/1', 'aga-ledger/2/1', 'aga-ledger/'];
const free = ['aga-ledger', 'aga-ledgers/1', 'my/aga-ledger/1', 'AGA-LEDGER/1', ''];

describe('the reserved name', () => {
  it.each(reserved)('%s is refused to a gateway', (gatewayId) => {
    expect(() => new SepGateway({ gatewayId, signer })).toThrow(/belong to the ledger/);
  });

  it.each(reserved)('%s is refused to a receipt whose hash is to be made here', (gateway_id) => {
    expect(() => buildReceipt({ ...base, gateway_id, arguments: { a: 1 } }, signer)).toThrow(/keyed hash/);
    expect(() => buildReceipt({ ...base, gateway_id }, signer)).toThrow(/keyed hash/);
    expect(() => buildReceipt({ ...base, gateway_id, arguments: { a: 1 }, argumentsHash: null as unknown as string }, signer)).toThrow(/keyed hash/);
    for (const argumentsHash of ['', 'ab'.repeat(32)]) expect(buildReceipt({ ...base, gateway_id, argumentsHash }, signer)).toMatchObject({ gateway_id, arguments_hash: argumentsHash });
  });

  it.each(free)('"%s" is free', (name) => {
    const gateway = new SepGateway({ gatewayId: name, signer });
    expect(gateway.record({ tool_name: 't', decision: 'PERMITTED', reason: 'ok', arguments: { a: 1 } }).gateway_id).toBe(name);
  });
});
