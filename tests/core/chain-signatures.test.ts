/**
 * verifyChainIntegrity checks each event's signature, the genesis event and the sequence numbers.
 * Before, it recomputed hashes and links only, so an event changed by someone without the chain key,
 * with its hashes recomputed, passed. Each refusal below has a control showing that the hash and link
 * checks alone accept the same chain.
 */
import { describe, it, expect } from 'vitest';
import { createGenesisEvent, appendEvent, verifyChainIntegrity, computeLeafHash, computePayloadHash } from '../../src/core/chain.js';
import { generateKeyPair } from '../../src/crypto/sign.js';
import { sha256Str } from '../../src/crypto/hash.js';
import type { ContinuityEvent } from '../../src/core/types.js';

const spec = sha256Str('spec');

/** The checks verifyChainIntegrity made before signatures: leaf hash, link and payload hash. */
function hashesAndLinksHold(events: ContinuityEvent[]): boolean {
  return events.every((e, i) =>
    e.leaf_hash === computeLeafHash({
      schema_version: e.schema_version, protocol_version: e.protocol_version, event_type: e.event_type,
      event_id: e.event_id, sequence_number: e.sequence_number, timestamp: e.timestamp,
      previous_leaf_hash: e.previous_leaf_hash,
    })
    && (i === 0 || e.previous_leaf_hash === events[i - 1].leaf_hash)
    && e.payload_hash === computePayloadHash(e.payload));
}

function chainOf(kp: ReturnType<typeof generateKeyPair>, n: number): ContinuityEvent[] {
  const events: ContinuityEvent[] = [createGenesisEvent(kp, spec)];
  for (let i = 0; i < n; i++) events.push(appendEvent('ATTESTATION', { idx: i }, events[events.length - 1], kp));
  return events;
}

describe('verifyChainIntegrity: signatures, genesis and sequence', () => {
  const kp = generateKeyPair();

  it('a genuine chain verifies, with and without the chain key supplied', () => {
    const events = chainOf(kp, 3);
    expect(verifyChainIntegrity(events)).toEqual({ valid: true, brokenAt: null, error: null });
    expect(verifyChainIntegrity(events, kp.publicKey).valid).toBe(true);
  });

  it('a payload changed with its payload_hash recomputed is refused (the leaf hash does not cover the payload)', () => {
    const events = chainOf(kp, 3);
    const payload = { idx: 99 };
    events[2] = { ...events[2], payload, payload_hash: computePayloadHash(payload) };
    expect(hashesAndLinksHold(events)).toBe(true); // control: the old checks pass
    const r = verifyChainIntegrity(events);
    expect(r.valid).toBe(false);
    expect(r.brokenAt).toBe(2);
    expect(r.error).toMatch(/Signature/);
  });

  it('a chain re-signed whole under another key verifies only without the chain key, and is refused with it', () => {
    const forged = chainOf(generateKeyPair(), 3);
    expect(verifyChainIntegrity(forged).valid).toBe(true); // documented limit: genesis names its own key
    const r = verifyChainIntegrity(forged, kp.publicKey);
    expect(r.valid).toBe(false);
    expect(r.brokenAt).toBe(0);
  });

  it('an event signed by another key inside a genuine chain is refused', () => {
    const events = chainOf(kp, 2);
    const other = appendEvent('ATTESTATION', { idx: 7 }, events[2], generateKeyPair());
    const chain = [...events, other];
    expect(hashesAndLinksHold(chain)).toBe(true); // control
    const r = verifyChainIntegrity(chain);
    expect(r.valid).toBe(false);
    expect(r.brokenAt).toBe(3);
  });

  it('a chain that does not start with its genesis event is refused', () => {
    const events = chainOf(kp, 3).slice(1);
    expect(hashesAndLinksHold(events)).toBe(true); // control
    expect(verifyChainIntegrity(events).valid).toBe(false);
  });

  it('an event whose sequence number skips is refused, though signed by the chain key', () => {
    const g = createGenesisEvent(kp, spec);
    // appendEvent numbers from prev.sequence_number + 1 and links to prev.leaf_hash, so this
    // event links to the genesis event and carries sequence number 5.
    const skipped = appendEvent('ATTESTATION', { idx: 1 }, { ...g, sequence_number: 4 }, kp);
    const chain = [g, skipped];
    expect(skipped.sequence_number).toBe(5);
    expect(hashesAndLinksHold(chain)).toBe(true); // control
    const r = verifyChainIntegrity(chain);
    expect(r.valid).toBe(false);
    expect(r.brokenAt).toBe(5);
  });

  it('an empty chain and a missing signature are refused', () => {
    expect(verifyChainIntegrity([]).valid).toBe(false);
    const events = chainOf(kp, 1);
    events[1] = { ...events[1], event_signature: undefined as unknown as string };
    expect(verifyChainIntegrity(events).valid).toBe(false);
  });
});
