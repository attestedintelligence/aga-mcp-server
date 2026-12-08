import { sha256Str } from '../crypto/hash.js';
import { signStr, sigToB64, pkToHex, verifyStr, b64ToSig, hexToPk } from '../crypto/sign.js';
import { canonicalize } from '../utils/canonical.js';
import { utcNow } from '../utils/timestamp.js';
import { uuid } from '../utils/uuid.js';
import { SCHEMA_VERSION, PROTOCOL_VERSION, TAXONOMY_VERSION } from '../utils/constants.js';
import type { KeyPair, HashHex } from '../crypto/types.js';
import type { ContinuityEvent, GenesisPayload, StructuralMetadata, EventType } from './types.js';

/** Leaf hash from structural metadata ONLY. Payload EXCLUDED. Uses "||" delimiter. */
export function computeLeafHash(m: StructuralMetadata): HashHex {
  return sha256Str([
    m.schema_version, m.protocol_version, m.event_type, m.event_id,
    String(m.sequence_number), m.timestamp, m.previous_leaf_hash ?? 'NULL'
  ].join('||'));
}

export function computePayloadHash(payload: unknown): HashHex {
  return sha256Str(canonicalize(payload));
}

function buildEvent(type: EventType, payload: unknown, seq: number, prevLeaf: HashHex | null, kp: KeyPair): ContinuityEvent {
  const id = uuid(), ts = utcNow();
  const meta: StructuralMetadata = {
    schema_version: SCHEMA_VERSION, protocol_version: PROTOCOL_VERSION,
    event_type: type, event_id: id, sequence_number: seq,
    timestamp: ts, previous_leaf_hash: prevLeaf,
  };
  const leafHash = computeLeafHash(meta);
  const payloadHash = computePayloadHash(payload);
  const sig = signStr(canonicalize({ ...meta, leaf_hash: leafHash, payload, payload_hash: payloadHash }), kp.secretKey);
  return {
    schema_version: SCHEMA_VERSION, protocol_version: PROTOCOL_VERSION,
    event_type: type, event_id: id, sequence_number: seq,
    timestamp: ts, previous_leaf_hash: prevLeaf,
    leaf_hash: leafHash, payload, payload_hash: payloadHash,
    event_signature: sigToB64(sig),
  };
}

export function createGenesisEvent(kp: KeyPair, specHash: HashHex): ContinuityEvent {
  const payload: GenesisPayload = {
    protocol_version: PROTOCOL_VERSION, taxonomy_version: TAXONOMY_VERSION,
    root_fingerprint: pkToHex(kp.publicKey), specification_hash: specHash, marker: 'GENESIS',
  };
  return buildEvent('GENESIS', payload, 0, null, kp);
}

export function appendEvent(type: EventType, payload: unknown, prev: ContinuityEvent, kp: KeyPair): ContinuityEvent {
  return buildEvent(type, payload, prev.sequence_number + 1, prev.leaf_hash, kp);
}

/** The bytes an event's signature covers, as buildEvent signs them. */
function signedContent(e: ContinuityEvent): string {
  return canonicalize({
    schema_version: e.schema_version, protocol_version: e.protocol_version,
    event_type: e.event_type, event_id: e.event_id,
    sequence_number: e.sequence_number, timestamp: e.timestamp,
    previous_leaf_hash: e.previous_leaf_hash,
    leaf_hash: e.leaf_hash, payload: e.payload, payload_hash: e.payload_hash,
  });
}

function signatureOk(e: ContinuityEvent, key: Uint8Array): boolean {
  if (typeof e.event_signature !== 'string') return false;
  try { return verifyStr(b64ToSig(e.event_signature), signedContent(e), key); } catch { return false; }
}

/**
 * Check a continuity chain: it starts with a GENESIS event at sequence 0, sequence numbers are
 * consecutive, each leaf hash, link and payload hash is recomputed, and each event's signature is
 * verified under the chain key.
 *
 * The chain key is `publicKey` when the caller supplies one obtained outside the chain (the server's
 * `chain_public_key`); the genesis event must then name it. Without it, the key is the genesis
 * event's own `root_fingerprint`: that detects any event changed after genesis by someone without
 * the key (the leaf hash does not cover the payload, so a payload with a recomputed payload_hash is
 * caught only by the signature), but not a chain replaced whole under another key.
 */
export function verifyChainIntegrity(events: ContinuityEvent[], publicKey?: Uint8Array): {
  valid: boolean; brokenAt: number | null; error: string | null;
} {
  if (events.length === 0) return { valid: false, brokenAt: null, error: 'Empty chain' };
  const g = events[0];
  const fingerprint = (g?.payload as { root_fingerprint?: unknown } | null)?.root_fingerprint;
  if (g?.event_type !== 'GENESIS' || g.sequence_number !== 0 || g.previous_leaf_hash !== null
      || typeof fingerprint !== 'string' || !/^[0-9a-f]{64}$/.test(fingerprint))
    return { valid: false, brokenAt: g?.sequence_number ?? null, error: 'The chain does not start with a genesis event' };
  if (publicKey !== undefined && fingerprint !== pkToHex(publicKey))
    return { valid: false, brokenAt: 0, error: 'The genesis event names another chain key' };
  const key = publicKey ?? hexToPk(fingerprint);
  for (let i = 0; i < events.length; i++) {
    const e = events[i];
    if (e.sequence_number !== i)
      return { valid: false, brokenAt: e.sequence_number, error: `Sequence number ${e.sequence_number} at position ${i}` };
    const meta: StructuralMetadata = {
      schema_version: e.schema_version, protocol_version: e.protocol_version,
      event_type: e.event_type, event_id: e.event_id,
      sequence_number: e.sequence_number, timestamp: e.timestamp,
      previous_leaf_hash: e.previous_leaf_hash,
    };
    if (e.leaf_hash !== computeLeafHash(meta))
      return { valid: false, brokenAt: e.sequence_number, error: `Leaf hash mismatch at seq ${e.sequence_number}` };
    if (i > 0 && e.previous_leaf_hash !== events[i - 1].leaf_hash)
      return { valid: false, brokenAt: e.sequence_number, error: `Chain linkage broken at seq ${e.sequence_number}` };
    if (e.payload_hash !== computePayloadHash(e.payload))
      return { valid: false, brokenAt: e.sequence_number, error: `Payload hash mismatch at seq ${e.sequence_number}` };
    if (!signatureOk(e, key))
      return { valid: false, brokenAt: e.sequence_number, error: `Signature does not verify at seq ${e.sequence_number}` };
  }
  return { valid: true, brokenAt: null, error: null };
}
