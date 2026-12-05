/**
 * Project a scenario's continuity-chain governance decisions into a canonical SEP evidence
 * bundle via src/sep — so the public demo artifacts conform to CANONICAL_CONSTRUCTION_v2.md
 * and verify under aga-verify / verify-sep.mjs. Faithful projection of the SAME decisions:
 * a clean measurement -> PERMITTED, a drift detection -> DENIED.
 */
import { SepGateway, signerFromSeed, type SepBundle } from '../src/sep/index.js';
import type { SignedReceipt } from '../src/core/types.js';

export function projectSepBundle(gatewayId: string, seed: Uint8Array, receipts: SignedReceipt[]): SepBundle {
  const gw = new SepGateway({ gatewayId, signer: signerFromSeed(seed) });
  for (const r of receipts) {
    gw.record({
      tool_name: r.measurement_type ?? 'measure_integrity',
      decision: r.drift_detected ? 'DENIED' : 'PERMITTED',
      reason: r.drift_description ?? 'clean measurement (no drift)',
      // The measured hash is the call's argument, so arguments_hash is sha256 of its canonical form.
      // It is not passed as arguments_hash itself: a measurement's current_hash may be two hashes
      // joined by "||", and arguments_hash is 64 lowercase hex characters or empty.
      arguments: { current_hash: r.current_hash },
      request_id: String(r.sequence_number),
    });
  }
  return gw.exportBundle();
}
