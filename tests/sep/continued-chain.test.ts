/**
 * A chain can go on after the process that began it has ended.
 *
 * SepGateway keeps its receipts in memory and cannot take up an earlier chain. The format can: the text
 * of the receipts already signed holds everything the next one needs, except the signing key. Here a
 * second signer that knows only that text and the key goes on with the chain, and what both signed is
 * one bundle. Both parts run in this one process, and share nothing but the text and the seed. The
 * controls show what a continuation must not be able to do.
 */
import { describe, it, expect } from 'vitest';
import {
  SepGateway, buildCheckpoint, buildReceipt, leafHash, merkleProof, merkleRoot, signerFromSeed, verifySepBundle,
  type SepBundle, type SepReceipt, type SepSigner,
} from '../../src/sep/index.js';

const SEED = new Uint8Array(32).fill(7); // the public test seed, and its public key
const PINNED = 'ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c';
const stranger = signerFromSeed(new Uint8Array(32).fill(8));
const at = (second: number): string => new Date(Date.UTC(2026, 0, 1, 0, 0, second)).toISOString();

/** What the first process leaves behind: one receipt a line, as text. */
function firstProcess(count: number): string {
  let second = 0;
  const gateway = new SepGateway({ gatewayId: 'continued-chain', signer: signerFromSeed(SEED), clock: () => at(second++) });
  for (let i = 0; i < count; i++) gateway.record({ tool_name: 'read_file', decision: 'PERMITTED', reason: 'ok', arguments: { i } });
  return gateway.getReceipts().map((r) => `${JSON.stringify(r)}\n`).join('');
}

/** What a second process signs, from that text and the seed alone. */
function secondProcess(text: string, count: number, key: SepSigner = signerFromSeed(SEED)): SepReceipt[] {
  const receipts = text.split('\n').filter(Boolean).map((line) => JSON.parse(line) as SepReceipt);
  for (let i = 0; i < count; i++) {
    const last = receipts[receipts.length - 1];
    receipts.push(buildReceipt({
      receipt_id: `second-${i}`, timestamp: at(100 + i), tool_name: 'edit_file', decision: 'DENIED', reason: 'no',
      policy_reference: '', arguments: { i }, previous_receipt_hash: leafHash(last), gateway_id: last.gateway_id,
    }, key));
  }
  return receipts;
}

function bundleOf(receipts: SepReceipt[]): SepBundle {
  const leaves = receipts.map(leafHash);
  const signer = signerFromSeed(SEED);
  const gatewayId = receipts[0].gateway_id;
  return {
    schema_version: '2.0', bundle_id: 'continued', algorithm: signer.algorithm, generated_at: at(1000), gateway_id: gatewayId,
    public_key: signer.publicKeyHex, policy_reference: '', receipts, merkle_root: merkleRoot(leaves),
    merkle_proofs: leaves.map((_, i) => merkleProof(leaves, i)),
    checkpoint: buildCheckpoint(receipts, gatewayId, at(1000), signer), offline_capable: true,
  };
}
/** What a relying party's check says of what it reads: the bundle's text. */
const check = (receipts: SepReceipt[]) => verifySepBundle(JSON.parse(JSON.stringify(bundleOf(receipts))), PINNED);
const verdict = (receipts: SepReceipt[]): string => check(receipts).verdict;

describe('a chain continued by a second process', () => {
  it('verifies as one bundle, under the one key', () => {
    const receipts = secondProcess(firstProcess(5), 4);
    expect(receipts).toHaveLength(9);
    expect(verdict(receipts)).toBe('VERIFIED');
  });

  it('links to the last receipt of the first process', () => {
    const text = firstProcess(5);
    const last = JSON.parse(text.trimEnd().split('\n')[4]) as SepReceipt;
    expect(secondProcess(text, 1)[5].previous_receipt_hash).toBe(leafHash(last));
  });

  it('fails when a receipt of the first process is left out, at its start, its middle or its end', () => {
    for (const missing of [0, 2, 4]) {
      const receipts = secondProcess(firstProcess(5), 4);
      receipts.splice(missing, 1);
      expect(verdict(receipts), `without receipt ${missing}`).toBe('FAILED');
    }
  });

  it('fails when the second process signs with another key', () => {
    expect(verdict(secondProcess(firstProcess(5), 4, stranger))).toBe('FAILED');
  });

  it('fails on the signatures alone when that key is passed off as the first one', () => {
    const result = check(secondProcess(firstProcess(5), 4, { ...stranger, publicKeyHex: PINNED }));
    expect(result.steps.filter((step) => !step.ok).map((step) => step.name)).toEqual(['receipt_signatures']);
  });

  it('cannot show that the first text was cut before it was continued', () => {
    // The last two receipts are gone from the text, and the second process cannot know. The bundle
    // verifies: a chain shows no gap inside it, not that nothing was removed from its end before it went
    // on. Only a checkpoint or a receipt kept somewhere else shows that.
    const cut = `${firstProcess(5).split('\n').slice(0, 3).join('\n')}\n`;
    expect(verdict(secondProcess(cut, 4))).toBe('VERIFIED');
  });
});
