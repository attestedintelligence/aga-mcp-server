/**
 * SEP Evidence Bundle + the stateful SepGateway that the MCP server tools and the proxy
 * both build on. A ledger makes its bundles itself, from the lines on disk (src/ledger/record.ts).
 */
import type { SepSigner } from './crypto.js';
import { newId } from './crypto.js';
import {
  buildReceipt, leafHash, LEDGER_GATEWAYS,
  type SepReceipt, type Decision,
} from './receipt.js';
import { merkleProofs, type MerkleProof } from './merkle.js';
import { buildCheckpoint, type SignedCheckpoint } from './checkpoint.js';

export interface SepBundle {
  schema_version: string;
  bundle_id: string;
  algorithm: string;
  generated_at: string;
  gateway_id: string;
  public_key: string;
  policy_reference: string;
  receipts: SepReceipt[];
  merkle_root: string;
  merkle_proofs: MerkleProof[];
  checkpoint: SignedCheckpoint;
  offline_capable: boolean;
}

export interface SepGatewayOptions {
  gatewayId: string;
  signer: SepSigner;
  policyReference?: string;
  /** Injectable for deterministic tests; defaults to wall clock / random UUID. */
  clock?: () => string;
  idGen?: () => string;
}

export interface RecordInput {
  tool_name: string;
  decision: Decision;
  reason: string;
  arguments?: unknown;
  argumentsHash?: string;
  request_id?: string | number | null;
  method?: string;
  policy_reference?: string;
}

export class SepGateway {
  private readonly gatewayId: string;
  private readonly signer: SepSigner;
  private policyReference: string;
  private readonly clock: () => string;
  private readonly idGen: () => string;
  private readonly receipts: SepReceipt[] = [];
  private lastLeaf = '';
  private lastTimestamp = '';

  constructor(opts: SepGatewayOptions) {
    if (String(opts.gatewayId).startsWith(LEDGER_GATEWAYS)) throw new Error(`A gateway cannot have the id ${opts.gatewayId}: names that begin with ${LEDGER_GATEWAYS} belong to the ledger.`);
    this.gatewayId = opts.gatewayId;
    this.signer = opts.signer;
    this.policyReference = opts.policyReference ?? '';
    this.clock = opts.clock ?? (() => new Date().toISOString());
    this.idGen = opts.idGen ?? (() => newId('rcpt'));
  }

  get publicKeyHex(): string { return this.signer.publicKeyHex; }
  get count(): number { return this.receipts.length; }
  setPolicyReference(ref: string): void { this.policyReference = ref; }
  getReceipts(): readonly SepReceipt[] { return this.receipts.map(receipt => ({ ...receipt })); }

  /** Record a governed tool-call decision as a signed, chained SEP receipt. */
  record(input: RecordInput): SepReceipt {
    // Monotonic timestamp: if the wall clock steps backward (NTP correction, VM migration),
    // clamp to the previous receipt's timestamp so the exported bundle always satisfies the
    // verifier's non-decreasing-timestamp check — a legitimately-recorded decision must never
    // land in a permanently-unverifiable bundle. ISO-8601 UTC strings compare chronologically.
    const now = this.clock();
    const timestamp = now >= this.lastTimestamp ? now : this.lastTimestamp;
    const receipt = buildReceipt({
      receipt_id: this.idGen(),
      timestamp,
      request_id: input.request_id ?? null,
      method: input.method,
      tool_name: input.tool_name,
      decision: input.decision,
      reason: input.reason,
      policy_reference: input.policy_reference ?? this.policyReference,
      arguments: input.arguments,
      argumentsHash: input.argumentsHash,
      previous_receipt_hash: this.lastLeaf,
      gateway_id: this.gatewayId,
    }, this.signer);
    // The leaf comes first: a receipt that is kept and has none would make every later export throw.
    const leaf = leafHash(receipt);
    this.receipts.push(receipt);
    this.lastLeaf = leaf;
    this.lastTimestamp = timestamp;
    // Receipts contain only scalar signed fields. Return a detached object so a
    // library caller or event listener cannot corrupt the private ledger.
    return { ...receipt };
  }

  /** Assemble the canonical SEP evidence bundle (receipts + merkle + mandatory signed checkpoint). */
  exportBundle(): SepBundle {
    if (this.receipts.length === 0) throw new Error('No receipts to export');
    const leaves = this.receipts.map(leafHash);
    const generated_at = this.clock();
    const bundle_id = this.idGen();
    const proofs = merkleProofs(leaves);
    return {
      schema_version: '2.0',
      bundle_id,
      algorithm: this.signer.algorithm,
      generated_at,
      gateway_id: this.gatewayId,
      public_key: this.signer.publicKeyHex,
      policy_reference: this.policyReference,
      receipts: this.receipts.map(receipt => ({ ...receipt })),
      merkle_root: proofs[0].merkle_root,
      merkle_proofs: proofs,
      checkpoint: buildCheckpoint(this.receipts, this.gatewayId, generated_at, this.signer),
      offline_capable: true,
    };
  }
}
