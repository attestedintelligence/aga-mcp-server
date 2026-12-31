/**
 * Mandatory signed checkpoint — CANONICAL_CONSTRUCTION_v2.md §5.
 * Binds receipt count + chain head + merkle root to a gateway signature; this is what makes
 * the no-prefix leaf construction truncation-safe. `leaf_count` is intentionally numeric
 * (the reference verifier compares it numerically; small integers are RFC-8785-stable).
 */
import { canonicalize } from './canonical.js';
import type { SepSigner } from './crypto.js';
import { leafHash, RECEIPT_MEMBER_TYPES, SEP_RECEIPT_FIELDS, type SepReceipt } from './receipt.js';
import { merkleRoot } from './merkle.js';

export interface SignedCheckpoint {
  algorithm: string;
  gateway_id: string;
  generated_at: string;
  head_leaf_hash: string;
  leaf_count: number;
  merkle_root: string;
  signature: string;
}

/** The EXACT canonical field set of a signed SEP checkpoint (strict-schema floor in the verifier). */
export const SEP_CHECKPOINT_FIELDS = [
  'algorithm', 'gateway_id', 'generated_at', 'head_leaf_hash', 'leaf_count', 'merkle_root', 'signature',
] as const;

/**
 * Signs nothing whose members are others than SPEC.md section 3 names, or of another type, since no verifier would accept it.
 * The receipts are held to RECEIPT_MEMBER_TYPES, and what else the caller and the signer give has to be a string. Whether
 * `generatedAt` is a time that the verifiers read is not checked here.
 */
export function buildCheckpoint(
  receipts: SepReceipt[],
  gatewayId: string,
  generatedAt: string,
  signer: SepSigner,
): SignedCheckpoint {
  if (receipts.length === 0) throw new Error('Cannot checkpoint an empty receipt set');
  // Array.from also visits a hole. Each receipt is read once, so that what is checked here is what is hashed.
  const leaves = Array.from(receipts, (given, index) => {
    const receipt: Record<string, unknown> = { ...given };
    for (const [member, meetsRule] of Object.entries(RECEIPT_MEMBER_TYPES)) {
      if (!meetsRule(receipt[member])) {
        throw new Error(`SEP signed-field guard: receipts[${index}].${member} is not of the type SPEC.md section 3.3 gives it; the checkpoint is not signed.`);
      }
    }
    if (Object.keys(receipt).length !== SEP_RECEIPT_FIELDS.length) {
      throw new Error(`SEP signed-field guard: receipts[${index}] has a member that SPEC.md section 3.3 does not know; the checkpoint is not signed.`);
    }
    return leafHash(receipt as unknown as SepReceipt);
  });
  const body = {
    algorithm: signer.algorithm,
    gateway_id: gatewayId,
    generated_at: generatedAt,
    head_leaf_hash: leaves[leaves.length - 1],
    leaf_count: receipts.length,
    merkle_root: merkleRoot(leaves),
  };
  for (const member of ['algorithm', 'gateway_id', 'generated_at'] as const) {
    if (typeof body[member] !== 'string') throw new Error(`SEP signed-field guard: checkpoint.${member} is not a string; the checkpoint is not signed.`);
  }
  const signature: unknown = signer.sign(canonicalize(body));
  if (typeof signature !== 'string') throw new Error('SEP signed-field guard: checkpoint.signature is not a string; the signer has to return its signature as lowercase hex.');
  return { ...body, signature };
}
