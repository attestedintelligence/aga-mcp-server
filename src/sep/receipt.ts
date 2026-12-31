/**
 * SEP receipt — CANONICAL_CONSTRUCTION_v2.md §2/§3.
 * Exactly the 15 canonical fields; signature over canon(receipt minus "signature");
 * leaf = sha256(canon(full receipt incl. signature)), no prefix.
 */
import { canonicalize, canonicalizeArguments, assertSignedReceiptFieldsAreStrings } from './canonical.js';
import { sha256Hex, isHex, type SepSigner } from './crypto.js';

export const SEP_ALGORITHM = 'Ed25519-SHA256-JCS';
export const SEP_RECEIPT_VERSION = '1.0';

/**
 * The EXACT canonical field set of a signed SEP receipt. The verifier's structural floor
 * requires a receipt to carry exactly these keys — no more, no less — which rejects
 * extra/unknown-field injection and "__proto__" injection on the signed object. Single
 * source of truth for both the builder and the verifier; mirror this in sibling stacks.
 */
export const SEP_RECEIPT_FIELDS = [
  'receipt_id', 'receipt_version', 'algorithm', 'timestamp', 'request_id',
  'method', 'tool_name', 'decision', 'reason', 'policy_reference',
  'arguments_hash', 'previous_receipt_hash', 'gateway_id', 'public_key', 'signature',
] as const;

export type Decision = 'PERMITTED' | 'DENIED';

/**
 * A `gateway_id` that begins with this names a record of the ledger (src/ledger/), and tells a reader that the receipt's
 * `arguments_hash` is a keyed hash. No other gateway may use such a name.
 */
export const LEDGER_GATEWAYS = 'aga-ledger/';

const isString = (v: unknown): boolean => typeof v === 'string';
const isHexOrEmpty = (v: unknown): boolean => v === '' || isHex(v, 64);

/**
 * VERIFICATION_RULE.md section 3: the type of each member of a signed receipt. The library's verifier
 * judges every receipt by this table (src/sep/verify.ts), and buildReceipt refuses to sign a receipt
 * that fails it, so this emitter cannot write a receipt that the verifiers fail on a member's type.
 * The signature is held to it once the signer has made it (SepSigner.sign is typed to return a string;
 * a JavaScript signer may not). buildCheckpoint holds the receipts it is given to the same table.
 * request_id may be a safe integer in another emitter's bundle; this one writes a string or null.
 * The timestamp's grammar is checked with the chain, not here.
 */
export const RECEIPT_MEMBER_TYPES: Readonly<Record<string, (v: unknown) => boolean>> = {
  receipt_id: isString, receipt_version: (v) => v === '1.0', algorithm: isString, timestamp: isString,
  request_id: (v) => v === null || typeof v === 'string' || Number.isSafeInteger(v),
  method: isString, tool_name: isString, decision: (v) => v === 'PERMITTED' || v === 'DENIED',
  reason: isString, policy_reference: isString, arguments_hash: isHexOrEmpty, previous_receipt_hash: isHexOrEmpty,
  gateway_id: isString, public_key: isString, signature: isString,
};

export interface SepReceipt {
  receipt_id: string;
  receipt_version: string;
  algorithm: string;
  timestamp: string;
  request_id: string | null;
  method: string;
  tool_name: string;
  decision: Decision;
  reason: string;
  policy_reference: string;
  arguments_hash: string;
  previous_receipt_hash: string;
  gateway_id: string;
  public_key: string;
  signature: string;
}

export interface ReceiptInput {
  receipt_id: string;
  timestamp: string;
  request_id?: string | number | null;
  method?: string;
  tool_name: string;
  decision: Decision;
  reason: string;
  policy_reference: string;
  /** Provide either raw arguments (hashed here) or a precomputed argumentsHash, which must be
   *  64 lowercase hex characters or empty (buildReceipt throws otherwise). */
  arguments?: unknown;
  argumentsHash?: string;
  previous_receipt_hash: string;
  gateway_id: string;
}

/** §2: arguments_hash = sha256(canon(arguments)); sha256(canon({})) if empty object; "" if absent.
 * canon here is canonicalizeArguments, 3.6.7's canonicalization unchanged (see canonical.ts): no verifier
 * recomputes this hash, so it is 3.6.7's for every input, and canonicalize's 4.0.0 checks are not applied. */
export function argumentsHash(args: unknown): string {
  if (args === undefined) return '';
  return sha256Hex(canonicalizeArguments(args));
}

/**
 * Fixed sentinel arguments_hash used when arguments cannot be canonicalized (e.g. nested
 * beyond MAX_CANON_DEPTH — an anti-DoS controlled failure). Lets the governance layer still
 * emit a (fail-closed) receipt instead of crashing and silently dropping the decision.
 */
export const UNCANONICALIZABLE_ARGS_HASH = sha256Hex('\0AGA:UNCANONICALIZABLE-ARGUMENTS');

/**
 * Never-throwing arguments_hash. `ok:false` means the arguments could not be canonicalized
 * (too deeply nested / hostile payload); the caller MUST fail closed (deny the call) while
 * still recording a receipt so a governed decision can never be silently erased.
 */
export function safeArgumentsHash(args: unknown): { hash: string; ok: boolean } {
  try {
    return { hash: argumentsHash(args), ok: true };
  } catch {
    return { hash: UNCANONICALIZABLE_ARGS_HASH, ok: false };
  }
}

export function buildReceipt(input: ReceiptInput, signer: SepSigner): SepReceipt {
  if (typeof input.argumentsHash !== 'string' && String(input.gateway_id).startsWith(LEDGER_GATEWAYS)) {
    throw new Error(`SEP signed-field guard: a gateway_id that begins with ${LEDGER_GATEWAYS} belongs to the ledger, whose arguments_hash is a keyed hash and has to be given as argumentsHash; the receipt is not signed.`);
  }
  const unsigned = {
    receipt_id: input.receipt_id,
    receipt_version: SEP_RECEIPT_VERSION,
    algorithm: signer.algorithm,
    timestamp: input.timestamp,
    // request_id coerced to string|null (SEP escape hatch — no raw numbers in signed fields).
    request_id: input.request_id === null || input.request_id === undefined ? null : String(input.request_id),
    method: input.method ?? 'tools/call',
    tool_name: input.tool_name,
    decision: input.decision,
    reason: input.reason,
    policy_reference: input.policy_reference,
    arguments_hash: input.argumentsHash ?? argumentsHash(input.arguments),
    previous_receipt_hash: input.previous_receipt_hash,
    gateway_id: input.gateway_id,
    public_key: signer.publicKeyHex,
  };
  assertSignedReceiptFieldsAreStrings(unsigned, 'receipt');
  for (const [member, meetsRule] of Object.entries(RECEIPT_MEMBER_TYPES)) {
    if (member !== 'signature' && !meetsRule((unsigned as Record<string, unknown>)[member])) {
      throw new Error(`SEP signed-field guard: receipt.${member} is not of the type VERIFICATION_RULE.md section 3 gives it (arguments_hash and previous_receipt_hash: 64 lowercase hex characters or empty; decision: PERMITTED or DENIED), so no verifier held to that rule (this package's from 4.0.0, aga-verify from 3.0.0, and verify-sep.mjs, verify.go and v2/verify-v2.go in aga-receipt-spec/verify from the commit that brings the rule) would verify the receipt; it is not signed.`);
    }
  }
  const signature: unknown = signer.sign(canonicalize(unsigned));
  if (typeof signature !== 'string') throw new Error('SEP signed-field guard: receipt.signature is not a string; the signer has to return its signature as lowercase hex.');
  return { ...unsigned, signature };
}

/** §3: leaf over the FULL receipt including its signature, no domain-separation prefix. */
export function leafHash(receipt: SepReceipt): string {
  return sha256Hex(canonicalize(receipt));
}
