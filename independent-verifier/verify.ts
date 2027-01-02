/**
 * AGA Independent Verifier (@attested-intelligence/aga-verify)
 *
 * Standalone, dependency-FREE verification of canonical AGA SEP Evidence Bundles.
 * Imports ZERO modules from the AGA codebase and ZERO third-party packages; only
 * Node's built-in crypto. The trust chain dead-ends at the Node runtime and the
 * gateway public key you pin; nothing else.
 *
 * Normative construction: aga-receipt-spec/CANONICAL_CONSTRUCTION_v2.md, under the
 * rule of VERIFICATION_RULE.md (suites, format versions, the order of verdicts, pins,
 * exit codes). Suites: Ed25519-SHA256-JCS (Node 18+) and the hybrid
 * ML-DSA-65+Ed25519-SHA256-JCS, which needs ML-DSA in node:crypto (Node 24.6.0 or
 * later); where that is missing, a bundle of that suite is UNSUPPORTED_PROFILE.
 * What a PASS proves: every PRESENT receipt is authentic, correctly chained,
 * Merkle-included under a gateway-SIGNED checkpoint, and (when --pubkey is given)
 * issued by that pinned key. A PASS does NOT prove non-omission; it cannot show
 * the signer logged every action it took.
 *
 * CLI:  npx @attested-intelligence/aga-verify <bundle.json> [--pubkey <key>] [--allow <list>]
 * Lib:  import { verifyEvidenceBundle } from '@attested-intelligence/aga-verify'
 *
 * Attested Intelligence Holdings LLC · MIT
 */
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const S1 = 'Ed25519-SHA256-JCS';
const S2 = 'ML-DSA-65+Ed25519-SHA256-JCS';
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex'); // Ed25519 SPKI DER prefix
// ML-DSA-65 SPKI DER prefix (OID 2.16.840.1.101.3.4.3.18, no parameters), followed by the 1952 key bytes.
const MLDSA65_SPKI_PREFIX = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex');
const MLDSA65_PUBLIC_KEY_BYTES = 1952;
const MLDSA65_SIGNATURE_BYTES = 3309;
const MAX_CANON_DEPTH = 100; // anti-DoS: deeper nesting fails closed, never stack-overflows

export type SuiteClass = 'classical' | 'hybrid';
/** VERIFICATION_RULE.md sections 2 to 4. */
export const SUITE_CLASS: Readonly<Record<string, SuiteClass>> = { [S1]: 'classical', [S2]: 'hybrid' };
export const ALLOW_LISTS: Readonly<Record<'legacy-ok' | 'hybrid-only', readonly string[]>> = {
  'legacy-ok': [S1, S2],
  'hybrid-only': [S2],
};
export const FORMAT_VERSIONS: readonly string[] = ['1.0', '2.0'];
const SUITE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$/;
const FORMAT_VERSION_RE = /^[0-9]+\.[0-9]+$/;
const isWellFormedSuiteId = (v: unknown): v is string => typeof v === 'string' && SUITE_ID_RE.test(v);
const isWellFormedFormatVersion = (v: unknown): v is string => typeof v === 'string' && v.length <= 16 && FORMAT_VERSION_RE.test(v);
/** `legacy-ok`, `hybrid-only`, or comma-separated well-formed suite identifiers; null if malformed. */
export function parseAllowList(spec: string): string[] | null {
  if (spec === 'legacy-ok' || spec === 'hybrid-only') return [...ALLOW_LISTS[spec]];
  // `post-quantum` was the S2 shorthand before version 2 of the rule; it is now a usage error
  // (section 4), not a suite identifier, so no option calls the hybrid post-quantum.
  if (spec === 'post-quantum') return null;
  const ids = spec.split(',');
  return ids.every(isWellFormedSuiteId) ? ids : null;
}

// EXACT canonical field sets (single source of truth, mirrors src/sep/receipt.ts + checkpoint.ts).
// The strict-schema floor requires an object to carry EXACTLY these keys; no extra, no missing,
// no renamed, no duplicate, no "__proto__"-injected key (Object.keys counts a JSON-parsed
// "__proto__" as an own key, so a 16th/8th key fails the count). Every conformant stack rejects
// the identical bundles.
const SEP_RECEIPT_FIELDS = [
  'receipt_id', 'receipt_version', 'algorithm', 'timestamp', 'request_id',
  'method', 'tool_name', 'decision', 'reason', 'policy_reference',
  'arguments_hash', 'previous_receipt_hash', 'gateway_id', 'public_key', 'signature',
] as const;
const SEP_CHECKPOINT_FIELDS = [
  'algorithm', 'gateway_id', 'generated_at', 'head_leaf_hash', 'leaf_count', 'merkle_root', 'signature',
] as const;
const SEP_PROOF_FIELDS = ['leaf_hash', 'leaf_index', 'siblings', 'directions', 'merkle_root'] as const;

export interface VerificationStep { name: string; ok: boolean; }
export interface VerificationResult {
  verdict: 'VERIFIED' | 'FAILED' | 'UNSUPPORTED_PROFILE';
  /** Why a FAILED verdict failed: 'malformed' (rule step 1), 'policy' (step 3; exit code 4),
   *  'verification' (step 4). Absent unless the verdict is FAILED. */
  reason?: 'malformed' | 'policy' | 'verification';
  /** True only when a key was pinned AND the bundle key matched it. */
  issuerVerified: boolean;
  /** Whether a key was supplied to check provenance. */
  pinned: boolean;
  /** Reported separately from the verdict (rule section 6). */
  suiteClass: SuiteClass | null;
  keyTrust: 'pinned' | 'none';
  timeEvidence: 'signer-clock';
  continuity: 'not-applicable';
  steps: VerificationStep[];
  errors: string[];
}
export interface VerifyOptions {
  /** The relying party's allow-list (rule section 4). Defaults to `legacy-ok`, both suites. */
  allow?: readonly string[];
}

// ── primitives (CANONICAL_CONSTRUCTION_v2.md §1,§3,§5) ────────────────────────
// Lone (unpaired) UTF-16 surrogate detector: a high surrogate U+D800..U+DBFF not immediately
// followed by a low surrogate, or a low surrogate not immediately preceded by a high surrogate.
// Such a string is invalid Unicode. Go's encoding/json does NOT reject a lone \uD800-\uDFFF
// escape: it decodes it to U+FFFD. So parseUnambiguousJson (below) and both Go verifiers refuse
// it before decoding, and every verifier reads the bytes the same way (VERIFICATION_RULE.md
// section 4, before step 1); canon throws on it too, for a value handed in already parsed.
// Valid surrogate PAIRS (astral chars / emoji) are NOT matched and canonicalize unchanged.
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

// Depth-bounded JCS-profile canon: input nested beyond MAX_CANON_DEPTH throws a CONTROLLED
// error well before a native stack overflow (anti-DoS). verifySepBundle's try/catch turns that
// into a FAILED verdict; a depth bomb can never crash the verifier. Mirrors src/sep/canonical.ts.
// Safe-integer floor (cross-stack numeric agreement, R3): reject any JSON number that is not a JS
// SAFE INTEGER; an integer with |value| <= 2^53-1 (Number.MAX_SAFE_INTEGER). JS JSON.parse decodes
// every number to an IEEE-754 double, so an integer literal with |value| > 2^53-1 (or a non-integral
// / non-finite number) cannot round-trip identically across the JS/Go/Python stacks: JS silently
// rounds it before canon while Go (json.Number) and Python (arbitrary-precision int) preserve the
// literal; a validly-signed bundle then splits the six verifiers 3/3. Throwing here (caught by the
// never-throw try/catch -> FAILED) makes all six reject identically; the only SIGNED numeric in a
// conformant bundle is the small integer checkpoint.leaf_count (leaf_index lives in the unsigned
// merkle_proofs, outside this floor). [R3]
// The floor's refusal is its own class, so step 4 can tell it from any other error: the structural
// check's type table refuses the same number first, and step 4 reports that failure; anything else
// thrown in step 4 is reported as verifier_exception.
class NumberFloorError extends Error {}
function canon(o: unknown): string {
  const rec = (v: unknown, depth: number): string => {
    if (depth > MAX_CANON_DEPTH) throw new Error(`canon: input nesting exceeds ${MAX_CANON_DEPTH} levels`);
    if (typeof v === 'string' && LONE_SURROGATE.test(v)) throw new Error('canonicalize: lone surrogate');
    if (typeof v === 'number' && !Number.isSafeInteger(v)) throw new NumberFloorError('canonicalize: number is not a JS-safe integer');
    if (v === null || typeof v !== 'object') return JSON.stringify(v);
    if (Array.isArray(v)) return '[' + v.map((x) => rec(x, depth + 1)).join(',') + ']';
    const m = v as Record<string, unknown>;
    return '{' + Object.keys(m).sort().map((k) => {
      if (LONE_SURROGATE.test(k)) throw new Error('canonicalize: lone surrogate in a member name');
      return JSON.stringify(k) + ':' + rec(m[k], depth + 1);
    }).join(',') + '}';
  };
  return rec(o, 0);
}

/**
 * Strict-schema floor: the object must carry EXACTLY the canonical fields; no extra, unknown,
 * missing, or "__proto__"-injected keys. own-key-count === fields.length AND every canonical
 * field present as an own property. Mirrors src/sep/verify.ts hasExactKeys exactly.
 */
function hasExactKeys(o: unknown, fields: readonly string[]): boolean {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return false;
  const keys = Object.keys(o as Record<string, unknown>);
  return keys.length === fields.length && fields.every((f) => Object.prototype.hasOwnProperty.call(o, f));
}
const isObject = (o: unknown): o is Record<string, any> => o !== null && typeof o === 'object' && !Array.isArray(o);
const sha = (b: Buffer): string => createHash('sha256').update(b).digest('hex');
const u8 = (s: string): Buffer => Buffer.from(s, 'utf8');
const leafHash = (r: unknown): string => sha(u8(canon(r)));                                   // no-prefix, full receipt
const nodeHash = (l: string, r: string): string => sha(Buffer.concat([Buffer.from(l, 'hex'), Buffer.from(r, 'hex')])); // raw bytes
const stripField = (o: Record<string, unknown>, f: string): Record<string, unknown> =>
  Object.fromEntries(Object.entries(o).filter(([k]) => k !== f));
const isHex = (h: unknown, n: number): h is string => typeof h === 'string' && new RegExp(`^[0-9a-f]{${n}}$`).test(h);
/** The canonical tree of SPEC.md section 3.5 over the recomputed leaves (an odd node is promoted, never
 *  duplicated): its root and, for each index, the siblings and directions of that leaf's canonical
 *  proof. A proof that walks to another root its checkpoint signs is not the bundle's tree. */
function canonicalTree(leaves: readonly string[]): { root: string; proofs: Array<{ siblings: string[]; directions: string[] }> } {
  const levels: string[][] = [[...leaves]];
  while (levels[levels.length - 1].length > 1) {
    const level = levels[levels.length - 1];
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? nodeHash(level[i], level[i + 1]) : level[i]);
    levels.push(next);
  }
  const proofs = leaves.map((_, leafIndex) => {
    const siblings: string[] = [];
    const directions: string[] = [];
    let index = leafIndex;
    for (let depth = 0; depth < levels.length - 1; depth++) {
      const level = levels[depth];
      if (index % 2 === 1) { siblings.push(level[index - 1]); directions.push('left'); }
      else if (index + 1 < level.length) { siblings.push(level[index + 1]); directions.push('right'); }
      index = Math.floor(index / 2);
    }
    return { siblings, directions };
  });
  return { root: levels[levels.length - 1][0], proofs };
}
const sameList = (a: readonly unknown[], b: readonly unknown[]): boolean => a.length === b.length && a.every((x, i) => x === b[i]);
/** Exactly the five proof members; siblings and directions arrays of equal length (present and
 *  empty in a one-receipt bundle); siblings 64 lowercase hex; directions "left" or "right". */
function hasProofShape(p: unknown): boolean {
  if (!hasExactKeys(p, SEP_PROOF_FIELDS)) return false;
  const { siblings, directions } = p as Record<string, unknown>;
  return Array.isArray(siblings) && Array.isArray(directions) && siblings.length === directions.length
    && siblings.every((s) => isHex(s, 64)) && directions.every((d) => d === 'left' || d === 'right');
}

// Ed25519 points of order dividing 8; a signature is trivially forgeable under such a key
// (e.g. the identity point admits R=A,S=0 universal forgery), so reject them. 10 canonical
// encodings; non-canonical (y >= p) caught by isCanonicalY. Mirrors src/sep/crypto.ts and the
// reference verifier so every conformant stack renders identical verdicts.
const SMALL_ORDER_KEYS = new Set<string>([
  '00'.repeat(32), '00'.repeat(31) + '80',
  '01' + '00'.repeat(31), '01' + '00'.repeat(30) + '80',
  'ec' + 'ff'.repeat(30) + '7f', 'ec' + 'ff'.repeat(31),
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
]);
const ED25519_P = (1n << 255n) - 19n;
function isCanonicalY(hex: string): boolean {
  const b = Buffer.from(hex, 'hex');
  let y = 0n;
  for (let i = 0; i < 32; i++) y |= BigInt(i === 31 ? (b[i] & 0x7f) : b[i]) << BigInt(8 * i);
  return y < ED25519_P;
}

// ── canonical SEP timestamp (CANONICAL_CONSTRUCTION_v2.md §6.3) ────────────────
// The mandated canonical form is EXACTLY what Date.prototype.toISOString() emits:
// fixed-width zero-padded UTC with exactly 3 fractional digits and a literal 'Z'.
// Validation uses NO date library; a literal [0-9] class (NOT \d, which matches
// Unicode digits) plus PURE INTEGER calendar-range arithmetic, so every verifier
// (JS/Go/Python) reaches a byte-identical verdict. Ordering is a plain lexicographic
// string compare because the form is fixed-width zero-padded UTC.
const TS_CANONICAL = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
const isLeap = (y: number): boolean => y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
const daysInMonth = (y: number, m: number): number =>
  [31, isLeap(y) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1];
function isCanonicalTimestamp(ts: unknown): ts is string {
  if (typeof ts !== 'string' || !TS_CANONICAL.test(ts)) return false;
  const year = parseInt(ts.slice(0, 4), 10);
  const month = parseInt(ts.slice(5, 7), 10);
  const day = parseInt(ts.slice(8, 10), 10);
  const hour = parseInt(ts.slice(11, 13), 10);
  const minute = parseInt(ts.slice(14, 16), 10);
  const second = parseInt(ts.slice(17, 19), 10);
  if (month < 1 || month > 12) return false;
  if (day < 1 || day > daysInMonth(year, month)) return false;
  if (hour > 23) return false;       // hour parsed from [0-9]{2} is always >= 0
  if (minute > 59) return false;
  if (second > 59) return false;
  return true;
}

function wellFormedKey(hex: unknown): hex is string {
  if (!isHex(hex, 64)) return false;
  if (SMALL_ORDER_KEYS.has(hex) || !isCanonicalY(hex)) return false;
  try { createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(hex, 'hex')]), format: 'der', type: 'spki' }); return true; }
  catch { return false; }
}
function sigOk(pubHex: unknown, msg: string, sigHex: unknown): boolean {
  if (!wellFormedKey(pubHex) || !isHex(sigHex, 128) || /^0+$/.test(sigHex)) return false;
  // R. Node.js refuses one of small order itself only from 24.19.0 and 26.5.0 on, and libraries differ (SPEC.md section 2).
  if (SMALL_ORDER_KEYS.has(sigHex.slice(0, 64))) return false;
  try {
    const pk = createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(pubHex, 'hex')]), format: 'der', type: 'spki' });
    return cryptoVerify(null, u8(msg), pk, Buffer.from(sigHex, 'hex'));
  } catch { return false; }
}

// ── S2: ML-DSA-65+Ed25519 composite (VERIFICATION_RULE.md section 2) ─────────────────────────────
/** len32(a) || a || len32(b) || b with exactly these component lengths; null otherwise. */
function splitComposite(buf: Buffer, aLen: number, bLen: number): [Buffer, Buffer] | null {
  if (buf.length !== 8 + aLen + bLen || buf.readUInt32BE(0) !== aLen || buf.readUInt32BE(4 + aLen) !== bLen) return null;
  return [buf.subarray(4, 4 + aLen), buf.subarray(8 + aLen)];
}
let mlDsaSupport: boolean | undefined;
/** True iff this Node runtime's node:crypto implements ML-DSA-65 (Node 24.6.0 or later). Any 1952
 *  bytes are a valid ML-DSA-65 public key encoding, so importing one fails only for lack of support.
 *  The probe key has a non-zero t1, so it is not the degenerate key refused below. */
export function nodeHasMlDsa65(): boolean {
  if (mlDsaSupport === undefined) {
    try {
      const k = createPublicKey({ key: Buffer.concat([MLDSA65_SPKI_PREFIX, Buffer.alloc(MLDSA65_PUBLIC_KEY_BYTES, 1)]), format: 'der', type: 'spki' });
      mlDsaSupport = (k.asymmetricKeyType as string | undefined) === 'ml-dsa-65';
    } catch { mlDsaSupport = false; }
  }
  return mlDsaSupport;
}
/** The composite key of rule section 2, whose Ed25519 component meets section 5 and whose ML-DSA-65
 *  component is not degenerate: that key is rho (32 bytes) then t1 (1920 bytes), and with t1 all
 *  zero, z = 0 and h = 0 give a signature on any message computable from the key alone. That one
 *  encoding is refused; it is not a strength test (rule section 5: other t1 values admit the same). */
function wellFormedCompositeKey(hex: unknown): hex is string {
  if (!isHex(hex, 2 * (8 + MLDSA65_PUBLIC_KEY_BYTES + 32))) return false;
  const parts = splitComposite(Buffer.from(hex, 'hex'), MLDSA65_PUBLIC_KEY_BYTES, 32);
  return parts !== null && parts[0].subarray(32).some((b) => b !== 0) && wellFormedKey(parts[1].toString('hex'));
}
function compositeSigOk(pubHex: unknown, msg: string, sigHex: unknown): boolean {
  if (!wellFormedCompositeKey(pubHex) || !isHex(sigHex, 2 * (8 + MLDSA65_SIGNATURE_BYTES + 64))) return false;
  const key = splitComposite(Buffer.from(pubHex, 'hex'), MLDSA65_PUBLIC_KEY_BYTES, 32);
  const sig = splitComposite(Buffer.from(sigHex, 'hex'), MLDSA65_SIGNATURE_BYTES, 64);
  if (!key || !sig) return false;
  try {
    // Pure ML-DSA-65 with the empty context (the node:crypto default): both components must verify.
    const mlDsaKey = createPublicKey({ key: Buffer.concat([MLDSA65_SPKI_PREFIX, key[0]]), format: 'der', type: 'spki' });
    if (!cryptoVerify(null, u8(msg), mlDsaKey, sig[0])) return false;
  } catch { return false; }
  return sigOk(key[1].toString('hex'), msg, sig[1].toString('hex'));
}

interface Suite { keyOk: (k: unknown) => boolean; sigOk: (pub: unknown, msg: string, sig: unknown) => boolean; available: () => boolean; }
const SUITES: Record<string, Suite> = {
  [S1]: { keyOk: wellFormedKey, sigOk, available: () => true },
  [S2]: { keyOk: wellFormedCompositeKey, sigOk: compositeSigOk, available: nodeHasMlDsa65 },
};
/** No member of a signed body (a receipt, the checkpoint) is an object or an array. A nested value
 *  would be canonicalized by key order, where implementations have differed (UTF-16 code units in
 *  JavaScript, bytes in Go), and no member of the format holds one. */
const flatMembers = (o: unknown): boolean =>
  Object.values(o as Record<string, unknown>).every((v) => v === null || typeof v !== 'object');

/** VERIFICATION_RULE.md section 3: the exact type of each signed member. request_id may be a
 *  string, a safe integer or null. The receipt timestamp's grammar is checked with the chain. */
const isString = (v: unknown): boolean => typeof v === 'string';
const isHexOrEmpty = (v: unknown): boolean => v === '' || isHex(v, 64);
const RECEIPT_TYPES: Record<string, (v: unknown) => boolean> = {
  receipt_id: isString, receipt_version: (v) => v === '1.0', algorithm: isString, timestamp: isString,
  request_id: (v) => v === null || typeof v === 'string' || Number.isSafeInteger(v),
  method: isString, tool_name: isString, decision: (v) => v === 'PERMITTED' || v === 'DENIED',
  reason: isString, policy_reference: isString, arguments_hash: isHexOrEmpty, previous_receipt_hash: isHexOrEmpty,
  gateway_id: isString, public_key: isString, signature: isString,
};
const CHECKPOINT_TYPES: Record<string, (v: unknown) => boolean> = {
  algorithm: isString, gateway_id: isString, generated_at: isCanonicalTimestamp, head_leaf_hash: (v) => isHex(v, 64),
  leaf_count: (v) => Number.isSafeInteger(v), merkle_root: (v) => isHex(v, 64), signature: isString,
};
const typedMembers = (o: unknown, types: Record<string, (v: unknown) => boolean>): boolean =>
  Object.entries(types).every(([k, ok]) => ok((o as Record<string, unknown>)[k]));
/** The envelope's members, checked at step 4 only, so a bundle of a format version this verifier
 *  does not implement still gets UNSUPPORTED_PROFILE: these twelve, and of the optional ones only the
 *  three the published Python emitter writes, each of the type it writes. None is signed or read. */
const SEP_ENVELOPE_FIELDS: readonly string[] = [
  'schema_version', 'bundle_id', 'algorithm', 'generated_at', 'gateway_id', 'public_key', 'policy_reference',
  'receipts', 'merkle_root', 'merkle_proofs', 'checkpoint', 'offline_capable',
];
const objectOrNull = (v: unknown): boolean => v === null || (typeof v === 'object' && !Array.isArray(v));
const SEP_ENVELOPE_OPTIONAL: Readonly<Record<string, (v: unknown) => boolean>> = {
  roughtime_attestations: Array.isArray, batch_metadata: objectOrNull, identity_metadata: objectOrNull,
};
const envelopeMembersOk = (env: Record<string, unknown>): boolean =>
  SEP_ENVELOPE_FIELDS.every((k) => Object.prototype.hasOwnProperty.call(env, k))
  && Object.keys(env).every((k) => SEP_ENVELOPE_FIELDS.includes(k)
    || (Object.prototype.hasOwnProperty.call(SEP_ENVELOPE_OPTIONAL, k) && SEP_ENVELOPE_OPTIONAL[k](env[k])));

function structuralOk(env: Record<string, any>, suite: Suite): boolean {
  const receipts = Array.isArray(env.receipts) ? env.receipts : [];
  const proofs = Array.isArray(env.merkle_proofs) ? env.merkle_proofs : [];
  return suite.keyOk(env.public_key) && envelopeMembersOk(env)
    && receipts.length > 0 && proofs.length === receipts.length
    && receipts.every((r: unknown) => hasExactKeys(r, SEP_RECEIPT_FIELDS) && flatMembers(r) && typedMembers(r, RECEIPT_TYPES));
}

/**
 * Verify a parsed canonical SEP Evidence Bundle under VERIFICATION_RULE.md (CANONICAL_CONSTRUCTION_v2.md
 * §6 for step 4). A repeated member name cannot be seen in a parsed value: verifyEvidenceBundle, which
 * takes the text, rejects it.
 */
/** A caller's allow-list must be an array of strings. A string would pass `includes` by substring
 *  ('ML-DSA-65+Ed25519-SHA256-JCS'.includes('Ed25519-SHA256-JCS') is true), so it is a usage error. */
function suiteList(v: unknown, name: string): readonly string[] {
  if (!Array.isArray(v) || !v.every((s) => typeof s === 'string')) {
    throw new TypeError(`verifySepBundle: opts.${name} must be an array of suite identifier strings`);
  }
  return v;
}

export function verifySepBundle(bundle: unknown, expectedPublicKey?: string, opts: VerifyOptions = {}): VerificationResult {
  const allow = suiteList(opts.allow ?? ALLOW_LISTS['legacy-ok'], 'allow');
  const pinned = expectedPublicKey !== undefined;
  const env: Record<string, any> = isObject(bundle) ? bundle : {};
  const alg: unknown = env.algorithm;
  const fv: unknown = env.schema_version;
  // An own member only: "constructor" or "toString" would otherwise read Object.prototype.
  const suiteClass = typeof alg === 'string' && Object.prototype.hasOwnProperty.call(SUITE_CLASS, alg) ? SUITE_CLASS[alg] : null;
  const decided = (verdict: VerificationResult['verdict'], reason: VerificationResult['reason'], step: string, error: string): VerificationResult => ({
    verdict, ...(reason ? { reason } : {}), issuerVerified: false, pinned, suiteClass, keyTrust: 'none',
    timeEvidence: 'signer-clock', continuity: 'not-applicable', steps: [{ name: step, ok: false }], errors: [error],
  });

  // Step 1: malformed input is FAILED before anything else is read.
  if (!isWellFormedSuiteId(alg)) return decided('FAILED', 'malformed', 'suite_identifier', 'unrecognized evidence-bundle format: the envelope suite identifier ("algorithm") is absent or malformed');
  if (!isWellFormedFormatVersion(fv)) return decided('FAILED', 'malformed', 'format_version', 'unrecognized evidence-bundle format: "schema_version" is absent or malformed');
  const suite = Object.prototype.hasOwnProperty.call(SUITES, alg) && SUITES[alg].available() ? SUITES[alg] : null;
  if (suite && pinned && !suite.keyOk(expectedPublicKey)) {
    // A well-formed key of another registered suite is not malformed: the caller pinned a key of a
    // suite the bundle is not signed under, a policy failure (exit 4).
    const pinSuite = Object.keys(SUITES).find((s) => s !== alg && SUITES[s].keyOk(expectedPublicKey));
    return {
      ...(pinSuite !== undefined
        ? decided('FAILED', 'policy', 'gateway_key_match', `the pinned key is a public key of suite '${pinSuite}', not of the bundle's suite '${alg}'; no verification performed`)
        : decided('FAILED', 'malformed', 'gateway_key_match', `the pinned key is invalid: not a well-formed public key of suite '${alg}' (lowercase hex, ${alg === S1 ? 64 : 3984} characters); refusing to downgrade to an integrity-only check`)),
      steps: [{ name: 'structural', ok: structuralOk(env, suite) }, { name: 'gateway_key_match', ok: false }],
    };
  }
  // Step 2: a well-formed suite or format version this verifier does not implement.
  if (!suite) {
    return decided('UNSUPPORTED_PROFILE', undefined, 'suite_support', alg === S2
      ? `this Node.js runtime (${process.version}) has no ML-DSA in node:crypto; suite '${alg}' needs Node.js 24.6.0 or later`
      : `this verifier does not implement suite '${alg}'`);
  }
  if (!FORMAT_VERSIONS.includes(fv)) return decided('UNSUPPORTED_PROFILE', undefined, 'format_version_support', `this verifier does not implement format version '${fv}'`);
  // Step 3: the relying party's allow-list.
  if (!allow.includes(alg)) return decided('FAILED', 'policy', 'allow_list', `policy: suite '${alg}' is not in the allow-list`);

  // Step 4. Robust contract (D6): a malformed/hostile bundle; a depth bomb that overflows the
  // depth-bounded canon, a type confusion, a missing structure, a non-string where a string
  // is expected; yields a FAILED verdict, NEVER a thrown exception / crash / stack overflow.
  const steps: VerificationStep[] = [];
  const errors: string[] = [];
  const add = (name: string, ok: boolean, err?: string) => { steps.push({ name, ok }); if (!ok && err) errors.push(err); return ok; };
  try {

  const receipts: any[] = Array.isArray(env.receipts) ? env.receipts : [];
  const proofs: any[] = Array.isArray(env.merkle_proofs) ? env.merkle_proofs : [];
  const pub: unknown = env.public_key;
  const cp: any = env.checkpoint;

  // §6.1 structural floor; incl. STRICT receipt schema (D1): every receipt must carry EXACTLY
  // the 15 canonical fields (rejects extra/unknown/missing/renamed and "__proto__" injection).
  add('structural', structuralOk(env, suite), 'structural floor failed (key/receipt-count/receipt-schema)');
  add('proof_shape', proofs.length > 0 && proofs.every(hasProofShape),
    'a Merkle proof does not have exactly leaf_hash, leaf_index, siblings, directions and merkle_root in their exact shapes');
  add('one_suite', receipts.length > 0 && receipts.every((r) => r?.algorithm === alg) && isObject(cp) && cp.algorithm === alg,
    'a receipt or the checkpoint names a different suite from the envelope');

  // §6.2 receipt signatures
  add('receipt_signatures',
    receipts.length > 0 && receipts.every((r) => suite.sigOk(pub, canon(stripField(r, 'signature')), r.signature)),
    'one or more receipt signatures invalid');

  // §6.3 chain + ordering; CANONICAL timestamps (D3/T1): every receipt's timestamp must match
  // the canonical .sssZ form AND have in-range calendar fields (pure-integer check, NO date
  // library), and timestamps must be NON-DECREASING across the chain.
  const leaves = receipts.map(leafHash);
  let chain = receipts.length > 0;
  let prevTs = '';
  for (let i = 0; i < receipts.length; i++) {
    // Compared as it is: the first receipt's value is the empty string, and null, false or 0 is not.
    if (receipts[i].previous_receipt_hash !== (i === 0 ? '' : leaves[i - 1])) chain = false;
    // request_id is the upstream request id (string|number|null), informational, NOT a sequence
    // counter. Ordering is enforced cryptographically by the chain linkage above; timestamps add
    // a strict non-decreasing check. A non-canonical ts is a FAILURE, not silently skipped.
    // Because the form is fixed-width zero-padded UTC, ordering is a plain lexicographic string
    // compare (NOT epoch/Date conversion); EQUAL is allowed. The first receipt only needs validity.
    const ts = receipts[i].timestamp;
    if (!isCanonicalTimestamp(ts)) chain = false;
    else { if (i > 0 && ts < prevTs) chain = false; prevTs = ts; }
  }
  add('chain_and_ordering', chain, 'chain linkage, non-canonical timestamp, or ordering broken');

  // §6.4 merkle: recompute leaf from content, walk proof, per-proof root, single root, bijection
  let root: string | null = null, merkle = proofs.length === receipts.length && proofs.length > 0;
  const seen = new Set<number>();
  const tree = canonicalTree(leaves);
  for (const p of proofs) {
    seen.add(p?.leaf_index);
    if (receipts[p?.leaf_index] === undefined || leaves[p.leaf_index] !== p.leaf_hash) merkle = false;
    let cur = p?.leaf_hash;
    // C1: directions is UNSIGNED. Require it to be a well-formed array; same length as siblings and
    // EVERY element exactly the literal "left" or "right". A rewritten token ("right"->"RIGHT") must
    // FAIL the merkle step, not fall through an else/ternary to "right" and still walk to the root.
    const sib: string[] = Array.isArray(p?.siblings) ? p.siblings : [];
    const dir: string[] = Array.isArray(p?.directions) ? p.directions : [];
    if (dir.length !== sib.length || !dir.every((d) => d === 'left' || d === 'right') || !sib.every((s) => isHex(s, 64))) merkle = false;
    // The proof is the canonical proof for its index: its siblings and directions, in order.
    const idx = p?.leaf_index;
    const canonical = Number.isInteger(idx) && idx >= 0 && idx < leaves.length ? tree.proofs[idx] : null;
    if (canonical === null || !sameList(sib, canonical.siblings) || !sameList(dir, canonical.directions)) merkle = false;
    for (let j = 0; j < sib.length; j++) cur = dir[j] === 'left' ? nodeHash(sib[j], cur) : nodeHash(cur, sib[j]);
    if (p?.merkle_root !== cur) merkle = false;          // D4: the proof's own claimed root must equal what it walks to
    if (root === null) root = cur; else if (root !== cur) merkle = false;
  }
  if (root !== tree.root) merkle = false;                // the one root is the canonical tree's root
  const bijection = seen.size === receipts.length && [...seen].every((n) => Number.isInteger(n) && n >= 0 && n < receipts.length);
  add('merkle_and_bijection', merkle && bijection, 'Merkle proof, per-proof root, leaf recompute, or index bijection failed');

  // §6.5 mandatory signed checkpoint; STRICT schema (D2): EXACTLY the 7 canonical fields AND
  // checkpoint.algorithm equal to the envelope's suite, then signature + root/count/head binding.
  let cpOk = false;
  if (hasExactKeys(cp, SEP_CHECKPOINT_FIELDS) && flatMembers(cp) && typedMembers(cp, CHECKPOINT_TYPES)) {
    cpOk = cp.algorithm === alg
      && suite.sigOk(pub, canon(stripField(cp as Record<string, unknown>, 'signature')), cp.signature)
      && root !== null && cp.merkle_root === root
      && cp.leaf_count === receipts.length
      && cp.head_leaf_hash === (leaves.length ? leaves[leaves.length - 1] : '');
  }
  add('signed_checkpoint', cpOk, 'signed checkpoint missing, mis-schema, wrong algorithm, or does not anchor the bundle');

  // §6.5b ENVELOPE CONSISTENCY (D5): the per-receipt identity and the UNSIGNED envelope must agree
  // with the signed/recomputed values, so nothing outside the signed objects can mislead a consumer
  // that reads the envelope.
  const cpGatewayId = isObject(cp) ? cp.gateway_id : undefined;
  const cpGeneratedAt = isObject(cp) ? cp.generated_at : undefined;
  add('envelope_consistency',
    receipts.length > 0
    && receipts.every((r) => r.public_key === pub)                 // every receipt signed under the bundle key
    && receipts.every((r) => r.gateway_id === env.gateway_id)       // receipts <-> envelope gateway_id
    && cpGatewayId === env.gateway_id                               // checkpoint <-> envelope gateway_id
    && cpGeneratedAt === env.generated_at                           // T6: envelope generated_at <-> signed checkpoint generated_at
    && root !== null && env.merkle_root === root,                   // envelope merkle_root <-> recomputed
    'envelope gateway_id/generated_at/merkle_root or a receipt public_key/gateway_id disagrees with the signed/recomputed values');

  // §6.6 provenance (the pin was checked well-formed in step 1)
  const issuerVerified = pinned && pub === expectedPublicKey;
  if (pinned) add('gateway_key_match', issuerVerified, 'bundle key does not match the pinned gateway key');

  const verdict = steps.every((s) => s.ok) ? 'VERIFIED' : 'FAILED';
  return {
    // The issuer is verified only by a VERIFIED bundle: a matching key on a bundle that fails proves nothing.
    verdict, ...(verdict === 'FAILED' ? { reason: 'verification' as const } : {}), issuerVerified: verdict === 'VERIFIED' && issuerVerified, pinned, suiteClass,
    keyTrust: verdict === 'VERIFIED' && issuerVerified ? 'pinned' : 'none', timeEvidence: 'signer-clock', continuity: 'not-applicable', steps, errors,
  };
  } catch (e) {
    // The floor refused a number that the structural check had already refused: that is the failure.
    if (e instanceof NumberFloorError && steps.some((s) => s.name === 'structural' && !s.ok)) {
      return {
        verdict: 'FAILED', reason: 'verification', issuerVerified: false, pinned, suiteClass, keyTrust: 'none',
        timeEvidence: 'signer-clock', continuity: 'not-applicable', steps, errors: [...errors, String(e)],
      };
    }
    return {
      verdict: 'FAILED', reason: 'verification', issuerVerified: false, pinned, suiteClass, keyTrust: 'none',
      timeEvidence: 'signer-clock', continuity: 'not-applicable',
      steps: [{ name: 'verifier_exception', ok: false }],
      errors: [`verifier rejected a malformed bundle: ${String(e)}`],
    };
  }
}

/**
 * Unambiguous JSON: rejects any object with two members of the same name (compared after escape
 * decoding), any string or member name holding an unpaired surrogate, and nesting deeper than 1024,
 * then JSON.parse. JSON.parse keeps the LAST of repeated
 * members while other readers keep the first, so a signed object with a repeated member could show
 * two readers two values. Mirrors src/sep/strict-json.ts.
 */
export function parseUnambiguousJson(raw: string): unknown {
  let at = 0;
  const fail = (): never => { throw new SyntaxError('Invalid or ambiguous JSON'); };
  const NUMBER_OR_LITERAL = /(?:null|true|false|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/y;
  const space = () => { while (at < raw.length && /[\x20\t\r\n]/.test(raw[at]!)) at++; };
  const string = (): string => {
    const start = at++;
    while (at < raw.length) {
      const c = raw[at++]!;
      if (c === '"') {
        const s = JSON.parse(raw.slice(start, at)) as string;
        return LONE_SURROGATE.test(s) ? fail() : s;
      }
      if (c === '\\') at++;
    }
    return fail();
  };
  const value = (depth: number): void => {
    if (depth > 1024) fail();
    space(); const c = raw[at];
    if (c === '"') { string(); return; }
    if (c === '{' || c === '[') {
      const object = c === '{', close = object ? '}' : ']';
      const names = new Set<string>(); at++; space();
      if (raw[at] === close) { at++; return; }
      for (;;) {
        space();
        if (object) {
          if (raw[at] !== '"') fail();
          const key = string(); if (names.has(key)) fail(); names.add(key);
          space(); if (raw[at++] !== ':') fail();
        }
        value(depth + 1); space();
        if (raw[at] === close) { at++; return; }
        if (raw[at++] !== ',') fail();
      }
    }
    NUMBER_OR_LITERAL.lastIndex = at;
    const match = NUMBER_OR_LITERAL.exec(raw);
    if (!match) fail(); else at += match[0].length;
  };
  value(0); space(); if (at !== raw.length) fail();
  return JSON.parse(raw) as unknown;
}

/** Parse unambiguously and verify. Fails cleanly (no throw) on bad JSON or a repeated member name. */
export function verifyEvidenceBundle(bundleJson: string, expectedPublicKey?: string, opts: VerifyOptions = {}): VerificationResult {
  let parsed: unknown;
  try { parsed = parseUnambiguousJson(bundleJson); }
  catch {
    return { verdict: 'FAILED', reason: 'malformed', issuerVerified: false, pinned: expectedPublicKey !== undefined, suiteClass: null,
      keyTrust: 'none', timeEvidence: 'signer-clock', continuity: 'not-applicable', steps: [{ name: 'unambiguous_json', ok: false }],
      errors: ['failed to parse bundle JSON unambiguously: not JSON, a member name repeated in some object, or nesting deeper than 1024'] };
  }
  return verifySepBundle(parsed, expectedPublicKey, opts);
}

/** Exit code for a result (VERIFICATION_RULE.md section 6). */
export const exitCodeFor = (r: VerificationResult): number =>
  r.verdict === 'VERIFIED' ? 0 : r.verdict === 'UNSUPPORTED_PROFILE' ? 3 : r.reason === 'policy' ? 4 : 1;

/** Consume options so a missing pin value can never become an unpinned check. The pin itself is
 *  judged against the bundle's suite after the bundle is read (a malformed pin is FAILED, exit 1).
 *  VERIFICATION_RULE.md section 6: --help, -h or --version given alone prints and exits 0; with a
 *  bundle or any other argument it is a usage error, so exit 0 after a bundle means VERIFIED and
 *  nothing else. Any other argument that begins with "-" is an option, and no option value begins
 *  with "-". "--" ends the options: an argument after it is a bundle path, even "--version". */
export function parseVerifyArgs(args: string[]) {
  let file: string | undefined;
  let sample = false;
  let pubkey: string | undefined;
  let allow: string | undefined;
  let help = false;
  let version = false;
  let options = true;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (!options || !arg.startsWith('-')) {
      if (file !== undefined) throw new Error('Expected one bundle file.');
      file = arg;
    } else if (arg === '--') options = false;
    else if (arg === '--help' || arg === '-h' || arg === '--version') {
      if (args.length !== 1) throw new Error(`${arg} stands alone: with a bundle or another option it is a usage error.`);
      if (arg === '--version') version = true; else help = true;
    } else if (arg === '--pubkey') {
      if (pubkey !== undefined) throw new Error('Duplicate --pubkey.');
      const value = args[++i];
      if (value === undefined || value.startsWith('-')) throw new Error('--pubkey needs a value: the full public key in lowercase hex.');
      pubkey = value;
    } else if (arg === '--allow') {
      if (allow !== undefined) throw new Error('Duplicate --allow.');
      const value = args[++i];
      if (value === undefined || parseAllowList(value) === null) throw new Error('--allow must be legacy-ok, hybrid-only, or comma-separated suite identifiers.');
      allow = value;
    } else if (arg === '--sample') {
      if (sample) throw new Error('Duplicate --sample.');
      sample = true;
    } else throw new Error(`Unknown option: ${arg}`);
  }
  if (sample && file !== undefined) throw new Error('Choose --sample or a file.');
  return { file, sample, pubkey, allow: allow ?? 'legacy-ok', help, version };
}

// ── CLI ──────────────────────────────────────────────────────────────────────
// Entry-point detection: run the CLI ONLY when this module file itself is the
// script node was told to execute; i.e. resolved argv[1] equals this module's
// own file path (realpath-resolved so npm .bin symlinks still match; case-folded
// on Windows). The previous check tested whether argv[1] contained 'verify' and
// fired for ANY entry script whose path merely contained 'verify', so importing
// this library from such a script hijacked stdout and called process.exit().
function isCliEntry(): boolean {
  if (typeof process === 'undefined' || !process.argv?.[1]) return false;
  try {
    let self = fileURLToPath(import.meta.url);
    let entry = resolve(process.argv[1]);
    try { self = realpathSync(self); } catch { /* keep the unresolved path */ }
    try { entry = realpathSync(entry); } catch { /* keep the resolved path */ }
    if (process.platform === 'win32') { self = self.toLowerCase(); entry = entry.toLowerCase(); }
    return self === entry;
  } catch { return false; }
}

if (isCliEntry()) {
  const resolveNear = (rel: string): string | null => {
    try {
      const p = fileURLToPath(new URL(rel, import.meta.url));
      return existsSync(p) ? p : null;
    } catch { return null; }
  };
  const pkgPath = resolveNear('../package.json') ?? resolveNear('./package.json');
  const pkgVersion = pkgPath ? (JSON.parse(readFileSync(pkgPath, 'utf-8')).version as string) : 'unknown';
  const USAGE = [
    'Usage: aga-verify <bundle.json> [--pubkey <key>] [--allow <list>]',
    '       aga-verify [--pubkey <key>] [--allow <list>] -- <bundle.json>',
    '       aga-verify --sample [--pubkey <key>]    verify the packaged sample bundle',
    '       aga-verify --version | --help',
    '',
    '--        ends the options: the next argument is the bundle path even if it begins with "-".',
    '          Use it for a path you do not control.',
    '--pubkey  the signing key, obtained independently: the full public key in lowercase hex',
    '          (64 characters for Ed25519-SHA256-JCS, 3984 for ML-DSA-65+Ed25519-SHA256-JCS).',
    '--allow   accepted suites: legacy-ok (both; the default), hybrid-only, or a comma-separated',
    '          list of suite identifiers.',
    '',
    'Checks (SPEC.md, section 4): suite and format version, allow-list, structural, proof shapes,',
    'one suite per bundle, receipt signatures, chain + ordering, Merkle + index bijection, signed',
    'checkpoint, envelope consistency, and (with --pubkey) gateway key match. A member name repeated',
    'in any object fails. ML-DSA-65+Ed25519-SHA256-JCS needs Node.js 24.6.0 or later.',
    '',
    'Exit codes: 0 VERIFIED; 1 FAILED (including an unreadable file and a malformed --pubkey);',
    '2 usage error (--help, -h or --version with any other argument is one); 3 UNSUPPORTED_PROFILE',
    '(a suite or format version this verifier or this Node.js cannot check; says nothing about the',
    'bundle); 4 FAILED because the suite is not in --allow, or because --pubkey is a key of another',
    'suite than the bundle\'s. --help, -h or --version alone exits 0.',
  ].join('\n');
  const args = process.argv.slice(2);
  let options: ReturnType<typeof parseVerifyArgs>;
  try { options = parseVerifyArgs(args); }
  catch (error) {
    console.error(`error: ${error instanceof Error ? error.message : 'Invalid options.'}`);
    process.exit(2);
  }
  if (options.version) { console.log(pkgVersion); process.exit(0); }
  if (options.help) { console.log(USAGE); process.exit(0); }
  const useSample = options.sample;
  let file = options.file;
  const pk = options.pubkey;
  if (useSample) {
    const sample = resolveNear('../example-bundle.json') ?? resolveNear('./example-bundle.json');
    if (!sample) { console.error('The packaged sample bundle was not found next to the installed package.'); process.exit(2); }
    file = sample;
  }
  if (!file) { console.error(USAGE); process.exit(2); }
  // D8: any failure on the read/parse/verify path => a verdict line and its exit code (never an
  // uncaught stack trace, never exit 2). Usage/--version/--help above are the only exit-2 paths.
  // Every FAILED verdict carries the metadata line (VERIFICATION_RULE.md section 6), an unreadable
  // file's too. Bytes that are not UTF-8 fail the reading clause (section 4), whose step is unambiguous_json.
  const noTrust = 'suite class: unknown; key trust: none; time evidence: signer clock; continuity: not applicable';
  let bytes: Buffer;
  try { bytes = readFileSync(file); }
  catch (e) {
    console.log(`\nAGA Offline Verifier v${pkgVersion}\n`);
    console.log('OVERALL: FAILED (could not read the bundle file)');
    console.log(noTrust);
    console.log(`\nErrors:\n  - ${String(e)}`);
    console.log('\nHint: pass a path to a bundle you exported, or run with --sample to verify');
    console.log('the packaged example (a real signed bundle shipped inside this package).');
    process.exit(1);
  }
  let raw: string;
  try { raw = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); }
  catch (e) {
    console.log(`\nAGA Offline Verifier v${pkgVersion}\n`);
    console.log('  FAIL  unambiguous_json');
    console.log('\nOVERALL: FAILED (the bundle file is not UTF-8)');
    console.log(noTrust);
    console.log(`\nErrors:\n  - ${String(e)}`);
    process.exit(1);
  }
  const result = verifyEvidenceBundle(raw, pk, { allow: parseAllowList(options.allow)! });
  console.log(`\nAGA Offline Verifier v${pkgVersion}${useSample ? ' (packaged sample)' : ''}\n`);
  for (const s of result.steps) console.log(`  ${s.ok ? 'PASS' : 'FAIL'}  ${s.name}`);
  // Suffix reflects the VERDICT: only a VERIFIED bundle gets a provenance/integrity tag; a FAILED
  // bundle prints just "FAILED" (never "FAILED (provenance verified)").
  const prov = result.verdict === 'VERIFIED' ? (result.pinned ? ' (provenance verified)' : ' (integrity only; no --pubkey given)')
    : result.reason === 'policy' ? ' (policy)' : '';
  console.log(`\nOVERALL: ${result.verdict}${prov}`);
  console.log(`suite class: ${result.suiteClass ?? 'unknown'}; key trust: ${result.keyTrust}; time evidence: signer clock; continuity: not applicable`);
  if (!result.pinned && result.verdict === 'VERIFIED') {
    console.log('NOTE: the receipts and the checkpoint agree with the key inside this bundle, but anyone can make such a bundle with a key of their own. Give --pubkey the key you got independently, to check that this key signed.');
  }
  if (result.errors.length) { console.log('\nErrors:'); result.errors.forEach((e) => console.log(`  - ${e}`)); }
  process.exit(exitCodeFor(result));
}
