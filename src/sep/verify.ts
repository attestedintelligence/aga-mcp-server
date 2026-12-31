/**
 * SEP §6 verifier: the ONE agile and hardened verifier, applying VERIFICATION_RULE.md.
 *
 * The rule's steps run in order and the first that decides ends verification:
 *   1. FAILED (reason 'malformed'): the envelope suite identifier or schema_version is absent or
 *      malformed, or a pin is not a well-formed key of the bundle's suite, when that suite is
 *      implemented (reason 'policy' instead if the pin is a well-formed key of another registered suite).
 *   2. UNSUPPORTED_PROFILE: a well-formed suite or format version this verifier does not implement,
 *      whatever the allow-list says. No soundness claim is made either way.
 *   3. FAILED (reason 'policy'): an implemented suite outside the allow-list.
 *   4. The six-step construction and the H1 to H11 hardening below (a faithful port of the normative
 *      reference aga-receipt-spec/verify/verify-sep.mjs; PROFILE-INVARIANT), plus one suite across the
 *      envelope, every receipt and the checkpoint, and exact proof shapes (reason 'verification').
 * Only the signature primitive and the key well-formedness are dispatched per suite (./profiles).
 * Exit codes for a command line: VERIFIED 0, FAILED 1, UNSUPPORTED_PROFILE 3, FAILED for policy 4.
 *
 * Repeated member names are judged on the text: verifySepBundleText parses with the unambiguous
 * parser first. verifySepBundle receives an already-parsed value and cannot see them.
 */
import { canonicalize, MAX_CANON_DEPTH } from './canonical.js';
import { sha256Hex, isHex } from './crypto.js';
import { nodeHash } from './merkle.js';
import { SEP_RECEIPT_FIELDS, RECEIPT_MEMBER_TYPES } from './receipt.js';
import { SEP_CHECKPOINT_FIELDS } from './checkpoint.js';
import { parseUnambiguousJson } from './strict-json.js';
import {
  isRegisteredProfile, validPublicKeyForProfile, verifyForProfile, ALL_PROFILES, REGISTERED_PROFILES, ALG_ED25519, ALG_HYBRID,
} from './profiles.js';

export type SuiteClass = 'classical' | 'hybrid';
export interface VerifyStep { name: string; ok: boolean; }
export interface SepVerificationResult {
  verdict: 'VERIFIED' | 'FAILED' | 'UNSUPPORTED_PROFILE';
  /** Why a FAILED verdict failed: 'malformed' (rule step 1), 'policy' (step 3; its own exit code, 4),
   *  'verification' (step 4). Absent unless the verdict is FAILED. */
  reason?: 'malformed' | 'policy' | 'verification';
  /** Human-readable headline — makes integrity-only vs provenance-verified vs unsupported unmistakable. */
  summary: string;
  issuerVerified: boolean;
  pinned: boolean;
  /** Reported separately from the verdict (rule section 6). */
  suiteClass: SuiteClass | null;
  keyTrust: 'pinned' | 'none';
  timeEvidence: 'signer-clock';
  continuity: 'not-applicable';
  steps: VerifyStep[];
}
export interface VerifyOptions {
  /** Suites this verifier implements. Defaults to both (the agile engine). A v1-only verifier passes
   *  [ALG_ED25519] so an S2 bundle returns UNSUPPORTED_PROFILE rather than FAILED. */
  supportedProfiles?: readonly string[];
  /** The relying party's allow-list (rule section 4). Defaults to `legacy-ok`, both suites. */
  allow?: readonly string[];
}

/** Suite class per registered suite. */
export const SUITE_CLASS: Readonly<Record<string, SuiteClass>> = { [ALG_ED25519]: 'classical', [ALG_HYBRID]: 'hybrid' };
/** The allow-list shorthands of rule section 4. */
export const ALLOW_LISTS: Readonly<Record<'legacy-ok' | 'hybrid-only', readonly string[]>> = {
  'legacy-ok': [ALG_ED25519, ALG_HYBRID],
  'hybrid-only': [ALG_HYBRID],
};
/** Format versions this verifier implements: both values name the present format (rule section 3). */
export const FORMAT_VERSIONS: readonly string[] = ['1.0', '2.0'];
/** Exact members of a Merkle proof (rule section 4, step 4). */
export const SEP_PROOF_FIELDS: readonly string[] = ['leaf_hash', 'leaf_index', 'siblings', 'directions', 'merkle_root'];

const SUITE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$/;
const FORMAT_VERSION_RE = /^[0-9]+\.[0-9]+$/;
/** Rule section 2: a JSON string of 1 to 128 characters from [A-Za-z0-9+._-], the first a letter or digit. */
export const isWellFormedSuiteId = (v: unknown): v is string => typeof v === 'string' && SUITE_ID_RE.test(v);
/** Rule section 3: a JSON string of at most 16 characters, digits, a full stop, digits. */
export const isWellFormedFormatVersion = (v: unknown): v is string =>
  typeof v === 'string' && v.length <= 16 && FORMAT_VERSION_RE.test(v);

/** Parse an allow-list argument: `legacy-ok`, `hybrid-only`, or comma-separated well-formed suite
 *  identifiers. Returns null when the argument is malformed. */
export function parseAllowList(spec: string): string[] | null {
  if (spec === 'legacy-ok' || spec === 'hybrid-only') return [...ALLOW_LISTS[spec]];
  // `post-quantum` was the S2 shorthand before version 2 of the rule; it is now a usage error
  // (section 4), not a suite identifier, so no option calls the hybrid post-quantum.
  if (spec === 'post-quantum') return null;
  const ids = spec.split(',');
  return ids.every(isWellFormedSuiteId) ? ids : null;
}

const leaf = (r: unknown): string => sha256Hex(canonicalize(r));
const strip = (o: Record<string, unknown>, f: string): Record<string, unknown> =>
  Object.fromEntries(Object.entries(o).filter(([k]) => k !== f));

/**
 * R3 safe-integer floor (VERIFY-side). A validly-signed receipt/checkpoint carrying a JSON number
 * that is NOT a JS SAFE INTEGER — an integer with |value| > 2^53-1, a non-integral, or a non-finite
 * number — splits the six verifiers: JS JSON.parse rounds it to an IEEE-754 double before canon
 * (breaking the signed bytes -> FAILED) while Go (json.Number) and Python (arbitrary-precision int)
 * preserve the literal and VERIFY. The engine's `canonicalize` is a SHARED emit+verify primitive
 * (it also hashes tool arguments, which may legitimately carry integers > 2^53), so the floor is
 * applied HERE, only to the objects the signed path canonicalizes (each receipt and the checkpoint).
 * Throwing is caught by verifySepBundle's outer try/catch -> FAILED, matching the reference verdict.
 * The only SIGNED numeric in a conformant bundle is the small integer checkpoint.leaf_count;
 * leaf_index lives in the unsigned merkle_proofs, outside this floor (a bad leaf_index is caught by
 * merkle_and_bijection instead). [R3]
 */
// The floor's refusal is its own class, so step 4 can tell it from any other error: the structural
// check's type table refuses the same number first, and step 4 reports that failure; anything else
// thrown in step 4 is reported as verifier_exception.
class NumberFloorError extends Error {}
const assertSafeNumbers = (o: unknown, depth = 0): void => {
  if (depth > MAX_CANON_DEPTH) throw new Error(`canonicalize: input nesting exceeds ${MAX_CANON_DEPTH} levels`);
  if (typeof o === 'number' && !Number.isSafeInteger(o)) throw new NumberFloorError('canonicalize: number is not a JS-safe integer');
  if (o === null || typeof o !== 'object') return;
  if (Array.isArray(o)) { for (const v of o) assertSafeNumbers(v, depth + 1); return; }
  for (const v of Object.values(o as Record<string, unknown>)) assertSafeNumbers(v, depth + 1);
};

/**
 * Canonical SEP timestamp validation (cross-stack unified). A timestamp is VALID iff it matches the
 * EXACT fixed-width UTC form Date.prototype.toISOString() emits AND its calendar fields are in range —
 * pure integer arithmetic, no Date/parser, so every verifier reaches a byte-identical verdict.
 */
const TS_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
const isLeap = (y: number): boolean => y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
const daysInMonth = (y: number, m: number): number =>
  [31, isLeap(y) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1];
const isValidTimestamp = (ts: unknown): boolean => {
  if (typeof ts !== 'string' || !TS_RE.test(ts)) return false;
  const year = Number(ts.slice(0, 4));
  const month = Number(ts.slice(5, 7));
  const day = Number(ts.slice(8, 10));
  const hour = Number(ts.slice(11, 13));
  const minute = Number(ts.slice(14, 16));
  const second = Number(ts.slice(17, 19));
  return month >= 1 && month <= 12
    && day >= 1 && day <= daysInMonth(year, month)
    && hour >= 0 && hour <= 23
    && minute >= 0 && minute <= 59
    && second >= 0 && second <= 59;
};

/**
 * Strict-schema floor: the object must carry EXACTLY the canonical fields — no extra, unknown, or
 * "__proto__"-injected keys (Object.keys counts a JSON-parsed "__proto__" as an own key, so a 16th
 * key fails the count). Cross-stack-robust: every conformant verifier rejects the identical bundles.
 */
const hasExactKeys = (o: unknown, fields: readonly string[]): boolean => {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return false;
  const keys = Object.keys(o as Record<string, unknown>);
  return keys.length === fields.length && fields.every((f) => Object.prototype.hasOwnProperty.call(o, f));
};

/** The canonical tree of SPEC.md section 3.5 over the recomputed leaves, built here rather than through the
 *  emitter's merkle.ts: an odd node is promoted, never duplicated. Returns the root and, for each
 *  index, the siblings and directions of that leaf's canonical proof. A bundle's proofs must equal
 *  these; a proof that walks to some other root its checkpoint signs (padding, a hidden subtree, a
 *  duplicated odd node, a reversed orientation) is not the bundle's tree. */
const canonicalTree = (leaves: readonly string[]): { root: string; proofs: Array<{ siblings: string[]; directions: string[] }> } => {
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
};
const sameList = (a: readonly unknown[], b: readonly unknown[]): boolean => a.length === b.length && a.every((x, i) => x === b[i]);

/** A caller's suite list must be an array of strings. A string would pass `includes` by substring
 *  ('ML-DSA-65+Ed25519-SHA256-JCS'.includes('Ed25519-SHA256-JCS') is true), so it is a usage error. */
function suiteList(v: unknown, name: string): readonly string[] {
  if (!Array.isArray(v) || !v.every((s) => typeof s === 'string')) {
    throw new TypeError(`verifySepBundle: opts.${name} must be an array of suite identifier strings`);
  }
  return v;
}

/** Rule section 4, step 4: exactly the five proof members, siblings and directions arrays of equal
 *  length (present and empty in a one-receipt bundle), each sibling 64 lowercase hex, each direction
 *  the string "left" or "right". */
const hasProofShape = (p: unknown): boolean => {
  if (!hasExactKeys(p, SEP_PROOF_FIELDS)) return false;
  const { siblings, directions } = p as Record<string, unknown>;
  return Array.isArray(siblings) && Array.isArray(directions) && siblings.length === directions.length
    && siblings.every((s) => isHex(s, 64)) && directions.every((d) => d === 'left' || d === 'right');
};

/** §6.1 structural floor: a key well-formed for the suite, receipts present and one proof per receipt,
 *  and the STRICT receipt schema (exactly the canonical fields; rejects extra/unknown keys and
 *  "__proto__" injection). */
/** No member of a signed body (a receipt, the checkpoint) is an object or an array. A nested value
 *  would be canonicalized by key order, where implementations have differed (UTF-16 code units in
 *  JavaScript, bytes in Go), and no member of the format holds one. */
const flatMembers = (o: unknown): boolean =>
  Object.values(o as Record<string, unknown>).every((v) => v === null || typeof v !== 'object');

/** VERIFICATION_RULE.md section 3: the exact type of each signed member. The receipt's table is
 *  RECEIPT_MEMBER_TYPES in src/sep/receipt.ts, which buildReceipt also applies before it signs. */
const isString = (v: unknown): boolean => typeof v === 'string';
const RECEIPT_TYPES = RECEIPT_MEMBER_TYPES;
const CHECKPOINT_TYPES: Record<string, (v: unknown) => boolean> = {
  algorithm: isString, gateway_id: isString, generated_at: isValidTimestamp, head_leaf_hash: (v) => isHex(v, 64),
  leaf_count: (v) => Number.isSafeInteger(v), merkle_root: (v) => isHex(v, 64), signature: isString,
};
const typedMembers = (o: unknown, types: Record<string, (v: unknown) => boolean>): boolean =>
  Object.entries(types).every(([k, ok]) => ok((o as Record<string, unknown>)[k]));
/** The envelope's members (VERIFICATION_RULE.md section 3), checked at step 4 only, so a bundle of a
 *  format version this verifier does not implement still gets UNSUPPORTED_PROFILE: these twelve, and
 *  of the optional ones only the three the published Python emitter (aga-governance 0.3.2) writes,
 *  each of the type it writes. None of them is signed or read. */
const SEP_ENVELOPE_FIELDS: readonly string[] = [
  'schema_version', 'bundle_id', 'algorithm', 'generated_at', 'gateway_id', 'public_key', 'policy_reference',
  'receipts', 'merkle_root', 'merkle_proofs', 'checkpoint', 'offline_capable',
];
const objectOrNull = (v: unknown): boolean => v === null || (typeof v === 'object' && !Array.isArray(v));
const SEP_ENVELOPE_OPTIONAL: Readonly<Record<string, (v: unknown) => boolean>> = {
  roughtime_attestations: Array.isArray, batch_metadata: objectOrNull, identity_metadata: objectOrNull,
};
const envelopeMembersOk = (envelope: Record<string, unknown>): boolean =>
  SEP_ENVELOPE_FIELDS.every((k) => Object.prototype.hasOwnProperty.call(envelope, k))
  && Object.keys(envelope).every((k) => SEP_ENVELOPE_FIELDS.includes(k)
    || (Object.prototype.hasOwnProperty.call(SEP_ENVELOPE_OPTIONAL, k) && SEP_ENVELOPE_OPTIONAL[k](envelope[k])));

const isStructural = (envelope: Record<string, unknown>, algorithm: string): boolean => {
  const receipts = Array.isArray(envelope.receipts) ? envelope.receipts : [];
  const proofs = Array.isArray(envelope.merkle_proofs) ? envelope.merkle_proofs : [];
  return validPublicKeyForProfile(algorithm, envelope.public_key)
    && envelopeMembersOk(envelope)
    && receipts.length > 0 && proofs.length === receipts.length
    && receipts.every((r) => hasExactKeys(r, SEP_RECEIPT_FIELDS) && flatMembers(r) && typedMembers(r, RECEIPT_TYPES));
};

export function verifySepBundle(bundle: any, expectedPublicKey?: string, opts?: VerifyOptions): SepVerificationResult {
  const supported = suiteList(opts?.supportedProfiles ?? ALL_PROFILES, 'supportedProfiles');
  const allow = suiteList(opts?.allow ?? ALLOW_LISTS['legacy-ok'], 'allow');
  const pinned = expectedPublicKey !== undefined;
  const envelope: Record<string, unknown> =
    bundle !== null && typeof bundle === 'object' && !Array.isArray(bundle) ? bundle : {};
  const algorithm = envelope.algorithm;
  const formatVersion = envelope.schema_version;
  // An own member only: "constructor" or "toString" would otherwise read Object.prototype.
  const suiteClass = typeof algorithm === 'string' && Object.prototype.hasOwnProperty.call(SUITE_CLASS, algorithm) ? SUITE_CLASS[algorithm] : null;
  const decided = (verdict: SepVerificationResult['verdict'], reason: SepVerificationResult['reason'],
    summary: string, step: string): SepVerificationResult => ({
    verdict, ...(reason ? { reason } : {}), summary, issuerVerified: false, pinned, suiteClass,
    keyTrust: 'none', timeEvidence: 'signer-clock', continuity: 'not-applicable', steps: [{ name: step, ok: false }],
  });

  // Step 1: malformed input is FAILED before anything else is read.
  if (!isWellFormedSuiteId(algorithm)) {
    return decided('FAILED', 'malformed', 'FAILED: the envelope suite identifier is absent or malformed', 'suite_identifier');
  }
  if (!isWellFormedFormatVersion(formatVersion)) {
    return decided('FAILED', 'malformed', 'FAILED: schema_version is absent or malformed', 'format_version');
  }
  const implemented = isRegisteredProfile(algorithm) && supported.includes(algorithm);
  if (implemented && pinned && !validPublicKeyForProfile(algorithm, expectedPublicKey)) {
    // Decided here. The structural diagnostic is kept, as before the rule, so the report still says
    // whether the bundle itself is well-formed; no signature is checked. A pin that is a well-formed
    // key of another registered suite is not malformed: the relying party trusts a key of a suite
    // the bundle is not signed under, which is a policy failure (exit 4).
    const pinSuite = Object.keys(REGISTERED_PROFILES).find((s) => s !== algorithm && validPublicKeyForProfile(s, expectedPublicKey));
    return {
      ...(pinSuite !== undefined
        ? decided('FAILED', 'policy',
          `FAILED (policy): the pin is a public key of suite '${pinSuite}', not of the bundle's suite '${algorithm}'; no verification performed`, 'gateway_key_match')
        : decided('FAILED', 'malformed',
          `FAILED: the pin is invalid: not a well-formed public key of suite '${algorithm}'; no verification performed`, 'gateway_key_match')),
      steps: [{ name: 'structural', ok: isStructural(envelope, algorithm) }, { name: 'gateway_key_match', ok: false }],
    };
  }

  // Step 2: a well-formed suite or format version this verifier does not implement.
  if (!implemented) {
    return decided('UNSUPPORTED_PROFILE', undefined,
      `UNSUPPORTED_PROFILE: this verifier does not implement suite '${algorithm}'; no soundness claim is made`, 'suite_support');
  }
  if (!FORMAT_VERSIONS.includes(formatVersion)) {
    return decided('UNSUPPORTED_PROFILE', undefined,
      `UNSUPPORTED_PROFILE: this verifier does not implement format version '${formatVersion}'; no soundness claim is made`, 'format_version_support');
  }

  // Step 3: the relying party's allow-list.
  if (!allow.includes(algorithm)) {
    return decided('FAILED', 'policy', `FAILED (policy): suite '${algorithm}' is not in the allow-list`, 'allow_list');
  }

  // Step 4. Robust contract: a malformed/hostile bundle yields FAILED, never a thrown exception.
  const steps: VerifyStep[] = [];
  const add = (name: string, ok: boolean): boolean => { steps.push({ name, ok }); return ok; };
  try {
    const receipts: any[] = Array.isArray(envelope.receipts) ? envelope.receipts : [];
    const proofs: any[] = Array.isArray(envelope.merkle_proofs) ? envelope.merkle_proofs : [];
    const pub = envelope.public_key as string;
    const cp = envelope.checkpoint as any;

    // §6.1 structural floor.
    add('structural', isStructural(envelope, algorithm));
    // R3 safe-integer floor: reject (fail closed) any non-JS-safe-integer number in a signed object,
    // the objects the signed path canonicalizes, so a >2^53 / non-integral / non-finite literal
    // cannot split this stack from the reference verifiers. For the receipts it runs here, after the
    // structural check, whose type table refuses such a number first, so the refusal is reported as
    // that check's failure (see the catch below). For the checkpoint it runs where the checkpoint is
    // canonicalized, behind its own type check, which reports such a number as signed_checkpoint.
    for (const r of receipts) assertSafeNumbers(r);

    // Exact proof shapes.
    add('proof_shape', proofs.length > 0 && proofs.every(hasProofShape));
    // One suite: every suite member in the input equals the envelope's (rule section 4, step 4).
    add('one_suite', receipts.length > 0 && receipts.every((r) => r?.algorithm === algorithm)
      && cp !== null && typeof cp === 'object' && cp.algorithm === algorithm);

    // §6.2 receipt signatures, verified under the bundle's profile primitive (provenance is §6.6)
    add('receipt_signatures', receipts.length > 0 && receipts.every((r) => verifyForProfile(algorithm, pub, canonicalize(strip(r, 'signature')), r.signature)));

    // §6.3 chain + ordering — canonical fixed-width timestamps, non-decreasing (lexicographic compare)
    const leaves = receipts.map(leaf);
    let chain = receipts.length > 0;
    let prevTs: string | null = null;
    for (let i = 0; i < receipts.length; i++) {
      const expectPrev = i === 0 ? '' : leaves[i - 1];
      // Compared as it is: the first receipt's value is the empty string, and null, false or 0 is not.
      if (receipts[i].previous_receipt_hash !== expectPrev) chain = false;
      const ts = receipts[i].timestamp;
      if (!isValidTimestamp(ts)) chain = false;
      else { if (prevTs !== null && ts < prevTs) chain = false; prevTs = ts; }
    }
    add('chain_and_ordering', chain);

    // §6.4 merkle: recompute leaf from content, walk proof, single root, index bijection. directions is
    // UNSIGNED — require a well-formed array of EXACTLY "left"/"right" tokens (same length as siblings),
    // and each sibling a lowercase 64-hex (an uppercase sibling decodes to the same bytes and would VERIFY
    // on a case-insensitive stack while Python FAILS — the cross-stack split this guard closes).
    let root: string | null = null;
    let merkle = proofs.length === receipts.length && proofs.length > 0;
    const seen = new Set<number>();
    const tree = canonicalTree(leaves);
    for (let i = 0; i < proofs.length; i++) {
      const p = proofs[i];
      seen.add(p?.leaf_index);
      const recomputed = receipts[p?.leaf_index] !== undefined ? leaves[p.leaf_index] : null;
      if (recomputed === null || recomputed !== p.leaf_hash) merkle = false;
      let cur = p?.leaf_hash;
      const sib: string[] = Array.isArray(p?.siblings) ? p.siblings : [];
      const dir: string[] = Array.isArray(p?.directions) ? p.directions : [];
      if (dir.length !== sib.length || !dir.every((d) => d === 'left' || d === 'right') || !sib.every((s) => isHex(s, 64))) merkle = false;
      // The proof is the canonical proof for its index: its siblings and directions, in order.
      const idx = p?.leaf_index;
      const canonical = Number.isInteger(idx) && idx >= 0 && idx < leaves.length ? tree.proofs[idx] : null;
      if (canonical === null || !sameList(sib, canonical.siblings) || !sameList(dir, canonical.directions)) merkle = false;
      for (let j = 0; j < sib.length; j++) cur = dir[j] === 'left' ? nodeHash(sib[j], cur) : nodeHash(cur, sib[j]);
      if (p?.merkle_root !== cur) merkle = false;          // the proof's own claimed root must match what it walks to
      if (root === null) root = cur; else if (root !== cur) merkle = false;
    }
    if (root !== tree.root) merkle = false;                // the one root is the canonical tree's root
    const bijection = seen.size === receipts.length && [...seen].every((n) => Number.isInteger(n) && n >= 0 && n < receipts.length);
    add('merkle_and_bijection', merkle && bijection);

    // §6.5 mandatory signed checkpoint — STRICT schema (exactly the canonical fields) + the SAME profile
    // as the bundle, then signature (profile primitive) + root/count/head binding.
    let cpOk = false;
    if (hasExactKeys(cp, SEP_CHECKPOINT_FIELDS) && flatMembers(cp) && typedMembers(cp, CHECKPOINT_TYPES)) {
      assertSafeNumbers(cp); // the type check above already holds leaf_count to a safe integer
      cpOk = cp.algorithm === algorithm
        && verifyForProfile(algorithm, pub, canonicalize(strip(cp, 'signature')), cp.signature)
        && root !== null && cp.merkle_root === root
        && cp.leaf_count === receipts.length
        && cp.head_leaf_hash === (leaves.length ? leaves[leaves.length - 1] : '');
    }
    add('signed_checkpoint', cpOk);

    // §6.5b cross-field consistency: per-receipt identity + the UNSIGNED envelope must agree with the
    // signed/recomputed values, so nothing outside the signed objects can mislead an envelope reader.
    const cpGatewayId = (cp && typeof cp === 'object') ? (cp as Record<string, unknown>).gateway_id : undefined;
    const cpGeneratedAt = (cp && typeof cp === 'object') ? (cp as Record<string, unknown>).generated_at : undefined;
    add('envelope_consistency',
      receipts.length > 0
      && receipts.every((r) => r.public_key === pub)
      && receipts.every((r) => r.gateway_id === envelope.gateway_id)
      && cpGatewayId === envelope.gateway_id
      && envelope.generated_at === cpGeneratedAt
      && root !== null && envelope.merkle_root === root);

    // §6.6 provenance (the pin was checked well-formed in step 1)
    const issuerVerified = pinned && pub === expectedPublicKey;
    if (pinned) add('gateway_key_match', issuerVerified);

    const verdict = steps.every((s) => s.ok) ? 'VERIFIED' : 'FAILED';
    const failed = steps.filter((s) => !s.ok).map((s) => s.name);
    const summary = verdict === 'FAILED'
      ? `FAILED: bundle did not verify (failed: ${failed.join(', ') || 'unknown'})`
      : pinned
        ? `VERIFIED (${algorithm}; provenance verified; expected signing key matched)`
        : `VERIFIED (${algorithm}; integrity only; no independently expected signing key supplied)`;
    return {
      // The issuer is verified only by a VERIFIED bundle: a matching key on a bundle that fails proves nothing.
      verdict, ...(verdict === 'FAILED' ? { reason: 'verification' as const } : {}), summary, issuerVerified: verdict === 'VERIFIED' && issuerVerified, pinned,
      suiteClass, keyTrust: verdict === 'VERIFIED' && issuerVerified ? 'pinned' : 'none', timeEvidence: 'signer-clock', continuity: 'not-applicable', steps,
    };
  } catch (e) {
    // The floor refused a number that the structural check had already refused: that is the failure.
    if (e instanceof NumberFloorError && steps.some((s) => s.name === 'structural' && !s.ok)) {
      return {
        verdict: 'FAILED', reason: 'verification', summary: `FAILED: bundle did not verify (failed: structural; ${String(e)})`,
        issuerVerified: false, pinned, suiteClass, keyTrust: 'none', timeEvidence: 'signer-clock', continuity: 'not-applicable',
        steps,
      };
    }
    return {
      verdict: 'FAILED', reason: 'verification', summary: `FAILED: verifier rejected a malformed bundle (${String(e)})`,
      issuerVerified: false, pinned, suiteClass, keyTrust: 'none', timeEvidence: 'signer-clock', continuity: 'not-applicable',
      steps: [{ name: 'verifier_exception', ok: false }],
    };
  }
}

/**
 * Verify a bundle given as text: the unambiguous parser runs first, so any object with a repeated
 * member name is FAILED (reason 'malformed') whichever value a parser would keep. Use this whenever
 * the bundle's bytes are available.
 */
export function verifySepBundleText(raw: string, expectedPublicKey?: string, opts?: VerifyOptions): SepVerificationResult {
  let bundle: unknown;
  try {
    bundle = parseUnambiguousJson(raw, { maxNodes: Infinity });
  } catch {
    return {
      verdict: 'FAILED', reason: 'malformed',
      summary: 'FAILED: the bundle is not JSON, repeats a member name in some object, or nests too deeply',
      issuerVerified: false, pinned: expectedPublicKey !== undefined, suiteClass: null, keyTrust: 'none',
      timeEvidence: 'signer-clock', continuity: 'not-applicable', steps: [{ name: 'unambiguous_json', ok: false }],
    };
  }
  return verifySepBundle(bundle, expectedPublicKey, opts);
}
