/**
 * Reference verifier for the canonical AGA SEP Evidence Bundle.
 * Normative implementation of CANONICAL_CONSTRUCTION_v2.md §6 over §1-5, under the rule of
 * VERIFICATION_RULE.md (suites, format versions, the order of verdicts, pins, exit codes).
 * Zero external deps: Node's crypto only. Ed25519-SHA256-JCS needs Node 18+; the hybrid
 * suite ML-DSA-65+Ed25519-SHA256-JCS needs ML-DSA in node:crypto (Node 24.6.0 or later), and
 * where it is missing a bundle of that suite is UNSUPPORTED_PROFILE, never FAILED or VERIFIED.
 *
 * Library:  import { verifySepBundle, verifySepBundleText } from './verify-sep.mjs'
 * CLI:      node verify/verify-sep.mjs <bundle.json> [--pubkey <key>] [--allow <list>]
 *           exit 0 VERIFIED, 1 FAILED, 2 usage error, 3 UNSUPPORTED_PROFILE, 4 FAILED (policy)
 */
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { readFileSync, realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const S1 = 'Ed25519-SHA256-JCS';
const S2 = 'ML-DSA-65+Ed25519-SHA256-JCS';
const SPKI = Buffer.from('302a300506032b6570032100', 'hex');
// SPKI DER prefix for an ML-DSA-65 public key (OID 2.16.840.1.101.3.4.3.18, no parameters),
// followed by the 1952 key bytes.
const MLDSA65_SPKI = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex');
const MLDSA65_PUBLIC_KEY_BYTES = 1952;
const MLDSA65_SIGNATURE_BYTES = 3309;

// The rule's registry, allow-lists and format versions (VERIFICATION_RULE.md sections 2 to 4).
export const SUITE_CLASS = Object.freeze({ [S1]: 'classical', [S2]: 'hybrid' });
export const ALLOW_LISTS = Object.freeze({ 'legacy-ok': Object.freeze([S1, S2]), 'hybrid-only': Object.freeze([S2]) });
export const FORMAT_VERSIONS = Object.freeze(['1.0', '2.0']);
const SUITE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$/;
const FORMAT_VERSION_RE = /^[0-9]+\.[0-9]+$/;
export const isWellFormedSuiteId = (v) => typeof v === 'string' && SUITE_ID_RE.test(v);
export const isWellFormedFormatVersion = (v) => typeof v === 'string' && v.length <= 16 && FORMAT_VERSION_RE.test(v);
/** `legacy-ok`, `hybrid-only`, or comma-separated well-formed suite identifiers; null if malformed. */
export function parseAllowList(spec) {
  if (spec === 'legacy-ok' || spec === 'hybrid-only') return [...ALLOW_LISTS[spec]];
  // `post-quantum` was the S2 shorthand before version 2 of the rule; it is now a usage error
  // (section 4), not a suite identifier, so no option calls the hybrid post-quantum.
  if (spec === 'post-quantum') return null;
  const ids = String(spec).split(',');
  return ids.every(isWellFormedSuiteId) ? ids : null;
}

// Exact canonical field sets: strict-schema floor (mirrors src/sep/receipt.ts + checkpoint.ts).
const RECEIPT_FIELDS = [
  'receipt_id', 'receipt_version', 'algorithm', 'timestamp', 'request_id',
  'method', 'tool_name', 'decision', 'reason', 'policy_reference',
  'arguments_hash', 'previous_receipt_hash', 'gateway_id', 'public_key', 'signature',
];
const CHECKPOINT_FIELDS = [
  'algorithm', 'gateway_id', 'generated_at', 'head_leaf_hash', 'leaf_count', 'merkle_root', 'signature',
];
const PROOF_FIELDS = ['leaf_hash', 'leaf_index', 'siblings', 'directions', 'merkle_root'];

// Depth-bounded canon (anti-DoS): input nested beyond MAX_CANON_DEPTH throws a CONTROLLED error
// well before a native stack overflow, so verifySepBundle's try/catch turns it into a FAILED verdict
// instead of crashing. Mirrors src/sep/canonical.ts byte-for-byte (string concat, lexicographic keys).
const MAX_CANON_DEPTH = 100;
// Lone (unpaired) UTF-16 surrogate detector: a high surrogate not followed by a low surrogate, or a
// low surrogate not preceded by a high surrogate. Such a string is invalid Unicode. Go's encoding/json
// does NOT reject a lone \uD800-\uDFFF escape: it decodes it to U+FFFD, so the text parser
// (parseUnambiguousJson below) and both Go verifiers refuse it before decoding, and every verifier
// reads the bytes the same way (VERIFICATION_RULE.md section 4, before step 1). canon throws on it
// too, for a value handed to verifySepBundle already parsed. Valid surrogate PAIRS (astral chars,
// emoji) do not match and canonicalize unchanged. [C2]
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
// Safe-integer floor (cross-stack numeric agreement, R3): reject any JSON number that is not a
// JS SAFE INTEGER, an integer with |value| <= 2^53-1 (Number.MAX_SAFE_INTEGER). JS JSON.parse
// decodes every number to an IEEE-754 double, so an integer literal with |value| > 2^53-1 (or a
// non-integral / non-finite number) cannot round-trip identically across the JS/Go/Python stacks:
// JS silently rounds it before canon (breaking the signed bytes -> FAILED) while Go (json.Number)
// and Python (arbitrary-precision int) preserve the literal and VERIFY: a 3/3 cross-stack verdict
// split on a validly-signed bundle. Throwing here (caught by verifySepBundle's try/catch -> FAILED)
// makes all six stacks reject it identically. The ONLY signed numerics in a conformant bundle are
// the small integers leaf_count / leaf_index, so this rejects only non-conformant bundles. [R3]
// The floor's refusal is its own class, so step 4 can tell it from any other error: the structural
// check's type table refuses the same number first, and step 4 reports that failure; anything else
// thrown in step 4 is reported as verifier_exception.
class NumberFloorError extends Error {}
const canon = (o) => {
  const rec = (v, depth) => {
    if (depth > MAX_CANON_DEPTH) throw new Error(`canon: input nesting exceeds ${MAX_CANON_DEPTH} levels`);
    if (typeof v === 'string' && LONE_SURROGATE.test(v)) throw new Error('canonicalize: lone surrogate');
    if (typeof v === 'number' && !Number.isSafeInteger(v)) throw new NumberFloorError('canonicalize: number is not a JS-safe integer');
    if (v === null || typeof v !== 'object') return JSON.stringify(v);
    if (Array.isArray(v)) return '[' + v.map((e) => rec(e, depth + 1)).join(',') + ']';
    return '{' + Object.keys(v).sort().map((k) => {
      if (LONE_SURROGATE.test(k)) throw new Error('canonicalize: lone surrogate in a member name');
      return JSON.stringify(k) + ':' + rec(v[k], depth + 1);
    }).join(',') + '}';
  };
  return rec(o, 0);
};
const sha = (b) => createHash('sha256').update(b).digest('hex');
const u8 = (s) => Buffer.from(s, 'utf8');
const leaf = (r) => sha(u8(canon(r)));                                   // §3 no-prefix, full receipt
const node = (l, r) => sha(Buffer.concat([Buffer.from(l, 'hex'), Buffer.from(r, 'hex')])); // §5 raw bytes
const strip = (o, f) => Object.fromEntries(Object.entries(o).filter(([k]) => k !== f));
const isHex = (h, n) => typeof h === 'string' && new RegExp(`^[0-9a-f]{${n}}$`).test(h);
const isObject = (o) => o !== null && typeof o === 'object' && !Array.isArray(o);
// The canonical tree of §5 over the recomputed leaves (an odd node is promoted, never duplicated):
// its root and, for each index, the siblings and directions of that leaf's canonical proof. A proof
// that walks to another root its checkpoint signs (padding, a hidden subtree, a duplicated odd node,
// a reversed orientation) is not the bundle's tree.
const canonicalTree = (leaves) => {
  const levels = [[...leaves]];
  while (levels[levels.length - 1].length > 1) {
    const level = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? node(level[i], level[i + 1]) : level[i]);
    levels.push(next);
  }
  const proofs = leaves.map((_, leafIndex) => {
    const siblings = [], directions = [];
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
const sameList = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// Canonical SEP timestamp validation (T1): NO native date parsing (Date.parse/etc diverge across
// stacks). A timestamp is VALID iff it matches the exact fixed-width UTC .sssZ form AND its calendar
// fields are in range, checked with PURE INTEGER ARITHMETIC. This is exactly what Date.prototype
// .toISOString() emits. [0-9] literal class (NOT \d, which matches Unicode digits in some engines).
const TS_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
const isLeap = (y) => (y % 4 === 0) && ((y % 100 !== 0) || (y % 400 === 0));
const daysInMonth = (y, m) => [31, isLeap(y) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1];
const isValidTimestamp = (ts) => {
  if (typeof ts !== 'string' || !TS_RE.test(ts)) return false;
  const year = +ts.slice(0, 4);
  const month = +ts.slice(5, 7);
  const day = +ts.slice(8, 10);
  const hour = +ts.slice(11, 13);
  const minute = +ts.slice(14, 16);
  const second = +ts.slice(17, 19);
  if (month < 1 || month > 12) return false;
  if (day < 1 || day > daysInMonth(year, month)) return false;
  if (hour > 23) return false;
  if (minute > 59) return false;
  if (second > 59) return false;
  return true;
};

/**
 * Strict-schema floor: the object must carry EXACTLY the canonical fields: no extra, missing,
 * renamed, duplicate, or "__proto__"-injected key. Object.keys counts a JSON-parsed "__proto__"
 * as an own key, so a 16th key fails the count. Cross-stack-robust: every conformant verifier
 * rejects the identical bundles.
 */
const hasExactKeys = (o, fields) => {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return false;
  const keys = Object.keys(o);
  return keys.length === fields.length && fields.every((f) => Object.prototype.hasOwnProperty.call(o, f));
};
/** Exactly the five proof members; siblings and directions arrays of equal length (present and
 *  empty in a one-receipt bundle); siblings 64 lowercase hex; directions "left" or "right". */
const hasProofShape = (p) => hasExactKeys(p, PROOF_FIELDS)
  && Array.isArray(p.siblings) && Array.isArray(p.directions) && p.siblings.length === p.directions.length
  && p.siblings.every((s) => isHex(s, 64)) && p.directions.every((d) => d === 'left' || d === 'right');

// Ed25519 points of order dividing 8 are trivially forgeable (e.g. identity admits R=A,S=0
// universal forgery); reject them. 10 canonical encodings + non-canonical (y>=p) via isCanonicalY.
const SMALL_ORDER_KEYS = new Set([
  '00'.repeat(32), '00'.repeat(31) + '80',
  '01' + '00'.repeat(31), '01' + '00'.repeat(30) + '80',
  'ec' + 'ff'.repeat(30) + '7f', 'ec' + 'ff'.repeat(31),
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
]);
const ED25519_P = (1n << 255n) - 19n;
const isCanonicalY = (hex) => {
  const b = Buffer.from(hex, 'hex');
  let y = 0n;
  for (let i = 0; i < 32; i++) y |= BigInt(i === 31 ? (b[i] & 0x7f) : b[i]) << BigInt(8 * i);
  return y < ED25519_P;
};
function wellFormedKey(hex) {
  if (!isHex(hex, 64) || SMALL_ORDER_KEYS.has(hex) || !isCanonicalY(hex)) return false;
  try { createPublicKey({ key: Buffer.concat([SPKI, Buffer.from(hex, 'hex')]), format: 'der', type: 'spki' }); return true; }
  catch { return false; }
}
function sigOk(pubHex, msg, sigHex) {
  if (!wellFormedKey(pubHex) || !isHex(sigHex, 128) || /^0+$/.test(sigHex)) return false;
  // R. Node.js refuses one of small order itself only from 24.19.0 and 26.5.0 on, and libraries differ (SPEC.md section 2).
  if (SMALL_ORDER_KEYS.has(sigHex.slice(0, 64))) return false;
  try { return cryptoVerify(null, u8(msg), createPublicKey({ key: Buffer.concat([SPKI, Buffer.from(pubHex, 'hex')]), format: 'der', type: 'spki' }), Buffer.from(sigHex, 'hex')); }
  catch { return false; }
}

// ── S2: ML-DSA-65+Ed25519 composite (VERIFICATION_RULE.md section 2) ─────────────────────────────
/** len32(a) || a || len32(b) || b with exactly these component lengths; null otherwise. */
const splitComposite = (buf, aLen, bLen) => {
  if (buf.length !== 8 + aLen + bLen || buf.readUInt32BE(0) !== aLen || buf.readUInt32BE(4 + aLen) !== bLen) return null;
  return [buf.subarray(4, 4 + aLen), buf.subarray(8 + aLen)];
};
let mlDsaSupport;
/** True iff this Node runtime's node:crypto implements ML-DSA-65 (Node 24.6.0 or later). Any 1952
 *  bytes are a valid ML-DSA-65 public key encoding, so importing one fails only for lack of support.
 *  The probe key has a non-zero t1, so it is not the degenerate key refused below. */
export function nodeHasMlDsa65() {
  if (mlDsaSupport === undefined) {
    try {
      const k = createPublicKey({ key: Buffer.concat([MLDSA65_SPKI, Buffer.alloc(MLDSA65_PUBLIC_KEY_BYTES, 1)]), format: 'der', type: 'spki' });
      mlDsaSupport = k.asymmetricKeyType === 'ml-dsa-65';
    } catch { mlDsaSupport = false; }
  }
  return mlDsaSupport;
}
// The composite key of rule section 2, whose Ed25519 component meets section 5 and whose ML-DSA-65
// component is not degenerate: that key is rho (32 bytes) then t1 (1920 bytes), and with t1 all
// zero, z = 0 and h = 0 give a signature on any message computable from the key alone. That one
// encoding is refused; it is not a strength test (rule section 5: other t1 values admit the same).
function wellFormedCompositeKey(hex) {
  if (!isHex(hex, 2 * (8 + MLDSA65_PUBLIC_KEY_BYTES + 32))) return false;
  const parts = splitComposite(Buffer.from(hex, 'hex'), MLDSA65_PUBLIC_KEY_BYTES, 32);
  return parts !== null && parts[0].subarray(32).some((b) => b !== 0) && wellFormedKey(parts[1].toString('hex'));
}
function compositeSigOk(pubHex, msg, sigHex) {
  if (!wellFormedCompositeKey(pubHex) || !isHex(sigHex, 2 * (8 + MLDSA65_SIGNATURE_BYTES + 64))) return false;
  const key = splitComposite(Buffer.from(pubHex, 'hex'), MLDSA65_PUBLIC_KEY_BYTES, 32);
  const sig = splitComposite(Buffer.from(sigHex, 'hex'), MLDSA65_SIGNATURE_BYTES, 64);
  if (!key || !sig) return false;
  try {
    // Pure ML-DSA-65 with the empty context (the node:crypto default): both components must verify.
    const mlDsaKey = createPublicKey({ key: Buffer.concat([MLDSA65_SPKI, key[0]]), format: 'der', type: 'spki' });
    if (!cryptoVerify(null, u8(msg), mlDsaKey, sig[0])) return false;
  } catch { return false; }
  return sigOk(key[1].toString('hex'), msg, sig[1].toString('hex'));
}

const SUITES = {
  [S1]: { keyOk: wellFormedKey, sigOk, available: () => true },
  [S2]: { keyOk: wellFormedCompositeKey, sigOk: compositeSigOk, available: nodeHasMlDsa65 },
};

// No member of a signed body (a receipt, the checkpoint) is an object or an array. A nested value
// would be canonicalized by key order, where implementations have differed (UTF-16 code units in
// JavaScript, bytes in Go), and no member of the format holds one.
const flatMembers = (o) => Object.values(o).every((v) => v === null || typeof v !== 'object');

// VERIFICATION_RULE.md section 3: the exact type of each signed member. request_id may be a
// string, a safe integer or null. The receipt timestamp's grammar is checked with the chain.
const isString = (v) => typeof v === 'string';
const isHexOrEmpty = (v) => v === '' || isHex(v, 64);
const RECEIPT_TYPES = {
  receipt_id: isString, receipt_version: (v) => v === '1.0', algorithm: isString, timestamp: isString,
  request_id: (v) => v === null || typeof v === 'string' || Number.isSafeInteger(v),
  method: isString, tool_name: isString, decision: (v) => v === 'PERMITTED' || v === 'DENIED',
  reason: isString, policy_reference: isString, arguments_hash: isHexOrEmpty, previous_receipt_hash: isHexOrEmpty,
  gateway_id: isString, public_key: isString, signature: isString,
};
const CHECKPOINT_TYPES = {
  algorithm: isString, gateway_id: isString, generated_at: isValidTimestamp, head_leaf_hash: (v) => isHex(v, 64),
  leaf_count: (v) => Number.isSafeInteger(v), merkle_root: (v) => isHex(v, 64), signature: isString,
};
const typedMembers = (o, types) => Object.entries(types).every(([k, ok]) => ok(o[k]));
// The envelope's members, checked at step 4 only, so a bundle of a format version this verifier
// does not implement still gets UNSUPPORTED_PROFILE: these twelve, and of the optional ones only the
// three the published Python emitter writes, each of the type it writes. None is signed or read.
const ENVELOPE_FIELDS = [
  'schema_version', 'bundle_id', 'algorithm', 'generated_at', 'gateway_id', 'public_key', 'policy_reference',
  'receipts', 'merkle_root', 'merkle_proofs', 'checkpoint', 'offline_capable',
];
const objectOrNull = (v) => v === null || (typeof v === 'object' && !Array.isArray(v));
const ENVELOPE_OPTIONAL = { roughtime_attestations: Array.isArray, batch_metadata: objectOrNull, identity_metadata: objectOrNull };
const envelopeMembersOk = (env) =>
  ENVELOPE_FIELDS.every((k) => Object.prototype.hasOwnProperty.call(env, k))
  && Object.keys(env).every((k) => ENVELOPE_FIELDS.includes(k)
    || (Object.prototype.hasOwnProperty.call(ENVELOPE_OPTIONAL, k) && ENVELOPE_OPTIONAL[k](env[k])));

const structuralOk = (env, suite) => {
  const receipts = Array.isArray(env.receipts) ? env.receipts : [];
  const proofs = Array.isArray(env.merkle_proofs) ? env.merkle_proofs : [];
  return suite.keyOk(env.public_key) && envelopeMembersOk(env)
    && receipts.length > 0 && proofs.length === receipts.length
    && receipts.every((r) => hasExactKeys(r, RECEIPT_FIELDS) && flatMembers(r) && typedMembers(r, RECEIPT_TYPES));
};

/**
 * Verify a parsed bundle under VERIFICATION_RULE.md. `opts.allow` is the allow-list (default
 * legacy-ok). Returns { verdict, reason?, note?, issuerVerified, pinned, suiteClass, keyTrust,
 * timeEvidence, continuity, steps:{name,ok}[] }. A repeated member name cannot be seen in a parsed
 * value: use verifySepBundleText when the bytes are available.
 */
// A caller's allow-list must be an array of strings. A string would pass `includes` by substring
// ('ML-DSA-65+Ed25519-SHA256-JCS'.includes('Ed25519-SHA256-JCS') is true), so it is a usage error.
function suiteList(v, name) {
  if (!Array.isArray(v) || !v.every((s) => typeof s === 'string')) {
    throw new TypeError(`verifySepBundle: opts.${name} must be an array of suite identifier strings`);
  }
  return v;
}

export function verifySepBundle(bundle, expectedPublicKey, opts = {}) {
  const allow = suiteList(opts.allow ?? ALLOW_LISTS['legacy-ok'], 'allow');
  // Only an omitted pin (undefined) means "no pin". Any other value, null included, is a pin and is
  // judged at step 1, as in src/sep/verify.ts and aga-verify, so a caller's failed key lookup can
  // never turn into an integrity-only check.
  const pinned = expectedPublicKey !== undefined;
  const env = isObject(bundle) ? bundle : {};
  const alg = env.algorithm;
  const fv = env.schema_version;
  // A string and an own member only. An object as the key would be turned into a string, and one
  // that cannot be (no toString or valueOf) would throw here, before any step; an array would read
  // as its text; "constructor" or "toString" would read Object.prototype.
  const suiteClass = typeof alg === 'string' && Object.prototype.hasOwnProperty.call(SUITE_CLASS, alg) ? SUITE_CLASS[alg] : null;
  const decided = (verdict, reason, step, note) => ({
    verdict, ...(reason ? { reason } : {}), ...(note ? { note } : {}), issuerVerified: false, pinned, suiteClass,
    keyTrust: 'none', timeEvidence: 'signer-clock', continuity: 'not-applicable', steps: [{ name: step, ok: false }],
  });

  // Step 1: malformed input is FAILED before anything else is read.
  if (!isWellFormedSuiteId(alg)) return decided('FAILED', 'malformed', 'suite_identifier', 'the envelope suite identifier is absent or malformed');
  if (!isWellFormedFormatVersion(fv)) return decided('FAILED', 'malformed', 'format_version', 'schema_version is absent or malformed');
  const suite = Object.prototype.hasOwnProperty.call(SUITES, alg) && SUITES[alg].available() ? SUITES[alg] : null;
  if (suite && pinned && !suite.keyOk(expectedPublicKey)) {
    // A well-formed key of another registered suite is not malformed: the relying party pinned a key
    // of a suite the bundle is not signed under, a policy failure (exit 4).
    const pinSuite = Object.keys(SUITES).find((s) => s !== alg && SUITES[s].keyOk(expectedPublicKey));
    return { ...(pinSuite !== undefined
      ? decided('FAILED', 'policy', 'gateway_key_match', `the pin is a public key of suite '${pinSuite}', not of the bundle's suite '${alg}'`)
      : decided('FAILED', 'malformed', 'gateway_key_match', `the pin is invalid: not a well-formed public key of suite '${alg}'`)),
      steps: [{ name: 'structural', ok: structuralOk(env, suite) }, { name: 'gateway_key_match', ok: false }] };
  }
  // Step 2: a well-formed suite or format version this verifier does not implement.
  if (!suite) {
    return decided('UNSUPPORTED_PROFILE', undefined, 'suite_support', alg === S2
      ? `this Node.js runtime has no ML-DSA in node:crypto; suite '${alg}' needs Node.js 24.6.0 or later`
      : `this verifier does not implement suite '${alg}'`);
  }
  if (!FORMAT_VERSIONS.includes(fv)) return decided('UNSUPPORTED_PROFILE', undefined, 'format_version_support', `this verifier does not implement format version '${fv}'`);
  // Step 3: the relying party's allow-list.
  if (!allow.includes(alg)) return decided('FAILED', 'policy', 'allow_list', `suite '${alg}' is not in the allow-list`);

  // Step 4. Robust contract (D6): a malformed/hostile bundle (depth bomb, type confusion, missing
  // structure, non-string where string expected) yields a FAILED verdict, NEVER a thrown
  // exception / crash / stack overflow.
  const steps = [];
  const add = (name, ok) => { steps.push({ name, ok }); return ok; };
  try {
    const receipts = Array.isArray(env.receipts) ? env.receipts : [];
    const proofs = Array.isArray(env.merkle_proofs) ? env.merkle_proofs : [];
    const pub = env.public_key;
    const cp = env.checkpoint;

    // §6.1 structural floor, incl. STRICT receipt schema (exactly the 15 canonical fields;
    // rejects extra/unknown keys and "__proto__" injection on every signed receipt). [D1]
    add('structural', structuralOk(env, suite));
    add('proof_shape', proofs.length > 0 && proofs.every(hasProofShape));
    // One suite: every suite member in the input equals the envelope's.
    add('one_suite', receipts.length > 0 && receipts.every((r) => r?.algorithm === alg) && isObject(cp) && cp.algorithm === alg);

    // §6.2 receipt signatures (against the bundle key; provenance handled in §6.6)
    add('receipt_signatures', receipts.length > 0 && receipts.every((r) => suite.sigOk(pub, canon(strip(r, 'signature')), r.signature)));

    // §6.3 chain + ordering: canonical timestamps (T1): must match the exact .sssZ UTC form with
    // in-range calendar fields (pure integer arithmetic, NO native date parser), and be
    // non-decreasing. [D3]
    const leaves = receipts.map(leaf);
    let chain = receipts.length > 0;
    let prevTs = null;
    for (let i = 0; i < receipts.length; i++) {
      const expectPrev = i === 0 ? '' : leaves[i - 1];
      // Compared as it is: the first receipt's value is the empty string, and null, false or 0 is not.
      if (receipts[i].previous_receipt_hash !== expectPrev) chain = false;
      // Ordering is enforced cryptographically by the chain linkage above. request_id is the
      // upstream request id (string|number|null), informational, NOT a sequence counter.
      // Canonical timestamps: a ts that fails the regex or calendar-range check is a failure, and
      // because the form is fixed-width zero-padded UTC, ordering is a PLAIN STRING (lexicographic)
      // compare: ts[i] >= ts[i-1], EQUAL allowed. The first receipt only needs to be VALID.
      const ts = receipts[i].timestamp;
      if (!isValidTimestamp(ts)) chain = false;
      else {
        if (prevTs !== null && ts < prevTs) chain = false;
        prevTs = ts;
      }
    }
    add('chain_and_ordering', chain);

    // §6.4 merkle: recompute leaf from content, walk proof, single root, index bijection,
    // and require each proof's OWN claimed merkle_root to equal what it walks to. [D4]
    let root = null, merkle = proofs.length === receipts.length && proofs.length > 0;
    const seen = new Set();
    const tree = canonicalTree(leaves);
    for (let i = 0; i < proofs.length; i++) {
      const p = proofs[i]; seen.add(p?.leaf_index);
      const recomputed = receipts[p?.leaf_index] !== undefined ? leaves[p.leaf_index] : null;
      if (recomputed === null || recomputed !== p.leaf_hash) merkle = false;
      let cur = p?.leaf_hash;
      // directions is UNSIGNED. Require it to be a well-formed array: same length as siblings and every
      // element exactly the literal "left" or "right" (reject "RIGHT", "", 0, null, missing, any other
      // token). Without this, a non-"left" token falls through the ternary to the "right" branch and a
      // rewritten "right"->"RIGHT" still walks to the correct root and VERIFIES on JS/Go while Python
      // FAILS: a cross-stack split. After this guard a malformed directions array FAILS on all six. [C1]
      const sib = Array.isArray(p?.siblings) ? p.siblings : [];
      const dir = Array.isArray(p?.directions) ? p.directions : [];
      if (dir.length !== sib.length || !dir.every((d) => d === 'left' || d === 'right') || !sib.every((s) => isHex(s, 64))) merkle = false;
      // The proof is the canonical proof for its index: its siblings and directions, in order.
      const idx = p?.leaf_index;
      const canonical = Number.isInteger(idx) && idx >= 0 && idx < leaves.length ? tree.proofs[idx] : null;
      if (canonical === null || !sameList(sib, canonical.siblings) || !sameList(dir, canonical.directions)) merkle = false;
      for (let j = 0; j < sib.length; j++) cur = dir[j] === 'left' ? node(sib[j], cur) : node(cur, sib[j]);
      if (p?.merkle_root !== cur) merkle = false;          // the proof's own claimed root must match what it walks to (L-7)
      if (root === null) root = cur; else if (root !== cur) merkle = false;
    }
    if (root !== tree.root) merkle = false;                // the one root is the canonical tree's root
    const bijection = seen.size === receipts.length && [...seen].every((n) => Number.isInteger(n) && n >= 0 && n < receipts.length);
    add('merkle_and_bijection', merkle && bijection);

    // §6.5 mandatory signed checkpoint: STRICT schema (exactly the 7 canonical fields) + the
    // bound algorithm value, then signature + root/count/head binding. [D2]
    let cpOk = false;
    if (hasExactKeys(cp, CHECKPOINT_FIELDS) && flatMembers(cp) && typedMembers(cp, CHECKPOINT_TYPES)) {
      cpOk = cp.algorithm === alg
        && suite.sigOk(pub, canon(strip(cp, 'signature')), cp.signature)
        && root !== null && cp.merkle_root === root
        && cp.leaf_count === receipts.length
        && cp.head_leaf_hash === (leaves.length ? leaves[leaves.length - 1] : '');
    }
    add('signed_checkpoint', cpOk);

    // §6.5b envelope consistency: per-receipt identity + the UNSIGNED envelope must agree with
    // the signed/recomputed values, so nothing outside the signed objects can mislead a consumer
    // that reads the envelope (M-1/M-2/L-3). [D5]
    const cpGatewayId = isObject(cp) ? cp.gateway_id : undefined;
    const cpGeneratedAt = isObject(cp) ? cp.generated_at : undefined;
    add('envelope_consistency',
      receipts.length > 0
      && receipts.every((r) => r.public_key === pub)               // every receipt is signed under the bundle key (L-3)
      && receipts.every((r) => r.gateway_id === env.gateway_id)     // receipts <-> envelope gateway_id
      && cpGatewayId === env.gateway_id                             // checkpoint <-> envelope gateway_id (M-2)
      && cpGeneratedAt === env.generated_at                         // checkpoint <-> envelope generated_at (T6: closes unsigned-envelope generated_at lie)
      && root !== null && env.merkle_root === root);                // envelope merkle_root <-> recomputed (M-1)

    // §6.6 provenance (the pin was checked well-formed in step 1)
    const issuerVerified = pinned && pub === expectedPublicKey;
    if (pinned) add('gateway_key_match', issuerVerified);

    const verdict = steps.every((s) => s.ok) ? 'VERIFIED' : 'FAILED';
    return {
      // The issuer is verified only by a VERIFIED bundle: a matching key on a bundle that fails proves nothing.
      verdict, ...(verdict === 'FAILED' ? { reason: 'verification' } : {}), issuerVerified: verdict === 'VERIFIED' && issuerVerified, pinned, suiteClass,
      keyTrust: verdict === 'VERIFIED' && issuerVerified ? 'pinned' : 'none', timeEvidence: 'signer-clock', continuity: 'not-applicable', steps,
    };
  } catch (e) {
    // The floor refused a number that the structural check had already refused: that is the failure.
    if (e instanceof NumberFloorError && steps.some((s) => s.name === 'structural' && !s.ok)) {
      return { verdict: 'FAILED', reason: 'verification', issuerVerified: false, pinned, suiteClass, keyTrust: 'none',
        timeEvidence: 'signer-clock', continuity: 'not-applicable', steps };
    }
    return { verdict: 'FAILED', reason: 'verification', issuerVerified: false, pinned, suiteClass, keyTrust: 'none',
      timeEvidence: 'signer-clock', continuity: 'not-applicable', steps: [{ name: 'verifier_exception', ok: false }] };
  }
}

/**
 * Unambiguous JSON: rejects any object with two members of the same name (compared after escape
 * decoding), any string or member name holding an unpaired surrogate, and nesting deeper than 1024,
 * then JSON.parse. Mirrors src/sep/strict-json.ts.
 */
export function parseUnambiguousJson(raw) {
  let at = 0;
  const fail = () => { throw new SyntaxError('Invalid or ambiguous JSON'); };
  const NUMBER_OR_LITERAL = /(?:null|true|false|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/y;
  const space = () => { while (at < raw.length && /[\x20\t\r\n]/.test(raw[at])) at++; };
  const string = () => {
    const start = at++;
    while (at < raw.length) {
      const c = raw[at++];
      if (c === '"') {
        const s = JSON.parse(raw.slice(start, at));
        return LONE_SURROGATE.test(s) ? fail() : s;
      }
      if (c === '\\') at++;
    }
    return fail();
  };
  const value = (depth) => {
    if (depth > 1024) fail();
    space(); const c = raw[at];
    if (c === '"') { string(); return; }
    if (c === '{' || c === '[') {
      const object = c === '{', close = object ? '}' : ']';
      const names = new Set(); at++; space();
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
  return JSON.parse(raw);
}

/** Verify a bundle given as text: a repeated member name in any object is FAILED (reason malformed). */
export function verifySepBundleText(raw, expectedPublicKey, opts = {}) {
  let bundle;
  try { bundle = parseUnambiguousJson(raw); }
  catch {
    return { verdict: 'FAILED', reason: 'malformed', note: 'the bundle is not JSON, repeats a member name in some object, or nests too deeply',
      issuerVerified: false, pinned: expectedPublicKey !== undefined, suiteClass: null, keyTrust: 'none',
      timeEvidence: 'signer-clock', continuity: 'not-applicable', steps: [{ name: 'unambiguous_json', ok: false }] };
  }
  return verifySepBundle(bundle, expectedPublicKey, opts);
}

/** Exit code for a result (VERIFICATION_RULE.md section 6). */
export const exitCodeFor = (r) => (r.verdict === 'VERIFIED' ? 0 : r.verdict === 'UNSUPPORTED_PROFILE' ? 3 : r.reason === 'policy' ? 4 : 1);

// CLI, per VERIFICATION_RULE.md section 6. A usage error (no bundle, an unknown option, an option
// without its value, a malformed --allow) is exit 2. Everything on the read/parse/verify path ends
// in a verdict: an unreadable or malformed bundle, and a malformed pin, are FAILED (exit 1), never a
// silent downgrade to an integrity-only check. [D8]
// The command line's arguments. Throws an Error for a usage error (exit 2): --help, -h or --version
// given with any other argument (alone, each prints and exits 0, so exit 0 after a bundle means
// VERIFIED and nothing else); an unknown option, which is any other argument that begins with "-"
// before "--"; an option without its value (no value begins with "-") or given twice; no bundle, or
// a second one. "--" ends the options: an argument after it is a bundle path, even "--version".
export function parseCliArgs(args) {
  let file, pk, allowSpec, help = false, version = false, options = true;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (!options || !a.startsWith('-')) {
      if (file !== undefined) throw new Error('expected one bundle file');
      file = a;
    } else if (a === '--') options = false;
    else if (a === '--help' || a === '-h' || a === '--version') {
      if (args.length !== 1) throw new Error(`${a} stands alone: with a bundle or another option it is a usage error`);
      if (a === '--version') version = true; else help = true;
    } else if (a === '--pubkey' || a === '--allow') {
      const v = args[++i];
      if (v === undefined || v.startsWith('-')) throw new Error(`${a} needs a value`);
      if (a === '--pubkey') { if (pk !== undefined) throw new Error('--pubkey given twice'); pk = v; }
      else { if (allowSpec !== undefined) throw new Error('--allow given twice'); allowSpec = v; }
    } else throw new Error(`unknown option ${a}`);
  }
  if (!help && !version && !file) throw new Error('no bundle given');
  return { file, pk, allowSpec, help, version };
}

// The command line runs only when this file is the script node was told to run: the resolved,
// realpath'd argv[1] equals this module's own path (case-folded on Windows), as aga-verify decides
// it. The previous test, argv[1] ending in "verify-sep.mjs", also fired for an importing script
// whose name ends that way, which then had its stdout taken over and was exited.
const isCliEntry = () => {
  if (typeof process === 'undefined' || !process.argv?.[1]) return false;
  try {
    let self = fileURLToPath(import.meta.url);
    let entry = resolve(process.argv[1]);
    try { self = realpathSync(self); } catch { /* keep the unresolved path */ }
    try { entry = realpathSync(entry); } catch { /* keep the resolved path */ }
    if (process.platform === 'win32') { self = self.toLowerCase(); entry = entry.toLowerCase(); }
    return self === entry;
  } catch { return false; }
};

if (isCliEntry()) {
  const USAGE = 'usage: node verify/verify-sep.mjs <bundle.json> [--pubkey <key>] [--allow legacy-ok|hybrid-only|<suite>[,<suite>]]\n'
    + '       node verify/verify-sep.mjs [--pubkey <key>] [--allow <list>] -- <bundle.json>\n'
    + '       node verify/verify-sep.mjs --help | --version';
  const HELP = `${USAGE}\n\n`
    + '--  ends the options: the next argument is the bundle path even if it begins with "-".\n\n'
    + 'Exit codes (VERIFICATION_RULE.md section 6): 0 VERIFIED; 1 FAILED; 2 usage error (--help, -h or\n'
    + '--version with any other argument is one); 3 UNSUPPORTED_PROFILE; 4 FAILED because the suite is\n'
    + 'not in --allow, or because the pin is a key of another suite than the bundle\'s. --help, -h or\n'
    + '--version alone exits 0.';
  const usage = (msg) => { console.error(`error: ${msg}\n${USAGE}`); process.exit(2); };
  let cli;
  try { cli = parseCliArgs(process.argv.slice(2)); } catch (e) { usage(e.message); }
  if (cli.help) { console.log(HELP); process.exit(0); }
  if (cli.version) { console.log('verify-sep.mjs, the JavaScript reference verifier of aga-receipt-spec; it has no release version of its own'); process.exit(0); }
  const { file, pk, allowSpec } = cli;
  const allow = parseAllowList(allowSpec ?? 'legacy-ok');
  if (allow === null) usage('--allow must be legacy-ok, hybrid-only, or comma-separated suite identifiers');
  // Every FAILED verdict carries the metadata line (VERIFICATION_RULE.md section 6), an unreadable
  // file's too. Bytes that are not UTF-8 fail the reading clause (section 4), whose step is unambiguous_json.
  const noTrust = 'suite class: unknown; key trust: none; time evidence: signer clock; continuity: not applicable';
  let bytes;
  try { bytes = readFileSync(file); } catch (e) {
    console.log(`OVERALL: FAILED (could not read the bundle: ${e.message})`);
    console.log(noTrust);
    process.exit(1);
  }
  let raw;
  try { raw = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); } catch {
    console.log('  FAIL  unambiguous_json');
    console.log('OVERALL: FAILED (the bundle is not UTF-8)');
    console.log(noTrust);
    process.exit(1);
  }
  const r = verifySepBundleText(raw, pk, { allow });
  for (const s of r.steps) console.log(`  ${s.ok ? 'PASS' : 'FAIL'}  ${s.name}`);
  // Suffix reflects the VERDICT: only a VERIFIED bundle gets a provenance/integrity tag; a FAILED
  // bundle prints its reason, never "FAILED (provenance verified)".
  const tail = r.verdict === 'VERIFIED'
    ? (r.pinned
        ? ' (provenance verified; integrity of present receipts, NOT a proof of non-omission)'
        : ' (integrity of present receipts only: NOT provenance and NOT non-omission; pass --pubkey to verify the issuer)')
    : r.note ? ` (${r.reason === 'policy' ? 'policy: ' : ''}${r.note})` : '';
  console.log(`OVERALL: ${r.verdict}${tail}`);
  console.log(`suite class: ${r.suiteClass ?? 'unknown'}; key trust: ${r.keyTrust}; time evidence: signer clock; continuity: not applicable`);
  process.exit(exitCodeFor(r));
}
