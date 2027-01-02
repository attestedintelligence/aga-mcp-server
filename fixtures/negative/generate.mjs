/**
 * Negative corpus generator for VERIFICATION_RULE.md. Deterministic: the same source gives the
 * same bytes.
 *
 *   npx tsx fixtures/negative/generate.mjs --out <dir>   write every vector to <dir>
 *   npx tsx fixtures/negative/generate.mjs --check       regenerate and compare with fixtures/negative/vectors
 *
 * Each vector is written as the exact text a verifier reads, so a case that a JSON round trip
 * would erase (a repeated member name) survives. pins.json gives the pin the runner passes with
 * each vector (null for none); vectors.sha256 lists every file. The vector ids are those of
 * corpus.json, which also holds what each verifier was predicted to return and what the rule
 * expects.
 *
 * The keys are public TEST keys and protect nothing:
 *   S1     Ed25519 seed of 32 bytes 0x07 (the seed of aga-receipt-spec/vectors/gen-evidence-bundle-vectors.mjs)
 *   S2     ML-DSA-65 seed of 32 bytes 0x0b and Ed25519 seed of 32 bytes 0x0d (fixtures/cross-stack/generate-v2.mjs)
 *   other  Ed25519 seed of 32 bytes 0x08, for the wrong-pin control
 */
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createHash, createPublicKey, verify as nodeVerify } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import * as ed from '@noble/ed25519';
import {
  signerFromSeed, hybridSignerFromSeeds, leafHash, merkleRoot, merkleProof,
  SEP_RECEIPT_VERSION, ALG_HYBRID, ALG_ED25519, verifySepBundle, verifySepBundleText,
} from '../../src/sep/index.ts';
import { canonicalize } from '../../src/sep/canonical.ts';
import { encodeComposite, decodeComposite, verifyHybrid } from '../../src/sep/hybrid.ts';

const HERE = dirname(fileURLToPath(import.meta.url));
const COMMITTED = join(HERE, 'vectors');
const argv = process.argv.slice(2);
const CHECK = argv.includes('--check');
const outAt = argv.indexOf('--out');
if (CHECK === (outAt !== -1) || (outAt !== -1 && !argv[outAt + 1])) {
  console.error('usage: generate.mjs --out <dir> | --check');
  process.exit(2);
}
const OUT = CHECK ? mkdtempSync(join(tmpdir(), 'aga-negative-')) : resolve(argv[outAt + 1]);
const corpus = JSON.parse(readFileSync(join(HERE, 'corpus.json'), 'utf8'));

const ED = signerFromSeed(new Uint8Array(32).fill(0x07));
const OTHER = signerFromSeed(new Uint8Array(32).fill(0x08));
const HY = hybridSignerFromSeeds(new Uint8Array(32).fill(0x0b), new Uint8Array(32).fill(0x0d));
const GW = 'negative-corpus-gw';
const GENERATED_AT = '2026-12-04T00:00:09.000Z';
const UNKNOWN_SUITE = 'X-Unregistered-SHA256-JCS';
const ORDER_L = (1n << 252n) + 27742317777372353535851937790883648493n;
// The identity point, encoded with y = p + 1 (non-canonical), and the signature R = base point,
// S = 1, which satisfies [S]B = R + [h]A for every message when A is the identity.
const NONCANONICAL_IDENTITY = 'ee' + 'ff'.repeat(30) + '7f';
const IDENTITY_FORGERY = '58' + '66'.repeat(31) + '01' + '00'.repeat(31);

const toHex = (u8) => Buffer.from(u8).toString('hex');
const fromHex = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const clone = (o) => JSON.parse(JSON.stringify(o));
const asText = (o) => JSON.stringify(o) + '\n';
const sha256 = (s) => createHash('sha256').update(s, 'utf8').digest('hex');

function receiptBody(signer, i, prev, alg, over) {
  return {
    receipt_id: `neg-${String(i).padStart(4, '0')}`, receipt_version: SEP_RECEIPT_VERSION, algorithm: alg,
    timestamp: `2026-12-04T00:00:0${i}.000Z`, request_id: `n${i}`, method: 'tools/call',
    tool_name: i % 2 === 0 ? 'measure_integrity' : 'revoke_artifact',
    decision: i % 2 === 0 ? 'PERMITTED' : 'DENIED',
    reason: `negative-corpus-${i}`, policy_reference: '', arguments_hash: '', previous_receipt_hash: prev,
    gateway_id: GW, public_key: signer.publicKeyHex, ...over,
  };
}

/** A self-consistent bundle: every receipt, the chain, the tree and the checkpoint are rebuilt and signed. */
function build(signer, { n = 2, alg = signer.algorithm, receiptOver = () => ({}), cpOver = {} } = {}) {
  let prev = '';
  const receipts = [];
  for (let i = 0; i < n; i++) {
    const body = receiptBody(signer, i, prev, alg, receiptOver(i));
    const receipt = { ...body, signature: signer.sign(canonicalize(body)) };
    receipts.push(receipt);
    prev = leafHash(receipt);
  }
  const leaves = receipts.map((r) => leafHash(r));
  const root = merkleRoot(leaves);
  const cpBody = {
    algorithm: alg, gateway_id: GW, generated_at: GENERATED_AT,
    head_leaf_hash: leaves[leaves.length - 1], leaf_count: n, merkle_root: root, ...cpOver,
  };
  return {
    schema_version: '2.0', bundle_id: 'negative-corpus', algorithm: alg, generated_at: GENERATED_AT,
    gateway_id: GW, public_key: signer.publicKeyHex, policy_reference: '', receipts, merkle_root: root,
    merkle_proofs: leaves.map((_, i) => merkleProof(leaves, i)),
    checkpoint: { ...cpBody, signature: signer.sign(canonicalize(cpBody)) }, offline_capable: true,
  };
}

function replaceOnce(text, from, to) {
  const at = text.indexOf(from);
  if (at === -1 || text.indexOf(from, at + 1) !== -1) throw new Error(`expected exactly one occurrence of ${from}`);
  return text.slice(0, at) + to + text.slice(at + from.length);
}

/** The same Ed25519 signature with its scalar S replaced by S + L (equal modulo the group order). */
function scalarPlusOrder(sigHex) {
  const sig = Buffer.from(sigHex, 'hex');
  if (sig.length !== 64) throw new Error('not an Ed25519 signature');
  let s = 0n;
  for (let i = 31; i >= 0; i--) s = (s << 8n) | BigInt(sig[32 + i]);
  if (s >= ORDER_L) throw new Error('scalar is already non-canonical');
  let t = s + ORDER_L;
  const out = Buffer.from(sig);
  for (let i = 0; i < 32; i++) { out[32 + i] = Number(t & 0xffn); t >>= 8n; }
  if (t !== 0n) throw new Error('S + L does not fit in 32 bytes');
  return out.toString('hex');
}

/** Apply f to the two components of a composite (ML-DSA-65 first, Ed25519 second). */
const recompose = (hex, f) => { const [mldsa, ed] = decodeComposite(fromHex(hex)); return toHex(f(mldsa, ed)); };
const edComponent = (hex) => toHex(decodeComposite(fromHex(hex))[1]);

const vectors = new Map();
// body: a bundle object (written as JSON text), the exact text, or a Buffer of exact bytes (for a
// vector that is not valid UTF-8).
function add(id, body, pin) {
  if (vectors.has(id)) throw new Error(`duplicate vector ${id}`);
  vectors.set(id, { text: typeof body === 'string' || Buffer.isBuffer(body) ? body : asText(body), pin: pin ?? null });
}

// Controls
const s1 = build(ED);
const one = build(ED, { n: 1 });
add('s1-valid-pinned', s1, ED.publicKeyHex);
add('s1-valid-unpinned', s1, null);
add('s1-schema-1.0', { ...clone(s1), schema_version: '1.0' }, ED.publicKeyHex);
add('s1-one-receipt', one, ED.publicKeyHex);
// No receipts: the valid S1 bundle with its receipts and proofs emptied (rule section 3).
add('receipts-empty', { ...clone(s1), receipts: [], merkle_proofs: [] }, ED.publicKeyHex);
add('pin-wrong-key', s1, OTHER.publicKeyHex);

// Proof shape
{
  const b = clone(one);
  const p = b.merkle_proofs[0];
  if (p.siblings.length !== 0 || !Array.isArray(p.directions) || p.directions.length !== 0) throw new Error('one-receipt proof is not empty');
  delete p.directions;
  add('s1-one-receipt-no-directions', b, ED.publicKeyHex);
}

// Suite consistency
add('s1-receipt-labelled-s2', build(ED, { receiptOver: (i) => (i === 0 ? { algorithm: ALG_HYBRID } : {}) }), ED.publicKeyHex);

// Repeated member names (text edits after serialization)
add('dup-receipt-member',
  replaceOnce(asText(s1), '"decision":"PERMITTED"', '"decision":"DENIED","decision":"PERMITTED"'), ED.publicKeyHex);
add('dup-envelope-algorithm',
  replaceOnce(asText(s1), `"bundle_id":"negative-corpus","algorithm":"${ALG_ED25519}"`,
    `"bundle_id":"negative-corpus","algorithm":"${UNKNOWN_SUITE}","algorithm":"${ALG_ED25519}"`), ED.publicKeyHex);

// Pins
const upper = ED.publicKeyHex.toUpperCase();
if (upper === ED.publicKeyHex) throw new Error('the test key has no hex letters');
add('pin-63-hex', s1, ED.publicKeyHex.slice(0, 63));
add('pin-uppercase', s1, upper);
// 64 f characters: y = 2^255 - 1, which is at least p. Named pin-not-a-point in the first run.
add('pin-noncanonical-y', s1, 'f'.repeat(64));

// Non-canonical Ed25519. Receipt 0's signature with S + L. The signature is part of the receipt's leaf,
// so build() hashes the chain and the tree over the changed one, and the S < L check is the only one
// that can refuse the bundle (until 2026-12-05 the signature was changed after the tree was built, so
// the chain and the tree failed as well and a verifier without the check still returned FAILED).
add('ed25519-s-plus-l', onlyStepFails('ed25519-s-plus-l', build(signerChanging(ED, 0, (s) => scalarPlusOrder(s))), 'receipt_signatures'), ED.publicKeyHex);
add('ed25519-noncanonical-identity-forgery',
  build({ algorithm: ALG_ED25519, publicKeyHex: NONCANONICAL_IDENTITY, sign: () => IDENTITY_FORGERY }), null);

// Canonicalization
const DECOMPOSED = 'Café \u{1F600}';
const COMPOSED = 'Café \u{1F600}';
const decomposed = build(ED, { receiptOver: (i) => (i === 0 ? { reason: DECOMPOSED } : {}) });
add('canon-decomposed-valid', decomposed, ED.publicKeyHex);
{
  const b = clone(decomposed);
  b.receipts[0].reason = COMPOSED;
  add('canon-composed-swap', b, ED.publicKeyHex);
}
add('canon-nonascii-member-names',
  build(ED, { receiptOver: (i) => (i === 0 ? { 'ﬁ': 'first by code point', '\u{1F600}': 'first by code unit' } : {}) }),
  ED.publicKeyHex);

// Suites
add('suite-unknown-well-formed', build(ED, { alg: UNKNOWN_SUITE }), ED.publicKeyHex);
add('suite-malformed-space', { ...clone(s1), algorithm: 'Ed25519 SHA256 JCS' }, ED.publicKeyHex);
add('suite-malformed-number', { ...clone(s1), algorithm: 1 }, ED.publicKeyHex);

// Format versions
add('schema-unknown', { ...clone(s1), schema_version: '9.0' }, ED.publicKeyHex);
add('schema-malformed', { ...clone(s1), schema_version: 'two' }, ED.publicKeyHex);
{
  const b = clone(s1);
  delete b.schema_version;
  add('schema-absent', b, ED.publicKeyHex);
}
add('checkpoint-extra-member', build(ED, { cpOver: { surprise: 'extra' } }), ED.publicKeyHex);

// S2
const s2 = build(HY);
const edOfComposite = edComponent(HY.publicKeyHex);
add('s2-valid-pinned', s2, HY.publicKeyHex);
// Receipt 0's composite signature with its ML-DSA-65 component emptied, or with its two components
// swapped. build() hashes the chain, the tree and the checkpoint over it, so only receipt 0's signature
// check can refuse the bundle (until 2026-12-05 every signature was changed after the tree was built,
// so a verifier that accepted either form still failed the chain, the tree and the checkpoint).
add('s2-stripped-mldsa', onlyStepFails('s2-stripped-mldsa',
  build(signerChanging(HY, 0, (s) => recompose(s, (_mldsa, ed) => encodeComposite(new Uint8Array(0), ed)))), 'receipt_signatures'), HY.publicKeyHex);
add('s2-swapped-components', onlyStepFails('s2-swapped-components',
  build(signerChanging(HY, 0, (s) => recompose(s, (mldsa, ed) => encodeComposite(ed, mldsa)))), 'receipt_signatures'), HY.publicKeyHex);
// Stripping: a one-receipt S2 bundle relabelled S1 under the Ed25519 half of the composite key, with
// the Ed25519 half of one S2 signature presented as the S1 signature: the receipt's in the first
// vector, the checkpoint's in the second. The other signed object is signed afresh by that Ed25519 key
// (the public test seed 0x0d), so each vector fails one check.
const ED_HALF = signerFromSeed(new Uint8Array(32).fill(0x0d));
if (ED_HALF.publicKeyHex !== edOfComposite) throw new Error('seed 0x0d does not give the Ed25519 half of the composite key');
function relabelledEdHalf(stripped) {
  const b = clone(build(HY, { n: 1 }));
  const r = b.receipts[0];
  const { signature: hybridReceiptSignature } = r;
  r.algorithm = ALG_ED25519;
  r.public_key = edOfComposite;
  const { signature: _unusedReceipt, ...receiptBody } = r;
  r.signature = stripped === 'receipt' ? edComponent(hybridReceiptSignature) : ED_HALF.sign(canonicalize(receiptBody));
  const leaf = leafHash(r);
  b.algorithm = ALG_ED25519;
  b.public_key = edOfComposite;
  b.merkle_root = leaf;
  b.merkle_proofs = [merkleProof([leaf], 0)];
  const { signature: hybridCheckpointSignature, ...hybridCheckpoint } = b.checkpoint;
  const cpBody = { ...hybridCheckpoint, algorithm: ALG_ED25519, head_leaf_hash: leaf, merkle_root: leaf };
  b.checkpoint = { ...cpBody, signature: stripped === 'checkpoint' ? edComponent(hybridCheckpointSignature) : ED_HALF.sign(canonicalize(cpBody)) };
  return b;
}
add('s2-relabel-s1-ed-half', onlyStepFails('s2-relabel-s1-ed-half', relabelledEdHalf('receipt'), 'receipt_signatures'), edOfComposite);
add('s2-relabel-s1-ed-half-checkpoint', onlyStepFails('s2-relabel-s1-ed-half-checkpoint', relabelledEdHalf('checkpoint'), 'signed_checkpoint'), edOfComposite);
add('s2-receipt-labelled-s1', build(HY, { receiptOver: (i) => (i === 0 ? { algorithm: ALG_ED25519 } : {}) }), HY.publicKeyHex);
add('s2-pin-ed-half', s2, edOfComposite);

// ---------------------------------------------------------------------------------------------------
// Added on 2026-12-04 for the section 8 read of T1.1 and T1.2; corpus.json marks each "added".

// The library's own verdict, as a self-check before anything is written: the only step that fails
// is the one the vector is about. Unpinned, so gateway_key_match does not join in.
function onlyStepFails(id, bundle, step) {
  const r = verifySepBundle(bundle);
  const failing = r.verdict === 'FAILED' ? r.steps.filter((s) => !s.ok).map((s) => s.name) : [`verdict ${r.verdict}`];
  if (failing.length !== 1 || failing[0] !== step) throw new Error(`${id}: expected only ${step} to fail in the library, got ${failing.join(', ')}`);
  return bundle;
}
// The library's text reader must refuse the text before step 1.
function refusedAsText(id, text) {
  const r = verifySepBundleText(text);
  if (r.verdict !== 'FAILED' || r.reason !== 'malformed') throw new Error(`${id}: the library's text reader did not refuse it (${r.verdict})`);
  return text;
}

// A signer that hands signature number `call` (counting from 0: the receipts in order, then the
// checkpoint) and its message to f. build() rebuilds the chain, the tree and the checkpoint over
// what f returns, so the changed signature is the only check that can fail.
function signerChanging(base, call, f) {
  let n = 0;
  return {
    algorithm: base.algorithm, publicKeyHex: base.publicKeyHex,
    sign: (m) => { const s = base.sign(m); return n++ === call ? f(s, m) : s; },
  };
}

// S2 components. One bit of byte 1000 of the ML-DSA-65 signature, or of byte 40 of the Ed25519
// signature (in S), flipped; the other component is untouched. A verifier that skipped either
// component would return VERIFIED on the matching vectors (fixtures/negative/component-control.mjs).
const flipBit = (u8, at) => { const c = Uint8Array.from(u8); c[at] ^= 0x01; return c; };
const wrongMldsa = (hex) => recompose(hex, (mldsa, edSig) => encodeComposite(flipBit(mldsa, 1000), edSig));
const wrongEd = (hex) => recompose(hex, (mldsa, edSig) => encodeComposite(mldsa, flipBit(edSig, 40)));
add('s2-receipt-mldsa-flipped', onlyStepFails('s2-receipt-mldsa-flipped', build(signerChanging(HY, 0, wrongMldsa)), 'receipt_signatures'), HY.publicKeyHex);
add('s2-receipt-ed25519-flipped', onlyStepFails('s2-receipt-ed25519-flipped', build(signerChanging(HY, 0, wrongEd)), 'receipt_signatures'), HY.publicKeyHex);
add('s2-checkpoint-mldsa-flipped', onlyStepFails('s2-checkpoint-mldsa-flipped', build(signerChanging(HY, 2, wrongMldsa)), 'signed_checkpoint'), HY.publicKeyHex);
add('s2-checkpoint-ed25519-flipped', onlyStepFails('s2-checkpoint-ed25519-flipped', build(signerChanging(HY, 2, wrongEd)), 'signed_checkpoint'), HY.publicKeyHex);

// ML-DSA-65's hint (FIPS 204, Algorithm 21, HintBitUnpack) is the last omega + k = 55 + 6 bytes of
// the 3309-byte signature: positions, then each polynomial's cumulative count. A strict decoder
// refuses positions that do not increase within a polynomial and a non-zero byte after the last
// position. A lenient one reads the same hint from either, so its signature bytes are malleable and
// its verifier accepts what a strict one refuses. onlyStepFails shows the library is strict.
const HINT_AT = 3309 - 61, OMEGA = 55, K = 6;
const hintCounts = (s) => Array.from(s.subarray(HINT_AT + OMEGA, HINT_AT + OMEGA + K));
const unsortedHint = (hex) => recompose(hex, (mldsa, edSig) => {
  const s = Uint8Array.from(mldsa);
  const cum = hintCounts(s);
  for (let i = 0, start = 0; i < K; start = cum[i], i++) {
    if (cum[i] - start >= 2) {
      const a = HINT_AT + start;
      [s[a], s[a + 1]] = [s[a + 1], s[a]];
      return encodeComposite(s, edSig);
    }
  }
  throw new Error('no polynomial of this hint has two positions to swap');
});
const paddedHint = (hex) => recompose(hex, (mldsa, edSig) => {
  const s = Uint8Array.from(mldsa);
  if (hintCounts(s)[K - 1] >= OMEGA) throw new Error('this hint has no padding byte');
  s[HINT_AT + OMEGA - 1] = 0x01;
  return encodeComposite(s, edSig);
});
add('s2-mldsa-hint-unsorted', onlyStepFails('s2-mldsa-hint-unsorted', build(signerChanging(HY, 0, unsortedHint)), 'receipt_signatures'), HY.publicKeyHex);
add('s2-mldsa-hint-padding', onlyStepFails('s2-mldsa-hint-padding', build(signerChanging(HY, 0, paddedHint)), 'receipt_signatures'), HY.publicKeyHex);

// Ed25519 in BigInt, only to build signatures whose R carries the point of order 2 (VERIFICATION_RULE.md
// section 2). Twisted Edwards curve -x^2 + y^2 = 1 + d x^2 y^2 over p = 2^255 - 19 (RFC 8032 section 5.1).
const FIELD_P = (1n << 255n) - 19n;
const fmod = (a) => ((a % FIELD_P) + FIELD_P) % FIELD_P;
const fpow = (b, e) => { let r = 1n; let x = fmod(b); for (let k = e; k > 0n; k >>= 1n) { if (k & 1n) r = fmod(r * x); x = fmod(x * x); } return r; };
const finv = (a) => fpow(a, FIELD_P - 2n);
const CURVE_D = fmod(-121665n * finv(121666n));
const BASE = [
  15112221349535400772501151409588531511454012693041857206046113283949847762202n,
  46316835694926478169428394003475163141307993866256225615783033603165251855960n,
];
const onCurve = ([x, y]) => fmod(y * y - x * x - 1n - CURVE_D * x * x * y * y) === 0n;
if (!onCurve(BASE)) throw new Error('the base point constant is not on the curve');
const padd = ([x1, y1], [x2, y2]) => {
  const t = fmod(CURVE_D * x1 * x2 * y1 * y2);
  return [fmod((x1 * y2 + y1 * x2) * finv(1n + t)), fmod((y1 * y2 + x1 * x2) * finv(1n - t))];
};
const pmul = (scalar, point) => {
  let r = [0n, 1n];
  let q = point;
  for (let k = scalar; k > 0n; k >>= 1n) { if (k & 1n) r = padd(r, q); q = padd(q, q); }
  return r;
};
const leInt = (b) => { let v = 0n; for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]); return v; };
const le32 = (value) => { const b = Buffer.alloc(32); let v = value; for (let i = 0; i < 32; i++) { b[i] = Number(v & 0xffn); v >>= 8n; } return b; };
const encodePoint = ([x, y]) => { const b = le32(y); if (x & 1n) b[31] |= 0x80; return b; };
const sha512 = (...parts) => createHash('sha512').update(Buffer.concat(parts)).digest();
const ED25519_SPKI = Buffer.from('302a300506032b6570032100', 'hex');
/** The secret scalar of a seed (RFC 8032 section 5.1.5). */
const secretScalar = (seed) => {
  const head = Buffer.from(sha512(Buffer.from(seed)).subarray(0, 32));
  head[0] &= 248; head[31] &= 127; head[31] |= 64;
  return leInt(head);
};

/**
 * RFC 8032 signing, except that R is r*B plus (0, -1), the point of order 2, and S = r + k*a is
 * computed over that R. Then [S]B - [k]A = r*B, whose encoding is not R, so the check of
 * VERIFICATION_RULE.md section 2 fails it, while [8]([S]B - [k]A - R) = [8](0, -1) = 0, so a
 * cofactored check passes it. Before writing, it checks both: node:crypto must reject the signature
 * and @noble/ed25519, which the library used to verify S2's Ed25519 component, must accept it.
 */
function torsionSignature(seed, publicKeyHex, message) {
  const h = sha512(Buffer.from(seed));
  const a = secretScalar(seed);
  const A = encodePoint(pmul(a, BASE));
  if (A.toString('hex') !== publicKeyHex) throw new Error('torsion: the BigInt arithmetic does not give the public key');
  const M = Buffer.from(message, 'utf8');
  const r = leInt(sha512(h.subarray(32), M)) % ORDER_L;
  const [rx, ry] = pmul(r, BASE);
  const R = encodePoint([fmod(-rx), fmod(-ry)]); // (x, y) + (0, -1) = (-x, -y)
  const k = leInt(sha512(R, A, M)) % ORDER_L;
  const signature = Buffer.concat([R, le32((r + k * a) % ORDER_L)]);
  const key = createPublicKey({ key: Buffer.concat([ED25519_SPKI, A]), format: 'der', type: 'spki' });
  if (nodeVerify(null, M, key, signature)) throw new Error('torsion: node:crypto accepted the signature');
  if (!ed.verify(signature, M, A, { zip215: false })) {
    throw new Error('torsion: @noble/ed25519 rejected the signature, so its verify is not cofactored and the vector shows nothing new');
  }
  return signature.toString('hex');
}
const SEED_S1 = new Uint8Array(32).fill(0x07);    // the seed of ED
const SEED_S2_ED = new Uint8Array(32).fill(0x0d); // the Ed25519 seed of HY
add('s1-ed25519-torsion-r', onlyStepFails('s1-ed25519-torsion-r',
  build(signerChanging(ED, 0, (_s, m) => torsionSignature(SEED_S1, ED.publicKeyHex, m))), 'receipt_signatures'), ED.publicKeyHex);
add('s2-ed25519-torsion-r', onlyStepFails('s2-ed25519-torsion-r',
  build(signerChanging(HY, 0, (s, m) => recompose(s, (mldsa) => encodeComposite(mldsa, fromHex(torsionSignature(SEED_S2_ED, edOfComposite, m)))))),
  'receipt_signatures'), HY.publicKeyHex);

// Reading the text (VERIFICATION_RULE.md section 4, before step 1).
const withEnvelopeMember = (text, member) => replaceOnce(text, '"bundle_id":"negative-corpus",', `"bundle_id":"negative-corpus",${member},`);
const nested = (levels) => '['.repeat(levels) + ']'.repeat(levels);
const repeatDecision = (text) => replaceOnce(text, '"decision":"PERMITTED"', '"decision":"DENIED","decision":"PERMITTED"');
{
  // Receipt 0's reason is U+FFFD when signed; the text writes it as the lone escape \ud800, which
  // Go's encoding/json decodes to U+FFFD again.
  const signed = build(ED, { receiptOver: (i) => (i === 0 ? { reason: '\u{FFFD}' } : {}) });
  const id = 'lone-surrogate-signed-value';
  add(id, refusedAsText(id, replaceOnce(asText(signed), '"reason":"\u{FFFD}"', '"reason":"\\ud800"')), ED.publicKeyHex);
}
// The valid S1 bundle at format version 1.0 with identity_metadata, an optional envelope member that
// nothing signs and no check reads (the Python emitter writes it; envelope-python-optional-members-
// filled-valid verifies with it). A fault placed inside it is the only thing wrong with the bundle.
const withIdentityMetadata = (inner) => replaceOnce(
  asText({ ...clone(s1), schema_version: '1.0', identity_metadata: { placeholder: 0 } }), '"placeholder":0', inner);
{
  // Two member names that are lone surrogates. A reader that let them through (JSON.parse keeps them)
  // or replaced them would find a valid bundle, as the library shows on the parsed object.
  const id = 'lone-surrogate-member-names';
  const text = withIdentityMetadata('"\\ud800":1,"\\udbff":2');
  verifiesInLibrary(id, JSON.parse(text));
  add(id, refusedAsText(id, text), ED.publicKeyHex);
}
{
  // Bytes that are not UTF-8, inside bundle_id: an envelope member that nothing signs and no check
  // reads, so a decoder that replaced them with U+FFFD (or decoded them leniently) would find a valid
  // bundle, as the library shows on the leniently decoded text. Until 2026-12-05 they sat in receipt 0's
  // signed reason, where such a decoder also broke the signature, the chain and the tree.
  const bytes = Buffer.from(asText(s1), 'utf8');
  const needle = Buffer.from('"bundle_id":"negative-corpus', 'utf8');
  const at = bytes.indexOf(needle);
  if (at === -1 || bytes.indexOf(needle, at + 1) !== -1) throw new Error('expected one bundle_id');
  const cut = at + needle.length;
  const inBundleId = (id, inserted) => {
    const out = Buffer.concat([bytes.subarray(0, cut), Buffer.from(inserted), bytes.subarray(cut)]);
    let strict = true;
    try { new TextDecoder('utf-8', { fatal: true }).decode(out); } catch { strict = false; }
    if (strict) throw new Error(`${id}: the bytes are UTF-8 after all`);
    // Decoded with each ill-formed sequence replaced by U+FFFD, the text is a bundle the library's
    // text reader verifies: of the reading clause, only its UTF-8 condition can refuse these bytes.
    verifiesAsText(id, new TextDecoder('utf-8').decode(out));
    return out;
  };
  add('invalid-utf8', inBundleId('invalid-utf8', [0xff]), ED.publicKeyHex);
  // Two byte sequences a lenient decoder turns into a character: a UTF-16 surrogate encoded as if
  // it were a code point (CESU-8 style, ED A0 80 for U+D800) and an overlong encoding of "/"
  // (C0 AF). Neither is UTF-8 (RFC 3629 section 3).
  add('utf8-encoded-surrogate', inBundleId('utf8-encoded-surrogate', [0xed, 0xa0, 0x80]), ED.publicKeyHex);
  add('utf8-overlong', inBundleId('utf8-overlong', [0xc0, 0xaf]), ED.publicKeyHex);
  // What a decoder that reads them as those characters finds. C0 AF read as "/": a valid bundle too.
  // ED A0 80 read as U+D800: an unpaired surrogate, which the reading clause also refuses, so against
  // such a decoder that vector does not test the UTF-8 condition alone (corpus.json says so).
  const around = (s) => bytes.subarray(0, cut).toString('utf8') + s + bytes.subarray(cut).toString('utf8');
  verifiesAsText('utf8-overlong', around('/'));
  refusedAsText('utf8-encoded-surrogate', around('\ud800'));
  // A byte order mark before the text: RFC 8259 section 8.1 lets a parser ignore one, so the rule
  // says whether a verifier does (section 4: it does not).
  add('utf8-bom', Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), bytes]), ED.publicKeyHex);
}
// Nesting. The envelope is level 0 and identity_metadata level 1, so the innermost of k nested arrays
// in one of identity_metadata's members is at level k + 1. At level 1024 the bundle is read and
// verifies; at level 1025 it is refused while reading, and is otherwise the same valid bundle. Until
// 2026-12-05 the arrays sat in an added envelope member, which step 4 refuses, so a reader that refused
// 1024 levels, or accepted 1025, still returned FAILED and differed only in the step it printed.
const nestedTo = (level) => withIdentityMetadata(`"nested":${nested(level - 1)}`);
{
  const text = nestedTo(1024);
  const r = verifySepBundleText(text, ED.publicKeyHex);
  if (r.verdict !== 'VERIFIED') throw new Error(`depth-1024-accepted: the library returned ${r.verdict} (${r.reason})`);
  add('depth-1024-accepted', text, ED.publicKeyHex);
}
{
  const text = nestedTo(1025);
  verifiesInLibrary('depth-1025', JSON.parse(text));
  add('depth-1025', refusedAsText('depth-1025', text), ED.publicKeyHex);
}
const unknownSuite = build(ED, { alg: UNKNOWN_SUITE });
add('suite-unknown-depth-1025',
  refusedAsText('suite-unknown-depth-1025', withEnvelopeMember(asText(unknownSuite), `"nested":${nested(1025)}`)), ED.publicKeyHex);
add('suite-unknown-dup-member', refusedAsText('suite-unknown-dup-member', repeatDecision(asText(unknownSuite))), ED.publicKeyHex);

// Pins. y = 2 is canonical and not of small order, but (y^2 - 1) / (d y^2 + 1) is not a square
// modulo p, so no point has this encoding (checked here by Euler's criterion).
const NOT_ON_CURVE = '02' + '00'.repeat(31);
{
  const x2 = fmod(3n * finv(CURVE_D * 4n + 1n));
  if (fpow(x2, (FIELD_P - 1n) / 2n) !== FIELD_P - 1n) throw new Error('y = 2 is the y of a point after all');
}
add('pin-not-on-curve', s1, NOT_ON_CURVE);
add('pin-not-on-curve-schema-unknown', { ...clone(s1), schema_version: '9.0' }, NOT_ON_CURVE);
add('pin-malformed-schema-unknown', { ...clone(s1), schema_version: '9.0' }, ED.publicKeyHex.slice(0, 63));

// Allow-lists and usage errors: corpus.json gives the options ("args") the runner passes after
// the bundle and the pin.
add('allow-hybrid-only-s1', s1, ED.publicKeyHex);
add('allow-hybrid-only-s2', s2, HY.publicKeyHex);
add('allow-hybrid-only-suite-unknown', unknownSuite, ED.publicKeyHex);
add('allow-hybrid-only-pin-malformed', s1, ED.publicKeyHex.slice(0, 63));
add('allow-hybrid-only-pin-not-on-curve', s1, NOT_ON_CURVE);
add('allow-hybrid-only-dup-member', repeatDecision(asText(s1)), ED.publicKeyHex);
add('usage-allow-post-quantum', s1, ED.publicKeyHex);
add('allow-list-s1', s1, ED.publicKeyHex);
add('allow-list-s2-on-s1', s1, ED.publicKeyHex);
add('allow-legacy-ok-s2', s2, HY.publicKeyHex);
for (const id of ['usage-allow-empty', 'usage-allow-trailing-comma', 'usage-allow-space', 'usage-allow-twice',
  'usage-allow-no-value', 'usage-unknown-option']) add(id, s1, ED.publicKeyHex);

// ---------------------------------------------------------------------------------------------------
// Added on 2026-12-05 with the verifier hardening; corpus.json marks each "added".

// A valid bundle the library itself verifies, pinned, before anything is written.
function verifiesInLibrary(id, bundle) {
  const r = verifySepBundle(bundle, bundle.public_key);
  if (r.verdict !== 'VERIFIED') throw new Error(`${id}: the library returned ${r.verdict} (${r.steps.filter((s) => !s.ok).map((s) => s.name).join(', ')})`);
  return bundle;
}
// The same for text, through the library's text reader (the reading clause, then the steps), pinned.
function verifiesAsText(id, text) {
  const r = verifySepBundleText(text, ED.publicKeyHex);
  if (r.verdict !== 'VERIFIED') throw new Error(`${id}: the library's text reader returned ${r.verdict} (${r.steps.filter((s) => !s.ok).map((s) => s.name).join(', ')})`);
  return text;
}
const withReason = (signer, reason) => build(signer, { receiptOver: (i) => (i === 0 ? { reason } : {}) });

// Strings. RFC 8785 writes a backslash as two, U+2028 and U+2029 as themselves, and U+0008 and
// U+000C as \b and \f. Each bundle is valid, so every verifier must return VERIFIED.
add('canon-backslash-u2028-valid', verifiesInLibrary('canon-backslash-u2028-valid', withReason(ED, 'before \\u2028 after')), ED.publicKeyHex);
add('canon-backslash-u2029-valid', verifiesInLibrary('canon-backslash-u2029-valid', withReason(ED, 'before \\u2029 after')), ED.publicKeyHex);
add('canon-raw-u2028-valid', verifiesInLibrary('canon-raw-u2028-valid', withReason(ED, 'before     after')), ED.publicKeyHex);
add('canon-backspace-formfeed-valid', verifiesInLibrary('canon-backspace-formfeed-valid', withReason(ED, 'before \b \f after')), ED.publicKeyHex);

// Numbers. A two-receipt S1 bundle whose first receipt's request_id is the JSON number `literal`,
// written as that exact text. Every byte string signed or hashed over receipt 0 holds the same
// literal (JavaScript could not hold 2^53 + 1, 1.5 written 1.50, or 1e400 as a value), so a
// verifier that kept the literal would find the bundle consistent. The rule's number floor fails it.
const NUMBER_MARK = '"number-literal-mark"';
function withNumberLiteral(literal) {
  const put = (text) => {
    if (text.split(NUMBER_MARK).length !== 2) throw new Error('expected the mark exactly once');
    return text.replace(NUMBER_MARK, literal);
  };
  let prev = '';
  const receipts = [];
  const leaves = [];
  for (let i = 0; i < 2; i++) {
    const body = receiptBody(ED, i, prev, ALG_ED25519, i === 0 ? { request_id: JSON.parse(NUMBER_MARK) } : {});
    const receipt = { ...body, signature: ED.sign(i === 0 ? put(canonicalize(body)) : canonicalize(body)) };
    receipts.push(receipt);
    prev = sha256(i === 0 ? put(canonicalize(receipt)) : canonicalize(receipt));
    leaves.push(prev);
  }
  const root = merkleRoot(leaves);
  const cpBody = { algorithm: ALG_ED25519, gateway_id: GW, generated_at: GENERATED_AT, head_leaf_hash: leaves[1], leaf_count: 2, merkle_root: root };
  return put(asText({
    schema_version: '2.0', bundle_id: 'negative-corpus', algorithm: ALG_ED25519, generated_at: GENERATED_AT,
    gateway_id: GW, public_key: ED.publicKeyHex, policy_reference: '', receipts, merkle_root: root,
    merkle_proofs: leaves.map((_, i) => merkleProof(leaves, i)),
    checkpoint: { ...cpBody, signature: ED.sign(canonicalize(cpBody)) }, offline_capable: true,
  }));
}
add('num-request-id-2pow53-plus-1', withNumberLiteral('9007199254740993'), ED.publicKeyHex);
add('num-request-id-fraction', withNumberLiteral('1.50'), ED.publicKeyHex);
add('num-request-id-overflow', withNumberLiteral('1e400'), ED.publicKeyHex);
add('num-request-id-safe-integer-valid',
  verifiesInLibrary('num-request-id-safe-integer-valid', build(ED, { receiptOver: (i) => (i === 0 ? { request_id: 2 } : {}) })), ED.publicKeyHex);

// The library returns FAILED (reason verification), whichever step-4 checks fail.
function failsInLibrary(id, bundle, pin = bundle.public_key) {
  const r = verifySepBundle(bundle, pin);
  if (r.verdict !== 'FAILED' || r.reason !== 'verification') throw new Error(`${id}: the library returned ${r.verdict} (${r.reason})`);
  return bundle;
}

// Member types. A member that should be a string read as the empty string when it was null, false,
// 0, another type or missing. Each bundle below is consistent under that reading and must fail.
for (const [id, value] of [['prev-hash-null', null], ['prev-hash-false', false], ['prev-hash-zero', 0], ['prev-hash-true', true]]) {
  add(id, failsInLibrary(id, build(ED, { receiptOver: (i) => (i === 0 ? { previous_receipt_hash: value } : {}) })), ED.publicKeyHex);
}
{
  const b = build(ED, { receiptOver: () => ({ gateway_id: '' }), cpOver: { gateway_id: '' } });
  b.gateway_id = 123;
  add('gateway-id-empty-envelope-number', failsInLibrary('gateway-id-empty-envelope-number', b), ED.publicKeyHex);
}
{
  const b = build(ED, { receiptOver: (i) => ({ gateway_id: i + 1 }), cpOver: { gateway_id: 3 } });
  b.gateway_id = '';
  add('gateway-id-signed-numbers', failsInLibrary('gateway-id-signed-numbers', b), ED.publicKeyHex);
}
{
  const b = build(ED, { cpOver: { generated_at: '' } });
  delete b.generated_at;
  add('generated-at-empty-envelope-absent', failsInLibrary('generated-at-empty-envelope-absent', b), ED.publicKeyHex);
}

// Integers that a 32-bit int cannot hold. Go read 4294967296 as 0 and 4294967297 as 1 there.
{
  const b = clone(s1);
  b.merkle_proofs[0].leaf_index = 4294967296;
  add('leaf-index-2pow32', failsInLibrary('leaf-index-2pow32', b), ED.publicKeyHex);
}
add('leaf-count-2pow32-plus-1', failsInLibrary('leaf-count-2pow32-plus-1', build(ED, { n: 1, cpOver: { leaf_count: 4294967297 } })), ED.publicKeyHex);
// 0.0 is the number 0 after JSON.parse, so every verifier must read it as 0.
add('leaf-index-float-zero-valid', replaceOnce(asText(s1), '"leaf_index":0,', '"leaf_index":0.0,'), ED.publicKeyHex);
// The SIGNED leaf_count written 2e0 is the integer 2 (rule section 3); RFC 8785 writes it 2, so the
// checkpoint signature holds on every stack whichever spelling the text uses.
add('leaf-count-exponent-valid', replaceOnce(asText(s1), '"leaf_count":2,', '"leaf_count":2e0,'), ED.publicKeyHex);

// Trees. A bundle of n receipts whose proofs are crafted(leaves), a siblings and directions list
// per index, and whose root is where those proofs walk. The checkpoint is signed over that root
// with leaf_count n and the true head leaf, and the envelope merkle_root matches, so every check
// but one holds: the proofs are not those of the canonical tree (section 5, an odd node promoted).
const nodeOf = (l, r) => createHash('sha256').update(Buffer.concat([Buffer.from(l, 'hex'), Buffer.from(r, 'hex')])).digest('hex');
function withTree(id, n, crafted) {
  const b = clone(build(ED, { n }));
  const leaves = b.receipts.map((r) => leafHash(r));
  const shapes = crafted(leaves);
  const walk = (i) => shapes[i].siblings.reduce((cur, s, j) => (shapes[i].directions[j] === 'left' ? nodeOf(s, cur) : nodeOf(cur, s)), leaves[i]);
  const root = walk(0);
  for (let i = 0; i < n; i++) if (walk(i) !== root) throw new Error(`${id}: proof ${i} does not walk to the root`);
  if (root === merkleRoot(leaves)) throw new Error(`${id}: the crafted root is the canonical root`);
  b.merkle_root = root;
  b.merkle_proofs = leaves.map((leaf_hash, i) => ({ leaf_hash, leaf_index: i, siblings: shapes[i].siblings, directions: shapes[i].directions, merkle_root: root }));
  const { signature: _unused, ...cpBody } = b.checkpoint;
  cpBody.merkle_root = root;
  b.checkpoint = { ...cpBody, signature: ED.sign(canonicalize(cpBody)) };
  return onlyStepFails(id, b, 'merkle_and_bijection');
}
add('merkle-one-receipt-padded', withTree('merkle-one-receipt-padded', 1, () => [
  { siblings: ['00'.repeat(32)], directions: ['right'] },
]), ED.publicKeyHex);
{
  const hidden = nodeOf(sha256('hidden leaf 2'), sha256('hidden leaf 3'));
  add('merkle-hidden-subtree', withTree('merkle-hidden-subtree', 2, ([l0, l1]) => [
    { siblings: [l1, hidden], directions: ['right', 'right'] },
    { siblings: [l0, hidden], directions: ['left', 'right'] },
  ]), ED.publicKeyHex);
}
add('merkle-duplicated-odd-node', withTree('merkle-duplicated-odd-node', 3, ([l0, l1, l2]) => [
  { siblings: [l1, nodeOf(l2, l2)], directions: ['right', 'right'] },
  { siblings: [l0, nodeOf(l2, l2)], directions: ['left', 'right'] },
  { siblings: [l2, nodeOf(l0, l1)], directions: ['right', 'left'] },
]), ED.publicKeyHex);
add('merkle-reversed-orientation', withTree('merkle-reversed-orientation', 2, ([l0, l1]) => [
  { siblings: [l1], directions: ['left'] },
  { siblings: [l0], directions: ['right'] },
]), ED.publicKeyHex);
{
  const b = clone(s1);
  b.merkle_proofs[0].note = 'not a proof member';
  add('proof-extra-member', failsInLibrary('proof-extra-member', b), ED.publicKeyHex);
}
// A three-receipt bundle built by the emitter, whose third leaf is promoted: the canonical tree.
add('merkle-three-receipts-valid', verifiesInLibrary('merkle-three-receipts-valid', build(ED, { n: 3 })), ED.publicKeyHex);

// Command lines. A tampered S1 bundle (receipt 0's signature with its last hex digit changed, the
// chain and the tree built over it, so the signature check alone refuses it), and the same bundle
// under each argument the rule makes a usage error after a bundle: --help, -h, --version and -V. Two
// command lines printed help or a version and exited 0 on it.
const sigFlipped = onlyStepFails('s1-receipt-signature-flipped',
  build(signerChanging(ED, 0, (s) => s.slice(0, -1) + (s.endsWith('0') ? '1' : '0'))), 'receipt_signatures');
add('s1-receipt-signature-flipped', sigFlipped, ED.publicKeyHex);
for (const id of ['usage-help-after-bundle', 'usage-h-after-bundle', 'usage-version-after-bundle', 'usage-capital-v-after-bundle']) {
  add(id, sigFlipped, ED.publicKeyHex);
}

// Suite identifiers that a plain-object lookup misreads: a well-formed identifier that names a
// member of Object.prototype, an object with no primitive value, and an array.
add('suite-constructor', { ...clone(s1), algorithm: 'constructor' }, ED.publicKeyHex);
add('suite-object-no-primitive', { ...clone(s1), algorithm: { toString: null, valueOf: null } }, ED.publicKeyHex);
add('suite-array', { ...clone(s1), algorithm: [ALG_ED25519] }, ED.publicKeyHex);

// Nested values. A two-receipt S1 bundle whose receipt 0 reason is the object {"ﬁ": 1,
// "\u{1F600}": 2}, signed and hashed over a canonical text whose member order `reorder` gives. UTF-16
// code-unit order (JavaScript's, and RFC 8785's) puts U+1F600 first; code-point or byte order puts
// U+FB01 first. Before, the JavaScript verifiers accepted the first and the Go verifiers the second.
// No member of a signed body may hold an object, so both fail in every verifier.
function withNestedReason(id, reorder) {
  let prev = '';
  const receipts = [];
  const leaves = [];
  for (let i = 0; i < 2; i++) {
    const body = receiptBody(ED, i, prev, ALG_ED25519, i === 0 ? { reason: { 'ﬁ': 1, '\u{1F600}': 2 } } : {});
    const text = (o) => (i === 0 ? reorder(canonicalize(o)) : canonicalize(o));
    const receipt = { ...body, signature: ED.sign(text(body)) };
    receipts.push(receipt);
    prev = sha256(text(receipt));
    leaves.push(prev);
  }
  const root = merkleRoot(leaves);
  const cpBody = { algorithm: ALG_ED25519, gateway_id: GW, generated_at: GENERATED_AT, head_leaf_hash: leaves[1], leaf_count: 2, merkle_root: root };
  return failsInLibrary(id, {
    schema_version: '2.0', bundle_id: 'negative-corpus', algorithm: ALG_ED25519, generated_at: GENERATED_AT,
    gateway_id: GW, public_key: ED.publicKeyHex, policy_reference: '', receipts, merkle_root: root,
    merkle_proofs: leaves.map((_, i) => merkleProof(leaves, i)),
    checkpoint: { ...cpBody, signature: ED.sign(canonicalize(cpBody)) }, offline_capable: true,
  });
}
{
  const utf16Order = '{"\u{1F600}":2,"ﬁ":1}';
  const codePointOrder = '{"ﬁ":1,"\u{1F600}":2}';
  add('nested-reason-utf16-order', withNestedReason('nested-reason-utf16-order', (t) => {
    if (t.split(utf16Order).length !== 2) throw new Error('nested-reason-utf16-order: the canonicalizer did not write UTF-16 order');
    return t;
  }), ED.publicKeyHex);
  add('nested-reason-codepoint-order', withNestedReason('nested-reason-codepoint-order', (t) => {
    if (t.split(utf16Order).length !== 2) throw new Error('nested-reason-codepoint-order: the canonicalizer did not write UTF-16 order');
    return t.replace(utf16Order, codePointOrder);
  }), ED.publicKeyHex);
}

// The library's verdict and reason, checked before a vector is written.
function inLibrary(id, bundle, pin, verdict, reason) {
  const r = verifySepBundle(bundle, pin ?? undefined);
  if (r.verdict !== verdict || r.reason !== reason) throw new Error(`${id}: the library returned ${r.verdict} (${r.reason}), not ${verdict} (${reason})`);
  return bundle;
}

// Signed members of the wrong value. Each bundle is signed by the key holder and consistent; the
// rule gives each member one type (VERIFICATION_RULE.md section 3), so each fails at step 4.
{
  const cpBad = build(ED, { cpOver: { generated_at: 'not-a-date' } });
  cpBad.generated_at = 'not-a-date';
  add('cp-generated-at-invalid', failsInLibrary('cp-generated-at-invalid', cpBad), ED.publicKeyHex);
  for (const [id, over] of [
    ['receipt-version-unknown', { receipt_version: '999.0' }],
    ['receipt-version-null', { receipt_version: null }],
    ['decision-unknown', { decision: 'MAYBE' }],
    ['arguments-hash-malformed', { arguments_hash: 'xyz' }],
    ['policy-reference-number', { policy_reference: 7 }],
  ]) {
    add(id, failsInLibrary(id, build(ED, { receiptOver: (i) => (i === 0 ? over : {}) })), ED.publicKeyHex);
  }
  // Control: the empty arguments_hash the emitter writes for a call without arguments, beside the
  // hash it writes for a call with empty arguments.
  add('arguments-hash-empty', verifiesInLibrary('arguments-hash-empty',
    build(ED, { receiptOver: (i) => ({ arguments_hash: i === 0 ? '' : sha256(canonicalize({})) }) })), ED.publicKeyHex);
}

// Envelope members. An unsigned thirteenth member fails at step 4; under a format version this
// verifier does not implement, step 2 decides first.
{
  const extra = clone(s1);
  extra.verified = true;
  add('envelope-extra-member', failsInLibrary('envelope-extra-member', extra), ED.publicKeyHex);
  const future = clone(extra);
  future.schema_version = '9.0';
  add('envelope-extra-member-schema-unknown', inLibrary('envelope-extra-member-schema-unknown', future, ED.publicKeyHex, 'UNSUPPORTED_PROFILE', undefined), ED.publicKeyHex);
  // The published Python emitter (aga-governance 0.3.2, bundle/compose.py) writes three more
  // members after the twelve: roughtime_attestations (default []), batch_metadata and
  // identity_metadata (default null). Its bundles must keep verifying, with those defaults and with
  // values of the same types; a value of another type fails.
  const python = clone(s1);
  python.schema_version = '1.0';
  Object.assign(python, { roughtime_attestations: [], batch_metadata: null, identity_metadata: null });
  add('envelope-python-optional-members-valid', verifiesInLibrary('envelope-python-optional-members-valid', python), ED.publicKeyHex);
  const filled = clone(python);
  Object.assign(filled, { roughtime_attestations: [{ server: 'example' }], batch_metadata: { batch: 1 }, identity_metadata: { identity_method: 'self-signed' } });
  add('envelope-python-optional-members-filled-valid', verifiesInLibrary('envelope-python-optional-members-filled-valid', filled), ED.publicKeyHex);
  const wrongType = clone(python);
  wrongType.roughtime_attestations = 'none';
  add('envelope-optional-member-wrong-type', failsInLibrary('envelope-optional-member-wrong-type', wrongType), ED.publicKeyHex);
}

// A well-formed pin of the other suite: the relying party trusts a key of a suite the bundle is not
// signed under. That is policy (exit 4), not a malformed pin.
add('s1-bundle-s2-pin', inLibrary('s1-bundle-s2-pin', s1, HY.publicKeyHex, 'FAILED', 'policy'), HY.publicKeyHex);
add('s2-bundle-s1-pin', inLibrary('s2-bundle-s1-pin', s2, ED.publicKeyHex, 'FAILED', 'policy'), ED.publicKeyHex);
// s1-bundle-s2-pin's composite key with its ML-DSA length prefix reading 1953 (000007a1) for a key of
// 1952 bytes, the total length unchanged. When the bundle's suite is implemented, step 1 tests a pin
// that is not a key of that suite against every other registered suite's key check, whether or not
// that suite is available in the runtime, so on Node.js 22 as on 24 the length prefixes are what
// refuse it. In js-reference and aga-verify, which take ML-DSA from node:crypto, the S2 vectors that
// kill this check on Node.js 24 are unsupported on 22 (a second reader's review, 2026-12-06, finding 2).
{
  const key = Buffer.from(fromHex(HY.publicKeyHex));
  if (key.readUInt32BE(0) !== 1952) throw new Error('s1-bundle-s2-pin-length-prefix: the composite key does not start with 1952');
  key.writeUInt32BE(1953, 0);
  const pin = key.toString('hex');
  add('s1-bundle-s2-pin-length-prefix', inLibrary('s1-bundle-s2-pin-length-prefix', s1, pin, 'FAILED', 'malformed'), pin);
}

// A degenerate ML-DSA-65 key: rho then t1, with t1 all zero. FIPS 204 Algorithm 8 computes
// w' = A z - c t1 2^d; with t1 = 0, z = 0 and h = 0 give w1 = 0, so c~ = H(mu || w1Encode(0)) is a
// valid signature on any message, computable from the public key alone. ML-DSA-65: c~ is 48 bytes;
// z is 5 x 256 coefficients of 20 bits, each encoded as gamma1 - 0 = 2^19 (bytes 00 00 08 00 80 per
// two coefficients); the hint is omega + k = 61 zero bytes; w1Encode(0) is 6 x 256 x 4 bits of zero.
// The Ed25519 component is a real signature. Before, every verifier read such a key as well-formed.
{
  const shake = (data, n) => createHash('shake256', { outputLength: n }).update(data).digest();
  const mldsaPub = Buffer.concat([Buffer.alloc(32, 0x0b), Buffer.alloc(1920)]);
  const tr = shake(mldsaPub, 64);
  const zZero = Buffer.concat(Array.from({ length: 640 }, () => Buffer.from([0x00, 0x00, 0x08, 0x00, 0x80])));
  const forge = (message) => {
    const mu = shake(Buffer.concat([tr, Buffer.from([0, 0]), Buffer.from(message, 'utf8')]), 64);
    const sig = Buffer.concat([shake(Buffer.concat([mu, Buffer.alloc(768)]), 48), zZero, Buffer.alloc(61)]);
    if (sig.length !== 3309) throw new Error('s2-degenerate-mldsa-key: the forged signature is not 3309 bytes');
    return sig;
  };
  const edPart = signerFromSeed(new Uint8Array(32).fill(0x0d));
  const DEGENERATE = {
    algorithm: ALG_HYBRID,
    publicKeyHex: toHex(encodeComposite(mldsaPub, fromHex(edPart.publicKeyHex))),
    sign: (m) => toHex(encodeComposite(forge(m), fromHex(edPart.sign(m)))),
  };
  const b = build(DEGENERATE);
  // Positive control: the library's own composite primitive, which does not look at the key's form,
  // accepts the forged signatures. If it does not, the vector forges nothing and is not written.
  const { signature, ...body } = b.receipts[0];
  if (!verifyHybrid(DEGENERATE.publicKeyHex, canonicalize(body), signature)) {
    throw new Error('s2-degenerate-mldsa-key: the composite primitive refused the forged signature; the construction is wrong or the library refuses the key');
  }
  add('s2-degenerate-mldsa-key', inLibrary('s2-degenerate-mldsa-key', b, null, 'FAILED', 'verification'), null);
  // The degenerate key as a pin on the valid S1 bundle. A pin's key check does not depend on ML-DSA
  // being available, so on Node.js 22 as on 24 only the degenerate-key check refuses it. In
  // js-reference and aga-verify the S2 vector above is unsupported on 22 (a second reader's review,
  // 2026-12-06, finding 1).
  add('s1-bundle-s2-pin-degenerate',
    inLibrary('s1-bundle-s2-pin-degenerate', s1, DEGENERATE.publicKeyHex, 'FAILED', 'malformed'), DEGENERATE.publicKeyHex);
}

// ---------------------------------------------------------------------------------------------------
// Added on 2026-12-05 by the vector audit, each so that one check alone refuses it (in the library,
// asserted below); corpus.json marks each "added".

// A sixteenth receipt member with an ASCII name, signed: the receipt's member set in every canonical
// order (canon-nonascii-member-names also fails the signature in a verifier that orders by code point).
add('receipt-extra-member', onlyStepFails('receipt-extra-member',
  build(ED, { receiptOver: (i) => (i === 0 ? { surprise: 'extra' } : {}) }), 'structural'), ED.publicKeyHex);
// The chain: a wrong link, a timestamp earlier than the one before it, and a date that does not exist.
// Each receipt is signed and the tree is built over it, so only the chain check can refuse it.
add('chain-previous-hash-wrong', onlyStepFails('chain-previous-hash-wrong',
  build(ED, { receiptOver: (i) => (i === 1 ? { previous_receipt_hash: sha256('not receipt 0') } : {}) }), 'chain_and_ordering'), ED.publicKeyHex);
add('chain-timestamp-decreasing', onlyStepFails('chain-timestamp-decreasing',
  build(ED, { receiptOver: (i) => (i === 1 ? { timestamp: '2026-12-03T23:59:59.000Z' } : {}) }), 'chain_and_ordering'), ED.publicKeyHex);
add('chain-timestamp-invalid', onlyStepFails('chain-timestamp-invalid',
  build(ED, { receiptOver: (i) => (i === 0 ? { timestamp: '2026-02-30T00:00:00.000Z' } : {}) }), 'chain_and_ordering'), ED.publicKeyHex);
// A malformed pin under a format version this verifier does not implement: step 1 decides before
// step 2, so a verifier without the pin's form check returns UNSUPPORTED_PROFILE. pin-uppercase and
// pin-noncanonical-y cannot show that: there such a verifier fails the key match with the same exit.
add('pin-uppercase-schema-unknown',
  inLibrary('pin-uppercase-schema-unknown', { ...clone(s1), schema_version: '9.0' }, upper, 'FAILED', 'malformed'), upper);
add('pin-noncanonical-y-schema-unknown',
  inLibrary('pin-noncanonical-y-schema-unknown', { ...clone(s1), schema_version: '9.0' }, 'f'.repeat(64), 'FAILED', 'malformed'), 'f'.repeat(64));
// Numbers JavaScript holds exactly, 2^53 and 1.5, each written as RFC 8785 writes it: a JavaScript
// verifier reads back the bytes that were signed and hashed, so only the number floor (and the
// request_id type) refuse them, where num-request-id-2pow53-plus-1 and num-request-id-fraction also
// fail its signature check. Checked: the leaf of receipt 0 as JavaScript reads it is receipt 1's link.
for (const [id, literal] of [['num-request-id-2pow53', '9007199254740992'], ['num-request-id-fraction-canonical', '1.5']]) {
  const text = withNumberLiteral(literal);
  const parsed = JSON.parse(text);
  if (leafHash(parsed.receipts[0]) !== parsed.receipts[1].previous_receipt_hash) throw new Error(`${id}: JavaScript does not read back the hashed bytes`);
  failsInLibrary(id, parsed);
  add(id, text, ED.publicKeyHex);
}

// ---------------------------------------------------------------------------------------------------
// Added on 2026-12-05 for the mutation job's survivors: a check the map showed no vector
// exercises gets a vector that only that check refuses. Each is signed and rebuilt wherever the
// changed value is signed, so the library's own verdict names exactly one failing step; the
// identity key's names three, the steps that check a key.

// Envelope consistency (construction 6.5b): one value outside or inside the signed objects disagrees
// with the envelope, everything else is consistent.
{
  const b = build(ED);
  b.merkle_root = sha256('not the root');
  add('env-merkle-root-wrong', onlyStepFails('env-merkle-root-wrong', b, 'envelope_consistency'), ED.publicKeyHex);
}
{
  const b = build(ED);
  b.generated_at = '2026-12-04T00:00:08.000Z';
  add('env-generated-at-wrong', onlyStepFails('env-generated-at-wrong', b, 'envelope_consistency'), ED.publicKeyHex);
}
add('env-receipt-gateway-wrong', onlyStepFails('env-receipt-gateway-wrong',
  build(ED, { receiptOver: (i) => (i === 1 ? { gateway_id: 'another-gw' } : {}) }), 'envelope_consistency'), ED.publicKeyHex);
add('env-checkpoint-gateway-wrong', onlyStepFails('env-checkpoint-gateway-wrong',
  build(ED, { cpOver: { gateway_id: 'another-gw' } }), 'envelope_consistency'), ED.publicKeyHex);
// Receipt 1 names another well-formed key as its public_key but is signed under the bundle key.
add('env-receipt-key-other', onlyStepFails('env-receipt-key-other',
  build(ED, { receiptOver: (i) => (i === 1 ? { public_key: OTHER.publicKeyHex } : {}) }), 'envelope_consistency'), ED.publicKeyHex);

// The signed checkpoint (construction 6.5): a signed root or head that is well-formed but wrong.
add('cp-root-wrong-signed', onlyStepFails('cp-root-wrong-signed',
  build(ED, { cpOver: { merkle_root: sha256('not the root') } }), 'signed_checkpoint'), ED.publicKeyHex);
add('cp-head-wrong-signed', onlyStepFails('cp-head-wrong-signed',
  build(ED, { cpOver: { head_leaf_hash: sha256('not the head') } }), 'signed_checkpoint'), ED.publicKeyHex);

// Timestamps (construction 6.3), one field out of range each. Ordering is a plain string compare, so
// each bad timestamp sorts after the receipt before it (or is receipt 0's and sorts before receipt 1's):
// a verifier without the one check then finds the chain ordered and returns VERIFIED.
for (const [id, i, ts] of [
  ['chain-timestamp-form-space', 0, '2026-12-04 00:00:00.000Z'],
  ['chain-timestamp-month-13', 1, '2026-13-04T00:00:01.000Z'],
  ['chain-timestamp-hour-24', 1, '2026-12-04T24:00:01.000Z'],
  ['chain-timestamp-minute-60', 1, '2026-12-04T00:60:01.000Z'],
  ['chain-timestamp-second-60', 1, '2026-12-04T00:00:60.000Z'],
  ['chain-timestamp-1900-02-29', 0, '1900-02-29T00:00:00.000Z'],
]) {
  add(id, onlyStepFails(id, build(ED, { receiptOver: (k) => (k === i ? { timestamp: ts } : {}) }), 'chain_and_ordering'), ED.publicKeyHex);
}

// Merkle (construction 6.4): a proof that claims a wrong root but walks to the right one, and two proofs
// for the same leaf (each canonical for index 0) in place of one for each receipt.
{
  const b = build(ED);
  b.merkle_proofs[0].merkle_root = sha256('not the root');
  add('merkle-proof-root-wrong', onlyStepFails('merkle-proof-root-wrong', b, 'merkle_and_bijection'), ED.publicKeyHex);
}
{
  const b = build(ED);
  b.merkle_proofs[1] = clone(b.merkle_proofs[0]);
  add('merkle-leaf-index-repeated', onlyStepFails('merkle-leaf-index-repeated', b, 'merkle_and_bijection'), ED.publicKeyHex);
}

// Structure and types (section 3): an envelope without bundle_id, a member no other check reads; a
// signed request_id that is a boolean, which is neither an object nor a number.
{
  const b = build(ED);
  delete b.bundle_id;
  add('envelope-member-missing', onlyStepFails('envelope-member-missing', b, 'structural'), ED.publicKeyHex);
}
add('request-id-boolean', onlyStepFails('request-id-boolean',
  build(ED, { receiptOver: (i) => (i === 0 ? { request_id: true } : {}) }), 'structural'), ED.publicKeyHex);

// Keys (section 5): the canonical encoding of the identity, a key of small order, with the signature
// that verifies for any message under it. Unpinned, so a verifier without the small-order check has
// nothing else to refuse. The forgery is algebra, not a library's answer: with A the identity, the
// equation [S]B = R + [k]A is [1]B = R for every k, and R is B ('5866...66'), S is 1. Whether a
// library accepts it varies: measured 2026-12-05, node:crypto on Node.js 22 accepts it and on 24 and
// 26 refuses it. So the generator does not ask node:crypto (its output would depend on the runtime);
// where the library accepts it, the small-order check is what stands between it and VERIFIED.
{
  const IDENTITY = '01' + '00'.repeat(31);
  const b = build({ algorithm: ALG_ED25519, publicKeyHex: IDENTITY, sign: () => IDENTITY_FORGERY });
  const r = verifySepBundle(b); // unpinned
  if (r.verdict !== 'FAILED') throw new Error(`key-small-order-identity-forgery: the library returned ${r.verdict}`);
  add('key-small-order-identity-forgery', b, null);
  // The same key as a pin, under a format version this verifier does not implement. Step 1 refuses a
  // pin of small order before step 2 reads the version, and no signature is involved, so the
  // small-order check refuses it alone on every runtime. The forgery above cannot show that on Node.js
  // 24 and 26, where node:crypto refuses its signatures by itself.
  add('pin-small-order-schema-unknown',
    inLibrary('pin-small-order-schema-unknown', { ...clone(s1), schema_version: '9.0' }, IDENTITY, 'FAILED', 'malformed'), IDENTITY);
}

// The composite signature (section 2): receipt 0's S2 signature with one byte appended, so the length
// prefixes no longer add up to the length. build() hashes the chain and the tree over it.
add('s2-signature-trailing-byte', onlyStepFails('s2-signature-trailing-byte',
  build(signerChanging(HY, 0, (s) => s + '00')), 'receipt_signatures'), HY.publicKeyHex);

// The signature's encoding (section 3, lowercase hex): receipt 0's signature in uppercase, the same 64
// bytes. Hex decoders take either case, so the lowercase check is the only one that refuses it. The
// signature is part of the receipt's leaf, so build() hashes the chain and the tree over it.
{
  const b = build(signerChanging(ED, 0, (s) => s.toUpperCase()));
  if (b.receipts[0].signature === b.receipts[0].signature.toLowerCase()) throw new Error('sig-uppercase-hex: the signature has no hex letters');
  add('sig-uppercase-hex', onlyStepFails('sig-uppercase-hex', b, 'receipt_signatures'), ED.publicKeyHex);
}

// The proof's leaf hash (construction 6.4): proof 0's leaf_hash in uppercase, the same 32 bytes. The
// walk decodes hex in either case and still reaches the root, so the comparison with the recomputed
// leaf is the only check that refuses it. The proofs are unsigned.
{
  const b = build(ED);
  const upper = b.merkle_proofs[0].leaf_hash.toUpperCase();
  if (upper === b.merkle_proofs[0].leaf_hash) throw new Error('merkle-leaf-hash-uppercase: the leaf hash has no hex letters');
  b.merkle_proofs[0].leaf_hash = upper;
  add('merkle-leaf-hash-uppercase', onlyStepFails('merkle-leaf-hash-uppercase', b, 'merkle_and_bijection'), ED.publicKeyHex);
}

// The composite signature's length prefixes (section 2) at the exact length: receipt 0's S2 signature
// with its ML-DSA-65 length prefix changed from 3309 to 3310 and its length unchanged. A verifier that
// checks the total length but not the prefixes splits it at the fixed offsets and verifies it, which
// s2-signature-trailing-byte, refused by the length check too, cannot show.
{
  const b = build(signerChanging(HY, 0, (s) => {
    if (s.slice(0, 8) !== '00000ced') throw new Error('s2-signature-prefix-wrong: the ML-DSA-65 length prefix is not 3309');
    return '00000cee' + s.slice(8);
  }));
  add('s2-signature-prefix-wrong', onlyStepFails('s2-signature-prefix-wrong', b, 'receipt_signatures'), HY.publicKeyHex);
}

/**
 * A signature whose R is a point of small order, the identity, with S = k*a, a the secret scalar. The equation of SPEC.md
 * section 2 holds, so only the refusal of such an R can fail it. It gives the private key away. node:crypto refuses it
 * from Node.js 24.19.0 and 26.5.0 on, Go's crypto/ed25519 accepts it.
 */
function smallOrderRSignature(seed, publicKeyHex, message) {
  const a = secretScalar(seed);
  const A = pmul(a, BASE);
  if (encodePoint(A).toString('hex') !== publicKeyHex) throw new Error('small-order R: the BigInt arithmetic does not give the public key');
  const R = encodePoint([0n, 1n]);
  const k = leInt(sha512(R, encodePoint(A), Buffer.from(message, 'utf8'))) % ORDER_L;
  const S = (k * a) % ORDER_L;
  if (!encodePoint(pmul(S, BASE)).equals(encodePoint(pmul(k, A)))) throw new Error('small-order R: [S]B - [k]A is not the identity');
  return Buffer.concat([R, le32(S)]).toString('hex');
}
add('s1-ed25519-small-order-r', onlyStepFails('s1-ed25519-small-order-r',
  build(signerChanging(ED, 0, (_s, m) => smallOrderRSignature(SEED_S1, ED.publicKeyHex, m))), 'receipt_signatures'), ED.publicKeyHex);
add('s2-ed25519-small-order-r', onlyStepFails('s2-ed25519-small-order-r',
  build(signerChanging(HY, 0, (s, m) => recompose(s, (mldsa) => encodeComposite(mldsa, fromHex(smallOrderRSignature(SEED_S2_ED, edOfComposite, m)))))),
  'receipt_signatures'), HY.publicKeyHex);

// Every corpus id is generated, and nothing else.
const ids = corpus.vectors.map((v) => v.id);
const missing = ids.filter((id) => !vectors.has(id));
const extra = [...vectors.keys()].filter((id) => !ids.includes(id));
if (missing.length || extra.length) {
  console.error(`corpus.json and the generator disagree: missing ${missing.join(', ') || 'none'}; extra ${extra.join(', ') || 'none'}`);
  process.exit(1);
}

mkdirSync(OUT, { recursive: true });
const pins = {};
const sums = [];
for (const id of ids) {
  const { text, pin } = vectors.get(id);
  writeFileSync(join(OUT, `${id}.json`), text, 'utf8');
  pins[id] = pin;
  sums.push(`${sha256(text)}  ${id}.json`);
}
const pinsText = JSON.stringify(pins, null, 2) + '\n';
writeFileSync(join(OUT, 'pins.json'), pinsText, 'utf8');
sums.push(`${sha256(pinsText)}  pins.json`);
writeFileSync(join(OUT, 'vectors.sha256'), sums.join('\n') + '\n', 'utf8');

if (CHECK) {
  let bad = !existsSync(COMMITTED);
  const fresh = readdirSync(OUT).sort();
  const kept = bad ? [] : readdirSync(COMMITTED).sort();
  if (!bad && JSON.stringify(fresh) !== JSON.stringify(kept)) { console.error('file lists differ'); bad = true; }
  for (const f of fresh) {
    if (bad) break;
    if (!readFileSync(join(OUT, f)).equals(readFileSync(join(COMMITTED, f)))) { console.error(`differs: ${f}`); bad = true; }
  }
  rmSync(OUT, { recursive: true, force: true });
  if (bad) { console.error('fixtures/negative/vectors differs from a fresh generation'); process.exit(1); }
  console.log(`vectors: ${fresh.length} files equal a fresh generation`);
} else {
  console.log(`wrote ${ids.length} vectors, pins.json and vectors.sha256 to ${OUT}`);
}
