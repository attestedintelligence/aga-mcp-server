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
import { createHash } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import {
  signerFromSeed, hybridSignerFromSeeds, leafHash, merkleRoot, merkleProof,
  SEP_RECEIPT_VERSION, ALG_HYBRID, ALG_ED25519,
} from '../../src/sep/index.ts';
import { canonicalize } from '../../src/sep/canonical.ts';
import { encodeComposite, decodeComposite } from '../../src/sep/hybrid.ts';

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
function mapSignatures(bundle, f) {
  const b = clone(bundle);
  for (const r of b.receipts) r.signature = f(r.signature);
  b.checkpoint.signature = f(b.checkpoint.signature);
  return b;
}

const vectors = new Map();
function add(id, body, pin) {
  if (vectors.has(id)) throw new Error(`duplicate vector ${id}`);
  vectors.set(id, { text: typeof body === 'string' ? body : asText(body), pin: pin ?? null });
}

// Controls
const s1 = build(ED);
const one = build(ED, { n: 1 });
add('s1-valid-pinned', s1, ED.publicKeyHex);
add('s1-valid-unpinned', s1, null);
add('s1-schema-1.0', { ...clone(s1), schema_version: '1.0' }, ED.publicKeyHex);
add('s1-one-receipt', one, ED.publicKeyHex);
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
add('pin-not-a-point', s1, 'f'.repeat(64));

// Non-canonical Ed25519
{
  const b = clone(s1);
  b.receipts[0].signature = scalarPlusOrder(b.receipts[0].signature);
  add('ed25519-s-plus-l', b, ED.publicKeyHex);
}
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
add('s2-stripped-mldsa', mapSignatures(s2, (s) => recompose(s, (_mldsa, ed) => encodeComposite(new Uint8Array(0), ed))), HY.publicKeyHex);
add('s2-swapped-components', mapSignatures(s2, (s) => recompose(s, (mldsa, ed) => encodeComposite(ed, mldsa))), HY.publicKeyHex);
{
  const b = clone(build(HY, { n: 1 }));
  const r = b.receipts[0];
  r.algorithm = ALG_ED25519;
  r.public_key = edOfComposite;
  r.signature = edComponent(r.signature);
  const leaf = leafHash(r);
  b.algorithm = ALG_ED25519;
  b.public_key = edOfComposite;
  b.merkle_root = leaf;
  b.merkle_proofs = [merkleProof([leaf], 0)];
  b.checkpoint = {
    ...b.checkpoint, algorithm: ALG_ED25519, head_leaf_hash: leaf, merkle_root: leaf,
    signature: edComponent(b.checkpoint.signature),
  };
  add('s2-relabel-s1-ed-half', b, edOfComposite);
}
add('s2-receipt-labelled-s1', build(HY, { receiptOver: (i) => (i === 0 ? { algorithm: ALG_ED25519 } : {}) }), HY.publicKeyHex);
add('s2-pin-ed-half', s2, edOfComposite);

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
