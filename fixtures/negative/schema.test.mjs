// Does the JSON Schema of the format, aga-receipt-spec/schema/evidence-bundle.schema.json, say what SPEC.md
// says? It must pass every bundle here that verifies and refuse every one that must fail, except those that
// UNSEEN names, by what a schema does not see. A bundle is then changed member by member, and the
// schema must refuse exactly the changes that SPEC.md section 3 refuses. Each control plants one
// fault in a copy of the schema, and the same comparison must find it.
//
// The validator is ajv in its strict mode. Needs `npm ci` at the root.
// Run: node --test fixtures/negative/schema.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Ajv2020 } from 'ajv/dist/2020.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..', '..');
const read = (...path) => readFileSync(join(ROOT, ...path), 'utf8');
const SCHEMA = JSON.parse(read('aga-receipt-spec', 'schema', 'evidence-bundle.schema.json'));
const VECTORS = JSON.parse(read('fixtures', 'negative', 'corpus.json')).vectors;

/** The vectors that must fail and pass the schema. */
const UNSEEN = {
  'the pin and the allow-list are not in the bundle': [
    'pin-wrong-key', 'pin-63-hex', 'pin-uppercase', 'pin-noncanonical-y', 'pin-not-on-curve', 's1-bundle-s2-pin',
    's1-bundle-s2-pin-length-prefix', 's1-bundle-s2-pin-degenerate', 's2-bundle-s1-pin', 's2-pin-ed-half',
    'allow-hybrid-only-s1', 'allow-hybrid-only-pin-malformed', 'allow-hybrid-only-pin-not-on-curve', 'allow-list-s2-on-s1',
  ],
  'the text: its encoding, a member written twice, an unpaired surrogate, the depth': [
    'dup-receipt-member', 'dup-envelope-algorithm', 'allow-hybrid-only-dup-member', 'lone-surrogate-signed-value',
    'lone-surrogate-member-names', 'invalid-utf8', 'utf8-encoded-surrogate', 'utf8-overlong', 'depth-1025',
  ],
  'one member compared with another': [
    's1-receipt-labelled-s2', 's2-receipt-labelled-s1', 's2-relabel-s1-ed-half', 's2-relabel-s1-ed-half-checkpoint',
    'env-merkle-root-wrong', 'env-generated-at-wrong', 'env-receipt-gateway-wrong', 'env-checkpoint-gateway-wrong',
    'env-receipt-key-other', 'leaf-index-2pow32', 'leaf-count-2pow32-plus-1', 'merkle-leaf-index-repeated',
    'chain-timestamp-decreasing',
  ],
  'a hash': [
    'chain-previous-hash-wrong', 'merkle-one-receipt-padded', 'merkle-hidden-subtree', 'merkle-duplicated-odd-node',
    'merkle-reversed-orientation', 'merkle-proof-root-wrong', 'cp-root-wrong-signed', 'cp-head-wrong-signed',
  ],
  'a signature': [
    's1-receipt-signature-flipped', 'canon-composed-swap', 'ed25519-s-plus-l', 's1-ed25519-torsion-r', 's2-ed25519-torsion-r',
    's2-receipt-mldsa-flipped', 's2-receipt-ed25519-flipped', 's2-checkpoint-mldsa-flipped',
    's2-checkpoint-ed25519-flipped', 's2-mldsa-hint-unsorted', 's2-mldsa-hint-padding',
    's1-ed25519-small-order-r', 's2-ed25519-small-order-r',
  ],
  'a key that SPEC.md section 5 refuses': [
    'ed25519-noncanonical-identity-forgery', 'key-small-order-identity-forgery', 's2-degenerate-mldsa-key',
  ],
};
/** JSON.parse refuses it: it begins with a byte order mark. */
const NOT_JSON = ['utf8-bom'];

/** The schema as a function. A message of the validator's strict mode is an error. */
function compile(schema) {
  const fail = (message) => { throw new Error(`the validator says: ${message}`); };
  return new Ajv2020({ strict: true, strictTypes: true, strictTuples: true, strictRequired: true, logger: { log: fail, warn: fail, error: fail } }).compile(schema);
}
/** The same with each pattern read as Python reads it, where $ also matches before a last line feed. */
const asPythonReads = (schema) => JSON.parse(JSON.stringify(schema), (name, value) => (name === 'pattern' ? value.replace(/\$$/, '(?=\\n?$)') : value));

const clone = (value) => JSON.parse(JSON.stringify(value));
const bundles = new Map();
const bundle = (id) => {
  if (!bundles.has(id)) bundles.set(id, JSON.parse(read('fixtures', 'negative', 'vectors', `${id}.json`)));
  return bundles.get(id);
};
const S1 = bundle('s1-valid-pinned');
const S2 = bundle('s2-valid-pinned');
const HASH = 'ab'.repeat(32);
const NO_STRING = [null, 0, 1, true, {}, []];
const NO_HASH = [...NO_STRING, '\n', HASH.slice(1), `${HASH}a`, HASH.toUpperCase(), `${HASH.slice(1)}g`, ` ${HASH.slice(1)}`, `${HASH}\n`];
const NO_TIMESTAMP = [...NO_STRING, '', '2026-12-04T00:00:00Z', '2026-12-04T00:00:00.00Z', '2026-12-04T00:00:00.0000Z', '2026-12-04T00:00:00.000z',
  '2026-12-04t00:00:00.000Z', '2026-12-04T00:00:00.000+00:00', '2026-12-04 00:00:00.000Z', '2026-12-04T00:00:00,000Z', '2026-12-04T24:00:00.000Z',
  '2026-12-04T23:60:00.000Z', '2026-12-04T23:59:60.000Z', '2026-12-04T00:00:00.000Z\n', '٢026-12-04T00:00:00.000Z', '12026-12-04T00:00:00.000Z'];
const TIMESTAMPS = ['0000-01-01T00:00:00.000Z', '9999-12-31T23:59:59.999Z', '2028-02-29T12:30:45.678Z'];
const ANY = [null, 0, '', 'x', false, {}, []];
const SUITES = [S1.algorithm, S2.algorithm];
const NO_SUITE = [...NO_STRING, '', 'ed25519-sha256-jcs', 'Ed25519-SHA256-JCS ', 'X-Unregistered-SHA256-JCS'];
const longer = (hex) => [...NO_STRING, '', '\n', hex.slice(2), `${hex}00`, hex.toUpperCase(), `${hex.slice(1)}g`, `${hex}\n`, `${hex.slice(0, 20)}${hex.slice(21)}\n`];
const KEYS = [S1.public_key, S2.public_key];
const NO_KEY = [...longer(S1.public_key), ...longer(S2.public_key), `000007a1${S2.public_key.slice(8)}`, `${S2.public_key.slice(0, 3912)}00000021${S2.public_key.slice(3920)}`];
const SIGNATURES = [S1.receipts[0].signature, S2.receipts[0].signature];
const NO_SIGNATURE = [...longer(SIGNATURES[0]), ...longer(SIGNATURES[1]), `00000cee${SIGNATURES[1].slice(8)}`, `${SIGNATURES[1].slice(0, 6626)}00000041${SIGNATURES[1].slice(6634)}`];
const TEXT = [['', 'x', '\n', 'é'], NO_STRING];

/** For each object of a bundle, its members: the values SPEC.md section 3 takes, and values that it refuses. */
const MEMBERS = {
  envelope: [(b) => b, {
    schema_version: [['1.0', '2.0'], [...NO_STRING, '', '1', '1.1', '3.0', '2.0 ']],
    bundle_id: [ANY, []],
    algorithm: [SUITES, NO_SUITE],
    generated_at: [TIMESTAMPS, NO_TIMESTAMP],
    gateway_id: TEXT,
    public_key: [KEYS, NO_KEY],
    policy_reference: [ANY, []],
    receipts: [[[S1.receipts[0]], S2.receipts], [null, {}, 'x', [], [null], [[]], [S1.checkpoint]]],
    merkle_root: [[HASH], [...NO_HASH, '']],
    merkle_proofs: [[[S1.merkle_proofs[1]]], [null, {}, 'x', [], [null], [S1.receipts[0]]]],
    checkpoint: [[S2.checkpoint], [null, [], 'x', {}, S1.receipts[0]]],
    offline_capable: [ANY, []],
  }],
  receipt: [(b) => b.receipts[1], {
    receipt_id: TEXT,
    receipt_version: [['1.0'], [...NO_STRING, '', '1', '1.1', '2.0']],
    algorithm: [SUITES, NO_SUITE],
    timestamp: [TIMESTAMPS, NO_TIMESTAMP],
    request_id: [['', 'x', null, 0, -1, 9007199254740991, -9007199254740991], [true, false, 1.5, 9007199254740992, -9007199254740992, 1e300, {}, []]],
    method: TEXT,
    tool_name: TEXT,
    decision: [['PERMITTED', 'DENIED'], [...NO_STRING, '', 'permitted', 'ALLOWED', 'DENIED ']],
    reason: TEXT,
    policy_reference: TEXT,
    arguments_hash: [['', HASH], NO_HASH],
    previous_receipt_hash: [[HASH], [...NO_HASH, '']],
    gateway_id: TEXT,
    public_key: [KEYS, NO_KEY],
    signature: [SIGNATURES, NO_SIGNATURE],
  }],
  proof: [(b) => b.merkle_proofs[1], {
    leaf_hash: [[HASH], [...NO_HASH, '']],
    leaf_index: [[0, 1, 7, 9007199254740990], ['0', null, true, -1, 0.5, 9007199254740991, 1e300, [], {}]],
    siblings: [[[], [HASH], [HASH, HASH]], [null, {}, HASH, [''], [null], [HASH, HASH.toUpperCase()]]],
    directions: [[[], ['left'], ['right', 'left']], [null, {}, 'left', [''], ['Left'], ['left', null]]],
    merkle_root: [[HASH], [...NO_HASH, '']],
  }],
  checkpoint: [(b) => b.checkpoint, {
    algorithm: [SUITES, NO_SUITE],
    gateway_id: TEXT,
    generated_at: [TIMESTAMPS, NO_TIMESTAMP],
    head_leaf_hash: [[HASH], [...NO_HASH, '']],
    leaf_count: [[1, 2, 12000, 9007199254740991], ['2', null, true, 0, -1, 1.5, 9007199254740992, 1e300, [], {}]],
    merkle_root: [[HASH], [...NO_HASH, '']],
    signature: [SIGNATURES, NO_SIGNATURE],
  }],
};
const OPTIONAL = {
  roughtime_attestations: [[[], [{ any: 1 }]], [null, {}, 'none', 0, true]],
  batch_metadata: [[null, {}, { any: [] }], [[], '', 0, false]],
  identity_metadata: [[null, {}, { any: [] }], [[], '', 0, false]],
};

/** Everything in which a schema differs from what is written above; or, for a control, the first such thing. */
function differences(schema, onlyFirst = false) {
  const readers = [['', compile(schema)], [', with $ as Python reads it', compile(asPythonReads(schema))]];
  const found = [];
  const compare = (name, value, wanted) => {
    if (onlyFirst && found.length) return;
    for (const [how, passes] of readers) if (passes(value) !== wanted) found.push(`${name}: ${wanted ? 'refused' : 'passed'}${how}`);
  };

  const unseen = new Set(Object.values(UNSEEN).flat());
  for (const { id, expected } of VECTORS) {
    const result = expected.runtime;
    const wanted = result === 'VERIFIED/0' || result === 'USAGE/2' || (result.startsWith('FAILED/') && unseen.delete(id));
    if (NOT_JSON.includes(id)) assert.throws(() => bundle(id), SyntaxError, id);
    else compare(id, bundle(id), wanted);
  }
  for (const id of unseen) found.push(`${id}: named in UNSEEN, and no vector that must fail`);

  const older = JSON.parse(read('fixtures', 'cross-stack', 'vectors.json'));
  const hybrid = JSON.parse(read('fixtures', 'cross-stack', 'vectors-v2.json'));
  const plain = JSON.parse(read('aga-receipt-spec', 'vectors', 'aga_evidence_bundle_vectors.json'));
  for (const set of [older, hybrid]) for (const v of [set.valid_bundle, ...set.valid_variants]) compare(v.desc ?? 'valid_bundle', v.bundle, true);
  for (const [name, v] of Object.entries(plain.bundles)) compare(name, v.bundle ?? v, true);

  for (const base of [S1, S2]) {
    for (const [object, [at, members]] of Object.entries(MEMBERS)) {
      assert.deepEqual(Object.keys(at(base)).sort(), Object.keys(members).sort(), `the members of the ${object}`);
      for (const extra of ['extra', '__proto__', 'Algorithm']) {
        const changed = clone(base);
        Object.defineProperty(at(changed), extra, { value: 'x', enumerable: true });
        compare(`${object}, a further member ${extra}`, changed, false);
      }
      for (const [member, [taken, refused]] of Object.entries(members)) {
        const without = clone(base);
        delete at(without)[member];
        compare(`${object} without ${member}`, without, false);
        for (const [values, wanted] of [[taken, true], [refused, false]]) {
          for (const value of values) {
            const changed = clone(base);
            at(changed)[member] = value;
            compare(`${object}.${member} = ${JSON.stringify(value).slice(0, 60)}`, changed, wanted);
          }
        }
      }
    }
    // The first receipt, and no other, has an empty previous_receipt_hash.
    for (const [value, wanted] of [['', true], ...[HASH, '0'.repeat(64), ...NO_HASH].map((one) => [one, false])]) {
      const changed = clone(base);
      changed.receipts[0].previous_receipt_hash = value;
      compare(`the first receipt's previous_receipt_hash = ${JSON.stringify(value)}`, changed, wanted);
    }
    for (const [member, [taken, refused]] of Object.entries(OPTIONAL)) {
      for (const value of taken) compare(`${member} = ${JSON.stringify(value)}`, { ...base, [member]: value }, true);
      for (const value of refused) compare(`${member} = ${JSON.stringify(value)}`, { ...base, [member]: value }, false);
    }
  }
  for (const value of [null, [], 'x', 1, true]) compare(`a bundle that is ${JSON.stringify(value)}`, value, false);

  // The calendar, by the rule of section 3.3 worked out here: the end of February in each of 10,000 years, and every
  // day of three of them.
  const day = new RegExp(schema.$defs.timestamp.pattern);
  const DAYS = [0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31, 0];
  const two = (n) => String(n).padStart(2, '0');
  let wrong = 0;
  const look = (y, m, d) => {
    const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
    const exists = d >= 1 && d <= DAYS[m] + (m === 2 && leap ? 1 : 0);
    if (day.test(`${String(y).padStart(4, '0')}-${two(m)}-${two(d)}T00:00:00.000Z`) !== exists) wrong++;
  };
  for (let y = 0; y < 10000; y++) for (const d of [28, 29, 30]) look(y, 2, d);
  for (const y of [1900, 2027, 2028]) for (let m = 0; m <= 13; m++) for (let d = 0; d <= 32; d++) look(y, m, d);
  if (wrong) found.push(`timestamps: ${wrong} days differ`);

  return found;
}

test('the schema passes and refuses what SPEC.md does, as far as a schema sees it', () => {
  assert.ok(VECTORS.length > 150);
  assert.deepEqual(differences(SCHEMA), []);
});

test('it names its own address and no other document', () => {
  assert.equal(SCHEMA.$id, 'https://attestedintelligence.com/schema/evidence-bundle.schema.json');
  assert.equal(SCHEMA.$schema, 'https://json-schema.org/draft/2020-12/schema');
  for (const ref of JSON.stringify(SCHEMA).matchAll(/"\$ref":"([^"]*)"/g)) assert.match(ref[1], /^#\/\$defs\/[A-Za-z]+$/);
});

const receipt = (s) => s.$defs.receipt;
const FAULTS = {
  'a further member in the envelope': (s) => { s.additionalProperties = true; },
  'a further member in a receipt': (s) => { delete receipt(s).additionalProperties; },
  'a further member in a proof': (s) => { delete s.$defs.proof.additionalProperties; },
  'a further member in the checkpoint': (s) => { delete s.$defs.checkpoint.additionalProperties; },
  'a receipt without its reason': (s) => { receipt(s).required = receipt(s).required.filter((m) => m !== 'reason'); },
  'an envelope without offline_capable': (s) => { s.required = s.required.filter((m) => m !== 'offline_capable'); },
  'no receipts': (s) => { delete s.properties.receipts.minItems; s.properties.receipts.minContains = 0; },
  'offline_capable only as a boolean': (s) => { s.properties.offline_capable.type = 'boolean'; },
  'a version 3.0': (s) => { s.properties.schema_version.enum.push('3.0'); },
  'only one version': (s) => { s.properties.schema_version.enum.pop(); },
  'a third decision': (s) => { receipt(s).properties.decision.enum.push('ALLOWED'); },
  'a request_id that is no null': (s) => { receipt(s).properties.request_id.anyOf.pop(); },
  'a request_id of 2^53': (s) => { receipt(s).properties.request_id.anyOf[1].maximum += 1; },
  'a request_id with a fraction': (s) => { receipt(s).properties.request_id.anyOf[1].type = 'number'; },
  'an empty arguments_hash refused': (s) => { receipt(s).properties.arguments_hash.$ref = '#/$defs/hash'; },
  'a first receipt with a hash': (s) => { s.properties.receipts.minContains = 0; },
  'a second receipt without a hash': (s) => { delete s.properties.receipts.maxContains; },
  'an empty merkle_root': (s) => { s.properties.merkle_root.$ref = '#/$defs/hashOrEmpty'; },
  'uppercase hex': (s) => { s.$defs.hash.pattern = '^[0-9a-fA-F]{64}$'; },
  'the 30th of February': (s) => { s.$defs.timestamp.pattern = s.$defs.timestamp.pattern.replace('2[0-8]', '2[0-9]|30'); },
  'the 29th of February 1900': (s) => { s.$defs.timestamp.pattern = s.$defs.timestamp.pattern.replace('([02468][048]|[13579][26])00', '[0-9]{2}00'); },
  'a second 60': (s) => { s.$defs.timestamp.pattern = s.$defs.timestamp.pattern.replace(':[0-5][0-9][.]', ':([0-5][0-9]|60)[.]'); },
  'a wrong length prefix in a key': (s) => { s.$defs.publicKey.anyOf[1].pattern = '^[0-9a-f]+$'; },
  'only Ed25519 signatures': (s) => { s.$defs.signature.anyOf.pop(); },
  'a leaf_count of 0': (s) => { s.$defs.checkpoint.properties.leaf_count.minimum = 0; },
  'a leaf_count of 2^53': (s) => { delete s.$defs.checkpoint.properties.leaf_count.maximum; },
  'a leaf_index of 2^53 - 1': (s) => { s.$defs.proof.properties.leaf_index.maximum += 1; },
  'batch_metadata as an array': (s) => { s.properties.batch_metadata.type = ['array', 'null']; },
  'a hash with a line feed, in Python': (s) => { delete s.$defs.hash.maxLength; },
  'a timestamp with a line feed, in Python': (s) => { delete s.$defs.timestamp.maxLength; },
  'a line feed for an empty hash, in Python': (s) => { s.$defs.hashOrEmpty = { type: 'string', pattern: '^([0-9a-f]{64})?$', maxLength: 64 }; },
  'a key with a line feed for a digit, in Python': (s) => { delete s.$defs.publicKey.anyOf[1].not; },
  'a signature with a line feed for a digit, in Python': (s) => { delete s.$defs.signature.anyOf[1].not; },
};

test('control: each planted fault is found', () => {
  for (const [name, plant] of Object.entries(FAULTS)) {
    const changed = clone(SCHEMA);
    plant(changed);
    assert.notDeepEqual(changed, SCHEMA, `${name}: nothing was planted`);
    assert.notEqual(differences(changed, true).length, 0, `${name}: not found`);
  }
});
