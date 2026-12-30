// Is the canonical JSON of receipts and checkpoints RFC 8785 (JCS)? For every input below that the RFC has
// a form for, each of the six canonicalizers named below must give the RFC's bytes, or refuse the input
// where the table says so. A refusal limits what can be signed; only other bytes for an input that is
// accepted would be another form. The six do not refuse all that the RFC does: it asks for I-JSON, which
// excludes the 66 Unicode noncharacters (RFC 7493 section 2.1), and they write those as they are.
//
// Two others in the runtime and the verifiers are left out: the one in the Python reference verifier
// (aga-receipt-spec/verify/verify.py), because VERIFICATION_RULE.md does not yet hold that verifier, and
// src/utils/canonical.ts, which writes the internal continuity format and not this one, as its own
// comment says.
//
// The expected forms are the ones the RFC publishes, one written out by hand, those that INPUTS marks as
// not the RFC's and, for every other input, what a second implementation gives, written below from the
// RFC's text. It uses neither JSON.stringify nor the default sort. The JavaScript canonicalizers use both,
// and so does the npm package `canonicalize`, which tests/sep/jcs-rfc8785-conformance.test.ts compares
// with. Each control plants one fault, and the same comparison must find it.
//
// Needs `npm run build` at the root and in independent-verifier/, and go 1.27 or later on PATH.
// Run: node --test fixtures/negative/jcs-check.test.mjs
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, createPublicKey, verify as nodeVerify } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..', '..');

// ---- RFC 8785, written from its text -------------------------------------------------------------

const ESCAPES = { 8: '\\b', 9: '\\t', 10: '\\n', 12: '\\f', 13: '\\r', 34: '\\"', 92: '\\\\' };

/** Section 3.2.2.2, a string. */
function rfcString(s) {
  let out = '"';
  for (const c of s) { // by code point; an unpaired surrogate comes alone
    const code = c.codePointAt(0);
    if (code >= 0xd800 && code <= 0xdfff) throw new Error('unpaired surrogate');
    out += ESCAPES[code] ?? (code < 0x20 ? `\\u${code.toString(16).padStart(4, '0')}` : c);
  }
  return `${out}"`;
}

/** Section 3.2.3, the order of member names: by UTF-16 code unit, a prefix first. */
function byCodeUnit(a, b) {
  let i = 0;
  while (i < a.length && i < b.length && a.charCodeAt(i) === b.charCodeAt(i)) i++;
  return i < a.length && i < b.length ? a.charCodeAt(i) - b.charCodeAt(i) : a.length - b.length;
}

/**
 * Section 3.2.2.3, a number: ECMA-262 Number::toString with its Note 2. Of the decimals that read back
 * as v, one with the fewest digits; of those the closest to v; of two equally close, the even one.
 */
function rfcNumber(v) {
  if (!Number.isFinite(v)) throw new Error('not a JSON number');
  if (v === 0) return '0'; // -0 as well
  if (v < 0) return `-${rfcNumber(-v)}`;
  let whole = v, halvings = 0;
  while (!Number.isInteger(whole)) { whole *= 2; halvings++; } // exact: v = whole / 2^halvings
  for (let q = Math.ceil(Math.log10(v)) + 1; ; q--) { // 10^q is the place of the last digit written
    const over = BigInt(whole) * 10n ** BigInt(Math.max(-q, 0));
    const under = 2n ** BigInt(halvings) * 10n ** BigInt(Math.max(q, 0));
    const s = over / under, rest = over % under; // v / 10^q = s + rest / under
    const down = 2n * rest < under || (2n * rest === under && s % 2n === 0n);
    const digits = (down ? [s, s + 1n] : [s + 1n, s]).find((t) => Number(`${t}e${q}`) === v)?.toString();
    if (digits === undefined) continue;
    const k = digits.length, n = k + q; // ECMA-262's k and n
    if (k <= n && n <= 21) return digits + '0'.repeat(n - k);
    if (0 < n && n <= 21) return `${digits.slice(0, n)}.${digits.slice(n)}`;
    if (-6 < n && n <= 0) return `0.${'0'.repeat(-n)}${digits}`;
    return `${digits[0]}${k > 1 ? `.${digits.slice(1)}` : ''}e${n > 0 ? '+' : '-'}${Math.abs(n - 1)}`;
  }
}

/** The canonical form of a parsed JSON value. */
function rfc8785(v) {
  if (v === null) return 'null';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'string') return rfcString(v);
  if (typeof v === 'number') return rfcNumber(v);
  if (Array.isArray(v)) return `[${v.map((item) => rfc8785(item)).join(',')}]`;
  return `{${Object.keys(v).sort(byCodeUnit).map((name) => `${rfcString(name)}:${rfc8785(v[name])}`).join(',')}}`;
}

// ---- The inputs ----------------------------------------------------------------------------------

// The six canonicalizers. `runtime` is what the gateway signs and hashes with and aga-proxy verify checks
// with. `arguments` makes arguments_hash, which no verifier recomputes. The four others belong to
// aga-verify and to the JavaScript and Go reference verifiers. They refuse every number but a safe
// integer: a receipt and a checkpoint hold no other.
const EMITTER = ['runtime', 'arguments'];
const ALL = [...EMITTER, 'aga-verify', 'js-reference', 'go-reference', 'go-v2'];

// The RFC's examples: [where, who accepts it, the JSON text without its line breaks, its canonical form].
// Section 3.2.3 gives the order of the values; the form here has them in that order.
const PUBLISHED = [
  ['RFC 8785 section 3.2.2', EMITTER,
    String.raw`{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/","literals":[null,true,false]}`,
    String.raw`{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`],
  ['RFC 8785 section 3.2.3', ALL,
    String.raw`{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}`,
    '{"\\r":"Carriage Return","1":"One","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis","\u20ac":"Euro Sign","\u{1f600}":"Emoji: Grinning Face","\ufb33":"Hebrew Letter Dalet With Dagesh"}'],
  ['RFC 8785 appendix E', EMITTER,
    '{"time":"2019-01-28T07:45:10Z","big":"055","val":3.5}',
    '{"big":"055","time":"2019-01-28T07:45:10Z","val":3.5}'],
];
// Its appendix B: the bits of a double and its text; here [the double, its text].
const u64 = new BigUint64Array(1), f64 = new Float64Array(u64.buffer);
const doubleOf = (bits) => { u64[0] = bits; return f64[0]; };
const APPENDIX_B = [...`
  0000000000000000 0                        8000000000000000 0
  0000000000000001 5e-324                   8000000000000001 -5e-324
  7fefffffffffffff 1.7976931348623157e+308  ffefffffffffffff -1.7976931348623157e+308
  4340000000000000 9007199254740992         c340000000000000 -9007199254740992
  4430000000000000 295147905179352830000    44b52d02c7e14af5 9.999999999999997e+22
  44b52d02c7e14af6 1e+23                    44b52d02c7e14af7 1.0000000000000001e+23
  444b1ae4d6e2ef4e 999999999999999700000    444b1ae4d6e2ef4f 999999999999999900000
  444b1ae4d6e2ef50 1e+21                    3eb0c6f7a0b5ed8c 9.999999999999997e-7
  3eb0c6f7a0b5ed8d 0.000001                 41b3de4355555553 333333333.3333332
  41b3de4355555554 333333333.33333325       41b3de4355555555 333333333.3333333
  41b3de4355555556 333333333.3333334        41b3de4355555557 333333333.33333343
  becbf647612f3696 -0.0000033333333333333333  43143ff3c1cb0959 1424953923781206.2
`.matchAll(/(\w{16}) (\S+)/g)].map(([, bits, text]) => [doubleOf(BigInt(`0x${bits}`)), text]);

// Every Unicode character once: all code points but the surrogates. The 66 noncharacters are included,
// though the I-JSON that RFC 8785 section 3.1 asks for excludes them: here, and with two of them in PARTS
// below, the test asks for a form that the RFC does not allow. INPUTS names two more such cases, for
// `arguments` alone.
let everyCharacter = '';
for (let c = 0; c <= 0x10ffff; c++) if (c < 0xd800 || c > 0xdfff) everyCharacter += String.fromCodePoint(c);

// Names of up to two parts. Characters above U+FFFF against U+E000 to U+FFFF separate the order by code
// unit from the orders by code point and by byte; "9", "10" and "2" separate it from the order by value.
const PARTS = ['\u{1f600}', '\u{10000}', '\u{10ffff}', '\uffff', '\ufb33', '\ue000', '\ud7ff', '\u007f', 'a', 'A',
  '9', '10', '2', '"', '\\', '\n', '\0'];
const NAMES = ['', 'toJSON', '__proto__', 'constructor', ...PARTS, ...PARTS.flatMap((a) => PARTS.map((b) => a + b))];

// Integers up to 2^53 - 1 in magnitude, each in several spellings, zero and -0 among them.
const INTEGERS = [...Array(54).keys()].map((i) => 2 ** i - 1).concat([...Array(16).keys()].map((i) => 10 ** i))
  .flatMap((n) => [`${n}`, `-${n}`, `${n}.0`, `-${n}e0`])
  .concat('10e-1', '0.9E+1', '90071992547409910e-1', '9007199254740990.6', '2.0000000000000001', '1e-400');

// Appendix B's doubles, the powers of two from 2^-1074 to 2^1023, the doubles nearest to the powers of ten
// from 10^-323 to 10^308, and the finite ones among 5000 doubles from a fixed sequence of bits.
const DOUBLES = APPENDIX_B.map(([v]) => v);
for (let e = -1074; e < 1024; e++) DOUBLES.push(2 ** e);
for (let e = -323; e < 309; e++) DOUBLES.push(Number(`1e${e}`));
for (let bits = 1n, n = 0; n < 5000; n++) {
  bits = BigInt.asUintN(64, bits * 6364136223846793005n + 1442695040888963407n);
  if (Number.isFinite(doubleOf(bits))) DOUBLES.push(doubleOf(bits));
}

// Objects in objects and in arrays, their names out of order at every level, and arrays whose order must
// stay. The RFC publishes no such example, so the form is written out here, by its section 3.2.3.
const NESTED = ['nested objects', ALL,
  '{ "b": [ { "y": 5, "x": { "h": [], "g": { "j": 7, "i": {} } } }, { "z": 0, "a": [ { "d": 1, "c": "" }, [ { "f": 3, "e": 4 } ], "b", "a" ] } ], "a": { "l": { "n": 9, "m": 10 }, "k": null } }',
  '{"a":{"k":null,"l":{"m":10,"n":9}},"b":[{"x":{"g":{"i":{},"j":7},"h":[]},"y":5},{"a":[{"c":"","d":1},[{"e":4,"f":3}],"b","a"],"z":0}]}'];

const below100 = (inner) => '[{"":'.repeat(50) + inner + '}]'.repeat(50);
// [label, who accepts it, the JSON text, its form if it is published, written out or not the RFC's]. The
// canonicalizers not named must refuse the input.
const INPUTS = [
  ...PUBLISHED,
  NESTED,
  ['the string and the literals of section 3.2.2', ALL, PUBLISHED[0][2].replace(/"numbers":\[[^\]]*\],/, '')],
  ['every character', ALL, `{${rfcString(everyCharacter)}:${rfcString(everyCharacter)}}`],
  ['names', ALL, `{${NAMES.map((name, i) => `${rfcString(name)}:${i}`).join(',')}}`],
  ['integers', ALL, `[${INTEGERS.join(',')}]`],
  ['100 levels below the top', ALL, below100('[]')],
  // Limits: the RFC has a form for each of these.
  ['101 levels below the top', [], below100('[[]]')],
  ['doubles', EMITTER, `[${DOUBLES.map((v) => v.toExponential(20)).join(',')}]`], // 21 digits read back as v
  // Rounded to fewer digits, the largest doubles become infinite. This one stays finite.
  ['a number of 17 digits', EMITTER, '1.0000000000000002'],
  ...['9007199254740992', '-9007199254740993', '0.5', '1e21'].map((text) => [text, EMITTER, text]),
  // Not limits: for these the RFC requires an error. canonicalizeArguments writes the first two
  // kinds as JSON.stringify does; src/sep/canonical.ts says why.
  ['a number beyond the doubles', ['arguments'], '1e400', 'null'],
  ...['\\ud83d', '\\ude00'].flatMap((half) => [
    [`${half} alone in a name`, ['arguments'], `{"${half}":1}`, `{"${half}":1}`],
    [`${half} alone in a string`, [], `"${half}"`]]),
  ['a surrogate pair in the wrong order', [], String.raw`"\ude00\ud83d"`],
  ['a repeated name', [], String.raw`{"a":1,"\u0061":2}`],
  ['a repeated name in a nested object', [], String.raw`[{"b":{"a":1,"\u0061":2}}]`],
];
const FORMS = INPUTS.map(([, accepts, text, form]) => (accepts.length === 0 ? '' : form ?? rfc8785(JSON.parse(text))));

// ---- The canonicalizers --------------------------------------------------------------------------

// Each reads a text with the reader that stands before it (for `arguments`, aga-proxy's) and writes its
// form. They run in copies, in a temporary folder: four are not exported, and the controls change them.
const JS = {
  runtime: ['dist/sep/canonical.js', 'canonicalize', 'dist/sep/strict-json.js'],
  arguments: ['dist/sep/canonical.js', 'canonicalizeArguments', 'dist/proxy/strict-json.js'],
  'aga-verify': ['independent-verifier/dist/aga-verify.mjs', 'canon'],
  'js-reference': ['aga-receipt-spec/verify/verify-sep.mjs', 'canon'],
};
const GO = {
  'go-reference': ['aga-receipt-spec/verify', ['verify.go'], ['verify.go', 'jcs_check_test.go']],
  'go-v2': ['aga-receipt-spec/verify/v2', ['verify-v2.go', 'go.mod', 'go.sum'], ['.']],
};
const GO_TEST = String.raw`package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// One JSON text on each line of in.txt; in out.txt its canonical form, nothing for a refusal,
// "wrote nothing" for an empty form, or "crashed: " and the panic.
func TestJCSCheck(t *testing.T) {
	in, err := os.ReadFile("in.txt")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(in), "\n")
	for i, text := range lines {
		lines[i] = jcsForm(text)
	}
	if err := os.WriteFile("out.txt", []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
}

func jcsForm(text string) (form string) {
	defer func() {
		switch r := recover(); r {
		case nil:
		// The panics with which verify.go and verify-v2.go refuse. Any other is a crash.
		case "canon: input nesting exceeds 100 levels",
			numberFloorPanic("canon: integer literal exceeds Number.MAX_SAFE_INTEGER"),
			numberFloorPanic("canon: number literal is non-finite or unparseable as a float64"),
			numberFloorPanic("canon: number is not a JS-safe integer (out of range or non-finite)"),
			numberFloorPanic("canon: number is not a JS-safe integer (non-integral)"):
			form = ""
		default:
			form = fmt.Sprintf("crashed: %q", fmt.Sprint(r))
		}
	}()
	v, err := parseBundleText([]byte(text))
	if err != nil {
		return ""
	}
	if form = canon(v); form == "" {
		return "wrote nothing"
	}
	return form
}
`;

const work = mkdtempSync(join(tmpdir(), 'aga-jcs-'));
after(() => rmSync(work, { recursive: true, force: true }));

// The messages with which the JavaScript sources refuse a JSON text. Any other error is a crash.
const REFUSALS = [
  'Invalid or ambiguous JSON',
  'canonicalize: input nesting exceeds 100 levels',
  'canon: input nesting exceeds 100 levels',
  'canonicalize: lone surrogate',
  'canonicalize: lone surrogate in a member name',
  'canonicalize: Infinity has no JSON form',
  'canonicalize: -Infinity has no JSON form',
  'canonicalize: number is not a JS-safe integer',
];

/**
 * What canonicalizer `id` gives for each input: the form, '' for a refusal, 'wrote nothing' for an empty
 * form, or 'crashed: ' and the error.
 */
async function outputs(id, edit = (source) => source) {
  const texts = INPUTS.map(([, , text]) => text);
  const dir = mkdtempSync(join(work, 'copy-'));
  if (JS[id]) {
    const [file, write, reader] = JS[id];
    const from = reader ? ` from '${pathToFileURL(join(ROOT, reader))}'` : '';
    const copy = join(dir, 'copy.mjs');
    writeFileSync(copy, `${edit(readFileSync(join(ROOT, file), 'utf8'))}
export { ${write} as jcsWrite };
export { parseUnambiguousJson as jcsRead }${from};\n`);
    const { jcsRead, jcsWrite } = await import(pathToFileURL(copy).href);
    return texts.map((text) => {
      try {
        return jcsWrite(jcsRead(text)) || 'wrote nothing';
      } catch (e) {
        return REFUSALS.includes(e?.message) ? '' : `crashed: ${e}`;
      }
    });
  }
  const [folder, files, args] = GO[id];
  for (const file of files) {
    const source = readFileSync(join(ROOT, folder, file), 'utf8');
    writeFileSync(join(dir, file), file.endsWith('.go') ? edit(source) : source);
  }
  writeFileSync(join(dir, 'jcs_check_test.go'), GO_TEST);
  writeFileSync(join(dir, 'in.txt'), texts.join('\n'));
  const run = spawnSync('go', ['test', '-count=1', ...args], { cwd: dir, encoding: 'utf8' });
  assert.equal(run.status, 0, `go test: ${run.error ?? ''}\n${run.stdout}\n${run.stderr}`);
  // Strict: invalid UTF-8 is an error here, not U+FFFD, and a byte order mark stays.
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(readFileSync(join(dir, 'out.txt'))).split('\n');
}

/** The inputs on which canonicalizer `id` does not do what the table says, each with where it differs. */
function differences(id, got) {
  assert.equal(got.length, INPUTS.length);
  const found = {};
  INPUTS.forEach(([label, accepts], i) => {
    const want = accepts.includes(id) ? FORMS[i] : '';
    if (got[i] === want) return;
    let at = 0;
    while (at < want.length && got[i][at] === want[at]) at++;
    const show = (s) => (s === '' ? 'refused' : /^(?:crashed: |wrote nothing$)/.test(s) ? s : JSON.stringify(s.slice(at, at + 24)));
    found[label] = `at ${at}: ${show(got[i])}, not ${show(want)}`;
  });
  return found;
}

// ---- The checks, each with a control that fails --------------------------------------------------

/** The RFC's published examples that `write` does not reproduce. */
const missed = (write) => [...PUBLISHED.map(([where, , text, form]) => [JSON.parse(text), form, where]), ...APPENDIX_B]
  .filter(([v, form]) => write(v) !== form).map(([, form, where = form]) => where);

test('the second implementation gives what the RFC publishes, and the form written out for nested objects', () => {
  assert.deepEqual(missed(rfc8785), []);
  assert.equal(rfc8785(JSON.parse(NESTED[2])), NESTED[3]);
  for (const v of [NaN, Infinity]) assert.throws(() => rfc8785(v), /not a JSON number/);
});
test('control: a writer that does not sort misses the three examples whose order it keeps', () => {
  assert.deepEqual(missed((v) => JSON.stringify(v)), PUBLISHED.map(([where]) => where));
});

for (const id of ALL) {
  test(`${id}: on every input the bytes the table asks for, and no refusal but the table's`, async () => {
    assert.deepEqual(differences(id, await outputs(id)), {});
  });
}

// [the fault, the canonicalizer, the text replaced in its copy, the replacement, an input that must show it,
// and how: by default with other bytes, neither refused nor empty nor crashed]
const OTHER_BYTES = /^at \d+: "/, CRASH = /^at 0: crashed: /, EMPTY = /^at 0: wrote nothing, not refused$/;
const BY_BYTE = '.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)))';
const WRITE = 'JSON.stringify(';
const CUT = "((v) => JSON.stringify(typeof v === 'number' ? Number(v.toPrecision(16)) : v))(";
const JS_FLOOR = "throw new NumberFloorError('canonicalize: number is not a JS-safe integer')";
const GO_FLOOR = 'panic(numberFloorPanic("canon: number is not a JS-safe integer (non-integral)"))';
const FAULTS = [
  ['names in the order of their bytes', 'runtime', '.sort()', BY_BYTE, 'names'],
  ['an escape in uppercase', 'runtime', WRITE,
    String.raw`((v) => JSON.stringify(v).replace('\\u001f', '\\u001F'))(`, 'every character'],
  ['numbers cut to 16 digits', 'runtime', WRITE, CUT, 'a number of 17 digits'],
  ['numbers cut to 16 digits', 'arguments', WRITE, CUT, 'a number of 17 digits'],
  ['names in the order of their bytes', 'aga-verify', '.sort()', BY_BYTE, 'names'],
  ['only the outermost names sorted', 'js-reference', '.sort()', '.sort(depth === 0 ? undefined : () => 0)',
    'nested objects'],
  ['a crash where it should refuse', 'js-reference', JS_FLOOR, 'null.floor', '0.5', CRASH],
  ['an unknown error where it should refuse', 'js-reference', JS_FLOOR, "throw new Error('canonicalize: other')", '0.5', CRASH],
  ['nothing written where it should refuse', 'js-reference', JS_FLOOR, "return ''", '0.5', EMPTY],
  ['U+2028 written as an escape', 'js-reference', WRITE,
    String.raw`((v) => JSON.stringify(v).replace('\u2028', '\\u2028'))(`, 'every character'],
  ['names in the order of their bytes', 'go-reference',
    'sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })', 'sort.Strings(keys)', 'names'],
  ['integers left as they were spelled', 'go-v2', 'return strconv.FormatInt(i, 10)', 'return lit', 'integers'],
  ['a crash where it should refuse', 'go-v2', GO_FLOOR, '_ = []int{}[int(f)]', '0.5', CRASH],
  ['an unknown panic where it should refuse', 'go-v2', GO_FLOOR, 'panic("canon: other")', '0.5', CRASH],
  ['nothing written where it should refuse', 'go-v2', GO_FLOOR, 'return ""', '0.5', EMPTY],
];
for (const [fault, id, text, replacement, input, shows = OTHER_BYTES] of FAULTS) {
  test(`control: ${id} with ${fault} is caught`, async () => {
    const found = differences(id, await outputs(id, (source) => {
      assert.ok(source.includes(text), `the control is stale: the source of ${id} no longer holds ${text}`);
      return source.replaceAll(text, () => replacement);
    }));
    assert.ok(shows.test(found[input]), `not caught as it should be on "${input}"; differences: ${JSON.stringify(found)}`);
  });
}

/**
 * The valid Ed25519-SHA256-JCS vectors of the corpus on which a signature or a leaf hash is not over the
 * UTF-8 of write(object). The bundles were signed by this repository's code; none of it runs here.
 */
function notSignedOver(write) {
  const { vectors } = JSON.parse(readFileSync(join(HERE, 'corpus.json'), 'utf8'));
  const valid = vectors.filter((v) => Object.values(v.expected).every((cell) => cell === 'VERIFIED/0'))
    .map(({ id }) => [id, JSON.parse(readFileSync(join(HERE, 'vectors', `${id}.json`), 'utf8'))])
    .filter(([, bundle]) => bundle.algorithm === 'Ed25519-SHA256-JCS');
  assert.ok(valid.length >= 18, `${valid.length} valid vectors`);
  return valid.filter(([, bundle]) => {
    const key = createPublicKey({ key: Buffer.from(`302a300506032b6570032100${bundle.public_key}`, 'hex'), format: 'der', type: 'spki' });
    const signed = ({ signature, ...body }) => nodeVerify(null, Buffer.from(write(body), 'utf8'), key, Buffer.from(signature, 'hex'));
    const leaf = (receipt) => createHash('sha256').update(write(receipt), 'utf8').digest('hex');
    return !(bundle.receipts.every(signed) && signed(bundle.checkpoint)
      && bundle.merkle_proofs.every((proof) => proof.leaf_hash === leaf(bundle.receipts[proof.leaf_index])));
  }).map(([id]) => id);
}

test("every valid Ed25519 vector of the corpus is signed and hashed over the RFC's bytes", () => {
  assert.deepEqual(notSignedOver(rfc8785), []);
});
test('control: one character written another way fails the one vector that holds it', () => {
  assert.deepEqual(notSignedOver((v) => rfc8785(v).replaceAll('\u2028', '\\u2028')), ['canon-raw-u2028-valid']);
});
