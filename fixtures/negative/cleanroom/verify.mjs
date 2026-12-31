#!/usr/bin/env node
/**
 * A verifier for AGA evidence bundles that tests the text of SPEC.md. An AI model wrote it from that
 * text, the inputs of the test vectors and the documentation of Node.js, before it had seen another
 * verifier or an expected result. Where the text is not enough, this program and the vectors differ.
 * One line was corrected afterwards, together with the text: an empty bundle path is a usage error.
 * Node 24, no dependencies. The numbers in the comments are sections of SPEC.md.
 *
 *   node verify.mjs BUNDLE [--pubkey HEX] [--allow LIST]
 *
 * The suite S2 needs ML-DSA-65 in node:crypto (Node 24.6 or later). Under an older Node this
 * program does not implement S2 and answers UNSUPPORTED_PROFILE for it (section 4, step 2).
 */
import { createHash, createPublicKey, verify as libraryVerify } from 'node:crypto';
import { isUtf8 } from 'node:buffer';
import { readFileSync } from 'node:fs';

// ---------------------------------------------------------------------------------------------
// Suites (section 2)

const S1 = 'Ed25519-SHA256-JCS';
const S2 = 'ML-DSA-65+Ed25519-SHA256-JCS';
const SUITE_CLASS = new Map([[S1, 'classical'], [S2, 'hybrid']]);

const isString = (v) => typeof v === 'string';

/** Section 2, last paragraph. */
const isSuiteIdentifier = (v) => isString(v) && /^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$/.test(v);

/** Section 3.1. */
const isFormatVersion = (v) => isString(v) && v.length <= 16 && /^[0-9]+\.[0-9]+$/.test(v);

/** Section 1: lowercase hexadecimal text for exactly this many bytes. */
const isHex = (v, bytes) => isString(v) && v.length === 2 * bytes && /^[0-9a-f]+$/.test(v);

const isAllZero = (hex) => /^0+$/.test(hex);

const littleEndian = (hex) => BigInt('0x' + hex.match(/../g).reverse().join(''));

/** Section 2: the number n as 4 bytes, big-endian, in hex. */
const len32 = (n) => n.toString(16).padStart(8, '0');

/** Splits len32(first) || a || len32(second) || b into [a, b], or gives null for anything else. */
function splitFrames(hex, first, second) {
  if (!isHex(hex, 4 + first + 4 + second)) return null;
  const a = hex.slice(8, 8 + 2 * first);
  const b = hex.slice(8 + 2 * first + 8);
  return hex === len32(first) + a + len32(second) + b ? [a, b] : null;
}

const splitS2Key = (hex) => splitFrames(hex, 1952, 32);
const splitS2Signature = (hex) => splitFrames(hex, 3309, 64);

// ---------------------------------------------------------------------------------------------
// Keys and pins (section 5)

const FIELD_PRIME = 2n ** 255n - 19n;
const GROUP_ORDER = 2n ** 252n + 27742317777372353535851937790883648493n;

const SMALL_ORDER = new Set([
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0000000000000000000000000000000000000000000000000000000000000080',
  '0100000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000080',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
]);

function isS1Key(v) {
  if (!isHex(v, 32) || SMALL_ORDER.has(v)) return false;
  return BigInt.asUintN(255, littleEndian(v)) < FIELD_PRIME; // asUintN(255) clears the highest bit
}

function isS2Key(v) {
  const parts = splitS2Key(v);
  if (parts === null) return false;
  const [mldsa, ed25519] = parts;
  const t1 = mldsa.slice(64); // after rho, 32 bytes
  return !isAllZero(t1) && isS1Key(ed25519);
}

const IS_KEY_OF = new Map([[S1, isS1Key], [S2, isS2Key]]);

// ---------------------------------------------------------------------------------------------
// Signatures (section 2)

// SubjectPublicKeyInfo headers, so that node:crypto takes the raw key bytes.
const ED25519_SPKI = '302a300506032b6570032100';
const MLDSA65_SPKI = '308207b2300b0609608648016503040312038207a100';

const importKey = (header, keyHex) =>
  createPublicKey({ key: Buffer.from(header + keyHex, 'hex'), format: 'der', type: 'spki' });

/** The library's own check. A key or signature that it cannot process makes no valid signature. */
function checkWithLibrary(header, keyHex, message, signatureHex) {
  try {
    return libraryVerify(null, message, importKey(header, keyHex), Buffer.from(signatureHex, 'hex')) === true;
  } catch {
    return false;
  }
}

/**
 * S1, and the Ed25519 half of S2. The library decodes the key as RFC 8032 section 5.1.3 does and
 * compares the encoding of [S]B - [k]A with R byte for byte. The conditions on the form of the
 * key, on R, on S and on an all-zero signature are checked here and are not left to it.
 */
function ed25519Valid(key, message, signature) {
  if (!isS1Key(key)) return false;
  if (!isHex(signature, 64) || isAllZero(signature)) return false;
  if (SMALL_ORDER.has(signature.slice(0, 64))) return false;
  if (littleEndian(signature.slice(64)) >= GROUP_ORDER) return false;
  return checkWithLibrary(ED25519_SPKI, key, message, signature);
}

function signatureValid(suite, key, message, signature) {
  if (suite === S1) return ed25519Valid(key, message, signature);
  const keys = splitS2Key(key);
  const parts = splitS2Signature(signature);
  if (keys === null || parts === null) return false;
  return checkWithLibrary(MLDSA65_SPKI, keys[0], message, parts[0]) // pure ML-DSA, empty context
    && ed25519Valid(keys[1], message, parts[1]);
}

/** Whether this Node has ML-DSA-65, that is, whether this program implements S2. */
function hasMlDsa65() {
  try {
    return importKey(MLDSA65_SPKI, '01'.repeat(1952)).asymmetricKeyType === 'ml-dsa-65';
  } catch {
    return false;
  }
}

const IMPLEMENTED = new Set(hasMlDsa65() ? [S1, S2] : [S1]);

// ---------------------------------------------------------------------------------------------
// Reading the text (section 4)

const MAX_LEVEL = 1024;
const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const ESCAPES = new Map([
  ['"', '"'], ['\\', '\\'], ['/', '/'], ['b', '\b'], ['f', '\f'], ['n', '\n'], ['r', '\r'], ['t', '\t'],
]);

/** Throws unless the bytes are well-formed text. A JSON object becomes a Map, an array an Array. */
function readText(bytes) {
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    throw new Error('byte order mark');
  }
  if (!isUtf8(bytes)) throw new Error('not UTF-8');
  return parseJson(bytes.toString('utf8'));
}

function parseJson(text) {
  let at = 0;

  const refuse = (why) => {
    throw new Error(`${why} at character ${at}`);
  };

  const skipWhitespace = () => {
    while (at < text.length && ' \t\n\r'.includes(text[at])) at += 1;
  };

  const parseString = () => {
    at += 1; // the opening quotation mark
    let value = '';
    let from = at;
    for (;;) {
      if (at >= text.length) refuse('unterminated string');
      const c = text[at];
      if (c === '"') break;
      if (c < ' ') refuse('control character in a string');
      if (c !== '\\') {
        at += 1;
        continue;
      }
      value += text.slice(from, at);
      if (text[at + 1] === 'u') {
        const digits = text.slice(at + 2, at + 6);
        if (!/^[0-9A-Fa-f]{4}$/.test(digits)) refuse('bad escape');
        value += String.fromCharCode(parseInt(digits, 16));
        at += 6;
      } else {
        const plain = ESCAPES.get(text[at + 1]);
        if (plain === undefined) refuse('bad escape');
        value += plain;
        at += 2;
      }
      from = at;
    }
    value += text.slice(from, at);
    at += 1; // the closing quotation mark
    if (!value.isWellFormed()) refuse('unpaired surrogate');
    return value;
  };

  const parseNumber = () => {
    NUMBER.lastIndex = at;
    const match = NUMBER.exec(text);
    if (match === null) refuse('no JSON value');
    at += match[0].length;
    return Number(match[0]); // the double nearest to the text; Infinity when it overflows
  };

  const parseArray = (level) => {
    const elements = [];
    at += 1;
    skipWhitespace();
    if (text[at] === ']') {
      at += 1;
      return elements;
    }
    for (;;) {
      elements.push(parseValue(level + 1));
      skipWhitespace();
      if (text[at] === ']') {
        at += 1;
        return elements;
      }
      if (text[at] !== ',') refuse('comma or bracket expected');
      at += 1;
      skipWhitespace();
    }
  };

  const parseObject = (level) => {
    const members = new Map();
    at += 1;
    skipWhitespace();
    if (text[at] === '}') {
      at += 1;
      return members;
    }
    for (;;) {
      if (text[at] !== '"') refuse('member name expected');
      const name = parseString();
      if (members.has(name)) refuse('duplicate member name');
      skipWhitespace();
      if (text[at] !== ':') refuse('colon expected');
      at += 1;
      skipWhitespace();
      members.set(name, parseValue(level + 1));
      skipWhitespace();
      if (text[at] === '}') {
        at += 1;
        return members;
      }
      if (text[at] !== ',') refuse('comma or brace expected');
      at += 1;
      skipWhitespace();
    }
  };

  const parseValue = (level) => {
    if (level > MAX_LEVEL) refuse('value too deep');
    if (text[at] === '{') return parseObject(level);
    if (text[at] === '[') return parseArray(level);
    if (text[at] === '"') return parseString();
    for (const [word, value] of [['true', true], ['false', false], ['null', null]]) {
      if (text.startsWith(word, at)) {
        at += word.length;
        return value;
      }
    }
    return parseNumber();
  };

  skipWhitespace();
  const value = parseValue(0);
  skipWhitespace();
  if (at !== text.length) refuse('text after the JSON value');
  return value;
}

// ---------------------------------------------------------------------------------------------
// The format (section 3)

const isObject = (v) => v instanceof Map;
const isInteger = (v) => Number.isSafeInteger(v); // false for anything but a number
const isHash = (v) => isHex(v, 32);
const isHashOrEmpty = (v) => v === '' || isHash(v);

/** Section 3.3, last paragraph. */
function isTimestamp(v) {
  if (!isString(v)) return false;
  const match = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})\.[0-9]{3}Z$/.exec(v);
  if (match === null) return false;
  const [year, month, day, hour, minute, second] = match.slice(1).map(Number);
  if (month < 1 || month > 12) return false;
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
  return day >= 1 && day <= days && hour <= 23 && minute <= 59 && second <= 59;
}

const RECEIPT_MEMBERS = new Map([
  ['receipt_id', isString],
  ['receipt_version', (v) => v === '1.0'],
  ['algorithm', isString],
  ['timestamp', isTimestamp],
  ['request_id', (v) => isString(v) || isInteger(v) || v === null],
  ['method', isString],
  ['tool_name', isString],
  ['decision', (v) => v === 'PERMITTED' || v === 'DENIED'],
  ['reason', isString],
  ['policy_reference', isString],
  ['arguments_hash', isHashOrEmpty],
  ['previous_receipt_hash', isHashOrEmpty],
  ['gateway_id', isString],
  ['public_key', isString],
  ['signature', isString],
]);

const PROOF_MEMBERS = new Map([
  ['leaf_hash', isHash],
  ['leaf_index', isInteger],
  ['siblings', (v) => Array.isArray(v) && v.every(isHash)],
  ['directions', (v) => Array.isArray(v) && v.every((d) => d === 'left' || d === 'right')],
  ['merkle_root', isHash],
]);

const CHECKPOINT_MEMBERS = new Map([
  ['algorithm', isString],
  ['gateway_id', isString],
  ['generated_at', isTimestamp],
  ['head_leaf_hash', isHash],
  ['leaf_count', isInteger],
  ['merkle_root', isHash],
  ['signature', isString],
]);

const ENVELOPE_MEMBERS = new Set([
  'schema_version', 'bundle_id', 'algorithm', 'generated_at', 'gateway_id', 'public_key',
  'policy_reference', 'receipts', 'merkle_root', 'merkle_proofs', 'checkpoint', 'offline_capable',
]);

const OPTIONAL_ENVELOPE_MEMBERS = new Map([
  ['roughtime_attestations', (v) => Array.isArray(v)],
  ['batch_metadata', (v) => v === null || isObject(v)],
  ['identity_metadata', (v) => v === null || isObject(v)],
]);

/** An object with exactly these members, each of its type. */
const hasExactly = (v, members) =>
  isObject(v) && v.size === members.size && [...members].every(([name, isType]) => v.has(name) && isType(v.get(name)));

/** Section 3.2. */
const SHORT_ESCAPES = new Map([
  ['\b', '\\b'], ['\t', '\\t'], ['\n', '\\n'], ['\f', '\\f'], ['\r', '\\r'], ['"', '\\"'], ['\\', '\\\\'],
]);

function canonString(s) {
  let out = '';
  for (const c of s) {
    if (SHORT_ESCAPES.has(c)) out += SHORT_ESCAPES.get(c);
    else if (c < ' ') out += '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0');
    else out += c;
  }
  return `"${out}"`;
}

function canonValue(v) {
  if (v === null) return 'null';
  return isString(v) ? canonString(v) : String(v); // String(-0) is "0"; a safe integer has no exponent
}

/** The canonical form as UTF-8 bytes, without the member `leaveOut` if one is named. */
function canon(object, leaveOut) {
  const names = [...object.keys()].filter((name) => name !== leaveOut).sort(); // by UTF-16 code unit
  return Buffer.from(`{${names.map((name) => `${canonString(name)}:${canonValue(object.get(name))}`).join(',')}}`, 'utf8');
}

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

/** Section 3.5: the levels of the tree, the leaves first and the root last. */
function treeLevels(leaves) {
  const levels = [leaves];
  while (levels.at(-1).length > 1) {
    const below = levels.at(-1);
    const level = [];
    for (let i = 0; i < below.length; i += 2) {
      level.push(i + 1 < below.length ? sha256(Buffer.from(below[i] + below[i + 1], 'hex')) : below[i]);
    }
    levels.push(level);
  }
  return levels;
}

/** Section 3.5: the only proof there is for the leaf at this index. */
function proofFor(levels, index) {
  const siblings = [];
  const directions = [];
  let p = index;
  for (const level of levels.slice(0, -1)) {
    if (p % 2 === 1) {
      siblings.push(level[p - 1]);
      directions.push('left');
    } else if (p + 1 < level.length) {
      siblings.push(level[p + 1]);
      directions.push('right');
    }
    p = Math.floor(p / 2);
  }
  return { siblings, directions };
}

const sameList = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

// ---------------------------------------------------------------------------------------------
// Verification (section 4)

const verified = () => ({ verdict: 'VERIFIED' });
const failed = (reason, detail) => ({ verdict: 'FAILED', reason, detail });
const unsupported = (detail) => ({ verdict: 'UNSUPPORTED_PROFILE', detail });

function verifyBundle(bytes, pin, allowList) {
  let envelope;
  try {
    envelope = readText(bytes);
  } catch (error) {
    return failed('malformed', error.message);
  }
  const algorithm = isObject(envelope) ? envelope.get('algorithm') : undefined;
  const schemaVersion = isObject(envelope) ? envelope.get('schema_version') : undefined;
  return { ...applySteps(envelope, algorithm, schemaVersion, pin, allowList), suiteClass: SUITE_CLASS.get(algorithm) };
}

function applySteps(envelope, algorithm, schemaVersion, pin, allowList) {
  // Step 1.
  if (!isSuiteIdentifier(algorithm)) return failed('malformed', 'algorithm');
  if (!isFormatVersion(schemaVersion)) return failed('malformed', 'schema_version');
  if (pin !== null && IMPLEMENTED.has(algorithm) && !IS_KEY_OF.get(algorithm)(pin)) {
    const other = algorithm === S1 ? S2 : S1;
    return IS_KEY_OF.get(other)(pin) ? failed('policy', 'pin of the other suite') : failed('malformed', 'pin');
  }
  // Step 2.
  if (!IMPLEMENTED.has(algorithm)) return unsupported('suite');
  if (schemaVersion !== '1.0' && schemaVersion !== '2.0') return unsupported('schema_version');
  // Step 3.
  if (!allowList.has(algorithm)) return failed('policy', 'suite not in the allow-list');
  // Step 4.
  const check = firstFailingCheck(envelope, pin);
  return check === 0 ? verified() : failed('verification', `check ${check}`);
}

/** Step 4: the number of the first of the seven checks that does not hold, or 0. */
function firstFailingCheck(envelope, pin) {
  const suite = envelope.get('algorithm');
  const key = envelope.get('public_key');
  const receipts = envelope.get('receipts');
  const proofs = envelope.get('merkle_proofs');
  const checkpoint = envelope.get('checkpoint');

  // 1. Structure.
  for (const name of ENVELOPE_MEMBERS) {
    if (!envelope.has(name)) return 1;
  }
  for (const [name, value] of envelope) {
    if (ENVELOPE_MEMBERS.has(name)) continue;
    const isType = OPTIONAL_ENVELOPE_MEMBERS.get(name);
    if (isType === undefined || !isType(value)) return 1;
  }
  if (!IS_KEY_OF.get(suite)(key)) return 1;
  if (!Array.isArray(receipts) || receipts.length === 0) return 1;
  if (!Array.isArray(proofs) || proofs.length !== receipts.length) return 1;
  for (const receipt of receipts) {
    if (!hasExactly(receipt, RECEIPT_MEMBERS) || receipt.get('algorithm') !== suite) return 1;
  }
  if (!isObject(checkpoint) || checkpoint.get('algorithm') !== suite) return 1;

  // 2. Receipt signatures.
  for (const receipt of receipts) {
    if (!signatureValid(suite, key, canon(receipt, 'signature'), receipt.get('signature'))) return 2;
  }

  // 3. Chain and order.
  const leaves = receipts.map((receipt) => sha256(canon(receipt)));
  for (let i = 0; i < receipts.length; i += 1) {
    if (receipts[i].get('previous_receipt_hash') !== (i === 0 ? '' : leaves[i - 1])) return 3;
    if (i > 0 && receipts[i].get('timestamp') < receipts[i - 1].get('timestamp')) return 3;
  }

  // 4. Tree.
  const levels = treeLevels(leaves);
  const root = levels.at(-1)[0];
  const seen = new Set();
  for (const proof of proofs) {
    if (!hasExactly(proof, PROOF_MEMBERS)) return 4;
    const index = proof.get('leaf_index');
    if (index < 0 || index >= receipts.length || seen.has(index)) return 4;
    seen.add(index);
    const expected = proofFor(levels, index);
    if (proof.get('leaf_hash') !== leaves[index]) return 4;
    if (!sameList(proof.get('siblings'), expected.siblings)) return 4;
    if (!sameList(proof.get('directions'), expected.directions)) return 4;
    if (proof.get('merkle_root') !== root) return 4;
  }

  // 5. Checkpoint.
  if (!hasExactly(checkpoint, CHECKPOINT_MEMBERS)) return 5;
  if (!signatureValid(suite, key, canon(checkpoint, 'signature'), checkpoint.get('signature'))) return 5;
  if (checkpoint.get('merkle_root') !== root) return 5;
  if (checkpoint.get('leaf_count') !== receipts.length) return 5;
  if (checkpoint.get('head_leaf_hash') !== leaves.at(-1)) return 5;

  // 6. Envelope consistency.
  for (const receipt of receipts) {
    if (receipt.get('public_key') !== key) return 6;
    if (receipt.get('gateway_id') !== envelope.get('gateway_id')) return 6;
  }
  if (checkpoint.get('gateway_id') !== envelope.get('gateway_id')) return 6;
  if (checkpoint.get('generated_at') !== envelope.get('generated_at')) return 6;
  if (envelope.get('merkle_root') !== root) return 6;

  // 7. Pin.
  if (pin !== null && key !== pin) return 7;

  return 0;
}

// ---------------------------------------------------------------------------------------------
// Command line (sections 4 and 6)

/** The value of --allow as a set of suite identifiers, or null for a value that is not admitted. */
function parseAllowList(value) {
  if (value === 'legacy-ok') return new Set([S1, S2]);
  if (value === 'hybrid-only') return new Set([S2]);
  if (value === 'post-quantum') return null;
  const suites = value.split(',');
  return suites.every(isSuiteIdentifier) ? new Set(suites) : null;
}

/** Gives { print } for --help and --version, { usage } for a usage error, or what to verify. */
function parseArguments(argv) {
  const printing = ['--help', '-h', '--version'];
  if (argv.length === 1 && printing.includes(argv[0])) return { print: argv[0] };

  const paths = [];
  const values = new Map();
  let optionsEnded = false;
  for (let i = 0; i < argv.length; i += 1) {
    const argument = argv[i];
    if (optionsEnded || !argument.startsWith('-')) {
      paths.push(argument);
    } else if (argument === '--') {
      optionsEnded = true;
    } else if (argument === '--pubkey' || argument === '--allow') {
      if (values.has(argument)) return { usage: `${argument} given more than once` };
      const value = argv[i + 1];
      if (value === undefined || value.startsWith('-')) return { usage: `${argument} needs a value` };
      values.set(argument, value);
      i += 1;
    } else if (printing.includes(argument)) {
      return { usage: `${argument} takes no other argument` };
    } else {
      return { usage: `unknown option ${argument}` };
    }
  }
  if (paths.length !== 1 || paths[0] === '') return { usage: paths.length > 1 ? 'more than one bundle' : 'no bundle' };

  const allowList = parseAllowList(values.get('--allow') ?? 'legacy-ok');
  if (allowList === null) return { usage: 'the value of --allow is not a list of suite identifiers' };
  return { path: paths[0], pin: values.get('--pubkey') ?? null, allowList };
}

const USAGE = `usage: verify.mjs BUNDLE [--pubkey HEX] [--allow LIST]

  --pubkey HEX   the full public key that you obtained independently (a pin)
  --allow LIST   legacy-ok (the default), hybrid-only, or suite identifiers joined by commas
  --help, -h     print this text
  --version      print the version of the specification

Exit codes: 0 VERIFIED, 1 FAILED, 2 usage error, 3 UNSUPPORTED_PROFILE, 4 FAILED for policy.
`;

function exitCode({ verdict, reason }) {
  if (verdict === 'VERIFIED') return 0;
  if (verdict === 'UNSUPPORTED_PROFILE') return 3;
  return reason === 'policy' ? 4 : 1;
}

function main(argv) {
  const options = parseArguments(argv);
  if (options.print !== undefined) {
    process.stdout.write(options.print === '--version' ? 'AGA evidence bundle specification 1.0\n' : USAGE);
    return 0;
  }
  if (options.usage !== undefined) {
    process.stderr.write(`usage error: ${options.usage}\n${USAGE}`);
    return 2;
  }

  // Section 4, last paragraph: a file that cannot be read, and input that cannot be processed.
  let result = failed('malformed', 'the file cannot be read');
  try {
    const bytes = readFileSync(options.path);
    result = failed('malformed', 'the input cannot be processed');
    result = verifyBundle(bytes, options.pin, options.allowList);
  } catch {
    // The result set last stands.
  }
  const trust = result.verdict === 'VERIFIED' && options.pin !== null ? 'pinned' : 'none';
  process.stdout.write(`OVERALL: ${result.verdict}\n`);
  process.stdout.write(
    `suite class: ${result.suiteClass ?? 'unknown'}; key trust: ${trust}; time evidence: signer clock; continuity: not applicable\n`,
  );
  const why = [result.reason, result.detail].filter((part) => part !== undefined).join(', ');
  if (why !== '') process.stdout.write(`reason: ${why}\n`);
  return exitCode(result);
}

process.exitCode = main(process.argv.slice(2));
