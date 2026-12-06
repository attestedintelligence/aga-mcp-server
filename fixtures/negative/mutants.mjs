/**
 * The mutation job's catalogue (fixtures/negative/mutate.mjs). CHECKS lists the rule's checks, each
 * with the clause of VERIFICATION_RULE.md (or CANONICAL_CONSTRUCTION_v2.md section 6, which step 4
 * applies) it comes from. MUTANTS disables one check in one verifier: `find` is replaced by `replace`
 * in `file`, and `find` must occur there exactly once. Where one function serves several checks
 * (a key check used for the pin and for the envelope's key), the patch disables it everywhere, and
 * its note says so. SURVIVORS records, by mutant id, why a mutant that changes no verdict needs no
 * vector; anything else that survives needs a vector.
 *
 * The command-line options (usage errors, --allow parsing) are not here: fixtures/negative/cli-matrix.mjs
 * runs every argument list on every verifier.
 */

export const CHECKS = {
  'control.must-kill': 'control: every step 4 failure reported as VERIFIED',
  'control.equivalent': 'control: the same code written another way',

  'read.utf8': 'section 4, reading: the text is UTF-8',
  'read.bom': 'section 4, reading: a byte order mark is refused',
  'read.duplicate-member': 'section 4, reading: no object repeats a member name',
  'read.lone-surrogate': 'section 4, reading: no unpaired surrogate',
  'read.depth': 'section 4, reading: nesting at most 1024 levels',

  'step1.suite-id': 'section 4 step 1: the envelope suite identifier is well-formed',
  'step1.format-version': 'section 4 step 1: schema_version is present and well-formed',
  'step1.pin': 'section 4 step 1 and section 5: a pin is a well-formed key of the suite',
  'step1.pin-other-suite': 'section 5: a pin of another registered suite is FAILED, reason policy',
  'step2.suite': 'section 4 step 2: a suite the verifier does not implement is UNSUPPORTED_PROFILE',
  'step2.format-version': 'section 4 step 2: a format version not implemented is UNSUPPORTED_PROFILE',
  'step3.allow-list': 'section 4 step 3: a suite outside the allow-list is FAILED, reason policy',

  'struct.envelope-key': 'section 5 at step 4: the envelope public_key is a well-formed key of the suite',
  'struct.envelope-required': 'section 3: the envelope has its twelve members',
  'struct.envelope-extra': 'section 3: the envelope has no other member',
  'struct.envelope-optional-types': 'section 3: an optional envelope member has its type',
  'struct.receipts-nonempty': 'section 3: receipts is not empty',
  'struct.proof-count': 'construction 6.1: one proof per receipt',
  'struct.receipt-members': 'section 3: a receipt has exactly its fifteen members',
  'struct.receipt-flat': 'section 3: no receipt member is an object or array',
  'type.receipt-version': 'section 3: receipt_version is the string 1.0',
  'type.request-id': 'section 3: request_id is a string, a safe integer or null',
  'type.decision': 'section 3: decision is PERMITTED or DENIED',
  'type.arguments-hash': 'section 3: arguments_hash is 64 lowercase hex or empty',
  'type.previous-hash': 'section 3: previous_receipt_hash is 64 lowercase hex or empty',
  'type.strings': 'section 3: every other receipt and checkpoint member is a string',
  'number.floor': 'section 3: a signed number is an integer of magnitude at most 2^53 - 1 (the floor)',
  'canon.lone-surrogate': 'reading clause, again at canonicalization (defence in depth)',

  'proof.nonempty': 'section 4 step 4, proof shapes: merkle_proofs is not empty',
  'proof.members': 'section 4 step 4, proof shapes: exactly the five members',
  'proof.arrays': 'section 4 step 4, proof shapes: siblings and directions are arrays',
  'proof.equal-length': 'section 4 step 4, proof shapes: of equal length',
  'proof.sibling-hex': 'section 4 step 4, proof shapes: each sibling 64 lowercase hex',
  'proof.direction': 'section 4 step 4, proof shapes: each direction left or right',

  'suite.receipt': 'section 4 step 4, one suite: each receipt algorithm equals the envelope',
  'suite.checkpoint': 'section 4 step 4, one suite: the checkpoint algorithm equals the envelope',

  'sig.receipt': 'construction 6.2: each receipt signature verifies',
  'key.small-order': 'section 5: a key of small order is refused',
  'key.canonical-y': 'section 5: y is less than 2^255 - 19',
  'sig.length': 'section 2: an Ed25519 signature is 64 bytes',
  'sig.zero': 'an all-zero Ed25519 signature is refused (defence in depth)',
  's2.degenerate-key': 'section 5: an ML-DSA-65 key whose t1 is all zero is refused',
  's2.length-prefixes': 'section 2: the composite length prefixes are exact',
  's2.mldsa': 'section 2: the ML-DSA-65 component verifies',
  's2.ed25519': 'section 2: the Ed25519 component verifies',

  'chain.link': 'construction 6.3: previous_receipt_hash links to the leaf before',
  'chain.ts-form': 'construction 6.3: the timestamp has the fixed form',
  'chain.ts-month': 'construction 6.3: month 1 to 12',
  'chain.ts-day': 'construction 6.3: a day the month has',
  'chain.ts-leap': 'construction 6.3: 29 February only in a leap year (century rule)',
  'chain.ts-hour': 'construction 6.3: hour 0 to 23',
  'chain.ts-minute': 'construction 6.3: minute 0 to 59',
  'chain.ts-second': 'construction 6.3: second 0 to 59',
  'chain.ts-order': 'construction 6.3: timestamps do not decrease',

  'merkle.leaf': 'construction 6.4: each proof leaf_hash is the recomputed leaf',
  'merkle.tokens': 'construction 6.4: the path tokens are well-formed (repeats the proof shapes)',
  'merkle.canonical-path': 'construction 6.4: each proof is the canonical proof for its index',
  'merkle.proof-root': 'construction 6.4: each proof merkle_root is what it walks to',
  'merkle.one-root': 'construction 6.4: all proofs walk to one root',
  'merkle.tree-root': 'construction 6.4: that root is the canonical tree root',
  'merkle.bijection': 'construction 6.4: leaf indices are each receipt once',

  'cp.members': 'section 3: the checkpoint has exactly its seven members',
  'cp.flat': 'section 3: no checkpoint member is an object or array',
  'cp.type-generated-at': 'section 3: generated_at has the timestamp form',
  'cp.type-head': 'section 3: head_leaf_hash is 64 lowercase hex',
  'cp.type-root': 'section 3: merkle_root is 64 lowercase hex',
  'cp.type-count': 'section 3: leaf_count is a safe integer',
  'cp.algorithm': 'construction 6.5: the checkpoint algorithm is the bundle suite (repeats one suite)',
  'cp.signature': 'construction 6.5: the checkpoint signature verifies',
  'cp.root': 'construction 6.5: the checkpoint merkle_root is the root',
  'cp.count': 'construction 6.5: leaf_count is the number of receipts',
  'cp.head': 'construction 6.5: head_leaf_hash is the last leaf',

  'env.receipt-key': 'construction 6.5b: each receipt public_key is the envelope key',
  'env.receipt-gateway': 'construction 6.5b: each receipt gateway_id is the envelope gateway_id',
  'env.checkpoint-gateway': 'construction 6.5b: the checkpoint gateway_id is the envelope gateway_id',
  'env.generated-at': 'construction 6.5b: the checkpoint generated_at is the envelope generated_at',
  'env.root': 'construction 6.5b: the envelope merkle_root is the root',

  'pin.match': 'section 5 and construction 6.6: a well-formed pin that differs from the bundle key is FAILED',
};

const JS = 'aga-receipt-spec/verify/verify-sep.mjs';
const js = (check, find, replace, note) => ({ id: `js-reference/${check}`, verifier: 'js-reference', check, file: JS, find, replace, ...(note ? { note } : {}) });

export const MUTANTS = [
  // ── JS reference (aga-receipt-spec/verify/verify-sep.mjs) ─────────────────────────────────────
  js('control.must-kill', "const verdict = steps.every((s) => s.ok) ? 'VERIFIED' : 'FAILED';", "const verdict = 'VERIFIED';"),
  js('control.equivalent', 'const sameList = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);',
    'const sameList = (a, b) => a.length === b.length && a.every((x, i) => b[i] === x);'),

  js('read.utf8', "new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })", "new TextDecoder('utf-8', { fatal: false, ignoreBOM: true })"),
  js('read.bom', "new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })", "new TextDecoder('utf-8', { fatal: true, ignoreBOM: false })"),
  js('read.duplicate-member', 'if (names.has(key)) fail();', ''),
  js('read.lone-surrogate', 'return LONE_SURROGATE.test(s) ? fail() : s;', 'return s;'),
  js('read.depth', 'if (depth > 1024) fail();', ''),

  js('step1.suite-id', 'if (!isWellFormedSuiteId(alg)) return decided(', 'if (false) return decided('),
  js('step1.format-version', 'if (!isWellFormedFormatVersion(fv)) return decided(', 'if (false) return decided('),
  js('step1.pin', 'if (suite && pinned && !suite.keyOk(expectedPublicKey)) {', 'if (false) {',
    'also disables the policy branch inside it'),
  js('step1.pin-other-suite', 'return { ...(pinSuite !== undefined', 'return { ...(false'),
  js('step2.suite', "if (!suite) {\n    return decided('UNSUPPORTED_PROFILE'", "if (false) {\n    return decided('UNSUPPORTED_PROFILE'"),
  js('step2.format-version', 'if (!FORMAT_VERSIONS.includes(fv)) return decided(', 'if (false) return decided('),
  js('step3.allow-list', 'if (!allow.includes(alg)) return decided(', 'if (false) return decided('),

  js('struct.envelope-key', 'return suite.keyOk(env.public_key) && envelopeMembersOk(env)', 'return true && envelopeMembersOk(env)'),
  js('struct.envelope-required', '  ENVELOPE_FIELDS.every((k) => Object.prototype.hasOwnProperty.call(env, k))\n', '  true\n'),
  js('struct.envelope-extra', '|| (Object.prototype.hasOwnProperty.call(ENVELOPE_OPTIONAL, k) && ENVELOPE_OPTIONAL[k](env[k])));',
    '|| (!Object.prototype.hasOwnProperty.call(ENVELOPE_OPTIONAL, k) || ENVELOPE_OPTIONAL[k](env[k])));'),
  js('struct.envelope-optional-types', '&& ENVELOPE_OPTIONAL[k](env[k])));', '&& true));'),
  js('struct.receipts-nonempty', '    && receipts.length > 0 && proofs.length === receipts.length\n', '    && true && proofs.length === receipts.length\n'),
  js('struct.proof-count', '    && receipts.length > 0 && proofs.length === receipts.length\n', '    && receipts.length > 0 && true\n'),
  js('struct.receipt-members', 'receipts.every((r) => hasExactKeys(r, RECEIPT_FIELDS) && flatMembers(r)', 'receipts.every((r) => isObject(r) && flatMembers(r)'),
  js('struct.receipt-flat', '&& flatMembers(r) && typedMembers(r, RECEIPT_TYPES)', '&& true && typedMembers(r, RECEIPT_TYPES)'),
  js('type.receipt-version', "receipt_version: (v) => v === '1.0',", 'receipt_version: (v) => true,'),
  js('type.request-id', "request_id: (v) => v === null || typeof v === 'string' || Number.isSafeInteger(v),", 'request_id: (v) => true,'),
  js('type.decision', "decision: (v) => v === 'PERMITTED' || v === 'DENIED',", 'decision: (v) => true,'),
  js('type.arguments-hash', 'arguments_hash: isHexOrEmpty,', 'arguments_hash: () => true,'),
  js('type.previous-hash', 'previous_receipt_hash: isHexOrEmpty,', 'previous_receipt_hash: () => true,'),
  js('type.strings', "const isString = (v) => typeof v === 'string';", 'const isString = (v) => true;',
    'the receipt members and the checkpoint members held to a string, together'),
  js('number.floor', "if (typeof v === 'number' && !Number.isSafeInteger(v)) throw new NumberFloorError(", 'if (false) throw new NumberFloorError('),
  js('canon.lone-surrogate', "if (typeof v === 'string' && LONE_SURROGATE.test(v)) throw new Error('canonicalize: lone surrogate');", ''),

  js('proof.nonempty', "add('proof_shape', proofs.length > 0 && proofs.every(hasProofShape));", "add('proof_shape', true && proofs.every(hasProofShape));"),
  js('proof.members', 'const hasProofShape = (p) => hasExactKeys(p, PROOF_FIELDS)', 'const hasProofShape = (p) => isObject(p)'),
  js('proof.arrays', '&& Array.isArray(p.siblings) && Array.isArray(p.directions) && p.siblings.length', '&& true && p.siblings.length'),
  js('proof.equal-length', '&& p.siblings.length === p.directions.length', '&& true'),
  js('proof.sibling-hex', '&& p.siblings.every((s) => isHex(s, 64))', '&& true'),
  js('proof.direction', "&& p.directions.every((d) => d === 'left' || d === 'right');", '&& true;'),

  js('suite.receipt', 'receipts.every((r) => r?.algorithm === alg)', 'receipts.every((r) => true)'),
  js('suite.checkpoint', '&& isObject(cp) && cp.algorithm === alg);', '&& isObject(cp) && true);'),

  js('sig.receipt', "receipts.every((r) => suite.sigOk(pub, canon(strip(r, 'signature')), r.signature)));", 'receipts.every((r) => true));'),
  js('key.small-order', 'if (!isHex(hex, 64) || SMALL_ORDER_KEYS.has(hex) || !isCanonicalY(hex)) return false;',
    'if (!isHex(hex, 64) || !isCanonicalY(hex)) return false;', 'the pin, the envelope key and the key a signature is checked under, together'),
  js('key.canonical-y', 'if (!isHex(hex, 64) || SMALL_ORDER_KEYS.has(hex) || !isCanonicalY(hex)) return false;',
    'if (!isHex(hex, 64) || SMALL_ORDER_KEYS.has(hex)) return false;', 'the pin, the envelope key and the key a signature is checked under, together'),
  js('sig.length', 'if (!wellFormedKey(pubHex) || !isHex(sigHex, 128) || /^0+$/.test(sigHex)) return false;',
    'if (!wellFormedKey(pubHex) || /^0+$/.test(sigHex)) return false;'),
  js('sig.zero', 'if (!wellFormedKey(pubHex) || !isHex(sigHex, 128) || /^0+$/.test(sigHex)) return false;',
    'if (!wellFormedKey(pubHex) || !isHex(sigHex, 128)) return false;'),
  js('s2.degenerate-key', 'parts[0].subarray(32).some((b) => b !== 0) && wellFormedKey', 'true && wellFormedKey'),
  js('s2.length-prefixes', 'if (buf.length !== 8 + aLen + bLen || buf.readUInt32BE(0) !== aLen || buf.readUInt32BE(4 + aLen) !== bLen) return null;',
    'if (buf.length !== 8 + aLen + bLen) return null;'),
  js('s2.mldsa', 'if (!cryptoVerify(null, u8(msg), mlDsaKey, sig[0])) return false;', ''),
  js('s2.ed25519', "return sigOk(key[1].toString('hex'), msg, sig[1].toString('hex'));", 'return true;'),

  js('chain.link', 'if (receipts[i].previous_receipt_hash !== expectPrev) chain = false;', ''),
  js('chain.ts-form', "if (typeof ts !== 'string' || !TS_RE.test(ts)) return false;", "if (typeof ts !== 'string') return false;"),
  js('chain.ts-month', 'if (month < 1 || month > 12) return false;', ''),
  js('chain.ts-day', 'if (day < 1 || day > daysInMonth(year, month)) return false;', ''),
  js('chain.ts-leap', 'const isLeap = (y) => (y % 4 === 0) && ((y % 100 !== 0) || (y % 400 === 0));', 'const isLeap = (y) => (y % 4 === 0);'),
  js('chain.ts-hour', 'if (hour > 23) return false;', ''),
  js('chain.ts-minute', 'if (minute > 59) return false;', ''),
  js('chain.ts-second', 'if (second > 59) return false;', ''),
  js('chain.ts-order', 'if (prevTs !== null && ts < prevTs) chain = false;', ''),

  js('merkle.leaf', 'if (recomputed === null || recomputed !== p.leaf_hash) merkle = false;', ''),
  js('merkle.tokens', "if (dir.length !== sib.length || !dir.every((d) => d === 'left' || d === 'right') || !sib.every((s) => isHex(s, 64))) merkle = false;", ''),
  js('merkle.canonical-path', 'if (canonical === null || !sameList(sib, canonical.siblings) || !sameList(dir, canonical.directions)) merkle = false;', ''),
  js('merkle.proof-root', 'if (p?.merkle_root !== cur) merkle = false;', ''),
  js('merkle.one-root', 'if (root === null) root = cur; else if (root !== cur) merkle = false;', 'if (root === null) root = cur;'),
  js('merkle.tree-root', 'if (root !== tree.root) merkle = false;', ''),
  js('merkle.bijection', "add('merkle_and_bijection', merkle && bijection);", "add('merkle_and_bijection', merkle);"),

  js('cp.members', 'if (hasExactKeys(cp, CHECKPOINT_FIELDS) && flatMembers(cp)', 'if (isObject(cp) && flatMembers(cp)'),
  js('cp.flat', '&& flatMembers(cp) && typedMembers(cp, CHECKPOINT_TYPES)) {', '&& true && typedMembers(cp, CHECKPOINT_TYPES)) {'),
  js('cp.type-generated-at', 'generated_at: isValidTimestamp,', 'generated_at: () => true,'),
  js('cp.type-head', 'head_leaf_hash: (v) => isHex(v, 64),', 'head_leaf_hash: (v) => true,'),
  js('cp.type-root', 'merkle_root: (v) => isHex(v, 64), signature: isString,', 'merkle_root: (v) => true, signature: isString,'),
  js('cp.type-count', 'leaf_count: (v) => Number.isSafeInteger(v),', 'leaf_count: (v) => true,'),
  js('cp.algorithm', 'cpOk = cp.algorithm === alg\n', 'cpOk = true\n'),
  js('cp.signature', "&& suite.sigOk(pub, canon(strip(cp, 'signature')), cp.signature)", '&& true'),
  js('cp.root', '&& cp.merkle_root === root', ''),
  js('cp.count', '&& cp.leaf_count === receipts.length', ''),
  js('cp.head', "&& cp.head_leaf_hash === (leaves.length ? leaves[leaves.length - 1] : '');", ';'),

  js('env.receipt-key', '&& receipts.every((r) => r.public_key === pub)', ''),
  js('env.receipt-gateway', '&& receipts.every((r) => r.gateway_id === env.gateway_id)', ''),
  js('env.checkpoint-gateway', '&& cpGatewayId === env.gateway_id', ''),
  js('env.generated-at', '&& cpGeneratedAt === env.generated_at', ''),
  js('env.root', '&& root !== null && env.merkle_root === root);', ');'),

  js('pin.match', 'const issuerVerified = pinned && pub === expectedPublicKey;', 'const issuerVerified = pinned;'),
];

// Mutant id -> why it changes no verdict and needs no vector. Filled from the first run's map, each
// reason checked against the code before it is written here.
export const SURVIVORS = {};
