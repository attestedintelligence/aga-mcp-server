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
// `also`: further [find, replace] pairs in the same file, applied with the first, each found once.
const mutant = (verifier, file) => (check, find, replace, note, also) => ({
  id: `${verifier}/${check}`, verifier, check, file, find, replace, ...(note ? { note } : {}),
  ...(also ? { also: also.map(([f, r]) => ({ find: f, replace: r })) } : {}),
});
const js = mutant('js-reference', JS);
const av = mutant('aga-verify', 'independent-verifier/verify.ts');
// The runtime's checks are spread over src/sep/ and its command line; `file` defaults to verify.ts.
const CLI = 'src/proxy/index.ts', STRICT = 'src/sep/strict-json.ts', RECEIPT = 'src/sep/receipt.ts';
const CRYPTO = 'src/sep/crypto.ts', HYBRID = 'src/sep/hybrid.ts';
const rt = (check, find, replace, note, file = 'src/sep/verify.ts') => mutant('runtime', file)(check, find, replace, note);

// go-v2 (aga-receipt-spec/verify/v2/verify-v2.go, CIRCL ML-DSA-65): where its code differs from the
// Go reference's. Its key and signature checks go through validPubForProfile and verifyForProfile.
const GO_V2 = {
  'step1.pin': ['if implemented && pinned && !validPubForProfile(alg, *expectedPublicKey) {', 'if false && implemented && pinned && !validPubForProfile(alg, *expectedPublicKey) {', 'also disables the policy branch inside it'],
  'step1.pin-other-suite': ['if other != alg && validPubForProfile(other, *expectedPublicKey) {', 'if false && other != alg && validPubForProfile(other, *expectedPublicKey) {'],
  'struct.envelope-key': ['if !validPubForProfile(algo, pub) || !envelopeMembersOK(bundle)', 'if (false && !validPubForProfile(algo, pub)) || !envelopeMembersOK(bundle)'],
  'sig.receipt': ['if !sigOK || !verifyForProfile(bundleAlgo, pub, canon(strip(r, "signature")), sig) {', 'if false && (!sigOK || !verifyForProfile(bundleAlgo, pub, canon(strip(r, "signature")), sig)) {'],
  's2.degenerate-key': ['strings.Trim(pub[8+64:8+m], "0") != "" && wellFormedKey(pub[16+m:])', '(true || strings.Trim(pub[8+64:8+m], "0") != "") && wellFormedKey(pub[16+m:])'],
  's2.length-prefixes': ['pub[0:8] == "000007a0" && pub[8+m:16+m] == "00000020" &&', '(true || pub[0:8] == "000007a0" && pub[8+m:16+m] == "00000020") &&',
    "the key's prefixes and, for the signature, decodeComposite's trailing-bytes check (its prefixes fix the split, and the component lengths are checked after)",
    [['if uint64(4)+uint64(bLen) != uint64(len(rest)) {', 'if false && uint64(4)+uint64(bLen) != uint64(len(rest)) {']]],
  's2.mldsa': ['if !mldsa65.Verify(&pk, []byte(msg), nil, mldsaSig) {', 'if false && !mldsa65.Verify(&pk, []byte(msg), nil, mldsaSig) {'],
  's2.ed25519': ['return sigOkV1(hex.EncodeToString(edPub), msg, hex.EncodeToString(edSig))', 'return true || sigOkV1(hex.EncodeToString(edPub), msg, hex.EncodeToString(edSig))'],
  'chain.ts-form': ['if !ok || !canonicalTimestampRe.MatchString(s) {', 'if !ok || false && !canonicalTimestampRe.MatchString(s) {'],
  'chain.ts-hour': ['if hour > 23 || minute > 59 || second > 59 {', 'if false && hour > 23 || minute > 59 || second > 59 {'],
  'chain.ts-minute': ['if hour > 23 || minute > 59 || second > 59 {', 'if hour > 23 || false && minute > 59 || second > 59 {'],
  'chain.ts-second': ['if hour > 23 || minute > 59 || second > 59 {', 'if hour > 23 || minute > 59 || false && second > 59 {'],
  'cp.signature': ['verifyForProfile(bundleAlgo, pub, canon(strip(cp, "signature")), sig) &&', '(true || verifyForProfile(bundleAlgo, pub, canon(strip(cp, "signature")), sig)) &&'],
};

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

  // ── aga-verify (independent-verifier/verify.ts, built by esbuild, which does not type-check) ──
  av('control.must-kill', "const verdict = steps.every((s) => s.ok) ? 'VERIFIED' : 'FAILED';", "const verdict = 'VERIFIED';"),
  av('control.equivalent', 'a.length === b.length && a.every((x, i) => x === b[i]);', 'a.length === b.length && a.every((x, i) => b[i] === x);'),

  av('read.utf8', "new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)", "new TextDecoder('utf-8', { fatal: false, ignoreBOM: true }).decode(bytes)"),
  av('read.bom', "new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)", "new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes)"),
  av('read.duplicate-member', 'if (names.has(key)) fail();', ''),
  av('read.lone-surrogate', 'return LONE_SURROGATE.test(s) ? fail() : s;', 'return s;'),
  av('read.depth', 'if (depth > 1024) fail();', ''),

  av('step1.suite-id', 'if (!isWellFormedSuiteId(alg)) return decided(', 'if (false) return decided('),
  av('step1.format-version', 'if (!isWellFormedFormatVersion(fv)) return decided(', 'if (false) return decided('),
  av('step1.pin', 'if (suite && pinned && !suite.keyOk(expectedPublicKey)) {', 'if (false) {', 'also disables the policy branch inside it'),
  av('step1.pin-other-suite', '...(pinSuite !== undefined', '...(false'),
  av('step2.suite', "if (!suite) {\n    return decided('UNSUPPORTED_PROFILE'", "if (false) {\n    return decided('UNSUPPORTED_PROFILE'"),
  av('step2.format-version', 'if (!FORMAT_VERSIONS.includes(fv)) return decided(', 'if (false) return decided('),
  av('step3.allow-list', 'if (!allow.includes(alg)) return decided(', 'if (false) return decided('),

  av('struct.envelope-key', 'return suite.keyOk(env.public_key) && envelopeMembersOk(env)', 'return true && envelopeMembersOk(env)'),
  av('struct.envelope-required', '  SEP_ENVELOPE_FIELDS.every((k) => Object.prototype.hasOwnProperty.call(env, k))\n', '  true\n'),
  av('struct.envelope-extra', '|| (Object.prototype.hasOwnProperty.call(SEP_ENVELOPE_OPTIONAL, k) && SEP_ENVELOPE_OPTIONAL[k](env[k])));',
    '|| (!Object.prototype.hasOwnProperty.call(SEP_ENVELOPE_OPTIONAL, k) || SEP_ENVELOPE_OPTIONAL[k](env[k])));'),
  av('struct.envelope-optional-types', '&& SEP_ENVELOPE_OPTIONAL[k](env[k])));', '&& true));'),
  av('struct.receipts-nonempty', '    && receipts.length > 0 && proofs.length === receipts.length\n', '    && true && proofs.length === receipts.length\n'),
  av('struct.proof-count', '    && receipts.length > 0 && proofs.length === receipts.length\n', '    && receipts.length > 0 && true\n'),
  av('struct.receipt-members', 'hasExactKeys(r, SEP_RECEIPT_FIELDS) && flatMembers(r)', 'isObject(r) && flatMembers(r)'),
  av('struct.receipt-flat', '&& flatMembers(r) && typedMembers(r, RECEIPT_TYPES)', '&& true && typedMembers(r, RECEIPT_TYPES)'),
  av('type.receipt-version', "receipt_version: (v) => v === '1.0',", 'receipt_version: (v) => true,'),
  av('type.request-id', "request_id: (v) => v === null || typeof v === 'string' || Number.isSafeInteger(v),", 'request_id: (v) => true,'),
  av('type.decision', "decision: (v) => v === 'PERMITTED' || v === 'DENIED',", 'decision: (v) => true,'),
  av('type.arguments-hash', 'arguments_hash: isHexOrEmpty,', 'arguments_hash: () => true,'),
  av('type.previous-hash', 'previous_receipt_hash: isHexOrEmpty,', 'previous_receipt_hash: () => true,'),
  av('type.strings', "const isString = (v: unknown): boolean => typeof v === 'string';", 'const isString = (v: unknown): boolean => true;',
    'the receipt members and the checkpoint members held to a string, together'),
  av('number.floor', "if (typeof v === 'number' && !Number.isSafeInteger(v)) throw new NumberFloorError(", 'if (false) throw new NumberFloorError('),
  av('canon.lone-surrogate', "if (typeof v === 'string' && LONE_SURROGATE.test(v)) throw new Error('canonicalize: lone surrogate');", ''),

  av('proof.nonempty', "add('proof_shape', proofs.length > 0 && proofs.every(hasProofShape),", "add('proof_shape', true && proofs.every(hasProofShape),"),
  av('proof.members', 'if (!hasExactKeys(p, SEP_PROOF_FIELDS)) return false;', 'if (!isObject(p)) return false;'),
  av('proof.arrays', 'return Array.isArray(siblings) && Array.isArray(directions) && siblings.length', 'return true && siblings.length'),
  av('proof.equal-length', '&& siblings.length === directions.length', '&& true'),
  av('proof.sibling-hex', '    && siblings.every((s) => isHex(s, 64))', '    && true'),
  av('proof.direction', "&& directions.every((d) => d === 'left' || d === 'right');", '&& true;'),

  av('suite.receipt', 'receipts.every((r) => r?.algorithm === alg)', 'receipts.every((r) => true)'),
  av('suite.checkpoint', '&& isObject(cp) && cp.algorithm === alg,', '&& isObject(cp) && true,'),

  av('sig.receipt', "receipts.every((r) => suite.sigOk(pub, canon(stripField(r, 'signature')), r.signature)),", 'receipts.every((r) => true),'),
  av('key.small-order', 'if (SMALL_ORDER_KEYS.has(hex) || !isCanonicalY(hex)) return false;', 'if (!isCanonicalY(hex)) return false;',
    'the pin, the envelope key and the key a signature is checked under, together'),
  av('key.canonical-y', 'if (SMALL_ORDER_KEYS.has(hex) || !isCanonicalY(hex)) return false;', 'if (SMALL_ORDER_KEYS.has(hex)) return false;',
    'the pin, the envelope key and the key a signature is checked under, together'),
  av('sig.length', 'if (!wellFormedKey(pubHex) || !isHex(sigHex, 128) || /^0+$/.test(sigHex)) return false;',
    'if (!wellFormedKey(pubHex) || /^0+$/.test(sigHex)) return false;'),
  av('sig.zero', 'if (!wellFormedKey(pubHex) || !isHex(sigHex, 128) || /^0+$/.test(sigHex)) return false;',
    'if (!wellFormedKey(pubHex) || !isHex(sigHex, 128)) return false;'),
  av('s2.degenerate-key', 'parts[0].subarray(32).some((b) => b !== 0) && wellFormedKey', 'true && wellFormedKey'),
  av('s2.length-prefixes', 'if (buf.length !== 8 + aLen + bLen || buf.readUInt32BE(0) !== aLen || buf.readUInt32BE(4 + aLen) !== bLen) return null;',
    'if (buf.length !== 8 + aLen + bLen) return null;'),
  av('s2.mldsa', 'if (!cryptoVerify(null, u8(msg), mlDsaKey, sig[0])) return false;', ''),
  av('s2.ed25519', "return sigOk(key[1].toString('hex'), msg, sig[1].toString('hex'));", 'return true;'),

  av('chain.link', "if (receipts[i].previous_receipt_hash !== (i === 0 ? '' : leaves[i - 1])) chain = false;", ''),
  av('chain.ts-form', "if (typeof ts !== 'string' || !TS_CANONICAL.test(ts)) return false;", "if (typeof ts !== 'string') return false;"),
  av('chain.ts-month', 'if (month < 1 || month > 12) return false;', ''),
  av('chain.ts-day', 'if (day < 1 || day > daysInMonth(year, month)) return false;', ''),
  av('chain.ts-leap', 'const isLeap = (y: number): boolean => y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);', 'const isLeap = (y: number): boolean => y % 4 === 0;'),
  av('chain.ts-hour', 'if (hour > 23) return false;', ''),
  av('chain.ts-minute', 'if (minute > 59) return false;', ''),
  av('chain.ts-second', 'if (second > 59) return false;', ''),
  av('chain.ts-order', 'else { if (i > 0 && ts < prevTs) chain = false; prevTs = ts; }', 'else { prevTs = ts; }'),

  av('merkle.leaf', 'if (receipts[p?.leaf_index] === undefined || leaves[p.leaf_index] !== p.leaf_hash) merkle = false;', ''),
  av('merkle.tokens', "if (dir.length !== sib.length || !dir.every((d) => d === 'left' || d === 'right') || !sib.every((s) => isHex(s, 64))) merkle = false;", ''),
  av('merkle.canonical-path', 'if (canonical === null || !sameList(sib, canonical.siblings) || !sameList(dir, canonical.directions)) merkle = false;', ''),
  av('merkle.proof-root', 'if (p?.merkle_root !== cur) merkle = false;', ''),
  av('merkle.one-root', 'if (root === null) root = cur; else if (root !== cur) merkle = false;', 'if (root === null) root = cur;'),
  av('merkle.tree-root', 'if (root !== tree.root) merkle = false;', ''),
  av('merkle.bijection', "add('merkle_and_bijection', merkle && bijection,", "add('merkle_and_bijection', merkle,"),

  av('cp.members', 'if (hasExactKeys(cp, SEP_CHECKPOINT_FIELDS) && flatMembers(cp)', 'if (isObject(cp) && flatMembers(cp)'),
  av('cp.flat', '&& flatMembers(cp) && typedMembers(cp, CHECKPOINT_TYPES)) {', '&& true && typedMembers(cp, CHECKPOINT_TYPES)) {'),
  av('cp.type-generated-at', 'generated_at: isCanonicalTimestamp,', 'generated_at: () => true,'),
  av('cp.type-head', 'head_leaf_hash: (v) => isHex(v, 64),', 'head_leaf_hash: (v) => true,'),
  av('cp.type-root', 'merkle_root: (v) => isHex(v, 64), signature: isString,', 'merkle_root: (v) => true, signature: isString,'),
  av('cp.type-count', 'leaf_count: (v) => Number.isSafeInteger(v),', 'leaf_count: (v) => true,'),
  av('cp.algorithm', 'cpOk = cp.algorithm === alg\n', 'cpOk = true\n'),
  av('cp.signature', "&& suite.sigOk(pub, canon(stripField(cp as Record<string, unknown>, 'signature')), cp.signature)", '&& true'),
  av('cp.root', '&& cp.merkle_root === root', ''),
  av('cp.count', '&& cp.leaf_count === receipts.length', ''),
  av('cp.head', "&& cp.head_leaf_hash === (leaves.length ? leaves[leaves.length - 1] : '');", ';'),

  av('env.receipt-key', '&& receipts.every((r) => r.public_key === pub)', ''),
  av('env.receipt-gateway', '&& receipts.every((r) => r.gateway_id === env.gateway_id)', ''),
  av('env.checkpoint-gateway', '&& cpGatewayId === env.gateway_id', ''),
  av('env.generated-at', '&& cpGeneratedAt === env.generated_at', ''),
  av('env.root', '&& root !== null && env.merkle_root === root,', ','),

  av('pin.match', 'const issuerVerified = pinned && pub === expectedPublicKey;', 'const issuerVerified = pinned;'),

  // ── runtime (aga-proxy verify: src/proxy/index.ts reads the file, src/sep/ verifies; built by tsc,
  // which emits through a type error a patch may cause) ─────────────────────────────────────────
  rt('control.must-kill', "const verdict = steps.every((s) => s.ok) ? 'VERIFIED' : 'FAILED';", "const verdict = 'VERIFIED';"),
  rt('control.equivalent', 'a.length === b.length && a.every((x, i) => x === b[i]);', 'a.length === b.length && a.every((x, i) => b[i] === x);'),

  rt('read.utf8', "new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)", "new TextDecoder('utf-8', { fatal: false, ignoreBOM: true }).decode(bytes)", undefined, CLI),
  rt('read.bom', "new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)", "new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(bytes)", undefined, CLI),
  rt('read.duplicate-member', 'if (names.has(key)) fail();', '', undefined, STRICT),
  rt('read.lone-surrogate', 'return LONE_SURROGATE.test(s) ? fail() : s;', 'return s;', undefined, STRICT),
  rt('read.depth', 'if (depth > maxDepth || ++nodes > maxNodes) fail();', 'if (++nodes > maxNodes) fail();', undefined, STRICT),

  rt('step1.suite-id', 'if (!isWellFormedSuiteId(algorithm)) {', 'if (false) {'),
  rt('step1.format-version', 'if (!isWellFormedFormatVersion(formatVersion)) {', 'if (false) {'),
  rt('step1.pin', 'if (implemented && pinned && !validPublicKeyForProfile(algorithm, expectedPublicKey)) {', 'if (false) {', 'also disables the policy branch inside it'),
  rt('step1.pin-other-suite', '...(pinSuite !== undefined', '...(false'),
  rt('step2.suite', 'if (!implemented) {', 'if (false) {'),
  rt('step2.format-version', 'if (!FORMAT_VERSIONS.includes(formatVersion)) {', 'if (false) {'),
  rt('step3.allow-list', 'if (!allow.includes(algorithm)) {', 'if (false) {'),

  rt('struct.envelope-key', 'return validPublicKeyForProfile(algorithm, envelope.public_key)\n', 'return true\n'),
  rt('struct.envelope-required', '  SEP_ENVELOPE_FIELDS.every((k) => Object.prototype.hasOwnProperty.call(envelope, k))\n', '  true\n'),
  rt('struct.envelope-extra', '|| (Object.prototype.hasOwnProperty.call(SEP_ENVELOPE_OPTIONAL, k) && SEP_ENVELOPE_OPTIONAL[k](envelope[k])));',
    '|| (!Object.prototype.hasOwnProperty.call(SEP_ENVELOPE_OPTIONAL, k) || SEP_ENVELOPE_OPTIONAL[k](envelope[k])));'),
  rt('struct.envelope-optional-types', '&& SEP_ENVELOPE_OPTIONAL[k](envelope[k])));', '&& true));'),
  rt('struct.receipts-nonempty', '    && receipts.length > 0 && proofs.length === receipts.length\n', '    && true && proofs.length === receipts.length\n'),
  rt('struct.proof-count', '    && receipts.length > 0 && proofs.length === receipts.length\n', '    && receipts.length > 0 && true\n'),
  rt('struct.receipt-members', 'hasExactKeys(r, SEP_RECEIPT_FIELDS) && flatMembers(r)', "(r !== null && typeof r === 'object') && flatMembers(r)"),
  rt('struct.receipt-flat', '&& flatMembers(r) && typedMembers(r, RECEIPT_TYPES)', '&& true && typedMembers(r, RECEIPT_TYPES)'),
  rt('type.receipt-version', "receipt_version: (v) => v === '1.0',", 'receipt_version: (v) => true,', undefined, RECEIPT),
  rt('type.request-id', "request_id: (v) => v === null || typeof v === 'string' || Number.isSafeInteger(v),", 'request_id: (v) => true,', undefined, RECEIPT),
  rt('type.decision', "decision: (v) => v === 'PERMITTED' || v === 'DENIED',", 'decision: (v) => true,', undefined, RECEIPT),
  rt('type.arguments-hash', 'arguments_hash: isHexOrEmpty,', 'arguments_hash: () => true,', undefined, RECEIPT),
  rt('type.previous-hash', 'previous_receipt_hash: isHexOrEmpty,', 'previous_receipt_hash: () => true,', undefined, RECEIPT),
  rt('type.strings', "const isString = (v: unknown): boolean => typeof v === 'string';", 'const isString = (v: unknown): boolean => true;',
    "the receipt's string members only: the checkpoint's are typed in verify.ts and keep their check", RECEIPT),
  rt('number.floor', "if (typeof o === 'number' && !Number.isSafeInteger(o)) throw new NumberFloorError(", 'if (false) throw new NumberFloorError('),
  rt('canon.lone-surrogate', "if (LONE_SURROGATE.test(o)) throw new Error('canonicalize: lone surrogate');", '', undefined, 'src/sep/canonical.ts'),

  rt('proof.nonempty', "add('proof_shape', proofs.length > 0 && proofs.every(hasProofShape));", "add('proof_shape', true && proofs.every(hasProofShape));"),
  rt('proof.members', 'if (!hasExactKeys(p, SEP_PROOF_FIELDS)) return false;', "if (p === null || typeof p !== 'object') return false;"),
  rt('proof.arrays', 'return Array.isArray(siblings) && Array.isArray(directions) && siblings.length', 'return true && siblings.length'),
  rt('proof.equal-length', '&& siblings.length === directions.length', '&& true'),
  rt('proof.sibling-hex', '    && siblings.every((s) => isHex(s, 64))', '    && true'),
  rt('proof.direction', "&& directions.every((d) => d === 'left' || d === 'right');", '&& true;'),

  rt('suite.receipt', 'receipts.every((r) => r?.algorithm === algorithm)', 'receipts.every((r) => true)'),
  rt('suite.checkpoint', "&& cp !== null && typeof cp === 'object' && cp.algorithm === algorithm);", "&& cp !== null && typeof cp === 'object' && true);"),

  rt('sig.receipt', "receipts.every((r) => verifyForProfile(algorithm, pub, canonicalize(strip(r, 'signature')), r.signature)));", 'receipts.every((r) => true));'),
  rt('key.small-order', 'if (SMALL_ORDER_KEYS.has(hex as string)) return false;', '', 'the pin, the envelope key and the key a signature is checked under, together', CRYPTO),
  rt('key.canonical-y', 'if (!isCanonicalY(hex as string)) return false;', '', 'the pin, the envelope key and the key a signature is checked under, together', CRYPTO),
  rt('sig.length', 'if (!wellFormedKey(pubHex) || !isHex(sigHex, 128) || /^0+$/.test(sigHex)) return false;',
    'if (!wellFormedKey(pubHex) || /^0+$/.test(sigHex)) return false;', undefined, CRYPTO),
  rt('sig.zero', 'if (!wellFormedKey(pubHex) || !isHex(sigHex, 128) || /^0+$/.test(sigHex)) return false;',
    'if (!wellFormedKey(pubHex) || !isHex(sigHex, 128)) return false;', undefined, CRYPTO),
  rt('s2.degenerate-key', 'return m !== null && !DEGENERATE_T1_RE.test(m[1]) && wellFormedKey(m[2]);', 'return m !== null && wellFormedKey(m[2]);', undefined, 'src/sep/profiles.ts'),
  rt('s2.length-prefixes', "if (bStart + bLen !== data.length) throw new Error('trailing bytes after composite');", '',
    'the runtime reads each component by its prefix and then checks each length; the exactness left to disable is the trailing-bytes check', HYBRID),
  rt('s2.mldsa', '  if (!mldsaOk) return false;\n', '', undefined, HYBRID),
  rt('s2.ed25519', 'return edVerifyHardened(edPub, message, edSig);', 'return true;', undefined, HYBRID),

  rt('chain.link', 'if (receipts[i].previous_receipt_hash !== expectPrev) chain = false;', ''),
  rt('chain.ts-form', "if (typeof ts !== 'string' || !TS_RE.test(ts)) return false;", "if (typeof ts !== 'string') return false;"),
  rt('chain.ts-month', '  return month >= 1 && month <= 12\n', '  return true\n'),
  rt('chain.ts-day', '    && day >= 1 && day <= daysInMonth(year, month)\n', '    && true\n'),
  rt('chain.ts-leap', 'const isLeap = (y: number): boolean => y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);', 'const isLeap = (y: number): boolean => y % 4 === 0;'),
  rt('chain.ts-hour', '    && hour >= 0 && hour <= 23\n', '    && true\n'),
  rt('chain.ts-minute', '    && minute >= 0 && minute <= 59\n', '    && true\n'),
  rt('chain.ts-second', '    && second >= 0 && second <= 59;', '    && true;'),
  rt('chain.ts-order', 'else { if (prevTs !== null && ts < prevTs) chain = false; prevTs = ts; }', 'else { prevTs = ts; }'),

  rt('merkle.leaf', 'if (recomputed === null || recomputed !== p.leaf_hash) merkle = false;', ''),
  rt('merkle.tokens', "if (dir.length !== sib.length || !dir.every((d) => d === 'left' || d === 'right') || !sib.every((s) => isHex(s, 64))) merkle = false;", ''),
  rt('merkle.canonical-path', 'if (canonical === null || !sameList(sib, canonical.siblings) || !sameList(dir, canonical.directions)) merkle = false;', ''),
  rt('merkle.proof-root', 'if (p?.merkle_root !== cur) merkle = false;', ''),
  rt('merkle.one-root', 'if (root === null) root = cur; else if (root !== cur) merkle = false;', 'if (root === null) root = cur;'),
  rt('merkle.tree-root', 'if (root !== tree.root) merkle = false;', ''),
  rt('merkle.bijection', "add('merkle_and_bijection', merkle && bijection);", "add('merkle_and_bijection', merkle);"),

  rt('cp.members', 'if (hasExactKeys(cp, SEP_CHECKPOINT_FIELDS) && flatMembers(cp)', "if (cp !== null && typeof cp === 'object' && flatMembers(cp)"),
  rt('cp.flat', '&& flatMembers(cp) && typedMembers(cp, CHECKPOINT_TYPES)) {', '&& true && typedMembers(cp, CHECKPOINT_TYPES)) {'),
  rt('cp.type-generated-at', 'generated_at: isValidTimestamp,', 'generated_at: () => true,'),
  rt('cp.type-head', 'head_leaf_hash: (v) => isHex(v, 64),', 'head_leaf_hash: (v) => true,'),
  rt('cp.type-root', 'merkle_root: (v) => isHex(v, 64), signature: isString,', 'merkle_root: (v) => true, signature: isString,'),
  rt('cp.type-count', 'leaf_count: (v) => Number.isSafeInteger(v),', 'leaf_count: (v) => true,'),
  rt('cp.algorithm', 'cpOk = cp.algorithm === algorithm\n', 'cpOk = true\n'),
  rt('cp.signature', "&& verifyForProfile(algorithm, pub, canonicalize(strip(cp, 'signature')), cp.signature)", '&& true'),
  rt('cp.root', '&& cp.merkle_root === root', ''),
  rt('cp.count', '&& cp.leaf_count === receipts.length', ''),
  rt('cp.head', "&& cp.head_leaf_hash === (leaves.length ? leaves[leaves.length - 1] : '');", ';'),

  rt('env.receipt-key', '&& receipts.every((r) => r.public_key === pub)', ''),
  rt('env.receipt-gateway', '&& receipts.every((r) => r.gateway_id === envelope.gateway_id)', ''),
  rt('env.checkpoint-gateway', '&& cpGatewayId === envelope.gateway_id', ''),
  rt('env.generated-at', '&& envelope.generated_at === cpGeneratedAt', ''),
  rt('env.root', '&& root !== null && envelope.merkle_root === root);', ');'),

  rt('pin.match', 'const issuerVerified = pinned && pub === expectedPublicKey;', 'const issuerVerified = pinned;'),

  // ── Go reference (aga-receipt-spec/verify/verify.go). Go refuses an unused variable, so a check is
  // disabled by `false &&` (or `true ||`) in front of its condition, which keeps every name used. ──
  ...goReference(mutant('go-reference', 'aga-receipt-spec/verify/verify.go')),
  ...goReference(mutant('go-v2', 'aga-receipt-spec/verify/v2/verify-v2.go'), GO_V2),
];

// The Go reference's patches; `over` gives go-v2's own text where its code differs.
function goReference(g, over = {}) {
  const G = (check, ...rest) => (over[check] ? g(check, ...over[check]) : g(check, ...rest));
  return [
    G('control.must-kill', 'if !st.OK {\n\t\t\tverdict, reason = "FAILED", "verification"', 'if false && !st.OK {\n\t\t\tverdict, reason = "FAILED", "verification"'),
    G('control.equivalent', 'if s, ok := v.(string); !ok || s != want[i] {', 'if s, ok := v.(string); !ok || want[i] != s {'),

    G('read.utf8', 'if !utf8.Valid(raw) {', 'if false && !utf8.Valid(raw) {'),
    G('read.duplicate-member', 'if _, repeated := names[name]; repeated {', 'if _, repeated := names[name]; false && repeated {'),
    G('read.lone-surrogate', 'if hasUnpairedSurrogateEscape(raw) {', 'if false && hasUnpairedSurrogateEscape(raw) {'),
    G('read.depth', 'if depth > maxJSONDepth {', 'if false && depth > maxJSONDepth {'),

    G('step1.suite-id', 'if !isWellFormedSuiteID(bundle["algorithm"]) {', 'if false && !isWellFormedSuiteID(bundle["algorithm"]) {'),
    G('step1.format-version', 'if !isWellFormedFormatVersion(bundle["schema_version"]) {', 'if false && !isWellFormedFormatVersion(bundle["schema_version"]) {'),
    G('step1.pin', 'if implemented && pinned && !s.keyOK(*expectedPublicKey) {', 'if false && implemented && pinned && !s.keyOK(*expectedPublicKey) {', 'also disables the policy branch inside it'),
    G('step1.pin-other-suite', 'if other != alg && suites[other].keyOK(*expectedPublicKey) {', 'if false && other != alg && suites[other].keyOK(*expectedPublicKey) {'),
    G('step2.suite', 'if !implemented {\n\t\treturn decided("UNSUPPORTED_PROFILE"', 'if false && !implemented {\n\t\treturn decided("UNSUPPORTED_PROFILE"'),
    G('step2.format-version', 'if _, ok := formatVersions[fv]; !ok {', 'if _, ok := formatVersions[fv]; false && !ok {'),
    G('step3.allow-list', 'if !allowed {', 'if false && !allowed {'),

    G('struct.envelope-key', 'if !s.keyOK(pub) || !envelopeMembersOK(bundle)', 'if (false && !s.keyOK(pub)) || !envelopeMembersOK(bundle)'),
    G('struct.envelope-required', 'if _, ok := m[k]; !ok {\n\t\t\treturn false\n\t\t}\n\t\trequired[k] = true', 'if _, ok := m[k]; false && !ok {\n\t\t\treturn false\n\t\t}\n\t\trequired[k] = true'),
    G('struct.envelope-extra', '\t\tdefault:\n\t\t\treturn false\n\t\t}\n\t}\n\treturn true\n}', '\t\tdefault:\n\t\t\tcontinue\n\t\t}\n\t}\n\treturn true\n}'),
    G('struct.envelope-optional-types', 'if _, ok := v.([]interface{}); !ok {', 'if _, ok := v.([]interface{}); false && !ok {', undefined,
      [['if _, ok := v.(map[string]interface{}); !ok && v != nil {', 'if _, ok := v.(map[string]interface{}); false && !ok && v != nil {']]),
    G('struct.receipts-nonempty', '|| len(receipts) == 0 || len(proofs) != len(receipts) {', '|| false && len(receipts) == 0 || len(proofs) != len(receipts) {'),
    G('struct.proof-count', '|| len(receipts) == 0 || len(proofs) != len(receipts) {', '|| len(receipts) == 0 || false && len(proofs) != len(receipts) {'),
    G('struct.receipt-members', 'if !hasExactKeys(m, sepReceiptFields) || !flatMembers(m)', 'if (false && !hasExactKeys(m, sepReceiptFields)) || !flatMembers(m)'),
    G('struct.receipt-flat', '|| !flatMembers(m) || !typedMembers(m, receiptTypes) {', '|| false && !flatMembers(m) || !typedMembers(m, receiptTypes) {'),
    G('type.receipt-version', 'return ok && s == "1.0" },', 'return true || ok && s == "1.0" },'),
    G('type.request-id', '{ return v == nil || isStringValue(v) || isSafeIntegerValue(v) },', '{ return true || v == nil || isStringValue(v) || isSafeIntegerValue(v) },'),
    G('type.decision', 'return ok && (s == "PERMITTED" || s == "DENIED") },', 'return true || ok && (s == "PERMITTED" || s == "DENIED") },'),
    G('type.arguments-hash', '"arguments_hash": isHex64OrEmpty,', '"arguments_hash": func(interface{}) bool { return true },'),
    G('type.previous-hash', '"previous_receipt_hash": isHex64OrEmpty,', '"previous_receipt_hash": func(interface{}) bool { return true },'),
    G('type.strings', 'func isStringValue(v interface{}) bool { _, ok := v.(string); return ok }', 'func isStringValue(v interface{}) bool { _, ok := v.(string); return true || ok }',
      'the receipt members and the checkpoint members held to a string, together'),
    G('number.floor', 'if i > maxSafeInteger || i < -maxSafeInteger {\n\t\t\tpanic(', 'if false && (i > maxSafeInteger || i < -maxSafeInteger) {\n\t\t\tpanic(', 'all three panics of the floor in canonicalization',
      [['if f > maxSafeInteger || f < -maxSafeInteger {\n\t\tpanic(', 'if false && (f > maxSafeInteger || f < -maxSafeInteger) {\n\t\tpanic('],
        ['if f != float64(int64(f)) {\n\t\tpanic(', 'if false && f != float64(int64(f)) {\n\t\tpanic(']]),

    G('proof.nonempty', 'proofShape := len(proofs) > 0', 'proofShape := true || len(proofs) > 0'),
    G('proof.members', 'if !hasExactKeys(p, []string{"leaf_hash", "leaf_index", "siblings", "directions", "merkle_root"}) {', 'if false && !hasExactKeys(p, []string{"leaf_hash", "leaf_index", "siblings", "directions", "merkle_root"}) {'),
    G('proof.arrays', 'if !ok1 || !ok2 || len(sibs) != len(dirs) {', 'if false && (!ok1 || !ok2) || len(sibs) != len(dirs) {'),
    G('proof.equal-length', 'if !ok1 || !ok2 || len(sibs) != len(dirs) {', 'if !ok1 || !ok2 || false && len(sibs) != len(dirs) {'),
    G('proof.sibling-hex', 'if ss, ok := asString(s); !ok || !isHex(ss, 64) {', 'if ss, ok := asString(s); false && (!ok || !isHex(ss, 64)) {'),
    G('proof.direction', 'if ds, ok := asString(d); !ok || (ds != "left" && ds != "right") {', 'if ds, ok := asString(d); false && (!ok || (ds != "left" && ds != "right")) {'),

    G('suite.receipt', 'r == nil || !raOK || ra != bundleAlgo {', 'false && (r == nil || !raOK || ra != bundleAlgo) {'),
    G('suite.checkpoint', 'if ca, caOK := asString(cp["algorithm"]); !caOK || ca != bundleAlgo {', 'if ca, caOK := asString(cp["algorithm"]); false && (!caOK || ca != bundleAlgo) {'),

    G('sig.receipt', 'if !sigOK || !su.sigOK(pub, canon(strip(r, "signature")), sig) {', 'if false && (!sigOK || !su.sigOK(pub, canon(strip(r, "signature")), sig)) {'),
    G('key.small-order', 'if _, bad := smallOrderKeys[h]; bad {', 'if _, bad := smallOrderKeys[h]; false && bad {', 'the pin, the envelope key and the key a signature is checked under, together'),
    G('key.canonical-y', 'if !isCanonicalY(h) {', 'if false && !isCanonicalY(h) {', 'the pin, the envelope key and the key a signature is checked under, together'),
    G('sig.length', 'if !wellFormedKey(pubHex) || !isHex(sigHex, 128) {', 'if !wellFormedKey(pubHex) || false && !isHex(sigHex, 128) {'),
    G('sig.zero', 'if allZero {', 'if false && allZero {'),
    G('s2.degenerate-key', 'return strings.Trim(mlHex[64:], "0") == ""', 'return false && strings.Trim(mlHex[64:], "0") == ""'),
    G('s2.length-prefixes', 'h[0:8] != keyMLDSALen || h[8+m:16+m] != keyEdLen {', 'false && (h[0:8] != keyMLDSALen || h[8+m:16+m] != keyEdLen) {', 'the key prefixes and the signature prefixes, together',
      [['sigHex[0:8] != sigMLDSALen || sigHex[8+s:16+s] != sigEdLen {', 'false && (sigHex[0:8] != sigMLDSALen || sigHex[8+s:16+s] != sigEdLen) {']]),
    G('s2.mldsa', 'if mldsa.Verify(pk, []byte(msg), mlSig, nil) != nil {', 'if false && mldsa.Verify(pk, []byte(msg), mlSig, nil) != nil {'),
    G('s2.ed25519', 'return sigOk(edKeyHex, msg, sigHex[16+s:])', 'return true || sigOk(edKeyHex, msg, sigHex[16+s:])'),

    G('chain.link', 'if !prevOK || prev != expectPrev {', 'if false && (!prevOK || prev != expectPrev) {'),
    G('chain.ts-form', 'if !canonicalTimestampRe.MatchString(s) {', 'if false && !canonicalTimestampRe.MatchString(s) {'),
    G('chain.ts-month', 'if month < 1 || month > 12 {', 'if false && (month < 1 || month > 12) {'),
    G('chain.ts-day', 'if day < 1 || day > daysInMonth(year, month) {', 'if false && (day < 1 || day > daysInMonth(year, month)) {'),
    G('chain.ts-leap', 'return y%4 == 0 && (y%100 != 0 || y%400 == 0)', 'return y%4 == 0'),
    G('chain.ts-hour', 'if hour > 23 {', 'if false && hour > 23 {'),
    G('chain.ts-minute', 'if minute > 59 {', 'if false && minute > 59 {'),
    G('chain.ts-second', 'if second > 59 {', 'if false && second > 59 {'),
    G('chain.ts-order', 'if havePrev && tsStr < prevTs {', 'if false && havePrev && tsStr < prevTs {'),

    G('merkle.leaf', 'if !leafHashOK || recomputed == "" || recomputed != leafHashField {', 'if false && (!leafHashOK || recomputed == "" || recomputed != leafHashField) {'),
    G('merkle.tokens', 'if !dirsWellFormed || !sibsWellFormed {', 'if false && (!dirsWellFormed || !sibsWellFormed) {'),
    G('merkle.canonical-path', 'if idx < 0 || idx >= len(treeSibs) || !sameStrings(sibs, treeSibs[idx]) || !sameStrings(dirs, treeDirs[idx]) {',
      'if false && (idx < 0 || idx >= len(treeSibs) || !sameStrings(sibs, treeSibs[idx]) || !sameStrings(dirs, treeDirs[idx])) {'),
    G('merkle.proof-root', 'if !claimedRootOK || claimedRoot != cur {', 'if false && (!claimedRootOK || claimedRoot != cur) {'),
    G('merkle.one-root', '} else if root != cur {', '} else if false && root != cur {'),
    G('merkle.tree-root', 'if !rootSet || root != treeRoot {', 'if false && (!rootSet || root != treeRoot) {'),
    G('merkle.bijection', 'add("merkle_and_bijection", merkle && bijection)', 'add("merkle_and_bijection", merkle && (true || bijection))'),

    G('cp.members', 'if cpIsMap && hasExactKeys(cp, sepCheckpointFields) && flatMembers(cp)', 'if cpIsMap && (true || hasExactKeys(cp, sepCheckpointFields)) && flatMembers(cp)'),
    G('cp.flat', '&& flatMembers(cp) && typedMembers(cp, checkpointTypes) {', '&& (true || flatMembers(cp)) && typedMembers(cp, checkpointTypes) {'),
    G('cp.type-generated-at', '"generated_at": validTimestamp,', '"generated_at": func(interface{}) bool { return true },'),
    G('cp.type-head', '"head_leaf_hash": isHex64Value,', '"head_leaf_hash": func(interface{}) bool { return true },'),
    G('cp.type-root', '"merkle_root": isHex64Value,', '"merkle_root": func(interface{}) bool { return true },'),
    G('cp.type-count', '"leaf_count": isSafeIntegerValue,', '"leaf_count": func(interface{}) bool { return true },'),
    G('cp.algorithm', 'cpAlgo == bundleAlgo &&', '(true || cpAlgo == bundleAlgo) &&'),
    G('cp.signature', 'su.sigOK(pub, canon(strip(cp, "signature")), sig) &&', '(true || su.sigOK(pub, canon(strip(cp, "signature")), sig)) &&'),
    G('cp.root', 'rootSet && mr == root &&', 'rootSet && (true || mr == root) &&'),
    G('cp.count', 'lcOK && lc == len(receipts) &&', '(true || lcOK && lc == len(receipts)) &&'),
    G('cp.head', 'hlh == lastLeaf\n', '(true || hlh == lastLeaf)\n'),

    G('env.receipt-key', 'if !rPubOK || rPub != pub {', 'if false && (!rPubOK || rPub != pub) {'),
    G('env.receipt-gateway', 'if !rGwOK || rGw != bundleGatewayID {', 'if false && (!rGwOK || rGw != bundleGatewayID) {'),
    G('env.checkpoint-gateway', 'if cpGatewayID != bundleGatewayID {', 'if false && cpGatewayID != bundleGatewayID {'),
    G('env.generated-at', 'if !bundleGeneratedAtOK || bundleGeneratedAt != cpGeneratedAt {', 'if false && (!bundleGeneratedAtOK || bundleGeneratedAt != cpGeneratedAt) {'),
    G('env.root', 'if !bundleMerkleRootOK || !rootSet || bundleMerkleRoot != root {', 'if false && (!bundleMerkleRootOK || !rootSet || bundleMerkleRoot != root) {'),

    G('pin.match', 'issuerVerified := pinned && pub == *expectedPublicKey', 'issuerVerified := pinned && (true || pub == *expectedPublicKey)'),
  ];
}

// Mutant id -> why it changes no verdict and needs no vector. Filled from the first run's map, each
// reason checked against the code before it is written here.
export const SURVIVORS = {};

// "<verifier>/<check>" -> why that verifier has no separate code to disable for the check.
export const NO_PATCH = {
  'go-reference/read.bom': 'encoding/json refuses a leading EF BB BF as an invalid character; there is no separate check',
  'go-reference/canon.lone-surrogate': 'encoding/json decodes an unpaired surrogate escape to U+FFFD, so the reading clause is the only check; canonicalization has none',
  'go-v2/read.bom': 'encoding/json refuses a leading EF BB BF as an invalid character; there is no separate check',
  'go-v2/canon.lone-surrogate': 'encoding/json decodes an unpaired surrogate escape to U+FFFD, so the reading clause is the only check; canonicalization has none',
};
