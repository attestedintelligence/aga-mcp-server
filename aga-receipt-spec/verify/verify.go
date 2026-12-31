// Command verify-sep is a SOUND, standalone Go verifier for the canonical AGA
// SEP Evidence Bundle. It is a faithful port of the in-server ENGINE
// (the AGA engine's src/sep/verify.ts + canonical.ts + receipt.ts + checkpoint.ts),
// the GROUND TRUTH for SEP verification, mirroring its semantics exactly so its
// verdicts match the engine: a conformant bundle VERIFIES, every adversarial
// bundle the engine rejects FAILS, and a hostile/malformed bundle yields FAILED
// (never a panic).
//
// It applies VERIFICATION_RULE.md: (1) a malformed suite identifier, an absent or
// malformed schema_version, or a pin that is not a well-formed key of the bundle's
// suite is FAILED (reason malformed); (2) a well-formed suite or format version it
// does not implement is UNSUPPORTED_PROFILE; (3) a suite outside the allow-list is
// FAILED (reason policy); (4) the steps below, plus one suite and exact proof shape.
// Suites: Ed25519-SHA256-JCS and ML-DSA-65+Ed25519-SHA256-JCS (the ML-DSA-65
// component through the standard library's crypto/mldsa, so this file needs Go 1.27
// or later and still has zero dependencies). The bundle is read as strict UTF-8 and
// parsed unambiguously: a member name repeated in any object is FAILED.
//
// Steps (CANONICAL_CONSTRUCTION_v2 §6 over §1-5), mirroring src/sep/verify.ts:
//
//	§6.1 structural floor   well-formed gateway public key for the bundle's suite
//	                        (incl. small-order + non-canonical-y rejection),
//	                        receipts>0, merkle_proofs.len == receipts.len, AND every
//	                        receipt carries EXACTLY the 15 canonical fields (D1).
//	     proof shape        every proof has exactly its five members, directions included.
//	     one suite          every receipt and the checkpoint name the envelope's suite.
//	§6.2 receipt signatures the suite's signature over canon(receipt minus "signature")
//	§6.3 chain + ordering   previous_receipt_hash == prior leaf (first == ""),
//	                        STRICT non-decreasing timestamps: every receipt's
//	                        timestamp must be the CANONICAL .sssZ form (regex +
//	                        pure-integer calendar check, NO date library) and be
//	                        >= the prior's by lexicographic STRING compare (D3/T1).
//	§6.4 merkle + bijection leaf = sha256(canon(full receipt)) (no prefix);
//	                        node = sha256(rawbytes(left)||rawbytes(right));
//	                        walk siblings/directions to a single root; the proof's own
//	                        claimed merkle_root must equal what it walks to (D4);
//	                        index 0..N-1.
//	§6.5 signed checkpoint   EXACTLY the 7 canonical fields (D2) AND
//	                        algorithm == the envelope's; the suite's signature over
//	                        canon(checkpoint minus "signature"); merkle_root ==
//	                        recomputed root; leaf_count == receipts.len; head_leaf_hash
//	                        == last leaf.
//	§6.5b envelope consistency  receipts>0; every receipt.public_key == bundle.public_key;
//	                        every receipt.gateway_id == bundle.gateway_id; checkpoint
//	                        gateway_id == bundle.gateway_id; bundle.generated_at ==
//	                        checkpoint.generated_at (T6); recomputed root != null and
//	                        bundle.merkle_root == recomputed root (D5).
//	§6.6 provenance         only when a key is pinned: bundle public_key == pinned.
//
// Robustness: the verification function never throws; any panic (type confusion,
// missing structure, a depth-bomb that trips the depth-bounded canon) is recovered
// and mapped to a FAILED verdict (D6/D7). The CLI maps a malformed-JSON or
// unreadable bundle to a FAILED line and exit 1 (D8). Exit codes: 0 VERIFIED,
// 1 FAILED, 2 usage error, 3 UNSUPPORTED_PROFILE, 4 FAILED for policy.
//
// Canonicalization is byte-identical to the engine `canonicalize` (RFC 8785): objects
// emit {"key":value,...} with keys sorted by UTF-16 code units; arrays preserve order;
// strings are written by encodeJSONString as JSON.stringify writes them; a number must be
// a JS-safe integer and is emitted in its shortest integer form ("2", never "2.0" or
// "2e0"), and any other number panics, which D6 turns into FAILED. It is DEPTH-BOUNDED
// at MAX_CANON_DEPTH=100: input nested deeper trips a controlled panic that D6 turns
// into FAILED (anti-DoS). Signed bodies are flat, so a valid bundle never nears it.
//
// Library, with the allow-list legacy-ok or a given one:
//
//	result := VerifySepBundle(bundle, &pinnedHex)
//	result := VerifyWithRule(bundle, &pinnedHex, allowList)
//
// Command line, which prints PASS or FAIL per step, "OVERALL: <verdict>", the suite
// class, key trust, time evidence and continuity, and exits 0, 1, 3 or 4 (2 on usage):
//
//	go run verify.go <bundle.json> [--pubkey <key>] [--allow <list>]
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// The suites this verifier implements (VERIFICATION_RULE.md section 2).
const (
	suiteS1 = "Ed25519-SHA256-JCS"
	suiteS2 = "ML-DSA-65+Ed25519-SHA256-JCS"
)

// suiteClass reports each implemented suite's class (rule section 6).
var suiteClass = map[string]string{suiteS1: "classical", suiteS2: "hybrid"}

// allowLists are the named allow-lists of rule section 4; legacy-ok is the default.
var allowLists = map[string][]string{
	"legacy-ok":   {suiteS1, suiteS2},
	"hybrid-only": {suiteS2},
}

// formatVersions are the registered format versions (rule section 3).
var formatVersions = map[string]struct{}{"1.0": {}, "2.0": {}}

var suiteIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$`)
var formatVersionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)

func isWellFormedSuiteID(v interface{}) bool {
	s, ok := v.(string)
	return ok && suiteIDRe.MatchString(s)
}

func isWellFormedFormatVersion(v interface{}) bool {
	s, ok := v.(string)
	return ok && len(s) <= 16 && formatVersionRe.MatchString(s)
}

// parseAllowList reads legacy-ok, hybrid-only, or comma-separated well-formed suite
// identifiers; ok is false when the list is malformed.
func parseAllowList(spec string) ([]string, bool) {
	// post-quantum was the S2 shorthand before version 2 of the rule; it is now a usage error
	// (section 4), not a suite identifier, so no option calls the hybrid post-quantum.
	if spec == "post-quantum" {
		return nil, false
	}
	if l, named := allowLists[spec]; named {
		return l, true
	}
	ids := strings.Split(spec, ",")
	for _, id := range ids {
		if !suiteIDRe.MatchString(id) {
			return nil, false
		}
	}
	return ids, true
}

// suite is one implemented signature suite: its key well-formedness and its signature check.
type suite struct {
	keyOK func(pub string) bool
	sigOK func(pub, msg, sig string) bool
}

var suites = map[string]suite{
	suiteS1: {keyOK: wellFormedKey, sigOK: sigOk},
	suiteS2: {keyOK: wellFormedCompositeKey, sigOK: compositeSigOk},
}

// MaxCanonDepth bounds canonicalization recursion (anti-DoS). Mirrors the engine
// canonical.ts MAX_CANON_DEPTH: input nested deeper than this trips a controlled
// panic (recovered by VerifySepBundle => FAILED) instead of a stack overflow.
const MaxCanonDepth = 100

// sepReceiptFields is the EXACT canonical field set of a signed SEP receipt
// (mirrors src/sep/receipt.ts SEP_RECEIPT_FIELDS). The structural floor requires
// a receipt to carry exactly these 15 keys: no more, no less, no rename, no
// "__proto__" injection.
var sepReceiptFields = []string{
	"receipt_id", "receipt_version", "algorithm", "timestamp", "request_id",
	"method", "tool_name", "decision", "reason", "policy_reference",
	"arguments_hash", "previous_receipt_hash", "gateway_id", "public_key", "signature",
}

// sepCheckpointFields is the EXACT canonical field set of a signed SEP checkpoint
// (mirrors src/sep/checkpoint.ts SEP_CHECKPOINT_FIELDS): exactly these 7 keys.
var sepCheckpointFields = []string{
	"algorithm", "gateway_id", "generated_at", "head_leaf_hash", "leaf_count", "merkle_root", "signature",
}

// ---------------------------------------------------------------------------
// Canonicalization (mirror of engine `canonicalize`), depth-bounded.
// ---------------------------------------------------------------------------

// canon serializes a decoded JSON value to the canonical byte string. The input
// must be the result of json.Unmarshal with UseNumber() so that:
//   - objects are map[string]interface{}
//   - arrays are []interface{}
//   - numbers are json.Number (preserving the exact source literal)
//   - strings are string, booleans bool, null nil
//
// It is depth-bounded: nesting beyond MaxCanonDepth panics with a controlled
// error (recovered by VerifySepBundle => FAILED), matching the engine canonical.ts
// which throws at depth > MAX_CANON_DEPTH and lets the try/catch fail closed.
func canon(v interface{}) string {
	return canonRec(v, 0)
}

func canonRec(v interface{}, depth int) string {
	if depth > MaxCanonDepth {
		// Controlled failure: D7 anti-DoS. Recovered by VerifySepBundle => FAILED.
		panic(fmt.Sprintf("canon: input nesting exceeds %d levels", MaxCanonDepth))
	}
	switch t := v.(type) {
	case nil:
		return "null"
	case bool:
		if t {
			return "true"
		}
		return "false"
	case json.Number:
		// JCS / RFC 8785 (T2): an INTEGRAL number canonicalizes to its shortest
		// integer form ("2", never "2.0" / "2e0" / "2.0e0"), matching JS
		// JSON.stringify of an integer byte-for-byte. SEP signed numeric fields
		// (checkpoint.leaf_count, proof leaf_index/leaf_count) are integers, so a
		// value re-encoded as 2.0 / 2e0 canonicalizes IDENTICALLY to 2 and its
		// signature still verifies on all six stacks. R3 safe-integer floor:
		// normalizeNumber PANICS (recovered -> FAILED) on any number that is not a
		// JS-safe integer, so a >2^53 / non-integral / non-finite literal fails
		// closed here exactly as JS's Number.isSafeInteger guard does.
		return normalizeNumber(t.String())
	case float64:
		// UseNumber() means floats normally don't appear, but if one does, apply the
		// same R3 safe-integer floor so a stray float64 matches JS output or fails
		// closed identically.
		return safeIntegerFormat(t)
	case string:
		return encodeJSONString(t)
	case []interface{}:
		parts := make([]string, len(t))
		for i, e := range t {
			parts[i] = canonRec(e, depth+1)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case map[string]interface{}:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) }) // as Object.keys().sort()
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = encodeJSONString(k) + ":" + canonRec(t[k], depth+1)
		}
		return "{" + strings.Join(parts, ",") + "}"
	default:
		// Any other type should never appear (json.Number/float64 are handled
		// above); fall back to a marshalled form to avoid a silent panic.
		b, _ := json.Marshal(t)
		return string(b)
	}
}

// lessUTF16 orders two strings by their UTF-16 code units, as JavaScript's sort does and RFC 8785
// section 3.2.3 requires. Byte order (sort.Strings) differs for a character above U+FFFF against
// one from U+E000 to U+FFFF: "\U0001F600" (UTF-16 D83D DE00) sorts before "ﬁ" here.
func lessUTF16(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

// maxSafeInteger is Number.MAX_SAFE_INTEGER = 2^53 - 1. A JS-safe integer is an
// integer whose absolute value does not exceed this: the exact set JS's
// Number.isSafeInteger accepts and the exact set that round-trips identically
// through JSON.parse (IEEE-754 double) on every stack.
const maxSafeInteger = 9007199254740991 // 2^53 - 1

// numberFloorPanic is the floor's panic value, so verifyBundle's recover can tell it from any other
// panic: the structural check's type table refuses the same number first, and that failure is
// reported; any other panic is reported as verifier_exception.
type numberFloorPanic string

// structuralFailed reports whether the structural check ran and failed.
func structuralFailed(steps []Step) bool {
	for _, s := range steps {
		if s.Name == "structural" && !s.OK {
			return true
		}
	}
	return false
}

// normalizeNumber implements the T2 (JCS / RFC 8785) integral-number rule for a
// json.Number's source literal AND the R3 safe-integer floor. If the value is a
// JS-safe integer, return its shortest integer form ("2", never "2.0" / "2e0" /
// "2.0e0" / "2E0"), matching JS JSON.stringify of an integer byte-for-byte. Any
// number that is NOT a JS-safe integer (|value| > 2^53-1, non-integral, or
// non-finite) PANICS with a controlled error (recovered by VerifySepBundle ->
// FAILED), so a literal JS silently rounds (e.g. 9007199254740993 -> 2^53) cannot
// VERIFY here while FAILing on JS: all six stacks reject it identically.
func normalizeNumber(lit string) string {
	// Int64 fast path: literals with no '.', 'e', or 'E' parse directly. Enforce the
	// safe-integer range on the exact integer value (no float rounding on this path).
	if i, err := strconv.ParseInt(lit, 10, 64); err == nil {
		if i > maxSafeInteger || i < -maxSafeInteger {
			panic(numberFloorPanic("canon: integer literal exceeds Number.MAX_SAFE_INTEGER"))
		}
		return strconv.FormatInt(i, 10)
	}
	// Float path: JCS / RFC 8785 serializes numbers as IEEE-754 doubles (exactly what JS
	// JSON.parse and Python json.loads produce), so round via float64, NOT big.Float, or a
	// sub-ULP literal like "2.0000000000000001" would canonicalize differently here than on the
	// JS/Python stacks (a cross-stack divergence). A parse error (e.g. "1e400" -> ±Inf with
	// ErrRange) fails closed, matching JS Infinity/isSafeInteger rejection.
	f, err := strconv.ParseFloat(lit, 64)
	if err != nil {
		panic(numberFloorPanic("canon: number literal is non-finite or unparseable as a float64"))
	}
	return safeIntegerFormat(f)
}

// safeIntegerFormat enforces the R3 safe-integer floor on an already-parsed
// float64 and returns its shortest integer form. It PANICS (recovered -> FAILED)
// when f is non-finite, non-integral, or outside [-(2^53-1), 2^53-1], i.e.
// whenever JS's Number.isSafeInteger(f) would be false, so a stray float64
// (Inf/NaN/2.5/2^53) rejects on every stack identically. Because the range check
// runs before the int64 conversion, int64(f) is always well-defined here.
func safeIntegerFormat(f float64) string {
	if f > maxSafeInteger || f < -maxSafeInteger {
		panic(numberFloorPanic("canon: number is not a JS-safe integer (out of range or non-finite)"))
	}
	if f != float64(int64(f)) {
		panic(numberFloorPanic("canon: number is not a JS-safe integer (non-integral)"))
	}
	return strconv.FormatInt(int64(f), 10)
}

// encodeJSONString writes a JSON string as RFC 8785 section 3.2.2.2 does, which is
// what JS JSON.stringify writes for a well-formed string: the quotation mark and the
// backslash escaped, the five control characters with a short escape written that way
// (\b \f \n \r \t), every other character below U+0020 as \u00xx in lowercase hex,
// and every other character as its UTF-8 bytes (so <, >, &, U+2028 and U+2029 are
// written as they are). The string comes from the strict UTF-8 reader, so it holds
// no invalid UTF-8 and no unpaired surrogate.
func encodeJSONString(s string) string {
	const hexDigits = "0123456789abcdef"
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte(hexDigits[r>>4])
				b.WriteByte(hexDigits[r&0xf])
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// ---------------------------------------------------------------------------
// Hash helpers
// ---------------------------------------------------------------------------

func shaHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// leafHash = sha256(utf8(canon(full receipt))), no domain prefix (§3).
func leafHash(receipt map[string]interface{}) string {
	return shaHex([]byte(canon(receipt)))
}

// nodeHash = sha256(rawbytes(left) || rawbytes(right)) where left/right are
// 32-byte hex digests (§5). Returns "" if either side is not valid hex.
func nodeHash(leftHex, rightHex string) string {
	l, e1 := hex.DecodeString(leftHex)
	r, e2 := hex.DecodeString(rightHex)
	if e1 != nil || e2 != nil {
		return ""
	}
	return shaHex(append(append([]byte{}, l...), r...))
}

// canonicalTree is the tree of §5 over the recomputed leaves (an odd node is promoted, never
// duplicated): its root and, for each index, the siblings and directions of that leaf's canonical
// proof. A bundle's proofs must equal these: a proof that walks to some other root its checkpoint
// signs (padding, a hidden subtree, a duplicated odd node, a reversed orientation) is not the
// bundle's tree.
func canonicalTree(leaves []string) (string, [][]string, [][]string) {
	if len(leaves) == 0 {
		return "", nil, nil
	}
	levels := [][]string{leaves}
	for len(levels[len(levels)-1]) > 1 {
		level := levels[len(levels)-1]
		next := make([]string, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 < len(level) {
				next = append(next, nodeHash(level[i], level[i+1]))
			} else {
				next = append(next, level[i]) // promote odd
			}
		}
		levels = append(levels, next)
	}
	sibs := make([][]string, len(leaves))
	dirs := make([][]string, len(leaves))
	for leafIndex := range leaves {
		sibs[leafIndex], dirs[leafIndex] = []string{}, []string{}
		index := leafIndex
		for depth := 0; depth < len(levels)-1; depth++ {
			level := levels[depth]
			if index%2 == 1 {
				sibs[leafIndex] = append(sibs[leafIndex], level[index-1])
				dirs[leafIndex] = append(dirs[leafIndex], "left")
			} else if index+1 < len(level) {
				sibs[leafIndex] = append(sibs[leafIndex], level[index+1])
				dirs[leafIndex] = append(dirs[leafIndex], "right")
			}
			index /= 2
		}
	}
	return levels[len(levels)-1][0], sibs, dirs
}

// sameStrings reports whether list is exactly want: the same length, each element the same string.
func sameStrings(list []interface{}, want []string) bool {
	if len(list) != len(want) {
		return false
	}
	for i, v := range list {
		if s, ok := v.(string); !ok || s != want[i] {
			return false
		}
	}
	return true
}

// strip returns a shallow copy of m without field f (mirrors engine `strip`).
func strip(m map[string]interface{}, f string) map[string]interface{} {
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		if k != f {
			out[k] = v
		}
	}
	return out
}

// hasExactKeys reports whether m carries EXACTLY the given canonical fields: no
// extra, missing, renamed, duplicate, or "__proto__"-injected key. Mirrors the
// engine hasExactKeys: own-key-count == len(fields) AND each field present as an
// own property. A nil/non-object value fails. (A JSON-parsed "__proto__" is an
// ordinary Go map key, so a 16th key fails the count; a duplicate JSON key is
// collapsed by the decoder, dropping the count below the required size, which
// also fails; both reject, matching the engine's intent.)
func hasExactKeys(m map[string]interface{}, fields []string) bool {
	if m == nil {
		return false
	}
	if len(m) != len(fields) {
		return false
	}
	for _, f := range fields {
		if _, ok := m[f]; !ok {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Key validation: small-order + non-canonical-y rejection
// ---------------------------------------------------------------------------

var smallOrderKeys = map[string]struct{}{}

func init() {
	add := func(h string) { smallOrderKeys[h] = struct{}{} }
	add(strings.Repeat("00", 32))
	add(strings.Repeat("00", 31) + "80")
	add("01" + strings.Repeat("00", 31))
	add("01" + strings.Repeat("00", 30) + "80")
	add("ec" + strings.Repeat("ff", 30) + "7f")
	add("ec" + strings.Repeat("ff", 31))
	add("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")
	add("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
	add("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85")
	add("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa")
}

// ed25519P = 2^255 - 19
var ed25519P = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

// isHex reports whether s is exactly n lowercase hex chars.
func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < n; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// isCanonicalY decodes the little-endian y (top sign bit cleared) and reports
// whether y < p. Non-canonical encodings (y >= p) are rejected.
func isCanonicalY(h string) bool {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 32 {
		return false
	}
	y := new(big.Int)
	for i := 31; i >= 0; i-- {
		v := b[i]
		if i == 31 {
			v &= 0x7f
		}
		y.Lsh(y, 8)
		y.Or(y, big.NewInt(int64(v)))
	}
	return y.Cmp(ed25519P) < 0
}

// wellFormedKey mirrors the engine: 64 lowercase hex, not a small-order
// encoding, canonical y, and a decodable Ed25519 point. ed25519 in Go's stdlib
// accepts any 32 bytes as a public key; the small-order + canonical-y screens
// are what enforce soundness here, matching the engine's createPublicKey guard
// which rejects the same set.
func wellFormedKey(h string) bool {
	if !isHex(h, 64) {
		return false
	}
	if _, bad := smallOrderKeys[h]; bad {
		return false
	}
	if !isCanonicalY(h) {
		return false
	}
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return false
	}
	return true
}

// sigOk verifies an Ed25519 signature (hex) by pubHex over the UTF-8 message.
// Rejects malformed keys, non-128-hex signatures, and all-zero signatures
// (mirrors the engine verifyHex guards).
func sigOk(pubHex, msg, sigHex string) bool {
	if !wellFormedKey(pubHex) || !isHex(sigHex, 128) {
		return false
	}
	// R. crypto/ed25519 accepts one of small order where the equation holds; other libraries do not (SPEC.md section 2).
	if _, small := smallOrderKeys[sigHex[:64]]; small {
		return false
	}
	allZero := true
	for i := 0; i < len(sigHex); i++ {
		if sigHex[i] != '0' {
			allZero = false
			break
		}
	}
	if allZero {
		return false
	}
	pub, err := hex.DecodeString(pubHex)
	if err != nil {
		return false
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), []byte(msg), sig)
}

// ---------------------------------------------------------------------------
// ML-DSA-65+Ed25519 composite (VERIFICATION_RULE.md section 2)
// ---------------------------------------------------------------------------

// The composite is len32(a)||a||len32(b)||b, a the ML-DSA-65 component and b the Ed25519
// one, big-endian 32-bit lengths. With the lengths fixed, the length fields are fixed hex.
const (
	compositeKeyHexLen = 2 * (4 + mldsa.MLDSA65PublicKeySize + 4 + ed25519.PublicKeySize) // 3984
	compositeSigHexLen = 2 * (4 + mldsa.MLDSA65SignatureSize + 4 + ed25519.SignatureSize) // 6762
	keyMLDSALen        = "000007a0"                                                       // 1952
	keyEdLen           = "00000020"                                                       // 32
	sigMLDSALen        = "00000ced"                                                       // 3309
	sigEdLen           = "00000040"                                                       // 64
)

// splitCompositeKey returns the ML-DSA-65 and Ed25519 key halves (hex) of a well-formed
// composite key encoding; ok is false otherwise.
func splitCompositeKey(h string) (mlHex, edHex string, ok bool) {
	const m = 2 * mldsa.MLDSA65PublicKeySize
	if !isHex(h, compositeKeyHexLen) || h[0:8] != keyMLDSALen || h[8+m:16+m] != keyEdLen {
		return "", "", false
	}
	return h[8 : 8+m], h[16+m:], true
}

// wellFormedCompositeKey: the composite key of rule section 2 in lowercase hex, whose
// Ed25519 component meets the Ed25519 condition (rule section 5) and whose ML-DSA-65
// component is not degenerate.
func wellFormedCompositeKey(h string) bool {
	ml, ed, ok := splitCompositeKey(h)
	return ok && !degenerateMLDSAKey(ml) && wellFormedKey(ed)
}

// degenerateMLDSAKey reports whether an ML-DSA-65 public key (hex) has t1 all zero. The key is
// rho (32 bytes) then t1 (1920 bytes); with t1 = 0, z = 0 and h = 0 give a signature on any
// message computable from the key alone (FIPS 204, Algorithm 8), so that one encoding is
// refused. It is not a strength test (rule section 5): other t1 values admit the same signature.
func degenerateMLDSAKey(mlHex string) bool {
	return strings.Trim(mlHex[64:], "0") == ""
}

// compositeSigOk verifies a composite signature: the ML-DSA-65 component (pure ML-DSA,
// empty context) AND the Ed25519 component through the strict sigOk path.
func compositeSigOk(pubHex, msg, sigHex string) bool {
	const s = 2 * mldsa.MLDSA65SignatureSize
	mlKeyHex, edKeyHex, ok := splitCompositeKey(pubHex)
	if !ok || degenerateMLDSAKey(mlKeyHex) || !wellFormedKey(edKeyHex) {
		return false
	}
	if !isHex(sigHex, compositeSigHexLen) || sigHex[0:8] != sigMLDSALen || sigHex[8+s:16+s] != sigEdLen {
		return false
	}
	mlKey, err := hex.DecodeString(mlKeyHex)
	if err != nil {
		return false
	}
	mlSig, err := hex.DecodeString(sigHex[8 : 8+s])
	if err != nil {
		return false
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), mlKey)
	if err != nil {
		return false
	}
	if mldsa.Verify(pk, []byte(msg), mlSig, nil) != nil { // nil options: the empty context
		return false
	}
	return sigOk(edKeyHex, msg, sigHex[16+s:])
}

// ---------------------------------------------------------------------------
// Unambiguous JSON (VERIFICATION_RULE.md section 4): strict UTF-8, no member name
// repeated in any object (names compared after escape decoding), nesting at most 1024,
// nothing after the value. Mirrors src/sep/strict-json.ts.
// ---------------------------------------------------------------------------

const maxJSONDepth = 1024

func checkUnambiguous(raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("not valid UTF-8")
	}
	if hasUnpairedSurrogateEscape(raw) {
		return errors.New("a string holds an unpaired surrogate escape")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := walkJSONValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("content after the JSON value")
	}
	return nil
}

// hasUnpairedSurrogateEscape reports whether a JSON string in raw holds a \u escape in
// D800-DFFF that is not one half of a high-low pair. encoding/json decodes such an escape to
// U+FFFD, so two different texts would read as one value, while the JavaScript verifiers keep
// the lone surrogate and fail it (VERIFICATION_RULE.md section 4, before step 1). Unescaped
// surrogates cannot occur in valid UTF-8, which checkUnambiguous checks first. A malformed
// escape returns false here and is refused by the decoder.
func hasUnpairedSurrogateEscape(raw []byte) bool {
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}
		if i+1 >= len(raw) {
			return false
		}
		if raw[i+1] != 'u' {
			i++ // skip the escaped character
			continue
		}
		u, ok := hex4(raw, i+2)
		if !ok {
			return false
		}
		if u >= 0xDC00 && u <= 0xDFFF {
			return true // a low surrogate with no high surrogate before it
		}
		if u >= 0xD800 && u <= 0xDBFF {
			if i+11 < len(raw) && raw[i+6] == '\\' && raw[i+7] == 'u' {
				if l, ok := hex4(raw, i+8); ok && l >= 0xDC00 && l <= 0xDFFF {
					i += 11 // the pair's two escapes
					continue
				}
			}
			return true // a high surrogate not followed at once by a low one
		}
		i += 5
	}
	return false
}

// hex4 reads the four hex digits of a \u escape starting at raw[at].
func hex4(raw []byte, at int) (rune, bool) {
	if at+4 > len(raw) {
		return 0, false
	}
	var u rune
	for _, c := range raw[at : at+4] {
		switch {
		case c >= '0' && c <= '9':
			u = u<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			u = u<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			u = u<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	return u, true
}

func walkJSONValue(dec *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return errors.New("nesting deeper than 1024")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, isDelim := tok.(json.Delim)
	if !isDelim {
		return nil
	}
	switch d {
	case '{':
		names := map[string]struct{}{}
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return err
			}
			name, ok := k.(string)
			if !ok {
				return errors.New("member name is not a string")
			}
			if _, repeated := names[name]; repeated {
				return fmt.Errorf("member name %q repeated in one object", name)
			}
			names[name] = struct{}{}
			if err := walkJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walkJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("unexpected delimiter")
	}
	_, err = dec.Token() // the closing delimiter
	return err
}

// parseBundleText applies checkUnambiguous, then decodes with UseNumber.
func parseBundleText(raw []byte) (interface{}, error) {
	if err := checkUnambiguous(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v interface{}
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

// Step is one named check result.
type Step struct {
	Name string
	OK   bool
}

// Result is the verdict plus per-step detail.
type Result struct {
	Verdict        string // "VERIFIED" | "FAILED" | "UNSUPPORTED_PROFILE"
	Reason         string // for FAILED: "malformed" (rule step 1), "policy" (step 3), "verification" (step 4)
	Note           string // why a step 1 to 3 verdict was reached
	IssuerVerified bool
	Pinned         bool
	SuiteClass     string // "classical", "hybrid", or "" for a suite this verifier does not know
	KeyTrust       string // "pinned" only for a VERIFIED bundle whose key equals the pin; else "none"
	Steps          []Step
}

// ExitCode maps a result to the exit codes of rule section 6.
func (r Result) ExitCode() int {
	switch {
	case r.Verdict == "VERIFIED":
		return 0
	case r.Verdict == "UNSUPPORTED_PROFILE":
		return 3
	case r.Reason == "policy":
		return 4
	}
	return 1
}

// hasProofShape: exactly the five proof members; siblings and directions arrays of equal
// length (present and empty in a one-receipt bundle); siblings 64 lowercase hex;
// directions "left" or "right".
func hasProofShape(p map[string]interface{}) bool {
	if !hasExactKeys(p, []string{"leaf_hash", "leaf_index", "siblings", "directions", "merkle_root"}) {
		return false
	}
	sibs, ok1 := asSlice(p["siblings"])
	dirs, ok2 := asSlice(p["directions"])
	if !ok1 || !ok2 || len(sibs) != len(dirs) {
		return false
	}
	for _, s := range sibs {
		if ss, ok := asString(s); !ok || !isHex(ss, 64) {
			return false
		}
	}
	for _, d := range dirs {
		if ds, ok := asString(d); !ok || (ds != "left" && ds != "right") {
			return false
		}
	}
	return true
}

// structuralOK is the §6.1 floor under a suite: a well-formed bundle key, receipts > 0,
// one proof per receipt, every receipt with exactly the 15 canonical fields.
func structuralOK(bundle map[string]interface{}, s suite) bool {
	pub, _ := asString(bundle["public_key"])
	receipts, _ := asSlice(bundle["receipts"])
	proofs, _ := asSlice(bundle["merkle_proofs"])
	if !s.keyOK(pub) || !envelopeMembersOK(bundle) || len(receipts) == 0 || len(proofs) != len(receipts) {
		return false
	}
	for _, r := range receipts {
		m, _ := asMap(r)
		if !hasExactKeys(m, sepReceiptFields) || !flatMembers(m) || !typedMembers(m, receiptTypes) {
			return false
		}
	}
	return true
}

// sepEnvelopeFields is the envelope's required member set (VERIFICATION_RULE.md section 3). The
// members are checked at step 4 only, so a bundle of a format version this verifier does not
// implement still gets UNSUPPORTED_PROFILE.
var sepEnvelopeFields = []string{
	"schema_version", "bundle_id", "algorithm", "generated_at", "gateway_id", "public_key", "policy_reference",
	"receipts", "merkle_root", "merkle_proofs", "checkpoint", "offline_capable",
}

// envelopeMembersOK reports whether the envelope has every required member and, besides them, only
// the three optional members the published Python emitter writes, each of the type it writes:
// roughtime_attestations an array, batch_metadata and identity_metadata an object or null. None of
// them is signed or read.
func envelopeMembersOK(m map[string]interface{}) bool {
	required := make(map[string]bool, len(sepEnvelopeFields))
	for _, k := range sepEnvelopeFields {
		if _, ok := m[k]; !ok {
			return false
		}
		required[k] = true
	}
	for k, v := range m {
		if required[k] {
			continue
		}
		switch k {
		case "roughtime_attestations":
			if _, ok := v.([]interface{}); !ok {
				return false
			}
		case "batch_metadata", "identity_metadata":
			if _, ok := v.(map[string]interface{}); !ok && v != nil {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// isSafeIntegerValue reports whether v is a number whose value is an integer of magnitude at most
// 2^53 - 1, as Number.isSafeInteger does after JSON.parse. It does not depend on the width of int.
func isSafeIntegerValue(v interface{}) bool {
	var f float64
	switch t := v.(type) {
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return i <= maxSafeInteger && i >= -maxSafeInteger
		}
		g, err := t.Float64()
		if err != nil {
			return false
		}
		f = g
	case float64:
		f = t
	default:
		return false
	}
	return f >= -maxSafeInteger && f <= maxSafeInteger && f == math.Trunc(f) // NaN fails the first test
}

func isStringValue(v interface{}) bool { _, ok := v.(string); return ok }

func isHex64OrEmpty(v interface{}) bool {
	s, ok := v.(string)
	return ok && (s == "" || isHex(s, 64))
}

func isHex64Value(v interface{}) bool {
	s, ok := v.(string)
	return ok && isHex(s, 64)
}

// receiptTypes and checkpointTypes give the exact type of each signed member (VERIFICATION_RULE.md
// section 3), as the emitter writes it. request_id may also be a safe integer. The receipt
// timestamp's grammar is checked with the chain.
var receiptTypes = map[string]func(interface{}) bool{
	"receipt_id": isStringValue, "receipt_version": func(v interface{}) bool { s, ok := v.(string); return ok && s == "1.0" },
	"algorithm": isStringValue, "timestamp": isStringValue,
	"request_id": func(v interface{}) bool { return v == nil || isStringValue(v) || isSafeIntegerValue(v) },
	"method":     isStringValue, "tool_name": isStringValue,
	"decision": func(v interface{}) bool { s, ok := v.(string); return ok && (s == "PERMITTED" || s == "DENIED") },
	"reason":   isStringValue, "policy_reference": isStringValue, "arguments_hash": isHex64OrEmpty,
	"previous_receipt_hash": isHex64OrEmpty, "gateway_id": isStringValue, "public_key": isStringValue,
	"signature": isStringValue,
}

var checkpointTypes = map[string]func(interface{}) bool{
	"algorithm": isStringValue, "gateway_id": isStringValue, "generated_at": validTimestamp,
	"head_leaf_hash": isHex64Value, "leaf_count": isSafeIntegerValue, "merkle_root": isHex64Value,
	"signature": isStringValue,
}

func typedMembers(m map[string]interface{}, types map[string]func(interface{}) bool) bool {
	for k, ok := range types {
		if !ok(m[k]) {
			return false
		}
	}
	return true
}

// flatMembers reports whether no member of a signed body (a receipt, the checkpoint) is an object
// or an array. A nested value would be canonicalized by key order, where implementations have
// differed, and no member of the format holds one.
func flatMembers(m map[string]interface{}) bool {
	for _, v := range m {
		switch v.(type) {
		case map[string]interface{}, []interface{}:
			return false
		}
	}
	return true
}

// VerifySepBundle verifies under the default allow-list, legacy-ok (both suites).
func VerifySepBundle(bundle map[string]interface{}, expectedPublicKey *string) Result {
	return VerifyWithRule(bundle, expectedPublicKey, allowLists["legacy-ok"])
}

// VerifyWithRule applies VERIFICATION_RULE.md steps 1 to 3, then the verification of step 4.
// expectedPublicKey may be nil (integrity only) or the pinned key, which must be a
// well-formed key of the bundle's suite.
func VerifyWithRule(v interface{}, expectedPublicKey *string, allow []string) Result {
	bundle, _ := asMap(v)
	if bundle == nil {
		bundle = map[string]interface{}{}
	}
	pinned := expectedPublicKey != nil
	alg, _ := asString(bundle["algorithm"])
	decided := func(verdict, reason, step, note string) Result {
		return Result{Verdict: verdict, Reason: reason, Note: note, Pinned: pinned, SuiteClass: suiteClass[alg],
			KeyTrust: "none", Steps: []Step{{Name: step, OK: false}}}
	}
	// Step 1: malformed input is FAILED before anything else is read.
	if !isWellFormedSuiteID(bundle["algorithm"]) {
		return decided("FAILED", "malformed", "suite_identifier", "the envelope suite identifier is absent or malformed")
	}
	if !isWellFormedFormatVersion(bundle["schema_version"]) {
		return decided("FAILED", "malformed", "format_version", "schema_version is absent or malformed")
	}
	s, implemented := suites[alg]
	if implemented && pinned && !s.keyOK(*expectedPublicKey) {
		// A well-formed key of another registered suite is not malformed: the relying party pinned a
		// key of a suite the bundle is not signed under, a policy failure (exit 4).
		r := decided("FAILED", "malformed", "gateway_key_match", fmt.Sprintf("the pin is invalid: not a well-formed public key of suite %q", alg))
		for _, other := range []string{suiteS1, suiteS2} {
			if other != alg && suites[other].keyOK(*expectedPublicKey) {
				r = decided("FAILED", "policy", "gateway_key_match", fmt.Sprintf("the pin is a public key of suite %q, not of the bundle's suite %q", other, alg))
				break
			}
		}
		r.Steps = []Step{{Name: "structural", OK: structuralOK(bundle, s)}, {Name: "gateway_key_match", OK: false}}
		return r
	}
	// Step 2: a well-formed suite or format version this verifier does not implement.
	if !implemented {
		return decided("UNSUPPORTED_PROFILE", "", "suite_support", fmt.Sprintf("this verifier does not implement suite %q", alg))
	}
	fv, _ := asString(bundle["schema_version"])
	if _, ok := formatVersions[fv]; !ok {
		return decided("UNSUPPORTED_PROFILE", "", "format_version_support", fmt.Sprintf("this verifier does not implement format version %q", fv))
	}
	// Step 3: the relying party's allow-list.
	allowed := false
	for _, a := range allow {
		if a == alg {
			allowed = true
		}
	}
	if !allowed {
		return decided("FAILED", "policy", "allow_list", fmt.Sprintf("suite %q is not in the allow-list", alg))
	}
	return verifyBundle(bundle, alg, s, expectedPublicKey)
}

func asString(v interface{}) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func asMap(v interface{}) (map[string]interface{}, bool) {
	m, ok := v.(map[string]interface{})
	return m, ok
}

func asSlice(v interface{}) ([]interface{}, bool) {
	s, ok := v.([]interface{})
	return s, ok
}

// canonicalTimestampRe is the EXACT canonical SEP timestamp grammar (T1a): a
// 4-digit year, 2-digit month/day, 'T', 2-digit hour/minute/second, a literal
// '.', EXACTLY 3 fractional digits, and a literal uppercase 'Z', precisely what
// Date.prototype.toISOString() emits. The character class is the LITERAL [0-9]
// (NOT \d): Go's \d, like Python's, matches Unicode digits, which would diverge
// across stacks. Anchored ^...$ so no leading/trailing slop is accepted.
var canonicalTimestampRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$`)

// isLeap reports whether y is a Gregorian leap year, by PURE INTEGER ARITHMETIC
// (T1b): divisible by 4, except centuries unless divisible by 400.
func isLeap(y int) bool {
	return y%4 == 0 && (y%100 != 0 || y%400 == 0)
}

// daysInMonth returns the number of days in month m (1..12) of year y, by PURE
// INTEGER ARITHMETIC (T1b): NO date library.
func daysInMonth(y, m int) int {
	days := [12]int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	if m == 2 && isLeap(y) {
		return 29
	}
	return days[m-1]
}

// validTimestamp implements the canonical SEP timestamp validation (T1): a value
// is VALID iff it is a string matching canonicalTimestampRe (T1a) AND its
// calendar fields are in range, computed with PURE INTEGER ARITHMETIC and NO date
// library (T1b). Because the regex fixes the field widths, slicing is safe and
// strconv.Atoi cannot fail on the captured digit runs. Replaces all native date
// parsing (no time.Parse / Date.parse / fromisoformat); ordering is done by the
// caller as a lexicographic STRING compare on the fixed-width zero-padded form.
func validTimestamp(v interface{}) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	if !canonicalTimestampRe.MatchString(s) {
		return false
	}
	// Fixed positions guaranteed by the anchored regex:
	//   0123456789...  YYYY-MM-DDTHH:MM:SS.mmmZ
	year, _ := strconv.Atoi(s[0:4])
	month, _ := strconv.Atoi(s[5:7])
	day, _ := strconv.Atoi(s[8:10])
	hour, _ := strconv.Atoi(s[11:13])
	minute, _ := strconv.Atoi(s[14:16])
	second, _ := strconv.Atoi(s[17:19])
	if month < 1 || month > 12 {
		return false
	}
	if day < 1 || day > daysInMonth(year, month) {
		return false
	}
	if hour > 23 {
		return false
	}
	if minute > 59 {
		return false
	}
	if second > 59 {
		return false
	}
	return true
}

// verifyBundle is step 4 under the bundle's suite. The pin, if any, is already known to be
// a well-formed key of that suite.
//
// It NEVER throws (D6): any panic (type confusion, missing structure, or the
// depth-bounded canon tripping on a depth-bomb, D7) is recovered and mapped to
// a FAILED verdict, never propagated to the caller.
func verifyBundle(bundle map[string]interface{}, bundleAlgo string, su suite, expectedPublicKey *string) (res Result) {
	var steps []Step
	add := func(name string, ok bool) bool {
		steps = append(steps, Step{Name: name, OK: ok})
		return ok
	}

	// D6/D7: catch ALL panics and return FAILED instead of crashing. The floor's panic on a number
	// the structural check had already refused is reported as that check's failure; any other
	// panic is reported as verifier_exception.
	defer func() {
		if r := recover(); r != nil {
			reported := []Step{{Name: "verifier_exception", OK: false}}
			if _, floor := r.(numberFloorPanic); floor && structuralFailed(steps) {
				reported = steps
			}
			res = Result{
				Verdict:        "FAILED",
				Reason:         "verification",
				IssuerVerified: false,
				Pinned:         expectedPublicKey != nil,
				SuiteClass:     suiteClass[bundleAlgo],
				KeyTrust:       "none",
				Steps:          reported,
			}
		}
	}()

	// Extract receipts / proofs / public key with engine-faithful coercion.
	var receipts []map[string]interface{}
	if raw, ok := asSlice(bundle["receipts"]); ok {
		for _, r := range raw {
			if m, ok := asMap(r); ok {
				receipts = append(receipts, m)
			} else {
				// Non-object entry: keep a nil placeholder so length matches and
				// downstream checks fail cleanly.
				receipts = append(receipts, nil)
			}
		}
	}
	var proofs []map[string]interface{}
	if raw, ok := asSlice(bundle["merkle_proofs"]); ok {
		for _, p := range raw {
			if m, ok := asMap(p); ok {
				proofs = append(proofs, m)
			} else {
				proofs = append(proofs, nil)
			}
		}
	}
	// Every member read below as a string is read with its type checked: a member of another type,
	// or a missing one, fails the step that reads it. It never reads as "" (which would equal
	// another missing member, or the first receipt's empty previous_receipt_hash).
	pub, pubOK := asString(bundle["public_key"])
	bundleGatewayID, bundleGatewayIDOK := asString(bundle["gateway_id"])
	cp, cpIsMap := asMap(bundle["checkpoint"])

	// §6.1 structural floor, incl. STRICT receipt schema (D1): every receipt must
	// carry EXACTLY the 15 canonical fields (rejects extra/missing/renamed/duplicate
	// or "__proto__"-injected keys on every signed receipt).
	add("structural", structuralOK(bundle, su))

	// Proof shape: every proof has exactly its five members, in their exact shapes.
	proofShape := len(proofs) > 0
	for _, p := range proofs {
		if !hasProofShape(p) {
			proofShape = false
		}
	}
	add("proof_shape", proofShape)

	// One suite: every receipt and the checkpoint name the envelope's suite.
	oneSuite := len(receipts) > 0 && cpIsMap
	for _, r := range receipts {
		if ra, raOK := asString(r["algorithm"]); r == nil || !raOK || ra != bundleAlgo {
			oneSuite = false
		}
	}
	if ca, caOK := asString(cp["algorithm"]); !caOK || ca != bundleAlgo {
		oneSuite = false
	}
	add("one_suite", oneSuite)

	// §6.2 receipt signatures
	recSigs := len(receipts) > 0 && pubOK
	for _, r := range receipts {
		if r == nil {
			recSigs = false
			continue
		}
		sig, sigOK := asString(r["signature"])
		if !sigOK || !su.sigOK(pub, canon(strip(r, "signature")), sig) {
			recSigs = false
		}
	}
	add("receipt_signatures", recSigs)

	// Precompute leaves once (used by chain, merkle, checkpoint).
	leaves := make([]string, len(receipts))
	for i, r := range receipts {
		if r != nil {
			leaves[i] = leafHash(r)
		}
	}

	// §6.3 chain linkage + STRICT non-decreasing timestamps (D3, T1). For EVERY
	// receipt the timestamp must be VALID under the canonical SEP grammar +
	// integer calendar check (validTimestamp); an invalid one => FAIL. ORDERING:
	// because the canonical form is fixed-width zero-padded UTC, timestamps are
	// compared as PLAIN STRINGS (lexicographic): for i>0, ts[i] >= ts[i-1] as a
	// string compare (EQUAL allowed). The first receipt only needs to be VALID; no
	// epoch/Date conversion is used for ordering. prevTs holds the prior receipt's
	// timestamp string (havePrev guards the first iteration / a prior nil receipt).
	chain := len(receipts) > 0
	prevTs := ""
	havePrev := false
	for i, r := range receipts {
		if r == nil {
			chain = false
			havePrev = false // a nil receipt breaks the comparison anchor
			continue
		}
		expectPrev := ""
		if i > 0 {
			expectPrev = leaves[i-1]
		}
		// The first receipt's previous_receipt_hash is the empty STRING: null, false, 0 or a missing
		// member is not.
		prev, prevOK := asString(r["previous_receipt_hash"])
		if !prevOK || prev != expectPrev {
			chain = false
		}
		if !validTimestamp(r["timestamp"]) {
			chain = false    // invalid grammar / out-of-range calendar => fail
			havePrev = false // no usable anchor for the next receipt's ordering
			continue
		}
		tsStr := r["timestamp"].(string) // validTimestamp has checked that it is a string
		if havePrev && tsStr < prevTs {  // lexicographic; EQUAL allowed
			chain = false
		}
		prevTs = tsStr
		havePrev = true
	}
	add("chain_and_ordering", chain)

	// §6.4 merkle: recompute leaf, walk proof to a single root, per-proof claimed
	// root must match what it walks to (D4), index bijection.
	root := ""
	rootSet := false
	merkle := len(proofs) == len(receipts) && len(proofs) > 0
	// The canonical tree over the recomputed leaves, built only when every receipt is present.
	allReceipts := len(receipts) > 0
	for _, r := range receipts {
		if r == nil {
			allReceipts = false
		}
	}
	var treeRoot string
	var treeSibs, treeDirs [][]string
	if allReceipts {
		treeRoot, treeSibs, treeDirs = canonicalTree(leaves)
	} else {
		merkle = false
	}
	seen := map[int]struct{}{}
	for _, p := range proofs {
		if p == nil {
			merkle = false
			continue
		}
		// leaf_index
		idx, idxOK := numToInt(p["leaf_index"])
		if !idxOK {
			merkle = false
			continue
		}
		seen[idx] = struct{}{}
		// recomputed leaf must exist and match the proof's leaf_hash
		var recomputed string
		if idx >= 0 && idx < len(receipts) && receipts[idx] != nil {
			recomputed = leaves[idx]
		} else {
			recomputed = "" // null in engine
			merkle = false
		}
		leafHashField, leafHashOK := asString(p["leaf_hash"])
		if !leafHashOK || recomputed == "" || recomputed != leafHashField {
			merkle = false
		}
		// walk siblings/directions
		cur := leafHashField
		sibs, sibsIsArr := asSlice(p["siblings"])
		if !sibsIsArr {
			merkle = false
		}
		dirs, dirsIsArr := asSlice(p["directions"])
		// C1 MERKLE DIRECTIONS STRICTNESS: directions is UNSIGNED, so a rewritten
		// token like "right"->"RIGHT" must not silently walk to the correct root via
		// an else/ternary fallthrough. REQUIRE directions to be a well-formed array:
		// it is an array, len(directions)==len(siblings), and EVERY element is exactly
		// the literal string "left" or "right" (reject "RIGHT", "", 0, null, missing,
		// or any other token). Otherwise the merkle step FAILS. Mirrors Python and the
		// JS guard so all six stacks agree.
		dirsWellFormed := dirsIsArr && len(dirs) == len(sibs)
		if dirsWellFormed {
			for _, d := range dirs {
				ds, ok := asString(d)
				if !ok || (ds != "left" && ds != "right") {
					dirsWellFormed = false
					break
				}
			}
		}
		// SIBLING HEX STRICTNESS: siblings flow through hex.DecodeString (case-insensitive), so an
		// uppercased sibling decodes to identical bytes and VERIFIES on Go/JS while Python's lowercase
		// is_hex guard FAILs it -- a cross-stack split. Require lowercase 64-hex siblings everywhere.
		sibsWellFormed := true
		for _, s := range sibs {
			ss, ok := asString(s)
			if !ok || !isHex(ss, 64) {
				sibsWellFormed = false
				break
			}
		}
		if !dirsWellFormed || !sibsWellFormed {
			merkle = false
		}
		// The proof is the canonical proof for its index: its siblings and directions, in order.
		if idx < 0 || idx >= len(treeSibs) || !sameStrings(sibs, treeSibs[idx]) || !sameStrings(dirs, treeDirs[idx]) {
			merkle = false
		}
		// The walk reads siblings and directions unchecked: when any is not a string,
		// sibsWellFormed or dirsWellFormed above has already failed this step.
		for j := 0; j < len(sibs); j++ {
			sib, _ := asString(sibs[j])
			dir := ""
			if j < len(dirs) {
				dir, _ = asString(dirs[j])
			}
			if dir == "left" {
				cur = nodeHash(sib, cur)
			} else {
				cur = nodeHash(cur, sib)
			}
		}
		// D4: the proof's own claimed merkle_root must equal what it walks to.
		claimedRoot, claimedRootOK := asString(p["merkle_root"])
		if !claimedRootOK || claimedRoot != cur {
			merkle = false
		}
		if !rootSet {
			root = cur
			rootSet = true
		} else if root != cur {
			merkle = false
		}
	}
	// bijection: seen covers exactly 0..N-1
	if !rootSet || root != treeRoot { // the one root is the canonical tree's root
		merkle = false
	}
	bijection := len(seen) == len(receipts)
	for n := range seen {
		if !(n >= 0 && n < len(receipts)) {
			bijection = false
		}
	}
	add("merkle_and_bijection", merkle && bijection)

	// §6.5 mandatory signed checkpoint, STRICT schema (D2): EXACTLY the 7 canonical
	// fields AND algorithm == the envelope's suite, then signature + root/count/head
	// binding.
	cpOK := false
	if cpIsMap && hasExactKeys(cp, sepCheckpointFields) && flatMembers(cp) && typedMembers(cp, checkpointTypes) {
		cpAlgo, cpAlgoOK := asString(cp["algorithm"])
		sig, sigOK := asString(cp["signature"])
		mr, mrOK := asString(cp["merkle_root"])
		hlh, hlhOK := asString(cp["head_leaf_hash"])
		lc, lcOK := numToInt(cp["leaf_count"])
		lastLeaf := ""
		if len(leaves) > 0 {
			lastLeaf = leaves[len(leaves)-1]
		}
		cpOK = cpAlgoOK && sigOK && mrOK && hlhOK && pubOK &&
			cpAlgo == bundleAlgo &&
			su.sigOK(pub, canon(strip(cp, "signature")), sig) &&
			rootSet && mr == root &&
			lcOK && lc == len(receipts) &&
			hlh == lastLeaf
	}
	add("signed_checkpoint", cpOK)

	// §6.5b envelope consistency (D5): per-receipt identity + the UNSIGNED envelope
	// must agree with the signed/recomputed values, so nothing outside the signed
	// objects can mislead a consumer that reads the envelope.
	envelopeOK := len(receipts) > 0 && pubOK && bundleGatewayIDOK
	for _, r := range receipts {
		if r == nil {
			envelopeOK = false
			continue
		}
		rPub, rPubOK := asString(r["public_key"])
		if !rPubOK || rPub != pub { // every receipt signed under the bundle key
			envelopeOK = false
		}
		rGw, rGwOK := asString(r["gateway_id"])
		if !rGwOK || rGw != bundleGatewayID { // receipts <-> envelope gateway_id
			envelopeOK = false
		}
	}
	cpGatewayID, cpGatewayIDOK := "", false
	cpGeneratedAt, cpGeneratedAtOK := "", false
	if cpIsMap {
		cpGatewayID, cpGatewayIDOK = asString(cp["gateway_id"])
		cpGeneratedAt, cpGeneratedAtOK = asString(cp["generated_at"])
	}
	if !cpGatewayIDOK || !cpGeneratedAtOK { // no checkpoint object, or a member that is not a string
		envelopeOK = false
	}
	if cpGatewayID != bundleGatewayID { // checkpoint <-> envelope gateway_id
		envelopeOK = false
	}
	// T6: bind the UNSIGNED bundle.generated_at to the SIGNED checkpoint.generated_at
	// (equal by construction). This closes an unsigned-envelope generated_at lie.
	// bundle_id / schema_version / policy_reference / offline_capable are NOT bound
	// (no signed counterpart; documented residual).
	bundleGeneratedAt, bundleGeneratedAtOK := asString(bundle["generated_at"])
	if !bundleGeneratedAtOK || bundleGeneratedAt != cpGeneratedAt {
		envelopeOK = false
	}
	bundleMerkleRoot, bundleMerkleRootOK := asString(bundle["merkle_root"])
	if !bundleMerkleRootOK || !rootSet || bundleMerkleRoot != root { // envelope merkle_root <-> recomputed
		envelopeOK = false
	}
	add("envelope_consistency", envelopeOK)

	// §6.6 provenance (only when pinned; the pin was checked well-formed in step 1)
	pinned := expectedPublicKey != nil
	issuerVerified := pinned && pub == *expectedPublicKey
	if pinned {
		add("gateway_key_match", issuerVerified)
	}

	verdict, reason, keyTrust := "VERIFIED", "", "none"
	for _, st := range steps {
		if !st.OK {
			verdict, reason = "FAILED", "verification"
			break
		}
	}
	if verdict == "VERIFIED" && issuerVerified {
		keyTrust = "pinned"
	}
	// The issuer is verified only by a VERIFIED bundle: a matching key on a bundle that fails proves nothing.
	return Result{Verdict: verdict, Reason: reason, IssuerVerified: verdict == "VERIFIED" && issuerVerified, Pinned: pinned,
		SuiteClass: suiteClass[bundleAlgo], KeyTrust: keyTrust, Steps: steps}
}

// numToInt converts a json.Number (or rare float64) to an int. It requires an integral value that
// is a JS-safe integer, as the engine's strict === against an integer count does, and that this
// build's int can hold: on a 32-bit build int has 32 bits, and a value it cannot hold is refused,
// never truncated (4294967296 would otherwise read as 0). A float is range-checked before any
// conversion, so the conversion is always defined. "3.0" reads as 3, as JSON.parse reads it.
func numToInt(v interface{}) (int, bool) {
	var f float64
	switch t := v.(type) {
	case json.Number:
		if i, err := t.Int64(); err == nil {
			if i > maxSafeInteger || i < -maxSafeInteger || i > math.MaxInt || i < math.MinInt {
				return 0, false
			}
			return int(i), true
		}
		g, err := t.Float64()
		if err != nil {
			return 0, false
		}
		f = g
	case float64:
		f = t
	default:
		return 0, false
	}
	if !(f >= -maxSafeInteger && f <= maxSafeInteger) || f != math.Trunc(f) { // NaN fails the first test
		return 0, false
	}
	i := int64(f)
	if i > math.MaxInt || i < math.MinInt {
		return 0, false
	}
	return int(i), true
}

// ---------------------------------------------------------------------------
// CLI (VERIFICATION_RULE.md section 6)
// ---------------------------------------------------------------------------

const usageLine = "usage: verify-sep <bundle.json> [--pubkey <key>] [--allow legacy-ok|hybrid-only|<suite>[,<suite>]]\n" +
	"       verify-sep [--pubkey <key>] [--allow <list>] -- <bundle.json>\n" +
	"       verify-sep --help | --version"

const helpText = usageLine + "\n\n" +
	"--  ends the options: the next argument is the bundle path even if it begins with \"-\".\n\n" +
	"Exit codes (VERIFICATION_RULE.md section 6): 0 VERIFIED; 1 FAILED; 2 usage error (--help, -h or\n" +
	"--version with any other argument is one); 3 UNSUPPORTED_PROFILE; 4 FAILED because the suite is\n" +
	"not in --allow, or because the pin is a key of another suite than the bundle's. --help, -h or\n" +
	"--version alone exits 0."

func usage(msg string) {
	fmt.Fprintf(os.Stderr, "error: %s\n%s\n", msg, usageLine)
	os.Exit(2)
}

// cliArgs is what the command line asks for.
type cliArgs struct {
	file      string
	pubkey    *string
	allowSpec *string
	help      bool
	version   bool
}

// parseArgs reads the command line. Its error is a usage error (exit 2): --help, -h or --version
// given with any other argument (alone, each prints and exits 0, so exit 0 after a bundle means
// VERIFIED and nothing else); an unknown option, which is any other argument that begins with "-"
// before "--"; an option without its value (no value begins with "-") or given twice; no bundle,
// or a second one. "--" ends the options: an argument after it is a bundle path, even "--version".
func parseArgs(args []string) (cliArgs, error) {
	var c cliArgs
	haveFile := false
	options := true
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case !options || !strings.HasPrefix(a, "-"):
			if haveFile {
				return c, errors.New("expected one bundle file")
			}
			c.file, haveFile = a, true
		case a == "--":
			options = false
		case a == "--help" || a == "-h" || a == "--version":
			if len(args) != 1 {
				return c, errors.New(a + " stands alone: with a bundle or another option it is a usage error")
			}
			c.version = a == "--version"
			c.help = !c.version
		case a == "--pubkey" || a == "--allow":
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return c, errors.New(a + " needs a value")
			}
			v := args[i+1]
			i++
			if a == "--pubkey" {
				if c.pubkey != nil {
					return c, errors.New("--pubkey given twice")
				}
				c.pubkey = &v
			} else {
				if c.allowSpec != nil {
					return c, errors.New("--allow given twice")
				}
				c.allowSpec = &v
			}
		default:
			return c, errors.New("unknown option " + a)
		}
	}
	if !c.help && !c.version && c.file == "" {
		return c, errors.New("no bundle given")
	}
	return c, nil
}

// A usage error (exit 2) is what parseArgs refuses, or a malformed --allow. Everything on the
// read/parse/verify path ends in a verdict (D8): an unreadable or malformed bundle and a
// malformed pin are FAILED (exit 1), never a silent downgrade to an integrity-only check.
func main() {
	c, err := parseArgs(os.Args[1:])
	if err != nil {
		usage(err.Error())
	}
	if c.help {
		fmt.Println(helpText)
		os.Exit(0)
	}
	if c.version {
		fmt.Println("verify.go, the Go reference verifier of aga-receipt-spec; it has no release version of its own")
		os.Exit(0)
	}
	file, pubkey, allowSpec := c.file, c.pubkey, c.allowSpec
	spec := "legacy-ok"
	if allowSpec != nil {
		spec = *allowSpec
	}
	allow, ok := parseAllowList(spec)
	if !ok {
		usage("--allow must be legacy-ok, hybrid-only, or comma-separated suite identifiers")
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		fmt.Printf("OVERALL: FAILED (could not read bundle: %v)\n", err)
		fmt.Println("suite class: unknown; key trust: none; time evidence: signer clock; continuity: not applicable")
		os.Exit(1)
	}
	bundle, err := parseBundleText(raw)
	if err != nil {
		fmt.Printf("  FAIL  unambiguous_json\nOVERALL: FAILED (the bundle is not UTF-8 JSON, repeats a member name in some object, or nests too deeply: %v)\n", err)
		fmt.Println("suite class: unknown; key trust: none; time evidence: signer clock; continuity: not applicable")
		os.Exit(1)
	}
	res := VerifyWithRule(bundle, pubkey, allow)
	for _, s := range res.Steps {
		status := "FAIL"
		if s.OK {
			status = "PASS"
		}
		fmt.Printf("  %s  %s\n", status, s.Name)
	}
	// T5: the OVERALL suffix reflects the VERDICT: a provenance/integrity suffix only on
	// VERIFIED; otherwise the note of a step 1 to 3 verdict, if any.
	suffix := ""
	switch {
	case res.Verdict == "VERIFIED" && res.Pinned:
		suffix = " (provenance verified)"
	case res.Verdict == "VERIFIED":
		suffix = " (integrity only; no key pinned)"
	case res.Reason == "policy":
		suffix = " (policy: " + res.Note + ")"
	case res.Note != "":
		suffix = " (" + res.Note + ")"
	}
	fmt.Printf("OVERALL: %s%s\n", res.Verdict, suffix)
	class := res.SuiteClass
	if class == "" {
		class = "unknown"
	}
	fmt.Printf("suite class: %s; key trust: %s; time evidence: signer clock; continuity: not applicable\n", class, res.KeyTrust)
	os.Exit(res.ExitCode())
}
