// Command verify-v2 is a SOUND, standalone AGILE Go verifier for the canonical AGA SEP
// Evidence Bundle. It is the SECOND INDEPENDENT-LANGUAGE ORACLE for the v2 profile
// (ML-DSA-65+Ed25519 composite), the counterpart of the in-server noble/JS engine.
//
// It is a faithful port of the v1 reference verify.go (../verify.go): the §6 six-step
// construction and the H1 to H11 hardening are byte-for-byte the SAME, because the SEP
// construction is PROFILE-INVARIANT: only the signature primitive and the public-key
// well-formedness are dispatched per profile.
//
//	v1  Ed25519-SHA256-JCS            -> crypto/ed25519 (stdlib), small-order + non-canonical-y rejected
//	v2  ML-DSA-65+Ed25519-SHA256-JCS  -> CIRCL mldsa65 + crypto/ed25519 composite, AND-verify
//
// The composite primitive mirrors the JS engine's composite decoding (component-length checks,
// trailing-byte reject) and checks the Ed25519 component exactly as a v1 signature is checked,
// so this oracle and the JS engine reach an identical verdict.
//
// It applies VERIFICATION_RULE.md, as ../verify.go does: (1) a malformed suite identifier,
// an absent or malformed schema_version, or a pin that is not a well-formed key of the
// bundle's suite is FAILED (reason malformed); (2) a well-formed suite or format version it
// does not implement is UNSUPPORTED_PROFILE; (3) a suite outside the allow-list is FAILED
// (reason policy); (4) the §6 steps plus one suite and exact proof shape. The bundle is read
// as strict UTF-8 and parsed unambiguously: a member name repeated in any object is FAILED.
// ../verify.go verifies the v2 composite through the standard library's crypto/mldsa; this
// oracle uses CIRCL, so the two Go verifiers share no ML-DSA code.
//
// CLI: verify-v2 <bundle.json> [--pubkey <key>] [--allow <list>]   prints PASS/FAIL per step,
// OVERALL, the suite class, key trust, time evidence and continuity; exit 0|1|3|4 (2 on usage).
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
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

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Profile identifiers (mirror src/sep/profiles.ts). Both are implemented here.
const (
	algoV1 = "Ed25519-SHA256-JCS"
	algoV2 = "ML-DSA-65+Ed25519-SHA256-JCS"
)

// suiteClass reports each implemented suite's class (rule section 6).
var suiteClass = map[string]string{algoV1: "classical", algoV2: "hybrid"}

// allowLists are the named allow-lists of rule section 4; legacy-ok is the default.
var allowLists = map[string][]string{
	"legacy-ok":   {algoV1, algoV2},
	"hybrid-only": {algoV2},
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

func isImplemented(a string) bool { _, ok := suiteClass[a]; return ok }

// MaxCanonDepth bounds canonicalization recursion (anti-DoS); mirrors canonical.ts MAX_CANON_DEPTH.
const MaxCanonDepth = 100

var sepReceiptFields = []string{
	"receipt_id", "receipt_version", "algorithm", "timestamp", "request_id",
	"method", "tool_name", "decision", "reason", "policy_reference",
	"arguments_hash", "previous_receipt_hash", "gateway_id", "public_key", "signature",
}
var sepCheckpointFields = []string{
	"algorithm", "gateway_id", "generated_at", "head_leaf_hash", "leaf_count", "merkle_root", "signature",
}

// ---------------------------------------------------------------------------
// Canonicalization (mirror of engine `canonicalize`), depth-bounded.
// ---------------------------------------------------------------------------

func canon(v interface{}) string { return canonRec(v, 0) }

func canonRec(v interface{}, depth int) string {
	if depth > MaxCanonDepth {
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
		return normalizeNumber(t.String())
	case float64:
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
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = encodeJSONString(k) + ":" + canonRec(t[k], depth+1)
		}
		return "{" + strings.Join(parts, ",") + "}"
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

// lessUTF16 orders two strings by their UTF-16 code units, as JavaScript's sort does and RFC 8785
// section 3.2.3 requires (as in ../verify.go).
func lessUTF16(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

// maxSafeInteger is Number.MAX_SAFE_INTEGER = 2^53 - 1, as in ../verify.go.
const maxSafeInteger = 9007199254740991

// numberFloorPanic is the floor's panic value, as in ../verify.go, so verifyBundle's recover can tell
// it from any other panic: the structural check's type table refuses the same number first, and that
// failure is reported; any other panic is reported as verifier_exception.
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

// normalizeNumber is ../verify.go's number rule, which is the JavaScript one: a number that is a
// JS-safe integer is written in its shortest integer form ("2", never "2.0" or "2e0"); any other
// number (beyond 2^53 - 1 in magnitude, not integral, or not finite) panics, and verifyBundle's
// recover turns the panic into FAILED, as the JavaScript verifiers' Number.isSafeInteger floor does.
func normalizeNumber(lit string) string {
	if i, err := strconv.ParseInt(lit, 10, 64); err == nil {
		if i > maxSafeInteger || i < -maxSafeInteger {
			panic(numberFloorPanic("canon: integer literal exceeds Number.MAX_SAFE_INTEGER"))
		}
		return strconv.FormatInt(i, 10)
	}
	f, err := strconv.ParseFloat(lit, 64)
	if err != nil {
		panic(numberFloorPanic("canon: number literal is non-finite or unparseable as a float64"))
	}
	return safeIntegerFormat(f)
}

// safeIntegerFormat applies the same floor to a float64 and returns its shortest integer form.
// The range check runs before the conversion to int64, so the conversion is always defined.
func safeIntegerFormat(f float64) string {
	if f > maxSafeInteger || f < -maxSafeInteger {
		panic(numberFloorPanic("canon: number is not a JS-safe integer (out of range or non-finite)"))
	}
	if f != float64(int64(f)) {
		panic(numberFloorPanic("canon: number is not a JS-safe integer (non-integral)"))
	}
	return strconv.FormatInt(int64(f), 10)
}

// encodeJSONString writes a JSON string as RFC 8785 section 3.2.2.2 does (the same routine
// as ../verify.go): the quotation mark and the backslash escaped, \b \f \n \r \t written that
// way, every other character below U+0020 as \u00xx in lowercase hex, and every other
// character as its UTF-8 bytes, U+2028 and U+2029 included.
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

func leafHash(receipt map[string]interface{}) string { return shaHex([]byte(canon(receipt))) }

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

func strip(m map[string]interface{}, f string) map[string]interface{} {
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		if k != f {
			out[k] = v
		}
	}
	return out
}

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
// v1 key validation: small-order + non-canonical-y rejection (mirror verify.go)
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

var ed25519P = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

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

// sigOkV1 verifies a v1 Ed25519 signature (hex) by pubHex over msg (mirror verify.go sigOk).
func sigOkV1(pubHex, msg, sigHex string) bool {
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
// v2 composite (ML-DSA-65 + Ed25519): mirror of the JS engine's decodeComposite and of its
// edVerifyHardened, which checks the Ed25519 component through the v1 verifyEd25519
// ---------------------------------------------------------------------------

const (
	mldsaPubBytes = mldsa65.PublicKeySize // 1952
	mldsaSigBytes = mldsa65.SignatureSize // 3309
	edPubBytes    = ed25519.PublicKeySize // 32
	edSigBytes    = ed25519.SignatureSize // 64
	// composite public key = len32(1952)||mldsa||len32(32)||ed = 1992 bytes -> 3984 lower-hex.
	compositePubHexLen = 1992 * 2
)

// decodeComposite splits len32(a)||a||len32(b)||b; fails closed on short/overrun/trailing bytes
// (mirror of JS decodeComposite: trailing bytes are a malleability surface).
func decodeComposite(data []byte) ([]byte, []byte, bool) {
	if len(data) < 8 {
		return nil, nil, false
	}
	aLen := binary.BigEndian.Uint32(data[0:4])
	if uint64(4)+uint64(aLen)+4 > uint64(len(data)) {
		return nil, nil, false
	}
	a := data[4 : 4+aLen]
	rest := data[4+aLen:]
	if len(rest) < 4 {
		return nil, nil, false
	}
	bLen := binary.BigEndian.Uint32(rest[0:4])
	if uint64(4)+uint64(bLen) > uint64(len(rest)) {
		return nil, nil, false
	}
	if uint64(4)+uint64(bLen) != uint64(len(rest)) {
		return nil, nil, false // trailing bytes after the second component
	}
	return a, rest[4 : 4+bLen], true
}

// verifyComposite verifies a composite signature over msg under a composite public key (hex).
// Returns true only if BOTH ML-DSA-65 and the (hardened) Ed25519 component verify. Fails closed.
func verifyComposite(pubHex, msg, sigHex string) bool {
	// lower-hex, even length (mirror JS verifyHybrid prefilter; we require lowercase to match the
	// engine + the lowercase-hex discipline elsewhere in the construction).
	if !isLowerHexEven(pubHex) || !isLowerHexEven(sigHex) {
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
	mldsaPub, edPub, ok := decodeComposite(pub)
	if !ok {
		return false
	}
	mldsaSig, edSig, ok := decodeComposite(sig)
	if !ok {
		return false
	}
	if len(mldsaPub) != mldsaPubBytes || len(mldsaSig) != mldsaSigBytes {
		return false
	}
	if len(edPub) != edPubBytes || len(edSig) != edSigBytes {
		return false
	}
	// ML-DSA-65 component (FIPS 204, EMPTY context = nil), as the JS engine verifies it.
	var pk mldsa65.PublicKey
	var pkBuf [mldsa65.PublicKeySize]byte
	copy(pkBuf[:], mldsaPub)
	pk.Unpack(&pkBuf)
	if !mldsa65.Verify(&pk, []byte(msg), nil, mldsaSig) {
		return false
	}
	// The Ed25519 component is checked exactly as a v1 signature is (sigOkV1, as ../verify.go's
	// compositeSigOk uses sigOk): a well-formed key (canonical y, not small order) and a signature
	// that is not all zeros. crypto/ed25519 alone accepts a non-canonical encoding of a valid point.
	return sigOkV1(hex.EncodeToString(edPub), msg, hex.EncodeToString(edSig))
}

func isLowerHexEven(s string) bool {
	if len(s) == 0 || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Profile dispatch (mirror src/sep/profiles.ts)
// ---------------------------------------------------------------------------

// validPubForProfile: rule section 5. For v2, the composite key of section 2 in lowercase hex
// (lengths 1952 and 32 in their fields), whose Ed25519 component meets the v1 condition and
// whose ML-DSA-65 component's t1 (the hex after its 32-byte rho) is not all zero: with t1 = 0,
// z = 0 and h = 0 give a signature on any message computable from the key alone, as in ../verify.go.
// That one encoding is refused; it is not a strength test (rule section 5).
func validPubForProfile(algo, pub string) bool {
	switch algo {
	case algoV1:
		return wellFormedKey(pub)
	case algoV2:
		const m = 2 * mldsaPubBytes
		return isHex(pub, compositePubHexLen) && pub[0:8] == "000007a0" && pub[8+m:16+m] == "00000020" &&
			strings.Trim(pub[8+64:8+m], "0") != "" && wellFormedKey(pub[16+m:])
	}
	return false
}

func verifyForProfile(algo, pub, msg, sig string) bool {
	switch algo {
	case algoV1:
		return sigOkV1(pub, msg, sig)
	case algoV2:
		// The key must be well-formed for v2 here too, as ../verify.go checks it inside its composite
		// signature check, so the refused key fails this step and not only the structural one.
		return validPubForProfile(algoV2, pub) && verifyComposite(pub, msg, sig)
	}
	return false
}

// ---------------------------------------------------------------------------
// Verification (mirror verify.go VerifySepBundle; only the dispatched bits change)
// ---------------------------------------------------------------------------

type Step struct {
	Name string
	OK   bool
}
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

func asString(v interface{}) (string, bool) { s, ok := v.(string); return s, ok }
func asMap(v interface{}) (map[string]interface{}, bool) {
	m, ok := v.(map[string]interface{})
	return m, ok
}
func asSlice(v interface{}) ([]interface{}, bool) { s, ok := v.([]interface{}); return s, ok }

var canonicalTimestampRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$`)

func isLeap(y int) bool { return y%4 == 0 && (y%100 != 0 || y%400 == 0) }
func daysInMonth(y, m int) int {
	days := [12]int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	if m == 2 && isLeap(y) {
		return 29
	}
	return days[m-1]
}
func validTimestamp(v interface{}) bool {
	s, ok := v.(string)
	if !ok || !canonicalTimestampRe.MatchString(s) {
		return false
	}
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
	if hour > 23 || minute > 59 || second > 59 {
		return false
	}
	return true
}

// numToInt is ../verify.go's: an integral JS-safe integer that this build's int can hold, refused
// rather than truncated on a 32-bit build, with a float range-checked before any conversion.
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

// structuralOK is the §6.1 floor under the bundle's suite: a well-formed bundle key,
// receipts > 0, one proof per receipt, every receipt with exactly the 15 canonical fields.
func structuralOK(bundle map[string]interface{}, algo string) bool {
	pub, _ := asString(bundle["public_key"])
	receipts, _ := asSlice(bundle["receipts"])
	proofs, _ := asSlice(bundle["merkle_proofs"])
	if !validPubForProfile(algo, pub) || !envelopeMembersOK(bundle) || len(receipts) == 0 || len(proofs) != len(receipts) {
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

// sepEnvelopeFields is the envelope's required member set, checked at step 4 only, as in ../verify.go.
var sepEnvelopeFields = []string{
	"schema_version", "bundle_id", "algorithm", "generated_at", "gateway_id", "public_key", "policy_reference",
	"receipts", "merkle_root", "merkle_proofs", "checkpoint", "offline_capable",
}

// envelopeMembersOK: every required member, and besides them only the three optional members the
// published Python emitter writes, each of the type it writes, as in ../verify.go.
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
// 2^53 - 1, as Number.isSafeInteger does after JSON.parse, as in ../verify.go.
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

// receiptTypes and checkpointTypes give the exact type of each signed member, as in ../verify.go.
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
// or an array, as in ../verify.go.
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
	implemented := isImplemented(alg)
	if implemented && pinned && !validPubForProfile(alg, *expectedPublicKey) {
		// A well-formed key of another registered suite is a policy failure (exit 4), as in ../verify.go.
		r := decided("FAILED", "malformed", "gateway_key_match", fmt.Sprintf("the pin is invalid: not a well-formed public key of suite %q", alg))
		for _, other := range []string{algoV1, algoV2} {
			if other != alg && validPubForProfile(other, *expectedPublicKey) {
				r = decided("FAILED", "policy", "gateway_key_match", fmt.Sprintf("the pin is a public key of suite %q, not of the bundle's suite %q", other, alg))
				break
			}
		}
		r.Steps = []Step{{Name: "structural", OK: structuralOK(bundle, alg)}, {Name: "gateway_key_match", OK: false}}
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
	return verifyBundle(bundle, alg, expectedPublicKey)
}

// verifyBundle is step 4 under the bundle's suite. The pin, if any, is already known to be a
// well-formed key of that suite. NEVER throws: any panic is recovered as FAILED.
func verifyBundle(bundle map[string]interface{}, bundleAlgo string, expectedPublicKey *string) (res Result) {
	var steps []Step
	add := func(name string, ok bool) bool { steps = append(steps, Step{Name: name, OK: ok}); return ok }

	// The floor's panic on a number the structural check had already refused is reported as that
	// check's failure; any other panic is reported as verifier_exception.
	defer func() {
		if r := recover(); r != nil {
			reported := []Step{{Name: "verifier_exception", OK: false}}
			if _, floor := r.(numberFloorPanic); floor && structuralFailed(steps) {
				reported = steps
			}
			res = Result{Verdict: "FAILED", Reason: "verification", IssuerVerified: false, Pinned: expectedPublicKey != nil,
				SuiteClass: suiteClass[bundleAlgo], KeyTrust: "none", Steps: reported}
		}
	}()

	var receipts []map[string]interface{}
	if raw, ok := asSlice(bundle["receipts"]); ok {
		for _, r := range raw {
			if m, ok := asMap(r); ok {
				receipts = append(receipts, m)
			} else {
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
	// or a missing one, fails the step that reads it and never reads as "" (as in ../verify.go).
	pub, pubOK := asString(bundle["public_key"])
	bundleGatewayID, bundleGatewayIDOK := asString(bundle["gateway_id"])
	cp, cpIsMap := asMap(bundle["checkpoint"])

	// §6.1 structural floor: profile-valid key + STRICT receipt schema.
	add("structural", structuralOK(bundle, bundleAlgo))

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

	// §6.2 receipt signatures, under the bundle's profile primitive.
	recSigs := len(receipts) > 0 && pubOK
	for _, r := range receipts {
		if r == nil {
			recSigs = false
			continue
		}
		sig, sigOK := asString(r["signature"])
		if !sigOK || !verifyForProfile(bundleAlgo, pub, canon(strip(r, "signature")), sig) {
			recSigs = false
		}
	}
	add("receipt_signatures", recSigs)

	leaves := make([]string, len(receipts))
	for i, r := range receipts {
		if r != nil {
			leaves[i] = leafHash(r)
		}
	}

	// §6.3 chain + ordering: canonical fixed-width timestamps, non-decreasing (lexicographic).
	chain := len(receipts) > 0
	prevTs := ""
	havePrev := false
	for i, r := range receipts {
		if r == nil {
			chain = false
			havePrev = false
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
			chain = false
			havePrev = false
			continue
		}
		tsStr := r["timestamp"].(string) // validTimestamp has checked that it is a string
		if havePrev && tsStr < prevTs {
			chain = false
		}
		prevTs = tsStr
		havePrev = true
	}
	add("chain_and_ordering", chain)

	// §6.4 merkle + bijection.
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
		idx, idxOK := numToInt(p["leaf_index"])
		if !idxOK {
			merkle = false
			continue
		}
		seen[idx] = struct{}{}
		var recomputed string
		if idx >= 0 && idx < len(receipts) && receipts[idx] != nil {
			recomputed = leaves[idx]
		} else {
			recomputed = ""
			merkle = false
		}
		leafHashField, leafHashOK := asString(p["leaf_hash"])
		if !leafHashOK || recomputed == "" || recomputed != leafHashField {
			merkle = false
		}
		cur := leafHashField
		sibs, sibsIsArr := asSlice(p["siblings"])
		if !sibsIsArr {
			merkle = false
		}
		dirs, dirsIsArr := asSlice(p["directions"])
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

	// §6.5 mandatory signed checkpoint: STRICT schema + SAME profile as the bundle, then sig + binding.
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
			verifyForProfile(bundleAlgo, pub, canon(strip(cp, "signature")), sig) &&
			rootSet && mr == root &&
			lcOK && lc == len(receipts) &&
			hlh == lastLeaf
	}
	add("signed_checkpoint", cpOK)

	// §6.5b envelope consistency.
	envelopeOK := len(receipts) > 0 && pubOK && bundleGatewayIDOK
	for _, r := range receipts {
		if r == nil {
			envelopeOK = false
			continue
		}
		rPub, rPubOK := asString(r["public_key"])
		if !rPubOK || rPub != pub {
			envelopeOK = false
		}
		rGw, rGwOK := asString(r["gateway_id"])
		if !rGwOK || rGw != bundleGatewayID {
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
	if cpGatewayID != bundleGatewayID {
		envelopeOK = false
	}
	bundleGeneratedAt, bundleGeneratedAtOK := asString(bundle["generated_at"])
	if !bundleGeneratedAtOK || bundleGeneratedAt != cpGeneratedAt {
		envelopeOK = false
	}
	bundleMerkleRoot, bundleMerkleRootOK := asString(bundle["merkle_root"])
	if !bundleMerkleRootOK || !rootSet || bundleMerkleRoot != root {
		envelopeOK = false
	}
	add("envelope_consistency", envelopeOK)

	// §6.6 provenance (only when pinned; the pin was checked well-formed in step 1).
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

// ---------------------------------------------------------------------------
// Unambiguous JSON (VERIFICATION_RULE.md section 4): strict UTF-8, no member name repeated
// in any object (names compared after escape decoding), nesting at most 1024, nothing after
// the value. Mirrors src/sep/strict-json.ts and ../verify.go.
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
// escape returns false here and is refused by the decoder. Same as ../verify.go.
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
// CLI (VERIFICATION_RULE.md section 6)
// ---------------------------------------------------------------------------

const usageLine = "usage: verify-v2 <bundle.json> [--pubkey <key>] [--allow legacy-ok|hybrid-only|<suite>[,<suite>]]\n" +
	"       verify-v2 [--pubkey <key>] [--allow <list>] -- <bundle.json>\n" +
	"       verify-v2 --help | --version"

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
// read/parse/verify path ends in a verdict: an unreadable or malformed bundle and a malformed
// pin are FAILED (exit 1), never a silent downgrade to an integrity-only check.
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
		fmt.Println("verify-v2.go, the second Go verifier of aga-receipt-spec (CIRCL ML-DSA-65); it has no release version of its own")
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
