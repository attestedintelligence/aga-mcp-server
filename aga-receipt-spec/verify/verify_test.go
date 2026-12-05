package main

// Unit tests of verify.go's own routines. Run from this directory:
//
//	go test verify.go verify_test.go

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
)

// canon orders member names by UTF-16 code units (RFC 8785 section 3.2.3), as JavaScript does:
// U+1F600 (D83D DE00) before U+FB01, where byte order would put U+FB01 first.
func TestCanonOrdersKeysByUTF16(t *testing.T) {
	m := map[string]interface{}{"ﬁ": json.Number("1"), "\U0001F600": json.Number("2"), "a": json.Number("3")}
	want := "{\"a\":3,\"\U0001F600\":2,\"ﬁ\":1}"
	if got := canon(m); got != want {
		t.Errorf("canon = %q, want %q", got, want)
	}
	if !lessUTF16("\U0001F600", "ﬁ") || lessUTF16("ﬁ", "\U0001F600") || lessUTF16("a", "a") || !lessUTF16("a", "ab") {
		t.Error("lessUTF16 is not the UTF-16 code unit order")
	}
}

// IssuerVerified is true only on a VERIFIED verdict. The tampered bundle keeps the pinned key as
// its envelope key, so a result that compared keys alone would report the issuer verified.
func TestIssuerVerifiedOnlyWhenVerified(t *testing.T) {
	const vectors = "../../fixtures/negative/vectors/"
	raw, err := os.ReadFile(vectors + "s1-valid-pinned.json")
	if err != nil {
		t.Fatal(err)
	}
	pinsRaw, err := os.ReadFile(vectors + "pins.json")
	if err != nil {
		t.Fatal(err)
	}
	pins := map[string]*string{}
	if err := json.Unmarshal(pinsRaw, &pins); err != nil {
		t.Fatal(err)
	}
	pin := pins["s1-valid-pinned"]
	allow, _ := parseAllowList("legacy-ok")
	parse := func() interface{} {
		v, err := parseBundleText(raw)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if good := VerifyWithRule(parse(), pin, allow); good.Verdict != "VERIFIED" || !good.IssuerVerified {
		t.Fatalf("control: verdict %s, issuer verified %v; want VERIFIED, true", good.Verdict, good.IssuerVerified)
	}
	bundle := parse().(map[string]interface{})
	r0 := bundle["receipts"].([]interface{})[0].(map[string]interface{})
	sig := r0["signature"].(string)
	last := "0"
	if strings.HasSuffix(sig, "0") {
		last = "1"
	}
	r0["signature"] = sig[:len(sig)-1] + last
	if bad := VerifyWithRule(bundle, pin, allow); bad.Verdict != "FAILED" || bad.IssuerVerified {
		t.Errorf("tampered: verdict %s, issuer verified %v; want FAILED, false", bad.Verdict, bad.IssuerVerified)
	}
}

// numToInt refuses what this build's int cannot hold instead of truncating it, and anything that
// is not a JS-safe integer. CI runs this test on a 64-bit and on a 32-bit (GOARCH=386) build.
func TestNumToIntNeverTruncates(t *testing.T) {
	type want struct {
		n  int64
		ok bool
	}
	fits := func(n int64) want { return want{n, n <= math.MaxInt && n >= math.MinInt} }
	cases := map[string]want{
		"0": {0, true}, "0.0": {0, true}, "1": {1, true}, "-1": {-1, true},
		"2147483647":       fits(2147483647),
		"2147483648":       fits(2147483648),
		"4294967296":       fits(4294967296),
		"4294967297":       fits(4294967297),
		"4294967296.0":     fits(4294967296),
		"9007199254740991": fits(9007199254740991),
		"9007199254740992": {0, false}, "1e20": {0, false}, "1e400": {0, false}, "1.5": {0, false},
	}
	for in, w := range cases {
		n, ok := numToInt(json.Number(in))
		if ok != w.ok || (ok && int64(n) != w.n) {
			t.Errorf("numToInt(%s) = (%d, %v), want (%d, %v)", in, n, ok, w.n, w.ok)
		}
	}
	if _, ok := numToInt("1"); ok {
		t.Error("numToInt accepted a string")
	}
}

// normalizeNumber accepts exactly the JS-safe integers, written in shortest form, and panics on
// every other number. v2/verify-v2.go must give the same answers (its own test).
func TestNormalizeNumberIsTheJavaScriptRule(t *testing.T) {
	ok := map[string]string{
		"0": "0", "2": "2", "2.0": "2", "2e0": "2", "-0": "0",
		"9007199254740991": "9007199254740991", "-9007199254740991": "-9007199254740991",
	}
	for in, want := range ok {
		if got := normalizeNumber(in); got != want {
			t.Errorf("normalizeNumber(%q) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{"9007199254740992", "9007199254740993", "-9007199254740992", "1.5", "1.50", "1e400", "9007199254740992.0"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("normalizeNumber(%q) did not panic", in)
				}
			}()
			normalizeNumber(in)
		}()
	}
}

// encodeJSONString must write what JS JSON.stringify writes for the same string (RFC 8785
// section 3.2.2.2). The first two cases are six ASCII characters, a backslash then u2028 or
// u2029: the backslash is doubled and nothing else changes. The third is two backslashes then
// u2028. Each is split at the backslash in this source so that no tool reads it as an escape.
func TestEncodeJSONStringIsRFC8785(t *testing.T) {
	cases := []struct{ in, want string }{
		{`\` + `u2028`, `"\\` + `u2028"`},
		{`\` + `u2029`, `"\\` + `u2029"`},
		{`\\u2028`, `"\\\\u2028"`},
		{"  ", "\"  \""},
		{"\b\f\n\r\t", `"\b\f\n\r\t"`},
		{"\x00\x01\x1f", `"\u0000\u0001\u001f"`},
		{"\x7f", "\"\x7f\""},
		{`"\`, `"\"\\"`},
		{"<>&", `"<>&"`},
		{"café \U0001F600", "\"café \U0001F600\""},
		{"", `""`},
	}
	for _, c := range cases {
		if got := encodeJSONString(c.in); got != c.want {
			t.Errorf("encodeJSONString(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// canonicalTree promotes an odd node and never duplicates it: three leaves a, b, c give the root
// H(H(a, b), c), and c's proof is the one sibling H(a, b) on the left.
func TestCanonicalTreePromotesTheOddNode(t *testing.T) {
	a, b, c := strings.Repeat("aa", 32), strings.Repeat("bb", 32), strings.Repeat("cc", 32)
	ab := nodeHash(a, b)
	root, sibs, dirs := canonicalTree([]string{a, b, c})
	if root != nodeHash(ab, c) {
		t.Errorf("root = %s, want H(H(a, b), c)", root)
	}
	want := []struct{ sibs, dirs []string }{
		{[]string{b, c}, []string{"right", "right"}},
		{[]string{a, c}, []string{"left", "right"}},
		{[]string{ab}, []string{"left"}},
	}
	for i, w := range want {
		if strings.Join(sibs[i], ",") != strings.Join(w.sibs, ",") || strings.Join(dirs[i], ",") != strings.Join(w.dirs, ",") {
			t.Errorf("proof %d = %v %v, want %v %v", i, sibs[i], dirs[i], w.sibs, w.dirs)
		}
	}
	root, sibs, dirs = canonicalTree([]string{a})
	if root != a || len(sibs[0]) != 0 || len(dirs[0]) != 0 {
		t.Errorf("one leaf: root %s, proof %v %v; want the leaf and an empty proof", root, sibs[0], dirs[0])
	}
	if root, _, _ = canonicalTree(nil); root != "" {
		t.Error("no leaves gave a root")
	}
}

// parseArgs follows VERIFICATION_RULE.md section 6: --help, -h or --version alone is help or the
// version (exit 0); with anything else, and every other refused input below, is a usage error.
func TestParseArgsExitContract(t *testing.T) {
	type want struct {
		ok            bool
		help, version bool
		file          string
	}
	usageError := want{}
	cases := []struct {
		args []string
		want want
	}{
		{[]string{"b.json"}, want{ok: true, file: "b.json"}},
		{[]string{"b.json", "--pubkey", "ab", "--allow", "legacy-ok"}, want{ok: true, file: "b.json"}},
		{[]string{"--help"}, want{ok: true, help: true}},
		{[]string{"-h"}, want{ok: true, help: true}},
		{[]string{"--version"}, want{ok: true, version: true}},
		{[]string{"--", "b.json"}, want{ok: true, file: "b.json"}},
		{[]string{"--", "--version"}, want{ok: true, file: "--version"}},
		{[]string{"--pubkey", "ab", "--", "-x"}, want{ok: true, file: "-x"}},
		{[]string{"b.json", "--help"}, usageError},
		{[]string{"b.json", "-h"}, usageError},
		{[]string{"b.json", "--version"}, usageError},
		{[]string{"b.json", "-V"}, usageError},
		{[]string{"--help", "--help"}, usageError},
		{[]string{"--version", "--", "b.json"}, usageError},
		{[]string{"-x"}, usageError},
		{[]string{"b.json", "--sample"}, usageError},
		{[]string{"b.json", "--pubkey", "-h"}, usageError},
		{[]string{"b.json", "--pubkey"}, usageError},
		{[]string{"b.json", "--pubkey", "ab", "--pubkey", "ab"}, usageError},
		{[]string{"a.json", "b.json"}, usageError},
		{[]string{"", "b.json"}, usageError},
		{[]string{"--"}, usageError},
		{[]string{}, usageError},
	}
	for _, c := range cases {
		got, err := parseArgs(c.args)
		if (err == nil) != c.want.ok {
			t.Errorf("parseArgs(%q): error %v, want ok=%v", c.args, err, c.want.ok)
			continue
		}
		if err == nil && (got.help != c.want.help || got.version != c.want.version || got.file != c.want.file) {
			t.Errorf("parseArgs(%q) = help %v, version %v, file %q; want %+v", c.args, got.help, got.version, got.file, c.want)
		}
	}
}

// An ML-DSA-65 key whose t1 is all zero is refused; the same key with any non-zero t1 byte, and
// with a non-zero rho alone, shows which half the check reads.
func TestDegenerateMLDSAKeyRefused(t *testing.T) {
	ed := hex.EncodeToString(ed25519.NewKeyFromSeed(bytesOf(32, 7)).Public().(ed25519.PublicKey))
	key := func(rho, t1 []byte) string {
		return keyMLDSALen + hex.EncodeToString(rho) + hex.EncodeToString(t1) + keyEdLen + ed
	}
	t1 := bytesOf(1920, 0)
	if wellFormedCompositeKey(key(bytesOf(32, 9), t1)) {
		t.Fatal("a key with t1 all zero and a non-zero rho was accepted")
	}
	t1[1919] = 1
	if !wellFormedCompositeKey(key(bytesOf(32, 0), t1)) {
		t.Fatal("control: a key with one non-zero t1 byte was refused")
	}
	if !wellFormedCompositeKey(key(bytesOf(32, 1), bytesOf(1920, 1))) {
		t.Fatal("control: the probe-shaped key was refused")
	}
}

// The composite signature check refuses the key too, not only the structural step. Control: the
// standard library's ML-DSA-65 verification, which compositeSigOk calls after its key check,
// accepts the forged signature, so the refusal comes from the key check and not from a broken
// forgery. The forgery is built as fixtures/negative/generate.mjs builds it (FIPS 204, Algorithm 8,
// z = 0 and h = 0).
func TestDegenerateMLDSAKeyRefusedInSignatureCheck(t *testing.T) {
	edPriv := ed25519.NewKeyFromSeed(bytesOf(32, 0x0d))
	edPub := hex.EncodeToString(edPriv.Public().(ed25519.PublicKey))
	msg := `{"decision":"PERMITTED"}`
	ml := append(bytesOf(32, 0x0b), bytesOf(1920, 0)...)
	tr := sha3.SumSHAKE256(ml, 64)
	mu := sha3.SumSHAKE256(append(append(append([]byte{}, tr...), 0, 0), msg...), 64)
	forged := sha3.SumSHAKE256(append(append([]byte{}, mu...), bytesOf(768, 0)...), 48)
	for i := 0; i < 640; i++ {
		forged = append(forged, 0x00, 0x00, 0x08, 0x00, 0x80)
	}
	forged = append(forged, bytesOf(61, 0)...)
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), ml)
	if err != nil {
		t.Fatalf("control: crypto/mldsa refused to parse the key: %v", err)
	}
	if err := mldsa.Verify(pk, []byte(msg), forged, nil); err != nil {
		t.Fatalf("control: crypto/mldsa refused the forged signature: %v", err)
	}
	pub := keyMLDSALen + hex.EncodeToString(ml) + keyEdLen + edPub
	sig := sigMLDSALen + hex.EncodeToString(forged) + sigEdLen + hex.EncodeToString(ed25519.Sign(edPriv, []byte(msg)))
	if compositeSigOk(pub, msg, sig) {
		t.Fatal("compositeSigOk accepted a forged signature under a key whose t1 is all zero")
	}
}

func bytesOf(n int, b byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// The allow-list shorthands of rule section 4: hybrid-only names S2 alone, and post-quantum, the
// shorthand before version 2 of the rule, is refused although it has the form of a suite identifier.
// Controls: legacy-ok and an unregistered identifier of the same form are accepted.
func TestAllowListShorthands(t *testing.T) {
	if l, ok := parseAllowList("hybrid-only"); !ok || len(l) != 1 || suiteClass[l[0]] != "hybrid" {
		t.Errorf("parseAllowList(hybrid-only) = %v, %v; want the one hybrid suite", l, ok)
	}
	if l, ok := parseAllowList("legacy-ok"); !ok || len(l) != 2 {
		t.Errorf("control: parseAllowList(legacy-ok) = %v, %v", l, ok)
	}
	if _, ok := parseAllowList("post-quantum"); ok {
		t.Error("parseAllowList accepted the retired shorthand post-quantum")
	}
	if l, ok := parseAllowList("post-quantum-x"); !ok || len(l) != 1 {
		t.Errorf("control: an unregistered identifier of the same form was refused: %v, %v", l, ok)
	}
}
