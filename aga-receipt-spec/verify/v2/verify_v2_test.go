package main

// Unit tests of verify-v2.go's own routines. Run from this directory: go test ./...

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// canon orders member names by UTF-16 code units (RFC 8785 section 3.2.3), as JavaScript does and
// as ../verify.go does: U+1F600 (D83D DE00) before U+FB01, where byte order would put U+FB01 first.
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

// IssuerVerified is true only on a VERIFIED verdict, as in ../verify.go. The tampered bundle keeps
// the pinned key as its envelope key, so a result that compared keys alone would report the
// issuer verified.
func TestIssuerVerifiedOnlyWhenVerified(t *testing.T) {
	const vectors = "../../../fixtures/negative/vectors/"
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

// compositeHex writes len32(a) || a || len32(b) || b in lowercase hex, the composite layout of
// the v2 profile's keys and signatures.
func compositeHex(a, b []byte) string {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(a)))
	out = append(out, a...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(b)))
	out = append(out, b...)
	return hex.EncodeToString(out)
}

// The composite's Ed25519 component is held to the v1 check. Its key here is the identity point
// written non-canonically (y = p + 1), and its signature is R = the base point, S = 1:
// [S]B = R + [k]A holds for every k, so crypto/ed25519 alone accepts it.
func TestCompositeEd25519ComponentIsTheV1Check(t *testing.T) {
	msg := "composite component test"
	var seed [mldsa65.SeedSize]byte
	for i := range seed {
		seed[i] = 0x0b
	}
	mlPub, mlPriv := mldsa65.NewKeyFromSeed(&seed)
	var mlPubBuf [mldsa65.PublicKeySize]byte
	mlPub.Pack(&mlPubBuf)
	mlSig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(mlPriv, []byte(msg), nil, false, mlSig); err != nil {
		t.Fatal(err)
	}

	// Control: a genuine composite signature verifies.
	edPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x0d}, 32))
	edPub := edPriv.Public().(ed25519.PublicKey)
	if !verifyComposite(compositeHex(mlPubBuf[:], edPub), msg, compositeHex(mlSig, ed25519.Sign(edPriv, []byte(msg)))) {
		t.Fatal("control: a genuine composite signature did not verify")
	}

	identity, _ := hex.DecodeString("ee" + strings.Repeat("ff", 30) + "7f")
	edSig, _ := hex.DecodeString("58" + strings.Repeat("66", 31) + "01" + strings.Repeat("00", 31))
	// Control: the standard library accepts this pair, so the check below shows the v1 rule at work.
	if !ed25519.Verify(ed25519.PublicKey(identity), []byte(msg), edSig) {
		t.Fatal("control: crypto/ed25519 refused the non-canonical identity, so this test shows nothing")
	}
	if verifyComposite(compositeHex(mlPubBuf[:], identity), msg, compositeHex(mlSig, edSig)) {
		t.Error("verifyComposite accepted an Ed25519 component whose key is the identity written non-canonically")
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
// every other number, as ../verify.go does.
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
// section 3.2.2.2), as ../verify.go does. The first two cases are a backslash then u2028 or
// u2029, split at the backslash in this source so that no tool reads them as escapes.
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

// parseArgs follows VERIFICATION_RULE.md section 6, as ../verify.go's does: --help, -h or --version
// alone is help or the version (exit 0); with anything else, and every other refused input below,
// is a usage error.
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

// An ML-DSA-65 key whose t1 is all zero is refused, as in ../verify_test.go; a real key and one
// with a single non-zero t1 byte are the controls.
func TestDegenerateMLDSAKeyRefused(t *testing.T) {
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public().(ed25519.PublicKey)
	mlPub, _ := mldsa65.NewKeyFromSeed(new([32]byte))
	realBytes, _ := mlPub.MarshalBinary()
	if !validPubForProfile(algoV2, compositeHex(realBytes, ed)) {
		t.Fatal("control: a real ML-DSA-65 key was refused")
	}
	degenerate := append(bytes.Repeat([]byte{9}, 32), make([]byte, 1920)...)
	if validPubForProfile(algoV2, compositeHex(degenerate, ed)) {
		t.Fatal("a key with t1 all zero was accepted")
	}
	degenerate[1951] = 1
	if !validPubForProfile(algoV2, compositeHex(degenerate, ed)) {
		t.Fatal("control: a key with one non-zero t1 byte was refused")
	}
}

// forgeDegenerate is FIPS 204 Algorithm 8's signature with z = 0 and h = 0 under an ML-DSA-65 key
// whose t1 is all zero (pure ML-DSA, empty context), built as fixtures/negative/generate.mjs builds
// it: c~ = H(mu || w1Encode(0), 48) with mu = H(H(pk, 64) || 0x00 0x00 || msg, 64); z encodes
// gamma1 - 0 = 2^19 in 20 bits per coefficient; the hint is 61 zero bytes.
func forgeDegenerate(pk []byte, msg string) []byte {
	tr := sha3.SumSHAKE256(pk, 64)
	mu := sha3.SumSHAKE256(append(append(append([]byte{}, tr...), 0, 0), msg...), 64)
	sig := sha3.SumSHAKE256(append(append([]byte{}, mu...), make([]byte, 768)...), 48)
	for i := 0; i < 640; i++ {
		sig = append(sig, 0x00, 0x00, 0x08, 0x00, 0x80)
	}
	return append(sig, make([]byte, 61)...)
}

// The signature step refuses the key too (verifyForProfile), not only the structural step.
// Controls: verifyComposite, which does not look at the key's form, accepts the forged signature,
// so the refusal comes from the key check and not from a broken forgery; and a real key with its
// real signature passes verifyForProfile.
func TestDegenerateMLDSAKeyRefusedInSignatureCheck(t *testing.T) {
	edPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x0d}, 32))
	edPub := edPriv.Public().(ed25519.PublicKey)
	msg := `{"decision":"PERMITTED"}`
	degenerate := append(bytes.Repeat([]byte{0x0b}, 32), make([]byte, 1920)...)
	pub := compositeHex(degenerate, edPub)
	sig := compositeHex(forgeDegenerate(degenerate, msg), ed25519.Sign(edPriv, []byte(msg)))
	if len(sig) != 6762 {
		t.Fatalf("the forged composite signature has %d hex characters, want 6762", len(sig))
	}
	if !verifyComposite(pub, msg, sig) {
		t.Fatal("control: the composite check without the key check refused the forged signature")
	}
	if verifyForProfile(algoV2, pub, msg, sig) {
		t.Fatal("verifyForProfile accepted a forged signature under a key whose t1 is all zero")
	}
	var seed [32]byte
	mlPub, mlPriv := mldsa65.NewKeyFromSeed(&seed)
	mlBytes, _ := mlPub.MarshalBinary()
	mlSig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(mlPriv, []byte(msg), nil, false, mlSig); err != nil {
		t.Fatal(err)
	}
	if !verifyForProfile(algoV2, compositeHex(mlBytes, edPub), msg, compositeHex(mlSig, ed25519.Sign(edPriv, []byte(msg)))) {
		t.Fatal("control: a real key and its signature were refused")
	}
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
