package main

// Unit tests of verify.go's own routines. Run from this directory:
//
//	go test verify.go verify_test.go

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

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
// section 3.2.2.2). The first case is six ASCII characters, a backslash then u2028: the
// backslash is doubled and nothing else changes.
func TestEncodeJSONStringIsRFC8785(t *testing.T) {
	cases := []struct{ in, want string }{
		{` `, `"\\u2028"`},
		{` `, `"\\u2029"`},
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
