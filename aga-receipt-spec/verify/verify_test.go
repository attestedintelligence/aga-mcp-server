package main

// Unit tests of verify.go's own routines. Run from this directory:
//
//	go test verify.go verify_test.go

import "testing"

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
