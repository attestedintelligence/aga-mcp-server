package main

// Unit tests of verify-v2.go's own routines. Run from this directory: go test ./...

import "testing"

// encodeJSONString must write what JS JSON.stringify writes for the same string (RFC 8785
// section 3.2.2.2), as ../verify.go does.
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
