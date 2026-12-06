// The Go known-answer test runner (T1-C), a module of its own so the vendored aga-receipt-spec/
// tree stays frozen. CIRCL must be the version aga-receipt-spec/verify/v2/go.mod requires: the
// workflow (.github/workflows/kat.yml) fails when the two differ. Go 1.27 for crypto/mldsa.
module aga.local/kat

go 1.27.0

require github.com/cloudflare/circl v1.6.3

require golang.org/x/sys v0.43.0 // indirect
