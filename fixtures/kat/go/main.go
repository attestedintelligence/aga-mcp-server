// Command kat runs the known-answer tests (T1-C) for the Go verifiers' libraries: ML-DSA-65 in
// CIRCL's mldsa65 (the v2 verifier) and in the standard library's crypto/mldsa (the reference
// verifier, aga-receipt-spec/verify/verify.go), and Ed25519 in the standard library's
// crypto/ed25519 (both Go verifiers). The JavaScript side is fixtures/kat/kat.mjs, which describes
// the groups. These test the libraries on third-party vectors; the composite ML-DSA-65+Ed25519
// framing has no third-party vectors, and nothing here tests it.
//
//	go -C fixtures/kat/go run . -dir <dir fetch.mjs filled> -spec <fixtures/kat> [-plant flip]
//
// The runner is its own module, outside aga-receipt-spec/, whose files are held to their hashes
// (scripts/receipt-spec-pins.mjs). Its CIRCL version must be the v2 verifier's; the workflow checks
// that the two go.mod files name the same one.
//
// sigVer: every case; valid ones must verify and invalid ones must be refused. keyGen and
// deterministic sigGen: CIRCL takes a 32-byte seed (NewKeyFromSeed) and a fixed randomiser
// (SignTo with randomized false, which is the all-zero randomiser). It has no call that takes a
// given randomiser or an external mu, and a seed of another length cannot be passed: those cases
// are skipped and counted. crypto/mldsa takes a seed as a slice (NewPrivateKey: one of another
// length than 32 bytes is passed, and whether it is refused is observed) and signs
// deterministically (SignDeterministic), from a message with a context or from an external mu
// (crypto.MLDSAMu); it has no call that takes an expanded private key or a given randomiser, so
// the ACVP sigGen and Wycheproof expanded-key groups are not run for it, and given-randomiser cases
// are skipped and counted. Its keyGen cases compare the public key (its Bytes is the seed). The
// valid cases must match byte for byte; an invalid sign input is observed, not asserted. Ed25519
// "acceptable" cases are observed.
//
// Every vector file is checked against SOURCES.json's SHA-256 before it is read; each group must
// meet FLOORS.json, and a group with no floor fails. -plant flip adds one wrong answer to each
// sigVer group over Wycheproof, so the run must fail naming it. Exit 0 all held; 1 a mismatch or a
// floor not met; 2 usage or an unreadable vector.
package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

type source struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Sha256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

type wyTest struct {
	TcID   int      `json:"tcId"`
	Msg    *string  `json:"msg"`
	Sig    string   `json:"sig"`
	Ctx    *string  `json:"ctx"`
	Mu     *string  `json:"mu"`
	Rnd    *string  `json:"rnd"`
	Result string   `json:"result"`
	Flags  []string `json:"flags"`
}

type acvpTest struct {
	TcID       int    `json:"tcId"`
	Seed       string `json:"seed"`
	Pk         string `json:"pk"`
	Sk         string `json:"sk"`
	Message    string `json:"message"`
	Context    string `json:"context"`
	Signature  string `json:"signature"`
	TestPassed *bool  `json:"testPassed"`
}

type acvpFile struct {
	TestGroups []struct {
		TgID               int        `json:"tgId"`
		ParameterSet       string     `json:"parameterSet"`
		SignatureInterface string     `json:"signatureInterface"`
		PreHash            string     `json:"preHash"`
		ExternalMu         bool       `json:"externalMu"`
		Deterministic      bool       `json:"deterministic"`
		Tests              []acvpTest `json:"tests"`
	} `json:"testGroups"`
}

type tally struct {
	impl, group string
	executed    int
	observed    map[string]int
	skipped     map[string]int
	mismatches  []string
}

var dir, spec string
var sources = map[string]source{}
var tallies = map[string]*tally{}
var order []string

func t(impl, group string) *tally {
	k := impl + " " + group
	if tallies[k] == nil {
		tallies[k] = &tally{impl: impl, group: group, observed: map[string]int{}, skipped: map[string]int{}}
		order = append(order, k)
	}
	return tallies[k]
}

func check(impl, group, id string, ok bool) {
	x := t(impl, group)
	x.executed++
	if !ok {
		x.mismatches = append(x.mismatches, id)
	}
}

func observe(impl, group, what string) {
	t(impl, group).observed[what]++
}

func skip(impl, group, why string) {
	t(impl, group).skipped[why]++
}

func fail(format string, a ...interface{}) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(2)
}

func hx(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		fail("not hex: %.40s", s)
	}
	return b
}

func opt(s *string) []byte {
	if s == nil {
		return nil
	}
	return hx(*s)
}

func load(id string, v interface{}) {
	f, ok := sources[id]
	if !ok {
		fail("%s: not in SOURCES.json", id)
	}
	b, err := os.ReadFile(filepath.Join(dir, f.Name))
	if err != nil {
		fail("%s: %v", id, err)
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); len(b) != f.Bytes || got != f.Sha256 {
		fail("%s: sha256 %s is not the recorded %s", id, got, f.Sha256)
	}
	if err := json.Unmarshal(b, v); err != nil {
		fail("%s: %v", id, err)
	}
}

func circlVerify(pk, msg, ctx, sig []byte) bool {
	var p mldsa65.PublicKey
	if p.UnmarshalBinary(pk) != nil {
		return false
	}
	return mldsa65.Verify(&p, msg, ctx, sig)
}

// stdVerify calls crypto/mldsa as verify.go does: exactly the ML-DSA-65 key size, NewPublicKey,
// then Verify; verify.go passes nil options (the empty context), and a context goes in Options.
func stdVerify(pk, msg, ctx, sig []byte) bool {
	if len(pk) != mldsa.MLDSA65PublicKeySize {
		return false
	}
	p, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pk)
	if err != nil {
		return false
	}
	var o *mldsa.Options
	if len(ctx) > 0 {
		o = &mldsa.Options{Context: string(ctx)}
	}
	return mldsa.Verify(p, msg, sig, o) == nil
}

// muOpts asks crypto/mldsa to sign an external mu (the message representative) as given.
type muOpts struct{}

func (muOpts) HashFunc() crypto.Hash { return crypto.MLDSAMu }

// stdSign signs deterministically, from a message and context or from an external mu; nil if
// crypto/mldsa refuses.
func stdSign(sk *mldsa.PrivateKey, msg, ctx, mu []byte) []byte {
	var sig []byte
	var err error
	if mu != nil {
		sig, err = sk.SignDeterministic(mu, muOpts{})
	} else {
		sig, err = sk.SignDeterministic(msg, &mldsa.Options{Context: string(ctx)})
	}
	if err != nil {
		return nil
	}
	return sig
}

func edVerify(pk, msg, sig []byte) bool {
	if len(pk) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pk), msg, sig)
}

// circlSign signs deterministically; nil if CIRCL refuses the key or the context.
func circlSign(sk *mldsa65.PrivateKey, msg, ctx []byte) []byte {
	sig := make([]byte, mldsa65.SignatureSize)
	if mldsa65.SignTo(sk, msg, ctx, false, sig) != nil {
		return nil
	}
	return sig
}

func main() {
	flag.StringVar(&dir, "dir", "", "directory fetch.mjs filled")
	flag.StringVar(&spec, "spec", "", "fixtures/kat (SOURCES.json, FLOORS.json)")
	plant := flag.String("plant", "", "flip: add one wrong answer to each Wycheproof sigVer group")
	flag.Parse()
	if dir == "" || spec == "" || flag.NArg() != 0 || (*plant != "" && *plant != "flip") {
		fail("usage: kat -dir <dir> -spec <fixtures/kat> [-plant flip]")
	}
	var src struct {
		Files []source `json:"files"`
	}
	var fl struct {
		Floors map[string]map[string]int `json:"floors"`
	}
	for name, v := range map[string]interface{}{"SOURCES.json": &src, "FLOORS.json": &fl} {
		b, err := os.ReadFile(filepath.Join(spec, name))
		if err != nil || json.Unmarshal(b, v) != nil {
			fail("cannot read %s", filepath.Join(spec, name))
		}
	}
	for _, f := range src.Files {
		sources[f.ID] = f
	}

	// ML-DSA-65 sigVer, Wycheproof: every case.
	var wv struct {
		TestGroups []struct {
			PublicKey string   `json:"publicKey"`
			Tests     []wyTest `json:"tests"`
		} `json:"testGroups"`
	}
	load("wycheproof-mldsa65-verify", &wv)
	for _, v := range []struct {
		impl   string
		verify func(pk, msg, ctx, sig []byte) bool
	}{{"circl-mldsa65", circlVerify}, {"go-mldsa65", stdVerify}} {
		planted := false
		for _, g := range wv.TestGroups {
			pk := hx(g.PublicKey)
			for _, c := range g.Tests {
				msg, ctx, sig := opt(c.Msg), opt(c.Ctx), hx(c.Sig)
				check(v.impl, "mldsa65.sigVer.wycheproof", fmt.Sprintf("tcId %d", c.TcID), v.verify(pk, msg, ctx, sig) == (c.Result == "valid"))
				if *plant != "" && !planted && c.Result == "valid" && len(ctx) == 0 {
					bad := append([]byte(nil), sig...)
					bad[0] ^= 1
					check(v.impl, "mldsa65.sigVer.wycheproof", "planted", v.verify(pk, msg, ctx, bad))
					planted = true
				}
			}
		}
	}

	// ML-DSA-65 sigVer, keyGen and deterministic sigGen, ACVP.
	var av, ak, ag acvpFile
	load("acvp-mldsa-sigver", &av)
	load("acvp-mldsa-keygen", &ak)
	load("acvp-mldsa-siggen", &ag)
	for _, g := range av.TestGroups {
		if g.ParameterSet != "ML-DSA-65" || g.SignatureInterface != "external" || g.PreHash != "pure" || g.ExternalMu {
			continue
		}
		for _, c := range g.Tests {
			want := c.TestPassed != nil && *c.TestPassed
			id := fmt.Sprintf("tgId %d tcId %d", g.TgID, c.TcID)
			check("circl-mldsa65", "mldsa65.sigVer.acvp", id, circlVerify(hx(c.Pk), hx(c.Message), hx(c.Context), hx(c.Signature)) == want)
			check("go-mldsa65", "mldsa65.sigVer.acvp", id, stdVerify(hx(c.Pk), hx(c.Message), hx(c.Context), hx(c.Signature)) == want)
		}
	}
	for _, g := range ak.TestGroups {
		if g.ParameterSet != "ML-DSA-65" {
			continue
		}
		for _, c := range g.Tests {
			ok := false
			if s := hx(c.Seed); len(s) == mldsa65.SeedSize {
				var seed [mldsa65.SeedSize]byte
				copy(seed[:], s)
				pk, sk := mldsa65.NewKeyFromSeed(&seed)
				ok = bytes.Equal(pk.Bytes(), hx(c.Pk)) && bytes.Equal(sk.Bytes(), hx(c.Sk))
			}
			check("circl-mldsa65", "mldsa65.keyGen.acvp", fmt.Sprintf("tgId %d tcId %d", g.TgID, c.TcID), ok)
			stdOk := false
			if k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), hx(c.Seed)); err == nil {
				stdOk = bytes.Equal(k.PublicKey().Bytes(), hx(c.Pk))
			}
			check("go-mldsa65", "mldsa65.keyGen.acvp", fmt.Sprintf("tgId %d tcId %d", g.TgID, c.TcID), stdOk)
		}
	}
	for _, g := range ag.TestGroups {
		if g.ParameterSet != "ML-DSA-65" || !g.Deterministic || g.SignatureInterface != "external" || g.PreHash != "pure" || g.ExternalMu {
			continue
		}
		for _, c := range g.Tests {
			var sk mldsa65.PrivateKey
			ok := sk.UnmarshalBinary(hx(c.Sk)) == nil
			if ok {
				sig := circlSign(&sk, hx(c.Message), hx(c.Context))
				ok = sig != nil && bytes.Equal(sig, hx(c.Signature))
			}
			check("circl-mldsa65", "mldsa65.sigGen.acvp", fmt.Sprintf("tgId %d tcId %d", g.TgID, c.TcID), ok)
		}
	}

	// ML-DSA-65 keyGen and sigGen, Wycheproof: from a seed and from an expanded key.
	for _, w := range []struct {
		id, group string
		seeded    bool
	}{{"wycheproof-mldsa65-sign-seed", "mldsa65.sigGen.wycheproof-seed", true}, {"wycheproof-mldsa65-sign-noseed", "mldsa65.sigGen.wycheproof-noseed", false}} {
		var ws struct {
			TestGroups []struct {
				PrivateSeed *string  `json:"privateSeed"`
				PrivateKey  *string  `json:"privateKey"`
				PublicKey   string   `json:"publicKey"`
				Tests       []wyTest `json:"tests"`
			} `json:"testGroups"`
		}
		load(w.id, &ws)
		for _, g := range ws.TestGroups {
			var sk *mldsa65.PrivateKey
			skipAll := ""
			if w.seeded {
				s := opt(g.PrivateSeed)
				if len(s) != mldsa65.SeedSize {
					skip("circl-mldsa65", "mldsa65.keyGen.wycheproof-seed", "NewKeyFromSeed takes a 32-byte array: a seed of another length cannot be passed")
					skipAll = "NewKeyFromSeed takes a 32-byte array: a seed of another length cannot be passed"
				} else {
					var seed [mldsa65.SeedSize]byte
					copy(seed[:], s)
					pk, k := mldsa65.NewKeyFromSeed(&seed)
					check("circl-mldsa65", "mldsa65.keyGen.wycheproof-seed", "seed "+(*g.PrivateSeed)[:16], bytes.Equal(pk.Bytes(), hx(g.PublicKey)))
					sk = k
				}
			} else {
				var k mldsa65.PrivateKey
				if k.UnmarshalBinary(opt(g.PrivateKey)) == nil {
					sk = &k
				}
			}
			for _, c := range g.Tests {
				id := fmt.Sprintf("tcId %d", c.TcID)
				switch {
				case skipAll != "":
					skip("circl-mldsa65", w.group, skipAll)
				case c.Msg == nil:
					skip("circl-mldsa65", w.group, "no signing call takes an external mu")
				case c.Rnd != nil:
					skip("circl-mldsa65", w.group, "no signing call takes a given randomiser")
				default:
					var sig []byte
					if sk != nil {
						sig = circlSign(sk, opt(c.Msg), opt(c.Ctx))
					}
					if c.Result == "valid" {
						check("circl-mldsa65", w.group, id, sig != nil && bytes.Equal(sig, hx(c.Sig)))
					} else {
						what := "signed"
						if sig == nil {
							what = "refused"
						}
						observe("circl-mldsa65", w.group, fmt.Sprintf("invalid input (%s) %s", strings.Join(c.Flags, ", "), what))
					}
				}
			}
		}
	}

	// ML-DSA-65 keyGen and sigGen, Wycheproof seeds: crypto/mldsa. It takes no expanded key, so the
	// expanded-key file is not run for it.
	{
		var ws struct {
			TestGroups []struct {
				PrivateSeed *string  `json:"privateSeed"`
				PublicKey   string   `json:"publicKey"`
				Tests       []wyTest `json:"tests"`
			} `json:"testGroups"`
		}
		load("wycheproof-mldsa65-sign-seed", &ws)
		for _, g := range ws.TestGroups {
			var sk *mldsa.PrivateKey
			s := opt(g.PrivateSeed)
			// NewPrivateKey takes a slice: a seed of another length is passed, and whether it is
			// refused is observed, as kat.mjs does for @noble/post-quantum.
			k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), s)
			if len(s) == 32 {
				check("go-mldsa65", "mldsa65.keyGen.wycheproof-seed", "seed "+(*g.PrivateSeed)[:16], err == nil && bytes.Equal(k.PublicKey().Bytes(), hx(g.PublicKey)))
			} else {
				what := "accepted"
				if err != nil {
					what = "refused"
				}
				observe("go-mldsa65", "mldsa65.keyGen.wycheproof-seed", fmt.Sprintf("seed of %d bytes %s", len(s), what))
			}
			if err == nil {
				sk = k
			}
			for _, c := range g.Tests {
				id := fmt.Sprintf("tcId %d", c.TcID)
				switch {
				case c.Rnd != nil:
					skip("go-mldsa65", "mldsa65.sigGen.wycheproof-seed", "no signing call takes a given randomiser")
				default:
					var sig []byte
					if sk != nil {
						sig = stdSign(sk, opt(c.Msg), opt(c.Ctx), opt(c.Mu))
					}
					if c.Result == "valid" {
						check("go-mldsa65", "mldsa65.sigGen.wycheproof-seed", id, sig != nil && bytes.Equal(sig, hx(c.Sig)))
					} else {
						what := "signed"
						if sig == nil {
							what = "refused"
						}
						observe("go-mldsa65", "mldsa65.sigGen.wycheproof-seed", fmt.Sprintf("invalid input (%s) %s", strings.Join(c.Flags, ", "), what))
					}
				}
			}
		}
	}

	// Ed25519 sigVer, Wycheproof: crypto/ed25519.
	var we struct {
		TestGroups []struct {
			PublicKey struct {
				Pk string `json:"pk"`
			} `json:"publicKey"`
			Tests []wyTest `json:"tests"`
		} `json:"testGroups"`
	}
	load("wycheproof-ed25519", &we)
	planted := false
	for _, g := range we.TestGroups {
		pk := hx(g.PublicKey.Pk)
		for _, c := range g.Tests {
			msg, sig := opt(c.Msg), hx(c.Sig)
			r := edVerify(pk, msg, sig)
			if c.Result == "acceptable" {
				what := "refused"
				if r {
					what = "accepted"
				}
				observe("go-ed25519", "ed25519.sigVer.wycheproof", fmt.Sprintf("acceptable (%s) %s", strings.Join(c.Flags, ", "), what))
			} else {
				check("go-ed25519", "ed25519.sigVer.wycheproof", fmt.Sprintf("tcId %d", c.TcID), r == (c.Result == "valid"))
			}
			if *plant != "" && !planted && c.Result == "valid" {
				bad := append([]byte(nil), sig...)
				bad[0] ^= 1
				check("go-ed25519", "ed25519.sigVer.wycheproof", "planted", edVerify(pk, msg, bad))
				planted = true
			}
		}
	}

	// Report and floors.
	failed := false
	seen := map[string]bool{}
	for _, k := range order {
		x := tallies[k]
		seen[k] = true
		floor, has := fl.Floors[x.impl][x.group]
		below := !has || x.executed < floor
		if below || len(x.mismatches) > 0 {
			failed = true
		}
		state := "floor met"
		floorText := fmt.Sprint(floor)
		if !has {
			state, floorText = "NO FLOOR", "none"
		} else if below {
			state = "BELOW FLOOR"
		}
		fmt.Printf("KAT %s %s executed=%d observed=%d skipped=%d floor=%s mismatches=%d %s\n", x.impl, x.group, x.executed, sum(x.observed), sum(x.skipped), floorText, len(x.mismatches), state)
		for _, r := range keys(x.skipped) {
			fmt.Printf("  skipped %d: %s\n", x.skipped[r], r)
		}
		for _, r := range keys(x.observed) {
			fmt.Printf("  observed %d: %s\n", x.observed[r], r)
		}
		for _, id := range x.mismatches {
			fmt.Printf("MISMATCH %s %s %s\n", x.impl, x.group, id)
		}
	}
	for _, impl := range []string{"circl-mldsa65", "go-mldsa65", "go-ed25519"} {
		for _, group := range keys(fl.Floors[impl]) {
			if !seen[impl+" "+group] {
				failed = true
				fmt.Printf("KAT %s %s executed=0 floor=%d BELOW FLOOR (the group did not run)\n", impl, group, fl.Floors[impl][group])
			}
		}
	}
	if failed {
		os.Exit(1)
	}
}

func sum(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
