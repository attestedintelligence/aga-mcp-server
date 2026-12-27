# Claims

Every line of the statement "What signs what" in [`SECURITY.md`](SECURITY.md) has a section here: the line quoted exactly, a note on what checks it and what that leaves out, and the check. What a clone of this repository decides has one command, which exits 0 only when that part of the line is true. What depends on a registry, a running service or another party's server names a scheduled check. Some lines have both. Lines under "Intended work" describe changes that are not released, so their checks cover only the clause about today.

`python3 scripts/check_claims.py` first checks that every line has its section, that each quote matches its line, that each section has a command or names a scheduled check its file holds, that no release number is typed by hand, that no command names a tool or an address outside the clone, and that none uses a construct that lets a failing step pass unnoticed (an `&&` list, `|| true`, a bare `!`, `set +e`). Then it runs the setup and every command with bash, under errexit, nounset, pipefail and inherit_errexit, and prints PASS or FAIL for each. Run it from the repository root. It needs bash, OpenSSL 3, Node.js 24.6.0 or later (S12, S14 and S24), Go 1.27 or later (S14) and Python 3.11 or later, and no network. The `claims` workflow runs it on every pull request and every push to `main`, so a change that makes a line false must correct the statement in the same pull request.

The check for tools and addresses outside the clone is a list of words, so it is a first check only. What keeps the network out is the `claims` workflow, which runs the commands in a network namespace of their own and first shows that a fetch fails there. A run by hand has no such guard.

The `monitor` workflow runs the checks in `monitoring/statement.py` beside its own and, when one of them fails in a run on `main`, opens an issue or, if one is open, comments on it unless that set of failures is already reported there; it is scheduled every hour. The `anchoring` workflow holds the others and is scheduled every Monday. GitHub starts scheduled runs late and drops some (from 2026-12-09 to 2026-12-22 the monitor ran 38 times, at most 22 hours apart), and it stops them in a repository that has had no activity for 60 days, so a schedule is not a guarantee on its own.

To run one section by hand, run the setup first. S11 and S24 rely on other sections through `requires`, which reads the results the script records, so run those two through the script.

VerifyBundle's source is not public. Its scheduled checks read what VerifyBundle publishes: its pages, its published sample record and its key set.

## Setup

```sh
W="$(mktemp -d)"
mkdir -p "$W/status"
has() { grep -F -- "$1" > /dev/null; }
requires() { for s in "$@"; do [ "$(cat "$W/status/$s" 2>/dev/null)" = pass ] || { echo "needs $s, which did not pass"; return 1; }; done; }
# held VERIFIER VECTOR RESULT: the negative-corpus workflow fails unless VERIFIER gives RESULT on VECTOR.
held() {
  grep -qxF '          node fixtures/negative/run.mjs --vectors fixtures/negative/vectors --results "$RUNNER_TEMP/results" --gate' .github/workflows/negative-corpus.yml
  python3 - "$@" <<'PY'
import json, sys
verifier, vector, result = sys.argv[1:]
corpus = json.load(open("fixtures/negative/corpus.json", encoding="utf-8"))
assert [v["held_to_rule"] for v in corpus["verifiers"] if v["id"] == verifier] == [True], verifier + " is not held to the rule"
found = [v["expected"][verifier] for v in corpus["vectors"] if v["id"] == vector]
assert found == [result], (verifier, vector, found)
PY
}
# expects VECTOR EXIT STEP: VECTOR is readable JSON, and STEP is among the steps the corpus's runner allows for the rule step its corpus entry names, or for EXIT when it names none.
expects() {
  python3 - "$@" <<'PY'
import json, re, sys
vector, code, step = sys.argv[1:]
json.load(open(f"fixtures/negative/vectors/{vector}.json", encoding="utf-8"))
corpus = json.load(open("fixtures/negative/corpus.json", encoding="utf-8"))
(place,) = [v.get("fails_at", code) for v in corpus["vectors"] if v["id"] == vector]
runner = open("fixtures/negative/run.mjs", encoding="utf-8").read()
steps = re.search(r"\b" + place + r"'?: \[([^\]]*)\]", runner).group(1)
assert f"'{step}'" in steps, (vector, step, steps)
PY
}
# refused STEP OUTPUT: STEP is the only step OUTPUT marks FAIL; an empty STEP means none is.
refused() { test "$(sed -n 's/^ *FAIL  *//p' "$2")" = "$1"; }
# gives VECTOR EXIT VERDICT STEP [FILE]: aga-verify's source, run on VECTOR (or on FILE, made from it) under VECTOR's pin.
gives() {
  pin="$(python3 -c 'import json,sys; print(json.load(open("fixtures/negative/vectors/pins.json", encoding="utf-8"))[sys.argv[1]])' "$1")"
  file="${5:-fixtures/negative/vectors/$1.json}"
  rc=0
  node independent-verifier/verify.ts "$file" --pubkey "$pin" > "$W/gives.out" 2>&1 || rc=$?
  echo "$file: exit $rc"
  test "$rc" = "$2"
  has "OVERALL: $3" < "$W/gives.out"
  refused "$4" "$W/gives.out"
}
test "$(sha256sum fixtures/cross-stack/vectors-v2.json | cut -d ' ' -f 1)" = "$(cut -d ' ' -f 1 fixtures/cross-stack/vectors-v2.sha256)"
node -e 'const fs = require("fs"); const d = JSON.parse(fs.readFileSync(process.argv[1], "utf8")); fs.writeFileSync(process.argv[2], JSON.stringify(d.valid_bundle.bundle)); fs.writeFileSync(process.argv[3], d.valid_bundle.pinned_public_key); fs.writeFileSync(process.argv[4], JSON.stringify(d.adversarial[0].bundle));' fixtures/cross-stack/vectors-v2.json "$W/v2.json" "$W/v2.pin" "$W/v2-tampered.json"
```

## S1

> This statement covers aga-mcp-server and aga-verify at the versions that `package.json` and `independent-verifier/package.json` name, the current release of aga-governance on PyPI, and three services the company operates in public: the reference gateway, VerifyBundle and attestedintelligence.com; earlier releases are not covered.

Scheduled check: `monitoring/statement.py`, "S1 npm's latest versions". It fails when npm's `latest` of either package is newer than the version this repository names, and notes a version that is on `main` but not yet npm's latest. The monitor's other checks report whether the three services answer.

The command reads both versions where the programs read them: each reports the version its `package.json` holds, and neither the statement nor this file types it. Which release of aga-governance is current is PyPI's to say, and the scheduled checks S8, S13, S17 and S24 read whichever it is.

```sh
python3 - <<'PY'
import json, re
for path, name in (("package.json", "aga-mcp-server"), ("independent-verifier/package.json", "aga-verify")):
    p = json.load(open(path, encoding="utf-8"))
    assert p["name"] == "@attested-intelligence/" + name, (path, p["name"])
    assert re.fullmatch(r"\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?", p["version"]), (path, p["version"])
    print(p["name"], p["version"])
PY
has "const SERVER_VERSION: string = PKG.version;" < src/server.ts
has ".version(PKG.version);" < src/proxy/index.ts
has "const pkgVersion = pkgPath ? (JSON.parse(readFileSync(pkgPath, 'utf-8')).version as string) : 'unknown';" < independent-verifier/verify.ts
```

## S2

> Each line ends with an identifier, and [`CLAIMS.md`](CLAIMS.md) gives each identifier a command that checks the line in a clone of this repository, the name of a scheduled check, or both.

The runner's check mode confirms that every line has its section, that each quote matches and that each section has a command, a scheduled check or both. A full run does the same check before it runs anything, so the first command cannot fail in a run that reached it. The others check that the `monitor` workflow is scheduled every hour and runs `monitoring/check.py`, which goes through the checks listed in `monitoring/statement.py`. That it runs each of them, and fails when one fails, is shown by `monitoring/self_test.py`, which the `claims` workflow runs before this script.

```sh
python3 scripts/check_claims.py --check
grep -qxF "    - cron: '17 * * * *'" .github/workflows/monitor.yml
grep -qxF '        run: python3 monitoring/check.py --report monitor-report.md' .github/workflows/monitor.yml
grep -qxF '    for name, fn in statement.CHECKS:' monitoring/check.py
grep -qxF '        run: python3 monitoring/self_test.py' .github/workflows/claims.yml
```

## S3

> Lines under "Intended work" describe changes that are not released, and their commands check only the clause about today.

Intended work is the last heading of the statement, each of its lines states today's position after "; today", and each of their sections here says that its command checks only that clause.

```sh
python3 - SECURITY.md CLAIMS.md <<'PY'
import re, sys
security = open(sys.argv[1], encoding="utf-8").read()
body = security.split("<!-- statement:begin -->")[1].split("<!-- statement:end -->")[0]
intended = body.split("### Intended work (not released)")[1]
assert "###" not in intended, "Intended work must be the last heading"
lines = [line for line in intended.splitlines() if line.startswith("- ")]
ids = [re.search(r"\[(S\d+)\]$", line).group(1) for line in lines]
assert ids, "no intended work"
for line in lines:
    assert "; today " in line, line[:80]
claims = open(sys.argv[2], encoding="utf-8").read()
for ident in ids:
    section = claims.split("\n## " + ident + "\n", 1)[1].split("\n## ", 1)[0]
    assert "checks only the clause about today" in section, ident
PY
```

## S4

> The two commands that aga-mcp-server installs sign with Ed25519 only: each signs receipts and checkpoints under the profile `Ed25519-SHA256-JCS`, and `aga-mcp-server` also signs policy artifacts, chain events and interaction receipts with three Ed25519 keys it generates when it starts.

The package's two commands are its two `bin` entries. Both build their receipt and checkpoint signer from the Ed25519 functions in `src/sep/crypto.ts`. Except in the composite module, the code makes key pairs in two functions, both for Ed25519: `generateKeyPair` in `src/crypto/sign.ts` and `generateSigner` in `src/sep/crypto.ts`; only two files call Node's signing function, both with Ed25519 keys; and only the composite module and its re-export name a composite signer. The command reads the source in `src/`, from which the package is built; it does not run the server or open the published package.

Reading the source does not show that anything is signed. The tests that the `test` jobs of the `CI` workflow run on every push hold that for receipts and checkpoints: they verify a bundle from `aga-mcp-server` (`tests/integration/provable-denial.test.ts`) and one from `aga-proxy` (`tests/proxy/cross-verify.test.ts`), each under its key. The `negative-corpus` workflow makes its vectors again with the signing functions in `src/sep` and fails unless they equal the committed ones; it assembles those bundles itself, so it holds the signing functions and not the two commands.

```sh
python3 -c 'import json; b=json.load(open("package.json", encoding="utf-8"))["bin"]; assert b == {"aga-mcp-server": "dist/index.js", "aga-proxy": "dist/proxy/index.js"}, b'
cd src
has "return { algorithm: 'Ed25519-SHA256-JCS', publicKeyHex" < sep/crypto.ts
has "import { generateSigner, seedFromHex, signerFromSeed, type SepSigner } from './crypto.js';" < sep/gateway-key.ts
has "const sep = new SepGateway({ gatewayId: 'aga-mcp-server', signer: gatewayKey.signer });" < server.ts
has "this.gatewayKey = resolveGatewaySigner({" < proxy/server.ts
has "this.sep = new SepGateway({ gatewayId: this.gatewayId, signer: this.signer });" < proxy/server.ts
test "$(grep -c '= generateKeyPair();' server.ts)" = 3
test "$(grep -rhoE 'generateKeyPair(Sync)?\([^)]*\)' . --include='*.ts' | sort -u | tr '\n' ' ')" = "generateKeyPair() generateKeyPairSync('ed25519') "
test "$(grep -rlE 'function generateKeyPair\(' . --include='*.ts')" = ./crypto/sign.ts
test "$(grep -rlE 'keygen\(|randomPrivateKey|randomSecretKey' . --include='*.ts')" = ./sep/hybrid.ts
has "const PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');" < crypto/sign.ts
test "$(grep -rlE 'nodeSign\(' . --include='*.ts' | sort | tr '\n' ' ')" = "./crypto/sign.ts ./sep/crypto.ts "
test "$(grep -rlE 'hybridSignerFromSeeds|generateHybridSigner|signHybrid' . --include='*.ts' | sort | tr '\n' ' ')" = "./sep/hybrid.ts ./sep/index.ts "
```

## S5

> The package also contains the composite profile `ML-DSA-65+Ed25519-SHA256-JCS` (ML-DSA-65 and Ed25519 together): code that imports `@attested-intelligence/aga-mcp-server/sep` can sign with it, and `aga-proxy verify` accepts it, but neither command signs with it.

`aga-proxy verify` calls `verifySepBundleText` with the allow-list `legacy-ok` unless `--allow` names another, and `legacy-ok` holds both profiles; the library checks a bundle against the profiles in `ALL_PROFILES` unless its caller names others. That neither command signs with the composite profile is the last check of S4. The command reads the source and the corpus, on which the `negative-corpus` workflow holds `aga-proxy verify` to verifying the valid composite bundle.

```sh
has "export const ALG_HYBRID = 'ML-DSA-65+Ed25519-SHA256-JCS';" < src/sep/hybrid.ts
python3 -c 'import json; e=json.load(open("package.json", encoding="utf-8"))["exports"]["./sep"]; assert e["default"] == "./dist/sep/index.js", e'
has "verifyHybrid, verifyHybridBytes, signHybrid, signHybridBytes," < src/sep/index.ts
has "hybridSignerFromSeeds, generateHybridSigner," < src/sep/index.ts
has "export const ALL_PROFILES: readonly string[] = [ALG_ED25519, ALG_HYBRID];" < src/sep/profiles.ts
has "const supported = suiteList(opts?.supportedProfiles ?? ALL_PROFILES, 'supportedProfiles');" < src/sep/verify.ts
has "'legacy-ok': [ALG_ED25519, ALG_HYBRID]," < src/sep/verify.ts
has "const allow = parseAllowList(opts.allow ?? 'legacy-ok');" < src/proxy/index.ts
has "const result = verifySepBundleText(raw, opts.pin, { allow });" < src/proxy/index.ts
held runtime s2-valid-pinned VERIFIED/0
```

## S6

> The reference gateway `aga-demo-001` at <https://aga-mcp-gateway.attested-intelligence.workers.dev> signs its receipts and checkpoint with `Ed25519-SHA256-JCS` under the public key its `/health` endpoint publishes; the bundle envelope around them carries no signature of its own.

Scheduled check: `monitoring/statement.py`, "S6 the reference gateway's bundle".

The live bundle labels every receipt and the checkpoint with the profile, and this repository's JavaScript reference verifier verifies them under the published key, in the bytes served and written another way. The check also shows what that verifier refuses: the bundle under another key, a copy with one receipt changed, and two vectors of the negative corpus whose only fault is one signature, a receipt's or the checkpoint's. Each refusal must say FAILED and name the step it is for, so a crash or an unreadable file does not pass for a refusal. The envelope has no member that holds a signature. Its `gateway_id`, `generated_at`, `merkle_root` and `public_key` are compared with signed or recomputed values, its `algorithm` and `schema_version` decide how the bundle is verified, and its `bundle_id` is compared with nothing.

## S7

> attestedintelligence.com serves two sample bundles signed with `Ed25519-SHA256-JCS` under keys that are not the reference gateway's key: a static one at `/api/demo-bundle` and `/sample-bundle.json` that names the gateway `aga-demo-001`, and a recorded `aga-proxy` run on `/boundary`.

Scheduled check: `monitoring/statement.py`, "S7 the website's sample bundles".
Scheduled check: `monitoring/statement.py`, "S7 the website's static sample verifies".
Scheduled check: `monitoring/statement.py`, "S7 the recorded run on /boundary verifies".

Both addresses of the static bundle serve the same bundle, and the `/boundary` page embeds its bundle and the key it pins. The first check reads the profile labels, the gateway names and the keys, and neither key is the gateway's. The second verifies the static bundle, in the bytes each of its two addresses serves, and the third the bundle on `/boundary`, each under its pinned key with this repository's JavaScript reference verifier and with the controls of S6.

## S8

> aga-governance signs receipts with Ed25519 only (`Ed25519-SHA256-JCS`).

Scheduled check: `monitoring/statement.py`, "S8 aga-governance signs with Ed25519 only".

In the source archive of PyPI's current release, the package imports one signing library, PyNaCl's Ed25519, and makes signatures in one file.

## S9

> VerifyBundle signs each record in the browser with a new ML-DSA-65 and Ed25519 key pair under the profile `ML-DSA-65+Ed25519-SHA256-JCS`, in its own record format (`vb-seal/1`); its source is not public, so this line rests on its home page and its published sample record.

Scheduled check: `monitoring/statement.py`, "S9 VerifyBundle's sample record".

The home page says how a record is signed, the sample record names its format, and every `algorithm` member in it names the composite profile. The check does not verify the sample's composite signature. The record has no `schema_version` member, so aga-verify fails it (S12): it is in VerifyBundle's own format, which VerifyBundle's own verifier reads.

## S10

> VerifyBundle's time service signs each time attestation with one Ed25519 key, `vb-time-1`, published at <https://verifybundle.com/.well-known/verifybundle-time-keys.json>, over the time and a commitment to the sealed content; the attestation is the service's own assertion, not an accredited time-stamp.

Scheduled check: `monitoring/statement.py`, "S10 VerifyBundle's time attestation".

The standard page says what an attestation is. The time attestation in the published sample record verifies under the key: the signature covers the key identifier, the time and the commitment, and the commitment is the SHA-256 of the canonical form of the record's sealed subject together with a nonce. A changed message does not verify. Two more checks of the monitor hold both addresses of the key set to that single key.

## S11

> Within what S1 covers, and by the company's own count, the emitters that sign with a classical algorithm alone, with no post-quantum signature beside it, are both commands of aga-mcp-server, its library when called with `Ed25519-SHA256-JCS`, the reference gateway, the website's sample bundles, aga-governance and VerifyBundle's time service.

This line sorts the emitters of S4 to S10: the classical ones are those of S4, S6, S7, S8 and S10, and the library signs classically under the Ed25519 profile it also offers (S5). VerifyBundle's records (S9) carry ML-DSA-65 beside Ed25519. The command covers S4 and S5; the monitor reports S6 to S10. The list is complete only as far as the company's own enumeration of what it releases and operates.

```sh
requires S4 S5
```

## S12

> aga-verify implements `Ed25519-SHA256-JCS` and, on Node.js 24.6.0 or later, `ML-DSA-65+Ed25519-SHA256-JCS`: it verifies a bundle of either profile under its pinned key, reports a bundle as unsupported, with exit code 3, when its `algorithm` and `schema_version` are both present and well-formed and it does not implement one or both of them, unless the bundle's text breaks a reading rule of [`VERIFICATION_RULE.md`](VERIFICATION_RULE.md) section 4 or a pin given for a profile it implements is not a key of that profile, and fails a bundle whose `algorithm` or `schema_version` is malformed or absent.

The command reads the two profile names and the Node.js condition in the source, then runs that source on nine vectors of the negative corpus, each under the pin the corpus gives it: a valid bundle of each profile verifies; the valid Ed25519 bundle under a different, well-formed key fails; a well-formed `algorithm` and a well-formed `schema_version` that aga-verify does not implement are unsupported; the same `schema_version` with a malformed pin fails; and a malformed `algorithm` and a malformed or absent `schema_version` fail. Two more bundles, made from the two unsupported vectors by taking the other member out, fail: a member that is absent decides before one that is not implemented. Each refusal must name the one step that the corpus, or for the two made here the rule, has it fail at, so an unreadable file does not pass for a refusal. The workflow runs Node.js 24, whose current release provides ML-DSA. The `negative-corpus` workflow holds the built aga-verify to every vector.

```sh
V=independent-verifier/verify.ts
grep -qxF "const S1 = 'Ed25519-SHA256-JCS';" "$V"
grep -qxF "const S2 = 'ML-DSA-65+Ed25519-SHA256-JCS';" "$V"
has 'needs Node.js 24.6.0 or later' < "$V"
gives s1-valid-pinned 0 'VERIFIED (provenance verified)' ''
gives s2-valid-pinned 0 'VERIFIED (provenance verified)' ''
negative() { expects "$1" "$2" "$4"; gives "$@"; }
negative pin-wrong-key 1 FAILED gateway_key_match
negative suite-unknown-well-formed 3 UNSUPPORTED_PROFILE suite_support
negative schema-unknown 3 UNSUPPORTED_PROFILE format_version_support
negative pin-malformed-schema-unknown 1 FAILED gateway_key_match
negative suite-malformed-space 1 FAILED suite_identifier
negative schema-malformed 1 FAILED format_version
negative schema-absent 1 FAILED format_version
python3 - "$W" <<'PY'
import json, sys
for vector, member in (("suite-unknown-well-formed", "schema_version"), ("schema-unknown", "algorithm")):
    bundle = json.load(open(f"fixtures/negative/vectors/{vector}.json", encoding="utf-8"))
    del bundle[member]
    json.dump(bundle, open(f"{sys.argv[1]}/no-{member}.json", "w", encoding="utf-8"))
PY
gives suite-unknown-well-formed 1 FAILED format_version "$W/no-schema_version.json"
gives schema-unknown 1 FAILED suite_identifier "$W/no-algorithm.json"
```

## S13

> The verifier in aga-governance accepts only `Ed25519-SHA256-JCS`, for the bundle and for each receipt.

Scheduled check: `monitoring/statement.py`, "S13 aga-governance's verifier".

The check reads the source archive of PyPI's current release; running it would need the package's dependencies installed.

## S14

> This repository's JavaScript and Go reference verifiers in `aga-receipt-spec/verify`, and the Go verifier in `aga-receipt-spec/verify/v2`, implement the composite profile (the JavaScript one on Node.js 24.6.0 or later, whose `node:crypto` provides ML-DSA), and the Python reference verifier in `aga-receipt-spec/verify` reports a bundle under that profile as unsupported, with exit code 3.

The bundle is the valid composite bundle of the pinned corpus `fixtures/cross-stack/vectors-v2.json`, whose hash the setup checks. The JavaScript verifier and the Go verifier in `aga-receipt-spec/verify` each verify it under its pinned key, report the key as pinned, fail the corpus's first tampered copy, and under the same pinned key fail each of the four negative-corpus vectors that change one signature component, ML-DSA-65 or Ed25519, in a receipt or in the checkpoint (each is built so that only that component's check can refuse it, so a verifier that checks one component alone does not pass), each time naming the step the corpus expects; the workflow runs Node.js 24, whose current release provides ML-DSA. The Python verifier exits 3 on it. The Go verifier in `aga-receipt-spec/verify/v2` needs a module from outside this repository, so it is not built here: the command checks that the `negative-corpus` workflow, which builds it, holds it to verifying the valid composite vector and failing the same four.

```sh
V=aga-receipt-spec/verify
PIN="$(cat "$W/v2.pin")"
node "$V/verify-sep.mjs" "$W/v2.json" --pubkey "$PIN" > "$W/s14.out"
has 'OVERALL: VERIFIED' < "$W/s14.out"
has 'key trust: pinned' < "$W/s14.out"
rc=0
node "$V/verify-sep.mjs" "$W/v2-tampered.json" > "$W/s14.out" 2>&1 || rc=$?
test "$rc" = 1
has 'OVERALL: FAILED' < "$W/s14.out"
refused structural "$W/s14.out"
N=fixtures/negative/vectors
C="s2-receipt-mldsa-flipped s2-receipt-ed25519-flipped s2-checkpoint-mldsa-flipped s2-checkpoint-ed25519-flipped"
step() { case "$1" in s2-receipt-*) echo receipt_signatures;; *) echo signed_checkpoint;; esac; }
# The four are signed under the key of the valid bundle: the pin the corpus gives each is PIN.
python3 - "$PIN" $C <<'PY'
import json, sys
pin, *vectors = sys.argv[1:]
pins = json.load(open("fixtures/negative/vectors/pins.json", encoding="utf-8"))
other = [v for v in vectors if pins[v] != pin]
assert len(vectors) == 4 and not other, ("pinned with another key", other)
PY
for c in $C; do
  expects "$c" 1 "$(step "$c")"
  rc=0
  node "$V/verify-sep.mjs" "$N/$c.json" --pubkey "$PIN" > "$W/s14.out" 2>&1 || rc=$?
  test "$rc" = 1
  has 'OVERALL: FAILED' < "$W/s14.out"
  refused "$(step "$c")" "$W/s14.out"
done
go build -o "$W/verify-go" "$V/verify.go"
"$W/verify-go" "$W/v2.json" --pubkey "$PIN" > "$W/s14.out"
has 'OVERALL: VERIFIED' < "$W/s14.out"
has 'key trust: pinned' < "$W/s14.out"
rc=0
"$W/verify-go" "$W/v2-tampered.json" > "$W/s14.out" 2>&1 || rc=$?
test "$rc" = 1
has 'OVERALL: FAILED' < "$W/s14.out"
refused structural "$W/s14.out"
for c in $C; do
  rc=0
  "$W/verify-go" "$N/$c.json" --pubkey "$PIN" > "$W/s14.out" 2>&1 || rc=$?
  test "$rc" = 1
  has 'OVERALL: FAILED' < "$W/s14.out"
  refused "$(step "$c")" "$W/s14.out"
done
held go-v2 s2-valid-pinned VERIFIED/0
for c in $C; do
  held go-v2 "$c" FAILED/1
done
rc=0
python3 "$V/verify.py" "$W/v2.json" > "$W/s14.out" 2>&1 || rc=$?
test "$rc" = 3
has 'OVERALL: UNSUPPORTED_PROFILE' < "$W/s14.out"
```

## S15

> npm's registry signs the tarballs of the current npm releases of aga-mcp-server and aga-verify with the ECDSA P-256 key `SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U`, and each of those signatures verifies.

Scheduled check: `monitoring/statement.py`, "S15 npm's registry signatures".

The key comes from npm's published key set, where it has no expiry. Its name is the SHA-256 fingerprint that SSH gives a key, and the check computes it, so another key under the same name fails. The check downloads each tarball from the package's own address at the registry and compares its SHA-512 with the integrity value npm lists. A tarball can carry more than one registry signature under the key, and every one is checked: each covers `name@version:integrity` as npm defines it, and a changed message does not verify.

## S16

> The current npm releases of aga-mcp-server and aga-verify each carry two npm attestations, SLSA provenance signed with the ECDSA P-256 key of a Sigstore certificate and npm's publish attestation signed with the registry key of S15.

Scheduled check: `monitoring/statement.py`, "S16 npm's attestations".

For each package there are exactly two attestations, of two different types. Each is a signed in-toto statement, v0.1 or v1, of the type its label gives, and its predicate is an object, which the check does not read further; each names the tarball by the SHA-512 that S15 compares with the file, and each signature verifies under its key over the DSSE encoding of the attestation. The certificate names Sigstore as its issuer. The check does not cover the certificate's chain to Sigstore's root or the transparency log entry; `npm audit signatures` does both.

## S17

> Both files of the current release of aga-governance carry PyPI attestations signed with the ECDSA P-256 keys of Sigstore certificates.

Scheduled check: `monitoring/statement.py`, "S17 PyPI's attestations".

Each attestation names its file by the SHA-256 PyPI lists for it, and each signature verifies under its certificate's key over the DSSE encoding of the attestation. As in S16, the chain to Sigstore's root and the transparency log entry are not checked.

## S19

> The two time-stamp authorities of anchor 0001 signed its tokens with ECDSA P-384 (FreeTSA) and RSA 4096 (DigiCert), the keys of the signing certificates the tokens carry.

The command takes the certificates from inside each token. Exactly one of them is not a certificate authority, and that one is the signer; S20 verifies both tokens.

```sh
cd anchors/0001
for t in freetsa digicert; do
  openssl ts -reply -in "$t.tsr" -token_out -out "$W/$t.token"
  openssl pkcs7 -inform DER -in "$W/$t.token" -print_certs -out "$W/$t-certs.pem"
  awk -v p="$W/$t-cert-" '/BEGIN CERTIFICATE/ { n++ } n { print > (p n ".pem") }' "$W/$t-certs.pem"
  leaves=0
  for c in "$W/$t-cert-"*.pem; do
    if openssl x509 -in "$c" -noout -ext basicConstraints | grep -F 'CA:FALSE' > /dev/null; then
      cp "$c" "$W/$t-signer.pem"
      leaves=$((leaves + 1))
    fi
  done
  test "$leaves" = 1
done
# OpenSSL 3.0 prints "CN = name", later versions "CN=name".
openssl x509 -in "$W/freetsa-signer.pem" -noout -subject | grep -E 'CN ?= ?www\.freetsa\.org' > /dev/null
openssl x509 -in "$W/freetsa-signer.pem" -noout -text | has 'NIST CURVE: P-384'
openssl x509 -in "$W/digicert-signer.pem" -noout -subject | grep -E 'CN ?= ?DigiCert SHA512 RSA4096 Timestamp Responder 2026 1' > /dev/null
openssl x509 -in "$W/digicert-signer.pem" -noout -text | has 'Public Key Algorithm: rsaEncryption'
openssl x509 -in "$W/digicert-signer.pem" -noout -text | has 'Public-Key: (4096 bit)'
```

## S20

> On 2026-12-04 (UTC) the company anchored a statement naming the SHA-512 and the RFC 9162 root of a private manifest that, by the statement's own description, lists its records, vectors, fixtures, release archives and published verifiers (`anchors/0001`): both RFC 3161 tokens verify against the roots the authorities publish, and the three OpenTimestamps proofs are attested in Bitcoin blocks 978713 and 978715.

Scheduled check: `.github/workflows/anchoring.yml`, "S20 the authorities publish the roots kept in anchors/0001".
Scheduled check: `.github/workflows/anchoring.yml`, "S20 the three proofs are attested in Bitcoin blocks 978713 and 978715".

The command verifies both tokens against the root certificates kept in `anchors/0001`, and neither token verifies a changed statement. It verifies each at the token's own time (`-attime`, in seconds since 1970), so the check does not begin to fail when a certificate expires. The scheduled checks compare those roots with the ones each authority publishes, and compare the three proofs, each of which is attested in both blocks, with the blocks as two public explorers report them; the proofs are named, so a later anchor does not change the check. The manifest is private, so only the statement's description of it can be checked here.

```sh
cd anchors/0001
has 'This statement commits to a private manifest of records, vectors, fixtures, release archives and published verifiers' < statement.txt
has 'manifest-sha512: ' < statement.txt
has 'rfc9162-sha256-root: ' < statement.txt
sed 's/private/public/' statement.txt > "$W/changed-statement.txt"
verifies() { openssl ts -verify -attime "$5" -data "$1" -in "$2.tsr" -CAfile "$3" -untrusted "$4" 2>&1 | has 'Verification: OK'; }
verifies statement.txt freetsa freetsa/root-ca.crt freetsa/tsa.crt 1796359546
verifies statement.txt digicert digicert/trusted-root-g4.crt digicert/chain.crt 1796359547
if verifies "$W/changed-statement.txt" freetsa freetsa/root-ca.crt freetsa/tsa.crt 1796359546; then false; fi
if verifies "$W/changed-statement.txt" digicert digicert/trusted-root-g4.crt digicert/chain.crt 1796359547; then false; fi
openssl ts -reply -in freetsa.tsr -text 2>/dev/null | has 'Time stamp: Dec  4 04:45:46 2026 GMT'
openssl ts -reply -in digicert.tsr -text 2>/dev/null | has 'Time stamp: Dec  4 04:45:47 2026 GMT'
```

## S21

> [`ANCHOR-YOUR-RECORDS.md`](ANCHOR-YOUR-RECORDS.md) shows how to anchor records you hold so that they keep third-party time evidence if a signature algorithm they rely on is later broken, and this repository's `anchoring` workflow is scheduled to run its steps on a sample record every week.

Scheduled check: `.github/workflows/anchoring.yml`, "S21 the anchoring procedure runs as written".

The scheduled check runs the file's step blocks in order, on Linux and on macOS with the runner's OpenSSL, against FreeTSA and the OpenTimestamps calendars. This command checks that the workflow is set up to run them; whether they pass is that workflow's result.

```sh
has 'This repository runs every command block from "The tools" through section 2' < ANCHOR-YOUR-RECORDS.md
test "$(grep -c '^```sh step$' ANCHOR-YOUR-RECORDS.md)" -ge 5
grep -qxF "    - cron: '17 6 * * 1'" .github/workflows/anchoring.yml
grep -qxF '        os: [ubuntu-latest, macos-latest]' .github/workflows/anchoring.yml
grep -qxF '        run: python scripts/check_claims.py --procedure ANCHOR-YOUR-RECORDS.md' .github/workflows/anchoring.yml
if grep -nE '^ *(- )?if:' .github/workflows/anchoring.yml; then false; fi
```

## S22

> The library of aga-mcp-server, and `aga-proxy verify` through it, report a bundle as unsupported, not as failed, when its `algorithm` and `schema_version` are both present and well-formed and they do not implement one or both of them, unless the bundle's text breaks a reading rule of [`VERIFICATION_RULE.md`](VERIFICATION_RULE.md) section 4 or a pin given for a profile they implement is not a key of that profile, and fail a bundle whose `algorithm` or `schema_version` is malformed or absent; `aga-proxy verify` exits with code 3 on an unsupported bundle.

The library decides in the order `VERIFICATION_RULE.md` gives: a missing or malformed `algorithm` or `schema_version` fails, a well-formed one it does not implement is unsupported, and only then does the allow-list apply. The command reads that order in the source, and that a value which is not a string, as an absent one is not, is malformed; for the rest it reads the corpus. The `negative-corpus` workflow builds `aga-proxy` and holds it to these results.

```sh
grep -qxF "export const FORMAT_VERSIONS: readonly string[] = ['1.0', '2.0'];" src/sep/verify.ts
has "export const isWellFormedSuiteId = (v: unknown): v is string => typeof v === 'string' &&" < src/sep/verify.ts
grep -A1 -xF "export const isWellFormedFormatVersion = (v: unknown): v is string =>" src/sep/verify.ts | has "  typeof v === 'string' &&"
test "$(grep -oE '^  if \(!(isWellFormedSuiteId\(algorithm\)|isWellFormedFormatVersion\(formatVersion\)|implemented|FORMAT_VERSIONS\.includes\(formatVersion\))\) \{$' src/sep/verify.ts | tr -d '\n')" = '  if (!isWellFormedSuiteId(algorithm)) {  if (!isWellFormedFormatVersion(formatVersion)) {  if (!implemented) {  if (!FORMAT_VERSIONS.includes(formatVersion)) {'
has "const result = verifySepBundleText(raw, opts.pin, { allow });" < src/proxy/index.ts
has ": result.verdict === 'UNSUPPORTED_PROFILE' ? 3" < src/proxy/index.ts
held runtime suite-unknown-well-formed UNSUPPORTED_PROFILE/3
held runtime schema-unknown UNSUPPORTED_PROFILE/3
held runtime pin-malformed-schema-unknown FAILED/1
held runtime suite-malformed-space FAILED/1
held runtime schema-malformed FAILED/1
held runtime schema-absent FAILED/1
```

## S24

> Checkpoints gain the previous checkpoint's digest and a sequence number under a new value of the bundle's `schema_version`; today aga-mcp-server writes `2.0` and the reference gateway `1.0`, aga-verify and the library of aga-mcp-server implement `1.0` and `2.0` and treat any other well-formed value as S12 and S22 say, and aga-governance does not read the member and fails a checkpoint with any member beyond `algorithm`, `gateway_id`, `generated_at`, `head_leaf_hash`, `leaf_count`, `merkle_root` and `signature`.

Scheduled check: `monitoring/statement.py`, "S24 what the gateway and aga-governance do today".

This line describes work that is not released, so its command checks only the clause about today, and so does its scheduled check. The command covers this repository: the version aga-mcp-server writes, and the two versions that aga-verify and the library implement, with S12 and S22 for any other. It runs aga-verify's source on the corpus's valid bundle with `schema_version` `1.0`, as S12 does on the one with `2.0`; for the library it reads the result to which the `negative-corpus` workflow holds `aga-proxy verify`. The scheduled check covers the version the gateway writes, and that aga-governance's verifier never mentions `schema_version` and compares the checkpoint's members with exactly those seven, so a chained checkpoint reaches that comparison and fails there. It reads that source as text and does not run it.

```sh
requires S12 S22
has "schema_version: '2.0'," < src/sep/bundle.ts
grep -qxF "export const FORMAT_VERSIONS: readonly string[] = ['1.0', '2.0'];" independent-verifier/verify.ts
gives s1-schema-1.0 0 'VERIFIED (provenance verified)' ''
held runtime s1-schema-1.0 VERIFIED/0
held runtime s1-valid-pinned VERIFIED/0
```

## S25

> `aga-proxy` gains a command that attaches an RFC 3161 token and an OpenTimestamps proof to a checkpoint, with no default authority; today aga-mcp-server contains no RFC 3161 or OpenTimestamps code.

This line describes work that is not released, so its command checks only the clause about today: neither the source in `src/` nor `package.json`, which lists the dependencies, mentions a time-stamp request or reply, RFC 3161 or OpenTimestamps. The first line shows that the pattern does match a file that mentions them.

```sh
P='timestamp-query|timestamp-reply|rfc ?3161|opentimestamps'
grep -iE "$P" ANCHOR-YOUR-RECORDS.md > /dev/null
rc=0
grep -riE "$P" src package.json || rc=$?
test "$rc" = 1
```

## S26

> Key transition statements, each signed by an identity's old and new keys and anchored the same day, are planned, and until the company has an offline root identity such a statement cannot protect an identity whose old key was stolen or forged before the statement was anchored; today the company has published none.

This line describes work that is not released, so its command checks only the clause about today: no anchor statement in this repository is a key transition statement. The first line shows the pattern does match such a statement, so the loop's silence means something; release anchors added later keep the line true.

```sh
printf 'Key transition: the old key and the new key of aga-demo-001\n' | grep -iE 'key transition|transition statement|old key|new key' > /dev/null
n=0
for s in anchors/[0-9]*/statement.txt; do
  rc=0
  grep -iE 'key transition|transition statement|old key|new key' "$s" || rc=$?
  test "$rc" = 1
  n=$((n + 1))
done
test "$n" -ge 1
```
