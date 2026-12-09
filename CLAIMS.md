# Claims

Every line of the statement "What signs what" in [`SECURITY.md`](SECURITY.md) has a section here: the line quoted exactly, a note on what its command checks and leaves out, and one command. For a line about today, the command exits 0 only when the line is true. Lines under "Intended work" describe changes that are not released, so their commands check only the clause about today.

`python3 scripts/check_claims.py` first checks that every line has its section, that each quote matches its line, that each section has one command, and that no command uses a construct that lets a failing step pass unnoticed (an `&&` list, `|| true`, a bare `!`, `set +e`). Then it runs the setup and every command with bash, under errexit, nounset, pipefail and inherit_errexit, and prints PASS or FAIL for each. Run it from the repository root. It needs bash, curl, OpenSSL 3, Node.js 24.6.0 or later with npm (S14), Go 1.27 or later (S14), and Python 3.11 or later with the OpenTimestamps library pinned in `anchors/ots-requirements.txt` (S20). The commands download the published packages, query public endpoints and parse certificates. S6, S7, S12, S14 and S22 also run the verifiers those lines name on the downloaded bundles.

The `claims` workflow runs this on every pull request and every push to `main` that touches these files, the anchors or the reference verifiers, and again every Monday. When a line goes false, for example after a release, the run fails until the statement is re-dated. A line rewritten or withdrawn before the statement is re-dated is named, with the day of the change, in the note above the statement in `SECURITY.md`. GitHub stops scheduled runs in a repository that has had no activity for 60 days, so the weekly run is not a guarantee on its own.

To run one section by hand, run the setup first. S11 and S24 rely on other sections through `requires`, which reads the results the script records, so run those two through the script.

VerifyBundle's source is not public. Its sections check what VerifyBundle publishes: its pages, its published sample record and its key set.

## Setup

```sh
W="$(mktemp -d)"
mkdir -p "$W/status"
has() { grep -F -- "$1" > /dev/null; }
requires() { for s in "$@"; do [ "$(cat "$W/status/$s" 2>/dev/null)" = pass ] || { echo "needs $s, which did not pass"; return 1; }; done; }
npm_unpack() {
  mkdir -p "$W/$2"
  (cd "$W/$2"; npm pack --silent "$1" > /dev/null; tar -xzf ./*.tgz)
}
npm_unpack @attested-intelligence/aga-mcp-server@4.0.0 mcp
npm_unpack @attested-intelligence/aga-verify@3.0.0 verify
AGA_VERIFY="$W/verify/package/dist/aga-verify.mjs"
sdist="$(curl -fsS https://pypi.org/pypi/aga-governance/0.3.2/json | python3 -c 'import json,sys; print([f["url"] for f in json.load(sys.stdin)["urls"] if f["packagetype"] == "sdist"][0])')"
mkdir -p "$W/py"
curl -fsSL "$sdist" -o "$W/py/sdist.tar.gz"
tar -xzf "$W/py/sdist.tar.gz" -C "$W/py"
curl -fsSL https://verifybundle.com/sample-record.vbundle -o "$W/vb-sample.zip"
python3 -c 'import sys,zipfile; open(sys.argv[2], "wb").write(zipfile.ZipFile(sys.argv[1]).read("bundle.json"))' "$W/vb-sample.zip" "$W/vb-sample.json"
GATEWAY=https://aga-mcp-gateway.attested-intelligence.workers.dev
GATEWAY_KEY=c21d3d2def305160e69dcba4f829c204580d935b7c6ea7ede63168fa63584d0c
curl -fsS "$GATEWAY/bundle" -o "$W/gateway-bundle.json"
curl -fsS "$GATEWAY/health" -o "$W/gateway-health.json"
curl -fsS https://registry.npmjs.org/-/npm/v1/keys -o "$W/npm-keys.json"
test "$(sha256sum fixtures/cross-stack/vectors-v2.json | cut -d ' ' -f 1)" = "$(cut -d ' ' -f 1 fixtures/cross-stack/vectors-v2.sha256)"
node -e 'const fs = require("fs"); const d = JSON.parse(fs.readFileSync(process.argv[1], "utf8")); fs.writeFileSync(process.argv[2], JSON.stringify(d.valid_bundle.bundle)); fs.writeFileSync(process.argv[3], d.valid_bundle.pinned_public_key); fs.writeFileSync(process.argv[4], JSON.stringify(d.adversarial[0].bundle));' fixtures/cross-stack/vectors-v2.json "$W/v2.json" "$W/v2.pin" "$W/v2-tampered.json"
cat > "$W/sigs.py" <<'PY'
"""Signature checks through OpenSSL, each with a control that must fail."""
import base64, json, subprocess, tempfile, textwrap


def pem(der):
    body = "\n".join(textwrap.wrap(base64.b64encode(der).decode(), 64))
    return "-----BEGIN PUBLIC KEY-----\n" + body + "\n-----END PUBLIC KEY-----\n"


def openssl(args, data=None):
    return subprocess.run(["openssl"] + args, input=data, capture_output=True)


def cert_text(der):
    r = openssl(["x509", "-inform", "DER", "-noout", "-text"], der)
    assert r.returncode == 0, r.stderr
    return r.stdout.decode()


def cert_key(der):
    r = openssl(["x509", "-inform", "DER", "-noout", "-pubkey"], der)
    assert r.returncode == 0, r.stderr
    return r.stdout.decode()


def npm_key(path, keyid):
    found = [k for k in json.load(open(path))["keys"] if k["keyid"] == keyid]
    assert len(found) == 1, found
    k = found[0]
    assert k["keytype"] == k["scheme"] == "ecdsa-sha2-nistp256" and k["expires"] is None, k
    key = pem(base64.b64decode(k["key"]))
    assert "NIST CURVE: P-256" in openssl(["pkey", "-pubin", "-noout", "-text"], key.encode()).stdout.decode()
    return key


def pae(payload_type, body):
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def _verifies(args, key_pem, data, sig):
    with tempfile.TemporaryDirectory() as d:
        for name, value in (("key.pem", key_pem.encode()), ("data", data), ("sig", sig)):
            with open(d + "/" + name, "wb") as f:
                f.write(value)
        return openssl([a.replace("@", d + "/") for a in args]).returncode == 0


def checked(kind, key_pem, data, sig, what):
    args = {
        "ecdsa": ["dgst", "-sha256", "-verify", "@key.pem", "-signature", "@sig", "@data"],
        "ed25519": ["pkeyutl", "-verify", "-pubin", "-inkey", "@key.pem", "-rawin", "-in", "@data", "-sigfile", "@sig"],
    }[kind]
    assert _verifies(args, key_pem, data, sig), what + ": the signature does not verify"
    assert not _verifies(args, key_pem, data + b"x", sig), what + ": control: changed data still verifies"


def ed25519_key(raw_hex):
    return pem(bytes.fromhex("302a300506032b6570032100" + raw_hex))
PY
```

## S1

> This statement covers the current releases of aga-mcp-server (4.0.0 on npm), aga-verify (3.0.0 on npm) and aga-governance (0.3.2 on PyPI), and three services the company operates in public: the reference gateway, VerifyBundle and attestedintelligence.com; earlier releases are not covered.

The named versions are the ones npm's `latest` tag and PyPI's current release point to, and the three services answer.

```sh
test "$(npm view @attested-intelligence/aga-mcp-server dist-tags.latest)" = 4.0.0
test "$(npm view @attested-intelligence/aga-verify dist-tags.latest)" = 3.0.0
test "$(curl -fsS https://pypi.org/pypi/aga-governance/json | python3 -c 'import json,sys; print(json.load(sys.stdin)["info"]["version"])')" = 0.3.2
python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["gateway_id"] == "aga-demo-001"' "$W/gateway-health.json"
curl -fsS -o /dev/null https://verifybundle.com/
curl -fsS -o /dev/null https://attestedintelligence.com/
```

## S2

> Each line ends with an identifier, and [`CLAIMS.md`](CLAIMS.md) gives each identifier a command that checks the line.

The runner's check mode confirms that every line has its section, that each quote matches and that each section has one command. A full run does the same check before it runs anything, so this section cannot fail in a run that reached it; it is here so that the line, like every other, has its row.

```sh
python3 scripts/check_claims.py --check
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

> The two commands that aga-mcp-server 4.0.0 installs sign with Ed25519 only: each signs receipts and checkpoints under the profile `Ed25519-SHA256-JCS`, and `aga-mcp-server` also signs policy artifacts, chain events and interaction receipts with three Ed25519 keys it generates when it starts.

The package's two commands are its two `bin` entries. Both build their receipt and checkpoint signer from the Ed25519 functions in `sep/crypto.js`. Every key pair the package generates comes from one Ed25519 function, except in the composite module; only two files call Node's signing function, both with Ed25519 keys; and only the composite module and its re-export name a composite signer. The command reads the published code; it does not run the server.

```sh
D="$W/mcp/package/dist"
python3 -c 'import json,sys; b=json.load(open(sys.argv[1]))["bin"]; assert b == {"aga-mcp-server": "dist/index.js", "aga-proxy": "dist/proxy/index.js"}, b' "$W/mcp/package/package.json"
has "return { algorithm: 'Ed25519-SHA256-JCS', publicKeyHex" < "$D/sep/crypto.js"
has "import { generateSigner, seedFromHex, signerFromSeed } from './crypto.js';" < "$D/sep/gateway-key.js"
has "const sep = new SepGateway({ gatewayId: 'aga-mcp-server', signer: gatewayKey.signer });" < "$D/server.js"
has "this.gatewayKey = resolveGatewaySigner({" < "$D/proxy/server.js"
has "this.sep = new SepGateway({ gatewayId: this.gatewayId, signer: this.signer });" < "$D/proxy/server.js"
test "$(grep -c '= generateKeyPair();' "$D/server.js")" = 3
test "$(grep -rhoE 'generateKeyPair(Sync)?\([^)]*\)' "$D" --include='*.js' | sort -u | tr '\n' ' ')" = "generateKeyPair() generateKeyPairSync('ed25519') "
test "$(grep -rlE 'function generateKeyPair\(' "$D" --include='*.js')" = "$D/crypto/sign.js"
test "$(grep -rlE 'keygen\(|randomPrivateKey|randomSecretKey' "$D" --include='*.js')" = "$D/sep/hybrid.js"
has "const PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');" < "$D/crypto/sign.js"
test "$(cd "$D"; grep -rlE 'nodeSign\(' --include='*.js' . | sort | tr '\n' ' ')" = "./crypto/sign.js ./sep/crypto.js "
test "$(cd "$D"; grep -rlE 'hybridSignerFromSeeds|generateHybridSigner|signHybrid' --include='*.js' . | sort | tr '\n' ' ')" = "./sep/hybrid.js ./sep/index.js "
```

## S5

> The package also contains the composite profile `ML-DSA-65+Ed25519-SHA256-JCS` (ML-DSA-65 and Ed25519 together): code that imports `@attested-intelligence/aga-mcp-server/sep` can sign with it, and `aga-proxy verify` accepts it, but neither command signs with it.

`aga-proxy verify` calls `verifySepBundleText` with the allow-list `legacy-ok` unless `--allow` names another, and `legacy-ok` holds both profiles; the library checks a bundle against the profiles in `ALL_PROFILES` unless its caller names others. That neither command signs with the composite profile is the last check of S4. The command reads the published code; running `aga-proxy verify` would need the package's dependencies installed.

```sh
D="$W/mcp/package/dist"
has "export const ALG_HYBRID = 'ML-DSA-65+Ed25519-SHA256-JCS';" < "$D/sep/hybrid.js"
python3 -c 'import json,sys; e=json.load(open(sys.argv[1]))["exports"]["./sep"]; assert e["default"] == "./dist/sep/index.js", e' "$W/mcp/package/package.json"
has "export { verifyHybrid, verifyHybridBytes, signHybrid, signHybridBytes, hybridSignerFromSeeds, generateHybridSigner," < "$D/sep/index.js"
has "export const ALL_PROFILES = [ALG_ED25519, ALG_HYBRID];" < "$D/sep/profiles.js"
has "const supported = suiteList(opts?.supportedProfiles ?? ALL_PROFILES, 'supportedProfiles');" < "$D/sep/verify.js"
has "'legacy-ok': [ALG_ED25519, ALG_HYBRID]," < "$D/sep/verify.js"
has "const allow = parseAllowList(opts.allow ?? 'legacy-ok');" < "$D/proxy/index.js"
has "const result = verifySepBundleText(raw, opts.pin, { allow });" < "$D/proxy/index.js"
```

## S6

> The reference gateway `aga-demo-001` at <https://aga-mcp-gateway.attested-intelligence.workers.dev> signs its receipts and checkpoint with `Ed25519-SHA256-JCS` under the public key its `/health` endpoint publishes; the bundle envelope around them carries no signature of its own.

The live bundle labels every receipt and the checkpoint with the profile, and aga-verify 3.0.0 verifies them under the published key. The envelope has no member that holds a signature: its other members, such as `bundle_id` and `schema_version`, are covered by no signature. aga-verify compares the envelope's `gateway_id`, `generated_at`, `merkle_root` and `public_key` with signed or recomputed values, and reads `algorithm` and `schema_version` to decide how to verify; it compares `bundle_id` with nothing.

```sh
python3 - "$W/gateway-bundle.json" "$W/gateway-health.json" "$GATEWAY_KEY" <<'PY'
import json, sys
b = json.load(open(sys.argv[1]))
h = json.load(open(sys.argv[2]))
algorithms = {b["algorithm"], b["checkpoint"]["algorithm"]} | {r["algorithm"] for r in b["receipts"]}
assert algorithms == {"Ed25519-SHA256-JCS"}, algorithms
assert b["gateway_id"] == b["checkpoint"]["gateway_id"] == h["gateway_id"] == "aga-demo-001"
assert b["public_key"] == h["public_key"] == sys.argv[3]
assert "signature" in b["checkpoint"] and all("signature" in r for r in b["receipts"])
assert not [k for k in b if "sig" in k], sorted(b)
PY
node "$AGA_VERIFY" "$W/gateway-bundle.json" --pubkey "$GATEWAY_KEY" > "$W/s6.out"
has 'OVERALL: VERIFIED (provenance verified)' < "$W/s6.out"
```

## S7

> attestedintelligence.com serves two sample bundles signed with `Ed25519-SHA256-JCS` under keys that are not the reference gateway's key: a static one at `/api/demo-bundle` and `/sample-bundle.json` that names the gateway `aga-demo-001`, and a recorded `aga-proxy` run on `/boundary`.

Both addresses of the static bundle serve the same bundle, and the API says it is serving the static sample. The `/boundary` page embeds its bundle and the key it pins. aga-verify 3.0.0 verifies each bundle under its own key, and neither key is the gateway's. The API can also mint bundles under a configured key; the header shows it is not doing so.

```sh
curl -fsS -D "$W/demo.headers" https://attestedintelligence.com/api/demo-bundle -o "$W/demo-bundle.json"
tr -d '\r' < "$W/demo.headers" | grep -iF 'x-aga-demo-mode: static-sample' > /dev/null
curl -fsS https://attestedintelligence.com/sample-bundle.json -o "$W/sample-bundle.json"
curl -fsS https://attestedintelligence.com/boundary -o "$W/boundary.html"
python3 - "$W" "$GATEWAY_KEY" <<'PY'
import json, sys
w, gateway_key = sys.argv[1], sys.argv[2]
sample = json.load(open(w + "/sample-bundle.json"))
assert json.load(open(w + "/demo-bundle.json")) == sample, "the two addresses serve different bundles"
page = open(w + "/boundary.html", encoding="utf-8").read()
start = page.index("const BUNDLE  = ") + len("const BUNDLE  = ")
boundary, _ = json.JSONDecoder().raw_decode(page, start)
pinned = page.split('const PINNED_KEY = "', 1)[1].split('"', 1)[0]
assert boundary["public_key"] == pinned
assert sample["gateway_id"] == "aga-demo-001" and boundary["gateway_id"] == "aga-proxy"
for b in (sample, boundary):
    algorithms = {b["algorithm"], b["checkpoint"]["algorithm"]} | {r["algorithm"] for r in b["receipts"]}
    assert algorithms == {"Ed25519-SHA256-JCS"}, algorithms
    assert b["public_key"] != gateway_key
json.dump(boundary, open(w + "/boundary-bundle.json", "w"))
open(w + "/sample.key", "w").write(sample["public_key"])
open(w + "/boundary.key", "w").write(pinned)
PY
node "$AGA_VERIFY" "$W/sample-bundle.json" --pubkey "$(cat "$W/sample.key")" > "$W/s7.out"
has 'OVERALL: VERIFIED (provenance verified)' < "$W/s7.out"
node "$AGA_VERIFY" "$W/boundary-bundle.json" --pubkey "$(cat "$W/boundary.key")" > "$W/s7.out"
has 'OVERALL: VERIFIED (provenance verified)' < "$W/s7.out"
```

## S8

> aga-governance 0.3.2 signs receipts with Ed25519 only (`Ed25519-SHA256-JCS`).

The package imports one signing library, PyNaCl's Ed25519, and makes signatures in one file.

```sh
A="$W/py/aga_governance-0.3.2/src/aga"
grep -qxF 'ALGORITHM = "Ed25519-SHA256-JCS"' "$A/receipt/model.py"
has 'algorithm=ALGORITHM,' < "$A/receipt/generator.py"
grep -qxF 'from nacl.signing import SigningKey, VerifyKey' "$A/crypto/ed25519.py"
test "$(grep -rlE '\.sign\(' "$A" --include='*.py')" = "$A/crypto/ed25519.py"
test "$(grep -rhoE '^(from|import) (nacl|cryptography|ecdsa|Crypto)[a-z.]*' "$A" --include='*.py' | sort -u | tr '\n' ' ')" = "from nacl.exceptions from nacl.signing "
```

## S9

> VerifyBundle signs each record in the browser with a new ML-DSA-65 and Ed25519 key pair under the profile `ML-DSA-65+Ed25519-SHA256-JCS`, in its own record format (`vb-seal/1`); its source is not public, so this line rests on its home page and its published sample record.

The home page says how a record is signed, the sample record names its format, and every `algorithm` member in it names the composite profile. The command does not verify the sample's composite signature.

```sh
curl -fsS https://verifybundle.com/ | has 'A new key pair signs each record in your browser using ML-DSA-65 and Ed25519.'
python3 - "$W/vb-sample.json" <<'PY'
import json, sys
record = json.load(open(sys.argv[1]))
assert record["profile"] == "vb-seal/1", record.get("profile")
found = set()
def walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "algorithm":
                found.add(v)
            walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)
walk(record)
assert found == {"ML-DSA-65+Ed25519-SHA256-JCS"}, found
PY
```

## S10

> VerifyBundle's time service signs each time attestation with one Ed25519 key, `vb-time-1`, published at <https://verifybundle.com/.well-known/verifybundle-time-keys.json>, over the time and a commitment to the sealed content; the attestation is the service's own assertion, not an accredited time-stamp.

Both addresses of the key set serve the same single key, and the standard page says what an attestation is. The time attestation in the published sample record verifies under that key: the signature covers the key identifier, the time and the commitment, and the commitment is the SHA-256 of the canonical form of the record's sealed subject together with a nonce. A changed time does not verify.

```sh
for u in https://verifybundle.com/.well-known/verifybundle-time-keys.json https://verifybundle.com/api/time-keys; do
  curl -fsS "$u" | python3 -c 'import json,sys; k=json.load(sys.stdin)["keys"]; assert k == [{"kid": "vb-time-1", "alg": "Ed25519", "public_key_hex": "907175b7e771bc584eb19ac159424d07baf87f40e9ad17a2c8378d236236f738"}], k'
done
curl -fsS https://verifybundle.com/standard | has 'not an accredited timestamping authority, covering the sealed content'
python3 - "$W" <<'PY'
import hashlib, json, sys
sys.path.insert(0, sys.argv[1])
import sigs
record = json.load(open(sys.argv[1] + "/vb-sample.json"))
def canon(v):
    if isinstance(v, dict):
        return "{" + ",".join(json.dumps(k) + ":" + canon(v[k]) for k in sorted(v)) + "}"
    if isinstance(v, str):
        return json.dumps(v)
    raise TypeError(type(v))
assert len(record["receipts"]) == 1
receipt = record["receipts"][0]
u = receipt["timestamps"]["universal"]
assert u["kid"] == "vb-time-1"
commit = hashlib.sha256(canon({"subject": receipt["subject"], "nonce": u["nonce"]}).encode()).hexdigest()
assert commit == u["commit"], "the commitment does not match the sealed subject"
key = sigs.ed25519_key("907175b7e771bc584eb19ac159424d07baf87f40e9ad17a2c8378d236236f738")
message = canon({"kid": u["kid"], "value": u["value"], "commit": u["commit"]}).encode()
sigs.checked("ed25519", key, message, bytes.fromhex(u["sig"]), "time attestation")
PY
```

## S11

> Within what S1 covers, and by the company's own count, the emitters that sign with a classical algorithm alone, with no post-quantum signature beside it, are both commands of aga-mcp-server 4.0.0, its library when called with `Ed25519-SHA256-JCS`, the reference gateway, the website's sample bundles, aga-governance 0.3.2 and VerifyBundle's time service.

This line sorts the emitters of S4 to S10: the classical ones are those of S4, S6, S7, S8 and S10, and the library signs classically under the Ed25519 profile it also offers (S5). VerifyBundle's records (S9) carry ML-DSA-65 beside Ed25519. The list is complete only as far as the company's own enumeration of what it releases and operates.

```sh
requires S1 S4 S5 S6 S7 S8 S9 S10
```

## S12

> aga-verify 3.0.0 implements `Ed25519-SHA256-JCS` and, on Node.js 24.6.0 or later, `ML-DSA-65+Ed25519-SHA256-JCS`: it verifies the reference gateway's bundle under the published key and the composite bundle of S14 under its pinned key, reports a bundle whose well-formed `algorithm` or `schema_version` it does not implement as unsupported, with exit code 3, unless a pin given for a profile it implements is not a key of that profile, and fails VerifyBundle's sample record, which has no `schema_version`.

The command reads the two profile names, the two format versions and the Node.js condition in the published code, then runs it. The composite bundle is S14's, from the pinned corpus whose hash the setup checks; the workflow runs Node.js 24, whose current release provides ML-DSA. Two copies of the gateway's bundle each change one member, `algorithm` to an unregistered name and `schema_version` to a version this verifier does not implement, and aga-verify reports both as unsupported with exit code 3. VerifyBundle's record is in its own format and has no `schema_version` member; aga-verify fails it on that member, the second it reads, with exit code 1.

```sh
grep -qxF 'var S1 = "Ed25519-SHA256-JCS";' "$AGA_VERIFY"
grep -qxF 'var S2 = "ML-DSA-65+Ed25519-SHA256-JCS";' "$AGA_VERIFY"
grep -qxF 'var FORMAT_VERSIONS = ["1.0", "2.0"];' "$AGA_VERIFY"
has 'needs Node.js 24.6.0 or later' < "$AGA_VERIFY"
node "$AGA_VERIFY" "$W/gateway-bundle.json" --pubkey "$GATEWAY_KEY" > "$W/s12.out"
has 'OVERALL: VERIFIED (provenance verified)' < "$W/s12.out"
node "$AGA_VERIFY" "$W/v2.json" --pubkey "$(cat "$W/v2.pin")" > "$W/s12.out"
has 'OVERALL: VERIFIED (provenance verified)' < "$W/s12.out"
python3 -c 'import json,sys; b=json.load(open(sys.argv[1])); b[sys.argv[2]]=sys.argv[3]; json.dump(b, open(sys.argv[4], "w"))' "$W/gateway-bundle.json" algorithm Example-Profile-1 "$W/s12-alg.json"
python3 -c 'import json,sys; b=json.load(open(sys.argv[1])); b[sys.argv[2]]=sys.argv[3]; json.dump(b, open(sys.argv[4], "w"))' "$W/gateway-bundle.json" schema_version 9.0 "$W/s12-fv.json"
for f in s12-alg s12-fv; do
  rc=0
  node "$AGA_VERIFY" "$W/$f.json" --pubkey "$GATEWAY_KEY" > "$W/s12.out" 2>&1 || rc=$?
  test "$rc" = 3
  has 'OVERALL: UNSUPPORTED_PROFILE' < "$W/s12.out"
done
rc=0
node "$AGA_VERIFY" "$W/vb-sample.json" > "$W/s12.out" 2>&1 || rc=$?
test "$rc" = 1
has 'OVERALL: FAILED' < "$W/s12.out"
has '"schema_version" is absent or malformed' < "$W/s12.out"
```

## S13

> The verifier in aga-governance 0.3.2 accepts only `Ed25519-SHA256-JCS`, for the bundle and for each receipt.

The command reads the published code; running it would need the package's dependencies installed.

```sh
A="$W/py/aga_governance-0.3.2/src/aga"
grep -qxF 'SUPPORTED_ALGORITHMS = ["Ed25519-SHA256-JCS"]' "$A/bundle/verify.py"
has 'if bundle.get("algorithm") not in SUPPORTED_ALGORITHMS:' < "$A/bundle/verify.py"
has 'if receipt.get("algorithm") != "Ed25519-SHA256-JCS":' < "$A/bundle/verify.py"
```

## S14

> This repository's JavaScript and Go reference verifiers in `aga-receipt-spec/verify`, and the Go verifier in `aga-receipt-spec/verify/v2`, implement the composite profile (the JavaScript one on Node.js 24.6.0 or later, whose `node:crypto` provides ML-DSA), and the Python reference verifier in `aga-receipt-spec/verify` reports a bundle under that profile as unsupported, with exit code 3.

The bundle is the valid composite bundle of the pinned corpus `fixtures/cross-stack/vectors-v2.json`, whose hash the setup checks. Each of the three verifiers that implement the profile verifies it under its pinned key, reports the key as pinned, fails the corpus's first tampered copy, and fails each of the four negative-corpus vectors that change one signature component, ML-DSA-65 or Ed25519, in a receipt or in the checkpoint (each is built so that only that component's check can refuse it, so a verifier that checks one component alone does not pass); the workflow runs Node.js 24, whose current release provides ML-DSA. The Python verifier exits 3 on it.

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
N=fixtures/negative/vectors
C="s2-receipt-mldsa-flipped s2-receipt-ed25519-flipped s2-checkpoint-mldsa-flipped s2-checkpoint-ed25519-flipped"
for c in $C; do
  test -f "$N/$c.json"
  rc=0
  node "$V/verify-sep.mjs" "$N/$c.json" > "$W/s14.out" 2>&1 || rc=$?
  test "$rc" = 1
  has 'OVERALL: FAILED' < "$W/s14.out"
done
go build -o "$W/verify-go" "$V/verify.go"
"$W/verify-go" "$W/v2.json" --pubkey "$PIN" > "$W/s14.out"
has 'OVERALL: VERIFIED' < "$W/s14.out"
has 'key trust: pinned' < "$W/s14.out"
rc=0
"$W/verify-go" "$W/v2-tampered.json" > "$W/s14.out" 2>&1 || rc=$?
test "$rc" = 1
has 'OVERALL: FAILED' < "$W/s14.out"
for c in $C; do
  rc=0
  "$W/verify-go" "$N/$c.json" > "$W/s14.out" 2>&1 || rc=$?
  test "$rc" = 1
  has 'OVERALL: FAILED' < "$W/s14.out"
done
GOFLAGS=-mod=mod go -C "$V/v2" build -o "$W/verify-go-v2" .
"$W/verify-go-v2" "$W/v2.json" --pubkey "$PIN" > "$W/s14.out"
has 'OVERALL: VERIFIED' < "$W/s14.out"
has 'key trust: pinned' < "$W/s14.out"
rc=0
"$W/verify-go-v2" "$W/v2-tampered.json" > "$W/s14.out" 2>&1 || rc=$?
test "$rc" = 1
has 'OVERALL: FAILED' < "$W/s14.out"
for c in $C; do
  rc=0
  "$W/verify-go-v2" "$N/$c.json" > "$W/s14.out" 2>&1 || rc=$?
  test "$rc" = 1
  has 'OVERALL: FAILED' < "$W/s14.out"
done
rc=0
python3 "$V/verify.py" "$W/v2.json" > "$W/s14.out" 2>&1 || rc=$?
test "$rc" = 3
has 'OVERALL: UNSUPPORTED_PROFILE' < "$W/s14.out"
```

## S22

> The library of aga-mcp-server 4.0.0, and `aga-proxy verify` through it, report a bundle whose well-formed `algorithm` or `schema_version` they do not implement as unsupported, not as failed, unless a pin given for a profile they implement is not a key of that profile, and `aga-proxy verify` exits with code 3 on such a bundle.

Until 2026-12-08 this line described work that was not released; aga-verify 3.0.0's part of it is in S12. The library decides in the order `VERIFICATION_RULE.md` gives: a missing or malformed `algorithm` or `schema_version` fails, a well-formed one it does not implement is unsupported, and only then does the allow-list apply. The command reads the published code; running `aga-proxy verify` would need the package's dependencies installed.

```sh
D="$W/mcp/package/dist"
has "export const FORMAT_VERSIONS = ['1.0', '2.0'];" < "$D/sep/verify.js"
has "UNSUPPORTED_PROFILE: this verifier does not implement suite" < "$D/sep/verify.js"
has "if (!FORMAT_VERSIONS.includes(formatVersion)) {" < "$D/sep/verify.js"
has "UNSUPPORTED_PROFILE: this verifier does not implement format version" < "$D/sep/verify.js"
python3 - "$D/sep/verify.js" <<'PY'
import sys
source = open(sys.argv[1], encoding="utf-8").read()
order = ["'FAILED: schema_version is absent or malformed'", "UNSUPPORTED_PROFILE: this verifier does not implement suite", "UNSUPPORTED_PROFILE: this verifier does not implement format version", "if (!allow.includes(algorithm)) {"]
at = [source.find(s) for s in order]
assert -1 not in at and at == sorted(at), at
PY
has "const result = verifySepBundleText(raw, opts.pin, { allow });" < "$D/proxy/index.js"
has ": result.verdict === 'UNSUPPORTED_PROFILE' ? 3" < "$D/proxy/index.js"
```

## S15

> npm's registry signs the tarballs of aga-mcp-server 4.0.0 and aga-verify 3.0.0 with the ECDSA P-256 key `SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U`, and each of those signatures verifies.

The key comes from npm's published key set, where it has no expiry. A tarball can carry more than one registry signature under the key, and every one is checked: each covers `name@version:integrity` as npm defines it, and a changed message does not verify.

```sh
K='SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U'
for p in @attested-intelligence/aga-mcp-server@4.0.0 @attested-intelligence/aga-verify@3.0.0; do
  npm view "$p" --json > "$W/manifest.json"
  python3 - "$W" "$K" <<'PY'
import base64, json, sys
sys.path.insert(0, sys.argv[1])
import sigs
w, keyid = sys.argv[1], sys.argv[2]
m = json.load(open(w + "/manifest.json"))
key = sigs.npm_key(w + "/npm-keys.json", keyid)
s = m["dist"]["signatures"]
assert s and all(x["keyid"] == keyid for x in s), s
message = (m["name"] + "@" + m["version"] + ":" + m["dist"]["integrity"]).encode()
for x in s:
    sigs.checked("ecdsa", key, message, base64.b64decode(x["sig"]), m["name"])
print(m["name"], len(s), "registry signature(s), each verifies")
PY
done
```

## S16

> aga-mcp-server 4.0.0 and aga-verify 3.0.0 each carry two npm attestations, SLSA provenance signed with the ECDSA P-256 key of a Sigstore certificate and npm's publish attestation signed with the registry key of S15.

For each package, each attestation names the tarball by its SHA-512, and each signature verifies under its key over the DSSE encoding of the attestation. The command does not check the certificate's chain to Sigstore's root or the transparency log entry; `npm audit signatures` does both.

```sh
K='SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U'
for p in aga-mcp-server@4.0.0 aga-verify@3.0.0; do
  curl -fsS "https://registry.npmjs.org/-/npm/v1/attestations/@attested-intelligence%2f$p" -o "$W/npm-attestations.json"
  npm view "@attested-intelligence/$p" dist.integrity > "$W/integrity.txt"
  python3 - "$W" "$K" "$p" <<'PY'
import base64, json, sys
sys.path.insert(0, sys.argv[1])
import sigs
w, keyid, package = sys.argv[1], sys.argv[2], sys.argv[3]
SLSA = "https://slsa.dev/provenance/v1"
PUBLISH = "https://github.com/npm/attestation/tree/main/specs/publish/v0.1"
atts = {a["predicateType"]: a["bundle"] for a in json.load(open(w + "/npm-attestations.json"))["attestations"]}
assert sorted(atts) == sorted([SLSA, PUBLISH]), sorted(atts)
integrity = open(w + "/integrity.txt").read().strip()
assert integrity.startswith("sha512-"), integrity
digest = base64.b64decode(integrity[len("sha512-"):]).hex()
cert = base64.b64decode(atts[SLSA]["verificationMaterial"]["certificate"]["rawBytes"])
text = sigs.cert_text(cert)
assert "NIST CURVE: P-256" in text and "O=sigstore.dev" in text, text[:400]
assert atts[PUBLISH]["verificationMaterial"]["publicKey"]["hint"] == keyid
keys = {SLSA: sigs.cert_key(cert), PUBLISH: sigs.npm_key(w + "/npm-keys.json", keyid)}
for kind, bundle in atts.items():
    env = bundle["dsseEnvelope"]
    body = base64.b64decode(env["payload"])
    subject = json.loads(body)["subject"]
    assert subject == [{"name": "pkg:npm/%40attested-intelligence/" + package, "digest": {"sha512": digest}}], subject
    assert len(env["signatures"]) == 1
    sigs.checked("ecdsa", keys[kind], sigs.pae(env["payloadType"], body), base64.b64decode(env["signatures"][0]["sig"]), package + " " + kind)
print(package, "carries both attestations, and each verifies")
PY
done
```

## S17

> Both files of aga-governance 0.3.2 carry PyPI attestations signed with the ECDSA P-256 keys of Sigstore certificates.

Each attestation names its file by the SHA-256 PyPI lists for it, and each signature verifies under its certificate's key over the DSSE encoding of the attestation. As in S16, the chain to Sigstore's root and the transparency log entry are not checked.

```sh
curl -fsS https://pypi.org/pypi/aga-governance/0.3.2/json -o "$W/pypi.json"
for f in aga_governance-0.3.2-py3-none-any.whl aga_governance-0.3.2.tar.gz; do
  curl -fsS -H 'Accept: application/vnd.pypi.integrity.v1+json' "https://pypi.org/integrity/aga-governance/0.3.2/$f/provenance" -o "$W/provenance.json"
  python3 - "$W" "$f" <<'PY'
import base64, json, sys
sys.path.insert(0, sys.argv[1])
import sigs
w, name = sys.argv[1], sys.argv[2]
digest = [u["digests"]["sha256"] for u in json.load(open(w + "/pypi.json"))["urls"] if u["filename"] == name]
assert len(digest) == 1, name
atts = [a for b in json.load(open(w + "/provenance.json"))["attestation_bundles"] for a in b["attestations"]]
assert atts, "no attestations"
for a in atts:
    cert = base64.b64decode(a["verification_material"]["certificate"])
    text = sigs.cert_text(cert)
    assert "NIST CURVE: P-256" in text and "O=sigstore.dev" in text, text[:400]
    body = base64.b64decode(a["envelope"]["statement"])
    subject = json.loads(body)["subject"]
    assert subject == [{"name": name, "digest": {"sha256": digest[0]}}], subject
    sigs.checked("ecdsa", sigs.cert_key(cert), sigs.pae("application/vnd.in-toto+json", body), base64.b64decode(a["envelope"]["signature"]), name)
PY
done
```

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
openssl x509 -in "$W/freetsa-signer.pem" -noout -subject | has 'CN=www.freetsa.org'
openssl x509 -in "$W/freetsa-signer.pem" -noout -text | has 'NIST CURVE: P-384'
openssl x509 -in "$W/digicert-signer.pem" -noout -subject | has 'CN=DigiCert SHA512 RSA4096 Timestamp Responder 2026 1'
openssl x509 -in "$W/digicert-signer.pem" -noout -text | has 'Public Key Algorithm: rsaEncryption'
openssl x509 -in "$W/digicert-signer.pem" -noout -text | has 'Public-Key: (4096 bit)'
```

## S20

> On 2026-12-04 (UTC) the company anchored a statement naming the SHA-512 and the RFC 9162 root of a private manifest that, by the statement's own description, lists its records, vectors, fixtures, release archives and published verifiers (`anchors/0001`): both RFC 3161 tokens verify against the roots the authorities publish, and the three OpenTimestamps proofs are attested in Bitcoin blocks 978713 and 978715.

The roots are downloaded from each authority and compared with the copies in `anchors/0001`, and the tokens are verified against the downloaded roots. The three proofs are named, so a later anchor does not change this check. The manifest is private, so only the statement's description of it can be checked here.

```sh
cd anchors/0001
has 'This statement commits to a private manifest of records, vectors, fixtures, release archives and published verifiers' < statement.txt
has 'manifest-sha512: ' < statement.txt
has 'rfc9162-sha256-root: ' < statement.txt
curl -fsS https://freetsa.org/files/cacert.pem -o "$W/freetsa-root.pem"
curl -fsS https://cacerts.digicert.com/DigiCertTrustedRootG4.crt -o "$W/digicert-root.der"
openssl x509 -inform DER -in "$W/digicert-root.der" -out "$W/digicert-root.pem"
test "$(openssl x509 -in "$W/freetsa-root.pem" -noout -fingerprint -sha256)" = "$(openssl x509 -in freetsa/root-ca.crt -noout -fingerprint -sha256)"
test "$(openssl x509 -in "$W/digicert-root.pem" -noout -fingerprint -sha256)" = "$(openssl x509 -in digicert/trusted-root-g4.crt -noout -fingerprint -sha256)"
openssl ts -verify -data statement.txt -in freetsa.tsr -CAfile "$W/freetsa-root.pem" -untrusted freetsa/tsa.crt 2>&1 | has 'Verification: OK'
openssl ts -verify -data statement.txt -in digicert.tsr -CAfile "$W/digicert-root.pem" -untrusted digicert/chain.crt 2>&1 | has 'Verification: OK'
openssl ts -reply -in freetsa.tsr -text 2>/dev/null | has 'Time stamp: Dec  4 04:45:46 2026 GMT'
openssl ts -reply -in digicert.tsr -text 2>/dev/null | has 'Time stamp: Dec  4 04:45:47 2026 GMT'
cd ../..
python3 anchors/check_block_attestations.py --require anchors/0001/statement.txt.ots anchors/0001/freetsa.tsr.ots anchors/0001/digicert.tsr.ots > "$W/ots.out"
has 'summary: 3 attested, 0 pending, 0 failures, 3 proofs' < "$W/ots.out"
has 'Bitcoin block 978713' < "$W/ots.out"
has 'Bitcoin block 978715' < "$W/ots.out"
```

## S21

> [`ANCHOR-YOUR-RECORDS.md`](ANCHOR-YOUR-RECORDS.md) shows how to anchor records you hold so that they keep third-party time evidence if a signature algorithm they rely on is later broken, and this repository's `claims` workflow runs its steps on a sample record.

The workflow's `procedure` job runs the file's step blocks in order on Linux, on macOS with the runner's OpenSSL, and on macOS with the LibreSSL that macOS ships as `/usr/bin/openssl`. This command checks that the job is set up to run them; whether they pass is that job's result, reported beside this one.

```sh
has 'This repository runs every command block from "The tools" through section 2' < ANCHOR-YOUR-RECORDS.md
test "$(grep -c '^```sh step$' ANCHOR-YOUR-RECORDS.md)" -ge 5
grep -qxF '        run: python scripts/check_claims.py --procedure ANCHOR-YOUR-RECORDS.md' .github/workflows/claims.yml
grep -qxF '        os: [ubuntu-latest, macos-latest]' .github/workflows/claims.yml
grep -qxF '          ln -s /usr/bin/openssl "$RUNNER_TEMP/system-openssl/openssl"' .github/workflows/claims.yml
```

## S24

> Checkpoints gain the previous checkpoint's digest and a sequence number under a new value of the bundle's `schema_version`; today aga-mcp-server 4.0.0 writes `2.0` and the reference gateway `1.0`, aga-verify 3.0.0 and the library of aga-mcp-server 4.0.0 implement `1.0` and `2.0` and treat any other well-formed value as S12 and S22 say, and aga-governance 0.3.2 does not read the member and fails a checkpoint with any member beyond `algorithm`, `gateway_id`, `generated_at`, `head_leaf_hash`, `leaf_count`, `merkle_root` and `signature`.

This line describes work that is not released, so its command checks only the clause about today: the two values written; the two versions each JavaScript verifier implements; that aga-verify reports a copy of the gateway's bundle marked `3.0`, under the gateway's own key as pin, as unsupported with exit code 3 (the library's report is S22's); that aga-governance's verifier never mentions `schema_version`; and that it compares the checkpoint's members with exactly those seven. Because aga-governance does not read the version, a chained checkpoint reaches that comparison and fails there.

```sh
requires S22
has "schema_version: '2.0'," < "$W/mcp/package/dist/sep/bundle.js"
python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["schema_version"] == "1.0"' "$W/gateway-bundle.json"
grep -qxF 'var FORMAT_VERSIONS = ["1.0", "2.0"];' "$AGA_VERIFY"
has "export const FORMAT_VERSIONS = ['1.0', '2.0'];" < "$W/mcp/package/dist/sep/verify.js"
python3 -c 'import json,sys; b=json.load(open(sys.argv[1])); b["schema_version"]="3.0"; json.dump(b, open(sys.argv[2], "w"))' "$W/gateway-bundle.json" "$W/s24.json"
rc=0
node "$AGA_VERIFY" "$W/s24.json" --pubkey "$GATEWAY_KEY" > "$W/s24.out" 2>&1 || rc=$?
test "$rc" = 3
has 'OVERALL: UNSUPPORTED_PROFILE' < "$W/s24.out"
A="$W/py/aga_governance-0.3.2/src/aga/bundle/verify.py"
rc=0
grep -F schema_version "$A" || rc=$?
test "$rc" = 1
has 'if not _has_exact_keys(cp, _CHECKPOINT_FIELDS):' < "$A"
has '"algorithm", "gateway_id", "generated_at", "head_leaf_hash", "leaf_count", "merkle_root", "signature",' < "$A"
```

## S25

> `aga-proxy` gains a command that attaches an RFC 3161 token and an OpenTimestamps proof to a checkpoint, with no default authority; today aga-mcp-server 4.0.0 contains no RFC 3161 or OpenTimestamps code.

This line describes work that is not released, so its command checks only the clause about today: no file in the package mentions a time-stamp request or reply, RFC 3161 or OpenTimestamps, except the package's `SECURITY.md`, which carries this repository's statement and so names both.

```sh
test -d "$W/mcp/package/dist"
test "$(cd "$W/mcp/package"; grep -rliE 'timestamp-query|timestamp-reply|rfc ?3161|opentimestamps' . | sort | tr '\n' ' ')" = "./SECURITY.md "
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
