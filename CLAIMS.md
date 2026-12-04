# Claims

Every line of the statement "What signs what" in [`SECURITY.md`](SECURITY.md) has a section here: the line quoted exactly, then a command that exits 0 only when the line is true.

`python3 scripts/check_claims.py` checks that every line of the statement has its section and that each quote matches the line, then runs the setup and every command with bash and prints PASS or FAIL for each. Run it from the repository root. It needs bash, curl, OpenSSL, Python 3 and Node.js with npm; S15 also needs the OpenTimestamps library pinned in `anchors/ots-requirements.txt`. The commands only read: they download the published packages, query public endpoints and parse certificates.

To run one section by hand, run the setup first. S7, S16 and S17 restate other sections through `requires`, which reads the results the script records, so run those through the script.

VerifyBundle's source is not public. Its sections check what VerifyBundle publishes: its pages, its published sample record and its key set.

## Setup

```sh
W="$(mktemp -d)"
mkdir -p "$W/status"
has() { grep -F -- "$1" > /dev/null; }
requires() { for s in "$@"; do [ "$(cat "$W/status/$s" 2>/dev/null)" = pass ] || { echo "needs $s, which did not pass"; return 1; }; done; }
npm_unpack() { mkdir -p "$W/$2" && (cd "$W/$2" && npm pack --silent "$1" > /dev/null && tar -xzf ./*.tgz); }
npm_unpack @attested-intelligence/aga-mcp-server@3.6.6 mcp
npm_unpack @attested-intelligence/aga-verify@2.2.3 verify
sdist="$(curl -fsS https://pypi.org/pypi/aga-governance/0.3.2/json | python3 -c 'import json,sys; print([f["url"] for f in json.load(sys.stdin)["urls"] if f["packagetype"] == "sdist"][0])')"
mkdir -p "$W/py" && curl -fsSL "$sdist" -o "$W/py/sdist.tar.gz" && tar -xzf "$W/py/sdist.tar.gz" -C "$W/py"
curl -fsSL https://verifybundle.com/sample-record.vbundle -o "$W/vb-sample.zip"
GATEWAY=https://aga-mcp-gateway.attested-intelligence.workers.dev
GATEWAY_KEY=c21d3d2def305160e69dcba4f829c204580d935b7c6ea7ede63168fa63584d0c
curl -fsS "$GATEWAY/bundle" -o "$W/gateway-bundle.json"
curl -fsS "$GATEWAY/health" -o "$W/gateway-health.json"
```

## S1

> Both commands in aga-mcp-server 3.6.6, the `latest` release on npm, sign with Ed25519 only: the MCP server `aga-mcp-server` and the gateway `aga-proxy`, whose receipts and checkpoints carry the profile `Ed25519-SHA256-JCS`.

The package's two commands are its two `bin` entries. Every key pair the package generates is Ed25519, the gateway's signer is built only from the Ed25519 functions, and no file outside the composite module and its re-export names a composite signer.

```sh
test "$(npm view @attested-intelligence/aga-mcp-server dist-tags.latest)" = 3.6.6
D="$W/mcp/package/dist"
python3 -c 'import json,sys; b=json.load(open(sys.argv[1]))["bin"]; assert b == {"aga-mcp-server": "dist/index.js", "aga-proxy": "dist/proxy/index.js"}, b' "$W/mcp/package/package.json"
test "$(grep -rhoE "generateKeyPairSync\('[a-z0-9]+'\)" "$D" --include='*.js' | sort -u)" = "generateKeyPairSync('ed25519')"
has "return { algorithm: 'Ed25519-SHA256-JCS', publicKeyHex" < "$D/sep/crypto.js"
has "import { generateSigner, seedFromHex, signerFromSeed } from './crypto.js';" < "$D/sep/gateway-key.js"
test "$(cd "$D" && grep -rlE 'hybridSignerFromSeeds|generateHybridSigner|signHybrid' --include='*.js' . | sort | tr '\n' ' ')" = "./sep/hybrid.js ./sep/index.js "
```

## S2

> The package also exports a composite profile, `ML-DSA-65+Ed25519-SHA256-JCS` (ML-DSA-65 and Ed25519 together), to code that imports `@attested-intelligence/aga-mcp-server/sep`, and `aga-proxy verify` accepts that profile, but neither command signs with it.

`aga-proxy verify` calls `verifySepBundle` without options, so it accepts every profile in `ALL_PROFILES`. The last line is the same check as in S1: only the composite module and its re-export name a composite signer.

```sh
D="$W/mcp/package/dist"
has "export const ALG_HYBRID = 'ML-DSA-65+Ed25519-SHA256-JCS';" < "$D/sep/hybrid.js"
python3 -c 'import json,sys; e=json.load(open(sys.argv[1]))["exports"]["./sep"]; assert e["default"] == "./dist/sep/index.js", e' "$W/mcp/package/package.json"
has "export { verifyHybrid, verifyHybridBytes, signHybrid, signHybridBytes, hybridSignerFromSeeds, generateHybridSigner," < "$D/sep/index.js"
has "export const ALL_PROFILES = [ALG_ED25519, ALG_HYBRID];" < "$D/sep/profiles.js"
has "const supported = opts?.supportedProfiles ?? ALL_PROFILES;" < "$D/sep/verify.js"
has "const result = verifySepBundle(bundle, opts.pin);" < "$D/proxy/index.js"
test "$(cd "$D" && grep -rlE 'hybridSignerFromSeeds|generateHybridSigner|signHybrid' --include='*.js' . | sort | tr '\n' ' ')" = "./sep/hybrid.js ./sep/index.js "
```

## S3

> The reference gateway `aga-demo-001` at <https://aga-mcp-gateway.attested-intelligence.workers.dev> signs its receipts, checkpoint and bundle with `Ed25519-SHA256-JCS` under the public key its `/health` endpoint publishes.

The live bundle names the algorithm, and aga-verify 2.2.3, which implements only Ed25519, verifies it under the key the gateway publishes.

```sh
python3 - "$W/gateway-bundle.json" "$W/gateway-health.json" "$GATEWAY_KEY" <<'PY'
import json, sys
b = json.load(open(sys.argv[1]))
h = json.load(open(sys.argv[2]))
algorithms = {b["algorithm"], b["checkpoint"]["algorithm"]} | {r["algorithm"] for r in b["receipts"]}
assert algorithms == {"Ed25519-SHA256-JCS"}, algorithms
assert b["gateway_id"] == b["checkpoint"]["gateway_id"] == h["gateway_id"] == "aga-demo-001"
assert b["public_key"] == h["public_key"] == sys.argv[3]
PY
node "$W/verify/package/dist/aga-verify.mjs" "$W/gateway-bundle.json" --pubkey "$GATEWAY_KEY"
```

## S4

> aga-governance 0.3.2, the current release on PyPI, signs receipts with Ed25519 only (`Ed25519-SHA256-JCS`).

The package imports one signing library, PyNaCl's Ed25519, and makes signatures in one file.

```sh
test "$(curl -fsS https://pypi.org/pypi/aga-governance/json | python3 -c 'import json,sys; print(json.load(sys.stdin)["info"]["version"])')" = 0.3.2
A="$W/py/aga_governance-0.3.2/src/aga"
grep -qxF 'ALGORITHM = "Ed25519-SHA256-JCS"' "$A/receipt/model.py"
has 'algorithm=ALGORITHM,' < "$A/receipt/generator.py"
grep -qxF 'from nacl.signing import SigningKey, VerifyKey' "$A/crypto/ed25519.py"
test "$(grep -rlE '\.sign\(' "$A" --include='*.py')" = "$A/crypto/ed25519.py"
test "$(grep -rhoE '^(from|import) (nacl|cryptography|ecdsa|Crypto)[a-z.]*' "$A" --include='*.py' | sort -u | tr '\n' ' ')" = "from nacl.exceptions from nacl.signing "
```

## S5

> VerifyBundle (<https://verifybundle.com>) signs each record in the browser with a new ML-DSA-65 and Ed25519 key pair, under the profile `ML-DSA-65+Ed25519-SHA256-JCS`.

The home page says how a record is signed, and every `algorithm` member in the published sample record names the composite profile.

```sh
curl -fsS https://verifybundle.com/ | has 'A new key pair signs each record in your browser using ML-DSA-65 and Ed25519.'
python3 - "$W/vb-sample.zip" <<'PY'
import json, sys, zipfile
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
walk(json.loads(zipfile.ZipFile(sys.argv[1]).read("bundle.json")))
assert found == {"ML-DSA-65+Ed25519-SHA256-JCS"}, found
PY
```

## S6

> VerifyBundle's time service signs each time attestation with one Ed25519 key, `vb-time-1`, published at <https://verifybundle.com/.well-known/verifybundle-time-keys.json>; an attestation covers the sealed content's hash and is the service's own assertion, not an accredited time-stamp.

Both addresses of the key set serve the same single key, and the standard page describes what an attestation covers.

```sh
for u in https://verifybundle.com/.well-known/verifybundle-time-keys.json https://verifybundle.com/api/time-keys; do
  curl -fsS "$u" | python3 -c 'import json,sys; k=json.load(sys.stdin)["keys"]; assert k == [{"kid": "vb-time-1", "alg": "Ed25519", "public_key_hex": "907175b7e771bc584eb19ac159424d07baf87f40e9ad17a2c8378d236236f738"}], k'
done
curl -fsS https://verifybundle.com/standard | has 'not an accredited timestamping authority, covering the sealed content'
```

## S7

> The emitters that sign with a classical algorithm alone, with no post-quantum signature beside it, are therefore the MCP server and `aga-proxy` in aga-mcp-server 3.6.6, the reference gateway `aga-demo-001`, aga-governance 0.3.2 and VerifyBundle's time service.

This line sorts the emitters of S1 to S6: the classical ones are those of S1, S3, S4 and S6, and S5 is the one that adds ML-DSA-65.

```sh
requires S1 S2 S3 S4 S5 S6
```

## S8

> aga-verify 2.2.3, the `latest` release of the standalone verifier, accepts only `Ed25519-SHA256-JCS`: it verifies the reference gateway's bundle and rejects VerifyBundle's published sample record, which uses the composite profile.

```sh
test "$(npm view @attested-intelligence/aga-verify dist-tags.latest)" = 2.2.3
V="$W/verify/package/dist/aga-verify.mjs"
grep -qxF 'var ALGORITHM = "Ed25519-SHA256-JCS";' "$V"
has 'if (b.algorithm !== ALGORITHM) return `algorithm must be "${ALGORITHM}"`;' < "$V"
node "$V" "$W/gateway-bundle.json" --pubkey "$GATEWAY_KEY"
python3 -c 'import sys,zipfile; open(sys.argv[2], "wb").write(zipfile.ZipFile(sys.argv[1]).read("bundle.json"))' "$W/vb-sample.zip" "$W/vb-sample.json"
if node "$V" "$W/vb-sample.json" > "$W/s8.out" 2>&1; then false; fi
has 'algorithm must be "Ed25519-SHA256-JCS"' < "$W/s8.out"
```

## S9

> The verifier in aga-governance 0.3.2 accepts only `Ed25519-SHA256-JCS`.

```sh
A="$W/py/aga_governance-0.3.2/src/aga"
grep -qxF 'SUPPORTED_ALGORITHMS = ["Ed25519-SHA256-JCS"]' "$A/bundle/verify.py"
has 'if receipt.get("algorithm") != "Ed25519-SHA256-JCS":' < "$A/bundle/verify.py"
```

## S10

> npm's registry signs the tarballs of aga-mcp-server 3.6.6 and aga-verify 2.2.3 with the ECDSA P-256 key `SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U`.

```sh
K='SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U'
for p in @attested-intelligence/aga-mcp-server@3.6.6 @attested-intelligence/aga-verify@2.2.3; do
  npm view "$p" dist.signatures --json | python3 -c 'import json,sys; s=json.load(sys.stdin); s=s if isinstance(s, list) else [s]; assert s and {x["keyid"] for x in s} == {sys.argv[1]}, s' "$K"
done
curl -fsS https://registry.npmjs.org/-/npm/v1/keys | python3 -c 'import json,sys; k=[x for x in json.load(sys.stdin)["keys"] if x["keyid"] == sys.argv[1]]; assert len(k) == 1 and k[0]["keytype"] == "ecdsa-sha2-nistp256", k' "$K"
```

## S11

> aga-mcp-server 3.6.6 carries SLSA provenance signed under a Sigstore certificate with an ECDSA P-256 key, and aga-verify 2.2.3 carries no provenance attestation.

```sh
curl -fsS 'https://registry.npmjs.org/-/npm/v1/attestations/@attested-intelligence%2faga-mcp-server@3.6.6' -o "$W/npm-attestations.json"
python3 - "$W/npm-attestations.json" "$W/slsa.der" <<'PY'
import base64, json, sys
a = [x for x in json.load(open(sys.argv[1]))["attestations"] if x["predicateType"] == "https://slsa.dev/provenance/v1"]
assert len(a) == 1, len(a)
open(sys.argv[2], "wb").write(base64.b64decode(a[0]["bundle"]["verificationMaterial"]["certificate"]["rawBytes"]))
PY
openssl x509 -inform DER -in "$W/slsa.der" -noout -text | has 'NIST CURVE: P-256'
openssl x509 -inform DER -in "$W/slsa.der" -noout -issuer | has 'O=sigstore.dev'
test "$(curl -s -o /dev/null -w '%{http_code}' 'https://registry.npmjs.org/-/npm/v1/attestations/@attested-intelligence%2faga-verify@2.2.3')" = 404
```

## S12

> Both files of aga-governance 0.3.2 carry PyPI attestations signed under Sigstore certificates with ECDSA P-256 keys.

```sh
for f in aga_governance-0.3.2-py3-none-any.whl aga_governance-0.3.2.tar.gz; do
  curl -fsS -H 'Accept: application/vnd.pypi.integrity.v1+json' "https://pypi.org/integrity/aga-governance/0.3.2/$f/provenance" -o "$W/provenance.json"
  python3 - "$W/provenance.json" <<'PY'
import base64, json, subprocess, sys
bundles = json.load(open(sys.argv[1]))["attestation_bundles"]
certs = [base64.b64decode(a["verification_material"]["certificate"]) for b in bundles for a in b["attestations"]]
assert certs, "no attestations"
for der in certs:
    text = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-text"], input=der, capture_output=True, check=True).stdout.decode()
    assert "NIST CURVE: P-256" in text and "O=sigstore.dev" in text, text[:300]
PY
done
```

## S13

> The TLS certificates of attestedintelligence.com and verifybundle.com use RSA 2048 keys, and the reference gateway's host uses an ECDSA P-256 key.

```sh
cert() { openssl s_client -connect "$1:443" -servername "$1" < /dev/null 2>/dev/null | openssl x509 -noout -text; }
for h in attestedintelligence.com verifybundle.com; do
  t="$(cert "$h")"
  printf '%s\n' "$t" | has 'Public Key Algorithm: rsaEncryption'
  printf '%s\n' "$t" | has 'Public-Key: (2048 bit)'
done
cert aga-mcp-gateway.attested-intelligence.workers.dev | has 'NIST CURVE: P-256'
```

## S14

> The two time-stamp authorities of anchor 0001 sign with ECDSA P-384 (FreeTSA) and RSA 4096 (DigiCert).

S15 verifies both tokens against these certificates.

```sh
openssl x509 -in anchors/0001/freetsa/tsa.crt -noout -subject | has 'CN=www.freetsa.org'
openssl x509 -in anchors/0001/freetsa/tsa.crt -noout -text | has 'NIST CURVE: P-384'
c="$(openssl crl2pkcs7 -nocrl -certfile anchors/0001/digicert/chain.crt | openssl pkcs7 -print_certs -text -noout)"
printf '%s\n' "$c" | has 'CN=DigiCert SHA512 RSA4096 Timestamp Responder 2026 1'
test "$(printf '%s\n' "$c" | grep -c 'Public Key Algorithm: rsaEncryption')" = 2
test "$(printf '%s\n' "$c" | grep -c 'Public-Key: (4096 bit)')" = 2
```

## S15

> On 2026-12-04 (UTC) the company anchored a statement naming the SHA-512 and the RFC 9162 root of a private manifest of its records, vectors, fixtures, release archives and published verifiers (`anchors/0001`): both of its RFC 3161 tokens verify, and its OpenTimestamps proofs are attested in Bitcoin blocks 978713 and 978715.

```sh
cd anchors/0001
has 'This statement commits to a private manifest of records, vectors, fixtures, release archives and published verifiers' < statement.txt
has 'manifest-sha512: ' < statement.txt
has 'rfc9162-sha256-root: ' < statement.txt
openssl ts -verify -data statement.txt -in freetsa.tsr -CAfile freetsa/root-ca.crt -untrusted freetsa/tsa.crt 2>&1 | has 'Verification: OK'
openssl ts -verify -data statement.txt -in digicert.tsr -CAfile digicert/trusted-root-g4.crt -untrusted digicert/chain.crt 2>&1 | has 'Verification: OK'
openssl ts -reply -in freetsa.tsr -text 2>/dev/null | has 'Time stamp: Dec  4 04:45:46 2026 GMT'
openssl ts -reply -in digicert.tsr -text 2>/dev/null | has 'Time stamp: Dec  4 04:45:47 2026 GMT'
cd ../..
python3 anchors/check_block_attestations.py --require > "$W/ots.out"
has 'summary: 3 attested, 0 pending, 0 failures, 3 proofs' < "$W/ots.out"
has 'Bitcoin block 978713' < "$W/ots.out"
has 'Bitcoin block 978715' < "$W/ots.out"
```

## S16

> Verifiers change before emitters: the aga-mcp-server library, aga-verify and the JavaScript and Go reference verifiers in this repository gain the composite profile and report a well-formed profile they do not implement as unsupported, not as failed, and until then the rejection in S8 stands.

This line describes work that has not shipped, so its command checks the part that is true today: aga-verify 2.2.3 still rejects the composite profile. When the new verifiers are released, S8 fails until this statement is re-dated.

```sh
requires S8
```

## S17

> None of the emitters named in S7 changes its default signature before those verifiers are released, and today each signs as stated above.

The command checks the part that is true today: each emitter signs as S1 to S7 state.

```sh
requires S7
```

## S18

> Checkpoints gain a link to the previous checkpoint, and `aga-proxy` gains a command that attaches an RFC 3161 token and an OpenTimestamps proof to a checkpoint; today a checkpoint from aga-mcp-server 3.6.6 or the reference gateway has exactly the fields `algorithm`, `gateway_id`, `generated_at`, `head_leaf_hash`, `leaf_count`, `merkle_root` and `signature`.

The command checks the part that is true today: the package's checkpoint field set and the live gateway's checkpoint.

```sh
has "'algorithm', 'gateway_id', 'generated_at', 'head_leaf_hash', 'leaf_count', 'merkle_root', 'signature'," < "$W/mcp/package/dist/sep/checkpoint.js"
python3 -c 'import json,sys; c=json.load(open(sys.argv[1]))["checkpoint"]; assert sorted(c) == ["algorithm", "gateway_id", "generated_at", "head_leaf_hash", "leaf_count", "merkle_root", "signature"], sorted(c)' "$W/gateway-bundle.json"
```
