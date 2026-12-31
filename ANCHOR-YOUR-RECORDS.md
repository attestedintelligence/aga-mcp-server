# Anchor your records

A record from AGA or VerifyBundle is signed, and today every such signature rests on Ed25519, alone or beside ML-DSA-65 (see the statement in [`SECURITY.md`](SECURITY.md)). A signature shows which key signed. It does not fix when, and if its algorithm is broken later, a forger could make a new record that looks just as valid. Anchoring gets third parties to attest now that the exact bytes of your file existed, so a record anchored before a break stays distinguishable from one forged after it.

This procedure uses stock tools: OpenSSL 3 or later, curl, CPython 3.11 or later and the OpenTimestamps reference client. It needs no account and no Attested Intelligence key. The commands are for a POSIX shell on Linux or macOS; on Windows, run them in WSL. On macOS, put an OpenSSL from Homebrew first on your `PATH`: the LibreSSL 3.3.6 that macOS ships as `/usr/bin/openssl` failed the verify command in section 1 on a FreeTSA token on 2026-12-15, the last time this repository tried it. This repository runs every command block from "The tools" through section 2, in order, on a sample record in its `anchoring` workflow, on Linux and on macOS with OpenSSL, and schedules it every week. The block under "A few hours later" waits on Bitcoin and is not run there.

## What to anchor

Anchor the file exactly as you received it, signature included. Do not reformat, re-indent or re-save it: one changed byte gives a different hash. The examples call the file `record.json`; for a VerifyBundle record, anchor the `.vbundle` file itself.

To anchor many files at once, and to reveal less, list them in a manifest (one line per file: SHA-512, size, path) and anchor the manifest, as this repository did in [`anchors/0001`](anchors/0001). Then keep the manifest with the files.

## The tools

OpenSSL and curl ship with most systems. Fetch the OpenTimestamps client's pinned requirements and this repository's proof checker at a fixed commit, check both against the SHA-256 values below, then install the client by hash into its own virtual environment:

```sh step
python3 -c 'import sys; assert sys.version_info >= (3, 11), "CPython 3.11 or later is needed, found " + sys.version'
openssl version
curl -fsSLO https://raw.githubusercontent.com/attestedintelligence/aga-mcp-server/594c694a0e694e69e5a9ea04974df5346119cc43/anchors/ots-requirements.txt
curl -fsSLO https://raw.githubusercontent.com/attestedintelligence/aga-mcp-server/594c694a0e694e69e5a9ea04974df5346119cc43/anchors/check_block_attestations.py
cat > tools.sha256 <<'EOF'
018eedbb5fe0cbd843eb87461c47ecee5113c388ddd9e993056249408d95fe43  ots-requirements.txt
acd35cc708b787586eafd32d5d3255332bbabb08f85c919e7ebda6d1b4588bf0  check_block_attestations.py
EOF
shasum -a 256 -c tools.sha256
python3 -m venv ots-venv
. ots-venv/bin/activate
python3 -m pip install --no-deps --only-binary :all: --require-hashes -r ots-requirements.txt
```

The requirements list a hash for every wheel PyPI publishes for these versions, so pip finds a wheel it can check on Linux (x86_64 and aarch64, glibc and musl), macOS and Windows; the `anchoring` workflow installs it on Linux x86_64 and macOS. In a later shell, run `. ots-venv/bin/activate` again before using `ots` or the checker.

## 1. An RFC 3161 time-stamp token

Ask a time-stamp authority to sign the file's SHA-512 together with its time. The example uses FreeTSA, one of the two authorities this repository used. Any RFC 3161 authority works, and two run by different organizations are better than one.

```sh step
openssl ts -query -data record.json -sha512 -cert -out record.tsq
curl -fsS -H 'Content-Type: application/timestamp-query' --data-binary @record.tsq https://freetsa.org/tsr -o record.tsr
openssl ts -reply -in record.tsr -text -out record-reply.txt
grep -A3 '^Status info' record-reply.txt
grep -qx 'Status: Granted.' record-reply.txt
```

The reply must read `Status: Granted.`, and the last command fails if it does not: any other status means the authority refused the request and `record.tsr` holds no token.

Check the token against the authority's root certificate. Fetch the root from the authority yourself and compare its fingerprint with one you obtained another way; FreeTSA's is in [`anchors/0001/AUTHORITIES.md`](anchors/0001/AUTHORITIES.md).

```sh step
curl -fsS https://freetsa.org/files/cacert.pem -o freetsa-root.pem
openssl x509 -in freetsa-root.pem -noout -fingerprint -sha256
openssl ts -reply -in record.tsr -token_out -out record.token
openssl pkcs7 -inform DER -in record.token -print_certs -out record-tsa-certs.pem
openssl ts -verify -data record.json -in record.tsr -CAfile freetsa-root.pem -untrusted record-tsa-certs.pem
openssl ts -reply -in record.tsr -text
```

The verify command prints `Verification: OK`. The last command prints the time, the serial number and the policy.

## 2. An OpenTimestamps proof

The authority signs classically, so stamp the token as well as the file. An OpenTimestamps proof commits a hash to the Bitcoin blockchain and carries no signature at all.

```sh step
ots stamp record.json record.tsr
```

This writes `record.json.ots` and `record.tsr.ots`. Each holds pending attestations from public calendars, and the checker reports both as pending:

```sh step
python3 check_block_attestations.py record.json.ots record.tsr.ots
```

A few hours later, once a calendar's commitment is in a Bitcoin block, upgrade the proofs and check them again. With `--require` a proof that is still pending is a failure:

```sh
ots upgrade record.json.ots record.tsr.ots
python3 check_block_attestations.py --require record.json.ots record.tsr.ots
```

The checker re-hashes each file and compares every block attestation with the block's merkle root as two public explorers report it. With a Bitcoin node of your own, `ots verify record.json.ots` checks against your copy of the chain instead.

## 3. Keep these together

- `record.json`, unchanged
- `record.tsr` and the authority's root certificate, `freetsa-root.pem`
- `record.json.ots` and `record.tsr.ots`, after the upgrade
- the manifest, if you anchored one

Anyone holding these can check the time evidence with the commands above, without you and without Attested Intelligence.

## What anchoring reveals

The file itself never leaves your machine. What each service learns:

- The time-stamp authority receives the file's SHA-512, your network address and the time of the request. The token it returns holds that hash, so anyone you give the token to learns it too.
- `ots stamp` appends a random value to the file's hash and hashes again before it sends anything, so the OpenTimestamps calendars receive a digest that does not reveal the file's hash. They do see your network address and the time, and `ots upgrade` contacts them again.
- The checker asks two public block explorers for the blocks it checks, so they see your network address and those block heights.

A hash does not hide content that can be guessed, such as a short or predictable file: anyone holding the token can test guesses against it. If that matters, anchor a manifest that also lists a file of random bytes you keep, instead of the file itself.

## Limits

- A time-stamp token is a classical signature by the authority (FreeTSA signs with ECDSA P-384, DigiCert with RSA 4096). It counts as third-party time only while that algorithm holds, which is why the token is stamped too.
- The authority's signing certificate expires: FreeTSA's current one on 2040-02-02, and the DigiCert certificate that signed anchor 0001 on 2037-11-04. After that, `openssl ts -verify` fails unless you add `-attime` with a moment inside the certificate's validity, such as the token's own time in seconds since 1970; the OpenTimestamps proof of the token is what shows the token existed before the certificate expired.
- `openssl ts -verify` does not check whether the authority's certificate was revoked.
- FreeTSA is a free service that is not an accredited (qualified) time-stamp authority, and its tokens carry the policy identifier 1.2.3.4.1, a placeholder from OpenSSL's sample configuration. Where accredited time matters, use an accredited authority as well.
- An OpenTimestamps attestation rests on SHA-256, Bitcoin's proof of work and the OpenTimestamps proof format.
- Anchoring shows that these exact bytes existed by a time. It does not show who made the file, that its content is true, or that no other version was anchored as well.
