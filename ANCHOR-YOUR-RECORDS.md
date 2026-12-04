# Anchor your records

A record from AGA or VerifyBundle is signed, and today every such signature rests on Ed25519, alone or beside ML-DSA-65 (see the statement in [`SECURITY.md`](SECURITY.md)). A signature shows who signed. It does not fix when, and if its algorithm is broken later, a forger could make a new record that looks just as valid. Anchoring gets third parties to attest now that the exact bytes of your file existed, so a record anchored before a break stays distinguishable from one forged after it.

This procedure uses stock tools: OpenSSL, curl, Python 3 and the OpenTimestamps reference client. It needs no account and no Attested Intelligence key. The blocks marked as steps below are run in this order on a sample record by this repository's `claims` workflow, so a change that breaks them fails there.

## What to anchor

Anchor the file exactly as you received it, signature included. Do not reformat, re-indent or re-save it: one changed byte gives a different hash. The examples call the file `record.json`; for a VerifyBundle record, anchor the `.vbundle` file itself.

To anchor many files at once, and to reveal less, list them in a manifest (one line per file: SHA-512, size, path) and anchor the manifest, as this repository did in [`anchors/0001`](anchors/0001). Then keep the manifest with the files.

## The tools

OpenSSL and curl ship with most systems. Fetch the OpenTimestamps client's pinned requirements and this repository's proof checker, then install the client by hash:

```sh
curl -fsSLO https://raw.githubusercontent.com/attestedintelligence/aga-mcp-server/main/anchors/ots-requirements.txt
curl -fsSLO https://raw.githubusercontent.com/attestedintelligence/aga-mcp-server/main/anchors/check_block_attestations.py
python3 -m pip install --no-deps --only-binary :all: --require-hashes -r ots-requirements.txt
```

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

Only a hash leaves your machine, never the file. The authority and each OpenTimestamps calendar see your network address and the time of the request, and anyone who already holds the file can confirm that its hash was anchored. A hash does not hide content that can be guessed, such as a short or predictable file; if that matters, anchor a manifest that also lists a file of random bytes you keep.

## Limits

- A time-stamp token is a classical signature by the authority (FreeTSA signs with ECDSA P-384, DigiCert with RSA 4096). It counts as third-party time only while that algorithm holds, which is why the token is stamped too.
- An OpenTimestamps attestation rests on SHA-256, Bitcoin's proof of work and the OpenTimestamps proof format.
- Anchoring shows that these exact bytes existed by a time. It does not show who made the file, that its content is true, or that no other version was anchored as well.
