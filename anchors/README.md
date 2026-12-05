# Anchors

Each numbered folder holds one anchor statement and the third-party time evidence for it. A statement names the SHA-512 of a private manifest, the manifest's number of lines, and the RFC 9162 (SHA-256) Merkle root whose leaves are the manifest's lines. The manifest itself stays private. Anyone later given the manifest can reproduce both hashes with stock tools, and anyone given one line and its inclusion proof can check that line against the root without seeing the others.

The evidence needs no Attested Intelligence key. To anchor records of your own the same way, follow [`ANCHOR-YOUR-RECORDS.md`](../ANCHOR-YOUR-RECORDS.md).

## Check an RFC 3161 token (stock OpenSSL)

```
cd anchors/0001
openssl ts -verify -data statement.txt -in freetsa.tsr -CAfile freetsa/root-ca.crt -untrusted freetsa/tsa.crt
openssl ts -verify -data statement.txt -in digicert.tsr -CAfile digicert/trusted-root-g4.crt -untrusted digicert/chain.crt
```

Each prints `Verification: OK`. The root certificates in this folder are copies for convenience: a check is only as strong as the root it trusts, so obtain each root yourself (FreeTSA publishes its root at `https://freetsa.org/files/cacert.pem`; DigiCert Trusted Root G4 ships in common operating system trust stores) and compare fingerprints with `AUTHORITIES.md`. `openssl ts -reply -in freetsa.tsr -text` prints the time, serial, policy and imprint.

## Check an OpenTimestamps proof

Files named `*.ots` are OpenTimestamps proofs for the file of the same name without that suffix. They are made by the `anchor-stamp` workflow with the reference client pinned by version and hash (`ots-requirements.txt`). A proof first carries pending calendar attestations and is later upgraded to a Bitcoin block attestation.

- With a Bitcoin node: `ots verify statement.txt.ots`.
- Without one: `python anchors/check_block_attestations.py` re-hashes each file, then compares every Bitcoin block attestation with the block's merkle root as two public explorers report it.

## What anchoring reveals

Only the statement leaves the company: two hashes and a line count. Submitting it reveals to each time-stamp authority and to each OpenTimestamps calendar the submitter's network address and the time of the request. Nothing in the manifest can be read from the statement.

## Limits

RFC 3161 authorities sign classically, so their tokens are stamped with OpenTimestamps too. An OpenTimestamps attestation rests on SHA-256, Bitcoin's proof of work, and the OpenTimestamps proof format. Anchoring shows that a statement existed by a time. It does not show that no second, different statement was anchored as well.
