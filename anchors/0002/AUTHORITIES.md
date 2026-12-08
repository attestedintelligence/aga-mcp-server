# Anchor 0002: the authorities and what a later check needs

The statement (`statement.txt`, 655 bytes) was submitted as an RFC 3161 request (`request.tsq`, SHA-512 message imprint, certificate requested) to the same two time-stamp authorities as anchor 0001. Both granted a token. Each token was verified on receipt with `openssl ts -verify` against the certificates stored with anchor 0001, copied into this folder; the same command against a copy of the statement with one character changed returned `Verification: FAILED` for both.

| | FreeTSA | DigiCert |
|---|---|---|
| Endpoint | `https://freetsa.org/tsr` | `http://timestamp.digicert.com` |
| Time in the token (UTC) | 2026-12-05 10:33:29 | 2026-12-05 10:33:29 |
| Token serial | `0x0B140DA8` | `0x8D6EE9E6AC7FA0DC8A086CCE60ADC874` |
| Policy OID | 1.2.3.4.1 | 2.16.840.1.114412.7.1 |
| Message imprint | SHA-512 | SHA-512 |
| Signing certificate | the same certificate as anchor 0001 (`freetsa/tsa.crt`) | DigiCert SHA512 RSA4096 Timestamp Responder 2026 1, as in anchor 0001 |
| Root used to verify | `freetsa/root-ca.crt`, as in anchor 0001 | `digicert/trusted-root-g4.crt`, as in anchor 0001 |
| Revocation data kept | `freetsa/root_ca.crl` (next update 2027-09-18) | `digicert/timestamping-ca1.crl` (next update 2026-12-23), `digicert/trusted-root-g4.crl` (next update 2026-12-18) |
| Signing certificate checked against that data on 2026-12-05 | not revoked (`openssl verify -crl_check`: OK) | not revoked (`openssl verify -crl_check_all`: OK) |

The DigiCert token carries a copy of DigiCert Trusted Root G4 that is cross-signed by DigiCert Assured ID Root CA, where anchor 0001's token was checked against the self-signed G4 root. Verification against the self-signed root in this folder succeeds. Root fingerprints and where each root copy came from are in `../0001/AUTHORITIES.md`; obtain each root yourself before relying on a check.

## One line against the root

`inclusion.json` holds, for each manifest line that names a public artifact (files of this repository at commit `46c3529235fd`, the npm archives of aga-mcp-server 3.6.7 and aga-verify 2.2.3, the aga-governance 0.3.2 files on PyPI, and two served verifier pages as fetched), the line and its RFC 9162 inclusion proof. The other lines of the manifest stay private. To check the npm archive of 3.6.7 without trusting this repository's copy of it:

```
curl -sSfL -o a.tgz https://registry.npmjs.org/@attested-intelligence/aga-mcp-server/-/aga-mcp-server-3.6.7.tgz
node anchors/fold.mjs anchors/0002 "$(sha512sum a.tgz | cut -c1-128) $(wc -c < a.tgz | tr -d ' ') published/npm/aga-mcp-server-3.6.7.tgz"
```

It prints `OK` when the line folds to the root in `statement.txt`, the file both tokens cover.
