# Anchor 0001: the authorities and what a later check needs

The statement (`statement.txt`, 655 bytes) was submitted as an RFC 3161 request (`request.tsq`, SHA-512 message imprint, certificate requested) to two time-stamp authorities. Both granted a token. Each token was verified on receipt with `openssl ts -verify`; the same command against a copy of the statement with one character changed returned `Verification: FAILED` for both.

| | FreeTSA | DigiCert |
|---|---|---|
| Endpoint | `https://freetsa.org/tsr` | `http://timestamp.digicert.com` |
| Time in the token (UTC) | 2026-12-04 04:45:46 | 2026-12-04 04:45:47 |
| Token serial | `0x0B0854B8` | `0x42910B0C816334B014A7BDBC6D2E45B6` |
| Policy OID | 1.2.3.4.1 | 2.16.840.1.114412.7.1 |
| Message imprint | SHA-512 | SHA-512 |
| Signing certificate | `www.freetsa.org` (OU=TSA), EC P-384, valid to 2040-02-02 | DigiCert SHA512 RSA4096 Timestamp Responder 2026 1, RSA 4096, valid to 2037-11-04 |
| Intermediate | none | DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1, RSA 4096, valid to 2038-01-14 |
| Root | Free TSA Root CA, RSA 4096, valid to 2041-03-07 | DigiCert Trusted Root G4, RSA 4096, valid to 2038-01-15 |
| Root SHA-256 fingerprint | `A6:37:9E:7C:EC:C0:5F:AA:3C:BF:07:60:13:D7:45:E3:27:BB:BA:A3:8C:0B:9A:F2:24:69:D4:70:1D:18:AA:BC` | `55:2F:7B:DC:F1:A7:AF:9E:6C:E6:72:01:7F:4F:12:AB:F7:72:40:C7:8E:76:1A:C2:03:D1:D9:D2:0A:C8:99:88` |
| Where the root copy came from | `https://freetsa.org/files/cacert.pem`; identical to the root carried in the token | `http://cacerts.digicert.com/DigiCertTrustedRootG4.crt`; identical to the copy in the Windows root store |
| Revocation data kept | `freetsa/root_ca.crl` (next update 2027-09-18) | `digicert/timestamping-ca1.crl` (next update 2026-12-23), `digicert/trusted-root-g4.crl` (next update 2026-12-18) |
| Signing certificate checked against that data on 2026-12-04 | not revoked (`openssl verify -crl_check`: OK) | not revoked (`openssl verify -crl_check_all`: OK) |

Both authorities sign classically (ECDSA P-384 and RSA 4096). A token counts as third-party time only while its signature algorithm is still accepted, or if the token file was itself stamped before that algorithm's stop date. For that reason both `.tsr` files are stamped with OpenTimestamps as well (see `../README.md`).
