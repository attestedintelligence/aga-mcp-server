# Security

## Report a vulnerability

Please report it privately, in one of two ways:

- On GitHub: [Report a vulnerability](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/new).
- By email to [admin@attestedintelligence.com](mailto:admin@attestedintelligence.com), with `[SECURITY]` at the start of the subject.

Say what the problem is, how to reproduce it and what you think it allows. We aim to acknowledge new reports within a few business days. One person maintains this project, so there is no guaranteed date for a fix, and there is no bug bounty.

Please do not publish a vulnerability before a fix is released or 90 days have passed, whichever comes first.

## What to report

- Anything in this repository that lets someone forge, change or hide a record without being noticed, read a signing key, or get a call past the policy of `aga-proxy` or the rules of a ledger.
- A verifier that departs from [`SPEC.md`](SPEC.md), or two that answer differently on the same bundle and key. The Python reference verifier is the exception: `SPEC.md` does not hold it.
- A problem in `aga-governance` on PyPI. Its source is not in this repository, but its advisories are published here.

[`LIMITS.md`](LIMITS.md) lists what is already known. Report a problem in a dependency to its own maintainers, and tell us too if it affects these packages. For the website attestedintelligence.com, use the email address.

## Supported versions

The newest release of `@attested-intelligence/aga-mcp-server` and of `@attested-intelligence/aga-verify`. Fixes come in new releases. Versions of aga-mcp-server before 4.1.0 and of aga-verify before 3.0.1 accept some bundles that `SPEC.md` refuses. The [advisories](https://github.com/attestedintelligence/aga-mcp-server/security/advisories) and the changelogs ([aga-mcp-server](https://github.com/attestedintelligence/aga-mcp-server/blob/main/CHANGELOG.md), [aga-verify](https://github.com/attestedintelligence/aga-mcp-server/blob/main/independent-verifier/CHANGELOG.md)) describe them. Do not use `aga-proxy verify` of aga-mcp-server 2.1.0 to 2.2.2: it takes no expected key, so it accepts a bundle that anyone signed with a key of their own.

## What signs what: statement of 2027-01-09

Each line ends with an identifier. Missing numbers belong to lines that were withdrawn.

<!-- statement:begin -->

- This statement covers aga-mcp-server and aga-verify at the versions that `package.json` and `independent-verifier/package.json` name, the current release of aga-governance on PyPI, and three services the company operates in public: the reference gateway, VerifyBundle and attestedintelligence.com; earlier releases are not covered. [S1]
- Each line ends with an identifier, and [`CLAIMS.md`](CLAIMS.md) gives each identifier a command that checks the line in a clone of this repository, the name of a scheduled check, or both. [S2]

### Signatures the company's software makes

- The three commands that aga-mcp-server installs, and its library function `openLedger`, sign with Ed25519 only: each signs receipts and checkpoints under the profile `Ed25519-SHA256-JCS`, and `aga-mcp-server` also signs policy artifacts, chain events and interaction receipts with three Ed25519 keys it generates when it starts. [S4]
- The package also contains the composite profile `ML-DSA-65+Ed25519-SHA256-JCS` (ML-DSA-65 and Ed25519 together): code that imports `@attested-intelligence/aga-mcp-server/sep` can sign with it, and `aga-proxy verify` accepts it, but no command signs with it. [S5]
- The reference gateway `aga-demo-001` at <https://aga-mcp-gateway.attested-intelligence.workers.dev> signs its receipts and checkpoint with `Ed25519-SHA256-JCS` under the public key its `/health` endpoint publishes; the bundle envelope around them carries no signature of its own. [S6]
- attestedintelligence.com serves two sample bundles signed with `Ed25519-SHA256-JCS` under keys that are not the reference gateway's key: a static one at `/api/demo-bundle` and `/sample-bundle.json` that names the gateway `aga-demo-001`, and a recorded `aga-proxy` run on `/boundary`. [S7]
- aga-governance signs receipts with Ed25519 only (`Ed25519-SHA256-JCS`). [S8]
- VerifyBundle signs each record in the browser with a new ML-DSA-65 and Ed25519 key pair under the profile `ML-DSA-65+Ed25519-SHA256-JCS`, in its own record format (`vb-seal/1`); its source is not public, so this line rests on its public pages and its published sample record. [S9]
- VerifyBundle's time service signs each time attestation with one Ed25519 key, `vb-time-1`, published at <https://verifybundle.com/.well-known/verifybundle-time-keys.json>, over the time and a commitment to the sealed content; the attestation is the service's own assertion, not an accredited time-stamp. [S10]
- Within what S1 covers, and by the company's own count, the emitters that sign with a classical algorithm alone, with no post-quantum signature beside it, are the three commands of aga-mcp-server, its library when called with `Ed25519-SHA256-JCS` or through `openLedger`, the reference gateway, the website's sample bundles, aga-governance and VerifyBundle's time service. [S11]

### What each verifier accepts

- aga-verify implements `Ed25519-SHA256-JCS` and, on Node.js 24.6.0 or later, `ML-DSA-65+Ed25519-SHA256-JCS`: it verifies a bundle of either profile under its pinned key, reports a bundle as unsupported, with exit code 3, when its `algorithm` and `schema_version` are both present and well-formed and it does not implement one or both of them, unless the bundle's text breaks a reading rule of [`SPEC.md`](SPEC.md) section 4 or a pin given for a profile it implements is not a key of that profile, and fails a bundle whose `algorithm` or `schema_version` is malformed or absent. [S12]
- The verifier in aga-governance accepts only `Ed25519-SHA256-JCS`, for the bundle and for each receipt. [S13]
- This repository's JavaScript and Go reference verifiers in `aga-receipt-spec/verify`, and the Go verifier in `aga-receipt-spec/verify/v2`, implement the composite profile (the JavaScript one on Node.js 24.6.0 or later, whose `node:crypto` provides ML-DSA), and the Python reference verifier in `aga-receipt-spec/verify` reports a bundle under that profile as unsupported, with exit code 3. [S14]
- The library of aga-mcp-server, and `aga-proxy verify` through it, report a bundle as unsupported, not as failed, when its `algorithm` and `schema_version` are both present and well-formed and they do not implement one or both of them, unless the bundle's text breaks a reading rule of [`SPEC.md`](SPEC.md) section 4 or a pin given for a profile they implement is not a key of that profile, and fail a bundle whose `algorithm` or `schema_version` is malformed or absent; `aga-proxy verify` exits with code 3 on an unsupported bundle. [S22]

### Signatures others make on what the company ships

- npm's registry signs the tarballs of the current npm releases of aga-mcp-server and aga-verify with the ECDSA P-256 key `SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U`, and each of those signatures verifies. [S15]
- The current npm releases of aga-mcp-server and aga-verify each carry two npm attestations, SLSA provenance signed with the ECDSA P-256 key of a Sigstore certificate and npm's publish attestation signed with the registry key of S15. [S16]
- Both files of the current release of aga-governance carry PyPI attestations signed with the ECDSA P-256 keys of Sigstore certificates. [S17]
- The two time-stamp authorities of anchor 0001 signed its tokens with ECDSA P-384 (FreeTSA) and RSA 4096 (DigiCert), the keys of the signing certificates the tokens carry. [S19]

### What has changed

- On 2026-12-04 (UTC) the company anchored a statement naming the SHA-512 and the RFC 9162 root of a private manifest that, by the statement's own description, lists its records, vectors, fixtures, release archives and published verifiers (`anchors/0001`): both RFC 3161 tokens verify against the roots the authorities publish, and the three OpenTimestamps proofs are attested in Bitcoin blocks 978713 and 978715. [S20]

### Anchoring records you hold

- [`ANCHOR-YOUR-RECORDS.md`](ANCHOR-YOUR-RECORDS.md) shows how to anchor records you hold so that they keep third-party time evidence if a signature algorithm they rely on is later broken, and this repository's `anchoring` workflow is scheduled to run its steps on a sample record every week. [S21]

### Not provided

- Checkpoints are not linked: a checkpoint has the members `algorithm`, `gateway_id`, `generated_at`, `head_leaf_hash`, `leaf_count`, `merkle_root` and `signature` and no other, so it names no checkpoint before it and holds no sequence number; aga-mcp-server writes the bundle's `schema_version` as `2.0` and the reference gateway as `1.0`, aga-verify and the library of aga-mcp-server implement `1.0` and `2.0` and treat any other well-formed value as S12 and S22 say, and aga-governance does not read that member and fails a checkpoint with any further member. [S24]
- `aga-proxy` has no command that attaches third-party time evidence to a checkpoint: aga-mcp-server contains no RFC 3161 or OpenTimestamps code. [S25]
- The company has published no key transition statement: nothing that the old and the new key of one of its identities have both signed. [S26]

<!-- statement:end -->
