# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in AGA, please report it privately through either channel:

- **GitHub private vulnerability reporting:** on this repository, Security → Report a vulnerability (<https://github.com/attestedintelligence/aga-mcp-server/security/advisories/new>).
- **Email:** [admin@attestedintelligence.com](mailto:admin@attestedintelligence.com), subject line `[SECURITY] AGA Vulnerability Report`.

### What to Include

- Description of the vulnerability
- Steps to reproduce
- Potential impact assessment
- Suggested fix (if you have one)

### Response Timeline

- **Acknowledgment:** We aim to acknowledge new reports within a few business days (the same commitment as <https://attestedintelligence.com/security>)
- **Initial assessment:** A rough timeline once we understand the issue
- **Resolution:** We provide an update as scope and remediation become clear. No fixed resolution date or support SLA is promised.

### Scope

This policy covers:

- The AGA reference implementation (`src/`, `independent-verifier/`)
- The MCP server (`@attested-intelligence/aga-mcp-server` on npm)
- The standalone verifier (`@attested-intelligence/aga-verify` on npm, built from `independent-verifier/`)
- The Python SDK (`aga-governance` on PyPI). Its source is not in this repository, but its advisories are published here.
- Cryptographic operations (signing, verification, hash computation, chain integrity)
- Evidence Bundle generation and verification

### Out of Scope

- The attestedintelligence.com website (report separately to the same email)
- Third-party dependencies (report to the upstream maintainer, but let us know)
- Social engineering or phishing attacks

### Cryptographic Considerations

AGA relies on Ed25519 signatures, ML-DSA-65 (FIPS 204) signatures in the composite suite ML-DSA-65+Ed25519-SHA256-JCS, SHA-256 hashing, BLAKE2b-256 fingerprinting, and Merkle tree commitments; where the composite suite is used is set out in the statement below. If you identify a weakness in how these primitives are applied (not the primitives themselves), that is a valid report.

Key areas of concern:

- Sealed hash computation correctness
- Receipt chain integrity (hash linking)
- Merkle checkpoint verification
- Signing-key handling and separation between the gateway, agent and upstream
- Evidence Bundle tamper detection (a bundle does not prove non-omission; see `KNOWN_LIMITATIONS.md`)
- A verifier that departs from `VERIFICATION_RULE.md`, or two verifiers in this repository that reach different verdicts on the same bundle and pin

### Verifier versions and the verification rule

[`VERIFICATION_RULE.md`](https://github.com/attestedintelligence/aga-mcp-server/blob/main/VERIFICATION_RULE.md) defines how a verifier decides: the order of its checks, the two suites (Ed25519-SHA256-JCS and ML-DSA-65+Ed25519-SHA256-JCS), what a pin is, and the exit codes. The first versions that apply it:

- `@attested-intelligence/aga-mcp-server`: 4.0.0 (released 2026-12-08).
- `@attested-intelligence/aga-verify`: 3.0.0 (released 2026-12-08).
- The reference verifiers in `aga-receipt-spec/verify/`, from the commit on this repository's main branch that brings the rule's implementation: `verify-sep.mjs`, `verify.go` (which needs Go 1.27 or later to build) and `v2/verify-v2.go`.

aga-verify and `verify-sep.mjs` verify ML-DSA-65 through `node:crypto`, which has it from Node.js 24.6.0. On an older Node.js they return UNSUPPORTED_PROFILE (exit 3) for an otherwise well-formed bundle in the hybrid suite, and never VERIFIED for any such bundle. Earlier versions do not apply the rule; [`fixtures/negative/FIRST-RUN.md`](https://github.com/attestedintelligence/aga-mcp-server/blob/main/fixtures/negative/FIRST-RUN.md) records how each verifier in this repository differed from it before the change.

### Disclosure

We follow coordinated disclosure. Please do not publicly disclose vulnerabilities until we have released a fix or 90 days have elapsed, whichever comes first.

We do not currently operate a bug bounty program.

## What signs what: statement of 2026-12-26

This statement replaces the one of 2026-12-05, which described earlier releases and named them by number. It types no release number: `package.json` and `independent-verifier/package.json` hold the numbers, so a new number alone makes no line false. The `claims` workflow checks, on every pull request and every push to `main`, what a clone of this repository decides; the `monitor` and `anchoring` workflows check on a schedule what depends on a registry, a running service or another party's server; and [`CLAIMS.md`](CLAIMS.md) says for each line which of them checks it.

Lines keep their identifiers. S22 described work that is now released: S12 states what aga-verify does, and S22 what the library of aga-mcp-server does. S23 said that the two commands of aga-mcp-server and the reference gateway would keep their default signature until the verifiers named in S22 were released; those are released, all three still sign with `Ed25519-SHA256-JCS` (S4 and S6), and S23 is withdrawn. S18 was withdrawn on 2026-12-06: it named the key types of the TLS certificates of attestedintelligence.com, verifybundle.com and the reference gateway's host; the hosting providers that serve those names obtain and renew the certificates from certificate authorities, verifybundle.com was served with two certificates of different key types on 2026-12-06, and the key type of a TLS certificate plays no part in verifying an evidence bundle.

<!-- statement:begin -->

- This statement covers aga-mcp-server and aga-verify at the versions that `package.json` and `independent-verifier/package.json` name, the current release of aga-governance on PyPI, and three services the company operates in public: the reference gateway, VerifyBundle and attestedintelligence.com; earlier releases are not covered. [S1]
- Each line ends with an identifier, and [`CLAIMS.md`](CLAIMS.md) gives each identifier a command that checks the line in a clone of this repository, the name of a scheduled check, or both. [S2]
- Lines under "Intended work" describe changes that are not released, and their commands check only the clause about today. [S3]

### Signatures the company's software makes

- The two commands that aga-mcp-server installs sign with Ed25519 only: each signs receipts and checkpoints under the profile `Ed25519-SHA256-JCS`, and `aga-mcp-server` also signs policy artifacts, chain events and interaction receipts with three Ed25519 keys it generates when it starts. [S4]
- The package also contains the composite profile `ML-DSA-65+Ed25519-SHA256-JCS` (ML-DSA-65 and Ed25519 together): code that imports `@attested-intelligence/aga-mcp-server/sep` can sign with it, and `aga-proxy verify` accepts it, but neither command signs with it. [S5]
- The reference gateway `aga-demo-001` at <https://aga-mcp-gateway.attested-intelligence.workers.dev> signs its receipts and checkpoint with `Ed25519-SHA256-JCS` under the public key its `/health` endpoint publishes; the bundle envelope around them carries no signature of its own. [S6]
- attestedintelligence.com serves two sample bundles signed with `Ed25519-SHA256-JCS` under keys that are not the reference gateway's key: a static one at `/api/demo-bundle` and `/sample-bundle.json` that names the gateway `aga-demo-001`, and a recorded `aga-proxy` run on `/boundary`. [S7]
- aga-governance signs receipts with Ed25519 only (`Ed25519-SHA256-JCS`). [S8]
- VerifyBundle signs each record in the browser with a new ML-DSA-65 and Ed25519 key pair under the profile `ML-DSA-65+Ed25519-SHA256-JCS`, in its own record format (`vb-seal/1`); its source is not public, so this line rests on its home page and its published sample record. [S9]
- VerifyBundle's time service signs each time attestation with one Ed25519 key, `vb-time-1`, published at <https://verifybundle.com/.well-known/verifybundle-time-keys.json>, over the time and a commitment to the sealed content; the attestation is the service's own assertion, not an accredited time-stamp. [S10]
- Within what S1 covers, and by the company's own count, the emitters that sign with a classical algorithm alone, with no post-quantum signature beside it, are both commands of aga-mcp-server, its library when called with `Ed25519-SHA256-JCS`, the reference gateway, the website's sample bundles, aga-governance and VerifyBundle's time service. [S11]

### What each verifier accepts

- aga-verify implements `Ed25519-SHA256-JCS` and, on Node.js 24.6.0 or later, `ML-DSA-65+Ed25519-SHA256-JCS`: it verifies a bundle of either profile under its pinned key, reports a bundle as unsupported, with exit code 3, when its `algorithm` and `schema_version` are both present and well-formed and it does not implement one or both of them, unless the bundle's text breaks a reading rule of [`VERIFICATION_RULE.md`](VERIFICATION_RULE.md) section 4 or a pin given for a profile it implements is not a key of that profile, and fails a bundle whose `algorithm` or `schema_version` is malformed or absent. [S12]
- The verifier in aga-governance accepts only `Ed25519-SHA256-JCS`, for the bundle and for each receipt. [S13]
- This repository's JavaScript and Go reference verifiers in `aga-receipt-spec/verify`, and the Go verifier in `aga-receipt-spec/verify/v2`, implement the composite profile (the JavaScript one on Node.js 24.6.0 or later, whose `node:crypto` provides ML-DSA), and the Python reference verifier in `aga-receipt-spec/verify` reports a bundle under that profile as unsupported, with exit code 3. [S14]
- The library of aga-mcp-server, and `aga-proxy verify` through it, report a bundle as unsupported, not as failed, when its `algorithm` and `schema_version` are both present and well-formed and they do not implement one or both of them, unless the bundle's text breaks a reading rule of [`VERIFICATION_RULE.md`](VERIFICATION_RULE.md) section 4 or a pin given for a profile they implement is not a key of that profile, and fail a bundle whose `algorithm` or `schema_version` is malformed or absent; `aga-proxy verify` exits with code 3 on an unsupported bundle. [S22]

### Signatures others make on what the company ships

- npm's registry signs the tarballs of the current npm releases of aga-mcp-server and aga-verify with the ECDSA P-256 key `SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U`, and each of those signatures verifies. [S15]
- The current npm releases of aga-mcp-server and aga-verify each carry two npm attestations, SLSA provenance signed with the ECDSA P-256 key of a Sigstore certificate and npm's publish attestation signed with the registry key of S15. [S16]
- Both files of the current release of aga-governance carry PyPI attestations signed with the ECDSA P-256 keys of Sigstore certificates. [S17]
- The two time-stamp authorities of anchor 0001 signed its tokens with ECDSA P-384 (FreeTSA) and RSA 4096 (DigiCert), the keys of the signing certificates the tokens carry. [S19]

### What has changed

- On 2026-12-04 (UTC) the company anchored a statement naming the SHA-512 and the RFC 9162 root of a private manifest that, by the statement's own description, lists its records, vectors, fixtures, release archives and published verifiers (`anchors/0001`): both RFC 3161 tokens verify against the roots the authorities publish, and the three OpenTimestamps proofs are attested in Bitcoin blocks 978713 and 978715. [S20]

### Anchoring records you hold

- [`ANCHOR-YOUR-RECORDS.md`](ANCHOR-YOUR-RECORDS.md) shows how to anchor records you hold so that they keep third-party time evidence if a signature algorithm they rely on is later broken, and this repository's `anchoring` workflow is scheduled to run its steps on a sample record every week. [S21]

### Intended work (not released)

- Checkpoints gain the previous checkpoint's digest and a sequence number under a new value of the bundle's `schema_version`; today aga-mcp-server writes `2.0` and the reference gateway `1.0`, aga-verify and the library of aga-mcp-server implement `1.0` and `2.0` and treat any other well-formed value as S12 and S22 say, and aga-governance does not read the member and fails a checkpoint with any member beyond `algorithm`, `gateway_id`, `generated_at`, `head_leaf_hash`, `leaf_count`, `merkle_root` and `signature`. [S24]
- `aga-proxy` gains a command that attaches an RFC 3161 token and an OpenTimestamps proof to a checkpoint, with no default authority; today aga-mcp-server contains no RFC 3161 or OpenTimestamps code. [S25]
- Key transition statements, each signed by an identity's old and new keys and anchored the same day, are planned, and until the company has an offline root identity such a statement cannot protect an identity whose old key was stolen or forged before the statement was anchored; today the company has published none. [S26]

<!-- statement:end -->

---

Attested Intelligence Holdings LLC
