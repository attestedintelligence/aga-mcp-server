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

AGA relies on Ed25519 signatures, SHA-256 hashing, BLAKE2b-256 fingerprinting, and Merkle tree commitments. If you identify a weakness in how these primitives are applied (not the primitives themselves), that is a valid report.

Key areas of concern:

- Sealed hash computation correctness
- Receipt chain integrity (hash linking)
- Merkle checkpoint verification
- Signing-key handling and separation between the gateway, agent and upstream
- Evidence Bundle tamper detection (a bundle does not prove non-omission; see `KNOWN_LIMITATIONS.md`)

### Disclosure

We follow coordinated disclosure. Please do not publicly disclose vulnerabilities until we have released a fix or 90 days have elapsed, whichever comes first.

We do not currently operate a bug bounty program.

## What signs what: statement of 2026-12-04

This statement says what each artifact the company publishes or operates signs with today, and what the work now under way changes. Each line ends with an identifier: [`CLAIMS.md`](CLAIMS.md) gives the command that proves that line, and `python3 scripts/check_claims.py` runs every command. A release that changes a line re-dates this statement.

<!-- statement:begin -->

### Signatures the company's software makes

- Both commands in aga-mcp-server 3.6.6, the `latest` release on npm, sign with Ed25519 only: the MCP server `aga-mcp-server` and the gateway `aga-proxy`, whose receipts and checkpoints carry the profile `Ed25519-SHA256-JCS`. [S1]
- The package also exports a composite profile, `ML-DSA-65+Ed25519-SHA256-JCS` (ML-DSA-65 and Ed25519 together), to code that imports `@attested-intelligence/aga-mcp-server/sep`, and `aga-proxy verify` accepts that profile, but neither command signs with it. [S2]
- The reference gateway `aga-demo-001` at <https://aga-mcp-gateway.attested-intelligence.workers.dev> signs its receipts, checkpoint and bundle with `Ed25519-SHA256-JCS` under the public key its `/health` endpoint publishes. [S3]
- aga-governance 0.3.2, the current release on PyPI, signs receipts with Ed25519 only (`Ed25519-SHA256-JCS`). [S4]
- VerifyBundle (<https://verifybundle.com>) signs each record in the browser with a new ML-DSA-65 and Ed25519 key pair, under the profile `ML-DSA-65+Ed25519-SHA256-JCS`. [S5]
- VerifyBundle's time service signs each time attestation with one Ed25519 key, `vb-time-1`, published at <https://verifybundle.com/.well-known/verifybundle-time-keys.json>; an attestation covers the sealed content's hash and is the service's own assertion, not an accredited time-stamp. [S6]
- The emitters that sign with a classical algorithm alone, with no post-quantum signature beside it, are therefore the MCP server and `aga-proxy` in aga-mcp-server 3.6.6, the reference gateway `aga-demo-001`, aga-governance 0.3.2 and VerifyBundle's time service. [S7]

### What each verifier accepts

- aga-verify 2.2.3, the `latest` release of the standalone verifier, accepts only `Ed25519-SHA256-JCS`: it verifies the reference gateway's bundle and rejects VerifyBundle's published sample record, which uses the composite profile. [S8]
- The verifier in aga-governance 0.3.2 accepts only `Ed25519-SHA256-JCS`. [S9]

### Signatures others make on what the company ships

- npm's registry signs the tarballs of aga-mcp-server 3.6.6 and aga-verify 2.2.3 with the ECDSA P-256 key `SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U`. [S10]
- aga-mcp-server 3.6.6 carries SLSA provenance signed under a Sigstore certificate with an ECDSA P-256 key, and aga-verify 2.2.3 carries no provenance attestation. [S11]
- Both files of aga-governance 0.3.2 carry PyPI attestations signed under Sigstore certificates with ECDSA P-256 keys. [S12]
- The TLS certificates of attestedintelligence.com and verifybundle.com use RSA 2048 keys, and the reference gateway's host uses an ECDSA P-256 key. [S13]
- The two time-stamp authorities of anchor 0001 sign with ECDSA P-384 (FreeTSA) and RSA 4096 (DigiCert). [S14]

### What the work under way changes

- On 2026-12-04 (UTC) the company anchored a statement naming the SHA-512 and the RFC 9162 root of a private manifest of its records, vectors, fixtures, release archives and published verifiers (`anchors/0001`): both of its RFC 3161 tokens verify, and its OpenTimestamps proofs are attested in Bitcoin blocks 978713 and 978715. [S15]
- Verifiers change before emitters: the aga-mcp-server library, aga-verify and the JavaScript and Go reference verifiers in this repository gain the composite profile and report a well-formed profile they do not implement as unsupported, not as failed, and until then the rejection in S8 stands. [S16]
- None of the emitters named in S7 changes its default signature before those verifiers are released, and today each signs as stated above. [S17]
- Checkpoints gain a link to the previous checkpoint, and `aga-proxy` gains a command that attaches an RFC 3161 token and an OpenTimestamps proof to a checkpoint; today a checkpoint from aga-mcp-server 3.6.6 or the reference gateway has exactly the fields `algorithm`, `gateway_id`, `generated_at`, `head_leaf_hash`, `leaf_count`, `merkle_root` and `signature`. [S18]

<!-- statement:end -->

To anchor records you hold, so that they keep third-party time evidence if a signature algorithm they rely on is later broken, follow [`ANCHOR-YOUR-RECORDS.md`](ANCHOR-YOUR-RECORDS.md).

---

Attested Intelligence Holdings LLC
