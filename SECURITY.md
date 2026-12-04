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

AGA relies on Ed25519 signatures, ML-DSA-65 (FIPS 204) signatures in the composite suite ML-DSA-65+Ed25519-SHA256-JCS, SHA-256 hashing, BLAKE2b-256 fingerprinting, and Merkle tree commitments. If you identify a weakness in how these primitives are applied (not the primitives themselves), that is a valid report.

Key areas of concern:

- Sealed hash computation correctness
- Receipt chain integrity (hash linking)
- Merkle checkpoint verification
- Signing-key handling and separation between the gateway, agent and upstream
- Evidence Bundle tamper detection (a bundle does not prove non-omission; see `KNOWN_LIMITATIONS.md`)
- A verifier that departs from `VERIFICATION_RULE.md`, or two verifiers in this repository that reach different verdicts on the same bundle and pin

### Verifier versions and the verification rule

[`VERIFICATION_RULE.md`](https://github.com/attestedintelligence/aga-mcp-server/blob/main/VERIFICATION_RULE.md) defines how a verifier decides: the order of its checks, the two suites (Ed25519-SHA256-JCS and ML-DSA-65+Ed25519-SHA256-JCS), what a pin is, and the exit codes. The first versions that apply it are not published yet (checked 2026-12-04):

- `@attested-intelligence/aga-mcp-server`: the first release after 3.6.7. The latest published version is 3.6.6; 3.6.7 is prepared and does not apply the rule.
- `@attested-intelligence/aga-verify`: the first release after 2.2.3, the latest published version.
- The reference verifiers in `aga-receipt-spec/verify/`, from the commit on this repository's main branch that brings the rule's implementation: `verify-sep.mjs`, `verify.go` (which needs Go 1.27 or later to build) and `v2/verify-v2.go`.

aga-verify and `verify-sep.mjs` verify ML-DSA-65 through `node:crypto`, which has it from Node.js 24.6.0. On an older Node.js they return UNSUPPORTED_PROFILE (exit 3) for an otherwise well-formed bundle in the post-quantum suite, and never VERIFIED for any such bundle. Earlier versions do not apply the rule; [`fixtures/negative/FIRST-RUN.md`](https://github.com/attestedintelligence/aga-mcp-server/blob/main/fixtures/negative/FIRST-RUN.md) records how each verifier in this repository differed from it before the change.

### Disclosure

We follow coordinated disclosure. Please do not publicly disclose vulnerabilities until we have released a fix or 90 days have elapsed, whichever comes first.

We do not currently operate a bug bounty program.

---

Attested Intelligence Holdings LLC
