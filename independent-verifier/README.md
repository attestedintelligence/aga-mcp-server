# AGA Offline Verifier (`@attested-intelligence/aga-verify`)

Standalone, producer-independent verification of canonical **AGA SEP Evidence Bundles**:
it runs without contacting the producer. The verifier is company-authored, so audit it
yourself: one source file, **zero AGA imports and zero third-party dependencies**, only
Node's built-in `crypto` (Ed25519 + SHA-256, and ML-DSA-65 from the first release after 2.2.3). The trust chain ends at the Node runtime,
this package's one auditable source file, and the gateway public key you pin.

## Why this exists

AGA claims its Evidence Bundles are tamper-evident and offline-verifiable. This tool
makes that claim checkable by **anyone**: the complete verification is implemented from
scratch in one auditable file with zero AGA imports and zero npm dependencies, and it
runs against a bundle you provide, offline.

## Quickstart

```bash
# grab the signed sample bundle from the public site, then verify its integrity offline:
curl -sO https://attestedintelligence.com/sample-bundle.json
npx @attested-intelligence/aga-verify@2.2.3 sample-bundle.json

# integrity + PROVENANCE: pin a key you trust, obtained out of band. For this sample, that is
# the sample-bundle signing key printed on attestedintelligence.com/verify, a published fixture
# that no gateway holds (the live demo gateway's key will not match it). For your own bundles,
# pin your gateway's key:
npx @attested-intelligence/aga-verify@2.2.3 sample-bundle.json --pubkey <64-hex-key>

# or verify the example shipped inside this package (labeled as the packaged sample):
npx @attested-intelligence/aga-verify@2.2.3 --sample \
  --pubkey ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c
```

Exit codes in 2.2.3: `0` on `VERIFIED`; `1` on `FAILED` (including an unreadable file, and
v2/post-quantum bundles, which 2.2.3 does not implement and reports as FAILED);
`2` on usage error, including a missing, malformed or repeated `--pubkey`, unknown flags or ambiguous input. `--version` prints the CLI version; `--help` prints the checks
and exit codes. Usable directly in CI.

From the first release after 2.2.3 (not yet published), the CLI applies
[`VERIFICATION_RULE.md`](https://github.com/attestedintelligence/aga-mcp-server/blob/main/VERIFICATION_RULE.md)
and takes `--allow` (`legacy-ok`, the default, accepts both suites; `post-quantum` accepts only
ML-DSA-65+Ed25519-SHA256-JCS; or comma-separated suite identifiers). Exit codes: `0` VERIFIED;
`1` FAILED, including an unreadable file, a file that is not strict UTF-8 JSON or repeats a member
name in any object, and a supplied `--pubkey` that is not a well-formed key of the bundle's suite;
`2` usage error: no bundle, a second bundle or `--sample` with a file, an unknown option (any other
argument that begins with `-`), an option given without its value or given twice, a malformed
`--allow`, or `--help`, `-h` or `--version` given with any other argument (alone, each prints and
exits `0`, so exit `0` after a bundle means VERIFIED and nothing else); `3` UNSUPPORTED_PROFILE, a
well-formed suite or format version it does not implement, including ML-DSA-65+Ed25519-SHA256-JCS
on a Node.js below 24.6.0, which lacks ML-DSA in `node:crypto`; `4` FAILED because the suite is
outside `--allow`, or because `--pubkey` is a well-formed key of the other suite. On Node.js 24.6.0 or later it verifies ML-DSA-65+Ed25519-SHA256-JCS, both
components; the post-quantum key to pin is the suite's full 3984-character composite key.

`--` ends the options. When a script passes a path it does not control, write
`aga-verify --pubkey <key> -- <path>`: without `--`, a path that is itself an option string such as
`--version` would be read as that option instead of as the bundle.

## What it verifies

Implements the canonical construction in
[`aga-receipt-spec/CANONICAL_CONSTRUCTION_v2.md`](https://attestedintelligence.com/spec) §6:

1. **Structural floor**: algorithm, well-formed (non-small-order) key, receipt/proof counts.
2. **Receipt signatures**: Ed25519 over the canonical receipt bytes, for every receipt.
3. **Chain + ordering**: each receipt links to the previous leaf, and timestamps are canonical and non-decreasing. Receipt and request ids are not ordering fields and are not checked.
4. **Merkle + bijection**: every leaf is **recomputed from receipt content**, walked to one root, and the proof set is the complete contiguous `0..N-1`.
5. **Signed checkpoint (mandatory)**: a gateway-signed checkpoint binds the root, the receipt count, and the chain head, so adding/dropping/reordering receipts fails.
6. **Envelope consistency**: the envelope's `gateway_id`, `generated_at` and `merkle_root`, and each receipt's `public_key` and `gateway_id`, match the signed content. `bundle_id`, `schema_version`, the envelope copy of `policy_reference` and `offline_capable` are unsigned and unchecked; read the signed per-receipt `policy_reference` instead.
7. **Provenance (only with `--pubkey`)**: the bundle key equals the key you pinned.

From the first release after 2.2.3, the checks above run under the rule: step 1 accepts either
suite with a key well-formed for it, signatures in the composite suite verify both components, and
every receipt and the checkpoint must name the envelope's suite and every Merkle proof carry exactly
its five members. Before them the verifier refuses a malformed suite identifier or
`schema_version` (FAILED), a suite or format version it does not implement (UNSUPPORTED_PROFILE)
and a suite outside `--allow` or a `--pubkey` of the other suite (FAILED for policy).

Verification runs offline. Downloading or installing the package with npm requires a network connection.

## What a PASS proves, and what it does not

A passing result validates signatures on the **present** receipts under the recorded key,
checks their chain and Merkle inclusion, and verifies the signed checkpoint. With a valid
`--pubkey`, it also checks that the recorded key matches your expected issuer key. That
key identifies a gateway only to the extent that you established the key association
independently. The result detects changes to the checkpoint-bound receipt set. In 2.2.3 a field name repeated anywhere in the file (in a
receipt, the checkpoint or the envelope) still verifies: the verifier reads the last copy, so read
values from its parsed output, not from the raw file (known issue 5 in the repository README and on
<https://attestedintelligence.com/security>). From the first release after 2.2.3 such a file is FAILED. An earlier genuine export presented as the current one
also verifies: the verifier has no freshness input.

A PASS does **not** prove **non-omission**: it cannot establish that the signer recorded
*every* action it took. Completeness is bounded by the tamper-evidence of the interception
point, which is outside the bundle. Without `--pubkey`, a PASS proves integrity and
self-consistency under the bundle's own key, **not** provenance.

## What you have to trust

`npm ls` shows **zero runtime dependencies**. The verifier is one source file
(`verify.ts`, bundled to `dist/aga-verify.mjs`) using only `node:crypto`. No AGA library
imports, no third-party packages, no network for verification. What remains is exactly
what you can check yourself: this file (read it), the Node runtime, and the key you pin.

## From source

```bash
npm install        # devDeps only (esbuild, vitest, tsx), zero runtime deps
npm test           # vitest: genuine VERIFIES + every tamper/truncation/wrong-key FAILS
npm run build      # bundles verify.ts -> dist/aga-verify.mjs (esbuild)
node dist/aga-verify.mjs example-bundle.json --pubkey <key>
```

---
Attested Intelligence Holdings LLC · MIT. Implements the canonical AGA SEP Evidence Bundle verification (`aga-receipt-spec` v2).
