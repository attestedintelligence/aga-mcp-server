# Cryptography: what is signed, what verification proves, and what it does not

This page describes the code in this repository: aga-mcp-server 4.0.0 and aga-verify 3.0.0, the first releases that apply `VERIFICATION_RULE.md`, and the reference verifiers. Until those two are published, npm's `latest` is 3.6.7 and 2.2.3, which predate the rule, and the commands below that name 4.0.0 or 3.0.0 do not work; `SECURITY.md` says what changed. Each statement names the file or command that shows it. Where this page and the code disagree, the code is what runs; please report the difference (see `SECURITY.md`).

## What is signed

A **receipt** records one decision on one tool call. Its signature covers the canonical JSON of the receipt's other fourteen fields: `receipt_id`, `receipt_version`, `algorithm`, `timestamp`, `request_id`, `method`, `tool_name`, `decision`, `reason`, `policy_reference`, `arguments_hash`, `previous_receipt_hash`, `gateway_id` and `public_key`. The `signature` member is not part of what it signs. See `buildReceipt` in `src/sep/receipt.ts`.

A **checkpoint** closes a set of receipts. Its signature covers the canonical JSON of `algorithm`, `gateway_id`, `generated_at`, `head_leaf_hash`, `leaf_count` and `merkle_root`. See `buildCheckpoint` in `src/sep/checkpoint.ts`.

**Canonical JSON** here means keys sorted lexicographically, no insignificant whitespace, and strings, numbers, booleans and null serialized as JavaScript serializes them, encoded as UTF-8. See `src/sep/canonical.ts` and the reference implementation in `aga-receipt-spec/verify/verify-sep.mjs`.

The signature is computed over those UTF-8 bytes themselves. The suite names end in `SHA256-JCS` because receipts, tree nodes, tool arguments and policies are hashed with SHA-256 and serialized as canonical JSON, not because the signature input is pre-hashed. Ed25519 signs the message directly (`signerFromSeed` in `src/sep/crypto.ts` calls Node.js `sign(null, message, key)`), and ML-DSA-65 signs it through its external interface (`signHybridBytes` in `src/sep/hybrid.ts`).

**Commitments are SHA-256.** A receipt's `arguments_hash` is the SHA-256 of the canonical JSON of the tool arguments (`argumentsHash` in `src/sep/receipt.ts`). Each receipt's `previous_receipt_hash` links it to the one before. The checkpoint's `merkle_root` is the root of a SHA-256 tree whose leaves are the full receipts, signatures included (`leafHash` in `src/sep/receipt.ts`, `src/sep/merkle.ts`). `aga-receipt-spec/CANONICAL_CONSTRUCTION_v2.md` defines the tree.

## Who or what signs it

| Signer | Profile | Shown by |
|---|---|---|
| `aga-proxy` (the `bin` entry `dist/proxy/index.js`) | `Ed25519-SHA256-JCS` | `src/proxy/server.ts` builds its `SepGateway` from `resolveGatewaySigner`, which returns the Ed25519 signer of `src/sep/crypto.ts` |
| `aga-mcp-server` (the `bin` entry `dist/index.js`) | `Ed25519-SHA256-JCS` | `src/server.ts` builds its `SepGateway` from the same resolver |
| The library, when a caller asks for it | `ML-DSA-65+Ed25519-SHA256-JCS` | `signHybrid`, `signHybridBytes`, `hybridSignerFromSeeds` and `generateHybridSigner` are exported from `src/sep/index.ts`; neither shipped command calls them |

The signing key comes from `AGA_GATEWAY_KEY` (a 64-hex Ed25519 seed) or the file named by `AGA_GATEWAY_KEY_FILE`; without either, each start signs with a new key and warns on stderr that it is ephemeral (`resolveGatewaySigner` in `src/sep/gateway-key.ts`). `aga-proxy` generates that key; `aga-mcp-server` uses the Ed25519 portal key it generates at the same start (`src/server.ts`, `fallbackSeed`). The key's holder is whoever controls that environment or file. Nothing in a receipt binds the key to a person or an organization.

So the two shipped commands sign with classical Ed25519 only. The composite profile is verify-only in the shipped commands: `aga-proxy verify` accepts it, and only the library signs with it.

## The composite profile

`VERIFICATION_RULE.md` calls this profile suite S2 and its class hybrid, and every verifier that applies the rule prints `suite class: hybrid` for it. It is not called post-quantum: its security rests on both halves, as below.

`ML-DSA-65+Ed25519-SHA256-JCS` is made by this company. It is not a published standard and does not follow or interoperate with RFC 10073, which standardizes a labelled, pre-hashed combiner for composite ML-DSA in X.509 certificates. Its definition is in `src/sep/hybrid.ts` and `aga-receipt-spec/CANONICAL_CONSTRUCTION_v2.md`:

- The public key and the signature are each `len32(a) || a || len32(b) || b`, with the ML-DSA-65 part first and 4-byte big-endian lengths. Decoding rejects a short buffer, an overrunning length and trailing bytes (`encodeComposite`, `decodeComposite`).
- Both halves sign the same message bytes. ML-DSA-65 (FIPS 204) uses its external interface with an empty context and deterministic signing, not hedged: no added randomness (`{ extraEntropy: false }`). Ed25519 (RFC 8032) signs the same bytes. Ed25519 verification uses the cofactorless equation, through `node:crypto` (`@noble/ed25519` signs only), and rejects small-order keys.
- A signature is accepted only when both halves verify (`verifyHybridBytes`).

What this adds: a forger must forge both halves, so a composite signature stays unforgeable while at least one of ML-DSA-65 and Ed25519 holds and neither key is used anywhere else.

What it does not add:

- It is not strongly unforgeable once one component is broken. An attacker who can forge that component can pair a new half with the existing valid half of the other.
- Neither half carries a label naming the composite or the other half. Each half is, on its own, a valid ordinary signature over the same bytes under its own key. A component key used in any other system lets signatures move between the two. **A component key must never be used anywhere else.**
- Deterministic signing means the same key and message always give the same ML-DSA-65 signature. It gives no protection against fault or side-channel attacks on the signing machine beyond what the implementation (`@noble/post-quantum`) provides.

## What is verified, and what each verifier does

Every verifier in the table but the Python one applies `VERIFICATION_RULE.md` (version 2). First, in this order: a malformed suite identifier, an absent or malformed `schema_version`, or, when the verifier implements the bundle's suite, a pin that is not a well-formed key of that suite is FAILED, for policy if the pin is a well-formed key of the other suite and as malformed otherwise; a well-formed suite or format version the verifier does not implement is UNSUPPORTED_PROFILE; a suite outside the relying party's allow-list is FAILED for policy. Then it checks each receipt's signature, the hash chain and ordering, the Merkle tree, recomputed, and the one-to-one match of leaves to receipts, the checkpoint's signature and fields, and, when it was given an expected key, that every signature was made by that key. `aga-receipt-spec/CANONICAL_CONSTRUCTION_v2.md`, section 6, defines those checks and says what a pass proves.

On a command line the exit code says which verdict: 0 VERIFIED and nothing else, 1 FAILED, 2 a usage error (a help or version request given with a bundle included), 3 UNSUPPORTED_PROFILE, 4 FAILED for policy (`VERIFICATION_RULE.md`, section 6). Each verifier that applies the rule also prints the suite class and whether the key was pinned (`key trust: pinned` only when the bundle verified under the expected key).

| Verifier | Profiles it implements | Command |
|---|---|---|
| `aga-proxy verify` (in aga-mcp-server 4.0.0) | both | `npx -p @attested-intelligence/aga-mcp-server@4.0.0 aga-proxy verify bundle.json --pin <expected key hex>` |
| `@attested-intelligence/aga-verify` 3.0.0 | both; the composite on Node.js 24.6.0 or later, whose `node:crypto` provides ML-DSA, and UNSUPPORTED_PROFILE on an earlier Node.js | `npx -y @attested-intelligence/aga-verify@3.0.0 bundle.json --pubkey <expected key hex>` |
| JavaScript reference | both; the composite on Node.js 24.6.0 or later, and UNSUPPORTED_PROFILE on an earlier Node.js | `node aga-receipt-spec/verify/verify-sep.mjs bundle.json --pubkey <expected key hex>` |
| Go reference | both; the composite through the standard library's `crypto/mldsa`, so it needs Go 1.27 or later | `go run verify.go bundle.json --pubkey <expected key hex>`, in `aga-receipt-spec/verify/` |
| Go reference, v2 | both; the composite through CIRCL, so the two Go verifiers share no ML-DSA code | `go run . bundle.json --pubkey <expected key hex>`, in `aga-receipt-spec/verify/v2/` (its own module) |
| Python reference | `Ed25519-SHA256-JCS`; reports a composite bundle as UNSUPPORTED_PROFILE (exit 3). It is not yet held to the rule (`VERIFICATION_RULE.md`, section 8) | `python3 verify.py bundle.json --pubkey <expected key hex>`, in `aga-receipt-spec/verify/` |

## Keys and trust roots a check needs

- **The expected public key, obtained independently of the bundle.** A key read from the bundle under test proves only that the bundle is consistent with itself. The key must come by a channel the reviewer trusts. See `DEPLOYMENT.md`, section 3, "Key custody and verification".
- **Nothing else for the signatures.** No certificate authority, network access or company service is involved; the verifiers run offline (`README.md`, "Verify a retained record").
- **For time evidence on the company's own releases**, the roots of the time-stamp authorities and, for OpenTimestamps, Bitcoin's chain (`anchors/README.md`).

## What verification proves, and what it does not

Each row follows from the checks in `aga-receipt-spec/CANONICAL_CONSTRUCTION_v2.md`, section 6, which also states what a pass proves.

| Property | What a VERIFIED result with a pinned key establishes | What it does not establish |
|---|---|---|
| Authenticity | Each receipt and the checkpoint were signed by a holder of the pinned key. | Who that holder is, or that the key was not copied. |
| Integrity | The receipts present are unaltered since they were signed, appear in the order their hash chain records, and are exactly the set the checkpoint commits to. | That an earlier or different signed export does not also exist; that every action was recorded (non-omission). |
| Authorization | The receipt states a decision (PERMITTED or DENIED) and the reason the gateway gave. | That the decision was correct, or that a PERMITTED call executed, or executed only once. |
| Policy compliance | `policy_reference` is the policy value the gateway recorded and signed: for `aga-proxy`, the SHA-256 of its canonical policy JSON (`THREAT_BOUNDARY.md`, section 1). | That the decision followed that policy: the verifiers do not compare the value with any policy or re-evaluate a decision. That the policy was the right one, or that it is safe. The `aga-mcp-server` path signs an empty value. |
| Identity assurance | None beyond the key. | That a person or organization controls the key; that is for the reviewer to establish out of band. |
| Provenance | With a pin: the receipts were signed by a holder of that key. Without a pin: nothing about origin. An unpinned verification proves only that the bundle is consistent with itself, because anyone can re-sign altered receipts under a new key and the result still reads VERIFIED (`aga-proxy verify` says "integrity only; no independently expected signing key supplied"). | Build or runtime provenance of the gateway software (for the published package, see `REPRODUCIBILITY.md`). |
| Time assurance | None from the signatures: `timestamp` and `generated_at` are the signing machine's clock (`src/sep/bundle.ts`). | When a receipt was really made. Third-party time evidence exists today only for the company's own releases and records, through `anchors/`, not for receipts a gateway signs. |

Verification also does not survive the break of the algorithm that signed: an Ed25519 signature offers no protection against a quantum computer able to break Ed25519, and the shipped commands sign with nothing else today.

## How an independent party reproduces it

1. Obtain the verifier and the expected key separately, while online: `npm view @attested-intelligence/aga-verify@3.0.0 dist.integrity`, then `REVIEWER_GUIDE.md`, section 1, "Check provenance for the exact package version".
2. Run two verifiers written in different languages on the same bundle with the same pin, and compare: the JavaScript reference and the Go reference above.
3. Recompute by hand if needed: canonicalize each receipt without `signature`, check its Ed25519 signature with any RFC 8032 implementation, hash each full receipt with SHA-256 for the leaves, and rebuild the tree as `aga-receipt-spec/CANONICAL_CONSTRUCTION_v2.md` defines.
4. For the company's releases, check the anchors: `openssl ts -verify` as in `anchors/README.md`.

## Accountability and review

Attested Intelligence wrote and maintains this construction, its implementations and this page, and answers for them; vulnerability reports go to the channels in `SECURITY.md`. No outside party has reviewed the construction or its implementations. The cross-language agreement and the conformance corpus in this repository are the company's own tests, not an independent review.
