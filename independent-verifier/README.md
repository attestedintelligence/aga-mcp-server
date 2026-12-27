# aga-verify

AGA (Attested Governance Artifacts) is a format for signed records of the decisions taken on an AI agent's tool calls. The records are exported as one JSON file, a bundle. `aga-verify` is a command that checks a bundle offline.

It is one source file, `verify.ts`. It uses only what Node.js contains, has no dependencies, and imports nothing from the program that writes bundles.

## Install and run

```sh
npm install @attested-intelligence/aga-verify
npx @attested-intelligence/aga-verify bundle.json --pubkey <key>
```

The package asks for Node.js 18 or later; its tests run on 22, 24 and 26. Installing needs a network, checking does not. In the folder of the install `npx` starts the installed copy; elsewhere it may have to fetch the package first. Without `npx`, the program is `node node_modules/@attested-intelligence/aga-verify/dist/aga-verify.mjs`.

To check the sample bundle inside the package:

```sh
npx @attested-intelligence/aga-verify --sample --pubkey ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c
```

After a line with its name and version, it prints:

```text
  PASS  structural
  PASS  proof_shape
  PASS  one_suite
  PASS  receipt_signatures
  PASS  chain_and_ordering
  PASS  merkle_and_bijection
  PASS  signed_checkpoint
  PASS  envelope_consistency
  PASS  gateway_key_match

OVERALL: VERIFIED (provenance verified)
suite class: classical; key trust: pinned; time evidence: signer clock; continuity: not applicable
```

A check that does not hold is printed as `FAIL`, and the reasons follow under `Errors:`.

## The key you expect

`--pubkey` takes the signer's full public key in lowercase hex. Get it from the signer by another channel, never from the bundle. If the bundle carries another key, or yours is malformed, the result is never VERIFIED.

Without `--pubkey`, the best result is `VERIFIED (integrity only; no --pubkey given)`. The bundle then agrees with the key inside it, and anyone can make such a bundle with a key of their own.

The sample is signed with a test key whose secret is public.

## Options and exit codes

A bundle names its signature suite: `Ed25519-SHA256-JCS`, or the hybrid `ML-DSA-65+Ed25519-SHA256-JCS`, which this command checks only on Node.js 24.6.0 or later. `--allow` says which you accept: `legacy-ok`, the default, means both, `hybrid-only` means the second, and suite names joined by commas mean those.

Put a path you do not control after `--`, so that it cannot be read as an option: `node node_modules/@attested-intelligence/aga-verify/dist/aga-verify.mjs --pubkey <key> -- <path>`.

| Exit | Meaning |
|---|---|
| 0 | VERIFIED, with or without `--pubkey`; also `--help` or `--version` given alone |
| 1 | FAILED, also for a file that cannot be read and a malformed key |
| 2 | The command line is wrong; no bundle was checked |
| 3 | UNSUPPORTED_PROFILE: this version, or this Node.js, cannot check the bundle's suite or format version. It says nothing about the bundle |
| 4 | FAILED for policy: the suite is not in `--allow`, or your key belongs to the other suite |

## What it checks

[`SPEC.md`](https://github.com/attestedintelligence/aga-mcp-server/blob/main/SPEC.md), section 4, defines every check. Older texts, and the program's own help, may call it `VERIFICATION_RULE.md`.

A VERIFIED bundle does not show that every call was recorded, or that a permitted call ran. [`LIMITS.md`](https://github.com/attestedintelligence/aga-mcp-server/blob/main/LIMITS.md) says what else it leaves open.

## The runtime's own verifier

The runtime, `@attested-intelligence/aga-mcp-server`, writes bundles and also checks them: `aga-proxy verify bundle.json --pin <key>`. The repository's CI holds both to `SPEC.md` with the same [test vectors](https://github.com/attestedintelligence/aga-mcp-server/blob/main/fixtures/README.md). They differ in this:

- aga-verify only checks, and has no dependencies. The runtime also signs, and has dependencies.
- For ML-DSA-65, one of the two signatures of the hybrid suite, aga-verify uses Node.js. The runtime uses the library `@noble/post-quantum`, so it checks that suite on an older Node.js too.
- The key option is `--pubkey` here and `--pin` there, and the output is laid out differently.

Both are the work of one author, and parts of the code are the same. That they agree is not a second opinion.

## Report a weakness

Report it privately, not in an issue:

- on GitHub, with [Report a vulnerability](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/new);
- by e-mail to [admin@attestedintelligence.com](mailto:admin@attestedintelligence.com), with the subject `[SECURITY] AGA Vulnerability Report`.

[`SECURITY.md`](https://github.com/attestedintelligence/aga-mcp-server/blob/main/SECURITY.md) is the full policy. Any other fault goes to the [issues](https://github.com/attestedintelligence/aga-mcp-server/issues).

## Source

The source is in [`independent-verifier/`](https://github.com/attestedintelligence/aga-mcp-server/tree/main/independent-verifier). In a clone, `npm ci` and `npm test` there run its tests, and `npm run build` makes `dist/aga-verify.mjs`, the file that runs as the command. [`docs/CHECK-A-RELEASE.md`](https://github.com/attestedintelligence/aga-mcp-server/blob/main/docs/CHECK-A-RELEASE.md) shows how to check that a published package came from this source.

MIT licence, copyright Attested Intelligence Holdings LLC.
