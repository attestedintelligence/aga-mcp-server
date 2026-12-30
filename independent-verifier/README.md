# aga-verify

Checks signed records of what an AI agent was allowed to do, offline.

A program that uses AGA (Attested Governance Artifacts) signs a receipt for each tool call it permits or denies, and exports the receipts as one JSON file, a bundle. `aga-verify` checks such a file. It is one source file, `verify.ts`, with no dependencies.

## Install and run

```sh
npm install @attested-intelligence/aga-verify
npx @attested-intelligence/aga-verify bundle.json --pubkey <key>
```

It needs Node.js 18 or later and is tested on 22, 24 and 26.

To try it on the sample bundle in the package:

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

A failed check is printed as `FAIL`, with the reasons under `Errors:`. The sample is signed with a test key that anyone can use.

## The key

`--pubkey` takes the signer's full public key in lowercase hex. Get it from the signer, never from the bundle. If the bundle carries another key, or yours is malformed, the result is never VERIFIED.

Without `--pubkey`, the best result is `VERIFIED (integrity only; no --pubkey given)`: the bundle agrees with the key inside it. Anyone can make such a bundle with a key of their own.

## Options and exit codes

`--allow` says which signature suites you accept. `legacy-ok`, the default, accepts both: `Ed25519-SHA256-JCS`, called classical, and `ML-DSA-65+Ed25519-SHA256-JCS`, called hybrid. The second adds a signature with ML-DSA-65, the post-quantum algorithm of FIPS 204, and can only be checked on Node.js 24.6.0 or later. `hybrid-only` accepts the second alone. You can also give suite names, joined by commas.

In a script, put a path you do not control after `--`, so that it cannot be read as an option: `node node_modules/@attested-intelligence/aga-verify/dist/aga-verify.mjs --pubkey <key> -- <path>`.

| Exit | Meaning |
|---|---|
| 0 | VERIFIED, with or without `--pubkey`; also `--help`, `-h` or `--version` given alone |
| 1 | FAILED, also for a file that cannot be read and a malformed key |
| 2 | The command line is wrong; no bundle was checked |
| 3 | UNSUPPORTED_PROFILE: this version, or this Node.js, cannot check the bundle's suite or format version. It says nothing about the bundle |
| 4 | FAILED for policy: the suite is not in `--allow`, or your key belongs to the other suite |

## What it checks

[`SPEC.md`](https://github.com/attestedintelligence/aga-mcp-server/blob/main/SPEC.md), section 4, defines every check. Older texts, and the program's own help, may call it `VERIFICATION_RULE.md`.

A VERIFIED bundle does not show that every call was recorded, or that a permitted call ran. [`LIMITS.md`](https://github.com/attestedintelligence/aga-mcp-server/blob/main/LIMITS.md) says what else it leaves open.

`@attested-intelligence/aga-mcp-server`, which writes bundles, can check them too: `aga-proxy verify bundle.json --pin <key>`. The same [test vectors](https://github.com/attestedintelligence/aga-mcp-server/blob/main/fixtures/README.md) hold both to `SPEC.md`. They have one author and share code, so one agreeing with the other is not independent confirmation.

## Report a problem

Report a vulnerability privately, [on GitHub](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/new) or by email to [admin@attestedintelligence.com](mailto:admin@attestedintelligence.com). [`SECURITY.md`](https://github.com/attestedintelligence/aga-mcp-server/blob/main/SECURITY.md) has the details. For anything else, open an [issue](https://github.com/attestedintelligence/aga-mcp-server/issues).

## Source

The source is in [`independent-verifier/`](https://github.com/attestedintelligence/aga-mcp-server/tree/main/independent-verifier). In a clone, run `npm ci`, `npm test` and `npm run build` there. [`docs/CHECK-A-RELEASE.md`](https://github.com/attestedintelligence/aga-mcp-server/blob/main/docs/CHECK-A-RELEASE.md) shows how to check that a published package came from this source.

MIT license, copyright Attested Intelligence Holdings LLC.
