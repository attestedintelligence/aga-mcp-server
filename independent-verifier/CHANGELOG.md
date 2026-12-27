# Changelog

All notable changes to `@attested-intelligence/aga-verify` are recorded here, newest first. This package follows [Semantic Versioning](https://semver.org). Any change that can flip a verification verdict is called out explicitly, first.

## Unreleased

- The package no longer carries `SECURITY.md`: its README says how to report a weakness, and names `SPEC.md`, the specification that replaces `VERIFICATION_RULE.md`. No verdict or exit code changes.

## 3.0.0 (released 2026-12-08)

Applies `VERIFICATION_RULE.md` and verifies the hybrid suite. Verdict changes, all toward FAILED or
UNSUPPORTED_PROFILE except the first:

- `ML-DSA-65+Ed25519-SHA256-JCS` bundles are verified through `node:crypto` on Node.js 24.6.0 or later, still
  with zero dependencies (they were FAILED). Where `node:crypto` has no ML-DSA, such a bundle is
  UNSUPPORTED_PROFILE, exit 3, naming that version.
- A member name repeated in any object is FAILED (it verified, reading the last copy).
- A string or member name holding an unpaired surrogate escape (a lone `\ud800` to `\udfff`) is FAILED wherever it
  appears (it was FAILED only inside a signed object; elsewhere, such as an added envelope member, it verified).
- A missing or malformed `schema_version`, a receipt whose suite differs from the envelope's, and a Merkle
  proof without exactly its five members (`directions` included) are FAILED.
- A well-formed suite or format version this verifier does not implement is UNSUPPORTED_PROFILE, exit 3 (an
  unregistered suite was FAILED).
- A malformed `--pubkey` is judged against the bundle's suite after the bundle is read and is FAILED, exit 1
  (it was a usage error, exit 2, before reading, which left an S2 key impossible to pin). It never downgrades
  to an integrity-only check.
- `--allow legacy-ok|hybrid-only|<suites>` sets the accepted suites (default `legacy-ok`, both); a suite
  outside it is FAILED with reason policy, exit 4.
- Results also report suite class, key trust, time evidence and continuity.
- Each Merkle proof must be the canonical tree's proof for its index (odd nodes promoted, never duplicated), and
  the root that tree's root. A checkpoint signed over a padded tree, a tree with leaves outside the bundle, a
  duplicated odd node or reversed children verified before.
- Every signed member has one type: in a receipt, `receipt_version` "1.0", `decision` PERMITTED or DENIED,
  `request_id` a string, a safe integer or null, `arguments_hash` and `previous_receipt_hash` 64 lowercase hex
  characters or empty, the rest strings; in the checkpoint, `head_leaf_hash` and `merkle_root` 64 lowercase hex
  characters, `leaf_count` a safe integer, `generated_at` a timestamp of the receipts' form, the rest strings.
  An object or array as a member's value is FAILED. A first receipt's `previous_receipt_hash` of null, false or
  0 is FAILED (it read as empty).
- The envelope has its twelve required members and may have `roughtime_attestations` (an array) and
  `batch_metadata` and `identity_metadata` (each an object or null), as the Python emitter writes them; any
  other member is FAILED.
- A `--pubkey` that is a well-formed key of the other suite is FAILED with reason policy, exit 4, when the
  verifier implements the bundle's suite. In 2.2.3 a
  well-formed S1 key given for an S2 bundle was FAILED, exit 1, and a composite key was a usage error, exit 2.
- An ML-DSA-65 key whose `t1` is all zero is refused as not well-formed, because a signature on any message can
  be computed from it. This refuses one evident encoding and is not a test of a key's strength; a pin is trusted
  because of where it was obtained (`VERIFICATION_RULE.md` section 5).
- Exit codes: `--help`, `-h` or `--version` with a bundle or any other argument is a usage error, exit 2; it
  printed and exited 0 whatever the bundle. Any other argument that begins with `-` (`-V`, `-hh`, a lone `-`) is
  an option, an unknown one is a usage error, no option value begins with `-`, and `--` ends the options, so a
  caller passing a path it does not control writes `-- <path>`.
- The suite class of ML-DSA-65+Ed25519-SHA256-JCS prints as `hybrid`, and its allow-list shorthand is
  `hybrid-only`; `--allow post-quantum` is a usage error, exit 2. (2.2.3 printed no suite class and had no `--allow`.)
- Output only: an unreadable bundle file prints the metadata line after its verdict, and bytes that are not
  UTF-8 print `FAIL  unambiguous_json` as well. `verifyEvidenceBundle` returns the step `unambiguous_json`
  (not an empty step list) for any text the rule's reading clause refuses, so the command line names it.
- A member name with an unpaired surrogate in an object passed to `verifySepBundle` already parsed is refused
  in canonicalization, as such a string value was; the text path already refused both.
- Output only: a number that is not a JS-safe integer in a signed receipt prints `FAIL  structural`, the check
  that refuses it, with the floor's message among the errors. It printed `FAIL  verifier_exception` alone, the line for any
  error thrown during the checks, because the safe-integer floor threw after the structural check and the
  steps recorded before it were dropped. Any other error thrown there still prints `FAIL  verifier_exception`.
- The library returns `issuerVerified` true only with VERIFIED; throws a TypeError unless the allow-list, new in
  3.0.0, is an array of strings; and reads a suite's class only from its own table, so a
  suite named `constructor` is UNSUPPORTED_PROFILE with class unknown.

## 2.2.3 · 2026-09-30

Malformed supplied expected keys now produce FAILED in the library API rather than an integrity-only VERIFIED result. This is an intentional verdict change for invalid trust inputs; the signed record construction is unchanged.

- A trailing `--pubkey`, repeated options, unknown options and ambiguous file/sample selection are usage errors, exit 2.
- Options consume their values, so a key before the bundle filename is handled correctly.
- Correct keys, well-formed wrong keys and deliberately absent keys preserve their existing verification semantics.
- Integrity-only output uses a semicolon in place of an em dash.
- Added bounded expected-key and CLI controls. Runtime gateway code is outside this package release.

## 2.2.2 · 2026-09-25

Documentation and version only; `dist/` and `verify.ts` are 2.2.1's, byte for byte.

- Adds `SECURITY.md` to the package: how to report a vulnerability privately (GitHub private vulnerability reporting
  or email).
- The README's provenance example says which key to pin: for the site's sample bundle, the published sample-bundle
  key (a fixture no gateway holds); for your own bundles, your gateway's key.

## 2.2.1 · 2026-09-23

Documentation only; no code change. `dist/aga-verify.mjs`, `verify.ts`, `README.md`, `example-bundle.json` and
`LICENSE` are byte-identical to 2.2.0. The CHANGELOG shipped inside the 2.2.0 package called 2.2.0 unreleased and
filed the malformed-pin guard under "Unreleased". Both shipped in 2.2.0 on 2026-08-29, and this file now says so.

## 2.2.0 · 2026-08-29

Published to npm on 2026-08-29 with SLSA provenance. The work was completed 2026-07-31; the malformed-pin guard
was added 2026-08-28.

- **Verification now fail-closed rejects integers outside ±2^53 in receipt/checkpoint numeric fields; bundles previously VERIFIED may now FAIL; this closes the cross-language verdict split.** JavaScript loses integer precision beyond `Number.MAX_SAFE_INTEGER`, so a bundle carrying e.g. `leaf_count > 2^53` could VERIFY here on bytes the Go and Python verifiers read as a different number. Every stack now rejects the same out-of-range bundles at the same floor.
- **A malformed `--pubkey` is now a hard usage error (exit 2), never a silent downgrade.** A key that
  is not exactly 64 lowercase hex previously fell through to `pinned = false`, skipping the
  `gateway_key_match` step entirely, so a truncated or mistyped key printed
  an integrity-only success message and exited 0, telling an operator who *did* pass a
  key that they had not. The reference verifier (`aga-receipt-spec/verify/verify-sep.mjs`) has always
  refused this; the guard had never propagated here, the file that becomes this package.
  `REVIEWER_GUIDE.md`'s claim that "a malformed `--pubkey` is a hard error, not a silent downgrade"
  was false for the shipped tool and is now true. Regression-tested in both directions.
- CLI entry guard: the CLI now runs only when this module itself is the executed entry script; resolved `process.argv[1]` must equal the module's own file path (realpath-resolved, so npm `.bin` symlinks still match; case-folded on Windows). The previous check ran the CLI whenever the entry script's path merely contained the substring `verify`, so importing the library from such a path hijacked stdout and called `process.exit()`. Regression-tested in both directions.
- Internal: `node:` builtin imports are now static, removing the module's only top-level awaits.

## 2.1.1 and earlier

See `git log -- independent-verifier/` in the repository.
