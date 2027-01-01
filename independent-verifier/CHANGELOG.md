# Changelog

The changes to `@attested-intelligence/aga-verify`, newest first. Versions follow [Semantic Versioning](https://semver.org).

## 3.0.1 (released 2027-01-09)

- **A verdict changes, toward FAILED.** An Ed25519 signature whose `R` is a point of small order is refused, alone and in the composite suite. Node.js 24 refuses it itself from 24.19.0 on, and Node.js 26 from 26.5.0; on other versions that can check its suite, such a bundle was VERIFIED. Only the holder of the signing key can make one, and it gives the key away.
- The note that follows a VERIFIED without `--pubkey`, and the help text, are reworded.
- The package no longer carries `SECURITY.md`: its README says how to report a weakness, and names `SPEC.md`, the specification that replaces `VERIFICATION_RULE.md`.

## 3.0.0 (released 2026-12-08)

The verifier now follows one written rule, `VERIFICATION_RULE.md` (now `SPEC.md`). Some bundles that 2.2.3 verified are now FAILED or UNSUPPORTED_PROFILE. The [full entry](https://github.com/attestedintelligence/aga-mcp-server/blob/8149781ade093bdf660e144479d4f4383d8d37e7/independent-verifier/CHANGELOG.md#300-released-2026-12-08) has the details.

### Security fixes

- A bundle that repeats a member name in any object is FAILED ([GHSA-v8gx-67h7-wgrc](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/GHSA-v8gx-67h7-wgrc)).
- The unsigned envelope, metadata and Merkle proofs must have exactly the members and types of the format ([GHSA-wq35-3p83-q33r](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/GHSA-wq35-3p83-q33r)).
- The type of every signed member is checked, and the envelope, the receipts and the checkpoint must name the same signature suite ([GHSA-v33q-mp2c-542m](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/GHSA-v33q-mp2c-542m)).
- Each Merkle proof, and the root, must be those of the one tree that the format defines ([GHSA-g38c-mpqv-4h33](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/GHSA-g38c-mpqv-4h33)).
- A bundle file that is not valid UTF-8 is FAILED ([GHSA-9mr2-f5wx-gxrv](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/GHSA-9mr2-f5wx-gxrv)).
- `--help`, `-h` or `--version` with a bundle or any other argument is a usage error, exit 2. It exited 0 whatever the bundle ([GHSA-jf58-jh72-p37c](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/GHSA-jf58-jh72-p37c)).

### Breaking changes

- A well-formed suite or `schema_version` that this verifier does not implement is UNSUPPORTED_PROFILE, exit 3. An unregistered suite was FAILED, and an unknown `schema_version` was VERIFIED.
- A missing or malformed `schema_version`, and an unpaired surrogate escape such as `\ud800` anywhere, are FAILED.
- A malformed `--pubkey` is FAILED, exit 1. It was a usage error, exit 2. A well-formed key of the other suite is FAILED with reason `policy`, exit 4.
- Any argument that begins with `-` is an option, and an unknown one is a usage error. Write `-- <path>` for a path that you do not control.
- In the library, `issuerVerified` is true only with a VERIFIED verdict.

### New

- Bundles in the suite `ML-DSA-65+Ed25519-SHA256-JCS` are verified on Node.js 24.6.0 or later. They were FAILED. On an older Node.js they are UNSUPPORTED_PROFILE. An ML-DSA-65 key whose `t1` is all zero is refused.
- `--allow legacy-ok|hybrid-only|<suites>` sets which suites are accepted. The default is both. A bundle in another suite is FAILED with reason `policy`, exit 4. In the library, an allow-list that is not an array of strings throws a TypeError.
- Results also give the suite class, the key trust, the time evidence and the continuity.
- The output names the check that failed in more cases, such as `unambiguous_json` for a file that is not UTF-8.

## 2.2.3 (released 2026-09-30)

- **Breaking:** the library gives FAILED for a malformed expected key. It ignored the key and could answer VERIFIED.
- A `--pubkey` without a value, a repeated or unknown option, and a file together with a sample are usage errors, exit 2.
- A key given before the name of the bundle is read correctly.

## 2.2.2 (released 2026-09-25)

Documentation only.

## 2.2.1 (released 2026-09-23)

Documentation only.

## 2.2.0 (released 2026-08-29)

- **Breaking:** an integer outside ±2^53 in a signed member is FAILED. JavaScript could verify a bundle that Go and Python read as another number.
- **Breaking:** a malformed `--pubkey` is an error, exit 2. It was ignored, and the result was VERIFIED without a check of the key.
- Importing the library no longer starts the command line when the path of the importing script contains `verify`.

Earlier versions are in the history of the repository.
