# Changelog

The changes to `@attested-intelligence/aga-mcp-server`, newest first. Versions follow [Semantic Versioning](https://semver.org).

## Unreleased

Documents were merged and renamed, and four messages name the new file. No signed format, verdict or exit code of a check changes.

- `aga-proxy stop` no longer ends with an error when the proxy, as it ends, removes its PID file first. When the system refuses the signal, it says so, keeps the PID file and exits 1; until now it removed the file and exited 0. `aga-proxy status` reports such a proxy as running.
- `aga-mcp-server` uses version 2 of the MCP TypeScript SDK (`@modelcontextprotocol/server`). The web server that version 1 brings, and this program never started, is gone. A client gets the same tools and arguments under the same protocol versions, 2024-10-07 to 2025-11-25. What it can notice:
  - A call of an unknown tool is answered with JSON-RPC error -32602, where it was a result with `isError`. A wrong argument still gives such a result, with another wording.
  - The arguments are described in JSON Schema 2020-12, where it was draft-07, and a tool's entry no longer says `"execution": {"taskSupport": "forbidden"}`.
  - When its input ends, the server stops at once, where it first finished what was running. No tool of this program waits for anything outside it, so every request sent before the end is still answered.
- The SQLite storage is removed, with its optional dependency `better-sqlite3`. No export of the package reached it and no program used it. With this and the line above, an installation has 12 packages where it had 101, or 136 with that dependency, and none of them runs a script when it is installed.
- The package carries `LIMITS.md` and `docs/USING.md` in place of `THREAT_BOUNDARY.md` and `DEPLOYMENT.md`, beside `README.md`, `CHANGELOG.md`, `SECURITY.md` and `LICENSE`. The four messages that sent the reader to `DEPLOYMENT.md` now name `docs/USING.md`: two about a signing key that changes at each start, one about an HTTP upstream that can be reached without the proxy, and the error of the retired configuration adapter.
- `SPEC.md` is the one specification of the format. It replaces `VERIFICATION_RULE.md` (sections 1 to 8 keep their numbers), `aga-receipt-spec/CANONICAL_CONSTRUCTION_v2.md` and `CORE_VERIFICATION.md`. Where those differed from each other or from the verifiers, it states what the verifiers do. It is in the repository, not in the package.
- The other documents, by old and new name:

  | Before | Now |
  |---|---|
  | `KNOWN_LIMITATIONS.md`, `THREAT_BOUNDARY.md`, the known issues in `README.md` | `LIMITS.md`; the issues keep their numbers |
  | `DEPLOYMENT.md`, the instructions in `README.md` | `docs/USING.md`; what the proxy does not do is in `LIMITS.md` |
  | `docs/CRYPTOGRAPHY.md` | `SPEC.md` and `LIMITS.md` |
  | `REPRODUCIBILITY.md` | `docs/CHECK-A-RELEASE.md` |
  | `REVIEWER_GUIDE.md` | `docs/CHECK-A-RELEASE.md`; the test vectors are in `fixtures/README.md` |
  | `fixtures/kat/README.md`, `fixtures/negative/README.md` | `fixtures/README.md` |
  | `RELEASE_RUNBOOK.md` | `docs/RELEASING.md` |
  | `independent-verifier/SECURITY.md` | `independent-verifier/README.md` |

- Seven old paths keep a short file that points to the new document, so that older links and citations still lead there: `VERIFICATION_RULE.md`, `aga-receipt-spec/CANONICAL_CONSTRUCTION_v2.md`, `KNOWN_LIMITATIONS.md`, `THREAT_BOUNDARY.md`, `DEPLOYMENT.md`, `REPRODUCIBILITY.md` and `REVIEWER_GUIDE.md`. `SKEPTICAL_AUDITOR.md`, `fixtures/negative/FIRST-RUN.md` and `docs/qualification/published-verifier-bytes-20261003.md` now point to their own text at commit 8149781.
- `SECURITY.md` no longer lists linked checkpoints, a command that attaches time evidence, and key transition statements as intended work. It says that they are not provided.
- One JSON Schema, `aga-receipt-spec/schema/evidence-bundle.schema.json`, states the members of a bundle and their forms as `SPEC.md` does, and a test holds it to the vectors. It replaces two that described two other formats as well. It is in the repository, not in the package.
- Removed, and kept in git at commit 8149781: `INDEPENDENT_AUDIT_BRIEF.md`, `aga-receipt-spec/spec.md` with `aga-receipt-spec/examples/` (an older format that nothing here writes, and two bundles that verifiers refuse), the other files of `docs/qualification/`, `fixtures/negative/PREDICTIONS.md`, `fixtures/negative/LEDGER.md`, `scenarios/` (the tests now hold their own, in `tests/scenarios/`), `scripts/demo.ts` with the npm script `demo`, `sep/0000-governance-receipts.md` and `src/tools/README.md`.

## 4.0.0 (released 2026-12-08)

The verifiers now follow one written rule, `VERIFICATION_RULE.md` (now `SPEC.md`). Some bundles that 3.6.7 verified are now FAILED or UNSUPPORTED_PROFILE. The [full entry](https://github.com/attestedintelligence/aga-mcp-server/blob/8149781ade093bdf660e144479d4f4383d8d37e7/CHANGELOG.md#400-released-2026-12-08) has the details.

### Security fixes

- A bundle that repeats a member name in any object is FAILED ([GHSA-v8gx-67h7-wgrc](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/GHSA-v8gx-67h7-wgrc)).
- The unsigned envelope, metadata and Merkle proofs must have exactly the members and types of the format ([GHSA-wq35-3p83-q33r](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/GHSA-wq35-3p83-q33r)).
- The type of every signed member is checked, and the envelope, the receipts and the checkpoint must name the same signature suite ([GHSA-v33q-mp2c-542m](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/GHSA-v33q-mp2c-542m)).
- Each Merkle proof, and the root, must be those of the one tree that the format defines ([GHSA-g38c-mpqv-4h33](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/GHSA-g38c-mpqv-4h33)).
- A bundle file that is not valid UTF-8 is FAILED ([GHSA-9mr2-f5wx-gxrv](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/GHSA-9mr2-f5wx-gxrv)).
- `aga-proxy verify` with a help or version option after the bundle is a usage error, exit 2. It exited 0 whatever the bundle ([GHSA-jf58-jh72-p37c](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/GHSA-jf58-jh72-p37c)).
- In the suite `ML-DSA-65+Ed25519-SHA256-JCS`, the library checks the Ed25519 half as strictly as the other verifiers do, and refuses an ML-DSA-65 key whose `t1` is all zero ([GHSA-xhh8-cc66-qhrq](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/GHSA-xhh8-cc66-qhrq)).
- An HTTP upstream's reply that would make a line longer than 8 MiB is answered with a -32603 error. It could close the agent's connection ([GHSA-m323-gw4q-9mwg](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/GHSA-m323-gw4q-9mwg)).
- `aga-proxy` does not follow a redirect from an HTTP upstream. The call gets a -32603 error.
- `aga-proxy` refuses a `notifications/*` method sent with an id, with a DENIED receipt. It forwarded it without a receipt.
- `aga-proxy stop` and `status` accept only a positive decimal integer in the PID file. A file holding `-1` made `stop` signal every process of the user.
- `verifyChainIntegrity` and the tool `verify_chain` check the signature of every event, a genesis event first and consecutive sequence numbers. They checked hashes and links only.
- `deriveArtifact` refuses a TTL that is not a finite number. A TTL that is NaN, infinite or too large, and an issue time that cannot be read, count as expired; most of these counted as live. An unreadable time is outside a validity period.
- The governance wrapper denies every governed call in the state `PHANTOM_QUARANTINE`, also when no quarantine record is attached.
- `hybridKeypairFromSeeds` and `hybridSignerFromSeeds` copy the Ed25519 seed. A caller that reused its buffer changed the signing key.
- `@modelcontextprotocol/sdk` is at least 1.32.0, past the four advisories that the range of 3.6.7 still admitted: GHSA-46jr-4wx8-v453, GHSA-rvq5-wwqv-78pq, GHSA-22jm-h49p-29qw and GHSA-6prh-2h8m-c8cw.

### Breaking changes

- **Verdicts.** A well-formed suite or `schema_version` that a verifier does not implement is UNSUPPORTED_PROFILE; an unregistered suite was FAILED. A missing or malformed `schema_version`, an unpaired surrogate escape such as `\ud800`, nesting deeper than 1024 levels and a byte order mark are FAILED.
- **Pins.** An expected key that is not a well-formed key of the bundle's suite is FAILED. The Go reference verifiers ignored a malformed expected key, or a `--pubkey` without a value, and could answer VERIFIED without a check of the key. A well-formed key of the other suite is FAILED with reason `policy`. `issuerVerified` is true only with a VERIFIED verdict.
- **Exit codes of `aga-proxy verify`:** 0 VERIFIED, 1 FAILED, 2 usage error, 3 UNSUPPORTED_PROFILE, 4 FAILED for policy. An unknown option, `--pin` given twice or without a value, an empty path and anything before `verify` that is not another command are usage errors.
- **Signing.** `buildReceipt` and `SepGateway.record` throw when a member does not have the type the format gives it, instead of signing a receipt that no verifier accepts. A caller that passes its own `argumentsHash` must give 64 lowercase hex characters or an empty string: a bundle signed with another form verified before and is now FAILED. `aga-proxy` and `aga-mcp-server` compute the hash themselves.
- **Canonical form.** `canonicalize`, and so `buildCheckpoint`, `leafHash` and `derivePolicyReference`, throws on a value that JSON cannot hold (NaN, an infinity, a function, a symbol, or `undefined` or a hole in an array) and on a member name with an unpaired surrogate. A member whose value is `undefined` is left out. The hash of a call's arguments does not change.
- **Lists.** `verifySepBundle` throws a TypeError unless the allow-list and the list of supported profiles are arrays of strings. A string was matched as a substring.
- **Requests.** `aga-proxy` answers a request whose method, id or tool name holds an unpaired surrogate with -32600 and keeps the connection open. A tool name gives a DENIED receipt under the name `UNKNOWN`, the others none.
- `verifyChainIntegrity` no longer accepts an empty chain.
- `get_server_info` no longer returns its field of external document references.

### New

- `aga-proxy verify --allow`, and an allow-list in `verifySepBundle`: which signature suites are accepted. The shorthand `hybrid-only` accepts `ML-DSA-65+Ed25519-SHA256-JCS` alone.
- Results also give the suite class, the key trust, the time evidence and the continuity.
- `verify_bundle_offline` accepts a bundle as JSON text. It failed every bundle given as text.
- The JavaScript reference verifier checks `ML-DSA-65+Ed25519-SHA256-JCS` on Node.js 24.6.0 or later, and `verify.go` does with Go 1.27 or later, which it now needs to build. Both Go verifiers now verify a valid bundle whose signed strings hold a backslash before `u2028` or `u2029`.
- 152 test vectors, each with the result that a verifier must give. CI runs them on the five verifiers held to the rule and, daily, on the published packages.
- The JSON Schema of the bundle allows `schema_version` 2.0, which this package writes.

## 3.6.7 (released 2026-12-04)

- The dependency ranges are raised to `@modelcontextprotocol/sdk` ^1.31.0 and `zod` ^4.6.7, which excludes GHSA-mrhx-c7xc-m3w5 (`zod`), GHSA-f897-62hf-6gxq and GHSA-6qxp-vccf-f47h (the SDK). The lockfile moves the rest of the tree past these advisories:
  - `@modelcontextprotocol/sdk` 1.32.1: GHSA-46jr-4wx8-v453, GHSA-rvq5-wwqv-78pq, GHSA-22jm-h49p-29qw, GHSA-6prh-2h8m-c8cw
  - `cross-spawn` 7.1.2: GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f
  - `hono` 4.13.23: GHSA-3gg2-335m-rxc6, GHSA-46wx-v44x-9hh2, GHSA-4h7h-rv7c-7m2v, GHSA-4m76-xfj5-7975, GHSA-h7mg-cq63-vhpq
  - `@hono/node-server` 2.1.11: GHSA-jpvv-r467-5p4w, GHSA-qv5m-9pm6-hqp3, GHSA-rmxm-3fg6-px4f
  - `qs` 6.16.2: GHSA-6pq8-jhm2-2vcw

  The package ships no lockfile, so check an installed tree with `npm audit`.
- The OpenClaw adapter no longer changes or restores a configuration file. Both methods refuse with `AGA_UNSUPPORTED_ADAPTER`. Reading still works.
- `aga-proxy export` writes and flushes the whole file before it takes its name, so a failed write leaves an earlier export as it was. `--force` replaces the directory entry and does not follow a symbolic link.
- Receipts and bundles that the library returns are copies. Changing one no longer corrupts later exports.
- `aga-proxy export` gives up after 15 seconds or 32 MiB, follows no redirect, refuses a control address that is not local, and refuses malformed UTF-8.

## 3.6.6 (released 2026-10-03)

- An export builds the Merkle tree once for all proofs instead of once for each receipt. The bundles are the same, byte for byte.

## 3.6.5 (released 2026-09-30)

Security fixes in `aga-proxy`, and one stricter check in the verifier. The signed format does not change.

- The agent port listens on 127.0.0.1 by default. It listened on every interface, without authentication or a connection limit ([GHSA-25mj-f35j-hfc3](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/GHSA-25mj-f35j-hfc3)). An agent on another computer now needs `--host`. Connections, unanswered requests and reply sizes are limited.
- The control port refuses a request with a foreign `Host`, or with an `Origin` ([GHSA-gpf2-6wg6-g7qw](https://github.com/attestedintelligence/aga-mcp-server/security/advisories/GHSA-gpf2-6wg6-g7qw)).
- Two clients that use the same request id no longer receive each other's results from a stdio tool server.
- A tool server is started without a shell, and does not inherit the gateway's signing key.
- A repeated member name and excessive nesting in a message are refused, and UTF-8 that is split between two reads is kept.
- The policy is checked and frozen at the start. Path and pattern rules apply in allowlist and denylist mode, and rate limits are kept for each proxy.
- **Breaking:** the library's verifier fails a bundle when the expected key it is given is malformed.

## 3.6.4 (released 2026-09-30)

Documentation only. The code is that of 3.6.3. The README no longer claims build provenance for 3.6.3. The repository's lockfile moves `fast-uri`, `ip-address` and `qs` past three advisories.

## 3.6.3 (released 2026-09-30)

Documentation only. Published by hand, without a build attestation.

## 3.6.2 (released 2026-09-25)

Documentation only. `dist/` is that of 3.6.0, byte for byte.

## 3.6.1 (released 2026-09-23)

Documentation only. `dist/` is that of 3.6.0, byte for byte.

## 3.6.0 (released 2026-09-20)

- `aga-proxy` signs with the key in `AGA_GATEWAY_KEY`, or in the file that `AGA_GATEWAY_KEY_FILE` names, as `aga-mcp-server` does. It ignored both without a warning and signed with a new key at each start. If one of them is already set, the proxy's public key changes to that of your seed.
- At the start `aga-proxy` prints the public key it signs with and where it came from. Without a key, or with one that cannot be used, it warns and signs with a new one.
- `--ephemeral` makes it sign with a new key although one is set.

## 3.5.0 (released 2026-08-29)

This release holds the work of 3.4.0, which was never published. The [full entry](https://github.com/attestedintelligence/aga-mcp-server/blob/8149781ade093bdf660e144479d4f4383d8d37e7/CHANGELOG.md#350--2026-08-29) has the details.

### Breaking changes

- **An expired artifact stops the portal.** Once the TTL has passed, the first `Portal.measure()` returns `ttl_ok: false` and sets the state `TERMINATED`; every later call throws `Portal is terminated` until a new attestation. Before, measuring went on in the state `SAFE_STATE`, while `measure_integrity` signed receipts that said `TERMINATE`.
- **Numbers.** An integer outside ±2^53 in a signed member is FAILED. JavaScript could verify a bundle that Go and Python read as another number.
- **Keys.** A malformed `--pubkey` of aga-verify is an error, exit 2. It was ignored, and the result was VERIFIED without a check of the key.
- **Files.** `aga-proxy export --output` does not replace an existing file without `--force`. It did, without a word.
- An unknown `--profile` exits 2. It fell back to `permissive`.

### Security fixes

- The repository's own `overrides` move `fast-uri` to ^3.1.5 (GHSA-v2hh-gcrm-f6hx), `ip-address` to >=10.3.1 (GHSA-mwp4-54f8-5fhr), `@hono/node-server` to >=2.0.5 (GHSA-frvp-7c67-39w9) and `hono` past a CORS denial-of-service advisory. npm does not apply them where the package is installed as a dependency, so check an installed tree with `npm audit`.

### Other changes

- `aga-proxy run` works. From 3.0.0 to 3.3.3 it exited 1 every time.
- With a policy in the mode `audit_only`, `aga-proxy` warns at the start that it denies no call.
- `package.json` names the package's entry in the MCP registry (`mcpName`).

## 3.3.3 (released 2026-07-03)

No change to the code but comments. CI checks the production dependencies for known advisories.

## 3.3.2 (released 2026-07-02)

- `aga-proxy export` works from a second process: `aga-proxy start` opens a control port on 127.0.0.1 that only reads. The receipts themselves are still lost when the proxy stops.

## 3.3.1 (released 2026-07-01)

- Releases carry npm build provenance, which `npm audit signatures` checks.

## 3.3.0 (released 2026-06-29)

- The verifier is available as a library, through `./verify` and `./sep`.

## 3.2.0

- The suite `ML-DSA-65+Ed25519-SHA256-JCS`: an ML-DSA-65 (FIPS 204) and an Ed25519 (RFC 8032) signature that must both verify. The verifier takes the suite from the bundle and answers VERIFIED, FAILED or UNSUPPORTED_PROFILE. The gateway still signs with `Ed25519-SHA256-JCS` by default.

Earlier versions are in the history of the repository.
