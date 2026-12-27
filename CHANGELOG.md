# Changelog

## Unreleased

Documents were merged and renamed, and four messages name the new file. No signed format, verdict or exit code of a check changes.

- `aga-proxy stop` no longer ends with an error when the proxy, as it ends, removes its PID file first. When the system refuses the signal, it says so, keeps the PID file and exits 1; until now it removed the file and exited 0. `aga-proxy status` reports such a proxy as running.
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
  | `RELEASE_RUNBOOK.md` | `CONTRIBUTING.md` |
  | `independent-verifier/SECURITY.md` | `independent-verifier/README.md` |

- Seven old paths keep a short file that points to the new document, so that older links and citations still lead there: `VERIFICATION_RULE.md`, `aga-receipt-spec/CANONICAL_CONSTRUCTION_v2.md`, `KNOWN_LIMITATIONS.md`, `THREAT_BOUNDARY.md`, `DEPLOYMENT.md`, `REPRODUCIBILITY.md` and `REVIEWER_GUIDE.md`. `SKEPTICAL_AUDITOR.md` and `fixtures/negative/FIRST-RUN.md` now point to their own text at commit 8149781.
- `SECURITY.md` no longer lists linked checkpoints, a command that attaches time evidence, and key transition statements as intended work. It says that they are not provided.
- One JSON Schema, `aga-receipt-spec/schema/evidence-bundle.schema.json`, states the members of a bundle and their forms as `SPEC.md` does, and a test holds it to the vectors. It replaces two that described two other formats as well. It is in the repository, not in the package.
- Removed, and kept in git at commit 8149781: `INDEPENDENT_AUDIT_BRIEF.md`, `aga-receipt-spec/spec.md` with `aga-receipt-spec/examples/` (an older format that nothing here writes, and two bundles that verifiers refuse), `docs/qualification/runtime-3.6.6.md` with its `.json`, `fixtures/negative/PREDICTIONS.md`, `fixtures/negative/LEDGER.md`, `sep/0000-governance-receipts.md` and `src/tools/README.md`.

## 4.0.0 (released 2026-12-08)

Verification applies `VERIFICATION_RULE.md`. Verdict changes are toward FAILED or UNSUPPORTED_PROFILE, with three exceptions: the JavaScript reference verifier and the Go reference `verify.go` now verify the hybrid suite they reported as unsupported; the MCP tool `verify_bundle_offline`, given a bundle as JSON text rather than as an object, now parses the text and verifies it (it failed every bundle given as text); and both Go references now verify a valid bundle whose signed strings hold a backslash before `u2028` or `u2029`, which they canonicalized differently from RFC 8785 and failed:

- `verifySepBundle` checks, in order: a malformed suite identifier, an absent or malformed `schema_version`, or, when the verifier implements the bundle's suite, a pin that is not a well-formed key of that suite is FAILED (reason `malformed`; a well-formed key of another registered suite is FAILED with reason `policy`, as below); a well-formed suite or format version not implemented is UNSUPPORTED_PROFILE (an unregistered suite was FAILED); a suite outside the allow-list is FAILED (reason `policy`); then the existing checks, plus one suite across the envelope, receipts and checkpoint, and exact Merkle proof members with `directions` required. Results also report suite class, key trust, time evidence and continuity.
- A well-formed ML-DSA-65+Ed25519 key is now the composite of the rule's section 2, length prefixes included, whose Ed25519 component is itself well-formed (any 3984 lowercase hex characters were accepted as the key's shape).
- `aga-proxy verify` reads the bundle's bytes as strict UTF-8, and it and `verifySepBundleText` fail a member name repeated in any object. `aga-proxy verify` takes `--allow` and exits 0 VERIFIED, 1 FAILED, 2 usage error, 3 UNSUPPORTED_PROFILE, 4 FAILED for policy.
- The reference verifier `aga-receipt-spec/verify/verify-sep.mjs` applies the same rule and verifies ML-DSA-65+Ed25519-SHA256-JCS through `node:crypto` on Node.js 24.6.0 or later, still without dependencies; on an older Node.js such a bundle is UNSUPPORTED_PROFILE. A malformed `--pubkey` is no longer a usage error before the bundle is read; once it is read, the pin is FAILED (exit 1) when the verifier implements the bundle's suite.
- The Go references apply the same rule and take `--allow`. `aga-receipt-spec/verify/verify.go` now verifies ML-DSA-65+Ed25519-SHA256-JCS through the Go standard library's `crypto/mldsa` and so needs Go 1.27 or later to build (it returned UNSUPPORTED_PROFILE on that suite); `aga-receipt-spec/verify/v2/verify-v2.go` keeps CIRCL, so the two share no ML-DSA code. Both read the bundle as strict UTF-8 and fail a member name repeated in any object. A pin that is not a well-formed key of the bundle's suite is FAILED; the Go library treated a pin that was not 64 hex characters as absent and could return an integrity-only VERIFIED. The Go CLIs ignored a trailing `--pubkey` with no value, a repeated `--pubkey` (the last won), an unknown option and a second bundle path; each is now a usage error, exit 2.
- `aga-proxy verify` refuses `--pin` given twice, or followed by another option in place of its value, as a usage error (exit 2); the option parser took the last value, or the next option as the value. It refuses `--allow`, new in this release, in the same cases.
- CI runs both cross-stack conformance harnesses on pull requests that touch a verifier or the corpora, on Node.js 22, 24 and 26 with Go 1.27; they ran only in the publishing workflow. The negative corpus of `VERIFICATION_RULE.md` now gates: a cell held to the rule that differs from it fails the run (it observed). The corpus marks aga-verify and the JavaScript reference as needing ML-DSA in `node:crypto`, in place of aga-verify's two-valued cells, and the runner fails if its ML-DSA probe finds nothing on Node.js 24.6.0 or later. Node.js 26 joins the test matrix, and aga-verify's tests now run on Node.js 22, 24 and 26.
- A new `published-corpus` workflow runs the negative corpus against npm's `latest` aga-verify and aga-mcp-server, daily and on every push to `main`, and gates each package on the rule from its first version that applies it; an earlier version is reported only. On pull requests it also runs the same path on tarballs packed from the branch, gating both. The published-verifier qualification expects the rule's results from the aga-verify releases after 2.2.3 (a malformed `--pubkey` and a repeated `decision` are FAILED, exit 1), so it does not fail when such a release becomes `latest`; on pull requests that touch it or aga-verify it also runs on aga-verify packed from the branch.
- Reading the text comes first (the rule's section 4): `aga-proxy verify`, aga-verify and the JavaScript and Go references fail a bundle whose bytes are not UTF-8, and they and `verifySepBundleText` (and so `verify_bundle_offline` given text) fail a bundle that repeats a member name in an object, nests deeper than 1024 levels, or holds an unpaired surrogate escape such as a lone `\ud800`, whatever suite or allow-list it names. `verifySepBundleText` receives text already decoded, so the check of the bytes does not apply to it. Go's JSON decoder read such an escape as U+FFFD, so the Go references verified a text that the JavaScript verifiers failed.
- The library verifies the Ed25519 component of ML-DSA-65+Ed25519-SHA256-JCS through `node:crypto`, as it verifies Ed25519-SHA256-JCS. It used `@noble/ed25519`, whose cofactored check accepts a signature whose R has a small-order component, which every other verifier fails; the rule's section 2 now names the check.
- The JavaScript reference's API treats a `null` pin as a malformed pin (FAILED), as the library and aga-verify do; it was no pin.
- Every verifier (the library, `aga-proxy verify`, aga-verify and the JavaScript and Go references) requires each Merkle proof to be the proof of the canonical tree of section 5 for its index (odd nodes promoted, never duplicated) and the root to be that tree's root. A walk of each proof to one root was enough before, so a key holder could sign a checkpoint over a padded tree, a tree with leaves outside the bundle, a duplicated odd node or reversed children, and every verifier returned VERIFIED. Both published emitters, this package's and the Python `aga-governance`, build the canonical tree, so their bundles are unaffected.
- Every signed member has one type, in all five verifiers: in a receipt, `receipt_version` is "1.0", `decision` is PERMITTED or DENIED, `request_id` is a string, a safe integer or null, `arguments_hash` and `previous_receipt_hash` are 64 lowercase hex characters or empty, and every other member is a string; in the checkpoint, `head_leaf_hash` and `merkle_root` are 64 lowercase hex characters, `leaf_count` is a safe integer, `generated_at` is a timestamp of the receipts' form, and `algorithm`, `gateway_id` and `signature` are strings. An object or an array as a member's value is FAILED. A key holder could sign a receipt whose decision was "MAYBE" or whose version was null, and it verified. A first receipt's `previous_receipt_hash` of null, false or 0 (or true, in Go) read as the empty string and verified; it is FAILED.
- The emitter applies the same member types before it signs: `buildReceipt`, and so `SepGateway.record`, throws when `arguments_hash` or `previous_receipt_hash` is not 64 lowercase hex characters or empty, when `decision` is not PERMITTED or DENIED, or when a member that must be a string is a boolean, instead of signing a receipt that no verifier held to `VERIFICATION_RULE.md` would verify (the Python reference verifier and `aga-governance` are not held to it). It also throws when such a member is `null`, `undefined`, a function or a symbol (except that a `null` or `undefined` `method` becomes `tools/call`, and, through `SepGateway.record`, a `null` or `undefined` `policy_reference` becomes the gateway's own reference, both as in 3.6.7), which 3.6.7 signed (as `null`, or as `undefined` text no verifier derives from the written bundle); 3.6.7 already refused a number, a bigint or an object there. The server and `aga-proxy` compute the hash themselves and are unaffected. A caller that passed its own `argumentsHash` of another form got receipts that verified before this release and are FAILED by it; such a bundle cannot be made to verify again without re-signing. The repository's three scenarios passed two hashes joined by `||` as `argumentsHash`; they now pass the measurement as the call's arguments, so `arguments_hash` is its SHA-256.
- The envelope has its twelve required members and may also have the three the Python emitter writes: `roughtime_attestations` (an array) and `batch_metadata` and `identity_metadata` (each an object or null). Any other member, or one of those three of another type, is FAILED at step 4, so an unsigned member such as `"verified": true` cannot be added to a bundle. None of the fifteen is signed.
- When the verifier implements the bundle's suite, a pin that is a well-formed key of another registered suite (for example the 64-hex Ed25519 half of a composite key, given for a hybrid bundle) is FAILED with reason `policy`, exit 4, where it was FAILED as a malformed pin, exit 1.
- An ML-DSA-65 key whose `t1` is all zero is not a well-formed key, so a bundle signed under it, or a pin of it, is FAILED: under that key a signature on any message can be computed from the key alone. This refuses one evident encoding; it is not a test of a key's strength. Other values of `t1` admit the same forgery, and no inspection finds a key whose secret is known to others: a pin is trusted because of where it was obtained (`VERIFICATION_RULE.md` section 5). All five verifiers refuse that key in their signature check as well as in the structural step.
- Command lines: `aga-proxy verify`, aga-verify, the JavaScript reference and both Go references apply one contract (`VERIFICATION_RULE.md` section 6). `--help`, `-h` or `--version` given alone prints and exits 0; given with a bundle or any other argument it is a usage error, exit 2, so exit 0 after a bundle means VERIFIED and nothing else. Any other argument that begins with `-` is an option, an unknown one is a usage error, and no option value begins with `-`; `--` ends the options. Changes: aga-verify and `aga-proxy verify` exited 0 when a help or version option followed a bundle, whatever the bundle; `aga-proxy verify` read a cluster that begins with `-V` (`-Vh`), or `--version` before `verify`, as commander's version option and could exit 0 without reading the bundle; `aga-proxy verify -V` is now a usage error (`aga-proxy -V` alone still prints the version); the JavaScript reference and the Go references read `-x` as a bundle path. `aga-proxy verify` still takes `--pin=<key>`, and takes the new `--allow` in the same form, `--allow=<list>`; the other four refuse both forms as usage errors. `aga-proxy` also refuses, as a usage error (exit 2): any argument before `verify` unless the list begins with another of its commands (an unknown word or an option with its value before `verify` exited 1, and `aga-proxy -V export -o verify`, where `verify` is the value of another command's option, printed the version and exited 0); an empty bundle path, alone or after `--` (it exited 1); and `help verify` followed by anything (`aga-proxy help verify <bundle>` printed verify's help and exited 0 without reading the bundle). `aga-proxy help`, `aga-proxy help verify` and the help of its other commands (`aga-proxy help policy switch`) still print and exit 0.
- The library and the four other verifiers' libraries report `issuerVerified` true only with a VERIFIED verdict; it was true for a FAILED bundle whose envelope key equalled the pin. No command line prints it.
- `verifySepBundle` in the library, aga-verify and the JavaScript reference throws a TypeError unless the allow-list, new in this release, (and the library's supported-profile list) is an array of strings. In 3.6.7 the library matched a supported-profile list given as a string as a substring, so `'ML-DSA-65+Ed25519-SHA256-JCS'` admitted Ed25519-SHA256-JCS bundles. The JavaScript verifiers read a suite's class only from the class table's own members, so a suite named `constructor` is UNSUPPORTED_PROFILE with class unknown.
- The Go references: strings are written as RFC 8785 writes them (see the exception above); member names are sorted by UTF-16 code units, not bytes; `verify-v2.go` holds signed numbers to the JS-safe integers, as the others do (it verified 1.50, 1e400 and 9007199254740993); members that step 4 compares are read with their types checked (an envelope `gateway_id` of 123 equalled a signed empty one); on a 32-bit build an integer that `int` cannot hold is FAILED, not truncated; and `verify-v2.go` checks a composite signature's Ed25519 component exactly as an Ed25519-SHA256-JCS signature. CI runs both Go test suites on a 32-bit build as well.
- Output and options: the suite class of ML-DSA-65+Ed25519-SHA256-JCS is printed as `hybrid`, and its allow-list shorthand is `hybrid-only`. `--allow post-quantum` is a usage error, exit 2, in the five verifiers that apply the rule. (3.6.7 printed no suite class and had no `--allow`.) S2 is a composite of a classical and a post-quantum signature, and no output or option calls it post-quantum.
- A bundle that begins with a UTF-8 byte order mark is FAILED at reading (rule section 4 now says so; RFC 8259 lets a parser ignore one), and the corpus holds it, a UTF-16 surrogate encoded as UTF-8 and an overlong encoding, each FAILED at reading.
- A bundle with an empty `receipts` array is FAILED at step 4; every verifier refused one already, and rule section 3 and the vector `receipts-empty` now say so.
- Two S2 vectors hold an ML-DSA-65 signature whose hint is encoded non-canonically (two positions of one polynomial out of order; a non-zero padding byte) while it decodes to the same hint. FIPS 204 refuses both; a lenient decoder would make the signature bytes malleable and accept what a strict verifier refuses. Every verifier must return FAILED.
- Every verifier prints the metadata line (`suite class: unknown; key trust: none; ...`) on a bundle file it cannot read, as section 6 of the rule requires of every verdict, and on bytes that are not UTF-8 also the step line `FAIL unambiguous_json` (section 4's reading clause). `aga-proxy verify` printed only a message on stderr for both; aga-verify and the JavaScript reference printed the verdict line alone; the Go references lacked the metadata line on an unreadable file. aga-verify also names `unambiguous_json` when a text fails the reading clause in any other way (a repeated member name, an unpaired surrogate, nesting past 1024). Output only: no exit code or verdict changes. The corpus no longer excuses any verifier's missing output line.
- A number that is not a JS-safe integer in a signed receipt is reported as the failure of the `structural` step, the check that refuses it, by `verifySepBundle`, `aga-proxy verify`, aga-verify and the JavaScript and Go references; in the checkpoint it is reported as `signed_checkpoint` by all five, as the other four already did (the library reported `verifier_exception`). Each reported the step `verifier_exception` alone for a receipt, the name every verifier gives to an error thrown during step 4: the safe-integer floor threw inside step 4 (in the library, before the structural check), and the error dropped any step recorded before it. The negative corpus accepted `verifier_exception` as a step 4 refusal, so on its five number vectors any other error thrown in step 4 would have read as the same refusal. The floor now raises its own error, which step 4 reports as the structural failure it follows; any other error is still `verifier_exception`, and the corpus gate no longer accepts that name as a step of the rule. A control in CI shows the gate failing a verifier that prints it. Output only: no verdict or exit code changes.
- `canonicalize` (`src/sep/canonical.ts`) throws on a value JSON has no form for: `undefined` (except as an object member, which is omitted, as `JSON.stringify` omits it when the object is written), a hole in an array, NaN, an infinity, a function, a symbol or a bigint. In 3.6.7 it wrote `undefined` text for such an object member, nothing for such an array element or a hole, and `null` for NaN and an infinity, as `JSON.stringify` writes them; for `undefined`, a function or a symbol at the top level it returned no text, and it threw on a bigint. No verifier derives `undefined` text or an empty array element from the written bundle, so a receipt or checkpoint over them failed verification. `buildReceipt` applies the member types above before it signs; `buildCheckpoint` and `leafHash` apply none, so the change reaches them. Here a refused value is a function, a symbol, NaN, an infinity, or an array holding `undefined` or a hole, whether alone or held at any depth in an array or object. A caller that passes a refused value in anything that reaches a checkpoint's signed body (its `gatewayId` or `generatedAt`, the signer's `algorithm`, or any member of a receipt passed in, which `leafHash` canonicalizes), or as a receipt itself, now gets an error where 3.6.7 signed or hashed it (except a function or a symbol passed as a receipt itself, which made hashing throw in 3.6.7 too), and one that passes `undefined` as a member's value, at any depth, gets that member omitted, where 3.6.7 wrote `undefined` text. The signature is not checked against the member types, since the signer makes it after them: a JavaScript signer whose `sign` returns a refused value (`SepSigner.sign` is typed to return a string) now makes `SepGateway.record` throw after it has added the receipt, so the gateway's later exports throw too, where 3.6.7 returned a receipt whose signature no verifier accepts. A member name with an unpaired surrogate throws, as a string value with one did (unless the member's value is `undefined`, so that the member is omitted), so no receipt or checkpoint is signed over one; the bundle readers refuse it as text, and the library, aga-verify and the JavaScript reference apply the check to objects passed in already parsed. The arguments hash does not use `canonicalize`: it keeps 3.6.7's canonicalization unchanged, since no verifier recomputes it. Every input 3.6.7 hashed is hashed to the same bytes, and it throws where 3.6.7 threw (for example on an unpaired surrogate in a string value, nesting deeper than 100 levels or a bigint), so `safeArgumentsHash` returns the fixed `UNCANONICALIZABLE_ARGS_HASH` with `ok: false` for exactly the inputs 3.6.7 could not hash, as before. So a tool call whose arguments hold `1e400` (which `JSON.parse` reads as an infinity) or a member name with an unpaired surrogate is hashed and evaluated as in 3.6.7, and forwarded if the policy permits it, with the number written as `null`, as in 3.6.7; and a JavaScript caller of `argumentsHash`, `safeArgumentsHash`, `buildReceipt` or `SepGateway.record` gets 3.6.7's hash for any arguments. `derivePolicyReference`, which computes the policy reference the proxy's receipts sign, uses `canonicalize`: a policy object holding any of these values but a bigint, or a member name with an unpaired surrogate whose value is not `undefined`, now throws, and a member whose value is `undefined` is omitted where 3.6.7 wrote `undefined` text. A policy file that holds an unpaired surrogate is refused, as in 3.6.7: by the proxy's policy loader if the surrogate is in a field the loader does not know or a value it does not accept (it refuses any field it does not know, a mode it does not know and a number that is not a safe integer), and otherwise by the policy reference when the proxy starts, since a constraint's key must equal its `name`, which puts the surrogate in a string value too.
- `hybridKeypairFromSeeds` and `hybridSignerFromSeeds` copy the Ed25519 seed, which is the Ed25519 secret key; a caller that zeroed or reused its buffer afterwards changed the key the signer signed with.
- The JavaScript reference `verify-sep.mjs` runs its command line only when it is the script node was told to run (the resolved path of `argv[1]` equals its own, as aga-verify decides it). It ran it for any entry script whose path ended in `verify-sep.mjs`, so a script with such a name that imported it was exited.
- `src/sep/receipt.ts` writes the NUL that starts the string hashed into `UNCANONICALIZABLE_ARGS_HASH` as an escape instead of a raw byte; the constant is unchanged, and a test pins it.
- Ten vectors of the negative corpus are rebuilt so that the one check each names is the only one that can refuse it, and nine are added for checks that no vector refused alone. `ed25519-s-plus-l`, `s2-stripped-mldsa`, `s2-swapped-components` and `s1-receipt-signature-flipped` changed a signature after the chain and the Merkle tree had been built over it. A signature is part of its receipt's leaf, so the chain and the tree failed as well, and a verifier without the check each vector names would still have returned FAILED on it. They are now built over the changed signature, as the later vectors were; the four `usage-*-after-bundle` vectors reuse the flipped bundle, so their bytes change with it and their expected results do not. `invalid-utf8`, `utf8-encoded-surrogate` and `utf8-overlong` put bytes that are not UTF-8 in the first receipt's signed reason, so a decoder that replaced them also broke the signature, the chain and the tree; the bytes now sit in `bundle_id`, which nothing signs. A decoder that reads `utf8-encoded-surrogate`'s bytes as U+D800 is still refused by the library's reader, which refuses an unpaired surrogate in any decoded string. The member names that are lone surrogates and the deep nesting now sit in the optional `identity_metadata`, which nothing signs or checks, so a reader that skipped the reading clause would find a valid bundle; `depth-1024-accepted` is now a valid bundle that every verifier must verify. `s2-relabel-s1-ed-half` is split in two, one vector for each signed object. Added: a receipt with a sixteenth member whose name is ASCII; three chain vectors (a wrong link, a timestamp earlier than the one before it, 30 February); a pin in uppercase and a pin whose y is at least p, each under a format version no verifier implements; and the numbers 2^53 and 1.5 written as RFC 8785 writes them, which JavaScript reads back exactly. Before writing each one, `generate.mjs` checks what the library returns on it: for a step 4 vector, the single check that refuses it (the two numbers excepted, which the library refuses before any check); for a reading vector, that it is refused at reading (for the three UTF-8 vectors, that a strict UTF-8 decoder refuses the bytes) and that the same bundle, read leniently, verifies.
- Twenty-three vectors are added for checks that the mutation job (each of the rule's checks disabled in turn, in each of the five verifiers) found no vector refused alone: the envelope's root, generation time, receipt and checkpoint gateway and receipt key against the signed values; the checkpoint's signed root and head; six timestamp forms the rule refuses (a space for the `T`, month 13, hour 24, minute 60, second 60, 29 February 1900); a Merkle proof that claims another root, and a repeated leaf index; an envelope without `bundle_id`; a `request_id` of `true`; the identity key, of small order, as the key and as a pin; an S2 signature with a trailing byte, and one of the right length whose ML-DSA-65 length prefix is wrong; a receipt signature written in uppercase hex; and a proof whose leaf hash is written in uppercase. Each is built so that the library refuses it at one step, or for the identity key at the three steps that check a key. In some verifiers another check refuses it as well: for month 13 the day check or a recovered panic, for the trailing byte the total length, for the wrong prefix the composite's decoding, and on Node.js 24 and 26 `node:crypto` for the identity key's signatures. Two more pin the valid S1 bundle with an S2 key that only the composite key checks refuse: the degenerate ML-DSA-65 key, and a key whose first length prefix reads 1953. On Node.js 22 the JavaScript reference and aga-verify, which take ML-DSA from `node:crypto`, do not support S2, and there these two are the vectors that reach those two checks.
- The negative corpus has 152 vectors: the 61 below and 91 for the changes above. Eleven of the 91 are valid bundles that every verifier must keep verifying: a backslash before `u2028` and before `u2029`, the raw separators, backspace with form feed, a `request_id` of 2, a `leaf_index` written 0.0, a signed `leaf_count` written 2e0, a three-receipt tree with its odd leaf promoted, an empty `arguments_hash`, and the Python emitter's optional envelope members at their defaults and filled. `fixtures/negative/cli-matrix.mjs`, run in CI on every Node.js version, runs the five built command lines with help, version, clustered, unknown and valueless options before, after and around a tampered bundle, and fails if any such run exits 0, a usage error does not exit 2 in all five, or the five disagree on an exit code, except on the equals forms that only `aga-proxy verify` takes, where it must give its own codes (with a key that is not the bundle's, exit 1; with `--allow=hybrid-only` on an Ed25519 bundle, exit 4).
- The negative corpus had 61 vectors before the changes above. The 31 added then cover each S2 signature component alone, in a receipt and in the checkpoint; an Ed25519 signature whose R has a small-order component; unpaired surrogates, invalid UTF-8 and nesting at 1024 and 1025 levels; a pin that is not a point; allow-lists; usage errors; and pairs of conditions that show the rule's order. Two control scripts run in CI: one shows that the component vectors fail a verifier that checks only one component, the other that the gate fails a changed or deleted expected cell. The runner stops if a verifier held to the rule lacks a cell on any vector.
- `aga-receipt-spec/schema/evidence-bundle.schema.json` allows `schema_version` "2.0" as well as "1.0", as the rule's section 3 registers both and this package writes "2.0"; the schema's validator uses "3.0" for its unregistered-version case.
- The dependency range of `@modelcontextprotocol/sdk` is raised to ^1.32.0, so an installation no longer resolves an SDK below the fixes for the four advisories that 3.6.7's range still admitted.
- `verifyChainIntegrity` and the `verify_chain` tool verify each continuity event's signature, and require a genesis event first and consecutive sequence numbers. They recomputed hashes and links only, and the leaf hash does not cover the payload, so a payload changed with its `payload_hash` recomputed passed. `verify_chain` checks under the server's chain key; a library caller may pass the chain key, and without it the genesis event's own key is used, which cannot detect a chain replaced whole. An empty chain is no longer valid. The chain is held in the server's memory and no signed event leaves it, so no exported evidence was affected.
- The proxy refuses a request whose method, or whose string id, holds an unpaired surrogate as an Invalid Request (-32600) with no receipt, and a `tools/call` whose tool name holds one with -32600 and a DENIED receipt recorded under the name UNKNOWN; the connection stays open. In 3.6.7, when the proxy recorded such a method, id or tool name, recording threw and the connection was dropped, with every call in flight on it; a request it forwarded without recording (a protocol method such as `ping` or `tools/list`, or a `notifications/` method sent with an id) was forwarded. The proxy's own reader of requests, upstream replies and policy files does not refuse an unpaired surrogate, as in 3.6.7; only the bundle readers above do. So an upstream reply that holds one (a Node.js upstream writes one when it cuts a string inside an emoji) is relayed as it is, a tool call whose arguments hold one in a string value gets a DENIED receipt as uncanonicalizable arguments do, a tool call whose arguments hold one only in a member name is hashed and evaluated, and forwarded if the policy permits it, and a policy file that holds one is refused, by the loader or when the proxy starts, all as in 3.6.7.
- The proxy refuses a `notifications/*` method sent with an id, with -32600 and a DENIED receipt. It forwarded it to the upstream with no receipt.
- The proxy does not follow a redirect from an HTTP upstream: the call gets a -32603 error. It followed the redirect, to any host. A reply that the proxy would write as a line longer than its line limit (8 MiB) is replaced by a -32603 error with the request's id; 3.6.7 wrote the line and dropped the connection if, right after the write, more than the limit was still waiting in the socket's write buffer (this line and anything queued before it). If the request's id alone makes the error line longer than the limit, that line is written as it is, under the same check. An HTTP reply body over the limit got -32603 in 3.6.7 as well.
- `aga-proxy stop` and `aga-proxy status` read the PID file strictly: only a positive decimal integer, with optional whitespace around it, is a process id. It is at most 2147483647 and has no leading zero. With anything else, `stop` signals nothing, leaves the PID file in place for removal by hand and exits 1, and `status` reports the proxy as not running. 3.6.7 read the file with `parseInt`: it read `-1` as -1, and `process.kill(-1)` signals every process the user may signal; and `stop` removed a PID file it could not use and exited 0.
- The help of `--upstream` says that the command is split on whitespace, with no quoting.
- In the library, `deriveArtifact` refuses a TTL that is not a finite number (3.6.7 made an artifact from a NaN TTL that read as live, and clamped a positive infinite one to the parent's remaining TTL); `isExpired` treats a TTL that is NaN or infinite, a TTL so large that the expiry time overflows, or an unparseable issue time, as expired, which `isKeyValid` and the portal's measurement follow (3.6.7 read each of these as live, except a negative infinite TTL); `isWithinPeriod` treats an unparseable time (the current time, the effective time or the expiration) as outside the period, while an empty or absent expiration still means none (3.6.7 read an unparseable time as inside the period); and the governance wrapper denies every governed call in `PHANTOM_QUARANTINE`, also when no quarantine record is attached (3.6.7 permitted them unless an active quarantine record was attached). The MCP server's tools were not affected: their schemas refuse a NaN or infinite number, and the server sets the state and the record together.
- The description of `delegate_to_subagent` says what is checked: the child's enforcement triggers and measurement types are subsets of the parent's, and its TTL is clamped to the parent's remaining TTL. A smaller set of triggers is weaker enforcement, not narrower authority. It said that scope could only diminish.
- The README and `DEPLOYMENT.md` say that a configured gateway key that cannot be read or parsed is reported on stderr and replaced by an ephemeral key; `DEPLOYMENT.md` also says that a malformed `AGA_GATEWAY_KEY` is not followed by a try of `AGA_GATEWAY_KEY_FILE`.
- Documentation: `SECURITY.md` names the first versions that apply the rule. The README, `THREAT_BOUNDARY.md`, `REVIEWER_GUIDE.md`, `CORE_VERIFICATION.md` and the aga-verify README describe the verifiers that apply it beside 3.6.7 and 2.2.3, and known issue 5 names the verifiers that now fail a repeated member name.

- `get_server_info` no longer returns its field of external document references, and the descriptions of the `revoke_artifact`, `delegate_to_subagent` and `measure_behavior` tools no longer end with a document label. A client that read that field must stop reading it. Two comments in the published code that referred to the same documents are reworded. These items change no signed format and no verdict.
- The pack guard (`scripts/check-pack.mjs`) keeps its path allowlist, path denylist and required-file checks and no longer carries a content-marker list. The maintainer reviews the packed artifact's content before publication against a rule set kept outside this repository; the guard records that rule set's version digest. CI now runs the guard on the built tarball and its self-test on every push, with a control that a weakened guard fails the self-test.

## 3.6.7 | 2026-12-04

- Raise the dependency ranges to `@modelcontextprotocol/sdk` ^1.31.0 and `zod` ^4.6.7. The lockfile this release was built and tested with moves its dependency tree past these advisories, each read from the GitHub advisory database against the lockfile of 3.6.6: `@modelcontextprotocol/sdk` 1.30.0 to 1.32.1 (GHSA-f897-62hf-6gxq, GHSA-6qxp-vccf-f47h, GHSA-46jr-4wx8-v453, GHSA-rvq5-wwqv-78pq, GHSA-22jm-h49p-29qw and GHSA-6prh-2h8m-c8cw); `zod` 3.25.76 to 4.6.7 (GHSA-mrhx-c7xc-m3w5); `cross-spawn` 7.0.6 to 7.1.2 (GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f); `hono` 4.13.12 to 4.13.23 (GHSA-3gg2-335m-rxc6, GHSA-46wx-v44x-9hh2, GHSA-4h7h-rv7c-7m2v, GHSA-4m76-xfj5-7975, GHSA-h7mg-cq63-vhpq); `@hono/node-server` 2.0.12 to 2.1.11 (GHSA-jpvv-r467-5p4w, GHSA-qv5m-9pm6-hqp3, GHSA-rmxm-3fg6-px4f); `qs` 6.16.0 to 6.16.2 (GHSA-6pq8-jhm2-2vcw). The package ships no lockfile, so an installation resolves its own versions within the ranges: the new floors exclude the `zod` advisory and GHSA-f897-62hf-6gxq and GHSA-6qxp-vccf-f47h, while the other four SDK advisories are fixed only from 1.32.0, which the range admits but does not require. Check an installed tree with `npm audit`.

- Remove em dashes from shipped documentation and runtime messages. CLI guidance now describes an independently expected signing key rather than claiming to prove a person or organization's identity. Verification verdicts and signed-format checks are unchanged.

- Retire automatic mutation and blind restore in the unqualified legacy OpenClaw adapter. Both methods now refuse with `AGA_UNSUPPORTED_ADAPTER`, preserving existing configuration and recovery files. Read-only inspection remains; no supported OpenClaw integration is claimed.

- Stage and flush CLI export bytes before publishing the destination. A failed write or flush preserves the prior export; default publication still refuses an existing path. Forced replacement replaces the directory entry without following a destination symlink. This is not a power-loss durability guarantee.
- Return detached signed receipts from the ledger API, including exported bundles. Mutating a returned receipt no longer corrupts later exports or the receipt chain.
- Bound control-channel retrieval to 15 seconds and 32 MiB, reject redirects and unsupported locator hosts, and reject malformed UTF-8 instead of silently replacing input bytes. Limits apply before a complete export is written. Exported evidence still requires verification against an independently expected key.
- Pin direct workflow action references to upstream commit identities and disable persisted checkout credentials in read-only jobs.
- Add isolated regression cases and a synthetic full-export contention measurement with separate upstream and client processes. These controls do not add authenticated clients, durable recording, asynchronous export or a qualified production deployment.

## 3.6.6 | 2026-10-03

- Reuse one Merkle tree when constructing all bundle proofs. Each internal node is hashed once for the proof set instead of rebuilding the tree for each receipt. Proof material still grows with the receipt count and tree depth.
- Preserve the canonical signed format, odd-node promotion, proof ordering, checkpoint construction and existing single-proof API. Byte-level bundle equivalence is checked for the deterministic classical and hybrid producers.
- Add a hash-operation-count regression, installed-package producer comparison and bounded synthetic proof benchmark in disposable qualification.
- Export remains synchronous. Signing, receipt hashing, proof materialization, JSON encoding and transport still require work; this is not an asynchronous export, durable ledger or guarantee against timeouts and duplicate effects.

## 3.6.5 | 2026-09-30

- Validate and freeze policy snapshots; isolate rate-limit state by proxy owner; require typed paths and apply configured guards in allowlist and denylist modes.
- Default the raw TCP listener to loopback; add explicit `--host`; bound connections, pending work and response bytes; cancel waits on client disconnect; clean up downstream children after failed listener startup.
- Preserve UTF-8 across byte splits; refuse repeated JSON members and excessive transport nesting; remap stdio IDs so clients cannot receive another request's response.
- Start children without a shell and without implicit gateway credentials. Reject foreign control-channel Host and browser Origin headers.
- Fail malformed supplied expected issuer keys in the embedded verifier. This intentionally tightens legacy trust-input behavior without changing signed format bytes or historical fixtures.
- Preserve deployment limits: no authenticated clients, privileged signing boundary, filesystem containment, complete MCP relay or durable ledger. Export cost and independently deployed companions retain their own scope.

All notable changes to `@attested-intelligence/aga-mcp-server` are recorded here, newest first. This package follows [Semantic Versioning](https://semver.org). The signed receipt and evidence-bundle wire format is the canonical SEP profile; any format-affecting change is called out explicitly.

## 3.6.4 - 2026-09-30

Documentation and release verification only. Runtime code, declared dependency ranges, signed formats and all known behavioral issues remain unchanged. The repository lockfile refreshes fast-uri, ip-address, qs and their required patch dependencies to resolve the three findings in the fresh production dependency audit. Consumers must audit their own resolved dependencies. The README removes an inherited SLSA badge and states the exact-version provenance boundary. The release workflow compares the packed runtime with 3.6.3 before publication; it permits changes only to the five shipped Markdown documents and package.json version/description. DEPLOYMENT.md and THREAT_BOUNDARY.md now put static evaluation, actual deployment controls and current limitations ahead of historical audit narratives. SECURITY.md removes an unsupported fixed resolution target. Build provenance still does not establish runtime safety or independent pilot validation.

## 3.6.3 - 2026-09-30

Documentation and version/description only. Static evaluation is the first step; runtime examples remain identified as observed 3.6.2 behavior. The published archive retained all 207 members, with 205 unchanged from 3.6.2. It was published manually without a SLSA build attestation. Its README incorrectly inherited a provenance claim; 3.6.4 corrects that text. Registry signatures are distinct from build provenance.

## 3.6.2 | 2026-09-25

Documentation and version only; the runtime is 3.6.0's, file for file (`dist/` is byte-identical to 3.6.0's and 3.6.1's). The shipped documents:

- no longer say `aga-governance` 0.3.1 is the current release (PyPI serves a later version). They say 0.3.1 fixed the
  depth-bomb crash and every later release carries the fix;
- say the proxy evaluates each call against the operator's loaded policy (a JSON file or a built-in profile) and signs the
  SHA-256 of its canonical JSON into every receipt, instead of calling it a sealed policy; the npm package description
  says the same;
- describe the proxy's upstream as a stdio child process or a plain JSON-RPC POST (`--upstream-url`), with no Streamable
  HTTP session or SSE handling;
- THREAT_BOUNDARY.md: `denyMethods` is a library option that the `aga-proxy` CLI cannot set;
- SECURITY.md: adds GitHub private vulnerability reporting, names `@attested-intelligence/aga-verify` and `aga-governance`
  in scope, and says an evidence bundle shows tampering, not non-omission;
- the known issues are listed for 3.6.0 to 3.6.2.

## 3.6.1 | 2026-09-23

README and version only; the runtime is 3.6.0's, file for file. The README:

- no longer says `aga-governance` 0.3.0 is the latest release and not yanked. 0.3.1 fixed the
  depth-bomb crash, and 0.3.0 was yanked for it (0.2.6 has the same crash and is not yet yanked);
- lists three known issues in the `aga-proxy` gateway, each reproduced on 3.6.0 on 2026-09-23, with
  the measured workaround where one exists: the agent port listens on every interface without
  authentication; two clients reusing a JSON-RPC id can receive each other's results; a gateway key
  supplied through the environment is inherited by the stdio upstream;
- says how a client reaches the proxy's raw-TCP agent port, instead of "any MCP client".

## 3.6.0 | 2026-09-18

### `aga-proxy` now honours `AGA_GATEWAY_KEY` / `AGA_GATEWAY_KEY_FILE`

This package ships two binaries and only one of them read the operator's key contract. `aga-mcp-server`
honoured both variables; `GovernanceProxy` called `generateSigner()` unconditionally in its
constructor, read neither variable, and printed no warning. An operator who set `AGA_GATEWAY_KEY`
correctly and started the proxy was **silently ignored**: no effect, no notice, and evidence bundles
whose issuing key rotated on every restart. That is worse than an unsupported feature; silence
defeats a correct configuration. It is checkable in the published 3.5.0 tarball, where `dist/proxy/`
contains zero references to either variable while `dist/server.js` contains seven.

**What changes for you:** if you already set `AGA_GATEWAY_KEY` or `AGA_GATEWAY_KEY_FILE` and ran
`aga-proxy`, that variable now actually takes effect, so the proxy's `gateway_public_key` stops
rotating and becomes the key your seed derives. Nothing breaks: a proxy with neither variable set
behaves exactly as before except that it now says so. If you *want* the old throwaway-key behaviour
with a variable set, pass the new `--ephemeral` flag.

- **One resolver, both binaries** (`src/sep/gateway-key.ts`). Order: `AGA_GATEWAY_KEY`, then
  `AGA_GATEWAY_KEY_FILE`, then an ephemeral key. An invalid or unreadable key **warns and falls
  back** rather than exiting, matching what `aga-mcp-server` has always done, because
  refusing to start would take a governed boundary offline over a key that only affects whether
  provenance is *pinnable*. Integrity, chaining and the deny path do not depend on which key signs.
  A second variable name for the proxy was rejected: one installable must not carry two key
  contracts.
- **The proxy prints its active PUBLIC key at startup**, with its source:
  `Signing gateway key <64-hex> (persisted via AGA_GATEWAY_KEY_FILE)`. This is the line that makes an
  honest pin possible. A verifier handed a key lifted out of the bundle it is checking will print
  `provenance verified` and has proved nothing about issuance; the check is circular. A key printed
  before any bundle exists is a key you can obtain **out of band**.
- **`--ephemeral`** turns the old silent default into a stated choice, on both `start` and `run`.
- **Never logs key material.** Only the variable name that was tried and the derived public key.
- `aga-mcp-server` is behaviourally unchanged. It passes its portal keypair's secret as the fallback
  seed, so its unconfigured case stays byte-identical to previous releases; extracting the resolver
  must not silently rotate either binary's key, and a test now holds that.

**Not a turnkey guarantee, stated plainly.** Persisting the key makes provenance *pinnable*; it does
not make it *pinned*. The default on both binaries is still an ephemeral key, an unconfigured
deployment carries the old risk in full, and nothing in the package detects a deployment that skipped
the configuration. `THREAT_BOUNDARY.md` item 4 now says exactly that.

### Two halves of the above that were written but never shipped

`describeKey()` and the `--ephemeral` option both existed in the 3.5.0 tree and **neither was reachable
from the entry point**: `dist/proxy/index.js` never called `describeKey()`, so the shipped binary
printed no key line at all, and `new GovernanceProxy({...})` never passed `ephemeral`, so the flag was
parsed and discarded. Both are now wired, and the integration test below drives the built artifact
rather than the source, which is what catches this class of defect. A declared flag the entry point
does not read is not a feature.

### Tests

- `tests/sep/gateway-key.test.ts` (17): env key, key file, precedence when both are set, an invalid
  value, an unreadable file, malformed file contents, the unconfigured case, `forceEphemeral`,
  `fallbackSeed` identity across all three ephemeral paths, the default warning sink being
  `console.error` and never `console.log`, the log prefix, and that no path emits key material.
- `tests/integration/proxy-gateway-key.test.ts` (7): drives the **built** `dist/proxy/index.js` as a
  real child process. One key file, two processes, identical public key on the banner and zero
  warnings; the env var and the key file agree; unconfigured rotates between runs and says so;
  `--ephemeral` overrides a configured key; an invalid key warns, falls back, and still announces what
  it signs with; the seed appears in neither stream; the key line is on stdout and the warning on
  stderr.
- Suite: **404 → 428** tests across 45 → 47 files. SEP conformance 6/6. `check:pack` clean.

### Documentation corrected in the same release

`DEPLOYMENT.md` §2 and `THREAT_BOUNDARY.md` item 4 ship inside this tarball and described the *old*
proxy behaviour in the same breath as the new. The §2 comparison table had been updated in one cell
while the two paragraphs under it still told operators the proxy ignores both variables; `README.md`
still said so outright. All three are now consistent and **version-scoped**, so a reader running 3.5.0
or earlier still gets the truth for the version they are running rather than a claim that only holds
after upgrading. README test counts updated to the recomputed figure.

## 3.5.0 | 2026-08-29

**Version ruled 2026-08-29.** `3.4.0` was claimed by two different trees ~93 commits apart, so
publishing either line under that number would permanently burn it for the other. This line ships as
**3.5.0** and `3.4.0` is abandoned unpublished. The 2026-08-28 safety corrections below and the 3.4.0 work completed 2026-07-31
release together; npm `latest` has been 3.3.3 since
2026-07-03.

### Behavior change: TTL expiry now fails closed

**If you rely on measurement continuing after an artifact's TTL lapses, this release breaks that.**
Founder decision D1, ruled 2026-08-29.

Previously `Portal.measure()` treated TTL expiry as *graceful degradation*: it moved the portal to
`SAFE_STATE`, logged the reason, and **kept accepting measurements indefinitely**. An expired artifact
therefore went on being measured, and the receipt recorded no enforcement because none occurred.

Now TTL expiry sets `TERMINATED`, exactly as the sibling revocation branch always has; TTL was the
odd one out, not the new behavior. Concretely:

- The first post-expiry `measure()` returns `ttl_ok: false`, `degraded: true`, and the portal is
  `TERMINATED`.
- **Any subsequent `measure()` throws `Portal is terminated`.** Re-attestation is the only way back.
  Callers that looped on `measure()` past expiry must handle this.
- `measure_integrity` now seals `enforcement_action: 'TERMINATE'` on TTL expiry, and that is accurate:
  termination occurs. The invariant across every version of this code is unchanged; the
  receipt says what actually happened. Only the underlying behavior moved.
- The `TTL_EXPIRED` degradation entry is still written. It is the forensic record of *why* the portal
  terminated, and dropping it would trade one honesty problem for another.

**Semver note, stated plainly:** this is a behavioral break and a strict reading argues for a major
version. It ships as a minor because the previous behavior contradicted the documented intent, and
because no released consumer depends on post-expiry measurement (npm `latest` has been 3.3.3 since
2026-07-03). If that reading is wrong for your deployment, pin `3.3.3`.

Found while implementing this: `tests/core/fail-closed.test.ts` contained a test named
**"fail-closed: expired TTL blocks execution"** that asserted `SAFE_STATE`, the state in which
measurement *continues*. A test whose name claimed the boundary blocked execution had been green while
proving it did not. It now asserts termination and that a second call throws. Six other assertions
across four files encoded the old behavior and were updated with it; all were seen to go red before
going green.

Checked and unchanged: no shipped document and no public page makes a TTL enforcement claim, so this
change corrects no external copy.

### Documentation: proxy key-persistence claims corrected

`DEPLOYMENT.md` and `THREAT_BOUNDARY.md` ship inside this tarball, and both described key persistence
that **`aga-proxy` does not implement**. DEPLOYMENT §1 is explicitly about the proxy; §2 then told
operators to set `AGA_GATEWAY_KEY` / `AGA_GATEWAY_KEY_FILE`, said the ephemeral fallback "warns on
stderr", and pointed at `get_server_info`. For the proxy none of that is true; an operator following
it pinned a key that rotates on the next restart.

- `GovernanceProxy` calls `generateSigner()` unconditionally in its constructor: no key CLI option, no
  environment variable, no signer through `ProxyServerOptions`. Two runs with an identical
  `AGA_GATEWAY_KEY` produce different gateway public keys (measured). `dist/server.js` carries the
  `EPHEMERAL gateway signing key` stderr warning; `dist/proxy/` has none.
- `THREAT_BOUNDARY.md` §3.4 previously described key persistence as mitigated in 3.0 while §3.1–3.3 are
  marked as proxy-specific and §3.4 was not, so it scanned as covering the package. A residual-risk
  register must not record an unmitigated risk as mitigated. It now states the asymmetry.
- Both files gained an entry-point comparison table, and record that a verifier handed a key taken from
  the bundle under test will still print `provenance verified`; that check is **circular**, and only a
  key obtained beforehand proves issuance.

**KNOWN LIMITATION, unchanged in this release:** `aga-proxy` still has no way to persist its signing
key, so proxy-issued bundles are integrity-verifiable but **not provenance-pinnable across restarts**.
`aga-mcp-server` (the stdio server) is unaffected and persists normally. Closing the proxy gap is
runtime work that is deliberately out of scope here.

### Honesty + safety fixes (2026-08-28)

- **Security: two HIGH-severity production advisories cleared, both newly in range.** `npm audit
  --omit=dev --audit-level=high` was **failing** on this branch:
  - `fast-uri`: GHSA-v2hh-gcrm-f6hx (host confusion via backslash authority delimiter, CVSS 7.5).
    **The 3.4.0 entry below is not wrong about what it did**; it refreshed `fast-uri` to 3.1.4, which
    was clean at the time. The advisory range has since **widened to `<3.1.5`**, so the pinned version
    became vulnerable without anything in this repo changing. Now overridden to `^3.1.5` (resolves 3.1.6).
  - `ip-address`: GHSA-mwp4-54f8-5fhr (Address4 decodes leading-zero octets as decimal while
    resolvers decode them as octal; SSRF / trust-boundary bypass). Overridden to `>=10.3.1`
    (resolves 10.5.0). Reached via `@modelcontextprotocol/sdk` → `express-rate-limit`.
  - `hono`: the existing `>=4.12.25` override no longer covered a moderate CORS ReDoS whose range
    extends to `<4.12.34`; bumped accordingly (resolves 4.13.5).

  Production dependencies are once again **clean at all severities** (`npm audit --omit=dev`:
  found 0 vulnerabilities), which is what the 3.4.0 entry claims; that claim had silently gone false.
  **This is a standing hazard worth naming: a dependency claim is only true as of the day it was
  measured.** Advisory ranges widen over unchanged code, so a "clean" statement in a changelog decays
  on its own. Re-run the audit immediately before publishing, not once at RC time.
  Verified after the change: suite 404/404, `npm run build` clean, cross-stack 61/61.

> Resolved 2026-08-29: this line ships as **3.5.0**; `3.4.0` is abandoned unpublished so the number
> stays free for the other tree. See the release heading above.

- **TTL expiry no longer signs an enforcement that never happened.** `measure_integrity` sealed
  `enforcement_action: "TERMINATE"` into a signed receipt on TTL expiry and described the branch as
  "fail-closed termination". Nothing terminates: the portal degrades to `SAFE_STATE` and keeps
  accepting measurements, and `portal.enforce()` is never called on that path; nor *can* it be, since
  it throws unless the state is `DRIFT_DETECTED`. Post-expiry calls kept succeeding and kept minting
  fresh receipts, each asserting a termination that did not occur. The receipt now records what
  actually happened. The sibling revocation branch was already honest and is unchanged.
  **Not changed here:** whether TTL expiry *should* hard-terminate and force re-attestation. That is an
  open product decision; until it is ruled, the record must not claim a behavior the code lacks.
- **`aga-proxy export --output` no longer destroys an existing file.** Pointing `--output` at an
  existing path silently truncated it and exited 0 reporting success; an ordinary path, no symlink,
  no attacker, on the very artifact a verifier consumes. Export is now exclusive-create by default;
  replacing a file requires an explicit `--force`.
- **A malformed `--pubkey` is now a hard error (exit 2) instead of a silent downgrade.** A truncated or
  mistyped key previously produced `VERIFIED (integrity only)` at exit 0, so an operator who intended
  to pin provenance got a green result. The reference verifier has always guarded this; the guard had
  never propagated to the CLI that becomes the published package.
- **The cross-stack release gate now exercises the pinned path.** The corpus had no wrong-pin case, and
  the harness collapses each stack to VERIFIED/FAILED without reading `issuerVerified`, so a verifier
  that silently discarded the pin still read VERIFIED and the gate stayed green. A valid-but-wrong pin
  control was added; all six verifiers agree FAILED across 61 cases.
  Recorded, not fixed: on a 64-hex pin that is **not a valid curve point**, the stacks split 1-vs-5 on
  whether that means "no pin" or "a pin that cannot match". Needs a spec ruling on malformed-pin
  semantics before "six verifiers agree" is stated without qualification.

### Included from the abandoned 3.4.0 line (work completed 2026-07-31, never published)

> **Not published.** This header previously read as a dated, shipped release. It is not on npm and has
> not been since the work was completed. Nothing below is available to a consumer running
> `npm install @attested-intelligence/aga-mcp-server`, which still resolves 3.3.3.

- **Verification now fail-closed rejects integers outside ±2^53 in receipt/checkpoint numeric fields; bundles previously VERIFIED may now FAIL; this closes the cross-language verdict split.** JavaScript loses integer precision beyond `Number.MAX_SAFE_INTEGER`, so a bundle carrying e.g. `leaf_count > 2^53` could VERIFY in the JS stack on bytes the Go and Python verifiers read as a different number. Every stack now rejects the same out-of-range bundles at the same floor.
- Security: cleared GHSA-frvp-7c67-39w9 (`@hono/node-server` < 2.0.5, Windows encoded-backslash path traversal in `serve-static`, moderate): `@modelcontextprotocol/sdk` bumped to `^1.30.0` (resolves `@hono/node-server` 2.0.12) and an `overrides` pin holds `@hono/node-server` at `>= 2.0.5`. Production dependencies (`npm audit --omit=dev`) are clean at all severities; `body-parser` (2.3.0) and `fast-uri` (3.1.4) transitives refreshed in the same pass.
- Verifier CLI entry guard (developed in this repo, shipping alongside in `@attested-intelligence/aga-verify` 2.2.0): the CLI now runs only when the verifier module itself is the executed entry script (resolved-path identity against `import.meta.url`), replacing a substring check that ran the CLI, hijacking stdout and calling `process.exit()`, whenever the entry script's path merely contained `verify`.
- Regression coverage for the safe-integer floor above (`tests/sep/safe-integer-floor.test.ts`): a consistently re-signed bundle carrying a numeric field isolates the floor from the signature and structural checks, so removing the floor flips the verdict and the suite goes red. The cross-stack corpus also gains the ±2^53 and non-finite raw-literal cases (all six verifiers agree FAILED).
- Proxy CLI hardening: an unrecognized `--profile` value now exits 2 listing the valid names (`permissive`, `standard`, `restrictive`) instead of silently falling back to `permissive`; starting with an `audit_only` policy prints a loud multi-line stderr banner stating that every call is permitted and recorded and no call is denied in that mode. The default profile is unchanged. `aga-proxy run` (a documented foreground alias of `start`) is fixed; it exited 1 on every invocation from 3.0.0 through 3.3.3 because of a stray-argument delegation bug, and now shares the `start` implementation directly; `policy switch` gained the same own-property profile guard as `start`.
- MCP registry: `package.json` gains `"mcpName": "io.github.attestedintelligence/aga-mcp-server"` for npm package-ownership validation by the official registry.

## 3.3.3 | 2026-07-03

- Internal source-comment cleanup only: **no runtime, verifier, or evidence-bundle change** (behavior is byte-identical to 3.3.2).
- CI: added a production-only dependency-CVE audit gate (`npm audit --omit=dev` plus an OSV scan) to both the build and pre-publish flows; dev-only advisories never ship and are excluded from the gate.
- CI: tightened workflow token permissions to least-privilege (`contents: read`).
- Release hygiene: the pack guard now scans the emitted `dist/` content directly, not just the pack manifest, so a stray marker cannot slip through even if the manifest drifts.
- Docs: README documentation links normalized to absolute URLs, and the Live Gateway URL corrected to `aga-mcp-gateway.attested-intelligence.workers.dev`.

## 3.3.2 | 2026-07-02

- Added out-of-process evidence export from a running proxy: `aga-proxy start` opens a loopback-only (`127.0.0.1`) read-only control channel, and a separate `aga-proxy export` invocation fetches the same signed bundle the live proxy would emit. The in-memory ledger still does not survive a proxy restart; the exported signed bundle remains the durable record.
- Hardened proxy export: a gateway-identity header, an evidence-bundle shape guard, and an honest banner and docs pass.
- CI: the verifier's zero-import guard is now actually enforced (previously a silent no-op).

## 3.3.1 | 2026-07-01

- Extended the release pack-guard content scan to ten high-confidence "must never ship" markers.
- Wired npm build-provenance and attestation verification into the release workflow (checkable by consumers with `npm audit signatures`).
- Brought the standalone `aga-verify` verifier into the same provenance flow.

## 3.3.0 | 2026-06-29

- Exposed the offline verifier as a library API through the `./verify` and `./sep` subpath exports (previously reachable only via the CLI).
- Honest-scoped the package description and keywords (removed a turnkey-enforcement overclaim).

## Earlier releases

- **3.2.0** introduced the algorithm-agile verifier and the v2 `ML-DSA-65+Ed25519-SHA256-JCS` composite profile (a NIST FIPS-204 ML-DSA-65 plus RFC-8032 Ed25519 signature, both of which must verify), selected per-bundle with a `VERIFIED / FAILED / UNSUPPORTED_PROFILE` trichotomy. The v1 `Ed25519-SHA256-JCS` profile remains the default the gateway emits.
- For the full pre-3.3.0 history, see the tagged releases and `git log` in the repository.
