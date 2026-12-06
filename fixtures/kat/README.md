# Known-answer tests of the signature libraries

These tests check the libraries the verifiers rely on against third-party vectors: NIST's ACVP vectors for ML-DSA (FIPS 204) and Project Wycheproof's ML-DSA-65 and Ed25519 vectors. They test the libraries, not the verifiers' handling of bundles, and not the composite ML-DSA-65+Ed25519 signature: that framing has no third-party vectors, and its components are tested here one at a time. The negative corpus (`fixtures/negative/`) tests the verifiers.

| File | What it does |
|---|---|
| `SOURCES.json` | Each vector file's repository, pinned commit, path, size and SHA-256. |
| `FLOORS.json` | The matrix below as data: for each implementation, the groups it runs and the least number of asserted cases each must execute. |
| `fetch.mjs` | Downloads each file at its commit and refuses any whose size or SHA-256 differs. |
| `kat.mjs` | The JavaScript implementations. |
| `go/` | The Go implementations: a module of its own, outside the frozen `aga-receipt-spec/` tree, whose CIRCL version the workflow requires to be the v2 verifier's. |
| `../../.github/workflows/kat.yml` | Runs both, with two controls that must fail on every run. |

## The matrix

All ML-DSA groups are ML-DSA-65 with the external interface and pure signing (no pre-hash), the form the composite uses. "Asserted" means a case that disagrees with its expected answer fails the run.

| Implementation | Used by | sigVer (Wycheproof, ACVP) | keyGen (ACVP, Wycheproof seeds) | Deterministic sigGen (ACVP, Wycheproof seeded and expanded keys) |
|---|---|---|---|---|
| `node:crypto` ML-DSA-65 | JS reference, aga-verify | every case asserted; cases with a context run only when a probe shows the context option is honoured, otherwise skipped and counted | not run: the API takes no seed | not run: the API takes no fixed randomiser |
| `@noble/post-quantum` 0.6.1 `ml_dsa65` | runtime (signs and verifies) | every case asserted | every valid case asserted | every valid case asserted, including external-mu and given-randomiser cases |
| CIRCL `mldsa65` (v1.6.3) | Go v2 verifier | every case asserted | valid cases asserted; seeds not 32 bytes long skipped (the API takes a 32-byte array) | valid cases asserted; external-mu and given-randomiser cases skipped (no such call) |
| `node:crypto` Ed25519 | all three JavaScript verifiers | valid and invalid asserted; "acceptable" observed | not applicable | not applicable |
| Go `crypto/mldsa` ML-DSA-65 (Go 1.27) | Go reference verifier (`verify.go`) | every case asserted | valid cases asserted, the public key compared (its `Bytes` is the seed); seeds not 32 bytes long passed and the refusal observed (the API takes a slice) | Wycheproof seeded keys: valid cases asserted, including external-mu cases (`crypto.MLDSAMu`); given-randomiser cases skipped (no such call). ACVP and the expanded-key file not run: the API takes no expanded key |
| Go `crypto/ed25519` | both Go verifiers | valid and invalid asserted; "acceptable" observed | not applicable | not applicable |

`@noble/ed25519` signs in the runtime and is not run here: no verifier verifies with it (the runtime verifies Ed25519 through `node:crypto`, `src/sep/hybrid.ts`), and Wycheproof's Ed25519 vectors are verification vectors. The Python reference is not run: it is informational, outside the rule.

`node:crypto` is called as the verifiers call it: they hand it exactly 1952 bytes of ML-DSA-65 key (`splitComposite` in both), so the adapter refuses another length before importing. The library alone imports a DER key with bytes after the structure and drops them, so Wycheproof's "long public key" (case 70) would verify through a bare import; the runner measures and prints that on every run.

A sign case Wycheproof marks invalid (a key of the wrong length, a context over 255 bytes, a malformed expanded key) is observed, refused or signed, and printed, not asserted: the specification asks for rejections in verification, and these inputs never reach the libraries from the product, which derives its keys from 32-byte seeds.

## The floors

Each floor is the number of cases the implementation can assert from the pinned files, so a group that silently stops running fails. Wycheproof ML-DSA-65 verification has 210 cases, 8 of them with a context, and ACVP's ML-DSA-65 external pure verification group has 15, 14 with a non-empty context: every implementation's floors are 210 and 15. `node:crypto` honours the context option on the Node.js 24 the workflow runs (first run, 2026-12-06, Node.js 24.23.0); on a Node.js that does not, the probe skips those cases and the floor fails, as it should. ACVP keyGen has 25 ML-DSA-65 cases and deterministic external pure sigGen 15. Wycheproof's seeded signing file has 42 key groups, 39 with a 32-byte seed, and 101 valid signing cases; `@noble/post-quantum` asserts all 101, CIRCL the 83 that give a message and no randomiser. The expanded-key file has 73 valid cases; CIRCL asserts the 62 that give a message and no randomiser. Go's `crypto/mldsa` asserts the 100 seeded cases with no randomiser (83 with a message, 17 with an external mu), and its other floors equal CIRCL's. Wycheproof Ed25519 has 210 cases: 117 valid, 64 invalid, 29 acceptable, so 181 asserted.

## The controls

Control 1 runs twice: one byte appended to a fetched file (its size refuses it), then one byte changed in place (the same size, so only its SHA-256 can refuse it). Each time `fetch.mjs --verify-only` must exit 1, refusing that file and passing every other. Control 2 runs both runners with `--plant flip` (Go: `-plant flip`), which adds to each verification group over Wycheproof one valid signature with a bit flipped, expected to verify. Both runs must exit 1, and each runner's mismatch lines must be exactly its three planted cases, with no floor line failing: `node:crypto` ML-DSA and Ed25519 and `@noble/post-quantum` ML-DSA in JavaScript; CIRCL ML-DSA, `crypto/mldsa` and `crypto/ed25519` in Go. A third check requires the Go runner's CIRCL version to be the v2 verifier's, with a control that a changed version is told apart.

## Changing a pin

A new commit of either source means new sizes and SHA-256 values in `SOURCES.json`, read from the fetched files, and floors recounted from them; a floor is never lowered to make a run pass.
