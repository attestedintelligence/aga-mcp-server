# Test vectors

AGA (Attested Governance Artifacts) keeps the decisions taken on an AI agent's tool calls in a signed file, called a bundle. A verifier reads a bundle and says whether it holds; [SPEC.md](../SPEC.md) defines both. This folder holds four sets of tests with known answers: six bundles, [negative/](negative/), [cross-stack/](cross-stack/) and [kat/](kat/). None of it is in the npm packages.

S1 and S2 are the signature suites: Ed25519 alone, and ML-DSA-65 together with Ed25519.

Run every command from the repository's root, in a POSIX shell. The six bundles need only Node.js. The rest needs Go 1.27 or later, Python 3 and both packages built. On Windows use WSL for `negative/`: its scripts call Python as `python3` and name the Go programs they build without `.exe`.

```sh
npm ci && npm run build
(cd independent-verifier && npm ci && npm run build)
```

**The keys are public.** The keys of the bundles are made from 32 equal bytes: `0x07` signs S1, `0x0b` (ML-DSA-65) with `0x0d` (Ed25519) signs S2, and `0x01` the six bundles; `0x02`, `0x08` and `0x2a` give wrong keys. They protect nothing: use them for nothing else.

## Six bundles

```sh
node fixtures/run-conformance.mjs
```

The JavaScript reference verifier must accept `valid_minimal` and `valid_denied`, and refuse `tampered` (a changed reason), `truncated` (a receipt removed), `wrong_key` and `small_order_key`.

## negative: 154 vectors for SPEC.md

21 must verify, 116 must fail, 6 are unsupported profiles and 11 are usage errors. Section 7 of [SPEC.md](../SPEC.md) says how to run your own verifier on them. For those of this repository:

```sh
npx tsx fixtures/negative/generate.mjs --check
node fixtures/negative/run.mjs --vectors fixtures/negative/vectors --results /tmp/negative-results --gate
```

The first command rebuilds every vector and compares it with the file here. The second runs the five verifiers held to SPEC.md on every vector, compares exit code and output with [corpus.json](negative/corpus.json), and writes `RESULTS.md` and `results.json`; with `--gate` a difference fails the run. The five are `runtime` (`aga-proxy verify`), `aga-verify`, `js-reference`, `go-reference` and `go-v2`; `--only <id>` picks one. The Python verifier's results are only reported: it is not run on a vector that passes options, and its run with a library for Ed25519 needs one installed.

`"needs": "node-mldsa"` marks aga-verify and the JavaScript reference. They check ML-DSA-65 through `node:crypto`, which has it from Node.js 24.6.0 on. Before that they must give the vector's `without_node_mldsa` answer, UNSUPPORTED_PROFILE.

The [workflow](../.github/workflows/negative-corpus.yml) runs this on Node.js 22, 24 and 26, and shows that the tests can fail:

- `component-control.mjs`: two copies of the JavaScript reference, each skipping one of the two S2 signatures, must wrongly accept the vectors where that one is bad.
- `gate-control.mjs`: a changed or deleted expected result, or output that contradicts the exit code, must fail the run.
- `cli-matrix.mjs`: no argument list with a tampered bundle may exit 0.
- `jcs-check.test.mjs`: every canonicalizer that writes or checks bundles, except that of the Python reference verifier, is compared with a second implementation written from the text of RFC 8785, and planted faults must be caught.
- `schema.test.mjs`: the JSON Schema in `aga-receipt-spec/schema/` must pass every bundle that verifies and refuse the others, except those that the test names because a schema cannot see their fault. Planted faults must be found.
- `cleanroom/run.mjs`: a verifier that an AI model wrote from the text of SPEC.md, before it had seen another verifier or an expected result, must give every expected result, and a copy with a planted fault must be reported.

**Mutation** shows what the vectors can detect:

```sh
node fixtures/negative/mutate.mjs --verifier runtime --vectors fixtures/negative/vectors --results /tmp/mutation
```

[mutants.mjs](negative/mutants.mjs) has 79 or 81 patches for each verifier. Two are controls: one turns failures into VERIFIED and must be caught, one only rewrites code and must survive. Each other disables one check. The script patches the source, rebuilds the verifier, runs every vector and restores the source. A patch that changes no verdict survives: no vector tests that check alone. At commit 8149781, 24 or 25 survived for each verifier; `mutants.mjs` gives the reason for all but the control.

**Published packages.** `node scripts/run-published-corpus.mjs --registry --results /tmp/published` runs the vectors on npm's latest aga-mcp-server and aga-verify. A [workflow](../.github/workflows/published-corpus.yml) does so daily.

**Records.** [FIRST-RUN.md](negative/FIRST-RUN.md) leads to the first run. The [ledger](https://github.com/attestedintelligence/aga-mcp-server/blob/8149781ade093bdf660e144479d4f4383d8d37e7/fixtures/negative/LEDGER.md) of findings names a file of predictions, written on 2026-12-05 and not published, by its SHA-256, so that it can be checked if published: `3f376b96edfb9bc79a7ee3b97c167198fda7c204a97ed22a8fac70ce7158d014`.

## cross-stack: do verifiers in three languages agree?

```sh
npm run conformance:cross-stack
npm run conformance:cross-stack-v2
```

Both need a command named `python`, the first with the `cryptography` package. The first gives S1 bundles to five verifiers in six configurations, since Python runs with that package and without: 54 cases as parsed objects, which hides how a number was spelled. Seven more are given as files to five of the six configurations: the runtime's verifier is not among them, because this script calls it as a library. The second gives 28 S2 cases to the five verifiers named above, and checks that two without S2 answer UNSUPPORTED_PROFILE.

`cross-verify-fixtures.json` holds five S2 signatures with their seeds; `npm test` checks that the runtime makes the same bytes.

[`aga_evidence_bundle_vectors.json`](../aga-receipt-spec/vectors/aga_evidence_bundle_vectors.json) holds valid S1 bundles of 1, 3 and 5 receipts. Each Merkle root was computed twice: by the program that writes the file, and by a formula written out by hand for that size. Keep to that rule when a vector changes: an expected root is confirmed by a second computation, never copied from the program under test.

The [README](cross-stack/README.md) there is kept byte for byte because its hash is time-stamped in [anchors/0002](../anchors/0002/), so parts of it are out of date. The report that it links to is kept [at commit 8149781](https://github.com/attestedintelligence/aga-mcp-server/blob/8149781ade093bdf660e144479d4f4383d8d37e7/docs/qualification/published-verifier-bytes-20261003.md). SPEC.md decides where the two differ, and does not hold Python. The "six verifiers" are the six configurations. No outside party made the "independent" re-audits it mentions, or has reviewed the verifiers.

## kat: known answers for the signature libraries

`kat/` uses NIST's ACVP files for ML-DSA-65, and Project Wycheproof's for ML-DSA-65 and Ed25519. It does not test bundles, or the S2 pair of signatures as one, for which no outside vectors exist. It needs Node.js 24.8.0 or later.

```sh
KAT=$(mktemp -d)
node fixtures/kat/fetch.mjs --dir "$KAT"
node fixtures/kat/kat.mjs --dir "$KAT"
go -C fixtures/kat/go run . -dir "$KAT" -spec "$PWD/fixtures/kat"
```

`fetch.mjs` downloads 7 files at the commits pinned in [SOURCES.json](kat/SOURCES.json) and refuses one of another size or SHA-256. A wrong answer fails the run. So does a group with fewer cases than its floor in [FLOORS.json](kat/FLOORS.json), so that none can stop running unnoticed:

| ML-DSA-65 library | Verify: Wycheproof, ACVP | Make keys: ACVP, Wycheproof | Sign: ACVP, Wycheproof seeds, expanded keys |
|---|---|---|---|
| `node:crypto` (`aga-verify`, `js-reference`) | 210, 15 | not run | not run |
| `@noble/post-quantum` (`runtime`) | 210, 15 | 25, 39 | 15, 101, 73 |
| CIRCL (`go-v2`) | 210, 15 | 25, 39 | 15, 83, 62 |
| Go `crypto/mldsa` (`go-reference`) | 210, 15 | 25, 39 | not run, 100, not run |

A floor is the number of cases that the library can be asked, counted from the files. It is never lowered to make a run pass.

- Ed25519, in `node:crypto` and Go `crypto/ed25519`: 181, or 210 cases less 29 for which either answer is acceptable.
- `node:crypto` is tested for verifying only. The two verifiers in the table make no key and no signature with it. The runtime signs S1 with it, which no vector here tests.
- Wycheproof seeds: 39 of 42 have the right length.
- Signing from seeds: 101 valid cases. 83 give a message, 17 a hash of it made beforehand (external mu), 1 a fixed randomizer. CIRCL has a call for the first kind, Go for the first two.
- Expanded keys: 73 valid cases. CIRCL has a call for 62. Go takes no expanded key, which ACVP's signing cases also need.
- Signing inputs that Wycheproof marks invalid are printed, not judged.

The [workflow](../.github/workflows/kat.yml) has two controls: a file with a byte added or changed must be refused, and with `--plant flip` a wrong answer planted in each Wycheproof verification group must be found. CIRCL must be the version that `go-v2` uses. Not tested: `@noble/ed25519`, which only signs, and the Python libraries.
