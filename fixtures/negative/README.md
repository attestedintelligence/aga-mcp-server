# Negative corpus for the verification rule

Vectors for [`VERIFICATION_RULE.md`](../../VERIFICATION_RULE.md): for each case, a bundle, the pin passed with it, any options passed after them, the verdict and exit code the rule expects from each verifier, and, for the 30 vectors of the first run, what each verifier was predicted to return before that run. The 31 vectors added on 2026-12-04 for the second reader's findings are marked `added` and carry no prediction; `pin-noncanonical-y` was named `pin-not-a-point` in the first run, whose files keep that name.

| File | What it is |
|---|---|
| [`corpus.json`](corpus.json) | Every vector: the rule it tests, where the case comes from, how it is built, the predicted and expected result per verifier, and the source lines behind each prediction. |
| [`PREDICTIONS.md`](PREDICTIONS.md) | The predictions as a table, filed before the first run. |
| [`generate.mjs`](generate.mjs) | Builds every vector, deterministically, from public test keys. |
| [`run.mjs`](run.mjs) | Runs every verifier's command line on every vector and writes `RESULTS.md` and `results.json`. |
| [`component-control.mjs`](component-control.mjs) | Shows that the S2 component vectors fail a verifier that checks only one component: two copies of the JavaScript reference, each skipping one component, return VERIFIED on the vectors whose wrong component they skip. |
| [`gate-control.mjs`](gate-control.mjs) | Shows that the gate can fail: a changed expected cell fails it and a deleted one stops the run. |
| [`mutate.mjs`](mutate.mjs) | The mutation job: for one verifier, disables each rule check in turn by a source patch, rebuilds the verifier, runs the corpus and reports which patches change no vector's verdict. |
| [`mutants.mjs`](mutants.mjs) | Its catalogue: the rule's checks, each with its clause, and for each verifier the patch that disables each one, or the reason it has no separate code for it. |
| [`vectors/`](vectors/) | The generated bundles, `pins.json` (the pin passed with each, or null) and `vectors.sha256`. |
| [`FIRST-RUN.md`](FIRST-RUN.md) | The first run's results, against the verifiers before any change, and the investigation of every cell that differed from the predictions. |

The verifiers are the runtime (`aga-proxy verify`), `aga-verify`, and the JavaScript, Go and Python reference verifiers under [`aga-receipt-spec/verify/`](../../aga-receipt-spec/verify/), where `v2/verify-v2.go` is the Go verifier that also implements S2. The Python columns are reported for information; the rule does not yet hold the Python verifiers.

## Running it

The [`negative-corpus`](../../.github/workflows/negative-corpus.yml) workflow checks that the committed vectors equal a fresh generation (and, as a control, that the check fails on a changed vector), runs every verifier on them on Node 22, 24 and 26 with Go 1.27, gates on the rule, runs both control scripts (`gate-control.mjs` shows the gate fails on a changed or deleted expected cell, a wrong rule step, a stale output gap, and a copy of aga-verify that drops its metadata line, prints a verdict its exit code contradicts, or adds text after a failing step name), and uploads the results and the fresh generation as artifacts. By hand, from the repository root, with Node, Go 1.27 or later and Python 3 on PATH:

```sh
npm ci && npm run build
(cd independent-verifier && npm ci && npm run build)
npx tsx fixtures/negative/generate.mjs --check
node fixtures/negative/run.mjs --vectors fixtures/negative/vectors --results /tmp/negative-results --gate
```

`run.mjs` reads each verifier's exit code as the rule's codes (0 verified, 1 failed, 2 usage error, 3 unsupported profile, 4 failed for policy), and for a verifier held to the rule it also reads what the verifier printed: one verdict line that names the verdict its exit code means; failing step names that belong to the rule step the vector's `fails_at` names (`reading`, `step 1` or `step 4`), or for exit 3 and 4 to the support and allow-list checks, and no failing step on a verified result; and one metadata line whose suite class (from `suite_classes`) and key trust match the bundle and the pin on a verified result, with key trust `none` on any other. A cell meets the rule only when both its exit code and its output do. Lines a verifier does not print yet are listed in `output_gaps` with the reason; with `--gate`, a listed gap that the output no longer shows fails the run, so the list is removed when the gap is closed. With `--gate` it exits 1 when any cell held to the rule differs from what the rule expects. Without it the run only observes, as the first run did: a difference from the rule is reported, not failed. Either way it exits 1 if a verifier errors, if the two controls (`s1-valid-pinned` verified and `pin-wrong-key` failed, in the JavaScript reference) do not hold, so that the run can always see both outcomes, if its ML-DSA probe finds nothing on a Node.js of 24.6.0 or later, if a vector lacks an expected cell for a verifier held to the rule, or if the held cells that ran are not every vector times every held verifier run. A vector's `args` (an allow-list, or a usage error) are passed after the bundle and the pin; the Python verifiers do not take them and are not run on those vectors.

aga-verify and the JavaScript reference verify ML-DSA-65+Ed25519-SHA256-JCS through `node:crypto`, which has ML-DSA from Node.js 24.6.0; `corpus.json` marks them `"needs": "node-mldsa"`. On a Node.js without it they do not implement that suite, so on the eighteen S2 vectors that give `without_node_mldsa` they are expected to return that value, UNSUPPORTED_PROFILE (exit 3), and not their expected cell. The mark and the field replace the earlier notation, in which aga-verify's expected cells on the first five of those vectors listed both results separated by `|`; `PREDICTIONS.md`, filed before the first run, keeps it as filed ("V 0 or S 3"). Under the old notation the JavaScript reference had no such allowance, and an S3 from aga-verify on Node.js 24 would have been accepted.

### The mutation map

A vector can only show that a check works if removing the check changes some verdict. `mutate.mjs --verifier <id>` takes each patch of that verifier in [`mutants.mjs`](mutants.mjs), applies it (its text must occur exactly once, or the job stops: the catalogue is stale), rebuilds the verifier (tsc for the runtime, esbuild for aga-verify; `run.mjs` builds the Go verifiers; the JavaScript reference runs from source), runs `run.mjs --only <id>` on every vector, and compares each vector's verdict with the unpatched run's, which must first pass `--gate`. A patch that changes some verdict is killed, and the vectors that changed are listed; one that changes none survives, and so does the check it disables: no vector exercises it alone. The map also lists vectors whose verdict held but whose failing step lines changed. Each verifier has two controls: a patch that reports every step 4 failure as VERIFIED must be killed, and a patch that rewrites code without changing it must survive. Each source file is restored and compared byte for byte after its patch. Without `--gate` the job reports survivors; with it, it fails on a survivor that has neither a vector nor a reason in the catalogue's `SURVIVORS`. The `mutation` job of the workflow runs it for each of the five verifiers held to the rule, on Node 24 and Go 1.27, and uploads `MUTATION-MAP.md` and `mutation.json`.

### On the published bytes

`--only <id>[,<id>...]` runs the named verifiers (the controls then run in each of them), and `--runtime-cli` and `--aga-verify-cli` point the runtime and aga-verify columns at another copy of those command lines, named in the results by `--source`. [`scripts/run-published-corpus.mjs`](../../scripts/run-published-corpus.mjs) uses them: with `--registry` it fetches npm's `latest` of aga-mcp-server and aga-verify, checks each tarball against the registry's integrity value, installs the runtime with its dependencies and install scripts disabled, and runs each package's column. A package is gated on the rule from its first version that applies it, a release after aga-mcp-server 3.6.7 or aga-verify 2.2.3; an earlier version is run and reported only. With `--candidate <aga-mcp-server.tgz> <aga-verify.tgz>` it runs the same path on tarballs packed from the checkout and gates both. The [`published-corpus`](../../.github/workflows/published-corpus.yml) workflow runs the registry form daily and on every push to `main`, and both forms on pull requests that change this path.

## Keys

The bundles are signed with public test keys that protect nothing: the Ed25519 seed of 32 bytes `0x07` that the specification's example vectors use, the composite seeds of [`../cross-stack/generate-v2.mjs`](../cross-stack/generate-v2.mjs) (32 bytes `0x0b` for ML-DSA-65, 32 bytes `0x0d` for Ed25519), and the Ed25519 seed of 32 bytes `0x08` for the wrong-pin control. Never use them for anything else.
