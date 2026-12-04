# First run of the negative corpus

The corpus's first run, against the verifiers as they were before any change. It was filed with the investigation of every cell that differed from the [predictions](PREDICTIONS.md), which were committed before the run.

- **Run:** [`negative-corpus` 47306616689](https://github.com/attestedintelligence/aga-mcp-server/actions/runs/47306616689), 2026-12-04 09:28 UTC, on pull request #29.
- **Source:** branch head `e2e52e7`, tested as GitHub's merge commit `f3fbdbb`, whose parents are that head and `main` `7076807`.
- **Tools:** Node 22.23.5 and 24.22.3 (both legs give the same table and byte-identical vectors), Go 1.26.11, Python 3.14.4 with cryptography or PyNaCl installed (the runner checks for either, and the Python reference column ran).
- **Totals:** observed equals predicted in 202 of 210 cells, and meets the rule in 86 of the 150 cells held to it. No verifier errored, and the controls held.

Each cell gives the verdict and exit code (V verified, F failed, U usage error, S unsupported profile). Bold means the cell differs from what [`VERIFICATION_RULE.md`](../../VERIFICATION_RULE.md) expects; the Python columns are not held to the rule. "(predicted ...)" means it differs from the prediction.

| Vector | runtime | aga-verify | js-reference | go-reference | go-v2 | python-reference | python-stdlib |
|---|---|---|---|---|---|---|---|
| `s1-valid-pinned` | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 |
| `s1-valid-unpinned` | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 |
| `s1-schema-1.0` | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 |
| `s1-one-receipt` | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 |
| `pin-wrong-key` | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `s1-one-receipt-no-directions` | **V 0** | **V 0** | **V 0** | F 1 | F 1 | V 0 | V 0 |
| `s1-receipt-labelled-s2` | **V 0** | **V 0** | **V 0** | **V 0** | **V 0** | V 0 | V 0 |
| `dup-receipt-member` | **V 0** | **V 0** | **V 0** | **V 0** | **V 0** | V 0 | V 0 |
| `dup-envelope-algorithm` | **V 0** | **V 0** | **V 0** | **V 0** | **V 0** | V 0 | V 0 |
| `pin-63-hex` | F 1 | **U 2** | **U 2** | **V 0** | **V 0** | V 0 | V 0 |
| `pin-uppercase` | F 1 | **U 2** | **U 2** | **V 0** | **V 0** | V 0 | V 0 |
| `pin-not-a-point` | F 1 | F 1 | F 1 | F 1 | **V 0** | F 1 | F 1 |
| `ed25519-s-plus-l` | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `ed25519-noncanonical-identity-forgery` | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `canon-decomposed-valid` | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 |
| `canon-composed-swap` | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `canon-nonascii-member-names` | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `suite-unknown-well-formed` | **F 1** | **F 1** | **F 1** | **F 1** | **F 1** | F 1 | F 1 |
| `suite-malformed-space` | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `suite-malformed-number` | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `schema-unknown` | **V 0** | **V 0** | **V 0** | **V 0** | **V 0** | V 0 | V 0 |
| `schema-malformed` | **V 0** | **V 0** | **V 0** | **V 0** | **V 0** | V 0 | V 0 |
| `schema-absent` | **V 0** | **V 0** | **V 0** | **V 0** | **V 0** | V 0 | V 0 |
| `checkpoint-extra-member` | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `s2-valid-pinned` | V 0 | **U 2** (predicted F 1) | **U 2** (predicted S 3) | **S 3** | V 0 | S 3 | S 3 |
| `s2-stripped-mldsa` | F 1 | **U 2** (predicted F 1) | **U 2** (predicted S 3) | **S 3** | F 1 | S 3 | S 3 |
| `s2-swapped-components` | F 1 | **U 2** (predicted F 1) | **U 2** (predicted S 3) | **S 3** | F 1 | S 3 | S 3 |
| `s2-relabel-s1-ed-half` | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `s2-receipt-labelled-s1` | **V 0** | **U 2** (predicted F 1) | **U 2** (predicted S 3) | **S 3** | **V 0** | S 3 | S 3 |
| `s2-pin-ed-half` | F 1 | F 1 | **S 3** | **S 3** | **V 0** | S 3 | S 3 |

## The 8 cells that differed from the prediction

They have one cause. aga-verify and the JavaScript reference each require `--pubkey` to be 64 lowercase hex characters, and both exit 2 before reading the bundle when it is not (`independent-verifier/verify.ts:320-326`, exit at `:386`; `aga-receipt-spec/verify/verify-sep.mjs:243-246`). An S2 pin is the 3984-character composite key, so all four S2 vectors pinned with it (`s2-valid-pinned`, `s2-stripped-mldsa`, `s2-swapped-components`, `s2-receipt-labelled-s1`) end there in both tools.

- **JavaScript reference:** the prediction assumed its unsupported-profile check (`verify-sep.mjs:255`) runs first, but that check comes after the pin check.
- **aga-verify:** the prediction was FAILED, from the S1-only algorithm check, which the run never reaches.

The vectors and the harness are not the cause. The one S2 vector pinned with 64 hex characters, `s2-pin-ed-half`, passed the pin check and reached the unsupported-profile check in the JavaScript reference, as predicted.

**Consequence:** today a relying party cannot pin an S2 key in either tool. Under the rule, a command line reads the envelope's suite before it judges a pin (step 1); that is T1.2's change. The filed predictions are left as they were.

## Where the verifiers differ from the rule

64 cells, each counted once under the cause that decided it. Each class is a T1.2 change, and each fix lands with the vector that exposes it. The rule holds all five verifiers to S2, so a verifier that does not implement S2 differs from it on every S2 vector it does not fail for another reason.

| Class | Cells | Where |
|---|---|---|
| `schema_version` is not read | 15 | `schema-unknown`, `schema-malformed` and `schema-absent`, in all five |
| S2 is not implemented, or an S2 key cannot be pinned | 14 | aga-verify and the JavaScript reference exit 2 on the four vectors pinned with the full S2 key (8 cells, explained above); the Go reference returns unsupported on those four and on `s2-pin-ed-half` (5); the JavaScript reference returns unsupported on `s2-pin-ed-half` (1) |
| A repeated member name is accepted, last value kept | 10 | `dup-receipt-member` and `dup-envelope-algorithm`, in all five |
| A malformed pin is a usage error (exit 2), or is dropped and only integrity is checked (VERIFIED) | 10 | `pin-63-hex` and `pin-uppercase`: aga-verify and the JavaScript reference exit 2, both Go verifiers return VERIFIED (8); go-v2 also drops a 64-hex pin that is not a key (`pin-not-a-point`) and a 64-hex pin on an S2 bundle (`s2-pin-ed-half`) (2) |
| A receipt's own suite label is not read | 7 | `s1-receipt-labelled-s2` in all five; `s2-receipt-labelled-s1` in the two verifiers that implement S2, the runtime and go-v2 |
| An unregistered, well-formed suite is FAILED, not unsupported | 5 | `suite-unknown-well-formed`, in all five |
| A missing `directions` is read as an empty array | 3 | `s1-one-receipt-no-directions`, in the runtime, aga-verify and the JavaScript reference (the Go verifiers already fail it) |

Everything else already meets the rule:

- **Every verifier:** the controls; the non-canonical Ed25519 vectors (S + L, and the identity-key forgery); the canonicalization vectors; malformed suites; the checkpoint member set; S2 relabelled as S1.
- **The two S2 verifiers (runtime and go-v2):** stripped and swapped components.
- **The runtime:** a pin that is not a valid key. `fixtures/cross-stack/run-all-stacks.mjs:99-110` records the runtime as reading that case VERIFIED; it now returns FAILED (`src/sep/verify.ts:136-142`), and the only verifier that drops such a pin is go-v2. That comment is out of date, and T1.2 corrects it.
