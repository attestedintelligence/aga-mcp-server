# Predictions for the negative corpus

Filed before the corpus was first run. Each cell is what the verifier at the commit that adds this file was expected to return for the vector, read from its source; `why_predicted` in [`corpus.json`](corpus.json) gives the lines. The source column names where the case comes from: the 2026-12-03 verifier audit (F3 to F14), the task's own list, or an earlier note in this repository.

Notation: V 0 verified, F 1 failed, U 2 usage error, S 3 unsupported profile (verdict, then exit code). A cell in bold differs from the result the rule in [`VERIFICATION_RULE.md`](../../VERIFICATION_RULE.md) expects; the Python columns are for information and are not held to the rule.

| Vector | Source | runtime | aga-verify | js-reference | go-reference | go-v2 | python-reference | python-stdlib | Expected |
|---|---|---|---|---|---|---|---|---|---|
| `s1-valid-pinned` | Positive control | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 |
| `s1-valid-unpinned` | Positive control | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 |
| `s1-schema-1.0` | Two present format versions, 1.0 and 2.0 (SECURITY.md line S24 in pull request #28) | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 |
| `s1-one-receipt` | Positive control | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 |
| `pin-wrong-key` | Negative control (fixtures/cross-stack/run-all-stacks.mjs:95) | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `s1-one-receipt-no-directions` | T1.1 list | **V 0** | **V 0** | **V 0** | F 1 | F 1 | V 0 | V 0 | F 1 |
| `s1-receipt-labelled-s2` | Audit F6 | **V 0** | **V 0** | **V 0** | **V 0** | **V 0** | V 0 | V 0 | F 1 |
| `dup-receipt-member` | T1.1 list | **V 0** | **V 0** | **V 0** | **V 0** | **V 0** | V 0 | V 0 | F 1 |
| `dup-envelope-algorithm` | T1.1 list | **V 0** | **V 0** | **V 0** | **V 0** | **V 0** | V 0 | V 0 | F 1 |
| `pin-63-hex` | Audit F11 | F 1 | **U 2** | **U 2** | **V 0** | **V 0** | V 0 | V 0 | F 1 |
| `pin-uppercase` | Audit F11 | F 1 | **U 2** | **U 2** | **V 0** | **V 0** | V 0 | V 0 | F 1 |
| `pin-not-a-point` | fixtures/cross-stack/run-all-stacks.mjs:99-110 (recorded divergence) | F 1 | F 1 | F 1 | F 1 | **V 0** | F 1 | F 1 | F 1 |
| `ed25519-s-plus-l` | T1.1 list: non-canonical Ed25519 encodings | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `ed25519-noncanonical-identity-forgery` | T1.1 list: non-canonical Ed25519 encodings | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `canon-decomposed-valid` | T1.1 list: canonicalization | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 | V 0 |
| `canon-composed-swap` | T1.1 list: canonicalization | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `canon-nonascii-member-names` | T1.1 list: member order by code unit against code point | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `suite-unknown-well-formed` | Audit F3 | **F 1** | **F 1** | **F 1** | **F 1** | **F 1** | F 1 | F 1 | S 3 |
| `suite-malformed-space` | Audit F3 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `suite-malformed-number` | Audit F3 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `schema-unknown` | T1.1 list | **V 0** | **V 0** | **V 0** | **V 0** | **V 0** | V 0 | V 0 | S 3 |
| `schema-malformed` | T1.1 | **V 0** | **V 0** | **V 0** | **V 0** | **V 0** | V 0 | V 0 | F 1 |
| `schema-absent` | T1.1 | **V 0** | **V 0** | **V 0** | **V 0** | **V 0** | V 0 | V 0 | F 1 |
| `checkpoint-extra-member` | T1.1: a checkpoint whose members are not exactly those of its version | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `s2-valid-pinned` | Positive control | V 0 | **F 1** | **S 3** | **S 3** | V 0 | S 3 | S 3 | V 0 (aga-verify: V 0 or S 3) |
| `s2-stripped-mldsa` | T1.1 list: stripped components | F 1 | F 1 | **S 3** | **S 3** | F 1 | S 3 | S 3 | F 1 (aga-verify: F 1 or S 3) |
| `s2-swapped-components` | T1.1 list: swapped components | F 1 | F 1 | **S 3** | **S 3** | F 1 | S 3 | S 3 | F 1 (aga-verify: F 1 or S 3) |
| `s2-relabel-s1-ed-half` | T1.1 list: stripped components | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 | F 1 |
| `s2-receipt-labelled-s1` | Audit F6, F8 | **V 0** | F 1 | **S 3** | **S 3** | **V 0** | S 3 | S 3 | F 1 (aga-verify: F 1 or S 3) |
| `s2-pin-ed-half` | Audit F11 | F 1 | F 1 | **S 3** | **S 3** | **V 0** | S 3 | S 3 | F 1 (aga-verify: F 1 or S 3) |

30 vectors. Of the 150 cells held to the rule, 61 are predicted to differ from it today.
