# aga-receipt-spec

The reference verifiers, test vectors and JSON Schema for AGA evidence bundles. The specification is [SPEC.md](../SPEC.md).

- `verify/`: verifiers in JavaScript (`verify-sep.mjs`), Go (`verify.go`, and a second one in `v2/`) and Python (`verify.py`).
- `vectors/`: `aga_evidence_bundle_vectors.json`, with the script that makes it, and `jcs-rfc8785-vectors.json` for the canonical form.
- `schema/evidence-bundle.schema.json`: the members of a bundle and the form of each, as a JSON Schema (draft 2020-12). A bundle that a verifier of `SPEC.md` finds VERIFIED passes it, if numbers are read as section 1 there says. `verify.py` is no such verifier: it accepts a bundle without `schema_version`, and the schema does not. One that passes still has to be verified: the schema computes no hash and checks no signature. For one receipt alone, use its part `#/$defs/receipt`.

`vectors/aga_test_vectors.json` belongs to an older format, a length-prefixed continuity chain that nothing in this repository writes. Its specification and its examples are kept [at commit 8149781](https://github.com/attestedintelligence/aga-mcp-server/tree/8149781ade093bdf660e144479d4f4383d8d37e7/aga-receipt-spec).

After a change in this folder run `node scripts/receipt-spec-pins.mjs --write` and commit both: CI compares each file with its hash.

This folder is licensed under [Apache-2.0](LICENSE), and so is [SPEC.md](../SPEC.md). The rest of the repository is under the MIT license.
