# aga-receipt-spec

The reference verifiers, test vectors and JSON Schemas for AGA evidence bundles. The specification is [SPEC.md](../SPEC.md).

- `verify/`: verifiers in JavaScript (`verify-sep.mjs`), Go (`verify.go`, and a second one in `v2/`) and Python (`verify.py`).
- `vectors/`: `aga_evidence_bundle_vectors.json`, with the script that makes it, and `jcs-rfc8785-vectors.json` for the canonical form.
- `schema/`: JSON Schemas, for illustration. They are not the specification: most of their rules are looser, a few are stricter.
- `examples/`: `ts-evidence-bundle.json` and `python-evidence-bundle.json` are bundles from before the signed checkpoint, which verifiers now refuse.

The other files in `examples/`, and `vectors/aga_test_vectors.json`, belong to an older format, a length-prefixed continuity chain that nothing in this repository writes. Its specification is kept [at commit 8149781](https://github.com/attestedintelligence/aga-mcp-server/blob/8149781ade093bdf660e144479d4f4383d8d37e7/aga-receipt-spec/spec.md).

This folder is licensed under [Apache-2.0](LICENSE), and so is [SPEC.md](../SPEC.md). The rest of the repository is under the MIT licence.
