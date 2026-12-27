# Contributing

AGA (Attested Governance Artifacts) is a format for signed records of the decisions taken on an AI agent's tool calls, with programs that write and check them. It is one person's own work, published as a reference. Reports and changes are welcome.

## Report a fault

**A weakness that someone could misuse:** report it privately, through a channel in [`SECURITY.md`](SECURITY.md), not in an issue. This includes a verifier held to [`SPEC.md`](SPEC.md) that departs from it, and two such verifiers that answer differently on the same bundle and key.

**Anything else:** look in [`LIMITS.md`](LIMITS.md) first. Then [open an issue](https://github.com/attestedintelligence/aga-mcp-server/issues) with the version, what you ran, what you expected and what happened. Never attach a signing key.

## Change something

Send a pull request against `main`; for a large change, open an issue first. Use a Node.js version that `ci.yml` tests.

```sh
git clone https://github.com/attestedintelligence/aga-mcp-server.git
cd aga-mcp-server
npm ci
npm run check    # build, type check, tests, conformance bundles, package contents
npm run verify   # the tests of aga-verify
```

A change must pass every workflow in [`.github/workflows/`](.github/workflows/) that it starts. The main ones:

- `ci.yml` and `conformance.yml`: what both `npm run` commands check, the types in the tests, the examples in `README.md` and section 1 of `docs/USING.md`, run with the packages built here, the versions the documents name, the limits in `LIMITS.md`, each file in `aga-receipt-spec/` against its hash in `aga-receipt-spec.MANIFEST.json`, known advisories on the runtime's dependencies, and that aga-verify has no dependencies.
- `claims.yml`: the lines of "What signs what" in `SECURITY.md` that a clone can decide, by their commands in [`CLAIMS.md`](CLAIMS.md).
- `negative-corpus.yml`: every verifier held to `SPEC.md`, on the [test vectors](fixtures/README.md).
- `kat.yml`: the cryptographic libraries, on vectors of NIST and Wycheproof.

The last two start when a file they name changes, or by hand. No workflow checks these rules in full:

- A change of behaviour comes with a test that fails without it, and a new check with a wrong input that it refuses.
- No change alters a verdict that `SPEC.md` gives (section 10).
- The vectors that `anchors/0002/inclusion.json` names keep their bytes: a time-stamped statement covers them.

## Make a release

For the maintainer. The runtime (aga-mcp-server) and aga-verify have separate versions; one run can publish both.

1. **Prepare.** Set the version in the package's `package.json` and lockfile. In its changelog, turn "Unreleased" into that number with the day of release. Merge to `main`.
2. **Qualify.** The merge starts `runtime-qualification.yml`, which packs the runtime and tests it in a container without a network. `release.yml` publishes only a runtime archive that passed there, from the same commit. If the archives have expired, start that workflow again.
3. **Rehearse.** This runs the checks and publishes nothing:

   ```sh
   gh workflow run release.yml -R attestedintelligence/aga-mcp-server -f dist_tag=latest
   ```

   It takes the runtime alone. `-f publish_verifier=true` adds aga-verify, and `-f publish_server=false` leaves the runtime out. Without `dist_tag`, the npm tag is `rc`.
4. **Scan.** Check that run's archives against the maintainer's rule set, which is not published; `scripts/check-pack.mjs` records its hash. No workflow checks this.
5. **Publish.** Before anything else is merged, repeat the command of step 3 with `-f dry_run=false`. After the checks, the job `publish` waits until a person approves it in GitHub's environment `publish`. It publishes the checked archives unchanged, with provenance and without a stored npm token, and compares what npm then serves. If that fails, look at npm before retrying: the version may be there.
6. **List.** Once npm's `latest` is the new runtime, read `config/mcp-registry-entry.json` against it: a published entry in the MCP registry cannot be changed. Then start `registry.yml` and approve its job `publish`:

   ```sh
   gh workflow run registry.yml -R attestedintelligence/aga-mcp-server
   ```

   If the text changes on `main` while the run waits, reject it and start another. Do not move npm's `latest` while it runs. The MCP registry accepts an entry under this package's name from any GitHub Actions workflow of the account that has `id-token: write`, in any repository: give no other workflow that permission without an approval of its own.
7. **Tag.** Tag the published commit, `v` or `aga-verify-v` with the number. Draft a GitHub release from the tag with the archive, its provenance and `SHA256SUMS`, then publish it: after that it cannot be changed. No workflow does this.

`release.yml` runs on `main` only and refuses a version that npm already has. Moving an npm tag or deprecating a version takes `npm dist-tag add` or `npm deprecate`, signed in to npm. Do not publish from your own machine: such a version has no provenance. The JSON Schema is served at the address in its `$id`, and the file there never changes: a schema with other rules gets another address. [`docs/CHECK-A-RELEASE.md`](docs/CHECK-A-RELEASE.md) shows how to check a release.
