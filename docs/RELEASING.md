# Make a release

For the maintainer. The runtime (aga-mcp-server) and aga-verify have separate versions; one run can publish both.

1. **Prepare.** Set the version in the package's `package.json` and lockfile. In its changelog, turn "Unreleased" into that number with the day of release. Merge to `main`.
2. **Qualify.** The merge starts `runtime-qualification.yml`, which packs the runtime and tests it in a container without a network. `release.yml` publishes only a runtime archive that passed there, from the same commit. If the archives have expired, start that workflow again.
3. **Rehearse.** This runs the checks and publishes nothing:

   ```sh
   gh workflow run release.yml -R attestedintelligence/aga-mcp-server -f dist_tag=latest
   ```

   It takes the runtime alone. `-f publish_verifier=true` adds aga-verify, and `-f publish_server=false` leaves the runtime out. Without `dist_tag`, the npm tag is `rc`.
4. **Scan.** Check that run's archives for anything that should not be public, also against the maintainer's rule set, which is not published. `scripts/check-pack.mjs` checks only which files they hold, and records the hash of that rule set. No workflow checks this step.
5. **Publish.** Before anything else is merged, repeat the command of step 3 with `-f dry_run=false`. After the checks, the job `publish` waits until a person approves it in GitHub's environment `publish`. It publishes the checked archives unchanged, with provenance and without a stored npm token, and compares what npm then serves. If that fails, look at npm before retrying: the version may be there.
6. **List.** Once npm's `latest` is the new runtime, read `config/mcp-registry-entry.json` against it: a published entry in the MCP registry cannot be changed. Then start `registry.yml` and approve its job `publish`:

   ```sh
   gh workflow run registry.yml -R attestedintelligence/aga-mcp-server
   ```

   If the text changes on `main` while the run waits, reject it and start another. Do not move npm's `latest` while it runs. The MCP registry accepts an entry under this package's name from any GitHub Actions workflow of the account that has `id-token: write`, in any repository: give no other workflow that permission without an approval of its own.
7. **Tag.** Tag the published commit, `v` or `aga-verify-v` with the number. Draft a GitHub release from the tag with the archive, its provenance and `SHA256SUMS`, then publish it: after that it cannot be changed. No workflow does this.

`release.yml` runs on `main` only and refuses a version that npm already has. Moving an npm tag or deprecating a version takes `npm dist-tag add` or `npm deprecate`, signed in to npm. Do not publish from your own machine: such a version has no provenance. [CHECK-A-RELEASE.md](CHECK-A-RELEASE.md) shows how to check a release.
