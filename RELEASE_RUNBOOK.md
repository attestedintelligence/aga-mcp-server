# Release Runbook — `@attested-intelligence/aga-mcp-server`

How a release is cut and published, with provenance, so any maintainer can repeat it. The npm publish
runs **only** through GitHub Actions OIDC trusted publishing (no stored token, no local `npm publish`)
— that is what produces the SLSA build provenance.

## Pre-publish gates (must be green)

- `npm run check` → build + lint + **428 tests** (3.6.0; recompute per release, never cite a remembered number) + SEP conformance (6/6) + **`check:pack`**
  (positive path allowlist: exactly `dist/` + the allowed docs + `package.json`, no forbidden
  artifacts, every required entry point present).
- The maintainer's content review of the packed tarball, run before publication against the rule
  set whose version digest `scripts/check-pack.mjs` records, reads zero.
- `npm run conformance:cross-stack` → **6 verifiers agree on the 54 object-level cases (5 on the 7 raw-byte cases; 61 total)**.
- The release workflow runs BOTH as required gates before it will publish.

## Cutting a release

1. Land the change on `main`; bump `package.json` `version` (patch for docs/fixes, minor/major per
   semver). Commit + push.
2. Run the **release** workflow at
   `https://github.com/attestedintelligence/aga-mcp-server/actions/workflows/release.yml`
   (or `gh workflow run release.yml -R attestedintelligence/aga-mcp-server -f ...`):
   - **dry run first:** `dist_tag=rc`, `provenance=true`, `dry_run=true` → confirms gates + pack, publishes nothing.
   - **soak on rc:** `dist_tag=rc`, `provenance=true`, `dry_run=false` → publishes under the `rc` tag.
   - **promote to latest** once vetted, signed in to npm with publish rights:
     `npm dist-tag add "@attested-intelligence/aga-mcp-server@<version>" latest`, and the same for
     aga-verify if it was released. That moves a tag and publishes nothing, so the published artifact
     and its provenance are unchanged. The workflow does not promote: it refuses `promote_only=true`,
     because a tag move is not an OIDC publication. A second `npm publish` of a version that npm
     already has fails with `EPUBLISHCONFLICT`.
3. Deprecate superseded lines if needed: `npm deprecate "@attested-intelligence/aga-mcp-server@<range>" "<reason>"`.
4. Verify: `npm view "@attested-intelligence/aga-mcp-server" version dist-tags` and `npm audit signatures`.
5. Publish the MCP registry entry once npm's `latest` is the new version. Read
   `config/mcp-registry-entry.json` against the release first, because a published entry cannot be
   changed. Then run the **registry** workflow on `main`
   (`gh workflow run registry.yml -R attestedintelligence/aga-mcp-server`) and approve its `publish`
   job. A waiting run publishes the entry of its own commit: if the text has changed on `main` since,
   reject that run and start a new one. The run takes the version from `package.json`, refuses one
   that is not npm's `latest`, and reads the registry back; do not move that tag while it is going. A
   run that a push starts compares with npm when it runs: before the promotion it publishes nothing.
   If 3.6.2 is still active in the registry and has no message, the `publish` job then tries to mark
   it deprecated; the summary has the result.
   The registry takes `io.github.attestedintelligence/…` from any GitHub Actions workflow of this
   account that can ask for an identity token (`id-token: write`), whatever its repository. The
   approval guards this workflow and not the name, so give no workflow of another repository of the
   account that permission without an approval of its own.

## Provenance hardening (recommended for the next release)

The workflow currently builds from the **checked-out branch ref** (`main`). The commit binding is
cryptographically solid, but a cleaner posture is to dispatch the release from an **immutable git
tag** (e.g. `v3.0.2`) so the published provenance subject binds to a tag that cannot move:

- Tag the release commit: `git tag -a v<ver> -m "<ver>" && git push origin v<ver>`.
- Run the workflow against that tag (workflow_dispatch `ref`), so the SLSA subject pins the tag.
- This repo now carries a permanent `v3.0.2` tag capturing the canonical SEP format (spec + golden
  vectors + the three reference verifiers) — the durable, vendor-independent reference point.

## Python companion (`aga-governance`, PyPI)

Separate package, founder-credentialed. Build + guard, then upload:
`python -m build && python scripts/check_pack.py` (must print OK) `&& python -m twine upload dist/*`.
The sdist is restricted to `src/aga` + README + LICENSE + pyproject (no tests/testdata/internal docs).
Rollback is **yank + fixed patch version**, never deletion-reliance (mirrors the npm posture).

## Never

- No local `npm publish` (loses provenance + fails the trusted-publisher config).
- No publish if `check:pack` or the cross-stack gate is red.
- No publish before the maintainer's content review of the packed tarball reads zero. The path gates
  in `scripts/check-pack.mjs` prove their own checks with `node scripts/check-pack.mjs --selftest`.
