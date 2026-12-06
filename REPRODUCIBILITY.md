# Reproducibility: regenerating `dist/` and the published tarball

Current runtime release: 4.0.0 (released YYYY-MM-DD). Its publication commit, run, attestations and registry `dist.integrity` are recorded here after it is published. The previous release, 3.6.7, was published December 4, 2026 by `.github/workflows/release.yml` from `main` at commit `7076807058f6a04a2063902a1eb59f03e9f14ab7` (run 47433762220), with an SLSA v1 provenance attestation and an npm publish attestation; registry `dist.integrity` `sha512-oAoE2gn89NJVlgf10fbEcDJx5lxBeERJkjObAnKvN6lOUkkJ5O6bcvrheWh6EZP8t3GGpZwNpUIRv4kkP6PngQ==`. Check it with the provenance commands below, using 3.6.7. The last per-release record in `docs/qualification/` is the [3.6.6 qualification, archive and provenance record](docs/qualification/runtime-3.6.6.md), published October 3, 2026. Earlier observations below retain their original versions and dates.

Internal process doc (not shipped because the pack allowlist excludes it). It documents how to
regenerate the published artifact from tagged source and how to verify it.

## Toolchain

- Node `>=20`, npm (the lockfile pins every dependency, incl. `typescript`).
- No other toolchain is needed to build or pack. (Go + Python are only needed to *run*
  `npm run conformance:cross-stack`, not to build `dist/`.)
- The vendored `aga-receipt-spec/` directory (regular files, NOT a git submodule) is **not** needed to build or pack; the shipped `dist/`
  does not import it; it is only needed to run the SEP conformance gate (the reference verifier).

## Regenerate `dist/` from tagged source

```bash
git clone <repo-url> aga-mcp-server   # plain clone: aga-receipt-spec is VENDORED (regular files), not a submodule
cd aga-mcp-server
git checkout <commit>       # the commit the version's npm provenance names (see below); tags do not cover every version
npm ci                      # install exactly the locked deps
npm run build               # = rm -rf dist  &&  tsc   (clean build; no stale outputs)
```

**Which commit.** The authority is the npm provenance attestation, not a tag. Every aga-mcp-server version from
3.0.0 through 3.6.2 carries one except 3.3.0, and so do the checked aga-verify versions from 2.1.0 through 2.2.2; 3.0.0-rc.0 and earlier
versions have none. Standalone verifier 2.2.3 was published manually on September 30, 2026, with registry signatures and no SLSA build attestation. Its source commit is 48ca8f4245e0147aea4a2586d3003ea2274b0792; its reviewed npm tarball SHA-256 is f7174a66426f236e483383798db27d87dbb582e5d6b49d6e65c6d46f6973e642. Version 3.6.3 was published manually on September 30, 2026 and also has no SLSA build attestation; its registry signatures do not supply one. Its 207-member archive matches the reviewed documentation-only proposal, with 205 members unchanged from 3.6.2. Version 3.6.4 uses the provenance-required release workflow and a pre-publish byte comparison against 3.6.3. Confirm its actual registry attestation before relying on provenance; workflow configuration alone is not proof of successful publication. Read the commit with
`curl -s https://registry.npmjs.org/-/npm/v1/attestations/@attested-intelligence%2f<name>@<version>` and decode
the SLSA statement's `resolvedDependencies[].digest.gitCommit`. Tags are a convenience and do not cover every
version (`git ls-remote --tags` lists them). `v3.0.2` names a version that was never published to npm, and
`v3.5.0` points one commit after the commit 3.5.0 was built from; the two differ only in
`.github/workflows/release.yml`.

## Produce the publishable tarball

```bash
npm pack                    # writes attested-intelligence-aga-mcp-server-<version>.tgz
# or, for a provenance-attested release, the CI workflow .github/workflows/release.yml
```

## Determinism

`dist/*.js`, `dist/*.d.ts`, and the source maps are a **deterministic** function of `src/` +
`tsconfig.json` + the pinned `typescript` version; two clean builds from the same source produce
**byte-identical** files.

The **whole `.tgz`** reproduces too. `npm pack` writes fixed timestamps into the tar headers and the
gzip header, so packing the same tree twice gives the same bytes, and the same `integrity` (sha512).
An earlier version of this page said the gzip wrapper carried a build timestamp. That was wrong.
Measured 2026-09-25: 3.6.0, 3.6.1 and aga-verify 2.2.0 and 2.2.1 were each rebuilt from the commit their
provenance names, with Node 20 on Windows (CI builds on Ubuntu). Each rebuilt `.tgz` had the sha512 that
the registry's `dist.integrity` and the attested digest give. When the whole-file hash does differ, the
per-file manifest finds which file:

```bash
# In each build, extract and hash every packed file:
tar -xzf *.tgz && find package -type f -print0 | sort -z | xargs -0 sha256sum > MANIFEST.txt
# Two clean builds (or a fresh clone) must produce identical MANIFEST.txt.
```

## Demonstrated

A from-clean-clone build was compared against the working-tree build: the per-file SHA-256
manifest of the packed contents is identical. The exact commands run and the diff result are recorded
in the F0 report / commit for item 5. The 2026-09-25 rebuild (above) went further: whole-tarball equality
with the published versions.

## Determinism + trust-surface notes (for a skeptic reproducing this)

- **Line endings (cross-platform determinism).** A committed `.gitattributes` forces `eol=lf` and
  `tsconfig.json` pins `"newLine": "lf"`, so `dist/` is byte-identical whether built on Linux, macOS,
  or Windows. (Historically, a default Windows checkout with `core.autocrlf=true` leaked CRLF from a
  source template literal into `dist/storage/sqlite.js`, breaking the per-file manifest match on
  Windows only. The published artifact was always the LF build; the `.gitattributes` makes every
  fresh checkout reproduce it.)
- **Dependency surface (counted from `package.json` and `package-lock.json`).** 6 *direct* production
  dependencies (`@modelcontextprotocol/sdk`, `@noble/ed25519`, `@noble/hashes`, `@noble/post-quantum`,
  `commander`, `zod`) plus the optional `better-sqlite3`; about 100 packages installed in total, about
  135 with the optional storage driver (the bulk pulled by `@modelcontextprotocol/sdk`, which carries an
  Express-5 HTTP stack used only by the optional HTTP transport). The crypto path is `@noble/hashes`,
  `@noble/ed25519`, `@noble/post-quantum` (the v2 composite profile only) and `node:crypto`. The offline
  reference verifier `aga-receipt-spec/verify/verify-sep.mjs` has **zero** dependencies (Node
  `node:crypto` only): that is the trust-minimized verification path.
- **`npm ci` advisory banner.** A fresh install reports dev-toolchain advisories (vitest/vite/esbuild);
  **none ship**; `npm audit --omit=dev` is clean, and the published package depends only on the 6 direct
  production dependencies above (and the optional `better-sqlite3`). The `canonicalize` package is a dev-dependency (RFC 8785 reference for the JCS conformance
  test) and likewise does not ship.
- **Provenance → commit.** `npm audit signatures` verifies the SLSA provenance; decode the attestation
  to read `subject` (the published tarball digest) and `resolvedDependencies[].digest.gitCommit` (the
  exact source commit); then rebuild that commit and compare the per-file manifest. The full
  repo → commit → source → build → published-artifact loop closes independently.

