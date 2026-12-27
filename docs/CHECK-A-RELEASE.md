# Check a release

AGA (Attested Governance Artifacts) is a format for signed records of the decisions taken on an AI agent's tool calls. This repository publishes two npm packages for it: `@attested-intelligence/aga-mcp-server`, built from its root, and `@attested-intelligence/aga-verify`, built from `independent-verifier/`. This page shows how anyone can check that a published package was built from this source, and what that does not show.

You need a POSIX shell, curl, git, Node.js 22 or 24 with npm, and the GitHub CLI (`gh`). No account is needed.

```sh
NAME=aga-mcp-server        # or aga-verify
VERSION=x.y.z              # the version to check
FILE=attested-intelligence-$NAME-$VERSION.tgz
mkdir aga-check && cd aga-check && HERE=$PWD
npm init -y
```

## 1. npm's signature

```sh
npm install --ignore-scripts "@attested-intelligence/$NAME@$VERSION"
npm audit signatures
```

npm checks the registry's signature on the package and on each dependency it installed, and every attestation that exists. It does not report a missing attestation.

## 2. The commit and the run

Most versions carry an SLSA provenance attestation: a signed statement that names the archive by its SHA-512, the commit and the workflow run.

```sh
npm pack "@attested-intelligence/$NAME@$VERSION"
curl -sSf -o attestations.json "https://registry.npmjs.org/-/npm/v1/attestations/@attested-intelligence%2f$NAME@$VERSION"
node -e '
  const fs = require("fs");
  const { bundle } = JSON.parse(fs.readFileSync("attestations.json")).attestations
    .find((a) => a.predicateType === "https://slsa.dev/provenance/v1");
  fs.writeFileSync("slsa.json", JSON.stringify(bundle));
  const { predicate } = JSON.parse(Buffer.from(bundle.dsseEnvelope.payload, "base64"));
  console.log(predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit);
  console.log(predicate.runDetails.metadata.invocationId);
'
gh attestation verify "$FILE" --repo attestedintelligence/aga-mcp-server \
  --bundle slsa.json --digest-alg sha512
```

`npm pack` downloads the published archive. `curl` fails for a version without an attestation. `node` prints the commit (`resolvedDependencies[].digest.gitCommit` in the statement) and the run. `gh` then checks the signature, that the signer was a workflow of this repository, and that the statement names your archive. `--bundle` is there because the attestation is in npm's store, not GitHub's, and `--digest-alg` because the statement holds no SHA-256.

## 3. The same archive from the source

```sh
COMMIT=                    # the one step 2 printed, or one listed below
git clone https://github.com/attestedintelligence/aga-mcp-server source
cd source && git checkout "$COMMIT"
[ "$NAME" = aga-verify ] && cd independent-verifier
npm ci && npm run build && npm pack
cmp "$FILE" "$HERE/$FILE"
```

`cmp` prints nothing when the archives are identical. If they differ, unpack both and compare the files with `diff -r`: another version of Node.js may compress the same files differently. `.gitattributes` and `tsconfig.json` keep line endings at LF, so a build on Windows gives the same bytes. The commits of aga-mcp-server 3.0.0 and 3.0.1 lack this.

Builds on record that gave the published archive:

- aga-mcp-server 4.0.0 and aga-verify 3.0.0, with these commands, in the pull request that became their commit ([run 48162907479](https://github.com/attestedintelligence/aga-mcp-server/actions/runs/48162907479)).
- aga-mcp-server 3.6.0 and 3.6.1 and aga-verify 2.2.0 and 2.2.1, on 2026-09-25, with Node.js 20 on Windows.

A release of `aga-mcp-server` needs two builds, on Node.js 22 and 24, that give the same bytes ([check-runtime-release.mjs](../scripts/check-runtime-release.mjs)). `aga-verify` is built once.

## What this shows, and what it does not

Step 1 shows that npm vouches for these bytes under this name and version. Step 2 shows that a workflow of this repository published them, in a run at the commit named. That alone does not show that they were compiled from the commit: the job that publishes receives a finished archive. Step 3 shows it, because the commit gives the same bytes on your machine.

Nothing here shows that the code is right, or that anyone else has reviewed it: see [LIMITS.md](../LIMITS.md), and [fixtures/README.md](../fixtures/README.md) for the tests. The dependencies of `aga-mcp-server` are not in its archive. npm chooses them from the ranges in `package.json` when you install, so only step 1 covers them. `aga-verify` has none.

## Versions

As of 2026-12-23, 21 of 35 published versions have provenance, each from [release.yml](../.github/workflows/release.yml). Each row gives version, commit and run. A run's page is `https://github.com/attestedintelligence/aga-mcp-server/actions/runs/` and its number.

```
aga-mcp-server
3.0.0  0dfbad73be16858443e615c074f6f0ce87247e3b  27111804815
3.0.1  38b3fe73629f1fcef1400e11b094790306f15be1  27119672865
3.2.0  d2a6b757d0618892e59ce8813297530a54c15132  27177779595
3.3.1  3082b5e8865b11067fedaf3b174defeb8037de98  28560894483
3.3.2  c5f803f123c6b722de94cb3f64fd9d0f5d16e887  28619416388
3.3.3  9360582d645718fc0be9ff56f872164a7d6ab730  28676075728
3.5.0  e8ca3ac131f3e67063ba0d0e1ca2b1582b2bac87  33277958635
3.6.0  315d5c699780a48e4073983590bb5155b222382a  35556659213
3.6.1  ee4f89b72c360c546e1766627b655117806d2d11  35919638850
3.6.2  95df1eeb985b8069f3684d317a6f8db39eac204e  36101962981
3.6.4  b768f133be1a4b709028242d840038fc0149d49b  36675144750
3.6.5  205920f7391f6e4be72360b5ce059d4d110468d2  36808788875
3.6.6  fec28431ca1561bab80cd37114dd8b0d1c7be5c4  37173182342
3.6.7  7076807058f6a04a2063902a1eb59f03e9f14ab7  47433762220
4.0.0  8149781ade093bdf660e144479d4f4383d8d37e7  48188404715

aga-verify
2.1.0  c5f803f123c6b722de94cb3f64fd9d0f5d16e887  28619620961
2.1.1  7c27922279755598516fcd14e9b2c986b46e0aec  28630252850
2.2.0  e8ca3ac131f3e67063ba0d0e1ca2b1582b2bac87  33277958635
2.2.1  08fda0792417d4e2398af05e3b1386a5bc0c16c8  35923086931
2.2.2  95df1eeb985b8069f3684d317a6f8db39eac204e  36101962981
3.0.0  8149781ade093bdf660e144479d4f4383d8d37e7  48179998179
```

The runs of aga-mcp-server 3.3.1, 3.6.0 and 3.6.1 and of aga-verify 2.2.1 are marked failed, because a step after the publication failed.

`npm view "@attested-intelligence/$NAME@$VERSION" dist.integrity` prints a version's integrity value. Three to compare:

```
aga-mcp-server 3.6.7
sha512-oAoE2gn89NJVlgf10fbEcDJx5lxBeERJkjObAnKvN6lOUkkJ5O6bcvrheWh6EZP8t3GGpZwNpUIRv4kkP6PngQ==
aga-mcp-server 4.0.0
sha512-HfEbNmKaONMfXIfFvO4NnxLdbmMIeifOhj0I/ynY9TOGSBEYLFXAgq7Q+mhN0f/lxeyfwYOTVDvtNJP2Yt093A==
aga-verify 3.0.0
sha512-FUaevqouNmkTUx8TyOAcVWOSlLfYebm/ouXw0heJUkh2YRNdSp+Oqifopt5OL2KfsrtM4Z1I2af42V9RlwZ0Mw==
```

These versions have no provenance:

- aga-mcp-server 3.3.0. Its commit is 82353369dce6f58bd454725dc33f52c41bb7a49e.
- aga-mcp-server 3.6.3, published by hand on 2026-09-30. Of its 207 files, all but `package.json` and `README.md` are those of 3.6.2.
- aga-verify 2.2.3, published by hand on 2026-09-30 from commit 48ca8f4245e0147aea4a2586d3003ea2274b0792. Its archive has the SHA-256 f7174a66426f236e483383798db27d87dbb582e5d6b49d6e65c6d46f6973e642. Four of its files have CRLF line endings, so a rebuild gives another hash: compare the files with `diff -r --strip-trailing-cr`.
- aga-mcp-server before 3.0.0, 3.0.0-rc.0 included, and aga-verify 1.0.0 and 2.0.0. npm records no commit of this repository for them.

## Tags

Go by the commit: not every version has a tag, and three tags mislead. `v3.0.2` names a version that was never published to npm. `v3.3.2` and `v3.5.0` name the commit after the published one. The first differs from it only in two files of `independent-verifier/`, the second only in `release.yml`.

The GitHub releases `v4.0.0` and `aga-verify-v3.0.0` hold the same archive and provenance attestation as npm, and are immutable.
