# Check a release

This repository publishes two npm packages: `@attested-intelligence/aga-mcp-server`, built from its root, and `@attested-intelligence/aga-verify`, built from `independent-verifier/`. This page shows how anyone can check that a published package was built from this source, and what that does not show.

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

`curl` fails for a version without an attestation. `node` prints the commit and the run. `gh` checks the signature, that the signer was a workflow of this repository, and that the statement names your archive. The runs of aga-mcp-server 3.3.1, 3.6.0 and 3.6.1 and of aga-verify 2.2.1 are marked failed, because a step after the publication failed.

## 3. The same archive from the source

```sh
COMMIT=                    # the one that step 2 printed, or one listed below
git clone https://github.com/attestedintelligence/aga-mcp-server source &&
cd source && git checkout "${COMMIT:?is empty}" &&
{ [ "$NAME" != aga-verify ] || cd independent-verifier; } &&
npm ci && npm run build && npm pack &&
cmp "$FILE" "$HERE/$FILE" && echo identical
```

The last line is `identical` when the archives are. If `cmp` says that they differ, unpack both and compare the files with `diff -r`: another version of Node.js may compress the same files differently. Go by the commit, not by a tag: some versions have none, and `v3.3.2` and `v3.5.0` name the commit after the published one.

## What this shows, and what it does not

Step 1 shows that npm vouches for these bytes under this name and version. Step 2 shows that a workflow of this repository published them, in a run at the commit named. That alone does not show that they were compiled from the commit: the job that publishes receives a finished archive. Step 3 shows it, because the commit gives the same bytes on your machine.

Nothing here shows that the code is right. The dependencies of `aga-mcp-server` are not in its archive: npm chooses them when you install, so only step 1 covers them. `aga-verify` has none.

## Versions without an attestation

- aga-mcp-server 3.3.0, built from commit 82353369dce6f58bd454725dc33f52c41bb7a49e.
- aga-mcp-server 3.6.3, published by hand. All of its files but `package.json` and `README.md` are those of 3.6.2: compare the two unpacked archives instead.
- aga-verify 2.2.3, published by hand from commit 48ca8f4245e0147aea4a2586d3003ea2274b0792. Some of its files have CRLF line endings: compare with `diff -r --strip-trailing-cr`.
- aga-mcp-server before 3.0.0, with 3.0.0-rc.0, and aga-verify 1.0.0 and 2.0.0. npm records no commit of this repository for them, so only step 1 applies.
