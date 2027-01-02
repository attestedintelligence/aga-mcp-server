# Check a release

This repository publishes two npm packages: `@attested-intelligence/aga-mcp-server`, built from its root, and `@attested-intelligence/aga-verify`, built from `independent-verifier/`. This page shows how anyone can check that a published package was built from this source and which account approved its release, and what that does not show.

You need a POSIX shell, curl, git, Node.js 22 or 24 with npm, and the GitHub CLI (`gh`). No account is needed.

```sh
NAME=aga-mcp-server        # or aga-verify
VERSION=x.y.z              # the version to check
FILE=attested-intelligence-$NAME-$VERSION.tgz
mkdir aga-check && cd aga-check && HERE=$PWD
npm init -y
npm pack "@attested-intelligence/$NAME@$VERSION"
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

## 4. Which account approved it

From `aga-mcp-server` 4.1.0 and `aga-verify` 3.0.1 on, the run that publishes keeps a record in the format of this project. Before each publication [a program](../scripts/release-gate.mjs) reads GitHub's list of the reviews of the run, which is fetched once after the approval, applies its rules and signs a receipt. The version's GitHub release holds the record.

```sh
cd "$HERE"
TAG=v$VERSION; if [ "$NAME" = aga-verify ]; then TAG=aga-verify-$TAG; fi
for END in json opened.jsonl sigstore.json; do
  curl -sSfLO "https://github.com/attestedintelligence/aga-mcp-server/releases/download/$TAG/release-record.$END"
done
```

Three checks, of which each runs only if the one before it has passed:

```sh
gh attestation verify release-record.json --repo attestedintelligence/aga-mcp-server \
  --bundle release-record.sigstore.json --source-ref refs/heads/main \
  --signer-workflow attestedintelligence/aga-mcp-server/.github/workflows/release.yml &&
npx --yes @attested-intelligence/aga-verify release-record.json \
  --pubkey "$(node -p 'require("./release-record.json").public_key')" &&
node -e '
  const fs = require("fs"), { createHash, createHmac } = require("crypto");
  const read = (file) => fs.readFileSync(file, "utf8");
  const { receipts } = JSON.parse(read("release-record.json"));
  const lines = read("release-record.opened.jsonl").trim().split("\n").map((line) => JSON.parse(line));
  const madeBy = (file) => JSON.parse(Buffer.from(JSON.parse(read(file)).dsseEnvelope.payload, "base64"))
    .predicate.runDetails.metadata.invocationId;
  const published = madeBy("slsa.json"), archive = createHash("sha256").update(fs.readFileSync(process.argv[1])).digest("hex");
  if (madeBy("release-record.sigstore.json").split("/attempts/")[0] !== published.split("/attempts/")[0])
    throw new Error("the run of step 2 did not make this record");
  if (lines.length !== receipts.length) throw new Error("not every receipt has its line");
  let accounts = [];
  receipts.forEach((receipt, i) => {
    const { receipt_id, arguments_key, arguments: text } = lines[i];
    const hash = createHmac("sha256", Buffer.from(arguments_key, "hex")).update(text).digest("hex");
    if (receipt_id !== receipt.receipt_id || hash !== receipt.arguments_hash) throw new Error(`line ${i + 1} is not for receipt ${i + 1}`);
    const act = JSON.parse(text), { repository, id, attempt } = act.run;
    console.log(receipt.decision, receipt.tool_name, act);
    if (receipt.decision === "PERMITTED" && receipt.reason === "allowed" && receipt.tool_name === "npm_publish" &&
        act.sha256 === archive && published === `https://github.com/${repository}/actions/runs/${id}/attempts/${attempt}`)
      accounts = act.reviews.filter(({ state, type, environment }) => state === "approved" && type === "User" && environment === "publish").map(({ by }) => by);
  });
  if (accounts.length === 0) throw new Error("no receipt permits this archive in the run of step 2 with an approval by a person");
  console.log(process.argv[1], "was permitted in the run of step 2 and approved by", accounts.join(", "));
' "$FILE"
```

`gh` checks that `release.yml` on `main` made this record. `aga-verify` checks the receipts under the key that is in it. Alone, a key taken from the record would show nothing, but the first command has tied the record, and so the key, to that workflow. A receipt holds only a hash of what was decided about. `node` therefore checks the opened lines against the hashes, prints them, and fails unless the run that step 2 printed made the record and one receipt permits your archive in it, with an approval of the environment `publish` by an account that is no program. A line shows the file's SHA-256, the commit, the run, the acts that the approval covered, and each review with the account that gave it. `scanned` lists the SHA-256 of the files that the maintainer says to have checked against their own rule set, which is not published; nothing here shows that they did. A review by `github-actions[bot]` is a waiting time that has run out: GitHub lists that as an approval, and the program does not count it.

GitHub's signature would prove as much about a plain list. The record has this project's format because the project uses it for its own releases.

## What this shows, and what it does not

Step 1 shows that npm vouches for these bytes under this name and version. Step 2 shows that a workflow of this repository published them, in a run at the commit named. That alone does not show that they were compiled from the commit: the job that publishes receives a finished archive. Step 3 shows it, because the commit gives the same bytes on your machine.

Step 4 shows what was permitted in that run, and which account had approved it. It does not show who used the account, or that a second person agreed: this project has one maintainer, whose account starts the run and approves it. It proves nothing against GitHub, against someone who can change the workflow on `main`, or against a program that the run's build executes, because the gate comes out of that build. That a publication followed is what step 1 shows for npm. The entry in the MCP registry is not checked here.

Nothing here shows that the code is right. The dependencies of `aga-mcp-server` are not in its archive: npm chooses them when you install, so only step 1 covers them. `aga-verify` has none.

## Versions without an attestation

- aga-mcp-server 3.3.0, built from commit 82353369dce6f58bd454725dc33f52c41bb7a49e.
- aga-mcp-server 3.6.3, published by hand. All of its files but `package.json` and `README.md` are those of 3.6.2: compare the two unpacked archives instead.
- aga-verify 2.2.3, published by hand from commit 48ca8f4245e0147aea4a2586d3003ea2274b0792. Some of its files have CRLF line endings: compare with `diff -r --strip-trailing-cr`.
- aga-mcp-server before 3.0.0, with 3.0.0-rc.0, and aga-verify 1.0.0 and 2.0.0. npm records no commit of this repository for them, so only step 1 applies.
