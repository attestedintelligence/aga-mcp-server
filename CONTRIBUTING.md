# Contributing

Bug reports and pull requests are welcome.

## Report a problem

Report a vulnerability privately, as [`SECURITY.md`](SECURITY.md) says, not in an issue. For anything else, look in [`LIMITS.md`](LIMITS.md) first, then [open an issue](https://github.com/attestedintelligence/aga-mcp-server/issues) with the version, what you ran, what you expected and what happened. Never attach a signing key.

## Change something

Send a pull request against `main`. For a large change, open an issue first. You need Node.js 22, 24 or 26.

```sh
git clone https://github.com/attestedintelligence/aga-mcp-server.git
cd aga-mcp-server
npm ci
npm run check    # build, type check, tests, conformance bundles, package contents
npm run verify   # the tests of aga-verify
```

A pull request must pass every [workflow](.github/workflows/) that it starts. They run these checks and more: the examples in the documents, the statement in `SECURITY.md` by the commands in [`CLAIMS.md`](CLAIMS.md), and every verifier on the [test vectors](fixtures/README.md).

- A change of behavior comes with a test that fails without it.
- No change may alter a verdict that [`SPEC.md`](SPEC.md) gives (section 10).
- After a change in `aga-receipt-spec/`, run `node scripts/receipt-spec-pins.mjs --write` and commit the hashes with it.
- The JSON Schema is to be served at the address in its `$id`. Once it is there, the file never changes. A schema with other rules gets another address.
- The vectors that `anchors/0002/inclusion.json` names keep their bytes, because a time-stamped statement covers them.

[`docs/RELEASING.md`](docs/RELEASING.md) says how the maintainer makes a release.
