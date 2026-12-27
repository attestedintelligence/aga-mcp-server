# Attested Governance Artifacts (AGA)

AGA is a format for signed records of the decisions taken on an AI agent's tool calls, with a library that writes the records and verifiers that check them offline. It is one person's own work, published as a reference.

Each recorded decision, to permit a call or to deny it, is one signed record, a receipt. Receipts are chained by hash and exported in one JSON file, a bundle. The program that signs is called the gateway. Whoever receives the file and knows your public key can check, without asking you, that nobody without your secret key has changed the receipts, their order or their number.

## Try it

In a new, empty folder that is not inside another Node.js project, with Node.js 22 or later:

```sh
npm install @attested-intelligence/aga-verify
npx @attested-intelligence/aga-verify --sample
```

This checks a bundle of three receipts that ships inside the package. It is a made-up example, signed with a test key whose secret is public. After a line with the program's name and version, the output begins:

```text
  PASS  structural
  PASS  proof_shape
  PASS  one_suite
  PASS  receipt_signatures
  PASS  chain_and_ordering
  PASS  merkle_and_bijection
  PASS  signed_checkpoint
  PASS  envelope_consistency

OVERALL: VERIFIED (integrity only; no --pubkey given)
```

`integrity only` means that no key was given, so this does not show who signed.

Change one byte in a copy, `search_web` to `search_wed`, and check the copy:

```sh
node -e "const fs=require('fs');const s=fs.readFileSync('node_modules/@attested-intelligence/aga-verify/example-bundle.json','utf8');fs.writeFileSync('changed.json',s.replace('search_web','search_wed'))"
npx @attested-intelligence/aga-verify changed.json
```

Its output now has:

```text
  FAIL  receipt_signatures
  FAIL  chain_and_ordering
  FAIL  merkle_and_bijection
  PASS  signed_checkpoint
  PASS  envelope_consistency

OVERALL: FAILED
```

The first receipt no longer matches its signature, and the second no longer links to it. The checkpoint itself was not touched, so its line still passes. One FAIL makes the whole result FAILED. The exit status is 1.

## One receipt

The third receipt of that sample:

```jsonc
{
  "receipt_id": "00000000-0000-4000-8000-000000000002",
  "receipt_version": "1.0",
  // The signature suite: Ed25519 over the receipt's canonical form (RFC 8785).
  "algorithm": "Ed25519-SHA256-JCS",
  // The signer's own clock.
  "timestamp": "2026-06-03T00:00:02.000Z",
  "request_id": "3",
  "method": "tools/call",
  "tool_name": "execute_command",
  // PERMITTED or DENIED.
  "decision": "DENIED",
  "reason": "tool explicitly disallowed by policy",
  // Names the policy applied. May be empty.
  "policy_reference": "0e705e25519d3a1bf3aa09fa39498cd6d15bf6dca45d290514f9f6b2a6d321bf",
  // SHA-256 over the canonical form of the call's arguments, which are not recorded.
  "arguments_hash": "c11ec0d6ae74adee183197ff8c6905ec89d4c306a04044cfcc8a9e763a1d4a91",
  // SHA-256 of the canonical form of the receipt before, signature included. Empty in the first.
  "previous_receipt_hash": "a5fdaf85e232c7b598a9725913765145be18279a110676278030d0c080896e38",
  // The signer's name for itself, and its public key.
  "gateway_id": "aga-demo-001",
  "public_key": "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
  // Over the fourteen members above.
  "signature": "dbb3070095e3d1428183b6a3a083b58f85274c16e8654834bbff0c20c6e096d6fae4782382a07265a585b0a1f71c45e6877816314df0a2999ef645ae31d60502"
}
```

## Put it in your project

In the same folder:

```sh
npm install @attested-intelligence/aga-mcp-server
```

This package also holds a server and a proxy, so it installs about a hundred others, most of them for the server. Save this as `record.mjs`:

```js
import { writeFileSync } from 'node:fs';
import { SepGateway, generateSigner, derivePolicyReference, verifySepBundleText }
  from '@attested-intelligence/aga-mcp-server/sep';

const policy = { allowed_tools: ['read_file'] }; // your own rule, in any shape
const { signer } = generateSigner(); // a new Ed25519 key
const gateway = new SepGateway({
  gatewayId: 'my-gateway', signer, policyReference: derivePolicyReference(policy),
});

// You decide. The gateway signs each decision and chains it to the one before.
gateway.record({ tool_name: 'read_file', decision: 'PERMITTED', reason: 'allowed', arguments: { path: 'notes.txt' } });
gateway.record({ tool_name: 'delete_file', decision: 'DENIED', reason: 'not allowed', arguments: { path: 'notes.txt' } });

const text = JSON.stringify(gateway.exportBundle(), null, 2);
writeFileSync('bundle.json', text);
console.log(verifySepBundleText(text, gateway.publicKeyHex).summary);
```

```sh
node record.mjs
```

```text
VERIFIED (Ed25519-SHA256-JCS; provenance verified; expected signing key matched)
```

`generateSigner()` also returns the key's `seed`. Keep it secret, and pass it to `signerFromSeed` to sign with the same key next time. Give `gateway.publicKeyHex` to whoever checks your bundles, by another way than the bundle. They run `npx @attested-intelligence/aga-verify bundle.json --pubkey` with that key.

The gateway keeps its receipts in memory only, and every export holds all of them since the start. When the process ends, what you have not exported is lost.

## What a VERIFIED result shows

- Each receipt carries a valid signature under the bundle's key and has not changed since it was signed.
- The receipts are in the order they were signed, each holding the hash of the one before.
- Nobody without that key has added, dropped or reordered a receipt since the export: a signed checkpoint fixes their number, the last receipt and a Merkle root over all of them.
- With `--pubkey`, the bundle's key is the key you expected. Without it, anyone can have changed the receipts and signed them all again with a key of their own.

It does not show:

- That every call was recorded. A call that never reached the signer left no receipt.
- That a permitted call ran, or what it returned.
- Who signed, unless you got the key from somewhere other than the bundle.
- That the time is right or the content true. Whoever holds the key can sign anything.
- That this is the latest export. An earlier one also verifies.

## What is in this repository

| Path | What it holds |
|---|---|
| [`SPEC.md`](SPEC.md) | The format, and the rule a verifier follows |
| [`src/`](src/) | `aga-mcp-server`: the library above; `aga-proxy`, which stands in front of a tool server that speaks the Model Context Protocol (MCP), decides by a policy which tool calls pass, by default one that denies nothing, and records each decision; and a small MCP server that records calls to four of its own tools |
| [`independent-verifier/`](independent-verifier/) | `aga-verify`: one source file, no dependencies |
| [`aga-receipt-spec/`](aga-receipt-spec/) | Reference verifiers in JavaScript and Go, and one in Python that is not held to the specification |
| [`fixtures/`](fixtures/README.md) | Test vectors: 152 for the rule in `SPEC.md`, each with the result a verifier must give, and older sets |
| [`docs/USING.md`](docs/USING.md) | Running the proxy and the server |
| [`docs/CHECK-A-RELEASE.md`](docs/CHECK-A-RELEASE.md) | Checking that a package was built from this source |
| [`SECURITY.md`](SECURITY.md), [`CLAIMS.md`](CLAIMS.md) | Reporting a weakness; what signs what, each line with its check |

## Status and limits

No outside party has reviewed the design or the code. The server and the proxy keep their records in memory only, and sign with Ed25519 only. Key rotation and key revocation are not provided. A second suite, which adds ML-DSA-65, is this project's own construction and not a published standard. The company's own service VerifyBundle uses it too, for its own record format. The limits and known issues are in [`LIMITS.md`](LIMITS.md).

## Licence

MIT, copyright Attested Intelligence Holdings LLC: see [`LICENSE`](LICENSE). [`aga-receipt-spec/`](aga-receipt-spec/LICENSE), and any file that says so, is under Apache-2.0 instead. A US patent application is pending. Made with AI assistance.
