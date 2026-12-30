# Attested Governance Artifacts (AGA)

Signed records of what an AI agent was allowed to do.

If an agent keeps its own log, the log is only its own word. AGA puts a gateway between the agent and its tools. The gateway decides by a policy whether a tool call may pass, signs each decision as a receipt, and links it to the one before. The receipts are exported as one JSON file, a bundle. Anyone who has the gateway's public key can check that file offline.

There are two npm packages: `@attested-intelligence/aga-mcp-server` writes the records, and `@attested-intelligence/aga-verify` checks them. AGA is designed and maintained by Jack Brennan and published as a reference.

## Try it

In a new, empty folder, with Node.js 22 or later:

```sh
npm init -y
npm install @attested-intelligence/aga-verify
npx @attested-intelligence/aga-verify --sample
```

This checks a sample bundle that ships with the package: three made-up receipts, signed with a test key that anyone can use. After a line with the version, the output begins:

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

`integrity only` means that you gave no key, so this does not show who signed.

Now change one byte in a copy, `search_web` to `search_wed`, and check the copy:

```sh
node -e "const fs=require('fs');const s=fs.readFileSync('node_modules/@attested-intelligence/aga-verify/example-bundle.json','utf8');fs.writeFileSync('changed.json',s.replace('search_web','search_wed'))"
npx @attested-intelligence/aga-verify changed.json
```

The output now has:

```text
  FAIL  receipt_signatures
  FAIL  chain_and_ordering
  FAIL  merkle_and_bijection
  PASS  signed_checkpoint
  PASS  envelope_consistency

OVERALL: FAILED
```

The first receipt no longer matches its signature, and the second no longer links to it. So the whole result is `FAILED`, with exit status 1.

## What a VERIFIED result shows

- Each receipt carries a valid signature under the bundle's key and has not changed since it was signed.
- The receipts are in the order they were signed, each holding the hash of the one before.
- Nobody without that key has added, dropped or reordered a receipt since the export. A signed checkpoint fixes their number, the last receipt and a Merkle root over all of them.
- With `--pubkey`, the bundle's key is the one you expected. Without it, anyone could have changed the receipts and signed them again with a key of their own.

It does not show:

- That every call was recorded. A call that never reached the signer left no receipt.
- That a permitted call ran, or what it returned.
- Who signed, unless you got the key some other way than from the bundle.
- That the time is right or the content true. Whoever holds the key can sign anything.
- That this is the latest export. An earlier one also verifies.

## Put it in your project

In the same folder, install the package that writes records:

```sh
npm install @attested-intelligence/aga-mcp-server
```

It also holds a proxy and a server, so it installs about a hundred other packages. With the library your own code makes the decision, and the gateway signs it. Save this as `record.mjs`:

```js
import { writeFileSync } from 'node:fs';
import { SepGateway, generateSigner, derivePolicyReference, verifySepBundleText }
  from '@attested-intelligence/aga-mcp-server/sep';

const policy = { allowed_tools: ['read_file'] }; // your own rule, in any shape
const { signer } = generateSigner(); // a new Ed25519 key
const gateway = new SepGateway({
  gatewayId: 'my-gateway', signer, policyReference: derivePolicyReference(policy),
});

// Each call signs one decision and links it to the one before.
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

`generateSigner()` also returns the key's `seed`. Keep it secret, and pass it to `signerFromSeed` to sign with the same key next time. Give `gateway.publicKeyHex` to whoever checks your bundles, separately from the bundle. They run `npx @attested-intelligence/aga-verify bundle.json --pubkey PUBLIC_KEY`, with that key for `PUBLIC_KEY`.

Receipts are kept in memory, and every export holds all of them since the start. What you have not exported is lost when the process ends.

## A receipt

This is the third receipt of the sample:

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
  // A hash that names the policy applied. May be empty.
  "policy_reference": "0e705e25519d3a1bf3aa09fa39498cd6d15bf6dca45d290514f9f6b2a6d321bf",
  // SHA-256 over the canonical form of the call's arguments, which the receipt does not hold.
  // It has no salt: whoever can guess the arguments can confirm the guess.
  "arguments_hash": "c11ec0d6ae74adee183197ff8c6905ec89d4c306a04044cfcc8a9e763a1d4a91",
  // SHA-256 over the canonical form of the receipt before, with its signature. Empty in the first.
  "previous_receipt_hash": "a5fdaf85e232c7b598a9725913765145be18279a110676278030d0c080896e38",
  // The signer's name for itself, and its public key.
  "gateway_id": "aga-demo-001",
  "public_key": "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
  // The signature covers every member above.
  "signature": "dbb3070095e3d1428183b6a3a083b58f85274c16e8654834bbff0c20c6e096d6fae4782382a07265a585b0a1f71c45e6877816314df0a2999ef645ae31d60502"
}
```

## The proxy

`aga-proxy`, in the same package, is the gateway as a program of its own. It stands in front of a tool server that speaks the Model Context Protocol (MCP), decides by a policy which tool calls pass, and records each decision.

- **Give it a policy file that names your tools.** By default it denies no tool and only records. The two stricter built-in profiles name example tools only.
- **It takes JSON-RPC messages, one per line, over a TCP port.** An MCP client that speaks stdio or HTTP needs a relay in between, which is not included.

[`docs/USING.md`](docs/USING.md) sets it up from an empty folder to a verified bundle.

## Where everything else is

| Path | What it holds |
|---|---|
| [`SPEC.md`](SPEC.md) | The format, and the rules a verifier follows |
| [`LIMITS.md`](LIMITS.md) | What a bundle does not prove, what the programs do not do, and the known issues |
| [`docs/USING.md`](docs/USING.md) | Running the proxy and the server |
| [`ANCHOR-YOUR-RECORDS.md`](ANCHOR-YOUR-RECORDS.md) | Having a third party date a bundle |
| [`docs/CHECK-A-RELEASE.md`](docs/CHECK-A-RELEASE.md) | Checking that a package was built from this source |
| [`SECURITY.md`](SECURITY.md) | Reporting a vulnerability, and what each program signs with |
| [`src/`](src/) | The library, the proxy, and a small MCP server that records calls to four of its own tools |
| [`independent-verifier/`](independent-verifier/) | `aga-verify`: one source file, no dependencies |
| [`aga-receipt-spec/`](aga-receipt-spec/) | The JSON Schema, reference verifiers in JavaScript and Go, and one in Python that is not held to the specification |
| [`fixtures/`](fixtures/README.md) | Test vectors: 152 for the rule in `SPEC.md`, each with the result a verifier must give, and older sets |

## Status

No outside party has reviewed the design or the code. The server and the proxy keep their records in memory only, and sign with Ed25519 only. Key rotation and revocation are not provided. The library can also sign with ML-DSA-65 and Ed25519 together. That combination is this project's own construction, not a published standard.

## License

MIT, copyright Attested Intelligence Holdings LLC: see [`LICENSE`](LICENSE). [`aga-receipt-spec/`](aga-receipt-spec/LICENSE), and any file that says so, is under Apache-2.0. A US patent application is pending. Made with AI assistance.
