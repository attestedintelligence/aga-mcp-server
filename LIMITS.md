# Limits

AGA (Attested Governance Artifacts) is a format for signed records of the decisions taken on an AI agent's tool calls, with programs that write and check those records. This page says what it does not do, does not prove, or does poorly. It describes the versions that `package.json` and `independent-verifier/package.json` name. Links and file names are those of the repository, <https://github.com/attestedintelligence/aga-mcp-server>.

A receipt is the signed record of one decision, PERMITTED or DENIED. A bundle is a file of receipts, closed by a signed checkpoint that commits to exactly that set. [`SPEC.md`](SPEC.md) defines them.

## 1. What a verified bundle does not prove

VERIFIED means that the signatures, the order of the receipts and the checkpoint hold. It does not show:

- **That nothing was left out.** A call that never reached the recorder has no receipt. An earlier export still verifies, a key holder can sign another history, and checkpoints are not linked: the verifiers held to `SPEC.md` print `continuity: not applicable`. Keep every bundle you are given: a later one from the same run must begin with the same receipts.
- **Who signed.** Without a key from you, a verifier checks the bundle against the key inside it, and anyone can change the receipts and sign them all again with a key of their own. Get the public key from the signer by another channel, pass it as `--pubkey` or `--pin`, and look for `key trust: pinned`. Even then the result shows that a holder of that key signed, not which person or organisation holds it, or that it was not copied.
- **When.** Every time is the signer's clock. For time from a third party, follow [`ANCHOR-YOUR-RECORDS.md`](ANCHOR-YOUR-RECORDS.md).
- **That a decision was right, or that the call ran.** aga-proxy and aga-mcp-server sign a receipt before the call is forwarded or run, so PERMITTED does not show that the tool ran, or ran only once. `policy_reference` is a hash that no verifier compares with a policy, and aga-mcp-server leaves it empty. Keep the policy file and the tool server's log.
- **Anything about content.** A receipt holds a hash of the arguments and nothing of the result, except that the reason of a `measure_behavior` receipt names the kinds of drift it found. The hash is neither keyed nor salted, so anyone who can guess the arguments can confirm the guess, and a DENIED reason can quote an argument. Protect a bundle as you protect the arguments.
- **That `arguments_hash` fits the call.** No verifier recomputes it. aga-proxy hashes the `arguments` member of a `tools/call` request, and the `params` member of any other message it records. aga-mcp-server hashes the arguments after the tool's input schema has been applied, so default values are included and members the schema does not name are not. In a `measure_behavior` receipt the hash covers the finding instead. An empty value can also stand in the receipt of a request that was refused before its arguments were read, and one fixed value stands for all arguments that have no canonical form, such as those nested too deeply. On two inputs for which RFC 8785 requires an error, aga-proxy still writes a hash: a number too large for a double is hashed as null, and an unpaired surrogate in a member name as its escape. Recompute the hash from arguments you hold.
- **What the unsigned members say.** The bundle's outer `bundle_id`, `policy_reference` and `offline_capable` are unsigned and compared with nothing. `schema_version` is unsigned too, as are the optional `roughtime_attestations`, `batch_metadata` and `identity_metadata`, of which only the type is checked. Read the signed members.
- **That the signature will last.** A signature proves nothing once its algorithm is broken, and aga-proxy and aga-mcp-server sign with Ed25519 alone. The composite suite, which signs with ML-DSA-65 and Ed25519 together, is this project's own construction. Only the library signs with it. Its ML-DSA-65 half is made without added randomness, so it lacks what that would add against fault and side-channel attacks on the signing machine. aga-verify checks it only on Node.js 24.6.0 or later; below that it answers UNSUPPORTED_PROFILE. `SPEC.md` section 8 says what it does not provide.
- **That anyone else has checked it.** The format, the verifiers and the tests come from one author. No outside party has reviewed them. That the verifiers agree is shown on the test vectors in `fixtures/`, not for every input.
- **Compliance or acceptance.** A verified bundle does not show that a law or a standard is met, or that a court, regulator or customer will accept it.

## 2. What the programs do not control

aga-proxy stands between an agent and a tool server that speaks MCP (Model Context Protocol), and decides by a policy which tool calls pass. aga-mcp-server is an MCP server that records calls to four of its fifteen tools (`measure_integrity`, `revoke_artifact`, `request_claim`, `delegate_to_subagent`), and a finding of `measure_behavior` when it sees drift.

- **They see only calls sent to them.** A client that reaches a tool server another way leaves no receipt. Make aga-proxy the only route.
- **Only `tools/call` is checked against the policy, and the default policy denies nothing.** Of all other requests, one whose method begins `notifications/` is refused, with a DENIED receipt, and so is one that `denyMethods` names in code that uses the library. Every other goes to the tool server unchecked: nine protocol methods, listed in `src/proxy/server.ts`, without a receipt (such code can change this list too), the rest with a PERMITTED receipt whose reason begins `forwarded, not policy-evaluated`. Start with `--policy` and a file that names the real tools: the built-in profiles `standard` and `restrictive` name example tools only.
- **On the agent's side, aga-proxy takes only JSON-RPC lines on a TCP port.** A client that speaks MCP over stdio, SSE or Streamable HTTP needs a relay, which is not provided.
- **Receipts live in memory.** A restart loses what was not exported and starts a chain with no link to the old one. Export before every stop.
- **`aga-proxy export` does not check what it writes.** It takes any answer of the control port that has the shape of a bundle, and a file it has written can still be missing after a power loss. Verify the file with your key before you stop the proxy.
- **The key may not be the one you set.** With no key configured, or one that is malformed or cannot be read, each start signs with a new key and only warns. Check the key the program reports. Rotation, revocation and hardware key storage are not provided; `revoke_artifact` revokes a policy artifact, not the signing key.
- **`aga-proxy policy show` and `policy switch` work only inside the proxy's own process.** Restart to change a policy.
- **aga-mcp-server does not control the client it records.** `measure_integrity` compares content that the client sends, and the bundle holds the decision to run the tool, not the result. `measure_behavior` records drift and blocks nothing unless called with `enforce: true`. A new `attest_subject` call lifts a terminated or quarantined state, and the bundle holds no receipt for it. What is captured in quarantine stays in memory, and no tool returns it. Nothing checks on a schedule whether its policy artifact, the signed policy it enforces, has expired: the next `measure_integrity` finds it and ends the session, and the bundle does not show that. A client that starts the server with the signing key in its settings holds that key.
- **Not covered at all:** manipulation of the model, theft of a credential or of the signing key, takeover of the host.

Known issues, by the numbers earlier documents use, as they stand now:

| No. | Limit | What to do |
|---|---|---|
| 1 | The agent port has no authentication, and `--host` can expose it beyond 127.0.0.1. Any process on the same computer can send calls, and a receipt does not say which client did. | Keep the default address. |
| 2 | Requests and notifications that a tool server starts are not relayed. Of the messages without an id only the initialization notification is forwarded, so a client's cancellation does not reach the tool server. | Use tool servers that only answer. |
| 3 | A stdio tool server runs under the proxy's account, with its files and network. | Run only tool servers you trust with the key file. |
| 4 | `--upstream-url` posts plain JSON-RPC, not MCP Streamable HTTP, and leaves the URL reachable without the proxy. | Prefer a stdio tool server. |
| 5 | `verifySepBundle`, and `verify_bundle_offline` when given an object, receive a parsed value and cannot see a repeated member name. | Verify the file's text, with `verifySepBundleText` in code. |
| 6 | A request that repeats a member name gets a parse error and no receipt. | Nothing: the request is not forwarded. |
| 7 | Invalid JSON, a batch, a message that is not a JSON-RPC 2.0 request, an id still in use on the same connection, an oversized message, a request past the bound on unanswered requests and a refused connection leave no receipt. | Do not read a missing receipt as a missing attempt. |
| 8 | A message that is not valid UTF-8 closes its connection. | Send UTF-8. |
| 9 | No call is handled while an export is built, also after `aga-proxy export` has given up waiting for it. | Export in quiet periods. |
| 10 | Path and pattern rules compare text: no link is followed, and patterns match exact case in top-level strings only. Rate limits count per tool for all clients together, start again at a restart, and a call that the path or pattern rule denies still uses one. | Enforce file access in the tool server. |
| 11 | An overlong or malformed line from a stdio tool server fails every call waiting on it, after their receipts. | Keep results small. |
| 12 | Any local process can read the receipts and the bundle from the control port, 127.0.0.1:18801 by default. A web page cannot: a request with an `Origin` or another `Host` is refused. No option turns the port off. | Do not share the host. |
| 13 | An overlong or late reply becomes an error although the tool may have run. | Do not retry on an error alone. |

## 3. Limits with a number

Each value is read from the named file. Past one, the proxy answers with an error or closes the connection, unless the row says otherwise. A closed connection drops the replies still due on it, although the tools may have run.

| What | Limit | File |
|---|---|---|
| A message, a stdio tool server's line, an HTTP reply | 8 MiB | `src/proxy/server.ts`, `src/proxy/stdio-bridge.ts` |
| JSON values, and nesting, in a message to the proxy | 100,000 and 1024 levels | `src/proxy/strict-json.ts` |
| Nesting in a bundle being verified, then FAILED | 1024 levels | `src/sep/strict-json.ts`, `independent-verifier/verify.ts` |
| Nesting in call arguments, then DENIED | 100 levels | `src/sep/canonical.ts` |
| Agent connections | 64 | `src/proxy/server.ts` |
| Unanswered requests | 16 a connection, 128 in all | `src/proxy/server.ts` |
| Wait for a tool server's reply | 30 seconds | `src/proxy/server.ts` |
| Agent connection without traffic | 60 seconds | `src/proxy/server.ts` |
| `aga-proxy export` from a second process, then no file | 15 seconds and 32 MiB | `src/proxy/control.ts` |

Measured, not set in code: a bundle takes 2 to 2.5 KB for each Ed25519 receipt. Nothing limits how many receipts are held in memory. Export and restart before the bundle nears 32 MiB.

## 4. The Python package

`aga-governance` 0.3.2 on PyPI writes and verifies bundles in Python. It is being retired: one last version will say so, and no other follows. Its source is not in this repository. It signs and accepts `Ed25519-SHA256-JCS` only and does not read `schema_version`. Its verifier, like the Python reference verifier here, is not held to `SPEC.md`: it reads the last copy of a repeated member name and can answer VERIFIED where the other verifiers answer FAILED. The reverse happens too: aga-governance answers FAILED for a `leaf_index` written `0.0`. The Python reference verifier here checks only the first file it is given, and only against the last `--pubkey`. It ignores a `--pubkey` that is not 64 lowercase hexadecimal characters, has no value or is written `--pubkey=KEY`, and can then exit 0. Give it one file and one key, and look for `provenance verified`. Check a bundle that matters with aga-verify as well. Releases before 0.3.1 fail on deeply nested input without a verdict (advisory GHSA-4c7x-cwh3-4gr7).
