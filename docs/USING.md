# Running the programs

The npm package `@attested-intelligence/aga-mcp-server` installs two programs. `aga-proxy` stands between an AI agent and a tool server: it decides by a policy which tool calls pass, and signs a record of each decision, a receipt. `aga-mcp-server` is a tool server for the Model Context Protocol (MCP) that signs receipts for calls to four of its own tools. Both export their receipts as one JSON document, a bundle. What they do not do is in [`LIMITS.md`](../LIMITS.md).

If a program's message sent you here, see section 4, 6 or 7.

## 1. The proxy, from an empty folder to a verified bundle

Do this on a computer, or in an account, that holds no production credentials, customer data or private files: the proxy's port has no authentication, and the tool server runs under your account ([`LIMITS.md`](../LIMITS.md), issues 1 and 3).

You need Node.js 22 or later, and two terminals in one new, empty folder that is not inside another Node.js project. Run every command there.

### Install, and make a key

```sh
npm install @attested-intelligence/aga-mcp-server @attested-intelligence/aga-verify
node -e "require('node:fs').writeFileSync('gateway.seed', require('node:crypto').randomBytes(32).toString('hex'), { mode: 0o600, flag: 'wx' })"
```

The second command writes the seed of a new signing key to `gateway.seed`, never over an existing file. Whoever can read the seed can sign as you.

### Write a tool server and a policy

This minimal tool server has two tools, each with one fixed answer. Save it as `tools.mjs`:

```js
import { createInterface } from 'node:readline';

const tools = { read_note: 'call the bank', delete_note: 'deleted' };
for await (const line of createInterface({ input: process.stdin })) {
  const { id, params } = JSON.parse(line);
  const content = [{ type: 'text', text: tools[params.name] }];
  console.log(JSON.stringify({ jsonrpc: '2.0', id, result: { content } }));
}
```

This policy permits one of them. Save it as `policy.json`:

```json
{
  "mode": "allowlist",
  "constraints": {
    "read_note": { "name": "read_note", "allowed": true, "max_calls_per_minute": 30 }
  }
}
```

### Start the proxy

In the first terminal (in PowerShell the first line is `$env:AGA_GATEWAY_KEY_FILE = 'gateway.seed'`):

```sh
export AGA_GATEWAY_KEY_FILE=gateway.seed
npx -p @attested-intelligence/aga-mcp-server aga-proxy start --policy policy.json --upstream "node tools.mjs"
```

The proxy starts the tool server and keeps the terminal. Its output begins:

```text
AGA Governance Proxy started on port 18800
Policy mode: allowlist
Signing gateway key PUBLIC_KEY (persisted via AGA_GATEWAY_KEY_FILE)
```

`PUBLIC_KEY` stands for your public key, 64 characters. Keep it. If the line says `ephemeral`, or names `AGA_GATEWAY_KEY` without `_FILE`, your seed was not used: see section 4.

### Make two calls

The proxy takes JSON-RPC messages over TCP, one on a line. An MCP client that uses standard input and output needs a relay, which is not provided: a program that passes its input to the port and the port's replies back, and connects again when the proxy has closed a connection that was silent for 60 seconds. This script makes one call. Save it as `call.mjs`:

```js
import { connect } from 'node:net';

const call = { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: process.argv[2] } };
const proxy = connect(18800, '127.0.0.1');
proxy.write(JSON.stringify(call) + '\n');
proxy.on('data', (part) => { process.stdout.write(part); if (part.includes('\n')) proxy.end(); });
```

In the second terminal:

```sh
node call.mjs read_note
node call.mjs delete_note
```

```text
{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"call the bank"}]}}
{"jsonrpc":"2.0","error":{"code":-32600,"message":"Tool denied: tool not in allowlist","data":{"receipt_id":"rcpt-...","decision":"DENIED","reason":"tool not in allowlist"}},"id":1}
```

The second reply is the proxy's. The tool server never saw that call.

### Export, and check the export

```sh
npx -p @attested-intelligence/aga-mcp-server aga-proxy export -o evidence.json
npx @attested-intelligence/aga-verify evidence.json --pubkey PUBLIC_KEY
```

The export reports 2 receipts. The check, with your key in place of `PUBLIC_KEY`, ends:

```text
OVERALL: VERIFIED (provenance verified)
suite class: classical; key trust: pinned; time evidence: signer clock; continuity: not applicable
```

`pinned` means that the bundle is signed with the key you gave. Others need that key from you, by another way than the bundle. `npx -p @attested-intelligence/aga-mcp-server aga-proxy verify evidence.json --pin PUBLIC_KEY` applies the same rule.

### Stop

Press Ctrl+C in the first terminal, or run `npx -p @attested-intelligence/aga-mcp-server aga-proxy stop`. Neither exports: receipts not yet exported are lost. `stop` signals the process whose number is in `~/.aga-proxy/proxy.pid`. After a crash that can be another program, so look first.

Then use your own tool server and policy. `call.mjs` sends no arguments, and no `initialize` request, which MCP puts first, so a real tool server may refuse its calls. First try them with made-up data: who can reach each port, a denied call, an export, a restart, and checks with a wrong key and of a changed bundle, which must fail.

## 2. The server

An MCP client starts `aga-mcp-server` and speaks to it over standard input and output. For Claude Desktop, add this to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "aga": {
      "command": "npx",
      "args": ["-y", "@attested-intelligence/aga-mcp-server"],
      "env": { "AGA_GATEWAY_KEY_FILE": "/absolute/path/to/gateway.seed" }
    }
  }
}
```

On Windows write the path with forward slashes, as in `C:/keys/gateway.seed`: in JSON a single backslash has another meaning. If your client cannot start `npx` there, install the package in a folder and give `node` as the command and the full path of `node_modules/@attested-intelligence/aga-mcp-server/dist/index.js` as its one argument. Without a version, `npx` takes a copy installed where the client starts it, or globally, and otherwise the release that npm calls `latest`. To keep one, write `@` and its number after the package's name.

Its 15 tools describe themselves to the client:

- Calls recorded: `measure_integrity`, `revoke_artifact`, `delegate_to_subagent`, `request_claim`
- Set-up: `attest_subject`, `init_chain`
- Evidence: `generate_evidence_bundle`, `verify_bundle_offline`
- Monitoring: `measure_behavior`
- Reading: `get_server_info`, `get_portal_state`, `get_receipts`, `get_chain_events`, `verify_chain`, `list_claims`

A session that ends in a bundle:

1. `attest_subject` puts the hash of some content and of its metadata into a signed policy, valid for 3,600 seconds. Before that, the recorded tools are denied.
2. `measure_integrity` compares the present content and metadata with it, so send the same metadata again. After a difference, or once it finds the policy expired, the recorded tools are denied until the next `attest_subject`.
3. `generate_evidence_bundle` returns the bundle as JSON text, or `success: false` while nothing is recorded. Save that text itself, unchanged: a model that types it out again can alter it. Check it as in section 1, with the same public key.

`measure_behavior` signs a receipt when recorded calls depart from a baseline given to `attest_subject`, and denies later ones only with `enforce: true`. `get_receipts` and `get_chain_events` list internal records that are not in the bundle. The claims are built-in examples.

## 3. Python

The package `aga-governance` on PyPI, which records decisions from Python code, is being retired: one last version will say so, and no other follows. Check the bundles it wrote with aga-verify, as in section 1. What its version 0.3.2 does differently is in [section 4 of the limits](../LIMITS.md#4-the-python-package).

## 4. The gateway signing key: `AGA_GATEWAY_KEY` and `AGA_GATEWAY_KEY_FILE`

Both programs make their Ed25519 key from a seed of 64 hexadecimal characters. They read it at the start from `AGA_GATEWAY_KEY` or, if that is not set, from the file that `AGA_GATEWAY_KEY_FILE` names.

With no seed, or one they cannot read, they only warn that the key is EPHEMERAL, and sign with a new one that is gone when they stop. So check the key in use: aga-proxy prints it, and `get_server_info` returns it as `gateway_public_key`.

Prefer the file to `AGA_GATEWAY_KEY`: a variable reaches every program that is started from the same shell, and can end up in a crash report. Keep the seed out of source code, shell history and screenshots. Rotation is not provided: a new seed is a new identity, and whoever checks needs its public key. Bundles made before still verify with the old one.

## 5. Options, policy and files of `aga-proxy`

`start`, also called `run`, takes:

| Option, with its default | Meaning |
|---|---|
| `--port 18800`, or `-p` | Port for the agent. 0 takes a free one |
| `--host 127.0.0.1` | Address of that port |
| `--control-port 18801` | Port for `export`, always on 127.0.0.1 |
| `--upstream` | Command that starts a tool server |
| `--upstream-url` | Address of an HTTP tool server |
| `--policy` | Policy file |
| `--profile permissive` | Built-in policy, used without `--policy` |
| `--ephemeral` | Sign with a new key, not the seed |

The `--upstream` command is split at spaces and run without a shell, so no argument can hold a space. On Windows it cannot be `npx` or another `.cmd` file: install the tool server and start its script with `node`. Of your environment the tool server gets only `PATH`, `LANG`, `LC_ALL`, `TEMP`, `TMP` and three Windows variables. It gets neither `HOME` nor an API key, and no option adds one: start it through a script of your own that sets what it needs. Without an upstream the proxy answers permitted calls itself.

In a bundle, the tool name `(passthrough)` marks a request other than `tools/call`, which the policy does not check. `(notification)` marks a notification that the proxy refused, and `UNKNOWN` a `tools/call` without a usable tool name, or with arguments that are not an object. The last two are DENIED under every policy, `permissive` included. A client can also call a tool by one of these three names; the receipt's `reason` is then the policy's.

### The policy file

- `mode`: `allowlist` permits only tools with `"allowed": true`, `denylist` denies each with `"allowed": false`, `audit_only` denies no tool.
- `constraints`: one entry for each tool, under its name in the tool server's `tools/list`, with:
  - `name` and `allowed`, both required: that name again, and `true` or `false`.
  - `max_calls_per_minute`: 1 to 100000, all clients together.
  - `path_prefix`: a string. The arguments named in the array `path_keys`, or else `path`, must be paths under it, compared as text ([`LIMITS.md`](../LIMITS.md), issue 10).
  - `denied_patterns`: an array of texts that no top-level string argument may contain.

An unknown, missing or wrong member stops the start. The SHA-256 of the policy's canonical form is in each receipt as `policy_reference`. To compare a file with it, give the parsed file to `derivePolicyReference` from `@attested-intelligence/aga-mcp-server/sep`: another layout of the same policy gives the same value.

### The built-in profiles

- `permissive` is `audit_only` and denies no tool.
- `standard` is an allowlist of ten generic example names, such as `filesystem_read` and `web_search`, each with a limit of 5 to 30 calls a minute, and two with denied patterns. It denies every other tool, so name your own tools in a policy file.
- `restrictive` has three of those names, with lower limits, and permits `filesystem_read` only for a `path` under `/home`.

Without `--policy`, an unknown profile gives exit status 2.

### Exports and files

`aga-proxy export` writes all receipts since the start, by default to `evidence-bundle.json`. Before the first receipt it fails with `Export failed: No receipts to export` and writes nothing. It clears nothing, and replaces a file only with `--force`. It writes the whole bundle to a new folder `.aga-export-...` beside the target, then names it by a hard link, which the file system must support, or with `--force` by a rename. So a failed export leaves an older file as it was. The mode is 0600; on Windows the folder's access rules apply. Export to a folder that nobody you distrust can rename or replace. If the program is stopped halfway, the `.aga-export-...` folder can stay behind with receipts in it.

With `no running proxy found; start it first, or export from within the session` it writes nothing.

`export`, `stop` and `status` find the proxy by two files in `~/.aga-proxy/`, `control.json` and `proxy.pid`, which have room for one. So run one proxy for each home folder: with two, these commands can reach the wrong one. For a second, set `HOME` (on Windows `USERPROFILE`) to another folder for all its commands, and give it a `--port` and a `--control-port` of its own.

The control port answers GET for `/export`, `/status` and `/receipts`. If it is taken at the start, the proxy only warns and runs on, and its receipts can never be exported: stop it before an agent uses it.

## 6. HTTP upstream mode: `--upstream-url`

The proxy sends each permitted call as one HTTP POST of the JSON-RPC message, and expects one such message back. It follows no redirect. This is not MCP's Streamable HTTP.

An agent that can reach that address itself can bypass the proxy, and no receipt shows it. Block that route, or use `--upstream`.

## 7. The retired OpenClaw adapter and `.aga-backup`

Releases 2.1.0 to 3.6.6 held code that rewrote the tool servers in OpenClaw's `openclaw.json`. Its patch and restore now stop with `AGA_UNSUPPORTED_ADAPTER` and touch no file.

If it changed your file, keep both that file and `openclaw.json.aga-backup`: a second patch overwrote the backup, so neither need be the original. Each changed entry holds the one it replaced under `_aga_original`. Compare them, and put back by hand what you need.

## 8. The demonstration gateway

<https://aga-mcp-gateway.attested-intelligence.workers.dev> is a separate deployment. `/bundle` returns a signed bundle and `/health` the public key. One host serves both, so they show the format and not who signed.
