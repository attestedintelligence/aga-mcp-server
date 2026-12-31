# Running the programs

The npm package `@attested-intelligence/aga-mcp-server` installs three programs. `aga-ledger` keeps signed records of an agent's tool calls on your disk: your own program writes them through `openLedger`, or Claude Code has each call recorded (section 9). `aga-proxy` stands between an AI agent and a tool server: it decides by a policy which tool calls pass, and signs a record of each decision, a receipt. `aga-mcp-server` is a tool server for the Model Context Protocol (MCP) that signs receipts for calls to four of its own tools. Each exports its receipts as JSON documents, bundles. The proxy and the server are examples: they stay in every 4.x release and leave the package with the next major version. What the three do not do is in [`LIMITS.md`](../LIMITS.md).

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

aga-proxy and aga-mcp-server make their Ed25519 key from a seed of 64 hexadecimal characters. They read it at the start from `AGA_GATEWAY_KEY` or, if that is not set, from the file that `AGA_GATEWAY_KEY_FILE` names.

With no seed (an empty variable counts as none), they only warn that the key is EPHEMERAL, and sign with a new one that is gone when they stop. From 4.1.0 a seed that is given and cannot be read or is malformed stops the start. So check the key in use: aga-proxy prints it, and `get_server_info` returns it as `gateway_public_key`.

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

The `--upstream` command is split at spaces and run without a shell, so no argument can hold a space. On Windows it cannot be `npx` or another `.cmd` file: install the tool server and start its script with `node`. Of your environment the tool server gets only `PATH`, `LANG`, `LC_ALL`, `TEMP` and `TMP`, and on Windows also `SystemRoot`, `WINDIR`, `PATHEXT` and what Node.js itself adds there, such as `USERNAME` and `USERPROFILE`. It gets neither `HOME` nor an API key, and no option adds one: start it through a script of your own that sets what it needs. Without an upstream the proxy answers permitted calls itself.

In a bundle, the tool name `(passthrough)` marks a request other than `tools/call`, which the policy does not check. `(notification)` marks a notification that the proxy refused, and `UNKNOWN` a `tools/call` without a usable tool name, or with arguments that are not an object. The last two are DENIED under every policy, `permissive` included. A client can also call a tool by one of these three names; the receipt's `reason` is then the policy's.

The receipt's `reason` is a code. PERMITTED has `tool_allowed`, `tool_not_denied` or `audit_only`, and `method_unchecked` for a request that the policy does not check. DENIED has `tool_denied`, `tool_disallowed`, `tool_not_listed`, `rate_exceeded`, `path_invalid` (missing, empty or not a string), `path_outside` or `pattern_denied` from the policy, and `call_invalid`, `arguments_unreadable` or `notification_refused` before the policy is asked. The answer to the client, if it gets one, holds a sentence in place of the code.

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

## 9. The ledger: `openLedger` and `aga-ledger`

A ledger is a folder on your disk with a signing key and numbered records. A record is a file that holds one signed receipt on each line, and it exports as one bundle. Your own program asks the ledger before each tool call, or Claude Code tells it about each call. Several programs on one computer can use one ledger at the same time (but not from Windows and WSL together, or from two containers), and after a restart the next receipt continues the chain. A ledger needs Node.js 22 or later, on Windows or Linux.

What a ledger does not show, and where it must not lie, is in [section 5 of the limits](../LIMITS.md#5-the-ledger-openledger-and-aga-ledger).

### Make a ledger

```sh
npm install @attested-intelligence/aga-mcp-server
npx --no aga-ledger init shop
```

`shop` is a short name: up to 32 lowercase letters, digits, `_` and `-`, beginning with a letter or a digit. It stands for the folder `.aga-ledger/shop` in your home folder. In its place every command, and `openLedger`, also takes the full path of a folder. `init` refuses both inside a git working tree, so if your home folder is one, give a full path outside of it. On Windows choose one inside your home folder: elsewhere other accounts of the computer can often read the key. With `--no`, `npx` never fetches a package of that name.

`init` prints the folder and the public key. Note the key in another place: whoever checks your records needs it from you.

### In your own program

```js
import { openLedger } from '@attested-intelligence/aga-mcp-server/ledger';
import * as tools from './tools.js'; // your own module: one function for each tool

const ledger = await openLedger('shop', {
  refuseIf: {
    no_deletes: (tool) => tool === 'delete_file',
    refund_over_100: (tool, args) => tool === 'refund'
      && !(typeof args.amount === 'number' && args.amount > 0 && args.amount <= 100),
  },
});
export const callTool = (name, args) => ledger.guard(name, args, tools[name]);
```

`refuseIf` holds your rules, each a function under its name. They are asked in the order of their names, until one returns `true` and so refuses the call. Each is asked about every tool, so let it look at `tool` before `args`. A rule that throws, or that returns anything but `true` or `false`, refuses the call too, and the `cause` of the `RefusedError` that `guard` throws says why. A rule may also return a promise. `guard` sets it no time limit, so a rule that never answers holds its call up. Without `refuseIf` every call is permitted and written down, except one whose arguments are not plain JSON values, such as one that holds a `Date`: that is always refused.

When the rules have answered, `guard` writes the receipt and flushes it to the disk. Only then it goes on:

| The call | What `guard` does then |
|---|---|
| No rule refuses it | Calls your function with two arguments, a copy of the call's arguments and the receipt's id, and gives back what it returns |
| It is refused | Throws `RefusedError`, with the reason in `code` and the receipt's id in `receiptId` |
| No receipt can be written | Throws `LedgerError` and does not call your function. Its `code` is `busy`, `damaged`, `key`, `platform` or `write` |

Both errors are classes that you can import from the same place as `openLedger`.

For a name that is no tool, `tools[name]` is undefined, and `guard` throws a `TypeError` before it writes. Calls that overlap stand in the record in the order in which their receipts were written, which need not be the order in which they were made.

### From Claude Code

In the project's folder, with this package installed there and Claude Code 2.1.295 or later:

```sh
npx --no aga-ledger init shop --hook
```

This also makes the ledger, if it is not there yet. It writes two hooks to `.claude/settings.local.json`: one tells the ledger about each tool call, the other checks the ledger when a session starts. If the project has that file, `init` leaves it as it is and prints the entries, which you put into it. The file holds full paths of this computer, so keep it out of git.

In a git repository on Linux, run the command in the root folder of the main checkout: Claude Code looks for the file there. On Windows, outside a git repository, and when the repository is your home folder or belongs to another user, it looks in the folder where a session starts, so a session that starts in a subfolder or in another worktree is not recorded.

On Linux, the first of the two entries is:

```json
{ "type": "command", "command": "/usr/bin/node",
  "args": ["/home/sam/project/node_modules/.bin/aga-ledger", "hook", "/home/sam/.aga-ledger/shop"],
  "async": true }
```

This recorder refuses nothing, and no call waits for it. So a call can run without a receipt: when a `claude -p` run ends, for example, Claude Code stops a recorder that is still at work.

To refuse calls as well, write a module with your rules:

```js
// rules.mjs
export const refuseIf = {
  no_web: (tool) => tool === 'WebFetch' || tool === 'WebSearch',
};
```

```sh
npx --no aga-ledger init shop --hook --rules rules.mjs
```

If the project has the settings file by now, as after the first command, this only prints the entries: put them in place of the old ones. From then on each call waits for the answer, and one that is refused does not run. A call is also refused when the recorder cannot answer: when the package is gone, for example, or when your rules end its process or have not answered 4 seconds after its start. But a call that the rules permit runs even if its receipt cannot be written, unlike with `guard`; that is a gap. An agent that can write to `rules.mjs` can change your rules. Receipts made after that carry another `policy_reference`, because it covers the bytes of this file, though not of files that it imports.

After a move of the project, of Node.js or of `rules.mjs`, run the last of these commands that you have used again, and put in the entries that it prints.

The wait is one start of Node.js, the rules and a few file steps. Measured on 2026-12-31, on two hosted runners of each system: 49 and 73 ms at the median on Linux (95th percentile 53 and 78 ms), 63 and 94 ms on Windows (67 and 99 ms). Of that, 21 to 39 ms are the start of Node.js. With eight sessions calling at once, the longest wait was 810 ms.

When a session starts, one line says how the record stands:

```text
AGA record 7 (/home/sam/.aga-ledger/shop): 1,545 calls, last 23 Dec 09:12. Known gaps in 24 hours: 4.
```

A gap is a call that the recorder could not write down; `gaps.txt` in the ledger's folder has its time and cause. A recorder that was stopped, or that could not start, notes none, so more calls can be missing. If the line is missing when a session starts, the recorder is not running. When a session goes on after its context was compacted, the line comes only with bad news. To stop the recorder, take the two entries out of the settings.

### Export a record, and show one call

```sh
npx --no aga-ledger export shop shop.json
npx @attested-intelligence/aga-verify shop.json --pubkey PUBLIC_KEY
```

`export` checks the current record, writes it as a bundle and never replaces a file. It needs a disk with hard links, which a USB drive often lacks: export to another disk and copy the file. A new record begins by itself after about 10,000 receipts, and when the clock is more than a minute behind the last receipt; `--record 6` exports record 6.

A receipt holds no arguments, only a hash that nobody can test a guess on without your key file. While you still have a call's exact arguments as JSON, you can show that they are the ones that were hashed:

```sh
npx --no aga-ledger open shop arguments.json
```

This prints one line for each receipt that was made for them, with the number of its record and a key that opens this receipt and no other. Give the line to whoever has the bundle of that record. Section 3.8 of [`SPEC.md`](https://github.com/attestedintelligence/aga-mcp-server/blob/main/SPEC.md) says how they check it, without your key file and without this package. [`ledger-open.py`](https://github.com/attestedintelligence/aga-mcp-server/blob/main/scripts/ledger-open.py) does it with Python 3 alone, once a verifier has passed the bundle. It is not in the npm package. `python3 ledger-open.py shop.json line.json` prints nothing and exits with 0 when the line fits; on Windows the command is usually `py`. `line.json` holds one line only, in UTF-8 without a byte order mark. `open` prints just one with `--id` and the receipt's id.

### After damage

`openLedger` checks the current record whole. Of an older one that was checked to its end it looks only at the last line, and `guard` looks only at the last lines of the current one. When they find a changed line, or that lines are missing, they throw a `LedgerError` with the code `damaged`, and no call runs. To check an older record whole, export it. Lines that no whole check has covered yet can be cut from the end without a trace.

The recorder begins the next record by itself after damage and says so when a session starts. To see what was found, and to go on:

```sh
npx --no aga-ledger new shop
```

What stands before the damage can still be exported, with `--record` and the number of the damaged record. The exit status is then 3, or 1 when nothing stands before it. Without `--record` it is 3 too when the current record is damaged, or when the newest record is gone, its seal or damage mark is still there, and an older record is left: `export` then writes the newest one left.

The other exit statuses of `aga-ledger` are 0 when all was done, 1 when something was refused or failed, and 2 for wrong use. For `hook`, 0 lets the call go on and 2 refuses it.

### The reason in a receipt

| `reason` | `decision` | Meaning |
|---|---|---|
| `allowed` | PERMITTED | Your rules were asked and none refused |
| `not_judged` | PERMITTED | No rule was asked; the call was only written down |
| the name of a rule | DENIED | That rule returned `true` |
| `rule_failed` | DENIED | A rule threw or gave no `true` or `false`, or the rules could not be loaded |
| `arguments_unreadable` | DENIED | The arguments could not be read as JSON values, so no rule could judge them |

A rule's name begins with a lowercase letter, followed by up to 63 lowercase letters, digits or `_`. No rule can have the name of one of the four other reasons in this table.

### The key file

The file `key` in the ledger's folder holds 64 hexadecimal characters, the seed of the Ed25519 key. The same seed makes the secret of the hash: HMAC-SHA-256 with the 32 bytes of the seed as key, over the 17 ASCII bytes `aga-ledger/1 salt`. This is the `secret` of section 3.8 of `SPEC.md`.

Every program that runs under your account can read this file, a recorded agent included, and can then write records that verify. Keep a copy of it where only you can read it. Give others an export, never the folder.

Deleting the folder deletes the key and the records. Before you delete or move it, end the programs that use it. After a move give its full path, also in the entries for Claude Code: `init shop` would make a new ledger with another key.

## 10. Signing in memory

`SepGateway`, in the library below the ledger, keeps its receipts in memory, for a program that stores them in its own way. Save this as `memory.mjs`:

```js
import { writeFileSync } from 'node:fs';
import { SepGateway, generateSigner, derivePolicyReference, verifySepBundleText }
  from '@attested-intelligence/aga-mcp-server/sep';

const policy = { allowed_tools: ['read_file'] }; // your own rule, as any JSON value
const { signer } = generateSigner(); // a new Ed25519 key
const gateway = new SepGateway({
  gatewayId: 'my-gateway', signer, policyReference: derivePolicyReference(policy),
});

// You decide. The gateway signs each decision and chains it to the one before.
gateway.record({ tool_name: 'read_file', decision: 'PERMITTED', reason: 'allowed', arguments: { path: 'notes.txt' } });
gateway.record({ tool_name: 'delete_file', decision: 'DENIED', reason: 'not allowed', arguments: { path: 'notes.txt' } });

const text = JSON.stringify(gateway.exportBundle(), null, 2);
writeFileSync('memory.json', text);
console.log(verifySepBundleText(text, gateway.publicKeyHex).summary);
```

`node memory.mjs` prints `VERIFIED (Ed25519-SHA256-JCS; provenance verified; expected signing key matched)`.

`generateSigner()` also returns the key's `seed`. Keep it secret, and pass it to `signerFromSeed` to sign with the same key next time. Every export holds all receipts since the start, and what has not been exported is lost when the process ends. The hash of the arguments is not keyed here: whoever can guess them can confirm the guess.
