// The table "Limits with a number" in LIMITS.md repeats values that the source sets. This compares each
// row with the lines that set them, so that neither changes alone. It reads text and runs nothing.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (file) => readFileSync(path.join(root, file), "utf8").replaceAll("\r\n", "\n");

/** In the table's order: how the row begins, its limit, and for each file it names the lines that set the limit. */
const ROWS = [
  ["A message, a stdio tool server's line, an HTTP reply", "8 MiB", {
    "src/proxy/server.ts": ["const MAX_MESSAGE_BYTES = 8 * 1024 * 1024;", "new JsonLineFramer(MAX_MESSAGE_BYTES)", "if(bytes > MAX_MESSAGE_BYTES)throw"],
    "src/proxy/stdio-bridge.ts": ["const MAX_MESSAGE_BYTES = 8 * 1024 * 1024;", "private framer = new JsonLineFramer(MAX_MESSAGE_BYTES);", "this.framer = new JsonLineFramer(MAX_MESSAGE_BYTES);"],
  }],
  ["JSON values, and nesting, in a message to the proxy", "100,000 and 1024 levels", { "src/proxy/strict-json.ts": ["if (depth > 1024 || ++nodes > 100000) fail();"] }],
  ["Nesting in a bundle being verified", "1024 levels", {
    "src/sep/strict-json.ts": ["const maxDepth = limits.maxDepth ?? 1024;", "if (depth > maxDepth || ++nodes > maxNodes) fail();"],
    "independent-verifier/verify.ts": ["if (depth > 1024) fail();"],
  }],
  ["Nesting in call arguments", "100 levels", { "src/sep/canonical.ts": ["const MAX_CANON_DEPTH = 100;"] }],
  ["Nesting in a ledger's arguments", "100 levels", { "src/sep/canonical.ts": ["const MAX_CANON_DEPTH = 100;"] }],
  ["Values, and nesting, in a recorder's input", "100,000 and 1024 levels", { "src/proxy/strict-json.ts": ["if (depth > 1024 || ++nodes > 100000) fail();"] }],
  ["A ledger's record", "8,000,000 bytes", { "src/ledger/record.ts": ["const RECORD_BYTES = 8_000_000;"] }],
  ["The clock behind a ledger's last receipt", "60 seconds", { "src/ledger/record.ts": ["const STEP_BACK_MS = 60_000;"] }],
  ["A ledger's tool name, or a recorder's call id", "128 characters, printable ASCII only", {
    "src/ledger/index.ts": ["/^[ -~]{1,128}$/.test(tool)"], "src/ledger/hook.ts": ["/^[ -~]{1,128}$/.test(text)"],
  }],
  ["A ledger writer's wait for the lock", "10 seconds, and 2", { "src/ledger/folder.ts": ["const LIMIT_MS = 10_000;"], "src/ledger/hook.ts": ["const LIMIT_MS = 2_000;"] }],
  ["A recorder with rules", "4 seconds", { "src/ledger/hook.ts": ["const DEADLINE_MS = 4_000;"] }],
  ["Agent connections", "64", { "src/proxy/server.ts": ["if (this.sockets.size >= 64) {"] }],
  ["Unanswered requests", "16 a connection, 128 in all", { "src/proxy/server.ts": ["if (active >= 16 || this.inFlight >= 128) {"] }],
  // The same call stands twice, for tools/call and for the other methods: the indentation tells them apart.
  ["Wait for a tool server's reply", "30 seconds", { "src/proxy/server.ts": ["\n        const response = await this.bridge.send(parsed, 30_000, signal);", "\n          const response = await this.bridge.send(parsed, 30_000, signal);", "AbortSignal.timeout(30_000)"] }],
  ["Agent connection without traffic", "60 seconds", { "src/proxy/server.ts": ["socket.setTimeout(60_000, "] }],
  ["`aga-proxy export` from a second process", "15 seconds and 32 MiB", { "src/proxy/control.ts": ["}, 15_000);", "const limit = 32 * 1024 * 1024;"] }],
];

/** What the numbers above are handed to: the timer and the counter that apply them. */
const APPLIED = [
  ["src/proxy/stdio-bridge.ts", "const timer=setTimeout(()=>fail(new Error('Downstream response deadline exceeded')),timeoutMs);"],
  ["src/proxy/json-lines.ts", "if (this.bytes > this.maximum) throw new Error('Message exceeds byte limit');"],
];

/** The lines of a source that are no comment. */
const code = (source) => source.replace(/^\s*\/\*[^]*?\*\//gm, "").split("\n").filter((line) => !/^\s*(\/\/|\/?\*)/.test(line)).join("\n");

/** Everything in which the table, the source and ROWS differ. `text` gives a file's content. */
function differences(text) {
  const section = text("LIMITS.md").split("\n## 3. Limits with a number\n")[1]?.split("\n## ")[0] ?? "";
  const table = section.split("\n").filter((line) => line.startsWith("| ")).slice(1).map((line) => line.split("|").slice(1, -1).map((cell) => cell.trim()));
  const found = [];
  if (table.length !== ROWS.length) found.push(`LIMITS.md has ${table.length} rows, this test ${ROWS.length}`);
  table.forEach(([what, limit, files], i) => {
    const [begins, value, source] = ROWS[i] ?? [];
    if (!what.startsWith(begins)) return found.push(`row ${i + 1} is "${what}", this test has "${begins}"`);
    if (limit !== value) found.push(`${begins}: LIMITS.md says ${limit}, this test ${value}`);
    const named = [...files.matchAll(/`([^`]+)`/g)].map((m) => m[1]);
    if (named.join() !== Object.keys(source).join()) found.push(`${begins}: LIMITS.md names ${named.join()}`);
    for (const [file, lines] of Object.entries(source)) {
      for (const line of lines) if (!code(text(file)).includes(line)) found.push(`${begins}: ${file} no longer has ${line}`);
    }
  });
  for (const [file, line] of APPLIED) if (!code(text(file)).includes(line)) found.push(`${file} no longer has ${line}`);
  return found;
}

test("each limit in LIMITS.md is the one the source sets", () => {
  assert.deepEqual(differences(read), []);
});

const FAULTS = {
  "one of two equal lines changed": ["src/proxy/server.ts", "\n        const response = await this.bridge.send(parsed, 30_000", "\n        const response = await this.bridge.send(parsed, 10_000"],
  "another number in the table": ["LIMITS.md", "| Agent connections | 64 |", "| Agent connections | 65 |"],
  "another number in the source": ["src/proxy/server.ts", "this.sockets.size >= 64", "this.sockets.size >= 32"],
  "the old line kept as a comment": ["src/sep/canonical.ts", /^(.*)const MAX_CANON_DEPTH = 100;/m, "// $&\n$1const MAX_CANON_DEPTH = 128;"],
  "the old line kept in a longer comment": ["src/sep/canonical.ts", /^(.*)const MAX_CANON_DEPTH = 100;/m, "/*\n$&\n*/\n$1const MAX_CANON_DEPTH = 128;"],
  "a timer that ignores its number": ["src/proxy/stdio-bridge.ts", "deadline exceeded')),timeoutMs)", "deadline exceeded')),10_000)"],
  "a counter that halves its limit": ["src/proxy/json-lines.ts", "this.bytes > this.maximum", "this.bytes > this.maximum / 2"],
  "another constant": ["src/sep/canonical.ts", "MAX_CANON_DEPTH = 100", "MAX_CANON_DEPTH = 128"],
  "another file named": ["LIMITS.md", "| 100 levels | `src/sep/canonical.ts` |", "| 100 levels | `src/sep/hash.ts` |"],
  "a row gone": ["LIMITS.md", /\| Agent connections \|.*\n/, ""],
  "a row more": ["LIMITS.md", "| Agent connections |", "| Tool servers | 1 | `src/proxy/server.ts` |\n| Agent connections |"],
  "the section renamed": ["LIMITS.md", "## 3. Limits with a number", "## 3. Limits"],
};

test("control: each planted fault is found", () => {
  for (const [name, [file, old, planted]] of Object.entries(FAULTS)) {
    const changed = read(file).replace(old, planted);
    assert.notEqual(changed, read(file), `${name}: nothing was planted`);
    assert.notEqual(differences((f) => (f === file ? changed : read(f))).length, 0, `${name}: not found`);
  }
});
