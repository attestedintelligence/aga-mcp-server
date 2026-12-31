// scripts/receipt-spec-pins.mjs reports a file that changed, is missing or has no hash, and nothing else. Each test runs it
// in a repository of its own in a temporary folder.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT = path.join(path.dirname(fileURLToPath(import.meta.url)), "receipt-spec-pins.mjs");

/** A repository with two files, their hashes written, and then `change`. Returns what the comparison says. */
function after(change) {
  const root = mkdtempSync(path.join(tmpdir(), "spec-pins-"));
  try {
    const at = (file) => path.join(root, ...file.split("/"));
    const git = (...args) => execFileSync("git", ["-C", root, ...args]);
    const run = (...args) => spawnSync(process.execPath, [at("scripts/receipt-spec-pins.mjs"), ...args], { encoding: "utf8" });
    mkdirSync(at("scripts"));
    mkdirSync(at("aga-receipt-spec/verify"), { recursive: true });
    cpSync(SCRIPT, at("scripts/receipt-spec-pins.mjs"));
    writeFileSync(at("aga-receipt-spec/README.md"), "one\ntwo\n");
    writeFileSync(at("aga-receipt-spec/verify/verify.go"), "package main\n");
    git("init", "-q");
    git("-c", "core.autocrlf=false", "add", "-A");
    assert.equal(run("--write").status, 0);
    change({ at, git, run });
    const { status, stdout, stderr } = run();
    return { status, said: (stdout + stderr).split("\n")[0] };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const VERIFIER = "aga-receipt-spec/verify/verify.go";
const CASES = [
  ["nothing changed", () => {}, 0, "2 files in aga-receipt-spec/ equal their hashes"],
  ["the same text with CRLF", ({ at }) => writeFileSync(at("aga-receipt-spec/README.md"), "one\r\ntwo\r\n"), 0, "2 files in aga-receipt-spec/ equal their hashes"],
  ["a file that git does not track", ({ at }) => writeFileSync(at("aga-receipt-spec/scratch.txt"), "x"), 0, "2 files in aga-receipt-spec/ equal their hashes"],
  ["one byte more", ({ at }) => writeFileSync(at(VERIFIER), "package main\n\n"), 1, `differs: ${VERIFIER}`],
  ["a file gone from the folder", ({ at }) => rmSync(at(VERIFIER)), 1, `missing: ${VERIFIER}`],
  ["a file gone from git", ({ git }) => git("rm", "-q", "--cached", VERIFIER), 1, `missing: ${VERIFIER}`],
  ["a new file", ({ at, git }) => { writeFileSync(at("aga-receipt-spec/new.md"), "x"); git("add", "aga-receipt-spec/new.md"); }, 1, "no hash for aga-receipt-spec/new.md"],
  ["a new file whose name git would quote", ({ at, git }) => { writeFileSync(at("aga-receipt-spec/n\u00e9w.md"), "x"); git("add", "aga-receipt-spec"); }, 1, "no hash for aga-receipt-spec/n\u00e9w.md"],
  ["a change whose hash was written", ({ at, run }) => { writeFileSync(at(VERIFIER), "package other\n"); run("--write"); }, 0, "2 files in aga-receipt-spec/ equal their hashes"],
];

for (const [name, change, status, said] of CASES) {
  test(name, () => assert.deepEqual(after(change), { status, said }));
}

test("another argument is a usage error", () => {
  assert.equal(spawnSync(process.execPath, [SCRIPT, "--pin"]).status, 2);
});
