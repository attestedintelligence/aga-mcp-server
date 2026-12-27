// The guard of scripts/sync-spec-vendor.mjs: --sync never copies the private authority's reference
// verifiers over this tree's (aga-receipt-spec/verify/) unless --overwrite-verifiers names it, and never
// copies its earlier texts over the two files that point to SPEC.md. Each test
// builds a throwaway repository and a throwaway authority in a temporary folder and runs the real script
// against them; nothing here touches this checkout or any other repository.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const SOURCE = readFileSync(path.join(here, "sync-spec-vendor.mjs"), "utf8");
const VERIFIER = "aga-receipt-spec/verify/verify-sep.mjs";
const POINTER = "aga-receipt-spec/README.md";
const OTHER = "aga-receipt-spec/LICENSE";

const git = (cwd, ...args) =>
  execFileSync("git", ["-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", ...args], { cwd, encoding: "utf8" });

function fixture(source) {
  const dir = mkdtempSync(path.join(tmpdir(), "sync-guard-"));
  const repo = path.join(dir, "repo");
  const authority = path.join(dir, "authority");
  mkdirSync(path.join(repo, "scripts"), { recursive: true });
  writeFileSync(path.join(repo, "scripts", "sync-spec-vendor.mjs"), source);
  cpSync(path.join(here, "check-spec-vendor.mjs"), path.join(repo, "scripts", "check-spec-vendor.mjs"));
  mkdirSync(path.join(repo, "aga-receipt-spec", "verify"), { recursive: true });
  writeFileSync(path.join(repo, VERIFIER), "hardened\n");
  writeFileSync(path.join(repo, POINTER), "pointer\n");
  writeFileSync(path.join(repo, OTHER), "public other\n");
  git(repo, "init", "-q");
  git(repo, "add", "-A");
  git(repo, "commit", "-q", "-m", "fixture");
  mkdirSync(path.join(authority, "verify"), { recursive: true });
  writeFileSync(path.join(authority, "verify", "verify-sep.mjs"), "earlier\n");
  writeFileSync(path.join(authority, "README.md"), "authority readme\n");
  writeFileSync(path.join(authority, "LICENSE"), "authority other\n");
  git(authority, "init", "-q");
  git(authority, "add", "-A");
  git(authority, "commit", "-q", "-m", "authority");
  return { dir, repo, authority };
}

const run = (f, ...args) =>
  spawnSync(process.execPath, [path.join(f.repo, "scripts", "sync-spec-vendor.mjs"), ...args], {
    cwd: f.repo,
    env: { ...process.env, AGA_SPEC_AUTHORITY: f.authority },
    encoding: "utf8",
  });
const read = (f, rel) => readFileSync(path.join(f.repo, rel), "utf8");

function withFixture(source, body) {
  const f = fixture(source);
  try { body(f); } finally { rmSync(f.dir, { recursive: true, force: true }); }
}

/** What the guard promises after a plain --sync. Shared by the test and its control. */
function assertGuarded(f, r) {
  assert.equal(r.status, 0, r.stderr);
  assert.equal(read(f, VERIFIER), "hardened\n", "--sync must keep this tree's reference verifier");
  assert.equal(read(f, POINTER), "pointer\n", "--sync must keep a file that points to SPEC.md");
  assert.equal(read(f, OTHER), "authority other\n", "--sync must still re-vendor every other drifted file");
  assert.match(r.stdout, /1 reference-verifier files kept/);
}

test("--sync keeps the reference verifiers and re-vendors the rest", () => {
  withFixture(SOURCE, (f) => {
    const r = run(f, "--sync");
    assertGuarded(f, r);
    const manifest = JSON.parse(read(f, "aga-receipt-spec.MANIFEST.json"));
    assert.deepEqual(Object.keys(manifest.files).sort(), [OTHER, POINTER, VERIFIER]);
    assert.match(manifest.note, /1 files re-vendored; 1 reference-verifier files kept/);
  });
});

test("--sync --overwrite-verifiers replaces them, deliberately", () => {
  withFixture(SOURCE, (f) => {
    const r = run(f, "--sync", "--overwrite-verifiers");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(read(f, VERIFIER), "earlier\n");
    assert.equal(read(f, POINTER), "pointer\n");
    assert.equal(read(f, OTHER), "authority other\n");
  });
});

test("the flag is accepted only after --sync, alone", () => {
  withFixture(SOURCE, (f) => {
    for (const args of [["--report", "--overwrite-verifiers"], ["--sync", "--overwrite"], ["--sync", "--overwrite-verifiers", "--overwrite-verifiers"]]) {
      const r = run(f, ...args);
      assert.equal(r.status, 2, `${args.join(" ")} must be a usage error`);
    }
    assert.equal(read(f, VERIFIER), "hardened\n");
  });
});

test("control: with the guard removed, --sync overwrites the verifier and the guarded check fails", () => {
  const weakened = SOURCE.replace("f.startsWith(VERIFIERS) && !overwriteVerifiers", "false");
  assert.notEqual(weakened, SOURCE, "the control could not remove the guard");
  withFixture(weakened, (f) => {
    const r = run(f, "--sync");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(read(f, VERIFIER), "earlier\n");
    assert.throws(() => assertGuarded(f, r));
  });
});

test("control: with the pointers not kept, --sync overwrites one and the guarded check fails", () => {
  const weakened = SOURCE.replace("POINTERS.includes(f)", "false");
  assert.notEqual(weakened, SOURCE, "the control could not remove the guard");
  withFixture(weakened, (f) => {
    const r = run(f, "--sync");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(read(f, POINTER), "authority readme\n");
    assert.throws(() => assertGuarded(f, r));
  });
});
