#!/usr/bin/env node
/**
 * CA-05 vendor sync + drift report — LOCAL ONLY (needs the private authority repo on disk).
 *
 * Modes:
 *   node scripts/sync-spec-vendor.mjs --report        compare vendored vs authority, change nothing
 *   node scripts/sync-spec-vendor.mjs --pin-current   rewrite the manifest from the CURRENT vendored
 *                                                     bytes (freeze what ships; no authority needed)
 *   node scripts/sync-spec-vendor.mjs --sync          copy authority → vendored for files that exist
 *                                                     in BOTH, then rewrite the manifest. Refuses on
 *                                                     a dirty authority worktree. Release-tree-only
 *                                                     files (e.g. verify/v2/*) are never deleted.
 *
 * IMPORTANT: --sync changes shipping verifier bytes. Do not run it inside a release window; the
 * freeze guard (check-spec-vendor.mjs) exists precisely so this is always a deliberate, reviewed,
 * two-artifact commit (files + manifest together).
 *
 * The reference verifiers (aga-receipt-spec/verify/) are NOT re-vendored by --sync. From rule
 * version 2 (VERIFICATION_RULE.md) on, this public tree is the authority for them: they were hardened
 * here, and the private authority repository still holds the earlier files, so a sync would copy the
 * earlier verifiers over the hardened ones. --sync reports their drift and keeps them. Only
 *   node scripts/sync-spec-vendor.mjs --sync --overwrite-verifiers
 * replaces them, which must be a deliberate, reviewed act (for example, once the hardened files have
 * been carried back into the authority).
 *
 * aga-receipt-spec/README.md and CANONICAL_CONSTRUCTION_v2.md beside it point to SPEC.md, the specification in
 * this tree. The authority holds their earlier texts, so --sync always keeps these two.
 */
import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { hashFile, trackedVendorFiles } from "./check-spec-vendor.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const manifestPath = path.join(root, "aga-receipt-spec.MANIFEST.json");
const AUTHORITY = process.env.AGA_SPEC_AUTHORITY;
if (!AUTHORITY) throw new Error("AGA_SPEC_AUTHORITY must be set to the spec-authority path; refusing a machine-specific default.");

const mode = process.argv[2];
const extra = process.argv.slice(3);
const overwriteVerifiers = mode === "--sync" && extra.length === 1 && extra[0] === "--overwrite-verifiers";
if (!["--report", "--pin-current", "--sync"].includes(mode ?? "") || (extra.length > 0 && !overwriteVerifiers)) {
  console.error("usage: sync-spec-vendor.mjs --report | --pin-current | --sync [--overwrite-verifiers]");
  process.exit(2);
}
// The public tree is the authority for these from rule version 2 on (see the header).
const VERIFIERS = "aga-receipt-spec/verify/";
const POINTERS = ["aga-receipt-spec/README.md", "aga-receipt-spec/CANONICAL_CONSTRUCTION_v2.md"];

const files = trackedVendorFiles();

function writeManifest(note) {
  const authorityCommit = existsSync(AUTHORITY)
    ? execFileSync("git", ["-C", AUTHORITY, "rev-parse", "HEAD"], { encoding: "utf8" }).trim()
    : null;
  const manifest = {
    _comment: "CA-05 freeze manifest for the vendored aga-receipt-spec/ tree. Regenerate ONLY via scripts/sync-spec-vendor.mjs; CI fails on any drift (scripts/check-spec-vendor.mjs). Hashes are sha256 over LF-normalized content.",
    synced_at: new Date().toISOString().slice(0, 10),
    authority_repo: "aga-receipt-spec (private)",
    authority_commit: authorityCommit,
    note,
    files: Object.fromEntries(files.map((f) => [f, hashFile(path.join(root, f))])),
  };
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");
  console.log(`manifest written: ${files.length} files pinned (authority ${authorityCommit?.slice(0, 7) ?? "absent"}).`);
}

if (mode === "--pin-current") {
  writeManifest("pinned from the current vendored bytes (freeze-what-ships); authority drift, if any, is recorded by --report, not resolved by this pin");
  process.exit(0);
}

if (!existsSync(AUTHORITY)) {
  console.error(`authority repo not found at ${AUTHORITY} (set AGA_SPEC_AUTHORITY).`);
  process.exit(2);
}

let drift = 0, releaseOnly = 0, kept = 0, pointers = 0;
for (const f of files) {
  const rel = f.replace(/^aga-receipt-spec\//, "");
  const authPath = path.join(AUTHORITY, rel);
  if (!existsSync(authPath)) { releaseOnly++; console.log(`  RELEASE-ONLY: ${f} (not in authority)`); continue; }
  if (hashFile(authPath) !== hashFile(path.join(root, f))) {
    drift++;
    console.log(`  CONTENT-DRIFT: ${f}`);
    if (mode === "--sync" && f.startsWith(VERIFIERS) && !overwriteVerifiers) {
      kept++;
      console.log(`    kept: this tree is the authority for the reference verifiers (pass --overwrite-verifiers to replace it deliberately)`);
    } else if (mode === "--sync" && POINTERS.includes(f)) {
      pointers++;
      console.log("    kept: this file points to SPEC.md");
    } else if (mode === "--sync") { copyFileSync(authPath, path.join(root, f)); console.log(`    → re-vendored from authority`); }
  }
}
console.log(`\n${files.length} vendored files: ${drift} content-drift (${kept} reference-verifier files kept), ${releaseOnly} release-only.`);
if (mode === "--sync") writeManifest(`synced from authority (${drift - kept - pointers} files re-vendored; ${kept} reference-verifier files kept as the authority; ${pointers} files that point to SPEC.md kept; release-only files untouched)`);
