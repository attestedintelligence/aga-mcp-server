#!/usr/bin/env node
/**
 * The files in aga-receipt-spec/ are what others compare a verifier with: the reference verifiers, their vectors
 * and the JSON Schema. aga-receipt-spec.MANIFEST.json holds the SHA-256 of each, so that none changes by accident:
 * a change needs the file and its hash in one commit.
 *
 *   node scripts/receipt-spec-pins.mjs           compare; exit 1 if a file differs, is missing or has no hash
 *   node scripts/receipt-spec-pins.mjs --write   write the hashes of the files as they are
 *
 * It reads the files that git tracks. The hashes are over text with LF line ends, because a checkout on
 * Windows can have CRLF.
 */
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const manifest = path.join(root, "aga-receipt-spec.MANIFEST.json");
const args = process.argv.slice(2);
if (args.length > 1 || (args.length === 1 && args[0] !== "--write")) {
  console.error("usage: receipt-spec-pins.mjs [--write]");
  process.exit(2);
}

const hash = (file) => createHash("sha256").update(readFileSync(path.join(root, file), "utf8").replaceAll("\r\n", "\n")).digest("hex");
const tracked = execFileSync("git", ["-C", root, "ls-files", "-z", "aga-receipt-spec"], { encoding: "utf8" }).split("\0").filter(Boolean);
const here = Object.fromEntries(tracked.filter((file) => existsSync(path.join(root, file))).map((file) => [file, hash(file)]));

if (args[0] === "--write") {
  const _comment = "The SHA-256 of each file in aga-receipt-spec/, over text with LF line ends. scripts/receipt-spec-pins.mjs compares them in CI and, with --write, writes them.";
  writeFileSync(manifest, `${JSON.stringify({ _comment, files: here }, null, 2)}\n`);
  console.log(`wrote the hashes of ${Object.keys(here).length} files`);
} else {
  const { files } = JSON.parse(readFileSync(manifest, "utf8"));
  const wrong = [
    ...Object.keys(here).filter((file) => files[file] === undefined).map((file) => `no hash for ${file}`),
    ...Object.keys(files).filter((file) => here[file] === undefined).map((file) => `missing: ${file}`),
    ...Object.keys(files).filter((file) => here[file] !== undefined && here[file] !== files[file]).map((file) => `differs: ${file}`),
  ];
  for (const line of wrong) console.error(line);
  if (wrong.length) {
    console.error("If the change is meant, run node scripts/receipt-spec-pins.mjs --write and commit both.");
    process.exit(1);
  }
  console.log(`${tracked.length} files in aga-receipt-spec/ equal their hashes`);
}
