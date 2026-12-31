/**
 * Pack-manifest guard: POSITIVE PATH ALLOWLIST (release hygiene).
 *
 * Gate over the publishable tarball (`npm pack`): the tarball must contain EXACTLY everything
 * under dist/ plus a small fixed set of consumer-facing files, and nothing else. Any unexpected
 * entry (an internal process doc, src/, test/, a secret, a stray file) FAILS. A hard path denylist
 * also rejects forgeable or stale evidence artifacts that could slip in under dist/ (`tsc` does not
 * delete stale outputs). Required entry points must be present.
 *
 * Content review of the packed artifact is done separately, before publication, by a scan the
 * maintainer runs against a rule set kept outside this repository. This file records only the
 * version digest of that rule set (PRIVATE_RULESET_SHA256), so a release record can name the rule
 * set version that cleared an artifact. The rule set's contents are not published.
 *
 * Run AFTER `npm run build` (needs dist/ populated). Wired into `check` and prepublishOnly.
 * Self-test the path gates without touching the tree:  node scripts/check-pack.mjs --selftest
 */
import { execSync } from 'node:child_process';

// SHA-256 version digest of the private content rule set (see header). Changing the rule set
// changes this value; it carries no rule content.
export const PRIVATE_RULESET_SHA256 = '726793032a469a45320c5f64e4f210854dcb54faa5df8cee07d6def5afab3439';

// Top-level files allowed beyond everything under dist/. npm always includes package.json;
// README/LICENSE are conventional; the rest are consumer-facing assurance docs.
const ALLOWED_TOPLEVEL = new Set([
  'package.json',
  'README.md',
  'CHANGELOG.md',
  'LICENSE',
  'SECURITY.md',
  'LIMITS.md',
  'docs/USING.md',
]);
const ALLOWED_DIR_PREFIX = 'dist/';

// Even under dist/, these must NEVER ship (forgeable/stale evidence code or secrets).
const FORBIDDEN_PATHS = [
  /^dist\/core\/bundle\./,        // forgeable verifyBundleOffline (deleted P4)
  /^dist\/core\/checkpoint\./,    // legacy unsigned checkpoint (deleted P4)
  /^dist\/proxy\/verify\./,       // forgeable proxy verifier (deleted C-1)
  /^dist\/crypto\/merkle\./,      // legacy hex-concat Merkle (deleted P4)
  /(^|\/)_realkey/,               // stray test signing seed
  /\.key$/,                       // key material
];

// Must be present (entry points + the key assurance doc).
const REQUIRED = [
  'dist/index.js',
  'dist/proxy/index.js',
  'dist/sep/verify.js',
  'dist/ledger/index.js',
  'dist/ledger/index.d.ts',
  'dist/ledger/cli.js',
  'README.md',
  'LICENSE',
  'LIMITS.md',
];

// Apply every path gate to a list of tarball paths (forward slashes).
function checkManifest(files) {
  const isAllowed = (p) => p.startsWith(ALLOWED_DIR_PREFIX) || ALLOWED_TOPLEVEL.has(p);
  return {
    unexpected: files.filter((p) => !isAllowed(p)),
    forbiddenPath: files.filter((p) => FORBIDDEN_PATHS.some((r) => r.test(p))),
    missing: REQUIRED.filter((r) => !files.includes(r)),
  };
}

// ---- selftest mode ----------------------------------------------------------
// Each gate must reject a planted violation, and a conforming manifest must pass every gate.
if (process.argv.includes('--selftest')) {
  let pass = true;
  const report = (ok, what) => { console.log(`  [${ok ? 'PASS' : 'FAIL'}] ${what}`); if (!ok) pass = false; };
  const conforming = [...REQUIRED, 'package.json', 'dist/sep/index.js', 'SECURITY.md'];
  const base = checkManifest(conforming);
  report(base.unexpected.length === 0 && base.forbiddenPath.length === 0 && base.missing.length === 0,
    'a conforming manifest passes every path gate');
  const planted = [
    ['src/index.ts', 'unexpected', 'a source file outside dist/ is rejected as unexpected'],
    ['INTERNAL-NOTES.md', 'unexpected', 'an unlisted top-level document is rejected as unexpected'],
    ['dist/core/bundle.js', 'forbiddenPath', 'a forgeable legacy verifier under dist/ is rejected'],
    ['dist/core/checkpoint.js', 'forbiddenPath', 'the legacy unsigned checkpoint under dist/ is rejected'],
    ['dist/proxy/verify.js', 'forbiddenPath', 'the retired proxy verifier under dist/ is rejected'],
    ['dist/crypto/merkle.js', 'forbiddenPath', 'the legacy Merkle construction under dist/ is rejected'],
    ['dist/fixtures/_realkey.json', 'forbiddenPath', 'a stray signing seed under dist/ is rejected'],
    ['dist/signing.key', 'forbiddenPath', 'key material under dist/ is rejected'],
  ];
  for (const [path, gate, what] of planted) {
    report(checkManifest([...conforming, path])[gate].includes(path), what);
  }
  // Every denylist entry is proved by a planted path of its own, so weakening any one of them fails
  // this self-test (and a new entry without a planted path fails it too).
  report(FORBIDDEN_PATHS.every((r) => planted.some(([p, g]) => g === 'forbiddenPath' && r.test(p) && FORBIDDEN_PATHS.filter((o) => o.test(p)).length === 1)),
    `each of the ${FORBIDDEN_PATHS.length} denylist entries rejects a planted path that no other entry matches`);
  for (const req of REQUIRED) {
    report(checkManifest(conforming.filter((p) => p !== req)).missing.includes(req), `a missing ${req} is reported`);
  }
  report(/^[0-9a-f]{64}$/.test(PRIVATE_RULESET_SHA256), 'the private rule set digest is a SHA-256 hex value');
  if (pass) { console.log('check-pack --selftest OK: every path gate rejects its planted violation and a conforming manifest passes.'); process.exit(0); }
  console.error('check-pack --selftest FAILED: a path gate is mis-tuned.'); process.exit(1);
}

// ---- run: build the manifest -----------------------------------------------
let raw;
try {
  raw = execSync('npm pack --dry-run --json', { encoding: 'utf8' });
} catch (e) {
  console.error('check-pack: `npm pack --dry-run --json` failed; did you run `npm run build` first?');
  console.error(String(e));
  process.exit(1);
}
let manifest;
try { manifest = JSON.parse(raw); }
catch { console.error('check-pack: could not parse `npm pack --json` output.'); process.exit(1); }

const files = (manifest[0]?.files ?? []).map((f2) => String(f2.path).replace(/\\/g, '/'));
if (files.length === 0) { console.error('check-pack: tarball reported zero files; build likely missing.'); process.exit(1); }

const { unexpected, forbiddenPath, missing } = checkManifest(files);

// ---- verdict ----------------------------------------------------------------
let ok = true;
if (unexpected.length) {
  ok = false;
  console.error('UNEXPECTED files in tarball (not on the allowlist: internal docs / src / tests / strays):');
  for (const u of unexpected) console.error(`  - ${u}`);
}
if (forbiddenPath.length) {
  ok = false;
  console.error('FORBIDDEN files in tarball (forgeable/stale/secret artifacts):');
  for (const fp of forbiddenPath) console.error(`  - ${fp}`);
}
if (missing.length) {
  ok = false;
  console.error('MISSING required files in tarball:');
  for (const m of missing) console.error(`  - ${m}`);
}

if (ok) {
  const docs = files.filter((p) => !p.startsWith(ALLOWED_DIR_PREFIX));
  console.log(`check-pack OK: ${files.length} files; dist/ + exactly [${docs.join(', ')}]; no forbidden artifacts; all ${REQUIRED.length} required present. Content rule set digest ${PRIVATE_RULESET_SHA256} (applied before publication, outside this repository).`);
  process.exit(0);
}
console.error('\ncheck-pack FAILED: do not publish this tarball.');
process.exit(1);
